/* bgpkt OPEN tests: field accessors, optional parameters,
 * capabilities, effective AS, capability builders. */
#include <cstring>
#include <vector>

#include <gtest/gtest.h>

#include "bgpkt.h"
#include "vectors.h"

namespace {

bgpkt_msg *DecodeOk(const uint8_t *bytes, size_t len) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(bytes, len, nullptr, &msg, &err), BGPKT_OK)
        << "decode failed: " << err.message << " at " << err.offset;
    return msg;
}

void DecodeFailsAt(const uint8_t *bytes, size_t len, bgpkt_error code,
                   size_t offset) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(bytes, len, nullptr, &msg, &err), code);
    EXPECT_EQ(err.code, code);
    EXPECT_EQ(err.offset, offset) << "error message: " << err.message;
    EXPECT_EQ(msg, nullptr);
}

}  // namespace

TEST(Open, Plain) {
    bgpkt_msg *msg = DecodeOk(kOpen, sizeof(kOpen));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_OPEN);
    EXPECT_EQ(bgpkt_open_my_as(msg), 65001);
    EXPECT_EQ(bgpkt_open_hold_time(msg), 90);
    const uint8_t *rid = bgpkt_open_router_id(msg);
    ASSERT_NE(rid, nullptr);
    EXPECT_EQ(rid[0], 0xC0);
    EXPECT_EQ(rid[1], 0x00);
    EXPECT_EQ(rid[2], 0x02);
    EXPECT_EQ(rid[3], 0x01);
    EXPECT_EQ(bgpkt_open_opt_param_count(msg), 0u);
    EXPECT_EQ(bgpkt_open_capability_count(msg), 0u);
    EXPECT_EQ(bgpkt_open_effective_as(msg), 65001u);
    uint32_t as4 = 0;
    EXPECT_EQ(bgpkt_open_as4(msg, &as4), 0);
    bgpkt_msg_free(msg);
}

TEST(Open, Capabilities) {
    bgpkt_msg *msg = DecodeOk(kOpenCaps, sizeof(kOpenCaps));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_my_as(msg), 65001);
    EXPECT_EQ(bgpkt_open_hold_time(msg), 180);
    EXPECT_EQ(bgpkt_open_opt_param_count(msg), 1u);
    const bgpkt_opt_param *param = bgpkt_open_opt_param_at(msg, 0);
    ASSERT_NE(param, nullptr);
    EXPECT_EQ(param->type, 2);
    EXPECT_EQ(param->len, 18u);
    EXPECT_EQ(bgpkt_open_opt_param_at(msg, 1), nullptr);
    EXPECT_EQ(bgpkt_open_capability_count(msg), 4u);
    const bgpkt_capability *cap0 = bgpkt_open_capability_at(msg, 0);
    ASSERT_NE(cap0, nullptr);
    EXPECT_EQ(cap0->code, 1);
    EXPECT_EQ(cap0->len, 4u);
    EXPECT_EQ(cap0->value[0], 0x00);
    EXPECT_EQ(cap0->value[1], 0x01);
    EXPECT_EQ(cap0->value[2], 0x00);
    EXPECT_EQ(cap0->value[3], 0x01);
    const bgpkt_capability *cap1 = bgpkt_open_capability_at(msg, 1);
    ASSERT_NE(cap1, nullptr);
    EXPECT_EQ(cap1->code, 2);
    EXPECT_EQ(cap1->len, 0u);
    const bgpkt_capability *cap2 = bgpkt_open_capability_at(msg, 2);
    ASSERT_NE(cap2, nullptr);
    EXPECT_EQ(cap2->code, 65);
    EXPECT_EQ(cap2->len, 4u);
    const bgpkt_capability *cap3 = bgpkt_open_capability_at(msg, 3);
    ASSERT_NE(cap3, nullptr);
    EXPECT_EQ(cap3->code, 200);
    EXPECT_EQ(cap3->len, 2u);
    EXPECT_EQ(cap3->value[0], 0xAA);
    EXPECT_EQ(cap3->value[1], 0xBB);
    EXPECT_EQ(bgpkt_open_capability_at(msg, 4), nullptr);
    EXPECT_EQ(bgpkt_open_has_capability(msg, 1), 1);
    EXPECT_EQ(bgpkt_open_has_capability(msg, 65), 1);
    EXPECT_EQ(bgpkt_open_has_capability(msg, 200), 1);
    EXPECT_EQ(bgpkt_open_has_capability(msg, 3), 0);
    size_t len = 99;
    const uint8_t *v = bgpkt_open_capability_value(msg, 65, &len);
    ASSERT_NE(v, nullptr);
    EXPECT_EQ(len, 4u);
    EXPECT_EQ(v[0], 0x00);
    EXPECT_EQ(v[1], 0x00);
    EXPECT_EQ(v[2], 0xFD);
    EXPECT_EQ(v[3], 0xE9);
    EXPECT_EQ(bgpkt_open_capability_value(msg, 3, &len), nullptr);
    EXPECT_EQ(len, 0u);
    uint32_t as4 = 0;
    EXPECT_EQ(bgpkt_open_as4(msg, &as4), 1);
    EXPECT_EQ(as4, 65001u);
    EXPECT_EQ(bgpkt_open_effective_as(msg), 65001u);
    bgpkt_msg_free(msg);
}

TEST(Open, EffectiveAsUsesCapability) {
    /* my_as is AS_TRANS (23456); the true AS is 131072 in cap 65. */
    std::vector<uint8_t> v(kOpenCaps, kOpenCaps + sizeof(kOpenCaps));
    v[20] = 0x5B;
    v[21] = 0xA0; /* my_as = 23456 */
    /* Capability 65 value bytes are at indices 41..44. */
    v[41] = 0x00;
    v[42] = 0x02;
    v[43] = 0x00;
    v[44] = 0x00;
    bgpkt_msg *msg = DecodeOk(v.data(), v.size());
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_my_as(msg), 23456);
    uint32_t as4 = 0;
    EXPECT_EQ(bgpkt_open_as4(msg, &as4), 1);
    EXPECT_EQ(as4, 131072u);
    EXPECT_EQ(bgpkt_open_effective_as(msg), 131072u);
    bgpkt_msg_free(msg);
}

TEST(Open, NonCapabilityParam) {
    bgpkt_msg *msg = DecodeOk(kOpenParam, sizeof(kOpenParam));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_opt_param_count(msg), 1u);
    const bgpkt_opt_param *param = bgpkt_open_opt_param_at(msg, 0);
    ASSERT_NE(param, nullptr);
    EXPECT_EQ(param->type, 1);
    EXPECT_EQ(param->len, 3u);
    EXPECT_EQ(param->value[0], 0x01);
    EXPECT_EQ(param->value[2], 0x03);
    EXPECT_EQ(bgpkt_open_capability_count(msg), 0u);
    bgpkt_msg_free(msg);
}

TEST(Open, VersionMustBeFour) {
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v[19] = 3;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_VERSION, 19);
    v[19] = 5;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_VERSION, 19);
}

TEST(Open, HoldTime) {
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v[22] = 0x00;
    v[23] = 0x01;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_HOLD_TIME, 22);
    v[23] = 0x02;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_HOLD_TIME, 22);
    /* 0 and 3 are legal. */
    v[23] = 0x00;
    bgpkt_msg *msg = DecodeOk(v.data(), v.size());
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_hold_time(msg), 0);
    bgpkt_msg_free(msg);
    v[23] = 0x03;
    msg = DecodeOk(v.data(), v.size());
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_hold_time(msg), 3);
    bgpkt_msg_free(msg);
}

TEST(Open, RouterIdMustBeNonZero) {
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v[24] = 0;
    v[25] = 0;
    v[26] = 0;
    v[27] = 0;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_INVALID, 24);
}

TEST(Open, TruncatedBody) {
    /* Length field adjusted to 28: body is 9 bytes, need 10. */
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v.resize(28);
    v[16] = 0x00;
    v[17] = 0x1C;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_TRUNCATED, 28);
}

TEST(Open, OptParamOverrun) {
    /* opt_param_len says 10, message ends after 4 param bytes. */
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v[28] = 10;
    v.resize(19 + 10 + 4);
    v[16] = 0x00;
    v[17] = static_cast<uint8_t>(v.size());
    v.push_back(0x02);
    v.push_back(0x02);
    v.push_back(0x01);
    v.push_back(0x00);
    v[16] = 0x00;
    v[17] = static_cast<uint8_t>(v.size());
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_TRUNCATED, 29);
}

TEST(Open, TrailingBytesAfterParams) {
    /* opt_param_len 0 but one trailing byte before end of message. */
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v.push_back(0x00);
    v[16] = 0x00;
    v[17] = static_cast<uint8_t>(v.size());
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_LENGTH, 29);
}

TEST(Open, CapabilityTruncatedValue) {
    /* Param type 2, len 5: capability 1 declares len 4 but only 3
     * value bytes follow. */
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v[28] = 7; /* opt_param_len */
    v.push_back(0x02);
    v.push_back(0x05);
    v.push_back(0x01);
    v.push_back(0x04);
    v.push_back(0x00);
    v.push_back(0x01);
    v.push_back(0x00);
    v[16] = 0x00;
    v[17] = static_cast<uint8_t>(v.size());
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_CAPABILITY, 31);
}

TEST(Open, CapabilityHeaderTruncated) {
    /* Param type 2, len 1: a single byte cannot hold a capability. */
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v[28] = 3;
    v.push_back(0x02);
    v.push_back(0x01);
    v.push_back(0x01);
    v[16] = 0x00;
    v[17] = static_cast<uint8_t>(v.size());
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_CAPABILITY, 31);
}

TEST(Open, CapabilityWrongLength) {
    /* Capability 65 with len 3. */
    std::vector<uint8_t> v(kOpen, kOpen + sizeof(kOpen));
    v[28] = 7;
    v.push_back(0x02);
    v.push_back(0x05);
    v.push_back(0x41);
    v.push_back(0x03);
    v.push_back(0x00);
    v.push_back(0x00);
    v.push_back(0x00);
    v[16] = 0x00;
    v[17] = static_cast<uint8_t>(v.size());
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_CAPABILITY, 31);
    /* Capability 1 (MP-BGP) with len 3. */
    std::vector<uint8_t> w(kOpen, kOpen + sizeof(kOpen));
    w[28] = 7;
    w.push_back(0x02);
    w.push_back(0x05);
    w.push_back(0x01);
    w.push_back(0x03);
    w.push_back(0x00);
    w.push_back(0x01);
    w.push_back(0x00);
    w[16] = 0x00;
    w[17] = static_cast<uint8_t>(w.size());
    DecodeFailsAt(w.data(), w.size(), BGPKT_ERR_BAD_CAPABILITY, 31);
    /* Capability 2 (Route Refresh) with len 1. */
    std::vector<uint8_t> x(kOpen, kOpen + sizeof(kOpen));
    x[28] = 5;
    x.push_back(0x02);
    x.push_back(0x03);
    x.push_back(0x02);
    x.push_back(0x01);
    x.push_back(0x00);
    x[16] = 0x00;
    x[17] = static_cast<uint8_t>(x.size());
    DecodeFailsAt(x.data(), x.size(), BGPKT_ERR_BAD_CAPABILITY, 31);
}

TEST(Open, BuilderRoundTrip) {
    bgpkt_msg *msg = nullptr;
    uint8_t router[4];
    memset(router, 0, sizeof(router));
    router[0] = 10;
    router[3] = 1;
    ASSERT_EQ(bgpkt_msg_new_open(nullptr, 65001, 180, router, &msg),
              BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    uint8_t mp[4];
    mp[0] = 0x00;
    mp[1] = 0x01;
    mp[2] = 0x00;
    mp[3] = 0x01;
    EXPECT_EQ(bgpkt_open_add_capability(msg, 1, mp, sizeof(mp)),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_open_add_capability(msg, 2, nullptr, 0), BGPKT_OK);
    EXPECT_EQ(bgpkt_open_add_capability_as4(msg, 65001), BGPKT_OK);
    uint8_t unk[2];
    unk[0] = 0xAA;
    unk[1] = 0xBB;
    EXPECT_EQ(bgpkt_open_add_capability(msg, 200, unk, sizeof(unk)),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_open_capability_count(msg), 4u);
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    ASSERT_NE(wire, nullptr);
    EXPECT_EQ(wire_len, sizeof(kOpenCaps));
    EXPECT_EQ(memcmp(wire, kOpenCaps, wire_len), 0);
    free(wire);
    bgpkt_msg_free(msg);
}

TEST(Open, BuilderValidation) {
    bgpkt_msg *msg = nullptr;
    uint8_t router[4];
    memset(router, 0, sizeof(router));
    router[0] = 192;
    router[2] = 2;
    router[3] = 1;
    EXPECT_EQ(bgpkt_msg_new_open(nullptr, 65001, 1, router, &msg),
              BGPKT_ERR_BAD_HOLD_TIME);
    EXPECT_EQ(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_new_open(nullptr, 65001, 2, router, &msg),
              BGPKT_ERR_BAD_HOLD_TIME);
    uint8_t zero[4];
    memset(zero, 0, sizeof(zero));
    EXPECT_EQ(bgpkt_msg_new_open(nullptr, 65001, 90, zero, &msg),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_msg_new_open(nullptr, 65001, 90, nullptr, &msg),
              BGPKT_ERR_INVALID);
    ASSERT_EQ(bgpkt_msg_new_open(nullptr, 65001, 90, router, &msg),
              BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_add_capability(msg, 65, nullptr, 3),
              BGPKT_ERR_BAD_CAPABILITY);
    EXPECT_EQ(bgpkt_open_add_capability(msg, 1, nullptr, 3),
              BGPKT_ERR_BAD_CAPABILITY);
    EXPECT_EQ(bgpkt_open_add_capability(msg, 2, router, 1),
              BGPKT_ERR_BAD_CAPABILITY);
    EXPECT_EQ(bgpkt_open_capability_count(msg), 0u);
    EXPECT_EQ(bgpkt_open_add_capability(nullptr, 1, nullptr, 0),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

TEST(Open, MultiprotocolCapability) {
    /* kOpenCaps carries MP-BGP for AFI 1, SAFI 1. */
    bgpkt_msg *msg = DecodeOk(kOpenCaps, sizeof(kOpenCaps));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_has_mp(msg, 1, 1), 1);
    EXPECT_EQ(bgpkt_open_has_mp(msg, 2, 1), 0);
    EXPECT_EQ(bgpkt_open_has_mp(msg, 1, 2), 0);
    EXPECT_EQ(bgpkt_open_has_mp(nullptr, 1, 1), 0);
    bgpkt_msg_free(msg);
}

TEST(Open, MultiprotocolCapabilityReservedByteIgnored) {
    /* RFC 4760 section 8: the reserved byte SHOULD be set to 0 and
     * ignored by the receiver. A nonzero reserved byte still decodes,
     * and the capability still matches its AFI/SAFI. */
    std::vector<uint8_t> v(kOpenCaps, kOpenCaps + sizeof(kOpenCaps));
    v[35] = 0xFF; /* reserved byte of the MP capability value */
    bgpkt_msg *msg = DecodeOk(v.data(), v.size());
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_has_mp(msg, 1, 1), 1);
    const bgpkt_capability *cap = bgpkt_open_capability_at(msg, 0);
    ASSERT_NE(cap, nullptr);
    EXPECT_EQ(cap->value[2], 0xFF); /* stored raw, not normalized */
    bgpkt_msg_free(msg);
}

TEST(Open, AddCapabilityMp) {
    bgpkt_msg *msg = nullptr;
    uint8_t router[4];
    memset(router, 0, sizeof(router));
    router[0] = 10;
    router[3] = 1;
    ASSERT_EQ(bgpkt_msg_new_open(nullptr, 65001, 180, router, &msg),
              BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_add_capability_mp(msg, 1, 1), BGPKT_OK);
    EXPECT_EQ(bgpkt_open_add_capability_mp(msg, 2, 1), BGPKT_OK);
    EXPECT_EQ(bgpkt_open_has_mp(msg, 1, 1), 1);
    EXPECT_EQ(bgpkt_open_has_mp(msg, 2, 1), 1);
    EXPECT_EQ(bgpkt_open_has_mp(msg, 1, 2), 0);
    EXPECT_EQ(bgpkt_open_capability_count(msg), 2u);
    const bgpkt_capability *cap0 = bgpkt_open_capability_at(msg, 0);
    ASSERT_NE(cap0, nullptr);
    EXPECT_EQ(cap0->code, 1);
    EXPECT_EQ(cap0->len, 4u);
    EXPECT_EQ(cap0->value[0], 0x00);
    EXPECT_EQ(cap0->value[1], 0x01);
    EXPECT_EQ(cap0->value[2], 0x00); /* reserved, written as 0 */
    EXPECT_EQ(cap0->value[3], 0x01);
    const bgpkt_capability *cap1 = bgpkt_open_capability_at(msg, 1);
    ASSERT_NE(cap1, nullptr);
    EXPECT_EQ(cap1->value[1], 0x02);
    EXPECT_EQ(cap1->value[3], 0x01);
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    ASSERT_NE(wire, nullptr);
    bgpkt_msg *back = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    ASSERT_EQ(bgpkt_decode(wire, wire_len, nullptr, &back, &err),
              BGPKT_OK)
        << err.message << " at " << err.offset;
    EXPECT_EQ(bgpkt_open_has_mp(back, 1, 1), 1);
    EXPECT_EQ(bgpkt_open_has_mp(back, 2, 1), 1);
    free(wire);
    bgpkt_msg_free(back);
    bgpkt_msg_free(msg);
}

TEST(Open, AddCapabilityMpOnNonOpenIsInvalid) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_open_add_capability_mp(msg, 1, 1),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_open_add_capability_as4(msg, 65001),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}
