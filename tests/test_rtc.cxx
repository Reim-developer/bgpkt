/* bgpkt RT-Constrain tests (AFI 1, SAFI 132, RFC 4684): decode,
 * accessors, encode round-trip, builders, and the hostile-input
 * rejections. The NLRI is a 0-96 bit prefix over origin AS
 * (4 octets) + route target (8 octets). */
#include <array>
#include <cstring>
#include <vector>

#include <gtest/gtest.h>

#include "bgpkt.h"
#include "vectors.h"

namespace {

void DecodeFailsAt(const std::vector<uint8_t> &bytes, bgpkt_error code,
                   size_t offset) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(bytes.data(), bytes.size(), nullptr, &msg,
                           &err),
              code);
    EXPECT_EQ(err.code, code);
    EXPECT_EQ(err.offset, offset) << "error message: " << err.message;
    EXPECT_EQ(msg, nullptr);
}

bgpkt_msg *DecodeOkVec(const std::vector<uint8_t> &bytes) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(bytes.data(), bytes.size(), nullptr, &msg,
                           &err),
              BGPKT_OK)
        << "decode failed: " << err.message << " at " << err.offset;
    EXPECT_NE(msg, nullptr);
    return msg;
}

std::vector<uint8_t> Encode(const bgpkt_msg *msg) {
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    EXPECT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    std::vector<uint8_t> out;
    if (wire != nullptr) {
        out.assign(wire, wire + wire_len);
        free(wire);
    }
    return out;
}

std::vector<uint8_t> Attr(uint8_t flags, uint8_t type,
                          const std::vector<uint8_t> &value) {
    std::vector<uint8_t> out;
    out.push_back(flags);
    out.push_back(type);
    out.push_back((uint8_t)value.size());
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

std::vector<uint8_t> Origin() { return Attr(0x40, 1, {0x00}); }

std::vector<uint8_t> AsPath() {
    return Attr(0x40, 2, {0x02, 0x02, 0xFD, 0xE9, 0xFD, 0xEA});
}

std::vector<uint8_t> Concat2(const std::vector<uint8_t> &a,
                             const std::vector<uint8_t> &b) {
    std::vector<uint8_t> out = a;
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

std::vector<uint8_t> Concat3(const std::vector<uint8_t> &a,
                             const std::vector<uint8_t> &b,
                             const std::vector<uint8_t> &c) {
    return Concat2(Concat2(a, b), c);
}

std::vector<uint8_t> MpReachValue(uint16_t afi, uint8_t safi,
                                  const std::vector<uint8_t> &nh,
                                  const std::vector<uint8_t> &nlri) {
    std::vector<uint8_t> v;
    v.push_back((uint8_t)(afi >> 8));
    v.push_back((uint8_t)(afi & 0xFF));
    v.push_back(safi);
    v.push_back((uint8_t)nh.size());
    v.insert(v.end(), nh.begin(), nh.end());
    v.push_back(0);
    v.insert(v.end(), nlri.begin(), nlri.end());
    return v;
}

std::vector<uint8_t> MpUnreachValue(uint16_t afi, uint8_t safi,
                                    const std::vector<uint8_t> &nlri) {
    std::vector<uint8_t> v;
    v.push_back((uint8_t)(afi >> 8));
    v.push_back((uint8_t)(afi & 0xFF));
    v.push_back(safi);
    v.insert(v.end(), nlri.begin(), nlri.end());
    return v;
}

std::vector<uint8_t> MakeUpdate(const std::vector<uint8_t> &attrs) {
    std::vector<uint8_t> out;
    out.insert(out.end(), 16, 0xFF);
    uint16_t total = (uint16_t)(19 + 2 + 2 + attrs.size());
    out.push_back((uint8_t)(total >> 8));
    out.push_back((uint8_t)(total & 0xFF));
    out.push_back(0x02);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back((uint8_t)(attrs.size() >> 8));
    out.push_back((uint8_t)(attrs.size() & 0xFF));
    out.insert(out.end(), attrs.begin(), attrs.end());
    return out;
}

bgpkt_msg *NewUpdateWithOriginAsPath() {
    bgpkt_msg *msg = nullptr;
    bgpkt_as_path_segment seg;
    uint32_t asns[2] = {65001, 65002};
    seg.type = BGPKT_AS_SEQUENCE;
    seg.count = 2;
    seg.asns = asns;
    if (bgpkt_msg_new_update(nullptr, &msg) != BGPKT_OK) {
        return nullptr;
    }
    if (bgpkt_update_set_origin(msg, 0) != BGPKT_OK) {
        bgpkt_msg_free(msg);
        return nullptr;
    }
    if (bgpkt_update_set_as_path(msg, &seg, 1, 0) != BGPKT_OK) {
        bgpkt_msg_free(msg);
        return nullptr;
    }
    return msg;
}

/* One RT-Constrain NLRI entry: length byte + value bytes. The
 * value is origin AS (4 bytes) + route-target bytes. */
std::vector<uint8_t> RtcNlri(uint8_t len,
                             const std::vector<uint8_t> &value) {
    std::vector<uint8_t> out;
    out.push_back(len);
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

/* Route target 65001:100, type 0x00: 00 02 FD E9 00 00 00 64. */
const std::array<uint8_t, 8> kRt = {0x00, 0x02, 0xFD, 0xE9,
                                    0x00, 0x00, 0x00, 0x64};

std::vector<uint8_t> RtcReachUpdate(
    const std::vector<uint8_t> &nh,
    const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 14,
                                   MpReachValue(1, 132, nh, nlri))));
}

std::vector<uint8_t> RtcUnreachUpdate(
    const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 15,
                                   MpUnreachValue(1, 132, nlri))));
}

std::vector<uint8_t> RtcFullValue() {
    std::vector<uint8_t> v = {0x00, 0x00, 0xFD, 0xE9};
    v.insert(v.end(), kRt.begin(), kRt.end());
    return v;
}

const std::array<uint8_t, 4> kNhV4 = {0xC0, 0x00, 0x02, 0x01};

bgpkt_rtc_nlri Rtc(uint32_t origin_as,
                   const std::array<uint8_t, 8> &rt, uint8_t len) {
    bgpkt_rtc_nlri e;
    e.origin_as = origin_as;
    memcpy(e.route_target, rt.data(), 8);
    e.prefix_len = len;
    return e;
}

TEST(Rtc, ReachDecodes) {
    /* Origin AS 65001, RT 65001:100, /96. */
    std::vector<uint8_t> nlri = RtcNlri(96, RtcFullValue());
    std::vector<uint8_t> wire = RtcReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 132);
    ASSERT_EQ(reach->next_hop_len, 4u);
    EXPECT_EQ(reach->next_hop[0], 0xC0);
    ASSERT_EQ(reach->rtc_count, 1u);
    ASSERT_NE(reach->rtc, nullptr);
    EXPECT_EQ(reach->rtc[0].origin_as, 65001u);
    EXPECT_EQ(reach->rtc[0].prefix_len, 96);
    EXPECT_EQ(memcmp(reach->rtc[0].route_target, kRt.data(), 8), 0);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Rtc, ReachDefaultDecodes) {
    /* The zero-length default membership: a single 0x00 byte. */
    std::vector<uint8_t> nlri = {0x00};
    std::vector<uint8_t> wire = RtcReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->rtc_count, 1u);
    EXPECT_EQ(reach->rtc[0].origin_as, 0u);
    EXPECT_EQ(reach->rtc[0].prefix_len, 0);
    uint8_t zero[8] = {0};
    EXPECT_EQ(memcmp(reach->rtc[0].route_target, zero, 8), 0);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Rtc, ReachPartialDecodes) {
    /* /48: origin AS + the first 2 route-target bytes. The rest
     * of the route target is zero in the view. */
    std::vector<uint8_t> value = {0x00, 0x00, 0xFD, 0xE9, 0x00, 0x02};
    std::vector<uint8_t> nlri = RtcNlri(48, value);
    std::vector<uint8_t> wire = RtcReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->rtc_count, 1u);
    EXPECT_EQ(reach->rtc[0].origin_as, 65001u);
    EXPECT_EQ(reach->rtc[0].prefix_len, 48);
    EXPECT_EQ(reach->rtc[0].route_target[0], 0x00);
    EXPECT_EQ(reach->rtc[0].route_target[1], 0x02);
    EXPECT_EQ(reach->rtc[0].route_target[2], 0x00);
    EXPECT_EQ(reach->rtc[0].route_target[7], 0x00);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Rtc, ReachMultiDecodes) {
    std::vector<uint8_t> nlri = Concat2(
        std::vector<uint8_t>{0x00}, RtcNlri(96, RtcFullValue()));
    std::vector<uint8_t> wire = RtcReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->rtc_count, 2u);
    EXPECT_EQ(reach->rtc[0].prefix_len, 0);
    EXPECT_EQ(reach->rtc[1].prefix_len, 96);
    EXPECT_EQ(reach->rtc[1].origin_as, 65001u);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Rtc, UnreachDecodes) {
    std::vector<uint8_t> nlri = RtcNlri(96, RtcFullValue());
    std::vector<uint8_t> wire = RtcUnreachUpdate(nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 1);
    EXPECT_EQ(unreach->safi, 132);
    ASSERT_EQ(unreach->rtc_count, 1u);
    EXPECT_EQ(unreach->rtc[0].origin_as, 65001u);
    EXPECT_EQ(unreach->rtc[0].prefix_len, 96);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Rtc, ReachLen31Rejected) {
    /* Lengths 1-31 cannot cover the origin-AS field. */
    std::vector<uint8_t> nlri = RtcNlri(
        31, {0x00, 0x00, 0xFD, 0xE9});
    std::vector<uint8_t> wire = RtcReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Rtc, ReachLen97Rejected) {
    std::vector<uint8_t> nlri = RtcNlri(
        97, {0x00, 0x00, 0xFD, 0xE9, 0x00, 0x02, 0xFD, 0xE9, 0x00,
             0x00, 0x00, 0x64, 0x00});
    std::vector<uint8_t> wire = RtcReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Rtc, ReachTruncatedRejected) {
    /* /96 claims 12 value bytes, only 8 follow. */
    std::vector<uint8_t> nlri = RtcNlri(
        96, {0x00, 0x00, 0xFD, 0xE9, 0x00, 0x02, 0xFD, 0xE9});
    std::vector<uint8_t> wire = RtcReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_TRUNCATED, 48);
}

TEST(Rtc, ReachTrailingBitsRejected) {
    /* /33: the 5th value byte holds bit 33 in its top bit; the
     * low 7 bits must be zero. 0x81 sets bit 40 as well. */
    std::vector<uint8_t> value = {0x00, 0x00, 0xFD, 0xE9, 0x81};
    std::vector<uint8_t> nlri = RtcNlri(33, value);
    std::vector<uint8_t> wire = RtcReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Rtc, ReachWrongNextHopLen) {
    std::vector<uint8_t> nlri = RtcNlri(96, RtcFullValue());
    std::vector<uint8_t> nh(8, 0x01);
    std::vector<uint8_t> wire = RtcReachUpdate(nh, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Rtc, ReachZeroNextHop) {
    std::vector<uint8_t> nlri = RtcNlri(96, RtcFullValue());
    std::vector<uint8_t> nh(4, 0x00);
    std::vector<uint8_t> wire = RtcReachUpdate(nh, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 43);
}

TEST(Rtc, ReachMissingOrigin) {
    /* MP_REACH with NLRI but no ORIGIN. The attribute block ends
     * at offset 57 (9-byte AS_PATH + 25-byte MP_REACH after the
     * 23-byte header). */
    std::vector<uint8_t> attrs = Concat2(
        AsPath(),
        Attr(0x80, 14,
             MpReachValue(1, 132, {kNhV4.begin(), kNhV4.end()},
                          RtcNlri(96, RtcFullValue()))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 57);
}

/* --- Builders --- */

TEST(Rtc, SetReachRtc) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_rtc_nlri entries[1] = {Rtc(65001, kRt, 96)};
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_rtc(msg, nh, entries, 1),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->rtc_count, 1u);
    EXPECT_EQ(reach->rtc[0].origin_as, 65001u);
    EXPECT_EQ(reach->rtc[0].prefix_len, 96);
    EXPECT_EQ(memcmp(reach->rtc[0].route_target, kRt.data(), 8), 0);
    EXPECT_EQ(Encode(msg),
              RtcReachUpdate({kNhV4.begin(), kNhV4.end()},
                             RtcNlri(96, RtcFullValue())));
    bgpkt_msg_free(msg);
}

TEST(Rtc, SetReachRtcDefault) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_rtc_nlri entries[1] = {Rtc(0, {0, 0, 0, 0, 0, 0, 0, 0}, 0)};
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_rtc(msg, nh, entries, 1),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->rtc_count, 1u);
    EXPECT_EQ(reach->rtc[0].prefix_len, 0);
    EXPECT_EQ(Encode(msg), RtcReachUpdate({kNhV4.begin(), kNhV4.end()},
                                          std::vector<uint8_t>{0x00}));
    bgpkt_msg_free(msg);
}

TEST(Rtc, SetUnreachRtc) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_rtc_nlri entries[1] = {Rtc(65001, kRt, 96)};
    ASSERT_EQ(bgpkt_update_set_mp_unreach_rtc(msg, entries, 1),
              BGPKT_OK);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    ASSERT_EQ(unreach->rtc_count, 1u);
    EXPECT_EQ(unreach->rtc[0].origin_as, 65001u);
    EXPECT_EQ(Encode(msg), RtcUnreachUpdate(RtcNlri(96, RtcFullValue())));
    bgpkt_msg_free(msg);
}

TEST(Rtc, SetReachDuplicate) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_rtc_nlri entries[1] = {Rtc(65001, kRt, 96)};
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_rtc(msg, nh, entries, 1),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_mp_reach_rtc(msg, nh, entries, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Rtc, SetReachLen31) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_rtc_nlri entries[1] = {Rtc(65001, kRt, 31)};
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_rtc(msg, nh, entries, 1),
              BGPKT_ERR_BAD_PREFIX);
    bgpkt_msg_free(msg);
}

TEST(Rtc, SetReachTrailingBits) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    /* /33 with bit 40 set in the route target's first byte. */
    std::array<uint8_t, 8> rt = {0x81, 0, 0, 0, 0, 0, 0, 0};
    bgpkt_rtc_nlri entries[1] = {Rtc(65001, rt, 33)};
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_rtc(msg, nh, entries, 1),
              BGPKT_ERR_BAD_PREFIX);
    bgpkt_msg_free(msg);
}

TEST(Rtc, SetReachDefaultNonZero) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_rtc_nlri entries[1] = {Rtc(65001, kRt, 0)};
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_rtc(msg, nh, entries, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Rtc, SetReachRawRejectsRtc) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nlri[3] = {0x01, 0x02, 0x03};
    const uint8_t nh[4] = {0x0A, 0x00, 0x00, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 132, nh, 4, nlri,
                                            3),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 1, 132, nlri, 3),
              BGPKT_ERR_INVALID);
    /* (2, 132) is not typed — RT-Constrain is AFI 1 only
     * (RFC 4684 section 7) — so the raw setters still accept it. */
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 2, 132, nh, 4, nlri,
                                            3),
              BGPKT_OK);
    bgpkt_msg_free(msg);
}

}  // namespace
