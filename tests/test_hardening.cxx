/* bgpkt v0.4.0 hardening tests: adversarial builder/decoder
 * asymmetries and allocator-failure atomicity. Each test pins a
 * bug found by the exploit sweep: the hostile input, the expected
 * rejection, and (for the allocator tests) the message left
 * unchanged after a failed setter. */
#include <array>
#include <cstdint>
#include <cstdlib>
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

std::vector<uint8_t> EncodeOk(bgpkt_msg *msg) {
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

bgpkt_msg *NewUpdate() {
    bgpkt_msg *msg = nullptr;
    EXPECT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    return msg;
}

/* One AS_PATH segment with count ASNs starting at 65001. The
 * caller owns the returned asns storage. */
struct AsSegment {
    std::vector<uint32_t> asns;
    bgpkt_as_path_segment seg;
};

AsSegment MakeSegment(size_t count) {
    AsSegment s;
    s.asns.resize(count);
    for (size_t i = 0; i < count; i++) {
        s.asns[i] = 65001 + static_cast<uint32_t>(i);
    }
    memset(&s.seg, 0, sizeof(s.seg));
    s.seg.type = BGPKT_AS_SEQUENCE;
    s.seg.asns = s.asns.data();
    s.seg.count = count;
    return s;
}

}  // namespace

/* BUG A: bgpkt_update_set_as_path accepted a segment count above
 * 255, but the wire stores the count in one byte. A 256-count
 * segment was truncated to 44 on encode while the value bytes
 * still carried all 256 ASNs, producing a malformed attribute the
 * library's own decoder rejects. */
TEST(Hardening, AsPathSegmentCountOver255) {
    bgpkt_msg *msg = NewUpdate();
    ASSERT_NE(msg, nullptr);
    AsSegment seg256 = MakeSegment(256);
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg256.seg, 1, 0),
              BGPKT_ERR_BAD_AS_PATH);
    AsSegment seg300 = MakeSegment(300);
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg300.seg, 1, 0),
              BGPKT_ERR_BAD_AS_PATH);
    /* A later segment over the cap is rejected too, and the
     * message is left without an AS_PATH. */
    AsSegment seg2 = MakeSegment(2);
    bgpkt_as_path_segment segs[2];
    segs[0] = seg2.seg;
    segs[1] = seg256.seg;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, segs, 2, 0),
              BGPKT_ERR_BAD_AS_PATH);
    EXPECT_EQ(bgpkt_update_as_path(msg), nullptr);
    EXPECT_EQ(bgpkt_update_attr_count(msg), 0u);
    bgpkt_msg_free(msg);
}


/* BUG B: bgpkt_update_add_attribute_raw accepted an unknown
 * attribute type without the Optional bit, but the decoder
 * rejects exactly that ("unknown well-known attribute"). The
 * builder could construct a message its own decoder refuses. */
TEST(Hardening, RawAttributeRequiresOptionalBit) {
    bgpkt_msg *msg = NewUpdate();
    ASSERT_NE(msg, nullptr);
    const std::array<uint8_t, 4> value = {1, 2, 3, 4};
    /* Unknown type 200 with no Optional bit: the decoder rejects
     * this, so the builder must too. */
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x00, 200,
                                            value.data(), value.size()),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x40, 200,
                                            value.data(), value.size()),
              BGPKT_ERR_BAD_ATTRIBUTE);
    /* The extended-length bit is not the Optional bit. */
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x10, 200,
                                            value.data(), value.size()),
              BGPKT_ERR_BAD_ATTRIBUTE);
    /* With the Optional bit the attribute is accepted, encodes,
     * and decodes back. */
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x80, 200,
                                            value.data(), value.size()),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_attr_count(msg), 1u);
    const bgpkt_attr *attr = bgpkt_update_find_attr(msg, 200);
    ASSERT_NE(attr, nullptr);
    EXPECT_EQ(attr->flags, 0x80);
    EXPECT_EQ(attr->value_len, 4u);
    EXPECT_EQ(memcmp(attr->value, value.data(), 4), 0);
    bgpkt_msg_free(msg);
}

TEST(Hardening, RawAttributeOptionalBitVariants) {
    bgpkt_msg *msg = NewUpdate();
    ASSERT_NE(msg, nullptr);
    const std::array<uint8_t, 4> value = {1, 2, 3, 4};
    /* Optional+transitive is fine. */
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0xC0, 200,
                                            value.data(), value.size()),
              BGPKT_OK);
    /* A typed type stays rejected through the raw setter. */
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x40, 1,
                                            value.data(), value.size()),
              BGPKT_ERR_BAD_ATTRIBUTE);
    /* Unused flag bits stay rejected. */
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x81, 201,
                                            value.data(), value.size()),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Hardening, AsPathSegmentCount255RoundTrips) {
    bgpkt_msg *msg = NewUpdate();
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_set_origin(msg, 0), BGPKT_OK);
    AsSegment seg255 = MakeSegment(255);
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg255.seg, 1, 0),
              BGPKT_OK);
    uint8_t nh[4] = {192, 0, 2, 1};
    EXPECT_EQ(bgpkt_update_set_next_hop(msg, nh), BGPKT_OK);
    bgpkt_prefix nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.addr[0] = 203;
    nlri.addr[1] = 0;
    nlri.addr[2] = 113;
    nlri.addr[3] = 0;
    nlri.len = 24;
    EXPECT_EQ(bgpkt_update_add_nlri(msg, &nlri), BGPKT_OK);
    std::vector<uint8_t> wire = EncodeOk(msg);
    ASSERT_FALSE(wire.empty());
    bgpkt_msg_free(msg);
    bgpkt_msg *back = DecodeOk(wire.data(), wire.size());
    ASSERT_NE(back, nullptr);
    const bgpkt_as_path *path = bgpkt_update_as_path(back);
    ASSERT_NE(path, nullptr);
    ASSERT_EQ(path->count, 1u);
    EXPECT_EQ(path->segments[0].count, 255u);
    EXPECT_EQ(path->segments[0].asns[0], 65001u);
    EXPECT_EQ(path->segments[0].asns[254], 65255u);
    bgpkt_msg_free(back);
}

/* BUG C (the >65,535 wart): encode silently truncated attribute
 * values longer than 65,535 bytes -- it wrote (uint16_t)len for
 * an extended-length attribute and (uint8_t)len otherwise, so a
 * 256-byte attribute without the extended bit encoded with a
 * corrupt length byte and "succeeded". Encode must reject a
 * length the wire cannot represent instead. */
TEST(Hardening, EncodeRejectsUnrepresentableAttrLength) {
    /* 255 bytes without the extended bit: representable, encodes. */
    {
        bgpkt_msg *msg = NewUpdate();
        ASSERT_NE(msg, nullptr);
        std::vector<uint8_t> value(255, 0xAB);
        ASSERT_EQ(bgpkt_update_add_attribute_raw(msg, 0x80, 200,
                                                 value.data(),
                                                 value.size()),
                  BGPKT_OK);
        uint8_t *wire = nullptr;
        size_t wire_len = 0;
        EXPECT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len),
                  BGPKT_OK);
        ASSERT_NE(wire, nullptr);
        bgpkt_msg *back = DecodeOk(wire, wire_len);
        ASSERT_NE(back, nullptr);
        const bgpkt_attr *attr = bgpkt_update_find_attr(back, 200);
        ASSERT_NE(attr, nullptr);
        EXPECT_EQ(attr->value_len, 255u);
        free(wire);
        bgpkt_msg_free(back);
        bgpkt_msg_free(msg);
    }
    /* 256 bytes without the extended bit: the one-octet length
     * cannot hold it. */
    {
        bgpkt_msg *msg = NewUpdate();
        ASSERT_NE(msg, nullptr);
        std::vector<uint8_t> value(256, 0xAB);
        ASSERT_EQ(bgpkt_update_add_attribute_raw(msg, 0x80, 200,
                                                 value.data(),
                                                 value.size()),
                  BGPKT_OK);
        uint8_t *wire = nullptr;
        size_t wire_len = 0;
        EXPECT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        EXPECT_EQ(wire, nullptr);
        bgpkt_msg_free(msg);
    }
    /* 65,535 bytes with the extended bit: representable, so the
     * length check passes and the total-message cap is what
     * rejects it. */
    {
        bgpkt_msg *msg = NewUpdate();
        ASSERT_NE(msg, nullptr);
        std::vector<uint8_t> value(65535, 0xAB);
        ASSERT_EQ(bgpkt_update_add_attribute_raw(msg, 0x90, 200,
                                                 value.data(),
                                                 value.size()),
                  BGPKT_OK);
        uint8_t *wire = nullptr;
        size_t wire_len = 0;
        EXPECT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len),
                  BGPKT_ERR_BAD_LENGTH);
        EXPECT_EQ(wire, nullptr);
        bgpkt_msg_free(msg);
    }
    /* 65,536 bytes with the extended bit: the two-octet length
     * cannot hold it. */
    {
        bgpkt_msg *msg = NewUpdate();
        ASSERT_NE(msg, nullptr);
        std::vector<uint8_t> value(65536, 0xAB);
        ASSERT_EQ(bgpkt_update_add_attribute_raw(msg, 0x90, 200,
                                                 value.data(),
                                                 value.size()),
                  BGPKT_OK);
        uint8_t *wire = nullptr;
        size_t wire_len = 0;
        EXPECT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        EXPECT_EQ(wire, nullptr);
        bgpkt_msg_free(msg);
    }
}
