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

/* BUG F: a raw MP_REACH next hop longer than 48 bytes was
 * rejected. The next hop lives in a 48-byte inline buffer, and
 * set_mp_header refused anything larger -- but the wire allows
 * any NH-Len 0..255 for an untyped family, and the library
 * promises to carry other AFI/SAFI as validated raw bytes,
 * never dropped. A 100-byte next hop for AFI 99 / SAFI 99 is
 * valid wire data. */
namespace {

/* Build an UPDATE carrying ORIGIN + AS_PATH + MP_REACH for an
 * untyped family, with a next hop of nh_len bytes (1, 2, 3, ...).
 * The NLRI is three raw bytes. */
std::vector<uint8_t> BuildRawMpReachWire(uint16_t afi, uint8_t safi,
                                         size_t nh_len) {
    std::vector<uint8_t> nh(nh_len);
    for (size_t i = 0; i < nh_len; i++) {
        nh[i] = static_cast<uint8_t>(1 + (i % 250));
    }
    std::vector<uint8_t> mp_value;
    mp_value.push_back(static_cast<uint8_t>(afi >> 8));
    mp_value.push_back(static_cast<uint8_t>(afi & 0xFF));
    mp_value.push_back(safi);
    mp_value.push_back(static_cast<uint8_t>(nh_len));
    mp_value.insert(mp_value.end(), nh.begin(), nh.end());
    mp_value.push_back(0); /* reserved */
    mp_value.push_back(1);
    mp_value.push_back(2);
    mp_value.push_back(3); /* raw NLRI */
    std::vector<uint8_t> attrs = {0x40, 0x01, 0x01, 0x00,
                                  0x40, 0x02, 0x06, 0x02, 0x02,
                                  0xfd, 0xe9, 0xfd, 0xea};
    if (mp_value.size() > 255) {
        attrs.push_back(0x90);
        attrs.push_back(0x0e);
        attrs.push_back(static_cast<uint8_t>(mp_value.size() >> 8));
        attrs.push_back(static_cast<uint8_t>(mp_value.size() & 0xFF));
    } else {
        attrs.push_back(0x80);
        attrs.push_back(0x0e);
        attrs.push_back(static_cast<uint8_t>(mp_value.size()));
    }
    attrs.insert(attrs.end(), mp_value.begin(), mp_value.end());
    std::vector<uint8_t> wire(16, 0xFF);
    size_t total = 19 + 2 + 2 + attrs.size();
    wire.push_back(static_cast<uint8_t>(total >> 8));
    wire.push_back(static_cast<uint8_t>(total & 0xFF));
    wire.push_back(2); /* UPDATE */
    wire.push_back(0);
    wire.push_back(0); /* withdrawn length */
    wire.push_back(static_cast<uint8_t>(attrs.size() >> 8));
    wire.push_back(static_cast<uint8_t>(attrs.size() & 0xFF));
    wire.insert(wire.end(), attrs.begin(), attrs.end());
    return wire;
}

void ExpectRawMpReach(const std::vector<uint8_t> &wire, size_t nh_len) {
    bgpkt_msg *msg = DecodeOk(wire.data(), wire.size());
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 99u);
    EXPECT_EQ(reach->safi, 99u);
    EXPECT_EQ(reach->next_hop_len, nh_len);
    ASSERT_NE(reach->next_hop, nullptr);
    for (size_t i = 0; i < nh_len; i++) {
        EXPECT_EQ(reach->next_hop[i],
                  static_cast<uint8_t>(1 + (i % 250)));
    }
    EXPECT_EQ(reach->raw_len, 3u);
    ASSERT_NE(reach->raw, nullptr);
    EXPECT_EQ(reach->raw[0], 1u);
    EXPECT_EQ(reach->raw[1], 2u);
    EXPECT_EQ(reach->raw[2], 3u);
    std::vector<uint8_t> back = EncodeOk(msg);
    EXPECT_EQ(back, wire);
    bgpkt_msg_free(msg);
}

}  // namespace

TEST(Hardening, RawMpNextHopLongDecodes) {
    ExpectRawMpReach(BuildRawMpReachWire(99, 99, 100), 100);
}

TEST(Hardening, RawMpNextHop48Decodes) {
    ExpectRawMpReach(BuildRawMpReachWire(99, 99, 48), 48);
}

TEST(Hardening, RawMpNextHopSetterLong) {
    const std::array<uint8_t, 3> nlri = {1, 2, 3};
    const size_t ok_lens[] = {33, 48, 100, 255};
    for (size_t nh_len : ok_lens) {
        std::vector<uint8_t> nh(nh_len);
        for (size_t i = 0; i < nh_len; i++) {
            nh[i] = static_cast<uint8_t>(1 + (i % 250));
        }
        bgpkt_msg *msg = NewUpdate();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_origin(msg, 0), BGPKT_OK);
        AsSegment seg = MakeSegment(1);
        EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg.seg, 1, 0),
                  BGPKT_OK);
        EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 99, 99, nh.data(),
                                                nh_len, nlri.data(),
                                                nlri.size()),
                  BGPKT_OK)
            << "nh_len=" << nh_len;
        std::vector<uint8_t> wire = EncodeOk(msg);
        ASSERT_FALSE(wire.empty());
        bgpkt_msg_free(msg);
        bgpkt_msg *back = DecodeOk(wire.data(), wire.size());
        ASSERT_NE(back, nullptr);
        const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(back);
        ASSERT_NE(reach, nullptr);
        EXPECT_EQ(reach->next_hop_len, nh_len);
        ASSERT_NE(reach->next_hop, nullptr);
        EXPECT_EQ(memcmp(reach->next_hop, nh.data(), nh_len), 0);
        bgpkt_msg_free(back);
    }
    /* The wire NH-Len field is one octet: 256 cannot be
     * represented. */
    {
        std::vector<uint8_t> nh(256, 7);
        bgpkt_msg *msg = NewUpdate();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 99, 99, nh.data(),
                                                nh.size(), nlri.data(),
                                                nlri.size()),
                  BGPKT_ERR_INVALID);
        EXPECT_EQ(bgpkt_update_mp_reach(msg), nullptr);
        bgpkt_msg_free(msg);
    }
}

/* A failing allocator: fails the Nth allocation attempt (alloc
 * or realloc), counting from creation. A failed setter must
 * leave the message unchanged; these tests sweep every
 * allocation point of a setter and check exactly that. */
struct FailState {
    int fail_at; /* -1 = never fail */
    int count;
};

static void *FailAlloc(size_t size, void *ctx) {
    FailState *s = static_cast<FailState *>(ctx);
    if (s->fail_at >= 0 && s->count == s->fail_at) {
        s->count++;
        return nullptr;
    }
    s->count++;
    return malloc(size == 0 ? 1 : size);
}

static void *FailRealloc(void *ptr, size_t size, void *ctx) {
    FailState *s = static_cast<FailState *>(ctx);
    if (s->fail_at >= 0 && s->count == s->fail_at) {
        s->count++;
        return nullptr;
    }
    s->count++;
    return realloc(ptr, size == 0 ? 1 : size);
}

static void FailFree(void *ptr, void *ctx) {
    (void)ctx;
    free(ptr);
}

static bgpkt_allocator FailAllocator(FailState *s) {
    bgpkt_allocator a;
    a.alloc = FailAlloc;
    a.realloc = FailRealloc;
    a.free = FailFree;
    a.ctx = s;
    return a;
}

static bgpkt_msg *NewOpenWithFailAlloc(FailState *s) {
    bgpkt_allocator alloc = FailAllocator(s);
    bgpkt_msg *msg = nullptr;
    const uint8_t router[4] = {10, 0, 0, 1};
    EXPECT_EQ(bgpkt_msg_new_open(&alloc, 65001, 180, router, &msg),
              BGPKT_OK);
    return msg;
}

/* BUG D: bgpkt_open_add_capability left state behind on failure.
 * It creates an empty type-2 parameter, then appends the
 * capability bytes to it, then records the cap in the caps list
 * -- and any of those three allocations can fail. On failure the
 * empty parameter stayed (and, for a late failure, the parameter
 * bytes stayed without a cap entry), so the message's view and
 * its wire form disagreed. */
TEST(Hardening, OpenCapabilityFailureLeavesNoParam) {
    /* add_capability(200, 3 bytes) allocates four times: the
     * parameter array, the parameter value, the caps array, and
     * the cap value copy. Fail each in turn. */
    const std::array<uint8_t, 3> value = {1, 2, 3};
    for (int k = 0; k < 5; k++) {
        FailState state;
        state.fail_at = -1;
        state.count = 0;
        bgpkt_msg *msg = NewOpenWithFailAlloc(&state);
        ASSERT_NE(msg, nullptr);
        int base = state.count;
        state.fail_at = base + k;
        bgpkt_error rc = bgpkt_open_add_capability(msg, 200,
                                                   value.data(),
                                                   value.size());
        state.fail_at = -1;
        if (rc == BGPKT_ERR_NOSPACE) {
            EXPECT_EQ(bgpkt_open_opt_param_count(msg), 0u)
                << "k=" << k;
            EXPECT_EQ(bgpkt_open_capability_count(msg), 0u)
                << "k=" << k;
            /* The message is still usable: retrying succeeds. */
            EXPECT_EQ(bgpkt_open_add_capability(msg, 200, value.data(),
                                                value.size()),
                      BGPKT_OK);
            EXPECT_EQ(bgpkt_open_opt_param_count(msg), 1u);
            EXPECT_EQ(bgpkt_open_capability_count(msg), 1u);
        } else {
            EXPECT_EQ(rc, BGPKT_OK) << "k=" << k;
            EXPECT_EQ(bgpkt_open_opt_param_count(msg), 1u);
            EXPECT_EQ(bgpkt_open_capability_count(msg), 1u);
        }
        bgpkt_msg_free(msg);
    }
}

TEST(Hardening, OpenCapabilityFailureOnExistingParam) {
    const std::array<uint8_t, 3> first = {1, 2, 3};
    const std::array<uint8_t, 3> second = {4, 5, 6};
    for (int k = 0; k < 4; k++) {
        FailState state;
        state.fail_at = -1;
        state.count = 0;
        bgpkt_msg *msg = NewOpenWithFailAlloc(&state);
        ASSERT_NE(msg, nullptr);
        ASSERT_EQ(bgpkt_open_add_capability(msg, 200, first.data(),
                                            first.size()),
                  BGPKT_OK);
        ASSERT_EQ(bgpkt_open_opt_param_count(msg), 1u);
        ASSERT_EQ(bgpkt_open_capability_count(msg), 1u);
        int base = state.count;
        state.fail_at = base + k;
        bgpkt_error rc = bgpkt_open_add_capability(msg, 201,
                                                   second.data(),
                                                   second.size());
        state.fail_at = -1;
        if (rc == BGPKT_ERR_NOSPACE) {
            EXPECT_EQ(bgpkt_open_opt_param_count(msg), 1u)
                << "k=" << k;
            EXPECT_EQ(bgpkt_open_capability_count(msg), 1u)
                << "k=" << k;
            EXPECT_EQ(bgpkt_open_has_capability(msg, 201), 0);
            /* The parameter bytes are rolled back too: still
             * exactly one capability (5 bytes) in the parameter. */
            const bgpkt_opt_param *param =
                bgpkt_open_opt_param_at(msg, 0);
            ASSERT_NE(param, nullptr);
            EXPECT_EQ(param->len, 5u) << "k=" << k;
        } else {
            EXPECT_EQ(rc, BGPKT_OK) << "k=" << k;
            EXPECT_EQ(bgpkt_open_capability_count(msg), 2u);
        }
        bgpkt_msg_free(msg);
    }
}

/* BUG E: bgpkt_update_set_as_path and bgpkt_update_set_aggregator
 * recorded the AS size (as4) BEFORE their fallible steps, so a
 * failed setter leaked the size: a later setter with the opposite
 * size failed where it should have succeeded. The code's own
 * comment says "a failed setter must not change the message" --
 * the allocation-failure path violated it. */
namespace {

int CountSetAsPathAllocs() {
    FailState state;
    state.fail_at = -1;
    state.count = 0;
    bgpkt_allocator alloc = FailAllocator(&state);
    bgpkt_msg *msg = nullptr;
    EXPECT_EQ(bgpkt_msg_new_update(&alloc, &msg), BGPKT_OK);
    if (msg == nullptr) {
        return 0;
    }
    int base = state.count;
    AsSegment seg = MakeSegment(1);
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg.seg, 1, 1), BGPKT_OK);
    int n = state.count - base;
    bgpkt_msg_free(msg);
    return n;
}

int CountSetAggregatorAllocs() {
    FailState state;
    state.fail_at = -1;
    state.count = 0;
    bgpkt_allocator alloc = FailAllocator(&state);
    bgpkt_msg *msg = nullptr;
    EXPECT_EQ(bgpkt_msg_new_update(&alloc, &msg), BGPKT_OK);
    if (msg == nullptr) {
        return 0;
    }
    int base = state.count;
    const uint8_t nh[4] = {192, 0, 2, 1};
    EXPECT_EQ(bgpkt_update_set_aggregator(msg, 131072, nh, 1),
              BGPKT_OK);
    int n = state.count - base;
    bgpkt_msg_free(msg);
    return n;
}

}  // namespace

TEST(Hardening, FailedAsPathDoesNotLeakAs4) {
    int n = CountSetAsPathAllocs();
    ASSERT_GT(n, 0);
    for (int k = 0; k < n; k++) {
        FailState state;
        state.fail_at = -1;
        state.count = 0;
        bgpkt_allocator alloc = FailAllocator(&state);
        bgpkt_msg *msg = nullptr;
        ASSERT_EQ(bgpkt_msg_new_update(&alloc, &msg), BGPKT_OK);
        ASSERT_NE(msg, nullptr);
        int base = state.count;
        state.fail_at = base + k;
        AsSegment seg = MakeSegment(1);
        bgpkt_error rc =
            bgpkt_update_set_as_path(msg, &seg.seg, 1, 1);
        state.fail_at = -1;
        ASSERT_EQ(rc, BGPKT_ERR_NOSPACE) << "k=" << k;
        EXPECT_EQ(bgpkt_update_as_path(msg), nullptr) << "k=" << k;
        EXPECT_EQ(bgpkt_update_attr_count(msg), 0u) << "k=" << k;
        /* The AS size was not recorded: an aggregator with the
         * opposite size succeeds. */
        const uint8_t nh[4] = {192, 0, 2, 1};
        EXPECT_EQ(bgpkt_update_set_aggregator(msg, 65001, nh, 0),
                  BGPKT_OK)
            << "k=" << k;
        bgpkt_msg_free(msg);
    }
}

TEST(Hardening, FailedAggregatorDoesNotLeakAs4) {
    int n = CountSetAggregatorAllocs();
    ASSERT_GT(n, 0);
    for (int k = 0; k < n; k++) {
        FailState state;
        state.fail_at = -1;
        state.count = 0;
        bgpkt_allocator alloc = FailAllocator(&state);
        bgpkt_msg *msg = nullptr;
        ASSERT_EQ(bgpkt_msg_new_update(&alloc, &msg), BGPKT_OK);
        ASSERT_NE(msg, nullptr);
        int base = state.count;
        state.fail_at = base + k;
        const uint8_t nh[4] = {192, 0, 2, 1};
        bgpkt_error rc =
            bgpkt_update_set_aggregator(msg, 131072, nh, 1);
        state.fail_at = -1;
        ASSERT_EQ(rc, BGPKT_ERR_NOSPACE) << "k=" << k;
        uint32_t as = 0;
        uint8_t addr[4];
        EXPECT_EQ(bgpkt_update_aggregator(msg, &as, addr), 0)
            << "k=" << k;
        EXPECT_EQ(bgpkt_update_attr_count(msg), 0u) << "k=" << k;
        /* The AS size was not recorded: an AS_PATH with the
         * opposite size succeeds. */
        AsSegment seg = MakeSegment(1);
        EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg.seg, 1, 0),
                  BGPKT_OK)
            << "k=" << k;
        bgpkt_msg_free(msg);
    }
}
