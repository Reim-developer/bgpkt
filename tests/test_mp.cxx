/* bgpkt MP_REACH_NLRI / MP_UNREACH_NLRI tests (RFC 4760): decode,
 * accessors, encode round-trip, and the hostile-input rejections. */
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

bgpkt_msg *DecodeOk(const uint8_t *bytes, size_t len) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(bytes, len, nullptr, &msg, &err), BGPKT_OK)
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

std::vector<uint8_t> MpReachValue(uint16_t afi, uint8_t safi,
                                  const std::vector<uint8_t> &nh,
                                  const std::vector<uint8_t> &nlri,
                                  uint8_t reserved = 0) {
    std::vector<uint8_t> v;
    v.push_back((uint8_t)(afi >> 8));
    v.push_back((uint8_t)(afi & 0xFF));
    v.push_back(safi);
    v.push_back((uint8_t)nh.size());
    v.insert(v.end(), nh.begin(), nh.end());
    v.push_back(reserved);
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

/* One IPv6 prefix on the wire: length byte + ceil(len/8) bytes. */
std::vector<uint8_t> Prefix6(uint8_t len,
                             const std::vector<uint8_t> &addr) {
    std::vector<uint8_t> out;
    out.push_back(len);
    out.insert(out.end(), addr.begin(), addr.end());
    return out;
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

std::vector<uint8_t> Concat(const std::vector<uint8_t> &a,
                            const std::vector<uint8_t> &b) {
    std::vector<uint8_t> out = a;
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

std::vector<uint8_t> Concat3(const std::vector<uint8_t> &a,
                             const std::vector<uint8_t> &b,
                             const std::vector<uint8_t> &c) {
    std::vector<uint8_t> out = Concat(a, b);
    out.insert(out.end(), c.begin(), c.end());
    return out;
}

/* 2001:db8::1 as 16 bytes. */
const std::vector<uint8_t> kNhV6 = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x01};

}  // namespace

TEST(Mp, ReachV6Decodes) {
    bgpkt_msg *msg = DecodeOk(kUpdateMpReachV6, sizeof(kUpdateMpReachV6));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_UPDATE);
    uint8_t origin = 99;
    EXPECT_EQ(bgpkt_update_origin(msg, &origin), 1);
    EXPECT_EQ(origin, 0);
    EXPECT_NE(bgpkt_update_as_path(msg), nullptr);
    EXPECT_EQ(bgpkt_update_nlri_count(msg), 0u);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 2);
    EXPECT_EQ(reach->safi, 1);
    ASSERT_NE(reach->next_hop, nullptr);
    EXPECT_EQ(reach->next_hop_len, 16u);
    EXPECT_EQ(std::vector<uint8_t>(reach->next_hop,
                                   reach->next_hop + 16),
              kNhV6);
    EXPECT_EQ(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->v4, nullptr);
    EXPECT_EQ(reach->v4_count, 0u);
    ASSERT_NE(reach->v6, nullptr);
    EXPECT_EQ(reach->v6_count, 2u);
    EXPECT_EQ(reach->v6[0].len, 48);
    EXPECT_EQ(reach->v6[0].addr[0], 0x20);
    EXPECT_EQ(reach->v6[0].addr[1], 0x01);
    EXPECT_EQ(reach->v6[0].addr[2], 0x0D);
    EXPECT_EQ(reach->v6[0].addr[3], 0xB8);
    EXPECT_EQ(reach->v6[0].addr[4], 0x00);
    EXPECT_EQ(reach->v6[0].addr[5], 0x01);
    EXPECT_EQ(reach->v6[1].len, 48);
    EXPECT_EQ(reach->v6[1].addr[5], 0x02);
    EXPECT_EQ(reach->raw, nullptr);
    EXPECT_EQ(reach->raw_len, 0u);
    EXPECT_EQ(bgpkt_update_mp_unreach(msg), nullptr);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV6,
                                   kUpdateMpReachV6 +
                                       sizeof(kUpdateMpReachV6)));
    bgpkt_msg_free(msg);
}

TEST(Mp, ReachV4Decodes) {
    bgpkt_msg *msg = DecodeOk(kUpdateMpReachV4, sizeof(kUpdateMpReachV4));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 1);
    ASSERT_NE(reach->next_hop, nullptr);
    EXPECT_EQ(reach->next_hop_len, 4u);
    EXPECT_EQ(reach->next_hop[0], 0xC6);
    EXPECT_EQ(reach->next_hop[1], 0x33);
    EXPECT_EQ(reach->next_hop[2], 0x64);
    EXPECT_EQ(reach->next_hop[3], 0x01);
    EXPECT_EQ(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->v6, nullptr);
    EXPECT_EQ(reach->v6_count, 0u);
    ASSERT_NE(reach->v4, nullptr);
    EXPECT_EQ(reach->v4_count, 1u);
    EXPECT_EQ(reach->v4[0].len, 24);
    EXPECT_EQ(reach->v4[0].addr[0], 0xCB);
    EXPECT_EQ(reach->v4[0].addr[1], 0x00);
    EXPECT_EQ(reach->v4[0].addr[2], 0x71);
    EXPECT_EQ(reach->raw, nullptr);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV4,
                                   kUpdateMpReachV4 +
                                       sizeof(kUpdateMpReachV4)));
    bgpkt_msg_free(msg);
}

TEST(Mp, ReachV6LinkLocalDecodes) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateMpReachV6LL, sizeof(kUpdateMpReachV6LL));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 2);
    EXPECT_EQ(reach->next_hop_len, 32u);
    ASSERT_NE(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->link_local_next_hop[0], 0xFE);
    EXPECT_EQ(reach->link_local_next_hop[1], 0x80);
    EXPECT_EQ(reach->link_local_next_hop[15], 0x01);
    ASSERT_NE(reach->v6, nullptr);
    EXPECT_EQ(reach->v6_count, 1u);
    EXPECT_EQ(reach->v6[0].len, 32);
    EXPECT_EQ(reach->v6[0].addr[0], 0x20);
    EXPECT_EQ(reach->v6[0].addr[1], 0x01);
    EXPECT_EQ(reach->v6[0].addr[2], 0x0D);
    EXPECT_EQ(reach->v6[0].addr[3], 0xB8);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV6LL,
                                   kUpdateMpReachV6LL +
                                       sizeof(kUpdateMpReachV6LL)));
    bgpkt_msg_free(msg);
}

TEST(Mp, UnreachV6Decodes) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateMpUnreachV6, sizeof(kUpdateMpUnreachV6));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_UPDATE);
    EXPECT_EQ(bgpkt_update_mp_reach(msg), nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 2);
    EXPECT_EQ(unreach->safi, 1);
    EXPECT_EQ(unreach->v4, nullptr);
    EXPECT_EQ(unreach->v4_count, 0u);
    ASSERT_NE(unreach->v6, nullptr);
    EXPECT_EQ(unreach->v6_count, 1u);
    EXPECT_EQ(unreach->v6[0].len, 48);
    EXPECT_EQ(unreach->v6[0].addr[0], 0x20);
    EXPECT_EQ(unreach->v6[0].addr[1], 0x01);
    EXPECT_EQ(unreach->v6[0].addr[2], 0x0D);
    EXPECT_EQ(unreach->v6[0].addr[3], 0xB8);
    EXPECT_EQ(unreach->v6[0].addr[4], 0x00);
    EXPECT_EQ(unreach->v6[0].addr[5], 0x03);
    EXPECT_EQ(unreach->raw, nullptr);
    EXPECT_EQ(unreach->raw_len, 0u);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpUnreachV6,
                                   kUpdateMpUnreachV6 +
                                       sizeof(kUpdateMpUnreachV6)));
    bgpkt_msg_free(msg);
}

TEST(Mp, ReachRawCarried) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateMpReachRaw, sizeof(kUpdateMpReachRaw));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 4);
    EXPECT_EQ(reach->next_hop_len, 4u);
    EXPECT_EQ(reach->next_hop[0], 0x0A);
    EXPECT_EQ(reach->next_hop[1], 0x00);
    EXPECT_EQ(reach->next_hop[2], 0x00);
    EXPECT_EQ(reach->next_hop[3], 0x01);
    EXPECT_EQ(reach->v4, nullptr);
    EXPECT_EQ(reach->v6, nullptr);
    ASSERT_NE(reach->raw, nullptr);
    EXPECT_EQ(reach->raw_len, 3u);
    EXPECT_EQ(reach->raw[0], 0x01);
    EXPECT_EQ(reach->raw[1], 0x02);
    EXPECT_EQ(reach->raw[2], 0x03);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachRaw,
                                   kUpdateMpReachRaw +
                                       sizeof(kUpdateMpReachRaw)));
    bgpkt_msg_free(msg);
}

TEST(Mp, ReachEmptyIsEndOfRib) {
    bgpkt_msg *msg = DecodeOk(kUpdateMpReachV6Empty,
                              sizeof(kUpdateMpReachV6Empty));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 2);
    EXPECT_EQ(reach->safi, 1);
    EXPECT_EQ(reach->next_hop_len, 16u);
    EXPECT_EQ(reach->v4_count, 0u);
    EXPECT_EQ(reach->v6_count, 0u);
    EXPECT_EQ(reach->raw_len, 0u);
    uint8_t origin = 99;
    EXPECT_EQ(bgpkt_update_origin(msg, &origin), 0);
    EXPECT_EQ(bgpkt_update_as_path(msg), nullptr);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV6Empty,
                                   kUpdateMpReachV6Empty +
                                       sizeof(kUpdateMpReachV6Empty)));
    bgpkt_msg_free(msg);
}

TEST(Mp, ReachReservedByteIgnored) {
    /* RFC 4760 section 3: the reserved byte is set to 0 by the
     * sender and SHOULD be ignored by the receiver. */
    std::vector<uint8_t> attrs =
        Concat3(Origin(), AsPath(),
                Attr(0x80, 14,
                     MpReachValue(2, 1, kNhV6,
                                  Prefix6(48, {0x20, 0x01, 0x0D, 0xB8,
                                               0x00, 0x01}),
                                  0xFF)));
    std::vector<uint8_t> wire = MakeUpdate(attrs);
    bgpkt_msg *msg = DecodeOk(wire.data(), wire.size());
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->v6_count, 1u);
    bgpkt_msg_free(msg);
}

TEST(Mp, ReachBadNextHopLength) {
    /* AFI 2 with a 4-byte next hop: not 16 or 32. The NH-len byte is
     * at value offset 3; the MP_REACH value starts at 39. */
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14,
             MpReachValue(2, 1, {0x20, 0x01, 0x0D, 0xB8},
                          Prefix6(48, {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                       0x01}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Mp, ReachTrailingBits) {
    /* IPv6 prefix /33 with a trailing bit set (0x40 in the 5th byte
     * is bit 34, past the 33-bit prefix): the prefix starts at 60. */
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14,
             MpReachValue(2, 1, kNhV6,
                          Prefix6(33, {0x20, 0x01, 0x0D, 0xB8, 0x40}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_PREFIX, 60);
}

TEST(Mp, ReachMissingOrigin) {
    /* MP_REACH with NLRI but no ORIGIN. The attribute block ends at
     * offset 63 (9-byte AS_PATH + 31-byte MP_REACH after the 23-byte
     * header). */
    std::vector<uint8_t> attrs = Concat(
        AsPath(),
        Attr(0x80, 14,
             MpReachValue(2, 1, kNhV6,
                          Prefix6(48, {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                       0x01}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 63);
}

TEST(Mp, ReachMissingAsPath) {
    /* MP_REACH with NLRI but no AS_PATH. The attribute block ends at
     * offset 58 (4-byte ORIGIN + 31-byte MP_REACH after the 23-byte
     * header). */
    std::vector<uint8_t> attrs = Concat(
        Origin(),
        Attr(0x80, 14,
             MpReachValue(2, 1, kNhV6,
                          Prefix6(48, {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                       0x01}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 58);
}

TEST(Mp, ReachZeroNextHop) {
    /* All-zero next hop, same as 0.0.0.0 for NEXT_HOP. The next hop
     * starts at value offset 4; the value starts at 39. */
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14,
             MpReachValue(2, 1, std::vector<uint8_t>(16, 0),
                          Prefix6(48, {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                       0x01}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 43);
}

TEST(Mp, ReachTruncatedNextHop) {
    /* NH-len 16 but the value ends after 4 next-hop bytes: the
     * NH-len byte is at 42. */
    std::vector<uint8_t> value;
    value.push_back(0x00);
    value.push_back(0x02);
    value.push_back(0x01);
    value.push_back(0x10);
    value.push_back(0x20);
    value.push_back(0x01);
    value.push_back(0x0D);
    value.push_back(0xB8);
    std::vector<uint8_t> attrs =
        Concat3(Origin(), AsPath(), Attr(0x80, 14, value));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Mp, ReachBadFlags) {
    /* MP_REACH is optional non-transitive: flags must be 0x80. The
     * attribute starts at 36. */
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0xC0, 14,
             MpReachValue(2, 1, kNhV6,
                          Prefix6(48, {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                       0x01}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 36);
}

TEST(Mp, ReachPartialBitRejected) {
    /* Partial bit set: 0xA0. */
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0xA0, 14,
             MpReachValue(2, 1, kNhV6,
                          Prefix6(48, {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                       0x01}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 36);
}

TEST(Mp, ReachDuplicate) {
    /* Two MP_REACH attributes. The second starts at 67 (23-byte
     * header + 4-byte ORIGIN + 9-byte AS_PATH + 31-byte first
     * MP_REACH). */
    std::vector<uint8_t> reach =
        Attr(0x80, 14,
             MpReachValue(2, 1, kNhV6,
                          Prefix6(48, {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                       0x01})));
    std::vector<uint8_t> attrs = Concat3(Origin(), AsPath(), reach);
    attrs.insert(attrs.end(), reach.begin(), reach.end());
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_DUPLICATE_ATTRIBUTE, 67);
}

TEST(Mp, UnreachShortValue) {
    /* MP_UNREACH value of 2 bytes: below the 3-byte minimum. The
     * attribute starts at 23, the value at 26. */
    DecodeFailsAt(MakeUpdate(Attr(0x80, 15, {0x00, 0x02})),
                  BGPKT_ERR_BAD_ATTRIBUTE, 26);
}

TEST(Mp, UnreachTrailingBits) {
    /* IPv6 prefix /33 with a trailing bit set (0x40 in the 5th byte
     * is bit 34). The value starts at 26, the prefix at 29. */
    std::vector<uint8_t> attrs =
        Attr(0x80, 15,
             MpUnreachValue(2, 1,
                            Prefix6(33, {0x20, 0x01, 0x0D, 0xB8, 0x40})));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_PREFIX, 29);
}

TEST(Mp, UnreachEmptyDecodes) {
    /* MP_UNREACH with no NLRI at all: a 3-byte value, legal. */
    std::vector<uint8_t> attrs =
        Attr(0x80, 15, MpUnreachValue(2, 1, {}));
    std::vector<uint8_t> wire = MakeUpdate(attrs);
    bgpkt_msg *msg = DecodeOk(wire.data(), wire.size());
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 2);
    EXPECT_EQ(unreach->safi, 1);
    EXPECT_EQ(unreach->v4_count, 0u);
    EXPECT_EQ(unreach->v6_count, 0u);
    EXPECT_EQ(unreach->raw_len, 0u);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Mp, ReachV4With32ByteNextHop) {
    /* RFC 8950: IPv4 unicast NLRI may carry a 32-byte next hop
     * (global IPv6 + link-local IPv6). */
    std::vector<uint8_t> nh32 = kNhV6;
    const uint8_t ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0,
                            0,    0,    0, 0, 0, 0, 0, 0x01};
    nh32.insert(nh32.end(), ll, ll + 16);
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14,
             MpReachValue(1, 1, nh32, {0x18, 0xCB, 0x00, 0x71})));
    std::vector<uint8_t> wire = MakeUpdate(attrs);
    bgpkt_msg *msg = DecodeOk(wire.data(), wire.size());
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->next_hop_len, 32u);
    ASSERT_NE(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->link_local_next_hop[0], 0xFE);
    EXPECT_EQ(reach->link_local_next_hop[15], 0x01);
    ASSERT_NE(reach->v4, nullptr);
    EXPECT_EQ(reach->v4_count, 1u);
    EXPECT_EQ(reach->v4[0].len, 24);
    EXPECT_EQ(reach->v4[0].addr[0], 0xCB);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Mp, ReachNextHopLength255Overrun) {
    /* NH-len 255 with only 2 value bytes after it: the next hop
     * overruns the value. The NH-len byte is at 42. */
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14, {0x00, 0x02, 0x01, 0xFF, 0x20, 0x01}));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Mp, UnreachBadFlags) {
    /* MP_UNREACH is optional non-transitive: flags must be 0x80. The
     * attribute starts at 23. */
    std::vector<uint8_t> attrs = Attr(
        0xC0, 15,
        MpUnreachValue(2, 1,
                       Prefix6(48, {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01})));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 23);
}

TEST(Mp, ReachTypedAttributeNotRaw) {
    /* add_attribute_raw refuses MP_REACH: it has a typed setter. */
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x80, 14,
                                             (const uint8_t *)"x", 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x80, 15,
                                             (const uint8_t *)"x", 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Mp, AccessorsOnNullAndAbsent) {
    EXPECT_EQ(bgpkt_update_mp_reach(nullptr), nullptr);
    EXPECT_EQ(bgpkt_update_mp_unreach(nullptr), nullptr);
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_mp_reach(msg), nullptr);
    EXPECT_EQ(bgpkt_update_mp_unreach(msg), nullptr);
    bgpkt_msg_free(msg);
}

namespace {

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

bgpkt_prefix Prefix4(uint8_t len, uint8_t a, uint8_t b, uint8_t c) {
    bgpkt_prefix p;
    memset(&p, 0, sizeof(p));
    p.len = len;
    p.addr[0] = a;
    p.addr[1] = b;
    p.addr[2] = c;
    p.addr[3] = 0;
    return p;
}

bgpkt_prefix6 Prefix6Struct(uint8_t len, const uint8_t *addr) {
    bgpkt_prefix6 p;
    memset(&p, 0, sizeof(p));
    p.len = len;
    memcpy(p.addr, addr, 16);
    return p;
}

}  // namespace

TEST(Mp, SetReachV4) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    uint8_t nh[4] = {0xC6, 0x33, 0x64, 0x01};
    bgpkt_prefix p = Prefix4(24, 0xCB, 0x00, 0x71);
    ASSERT_EQ(bgpkt_update_set_mp_reach(msg, nh, &p, 1), BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->v4_count, 1u);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV4,
                                   kUpdateMpReachV4 +
                                       sizeof(kUpdateMpReachV4)));
    bgpkt_msg_free(msg);
}

TEST(Mp, SetReachV6) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    uint8_t nh[16];
    memcpy(nh, kNhV6.data(), 16);
    uint8_t a1[16] = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01};
    uint8_t a2[16] = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x02};
    bgpkt_prefix6 p[2];
    p[0] = Prefix6Struct(48, a1);
    p[1] = Prefix6Struct(48, a2);
    ASSERT_EQ(bgpkt_update_set_mp_reach6(msg, nh, nullptr, p, 2),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 2);
    EXPECT_EQ(reach->v6_count, 2u);
    EXPECT_EQ(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV6,
                                   kUpdateMpReachV6 +
                                       sizeof(kUpdateMpReachV6)));
    bgpkt_msg_free(msg);
}

TEST(Mp, SetReachV6LinkLocal) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    uint8_t nh[16];
    uint8_t ll[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0,
                      0,    0,    0, 0, 0, 0, 0, 0x01};
    memcpy(nh, kNhV6.data(), 16);
    uint8_t a[16] = {0x20, 0x01, 0x0D, 0xB8};
    bgpkt_prefix6 p = Prefix6Struct(32, a);
    ASSERT_EQ(bgpkt_update_set_mp_reach6(msg, nh, ll, &p, 1), BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->next_hop_len, 32u);
    ASSERT_NE(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->link_local_next_hop[0], 0xFE);
    EXPECT_EQ(reach->link_local_next_hop[1], 0x80);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV6LL,
                                   kUpdateMpReachV6LL +
                                       sizeof(kUpdateMpReachV6LL)));
    bgpkt_msg_free(msg);
}

TEST(Mp, SetUnreachV6) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    uint8_t a[16] = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x03};
    bgpkt_prefix6 p = Prefix6Struct(48, a);
    ASSERT_EQ(bgpkt_update_set_mp_unreach6(msg, &p, 1), BGPKT_OK);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->v6_count, 1u);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpUnreachV6,
                                   kUpdateMpUnreachV6 +
                                       sizeof(kUpdateMpUnreachV6)));
    bgpkt_msg_free(msg);
}

TEST(Mp, SetReachRaw) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    uint8_t nh[4] = {0x0A, 0x00, 0x00, 0x01};
    uint8_t nlri[3] = {0x01, 0x02, 0x03};
    ASSERT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 4, nh, 4, nlri, 3),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 4);
    EXPECT_EQ(reach->raw_len, 3u);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachRaw,
                                   kUpdateMpReachRaw +
                                       sizeof(kUpdateMpReachRaw)));
    bgpkt_msg_free(msg);
}

TEST(Mp, SetReachEmpty) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    uint8_t nh[16];
    memcpy(nh, kNhV6.data(), 16);
    ASSERT_EQ(bgpkt_update_set_mp_reach6(msg, nh, nullptr, nullptr, 0),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->v6_count, 0u);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV6Empty,
                                   kUpdateMpReachV6Empty +
                                       sizeof(kUpdateMpReachV6Empty)));
    bgpkt_msg_free(msg);
}

TEST(Mp, SetUnreachRaw) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    uint8_t nlri[3] = {0xAA, 0xBB, 0xCC};
    ASSERT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 1, 4, nlri, 3),
              BGPKT_OK);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 1);
    EXPECT_EQ(unreach->safi, 4);
    ASSERT_NE(unreach->raw, nullptr);
    EXPECT_EQ(unreach->raw_len, 3u);
    EXPECT_EQ(unreach->raw[0], 0xAA);
    /* Decode the encoded message back and compare the raw view. */
    std::vector<uint8_t> wire = Encode(msg);
    bgpkt_msg_free(msg);
    bgpkt_msg *m2 = DecodeOk(wire.data(), wire.size());
    ASSERT_NE(m2, nullptr);
    const bgpkt_mp_unreach *u2 = bgpkt_update_mp_unreach(m2);
    ASSERT_NE(u2, nullptr);
    EXPECT_EQ(u2->afi, 1);
    EXPECT_EQ(u2->raw_len, 3u);
    EXPECT_EQ(u2->raw[0], 0xAA);
    EXPECT_EQ(u2->raw[2], 0xCC);
    bgpkt_msg_free(m2);
}

TEST(Mp, SetDuplicate) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    uint8_t nh[4] = {0xC6, 0x33, 0x64, 0x01};
    bgpkt_prefix p = Prefix4(24, 0xCB, 0x00, 0x71);
    ASSERT_EQ(bgpkt_update_set_mp_reach(msg, nh, &p, 1), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_mp_reach(msg, nh, &p, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    /* The message is unchanged: still exactly the first MP_REACH. */
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachV4,
                                   kUpdateMpReachV4 +
                                       sizeof(kUpdateMpReachV4)));
    bgpkt_msg_free(msg);
}

TEST(Mp, SetBadInputs) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    uint8_t nh[4] = {0xC6, 0x33, 0x64, 0x01};
    uint8_t zero[4] = {0, 0, 0, 0};
    bgpkt_prefix good = Prefix4(24, 0xC6, 0x00, 0x71);
    bgpkt_prefix bad = Prefix4(24, 0xC6, 0x00, 0x71);
    bad.addr[3] = 0x01; /* trailing bit for a /24 */
    EXPECT_EQ(bgpkt_update_set_mp_reach(nullptr, nh, &good, 1),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_reach(msg, nullptr, &good, 1),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_reach(msg, nh, nullptr, 1),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_reach(msg, zero, &good, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_update_set_mp_reach(msg, nh, &bad, 1),
              BGPKT_ERR_BAD_PREFIX);
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 1, nh, 4,
                                            (const uint8_t *)"x", 1),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 2, 1, nh, 4,
                                            (const uint8_t *)"x", 1),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 1, 1,
                                              (const uint8_t *)"x", 1),
              BGPKT_ERR_INVALID);
    /* A 256-byte next hop exceeds the one-octet NH-Len field. */
    uint8_t big_nh[256] = {0};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 4, big_nh, 256,
                                            (const uint8_t *)"x", 1),
              BGPKT_ERR_INVALID);
    /* A failed setter leaves the message unchanged. */
    EXPECT_EQ(bgpkt_update_mp_reach(msg), nullptr);
    EXPECT_EQ(bgpkt_update_mp_unreach(msg), nullptr);
    bgpkt_msg_free(msg);
}

TEST(Mp, SetOnNonUpdate) {
    bgpkt_msg *msg = nullptr;
    uint8_t router[4] = {10, 0, 0, 1};
    uint8_t nh[4] = {0xC6, 0x33, 0x64, 0x01};
    bgpkt_prefix p = Prefix4(24, 0xC6, 0x00, 0x71);
    ASSERT_EQ(bgpkt_msg_new_open(nullptr, 65001, 180, router, &msg),
              BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_set_mp_reach(msg, nh, &p, 1),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach6(msg, nullptr, 0),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

TEST(Mp, SetReachExtendedLength) {
    /* 40 IPv6 /48 prefixes: value = 4 + 16 + 1 + 40 * 7 = 301 bytes,
     * so the extended-length bit must be set automatically. */
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    uint8_t nh[16];
    memcpy(nh, kNhV6.data(), 16);
    bgpkt_prefix6 prefixes[40];
    for (int i = 0; i < 40; i++) {
        uint8_t a[16] = {0x20, 0x01, 0x0D, 0xB8, 0x00,
                         (uint8_t)i};
        prefixes[i] = Prefix6Struct(48, a);
    }
    ASSERT_EQ(bgpkt_update_set_mp_reach6(msg, nh, nullptr, prefixes,
                                         40),
              BGPKT_OK);
    const bgpkt_attr *attr = bgpkt_update_find_attr(msg, 14);
    ASSERT_NE(attr, nullptr);
    EXPECT_EQ(attr->flags, 0x90);
    EXPECT_EQ(attr->value_len, 301u);
    std::vector<uint8_t> wire = Encode(msg);
    /* The MP_REACH attribute starts at 36: flags 0x90, type 14, then
     * the 2-byte length 301. */
    ASSERT_GE(wire.size(), 40u);
    EXPECT_EQ(wire[36], 0x90);
    EXPECT_EQ(wire[37], 14);
    EXPECT_EQ(wire[38], 0x01);
    EXPECT_EQ(wire[39], 0x2D);
    bgpkt_msg_free(msg);
    /* And it decodes back with all 40 prefixes. */
    bgpkt_msg *m2 = DecodeOk(wire.data(), wire.size());
    ASSERT_NE(m2, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(m2);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->v6_count, 40u);
    EXPECT_EQ(reach->v6[39].addr[5], 39);
    bgpkt_msg_free(m2);
}

TEST(Mp, SetUnreachExtendedLength) {
    /* 100 IPv4 /24 prefixes: value = 3 + 100 * 4 = 403 bytes. */
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    bgpkt_prefix prefixes[100];
    for (int i = 0; i < 100; i++) {
        /* 192.0.<i>.0/24: the varying octet is the third, the
         * fourth stays zero for a /24. */
        prefixes[i] = Prefix4(24, 0xC0, 0x00, (uint8_t)i);
    }
    ASSERT_EQ(bgpkt_update_set_mp_unreach(msg, prefixes, 100),
              BGPKT_OK);
    const bgpkt_attr *attr = bgpkt_update_find_attr(msg, 15);
    ASSERT_NE(attr, nullptr);
    EXPECT_EQ(attr->flags, 0x90);
    EXPECT_EQ(attr->value_len, 403u);
    std::vector<uint8_t> wire = Encode(msg);
    bgpkt_msg_free(msg);
    bgpkt_msg *m2 = DecodeOk(wire.data(), wire.size());
    ASSERT_NE(m2, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(m2);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->v4_count, 100u);
    EXPECT_EQ(unreach->v4[99].addr[2], 99);
    bgpkt_msg_free(m2);
}
