/* bgpkt VPN, EVPN and FlowSpec MP-BGP tests (AFI 1/2, SAFI 128,
 * RFC 4364 / RFC 8277; AFI 25, SAFI 70, RFC 7432 / RFC 9136 /
 * RFC 9251; AFI 1, SAFI 133, RFC 8955): decode, accessors, encode
 * round-trip, builders, and the hostile-input rejections. */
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

bgpkt_msg *DecodeOk(const uint8_t *bytes, size_t len) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(bytes, len, nullptr, &msg, &err), BGPKT_OK)
        << "decode failed: " << err.message << " at " << err.offset;
    EXPECT_NE(msg, nullptr);
    return msg;
}

bgpkt_msg *DecodeOkVec(const std::vector<uint8_t> &bytes) {
    return DecodeOk(bytes.data(), bytes.size());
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

/* One VPN NLRI entry on the wire: total-length byte + label bytes +
 * RD + prefix bytes. labels is a whole number of 3-byte entries. */
std::vector<uint8_t> VpnNlri(uint8_t prefix_len,
                             const std::vector<uint8_t> &labels,
                             const std::vector<uint8_t> &rd,
                             const std::vector<uint8_t> &prefix) {
    std::vector<uint8_t> out;
    out.push_back(
        (uint8_t)(labels.size() * 8 + 64 + prefix_len));
    out.insert(out.end(), labels.begin(), labels.end());
    out.insert(out.end(), rd.begin(), rd.end());
    out.insert(out.end(), prefix.begin(), prefix.end());
    return out;
}

/* One 3-byte label entry: label[20] | TC[3] | S[1]. */
std::vector<uint8_t> LabelBytes(uint32_t label, uint8_t tc, int bos) {
    uint32_t raw = ((label & 0xFFFFF) << 4) | ((tc & 7) << 1) |
                   (bos ? 1u : 0u);
    return {(uint8_t)((raw >> 16) & 0xFF), (uint8_t)((raw >> 8) & 0xFF),
            (uint8_t)(raw & 0xFF)};
}

/* 192.0.2.1 as a 12-byte VPN next hop (zero RD + IPv4). */
const std::vector<uint8_t> kNhVpn4 = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0xC0, 0x00, 0x02, 0x01};

/* RD type 0, AS 65001, assigned 100. */
const std::vector<uint8_t> kRd0 = {0x00, 0x00, 0xFD, 0xE9,
                                   0x00, 0x00, 0x00, 0x64};

bgpkt_mpls_label Label(uint32_t label, uint8_t tc, int bos) {
    bgpkt_mpls_label l;
    l.label = label;
    l.traffic_class = tc;
    l.bottom_of_stack = bos;
    return l;
}

bgpkt_rd Rd(uint16_t type, uint8_t a, uint8_t b, uint8_t c, uint8_t d,
            uint8_t e, uint8_t f) {
    bgpkt_rd rd;
    rd.type = type;
    rd.value[0] = a;
    rd.value[1] = b;
    rd.value[2] = c;
    rd.value[3] = d;
    rd.value[4] = e;
    rd.value[5] = f;
    return rd;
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

void ExpectRd(const bgpkt_rd &rd, uint16_t type,
              const std::array<uint8_t, 6> &value) {
    EXPECT_EQ(rd.type, type);
    EXPECT_EQ(memcmp(rd.value, value.data(), 6), 0);
}

void ExpectPrefix4(const bgpkt_prefix &p, uint8_t len, uint8_t a,
                   uint8_t b, uint8_t c, uint8_t d) {
    EXPECT_EQ(p.len, len);
    EXPECT_EQ(p.addr[0], a);
    EXPECT_EQ(p.addr[1], b);
    EXPECT_EQ(p.addr[2], c);
    EXPECT_EQ(p.addr[3], d);
}

void ExpectPrefix6(const bgpkt_prefix6 &p, uint8_t len,
                   const std::array<uint8_t, 16> &addr) {
    EXPECT_EQ(p.len, len);
    EXPECT_EQ(memcmp(p.addr, addr.data(), 16), 0);
}

}  // namespace

TEST(Vpn, ReachVpn4Decodes) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateMpReachVpn4, sizeof(kUpdateMpReachVpn4));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 128);
    ASSERT_NE(reach->next_hop, nullptr);
    EXPECT_EQ(reach->next_hop_len, 4u);
    EXPECT_EQ(reach->next_hop[0], 0xC0);
    EXPECT_EQ(reach->next_hop[1], 0x00);
    EXPECT_EQ(reach->next_hop[2], 0x02);
    EXPECT_EQ(reach->next_hop[3], 0x01);
    EXPECT_EQ(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->v4_count, 0u);
    EXPECT_EQ(reach->v6_count, 0u);
    EXPECT_EQ(reach->raw_len, 0u);
    ASSERT_NE(reach->vpn4, nullptr);
    EXPECT_EQ(reach->vpn4_count, 2u);
    /* Entry 1: label 100, RD type 0, 198.51.100.0/24. */
    EXPECT_EQ(reach->vpn4[0].label_count, 1u);
    ASSERT_NE(reach->vpn4[0].labels, nullptr);
    EXPECT_EQ(reach->vpn4[0].labels[0].label, 100u);
    EXPECT_EQ(reach->vpn4[0].labels[0].traffic_class, 0u);
    EXPECT_NE(reach->vpn4[0].labels[0].bottom_of_stack, 0);
    ExpectRd(reach->vpn4[0].rd, 0,
             {0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64});
    ExpectPrefix4(reach->vpn4[0].prefix, 24, 0xC6, 0x33, 0x64, 0x00);
    /* Entry 2: labels [16, 200 tc 1], RD type 1, 203.0.113.0/24. */
    EXPECT_EQ(reach->vpn4[1].label_count, 2u);
    ASSERT_NE(reach->vpn4[1].labels, nullptr);
    EXPECT_EQ(reach->vpn4[1].labels[0].label, 16u);
    EXPECT_EQ(reach->vpn4[1].labels[0].traffic_class, 0u);
    EXPECT_EQ(reach->vpn4[1].labels[0].bottom_of_stack, 0);
    EXPECT_EQ(reach->vpn4[1].labels[1].label, 200u);
    EXPECT_EQ(reach->vpn4[1].labels[1].traffic_class, 1u);
    EXPECT_NE(reach->vpn4[1].labels[1].bottom_of_stack, 0);
    ExpectRd(reach->vpn4[1].rd, 1,
             {0xC0, 0x00, 0x02, 0x00, 0x00, 0x07});
    ExpectPrefix4(reach->vpn4[1].prefix, 24, 0xCB, 0x00, 0x71, 0x00);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachVpn4,
                                   kUpdateMpReachVpn4 +
                                       sizeof(kUpdateMpReachVpn4)));
    bgpkt_msg_free(msg);
}

TEST(Vpn, ReachVpn6Decodes) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateMpReachVpn6, sizeof(kUpdateMpReachVpn6));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 2);
    EXPECT_EQ(reach->safi, 128);
    ASSERT_NE(reach->next_hop, nullptr);
    EXPECT_EQ(reach->next_hop_len, 16u);
    EXPECT_EQ(reach->next_hop[0], 0x20);
    EXPECT_EQ(reach->next_hop[1], 0x01);
    EXPECT_EQ(reach->next_hop[15], 0x01);
    ASSERT_NE(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->link_local_next_hop[0], 0xFE);
    EXPECT_EQ(reach->link_local_next_hop[1], 0x80);
    EXPECT_EQ(reach->link_local_next_hop[15], 0x01);
    ASSERT_NE(reach->vpn6, nullptr);
    EXPECT_EQ(reach->vpn6_count, 1u);
    EXPECT_EQ(reach->vpn6[0].label_count, 1u);
    ASSERT_NE(reach->vpn6[0].labels, nullptr);
    EXPECT_EQ(reach->vpn6[0].labels[0].label, 300u);
    EXPECT_EQ(reach->vpn6[0].labels[0].traffic_class, 2u);
    EXPECT_NE(reach->vpn6[0].labels[0].bottom_of_stack, 0);
    ExpectRd(reach->vpn6[0].rd, 2,
             {0x00, 0x00, 0xFD, 0xE9, 0x00, 0xC8});
    ExpectPrefix6(reach->vpn6[0].prefix, 48,
                  {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                      0x01, 0x00, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x00, 0x00,
                                      0x00});
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachVpn6,
                                   kUpdateMpReachVpn6 +
                                       sizeof(kUpdateMpReachVpn6)));
    bgpkt_msg_free(msg);
}

TEST(Vpn, UnreachVpn4Decodes) {
    bgpkt_msg *msg = DecodeOk(kUpdateMpUnreachVpn4,
                              sizeof(kUpdateMpUnreachVpn4));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 1);
    EXPECT_EQ(unreach->safi, 128);
    ASSERT_NE(unreach->vpn4, nullptr);
    EXPECT_EQ(unreach->vpn4_count, 1u);
    EXPECT_EQ(unreach->vpn4[0].label_count, 0u);
    EXPECT_EQ(unreach->vpn4[0].labels, nullptr);
    ExpectRd(unreach->vpn4[0].rd, 0,
             {0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64});
    ExpectPrefix4(unreach->vpn4[0].prefix, 24, 0xC6, 0x33, 0x64, 0x00);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpUnreachVpn4,
                                   kUpdateMpUnreachVpn4 +
                                       sizeof(kUpdateMpUnreachVpn4)));
    bgpkt_msg_free(msg);
}

TEST(Vpn, UnreachVpn6EchoedStackDiscarded) {
    bgpkt_msg *msg = DecodeOk(kUpdateMpUnreachVpn6Echoed,
                              sizeof(kUpdateMpUnreachVpn6Echoed));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 2);
    EXPECT_EQ(unreach->safi, 128);
    ASSERT_NE(unreach->vpn6, nullptr);
    EXPECT_EQ(unreach->vpn6_count, 1u);
    /* The echoed [16, 200] stack is discarded: withdraw identity is
     * RD/prefix only. */
    EXPECT_EQ(unreach->vpn6[0].label_count, 0u);
    EXPECT_EQ(unreach->vpn6[0].labels, nullptr);
    ExpectRd(unreach->vpn6[0].rd, 0,
             {0xFD, 0xEA, 0x00, 0x00, 0x00, 0x05});
    ExpectPrefix6(unreach->vpn6[0].prefix, 48,
                  {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                      0x02, 0x00, 0x00, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x00, 0x00,
                                      0x00});
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(
                  kUpdateMpUnreachVpn6Echoed,
                  kUpdateMpUnreachVpn6Echoed +
                      sizeof(kUpdateMpUnreachVpn6Echoed)));
    bgpkt_msg_free(msg);
}

TEST(Vpn, ReachTrailingBitsRejected) {
    DecodeFailsAt(std::vector<uint8_t>(
                      kUpdateMpReachVpn4TrailingBits,
                      kUpdateMpReachVpn4TrailingBits +
                          sizeof(kUpdateMpReachVpn4TrailingBits)),
                  BGPKT_ERR_BAD_PREFIX, 56);
}

TEST(Vpn, ReachNoBottomOfStackRejected) {
    DecodeFailsAt(std::vector<uint8_t>(
                      kUpdateMpReachVpn4NoBos,
                      kUpdateMpReachVpn4NoBos +
                          sizeof(kUpdateMpReachVpn4NoBos)),
                  BGPKT_ERR_BAD_PREFIX, 66);
}

TEST(Vpn, ReachBadNextHopLength) {
    /* VPN with a 16-byte next hop: not 12, 24 or 48. The NH-len byte
     * is at value offset 3; the MP_REACH value starts at 39. */
    std::vector<uint8_t> nh(16, 0);
    nh[8] = 0xC0;
    nh[9] = 0x00;
    nh[10] = 0x02;
    nh[11] = 0x01;
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14,
             MpReachValue(1, 128, nh,
                          VpnNlri(24, LabelBytes(100, 0, 1), kRd0,
                                  {0xC6, 0x33, 0x64}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Vpn, ReachNextHopRdMustBeZero) {
    /* First byte of the RD slot in the next hop set: the RD must be
     * all zero. The next hop starts at value offset 4. */
    std::vector<uint8_t> nh = kNhVpn4;
    nh[0] = 0x01;
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14,
             MpReachValue(1, 128, nh,
                          VpnNlri(24, LabelBytes(100, 0, 1), kRd0,
                                  {0xC6, 0x33, 0x64}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 43);
}

TEST(Vpn, ReachMissingOrigin) {
    /* MP_REACH with NLRI but no ORIGIN. The attribute block ends at
     * offset 67 (9-byte AS_PATH + 35-byte MP_REACH after the 23-byte
     * header). */
    std::vector<uint8_t> attrs = Concat(
        AsPath(),
        Attr(0x80, 14,
             MpReachValue(1, 128, kNhVpn4,
                          VpnNlri(24, LabelBytes(100, 0, 1), kRd0,
                                  {0xC6, 0x33, 0x64}))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 67);
}

TEST(Vpn, ReachEmptyIsEndOfRib) {
    /* An empty VPN MP_REACH is the End-of-RIB marker: no ORIGIN or
     * AS_PATH required. */
    std::vector<uint8_t> attrs = Attr(
        0x80, 14, MpReachValue(1, 128, kNhVpn4, {}));
    bgpkt_msg *msg = DecodeOkVec(MakeUpdate(attrs));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 128);
    EXPECT_EQ(reach->vpn4_count, 0u);
    EXPECT_EQ(reach->vpn6_count, 0u);
    EXPECT_EQ(reach->raw_len, 0u);
    bgpkt_msg_free(msg);
}

TEST(Vpn, SetReachVpn4) {
    bgpkt_mpls_label labels1[1] = {Label(100, 0, 1)};
    bgpkt_mpls_label labels2[2] = {Label(16, 0, 0), Label(200, 1, 1)};
    bgpkt_vpn4_nlri entries[2];
    memset(entries, 0, sizeof(entries));
    entries[0].labels = labels1;
    entries[0].label_count = 1;
    entries[0].rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
    entries[0].prefix.len = 24;
    entries[0].prefix.addr[0] = 0xC6;
    entries[0].prefix.addr[1] = 0x33;
    entries[0].prefix.addr[2] = 0x64;
    entries[1].labels = labels2;
    entries[1].label_count = 2;
    entries[1].rd = Rd(1, 0xC0, 0x00, 0x02, 0x00, 0x00, 0x07);
    entries[1].prefix.len = 24;
    entries[1].prefix.addr[0] = 0xCB;
    entries[1].prefix.addr[1] = 0x00;
    entries[1].prefix.addr[2] = 0x71;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, entries, 2),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->vpn4_count, 2u);
    /* The view owns a copy: the labels pointer is not the caller's. */
    EXPECT_NE(reach->vpn4[0].labels, labels1);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachVpn4,
                                   kUpdateMpReachVpn4 +
                                       sizeof(kUpdateMpReachVpn4)));
    bgpkt_msg_free(msg);
}

TEST(Vpn, SetReachVpn6) {
    bgpkt_mpls_label labels[1] = {Label(300, 2, 1)};
    bgpkt_vpn6_nlri entries[1];
    const uint8_t addr[16] = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00,
                              0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                              0x00, 0x00};
    memset(entries, 0, sizeof(entries));
    entries[0].labels = labels;
    entries[0].label_count = 1;
    entries[0].rd = Rd(2, 0x00, 0x00, 0xFD, 0xE9, 0x00, 0xC8);
    entries[0].prefix.len = 48;
    memcpy(entries[0].prefix.addr, addr, 16);
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nh[16] = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x01};
    const uint8_t ll[16] = {0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_vpn6(msg, nh, ll, entries, 1),
              BGPKT_OK);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachVpn6,
                                   kUpdateMpReachVpn6 +
                                       sizeof(kUpdateMpReachVpn6)));
    bgpkt_msg_free(msg);
}

TEST(Vpn, SetReachVpn6NoLinkLocal) {
    bgpkt_mpls_label labels[1] = {Label(300, 2, 1)};
    bgpkt_vpn6_nlri entries[1];
    memset(entries, 0, sizeof(entries));
    entries[0].labels = labels;
    entries[0].label_count = 1;
    entries[0].rd = Rd(2, 0x00, 0x00, 0xFD, 0xE9, 0x00, 0xC8);
    entries[0].prefix.len = 48;
    entries[0].prefix.addr[0] = 0x20;
    entries[0].prefix.addr[1] = 0x01;
    entries[0].prefix.addr[2] = 0x0D;
    entries[0].prefix.addr[3] = 0xB8;
    entries[0].prefix.addr[5] = 0x01;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nh[16] = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_vpn6(msg, nh, nullptr, entries,
                                             1),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->next_hop_len, 16u);
    EXPECT_EQ(reach->link_local_next_hop, nullptr);
    /* Re-decode the encoding: the 24-byte next hop round-trips. */
    std::vector<uint8_t> wire = Encode(msg);
    bgpkt_msg_free(msg);
    bgpkt_msg *msg2 = DecodeOkVec(wire);
    ASSERT_NE(msg2, nullptr);
    const bgpkt_mp_reach *reach2 = bgpkt_update_mp_reach(msg2);
    ASSERT_NE(reach2, nullptr);
    EXPECT_EQ(reach2->vpn6_count, 1u);
    EXPECT_EQ(reach2->next_hop_len, 16u);
    EXPECT_EQ(reach2->link_local_next_hop, nullptr);
    bgpkt_msg_free(msg2);
}

TEST(Vpn, SetUnreachVpn4LabelsIgnored) {
    bgpkt_mpls_label labels[1] = {Label(100, 0, 1)};
    bgpkt_vpn4_nlri entries[1];
    memset(entries, 0, sizeof(entries));
    entries[0].labels = labels;
    entries[0].label_count = 1;
    entries[0].rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
    entries[0].prefix.len = 24;
    entries[0].prefix.addr[0] = 0xC6;
    entries[0].prefix.addr[1] = 0x33;
    entries[0].prefix.addr[2] = 0x64;
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_unreach_vpn4(msg, entries, 1),
              BGPKT_OK);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->vpn4_count, 1u);
    EXPECT_EQ(unreach->vpn4[0].label_count, 0u);
    EXPECT_EQ(unreach->vpn4[0].labels, nullptr);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpUnreachVpn4,
                                   kUpdateMpUnreachVpn4 +
                                       sizeof(kUpdateMpUnreachVpn4)));
    bgpkt_msg_free(msg);
}

TEST(Vpn, SetReachVpn4Duplicate) {
    bgpkt_mpls_label labels[1] = {Label(100, 0, 1)};
    bgpkt_vpn4_nlri entries[1];
    memset(entries, 0, sizeof(entries));
    entries[0].labels = labels;
    entries[0].label_count = 1;
    entries[0].rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
    entries[0].prefix.len = 24;
    entries[0].prefix.addr[0] = 0xC6;
    entries[0].prefix.addr[1] = 0x33;
    entries[0].prefix.addr[2] = 0x64;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, entries, 1),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, entries, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Vpn, SetReachVpn4BadStacks) {
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    /* Bottom-of-stack on a non-final entry. */
    {
        bgpkt_mpls_label labels[2] = {Label(16, 0, 1),
                                      Label(200, 0, 1)};
        bgpkt_vpn4_nlri entry;
        memset(&entry, 0, sizeof(entry));
        entry.labels = labels;
        entry.label_count = 2;
        entry.rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
        entry.prefix.len = 24;
        entry.prefix.addr[0] = 0xC6;
        entry.prefix.addr[1] = 0x33;
        entry.prefix.addr[2] = 0x64;
        bgpkt_msg *msg = NewUpdateWithOriginAsPath();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, &entry, 1),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        EXPECT_EQ(bgpkt_update_mp_reach(msg), nullptr);
        bgpkt_msg_free(msg);
    }
    /* Missing bottom-of-stack on the last entry. */
    {
        bgpkt_mpls_label labels[1] = {Label(100, 0, 0)};
        bgpkt_vpn4_nlri entry;
        memset(&entry, 0, sizeof(entry));
        entry.labels = labels;
        entry.label_count = 1;
        entry.rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
        entry.prefix.len = 24;
        entry.prefix.addr[0] = 0xC6;
        entry.prefix.addr[1] = 0x33;
        entry.prefix.addr[2] = 0x64;
        bgpkt_msg *msg = NewUpdateWithOriginAsPath();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, &entry, 1),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        bgpkt_msg_free(msg);
    }
    /* Empty stack. */
    {
        bgpkt_vpn4_nlri entry;
        memset(&entry, 0, sizeof(entry));
        entry.labels = nullptr;
        entry.label_count = 0;
        entry.rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
        entry.prefix.len = 24;
        entry.prefix.addr[0] = 0xC6;
        entry.prefix.addr[1] = 0x33;
        entry.prefix.addr[2] = 0x64;
        bgpkt_msg *msg = NewUpdateWithOriginAsPath();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, &entry, 1),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        bgpkt_msg_free(msg);
    }
    /* Label out of range (20 bits) and traffic class out of range. */
    {
        bgpkt_mpls_label labels[1] = {Label(0x100000, 0, 1)};
        bgpkt_vpn4_nlri entry;
        memset(&entry, 0, sizeof(entry));
        entry.labels = labels;
        entry.label_count = 1;
        entry.rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
        entry.prefix.len = 24;
        entry.prefix.addr[0] = 0xC6;
        entry.prefix.addr[1] = 0x33;
        entry.prefix.addr[2] = 0x64;
        bgpkt_msg *msg = NewUpdateWithOriginAsPath();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, &entry, 1),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        bgpkt_msg_free(msg);
    }
    {
        bgpkt_mpls_label labels[1] = {Label(100, 8, 1)};
        bgpkt_vpn4_nlri entry;
        memset(&entry, 0, sizeof(entry));
        entry.labels = labels;
        entry.label_count = 1;
        entry.rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
        entry.prefix.len = 24;
        entry.prefix.addr[0] = 0xC6;
        entry.prefix.addr[1] = 0x33;
        entry.prefix.addr[2] = 0x64;
        bgpkt_msg *msg = NewUpdateWithOriginAsPath();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, &entry, 1),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        bgpkt_msg_free(msg);
    }
    /* Stack too long for the one-octet NLRI length: 7 labels + /32
     * is 7*24 + 64 + 32 = 264 bits; 6 labels (240 bits) fits. */
    {
        bgpkt_mpls_label labels[7];
        bgpkt_vpn4_nlri entry;
        size_t i;
        for (i = 0; i < 7; i++) {
            labels[i] = Label(100 + (uint32_t)i, 0, i == 6 ? 1 : 0);
        }
        memset(&entry, 0, sizeof(entry));
        entry.labels = labels;
        entry.label_count = 7;
        entry.rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
        entry.prefix.len = 32;
        entry.prefix.addr[0] = 0xC6;
        entry.prefix.addr[1] = 0x33;
        entry.prefix.addr[2] = 0x64;
        entry.prefix.addr[3] = 0x01;
        bgpkt_msg *msg = NewUpdateWithOriginAsPath();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, &entry, 1),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        bgpkt_msg_free(msg);
    }
    /* Zero next hop. */
    {
        bgpkt_mpls_label labels[1] = {Label(100, 0, 1)};
        bgpkt_vpn4_nlri entry;
        const uint8_t zero_nh[4] = {0, 0, 0, 0};
        memset(&entry, 0, sizeof(entry));
        entry.labels = labels;
        entry.label_count = 1;
        entry.rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
        entry.prefix.len = 24;
        entry.prefix.addr[0] = 0xC6;
        entry.prefix.addr[1] = 0x33;
        entry.prefix.addr[2] = 0x64;
        bgpkt_msg *msg = NewUpdateWithOriginAsPath();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, zero_nh, &entry,
                                                 1),
                  BGPKT_ERR_BAD_ATTRIBUTE);
        bgpkt_msg_free(msg);
    }
    /* Trailing prefix bits. */
    {
        bgpkt_mpls_label labels[1] = {Label(100, 0, 1)};
        bgpkt_vpn4_nlri entry;
        memset(&entry, 0, sizeof(entry));
        entry.labels = labels;
        entry.label_count = 1;
        entry.rd = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
        entry.prefix.len = 26;
        entry.prefix.addr[0] = 0xC6;
        entry.prefix.addr[1] = 0x33;
        entry.prefix.addr[2] = 0x64;
        entry.prefix.addr[3] = 0x41;
        bgpkt_msg *msg = NewUpdateWithOriginAsPath();
        ASSERT_NE(msg, nullptr);
        EXPECT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, &entry, 1),
                  BGPKT_ERR_BAD_PREFIX);
        bgpkt_msg_free(msg);
    }
}

TEST(Vpn, SetReachRawRejectsVpn) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nlri[3] = {0x01, 0x02, 0x03};
    const uint8_t nh[4] = {0x0A, 0x00, 0x00, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 128, nh, 4, nlri,
                                            3),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 2, 128, nh, 4, nlri,
                                            3),
              BGPKT_ERR_INVALID);
    /* A 256-byte next hop exceeds the one-octet NH-Len field. */
    uint8_t big_nh[256] = {0};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 2, big_nh, 256,
                                            nlri, 3),
              BGPKT_ERR_INVALID);
    /* IPv4 multicast (1, 2) stays raw-carried: it has no typed
     * setter. */
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 2, nh, 4, nlri,
                                            3),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 2);
    EXPECT_EQ(reach->raw_len, 3u);
    bgpkt_msg_free(msg);
}

TEST(Vpn, SetUnreachRawRejectsVpn) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    const uint8_t nlri[3] = {0x01, 0x02, 0x03};
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 1, 128, nlri, 3),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 2, 128, nlri, 3),
              BGPKT_ERR_INVALID);
    /* IPv4 multicast (1, 2) stays raw-carried. */
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 1, 2, nlri, 3),
              BGPKT_OK);
    bgpkt_msg_free(msg);
}

TEST(Vpn, SetReachVpn4EmptyIsEndOfRib) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_vpn4(msg, nh, nullptr, 0),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->vpn4_count, 0u);
    std::vector<uint8_t> wire = Encode(msg);
    bgpkt_msg_free(msg);
    bgpkt_msg *msg2 = DecodeOkVec(wire);
    ASSERT_NE(msg2, nullptr);
    EXPECT_NE(bgpkt_update_mp_reach(msg2), nullptr);
    bgpkt_msg_free(msg2);
}


/* --- EVPN --- */

namespace {

const uint8_t kZeroEsi[10] = {0};

bgpkt_evpn_route EvpnType1(const bgpkt_rd &rd, const uint8_t esi[10],
                           uint32_t tag, uint32_t label) {
    bgpkt_evpn_route r;
    memset(&r, 0, sizeof(r));
    r.type = 1;
    r.u.ead.rd = rd;
    memcpy(r.u.ead.esi, esi, 10);
    r.u.ead.ethernet_tag = tag;
    r.u.ead.label = Label(label, 0, 1);
    return r;
}

bgpkt_evpn_route EvpnType2(const bgpkt_rd &rd, const uint8_t esi[10],
                           uint32_t tag, const uint8_t mac[6],
                           const uint8_t *ip, uint8_t ip_len,
                           uint32_t label1, int label2_present,
                           uint32_t label2) {
    bgpkt_evpn_route r;
    memset(&r, 0, sizeof(r));
    r.type = 2;
    r.u.mac_ip.rd = rd;
    memcpy(r.u.mac_ip.esi, esi, 10);
    r.u.mac_ip.ethernet_tag = tag;
    memcpy(r.u.mac_ip.mac, mac, 6);
    r.u.mac_ip.ip_len = ip_len;
    if (ip_len > 0 && ip != NULL) {
        memcpy(r.u.mac_ip.ip, ip, ip_len);
    }
    r.u.mac_ip.label1 = Label(label1, 0, 1);
    r.u.mac_ip.label2_present = label2_present;
    r.u.mac_ip.label2 = Label(label2, 0, 1);
    return r;
}

bgpkt_evpn_route EvpnType3(const bgpkt_rd &rd, uint32_t tag,
                           const uint8_t *orig, uint8_t orig_len) {
    bgpkt_evpn_route r;
    memset(&r, 0, sizeof(r));
    r.type = 3;
    r.u.imet.rd = rd;
    r.u.imet.ethernet_tag = tag;
    r.u.imet.originator_ip_len = orig_len;
    memcpy(r.u.imet.originator_ip, orig, orig_len);
    return r;
}

bgpkt_evpn_route EvpnType4(const bgpkt_rd &rd, const uint8_t esi[10],
                           const uint8_t *orig, uint8_t orig_len) {
    bgpkt_evpn_route r;
    memset(&r, 0, sizeof(r));
    r.type = 4;
    r.u.es.rd = rd;
    memcpy(r.u.es.esi, esi, 10);
    r.u.es.originator_ip_len = orig_len;
    memcpy(r.u.es.originator_ip, orig, orig_len);
    return r;
}

bgpkt_evpn_route EvpnType5(const bgpkt_rd &rd, const uint8_t esi[10],
                           uint32_t tag, const uint8_t *prefix,
                           uint8_t prefix_len, int is_v6,
                           const uint8_t *gateway, uint8_t gateway_len,
                           uint32_t label) {
    bgpkt_evpn_route r;
    memset(&r, 0, sizeof(r));
    r.type = 5;
    r.u.ip_prefix.rd = rd;
    memcpy(r.u.ip_prefix.esi, esi, 10);
    r.u.ip_prefix.ethernet_tag = tag;
    r.u.ip_prefix.prefix_len = prefix_len;
    r.u.ip_prefix.prefix_is_v6 = is_v6;
    memcpy(r.u.ip_prefix.prefix_addr, prefix, is_v6 ? 16 : 4);
    r.u.ip_prefix.gateway_len = gateway_len;
    memcpy(r.u.ip_prefix.gateway, gateway, gateway_len);
    r.u.ip_prefix.label = Label(label, 0, 1);
    return r;
}

bgpkt_evpn_route EvpnType6(const bgpkt_rd &rd, uint32_t tag,
                           const uint8_t *src, uint8_t src_len,
                           const uint8_t *grp, uint8_t grp_len,
                           const uint8_t *orig, uint8_t orig_len,
                           uint8_t flags) {
    bgpkt_evpn_route r;
    memset(&r, 0, sizeof(r));
    r.type = 6;
    r.u.smet.rd = rd;
    r.u.smet.ethernet_tag = tag;
    r.u.smet.source_ip_len = src_len;
    if (src_len > 0) {
        memcpy(r.u.smet.source_ip, src, src_len);
    }
    r.u.smet.group_ip_len = grp_len;
    if (grp_len > 0) {
        memcpy(r.u.smet.group_ip, grp, grp_len);
    }
    r.u.smet.originator_ip_len = orig_len;
    memcpy(r.u.smet.originator_ip, orig, orig_len);
    r.u.smet.flags = flags;
    return r;
}

/* One EVPN route on the wire: type + length + payload. */
std::vector<uint8_t> EvpnRouteWire(uint8_t type,
                                   const std::vector<uint8_t> &payload) {
    std::vector<uint8_t> out = {type,
                                static_cast<uint8_t>(payload.size())};
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

/* One EVPN MP_REACH attribute value: AFI 25, SAFI 70, 4-byte next
 * hop 10.0.0.1, then the given NLRI bytes. */
std::vector<uint8_t> EvpnReachValue(const std::vector<uint8_t> &nlri) {
    return MpReachValue(25, 70, {0x0A, 0x00, 0x00, 0x01}, nlri);
}

/* A complete UPDATE with ORIGIN + AS_PATH + the given EVPN
 * MP_REACH value. */
std::vector<uint8_t> EvpnReachUpdate(const std::vector<uint8_t> &nlri) {
    return MakeUpdate(
        Concat3(Origin(), AsPath(), Attr(0x80, 14, EvpnReachValue(nlri))));
}

}  // namespace

TEST(Evpn, ReachDecodes) {
    const bgpkt_evpn_route *routes;
    const uint8_t esi1[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    const uint8_t esi2[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0A};
    bgpkt_msg *msg = DecodeOk(kUpdateMpReachEvpn,
                              sizeof(kUpdateMpReachEvpn));
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_UPDATE);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 25);
    EXPECT_EQ(reach->safi, 70);
    ASSERT_NE(reach->next_hop, nullptr);
    EXPECT_EQ(reach->next_hop_len, 4u);
    EXPECT_EQ(reach->next_hop[0], 0x0A);
    EXPECT_EQ(reach->next_hop[3], 0x01);
    EXPECT_EQ(reach->link_local_next_hop, nullptr);
    ASSERT_NE(reach->evpn, nullptr);
    ASSERT_EQ(reach->evpn_count, 5u);
    EXPECT_EQ(reach->evpn_discarded, 1u);
    routes = reach->evpn;

    EXPECT_EQ(routes[0].type, 1);
    ExpectRd(routes[0].u.ead.rd, 0,
             {0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64});
    EXPECT_EQ(memcmp(routes[0].u.ead.esi, esi1, 10), 0);
    EXPECT_EQ(routes[0].u.ead.ethernet_tag, 100u);
    EXPECT_EQ(routes[0].u.ead.label.label, 500u);
    EXPECT_EQ(routes[0].u.ead.label.traffic_class, 0u);
    EXPECT_NE(routes[0].u.ead.label.bottom_of_stack, 0);

    EXPECT_EQ(routes[1].type, 2);
    ExpectRd(routes[1].u.mac_ip.rd, 1,
             {0xC0, 0x00, 0x02, 0x00, 0x00, 0x07});
    EXPECT_EQ(routes[1].u.mac_ip.ethernet_tag, 200u);
    EXPECT_EQ(memcmp(routes[1].u.mac_ip.esi, kZeroEsi, 10), 0);
    const uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0x01};
    EXPECT_EQ(memcmp(routes[1].u.mac_ip.mac, mac, 6), 0);
    EXPECT_EQ(routes[1].u.mac_ip.ip_len, 4);
    const uint8_t ip[4] = {0xC0, 0x00, 0x02, 0x0A};
    EXPECT_EQ(memcmp(routes[1].u.mac_ip.ip, ip, 4), 0);
    EXPECT_EQ(routes[1].u.mac_ip.label1.label, 700u);
    EXPECT_NE(routes[1].u.mac_ip.label1.bottom_of_stack, 0);
    EXPECT_TRUE(routes[1].u.mac_ip.label2_present);
    EXPECT_EQ(routes[1].u.mac_ip.label2.label, 800u);

    EXPECT_EQ(routes[2].type, 3);
    ExpectRd(routes[2].u.imet.rd, 0,
             {0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64});
    EXPECT_EQ(routes[2].u.imet.ethernet_tag, 300u);
    EXPECT_EQ(routes[2].u.imet.originator_ip_len, 4);
    const uint8_t orig[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(memcmp(routes[2].u.imet.originator_ip, orig, 4), 0);

    EXPECT_EQ(routes[3].type, 5);
    ExpectRd(routes[3].u.ip_prefix.rd, 0,
             {0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64});
    EXPECT_EQ(routes[3].u.ip_prefix.ethernet_tag, 400u);
    EXPECT_EQ(memcmp(routes[3].u.ip_prefix.esi, esi2, 10), 0);
    EXPECT_EQ(routes[3].u.ip_prefix.prefix_is_v6, 0);
    EXPECT_EQ(routes[3].u.ip_prefix.prefix_len, 24);
    const uint8_t pfx[4] = {0xC6, 0x33, 0x64, 0x00};
    EXPECT_EQ(memcmp(routes[3].u.ip_prefix.prefix_addr, pfx, 4), 0);
    EXPECT_EQ(routes[3].u.ip_prefix.gateway_len, 4);
    EXPECT_EQ(memcmp(routes[3].u.ip_prefix.gateway, orig, 4), 0);
    EXPECT_EQ(routes[3].u.ip_prefix.label.label, 900u);

    EXPECT_EQ(routes[4].type, 6);
    ExpectRd(routes[4].u.smet.rd, 0,
             {0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64});
    EXPECT_EQ(routes[4].u.smet.ethernet_tag, 500u);
    EXPECT_EQ(routes[4].u.smet.source_ip_len, 4);
    const uint8_t src[4] = {0xCB, 0x00, 0x71, 0x01};
    EXPECT_EQ(memcmp(routes[4].u.smet.source_ip, src, 4), 0);
    EXPECT_EQ(routes[4].u.smet.group_ip_len, 4);
    const uint8_t grp[4] = {0xE0, 0x00, 0x00, 0x01};
    EXPECT_EQ(memcmp(routes[4].u.smet.group_ip, grp, 4), 0);
    EXPECT_EQ(routes[4].u.smet.originator_ip_len, 4);
    EXPECT_EQ(memcmp(routes[4].u.smet.originator_ip, orig, 4), 0);
    EXPECT_EQ(routes[4].u.smet.flags, 0x04);

    /* Round-trip: the stored MP_REACH bytes re-encode verbatim,
     * including the discarded unknown route. */
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachEvpn,
                                   kUpdateMpReachEvpn +
                                       sizeof(kUpdateMpReachEvpn)));
    bgpkt_msg_free(msg);
}

TEST(Evpn, UnreachDecodes) {
    const bgpkt_evpn_route *routes;
    const uint8_t esi1[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    bgpkt_msg *msg = DecodeOk(kUpdateMpUnreachEvpn,
                              sizeof(kUpdateMpUnreachEvpn));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 25);
    EXPECT_EQ(unreach->safi, 70);
    ASSERT_NE(unreach->evpn, nullptr);
    ASSERT_EQ(unreach->evpn_count, 2u);
    EXPECT_EQ(unreach->evpn_discarded, 0u);
    routes = unreach->evpn;

    EXPECT_EQ(routes[0].type, 2);
    ExpectRd(routes[0].u.mac_ip.rd, 0,
             {0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64});
    EXPECT_EQ(routes[0].u.mac_ip.ethernet_tag, 200u);
    EXPECT_EQ(memcmp(routes[0].u.mac_ip.esi, esi1, 10), 0);
    const uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0x02};
    EXPECT_EQ(memcmp(routes[0].u.mac_ip.mac, mac, 6), 0);
    EXPECT_EQ(routes[0].u.mac_ip.ip_len, 0);
    EXPECT_EQ(routes[0].u.mac_ip.label1.label, 700u);
    EXPECT_FALSE(routes[0].u.mac_ip.label2_present);

    EXPECT_EQ(routes[1].type, 4);
    ExpectRd(routes[1].u.es.rd, 0,
             {0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64});
    EXPECT_EQ(memcmp(routes[1].u.es.esi, esi1, 10), 0);
    EXPECT_EQ(routes[1].u.es.originator_ip_len, 16);
    const uint8_t orig6[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    EXPECT_EQ(memcmp(routes[1].u.es.originator_ip, orig6, 16), 0);

    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpUnreachEvpn,
                                   kUpdateMpUnreachEvpn +
                                       sizeof(kUpdateMpUnreachEvpn)));
    bgpkt_msg_free(msg);
}

TEST(Evpn, ReachNhLen8Rejected) {
    /* EVPN with an 8-byte next hop: not 4 or 16. The NH-len byte is
     * at value offset 3; the MP_REACH value starts at 39. */
    const std::vector<uint8_t> nh = {0x0A, 0, 0, 0x01, 0, 0, 0, 0};
    std::vector<uint8_t> nlri = EvpnRouteWire(1, kRd0);
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14, MpReachValue(25, 70, nh, nlri)));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Evpn, ReachType1ZeroEsi) {
    std::vector<uint8_t> payload = kRd0;
    payload.insert(payload.end(), kZeroEsi, kZeroEsi + 10);
    payload.insert(payload.end(), {0, 0, 0, 100});
    payload.insert(payload.end(), {0x00, 0x1F, 0x41});
    DecodeFailsAt(EvpnReachUpdate(EvpnRouteWire(1, payload)),
                  BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Evpn, ReachType2BadMacLen) {
    /* Full-length type 2 payload (32 bytes) whose MAC length byte
     * is 47, not 48. */
    std::vector<uint8_t> payload = kRd0;
    payload.insert(payload.end(), kZeroEsi, kZeroEsi + 10);
    payload.insert(payload.end(), {0, 0, 0, 200, 47});
    payload.insert(payload.end(), {0x02, 0, 0, 0, 0, 0x01});
    payload.insert(payload.end(), {0});
    payload.insert(payload.end(), {0x00, 0x2B, 0xC1});
    DecodeFailsAt(EvpnReachUpdate(EvpnRouteWire(2, payload)),
                  BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Evpn, ReachType5WrongLength) {
    std::vector<uint8_t> payload = kRd0;
    const uint8_t esi[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0A};
    payload.insert(payload.end(), esi, esi + 10);
    payload.insert(payload.end(), {0, 0, 0, 100, 24});
    payload.insert(payload.end(), {0xC6, 0x33, 0x64, 0x00});
    payload.insert(payload.end(), {0xC0, 0x00, 0x02, 0x01});
    payload.insert(payload.end(), {0x00, 0x38, 0x41});
    payload.push_back(0); /* 35 bytes, not 34 */
    DecodeFailsAt(EvpnReachUpdate(EvpnRouteWire(5, payload)),
                  BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Evpn, ReachType6BadShape) {
    std::vector<uint8_t> payload = kRd0;
    payload.insert(payload.end(), {0, 0, 1, 0xF4});
    payload.insert(payload.end(), {32, 0xCB, 0x00, 0x71, 0x01});
    payload.insert(payload.end(), {0}); /* wildcard group */
    payload.insert(payload.end(), {32, 0xC0, 0x00, 0x02, 0x01});
    payload.insert(payload.end(), {0});
    DecodeFailsAt(EvpnReachUpdate(EvpnRouteWire(6, payload)),
                  BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Evpn, ReachTruncatedRoute) {
    /* Route length byte claims 25 payload bytes; only 10 follow. */
    std::vector<uint8_t> nlri = {1, 25};
    nlri.insert(nlri.end(), 10, 0);
    DecodeFailsAt(EvpnReachUpdate(nlri), BGPKT_ERR_TRUNCATED, 48);
}

TEST(Evpn, ReachMissingOrigin) {
    /* MP_REACH with NLRI but no ORIGIN. The attribute block ends at
     * offset 71 (9-byte AS_PATH + 39-byte MP_REACH after the 23-byte
     * header). */
    std::vector<uint8_t> payload = kRd0;
    const uint8_t esi[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    payload.insert(payload.end(), esi, esi + 10);
    payload.insert(payload.end(), {0, 0, 0, 100});
    payload.insert(payload.end(), {0x00, 0x1F, 0x41});
    std::vector<uint8_t> attrs = Concat(
        AsPath(),
        Attr(0x80, 14,
             EvpnReachValue(EvpnRouteWire(1, payload))));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 71);
}

TEST(Evpn, ReachType6FlagsNotProfiled) {
    /* RFC 9251 announcement flag profiles are not validated: a
     * wildcard-source/wildcard-group route with flags 0xFF decodes. */
    std::vector<uint8_t> payload = kRd0;
    payload.insert(payload.end(), {0, 0, 1, 0xF4});
    payload.insert(payload.end(), {0}); /* wildcard source */
    payload.insert(payload.end(), {0}); /* wildcard group */
    payload.insert(payload.end(), {32, 0xC0, 0x00, 0x02, 0x01});
    payload.insert(payload.end(), {0xFF});
    bgpkt_msg *msg =
        DecodeOkVec(EvpnReachUpdate(EvpnRouteWire(6, payload)));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->evpn_count, 1u);
    EXPECT_EQ(reach->evpn[0].type, 6);
    EXPECT_EQ(reach->evpn[0].u.smet.flags, 0xFF);
    bgpkt_msg_free(msg);
}

TEST(Evpn, SetReachEvpn) {
    const uint8_t esi1[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    const uint8_t esi2[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0A};
    const uint8_t zero_esi[10] = {0};
    const uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0x01};
    const uint8_t ip[4] = {0xC0, 0x00, 0x02, 0x0A};
    const uint8_t orig[4] = {0xC0, 0x00, 0x02, 0x01};
    const uint8_t pfx[4] = {0xC6, 0x33, 0x64, 0x00};
    const uint8_t src[4] = {0xCB, 0x00, 0x71, 0x01};
    const uint8_t grp[4] = {0xE0, 0x00, 0x00, 0x01};
    const bgpkt_rd rd0 = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
    const bgpkt_rd rd1 = Rd(1, 0xC0, 0x00, 0x02, 0x00, 0x00, 0x07);
    bgpkt_evpn_route routes[5];
    routes[0] = EvpnType1(rd0, esi1, 100, 500);
    routes[1] = EvpnType2(rd1, zero_esi, 200, mac, ip, 4, 700, 1, 800);
    routes[2] = EvpnType3(rd0, 300, orig, 4);
    routes[3] = EvpnType5(rd0, esi2, 400, pfx, 24, 0, orig, 4, 900);
    routes[4] = EvpnType6(rd0, 500, src, 4, grp, 4, orig, 4, 0x04);
    const uint8_t nh[4] = {0x0A, 0, 0, 0x01};
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, routes, 5),
              BGPKT_OK);
    /* Encodes exactly like kUpdateMpReachEvpn minus the discarded
     * unknown type 9 route (5 bytes at the end), except the three
     * length fields, which shrink by 5: the message total, the
     * path-attribute total, and the MP_REACH value length. */
    std::vector<uint8_t> expected(kUpdateMpReachEvpn,
                                  kUpdateMpReachEvpn +
                                      sizeof(kUpdateMpReachEvpn) - 5);
    expected[17] = 202; /* message total length */
    expected[22] = 179; /* path attribute length */
    expected[38] = 163; /* MP_REACH value length */
    EXPECT_EQ(Encode(msg), expected);
    /* Round-trips through decode with the same typed view. */
    std::vector<uint8_t> wire = Encode(msg);
    bgpkt_msg *msg2 = DecodeOkVec(wire);
    ASSERT_NE(msg2, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg2);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->evpn_count, 5u);
    EXPECT_EQ(reach->evpn_discarded, 0u);
    EXPECT_EQ(reach->evpn[4].u.smet.flags, 0x04);
    bgpkt_msg_free(msg);
    bgpkt_msg_free(msg2);
}

TEST(Evpn, SetUnreachEvpn) {
    const uint8_t esi1[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    const uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0x02};
    const uint8_t orig6[16] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    const bgpkt_rd rd0 = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
    bgpkt_evpn_route routes[2];
    routes[0] = EvpnType2(rd0, esi1, 200, mac, NULL, 0, 700, 0, 0);
    routes[1] = EvpnType4(rd0, esi1, orig6, 16);
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_unreach_evpn(msg, routes, 2),
              BGPKT_OK);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpUnreachEvpn,
                                   kUpdateMpUnreachEvpn +
                                       sizeof(kUpdateMpUnreachEvpn)));
    bgpkt_msg_free(msg);
}

TEST(Evpn, SetReachDuplicate) {
    const uint8_t esi1[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    const bgpkt_rd rd0 = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
    const uint8_t nh[4] = {0x0A, 0, 0, 0x01};
    bgpkt_evpn_route r = EvpnType1(rd0, esi1, 100, 500);
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, &r, 1),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, &r, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Evpn, SetReachBadRoutes) {
    const uint8_t esi1[10] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
    const uint8_t zero_esi[10] = {0};
    const uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0x01};
    const uint8_t orig[4] = {0xC0, 0x00, 0x02, 0x01};
    const uint8_t pfx[4] = {0xC6, 0x33, 0x64, 0x00};
    const uint8_t src[4] = {0xCB, 0x00, 0x71, 0x01};
    const uint8_t gw16[16] = {0xC0, 0x00, 0x02, 0x01};
    const bgpkt_rd rd0 = Rd(0, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64);
    const uint8_t nh[4] = {0x0A, 0, 0, 0x01};
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);

    bgpkt_evpn_route bad;
    memset(&bad, 0, sizeof(bad));
    bad.type = 9;
    EXPECT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, &bad, 1),
              BGPKT_ERR_INVALID);

    bad = EvpnType1(rd0, zero_esi, 100, 500);
    EXPECT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);

    bad = EvpnType2(rd0, esi1, 200, mac, NULL, 8, 700, 0, 0);
    EXPECT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);

    bad = EvpnType5(rd0, esi1, 400, pfx, 24, 0, gw16, 16, 900);
    EXPECT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);

    bad = EvpnType6(rd0, 500, src, 4, NULL, 0, orig, 4, 0);
    EXPECT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);

    const uint8_t nh8[8] = {0x0A, 0, 0, 0x01};
    bad = EvpnType1(rd0, esi1, 100, 500);
    EXPECT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh8, 8, &bad, 1),
              BGPKT_ERR_INVALID);

    const uint8_t zero_nh[4] = {0};
    EXPECT_EQ(bgpkt_update_set_mp_reach_evpn(msg, zero_nh, 4, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Evpn, SetReachRawRejectsEvpn) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nh[4] = {0x0A, 0, 0, 0x01};
    const uint8_t nlri[2] = {1, 0};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 25, 70, nh, 4, nlri,
                                            sizeof(nlri)),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 25, 70, nlri,
                                              sizeof(nlri)),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

TEST(Evpn, SetReachEmptyIsEndOfRib) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    const uint8_t nh[4] = {0x0A, 0, 0, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_evpn(msg, nh, 4, NULL, 0),
              BGPKT_OK);
    bgpkt_msg *msg2 = DecodeOkVec(Encode(msg));
    ASSERT_NE(msg2, nullptr);
    EXPECT_NE(bgpkt_update_mp_reach(msg2), nullptr);
    bgpkt_msg_free(msg);
    bgpkt_msg_free(msg2);
}

/* --- FlowSpec --- */

namespace {

bgpkt_flowspec_component FsPrefix(uint8_t type, uint8_t len, uint8_t a,
                                 uint8_t b, uint8_t c, uint8_t d) {
    bgpkt_flowspec_component comp;
    memset(&comp, 0, sizeof(comp));
    comp.type = type;
    comp.prefix_addr[0] = a;
    comp.prefix_addr[1] = b;
    comp.prefix_addr[2] = c;
    comp.prefix_addr[3] = d;
    comp.prefix_len = len;
    return comp;
}

bgpkt_flowspec_numeric FsNum(int and_bit, int lt, int gt, int eq,
                             uint64_t value) {
    bgpkt_flowspec_numeric term;
    term.and_bit = and_bit;
    term.lt = lt;
    term.gt = gt;
    term.eq = eq;
    term.value = value;
    return term;
}

bgpkt_flowspec_bitmask FsMask(int and_bit, int not_bit, int match_bit,
                              uint16_t value) {
    bgpkt_flowspec_bitmask term;
    term.and_bit = and_bit;
    term.not_bit = not_bit;
    term.match_bit = match_bit;
    term.value = value;
    return term;
}

bgpkt_flowspec_component FsNumeric(
    uint8_t type, const bgpkt_flowspec_numeric *terms, size_t count) {
    bgpkt_flowspec_component comp;
    memset(&comp, 0, sizeof(comp));
    comp.type = type;
    comp.numeric = terms;
    comp.numeric_count = count;
    return comp;
}

bgpkt_flowspec_component FsBitmask(
    uint8_t type, const bgpkt_flowspec_bitmask *terms, size_t count) {
    bgpkt_flowspec_component comp;
    memset(&comp, 0, sizeof(comp));
    comp.type = type;
    comp.bitmask = terms;
    comp.bitmask_count = count;
    return comp;
}

/* One FlowSpec rule on the wire: 1-byte length prefix + payload. */
std::vector<uint8_t> FsRuleWire(const std::vector<uint8_t> &payload) {
    std::vector<uint8_t> out = {static_cast<uint8_t>(payload.size())};
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

/* One FlowSpec MP_REACH attribute value: AFI 1, SAFI 133, no next
 * hop, then the given NLRI bytes. */
std::vector<uint8_t> FsReachValue(const std::vector<uint8_t> &nlri) {
    return MpReachValue(1, 133, {}, nlri);
}

/* A complete UPDATE with ORIGIN + AS_PATH + the given FlowSpec
 * MP_REACH value. */
std::vector<uint8_t> FsReachUpdate(const std::vector<uint8_t> &nlri) {
    return MakeUpdate(
        Concat3(Origin(), AsPath(), Attr(0x80, 14, FsReachValue(nlri))));
}

void ExpectNumeric(const bgpkt_flowspec_numeric &term, int and_bit,
                   int lt, int gt, int eq, uint64_t value) {
    EXPECT_EQ(term.and_bit, and_bit);
    EXPECT_EQ(term.lt, lt);
    EXPECT_EQ(term.gt, gt);
    EXPECT_EQ(term.eq, eq);
    EXPECT_EQ(term.value, value);
}

void ExpectBitmask(const bgpkt_flowspec_bitmask &term, int and_bit,
                   int not_bit, int match_bit, uint16_t value) {
    EXPECT_EQ(term.and_bit, and_bit);
    EXPECT_EQ(term.not_bit, not_bit);
    EXPECT_EQ(term.match_bit, match_bit);
    EXPECT_EQ(term.value, value);
}

}  // namespace

TEST(Flowspec, ReachDecodes) {
    bgpkt_msg *msg = DecodeOk(kUpdateMpReachFlowspec,
                              sizeof(kUpdateMpReachFlowspec));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 133);
    EXPECT_EQ(reach->next_hop, nullptr);
    EXPECT_EQ(reach->next_hop_len, 0u);
    EXPECT_EQ(reach->link_local_next_hop, nullptr);
    ASSERT_NE(reach->flowspec, nullptr);
    ASSERT_EQ(reach->flowspec_count, 2u);
    const bgpkt_flowspec_rule *rules = reach->flowspec;

    ASSERT_EQ(rules[0].component_count, 5u);
    const bgpkt_flowspec_component *c = rules[0].components;
    EXPECT_EQ(c[0].type, 1);
    EXPECT_EQ(c[0].prefix_len, 24);
    EXPECT_EQ(c[0].prefix_addr[0], 0xC6);
    EXPECT_EQ(c[0].prefix_addr[1], 0x33);
    EXPECT_EQ(c[0].prefix_addr[2], 0x64);
    EXPECT_EQ(c[1].type, 2);
    EXPECT_EQ(c[1].prefix_len, 24);
    EXPECT_EQ(c[1].prefix_addr[0], 0xCB);
    EXPECT_EQ(c[1].prefix_addr[2], 0x71);
    EXPECT_EQ(c[2].type, 3);
    ASSERT_EQ(c[2].numeric_count, 1u);
    ExpectNumeric(c[2].numeric[0], 0, 0, 0, 1, 6);
    EXPECT_EQ(c[3].type, 5);
    ASSERT_EQ(c[3].numeric_count, 1u);
    ExpectNumeric(c[3].numeric[0], 0, 0, 0, 1, 80);
    EXPECT_EQ(c[4].type, 9);
    ASSERT_EQ(c[4].bitmask_count, 1u);
    ExpectBitmask(c[4].bitmask[0], 0, 0, 1, 0x02);

    ASSERT_EQ(rules[1].component_count, 3u);
    c = rules[1].components;
    EXPECT_EQ(c[0].type, 1);
    EXPECT_EQ(c[0].prefix_len, 25);
    EXPECT_EQ(c[0].prefix_addr[0], 0xC0);
    EXPECT_EQ(c[0].prefix_addr[2], 0x02);
    EXPECT_EQ(c[1].type, 10);
    ASSERT_EQ(c[1].numeric_count, 1u);
    ExpectNumeric(c[1].numeric[0], 0, 0, 1, 0, 1000);
    EXPECT_EQ(c[2].type, 12);
    ASSERT_EQ(c[2].bitmask_count, 1u);
    ExpectBitmask(c[2].bitmask[0], 0, 0, 0, 0x01);

    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachFlowspec,
                                   kUpdateMpReachFlowspec +
                                       sizeof(kUpdateMpReachFlowspec)));
    bgpkt_msg_free(msg);
}

TEST(Flowspec, UnreachDecodes) {
    bgpkt_msg *msg = DecodeOk(kUpdateMpUnreachFlowspec,
                              sizeof(kUpdateMpUnreachFlowspec));
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 1);
    EXPECT_EQ(unreach->safi, 133);
    ASSERT_NE(unreach->flowspec, nullptr);
    ASSERT_EQ(unreach->flowspec_count, 1u);
    const bgpkt_flowspec_rule *rules = unreach->flowspec;
    ASSERT_EQ(rules[0].component_count, 2u);
    const bgpkt_flowspec_component *c = rules[0].components;
    EXPECT_EQ(c[0].type, 1);
    EXPECT_EQ(c[0].prefix_len, 24);
    EXPECT_EQ(c[0].prefix_addr[0], 0xC6);
    EXPECT_EQ(c[1].type, 3);
    ASSERT_EQ(c[1].numeric_count, 1u);
    ExpectNumeric(c[1].numeric[0], 0, 0, 0, 1, 17);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpUnreachFlowspec,
                                   kUpdateMpUnreachFlowspec +
                                       sizeof(kUpdateMpUnreachFlowspec)));
    bgpkt_msg_free(msg);
}

TEST(Flowspec, ReachNhLen4Rejected) {
    /* FlowSpec carries no next hop: a 4-byte next hop is rejected.
     * The NH-len byte is at value offset 3; the MP_REACH value
     * starts at 39. */
    std::vector<uint8_t> nlri = FsRuleWire(
        {0x01, 0x18, 0xC6, 0x33, 0x64, 0x03, 0x81, 0x06});
    std::vector<uint8_t> attrs = Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14,
             MpReachValue(1, 133, {0x0A, 0x00, 0x00, 0x01}, nlri)));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Flowspec, ReachOutOfOrder) {
    /* Destination port (5) before IP protocol (3). The rule starts
     * at value offset 6; the MP_REACH value starts at 39. */
    std::vector<uint8_t> payload = {0x05, 0x81, 0x50,
                                    0x03, 0x81, 0x06};
    DecodeFailsAt(FsReachUpdate(FsRuleWire(payload)),
                  BGPKT_ERR_BAD_PREFIX, 45);
}

TEST(Flowspec, ReachDuplicateType) {
    /* Two IP protocol (3) components. */
    std::vector<uint8_t> payload = {0x03, 0x81, 0x06,
                                    0x03, 0x81, 0x11};
    DecodeFailsAt(FsReachUpdate(FsRuleWire(payload)),
                  BGPKT_ERR_BAD_PREFIX, 45);
}

TEST(Flowspec, ReachUnknownComponent) {
    /* Component type 14 cannot be skipped: components carry no
     * length. */
    std::vector<uint8_t> payload = {0x0E, 0x00};
    DecodeFailsAt(FsReachUpdate(FsRuleWire(payload)),
                  BGPKT_ERR_BAD_PREFIX, 45);
}

TEST(Flowspec, ReachEmptyRule) {
    /* A zero-length rule has no components. */
    std::vector<uint8_t> nlri = {0x00};
    DecodeFailsAt(FsReachUpdate(nlri), BGPKT_ERR_BAD_PREFIX, 45);
}

TEST(Flowspec, ReachTruncatedRule) {
    /* The rule length prefix claims 20 bytes; only 5 follow. */
    std::vector<uint8_t> nlri = {0x14, 0x01, 0x18, 0xC6, 0x33, 0x64};
    DecodeFailsAt(FsReachUpdate(nlri), BGPKT_ERR_TRUNCATED, 44);
}

TEST(Flowspec, ReachNumericNoEndOfList) {
    /* The numeric list ends with the rule, without an end-of-list
     * term. */
    std::vector<uint8_t> payload = {0x03, 0x01, 0x06};
    DecodeFailsAt(FsReachUpdate(FsRuleWire(payload)),
                  BGPKT_ERR_TRUNCATED, 48);
}

TEST(Flowspec, ReachBitmaskBadLength) {
    /* A bitmask term with length code 2 (4-byte value) is malformed. */
    std::vector<uint8_t> payload = {0x09, 0xA0, 0x00, 0x00, 0x00, 0x00};
    DecodeFailsAt(FsReachUpdate(FsRuleWire(payload)),
                  BGPKT_ERR_BAD_PREFIX, 46);
}

TEST(Flowspec, ReachPrefixLen33) {
    std::vector<uint8_t> payload = {0x01, 0x21, 0xC0, 0x00, 0x02, 0x00};
    DecodeFailsAt(FsReachUpdate(FsRuleWire(payload)),
                  BGPKT_ERR_BAD_PREFIX, 46);
}

TEST(Flowspec, ReachPrefixTrailingBits) {
    /* 192.0.2.64/25: a bit beyond /25 is set. */
    std::vector<uint8_t> payload = {0x01, 0x19, 0xC0, 0x00, 0x02, 0x40};
    DecodeFailsAt(FsReachUpdate(FsRuleWire(payload)),
                  BGPKT_ERR_BAD_PREFIX, 46);
}

TEST(Flowspec, ReachMissingOrigin) {
    /* MP_REACH with NLRI but no ORIGIN. The attribute block ends at
     * offset 46 (9-byte AS_PATH + 14-byte MP_REACH after the 23-byte
     * header). */
    std::vector<uint8_t> nlri = FsRuleWire(
        {0x01, 0x18, 0xC6, 0x33, 0x64});
    std::vector<uint8_t> attrs = Concat(
        AsPath(), Attr(0x80, 14, FsReachValue(nlri)));
    DecodeFailsAt(MakeUpdate(attrs), BGPKT_ERR_BAD_ATTRIBUTE, 46);
}

TEST(Flowspec, SetReachFlowspec) {
    bgpkt_flowspec_numeric proto = FsNum(0, 0, 0, 1, 6);
    bgpkt_flowspec_numeric dport = FsNum(0, 0, 0, 1, 80);
    bgpkt_flowspec_bitmask tcp = FsMask(0, 0, 1, 0x02);
    bgpkt_flowspec_numeric plen = FsNum(0, 0, 1, 0, 1000);
    bgpkt_flowspec_bitmask frag = FsMask(0, 0, 0, 0x01);
    bgpkt_flowspec_component rule1[5];
    bgpkt_flowspec_component rule2[3];
    rule1[0] = FsPrefix(1, 24, 0xC6, 0x33, 0x64, 0x00);
    rule1[1] = FsPrefix(2, 24, 0xCB, 0x00, 0x71, 0x00);
    rule1[2] = FsNumeric(3, &proto, 1);
    rule1[3] = FsNumeric(5, &dport, 1);
    rule1[4] = FsBitmask(9, &tcp, 1);
    rule2[0] = FsPrefix(1, 25, 0xC0, 0x00, 0x02, 0x00);
    rule2[1] = FsNumeric(10, &plen, 1);
    rule2[2] = FsBitmask(12, &frag, 1);
    bgpkt_flowspec_rule rules[2];
    rules[0].components = rule1;
    rules[0].component_count = 5;
    rules[1].components = rule2;
    rules[1].component_count = 3;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, rules, 2),
              BGPKT_OK);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpReachFlowspec,
                                   kUpdateMpReachFlowspec +
                                       sizeof(kUpdateMpReachFlowspec)));
    /* Round-trips through decode with the same typed view. */
    std::vector<uint8_t> wire = Encode(msg);
    bgpkt_msg *msg2 = DecodeOkVec(wire);
    ASSERT_NE(msg2, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg2);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->flowspec_count, 2u);
    EXPECT_EQ(reach->flowspec[1].components[1].numeric[0].value, 1000u);
    bgpkt_msg_free(msg);
    bgpkt_msg_free(msg2);
}

TEST(Flowspec, SetUnreachFlowspec) {
    bgpkt_flowspec_numeric proto = FsNum(0, 0, 0, 1, 17);
    bgpkt_flowspec_component rule[2];
    rule[0] = FsPrefix(1, 24, 0xC6, 0x33, 0x64, 0x00);
    rule[1] = FsNumeric(3, &proto, 1);
    bgpkt_flowspec_rule rules[1];
    rules[0].components = rule;
    rules[0].component_count = 2;
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_unreach_flowspec(msg, rules, 1),
              BGPKT_OK);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kUpdateMpUnreachFlowspec,
                                   kUpdateMpUnreachFlowspec +
                                       sizeof(kUpdateMpUnreachFlowspec)));
    bgpkt_msg_free(msg);
}

TEST(Flowspec, SetReachDuplicate) {
    bgpkt_flowspec_numeric proto = FsNum(0, 0, 0, 1, 6);
    bgpkt_flowspec_component rule[2];
    rule[0] = FsPrefix(1, 24, 0xC6, 0x33, 0x64, 0x00);
    rule[1] = FsNumeric(3, &proto, 1);
    bgpkt_flowspec_rule rules[1];
    rules[0].components = rule;
    rules[0].component_count = 2;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, rules, 1),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, rules, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Flowspec, SetReachBadRules) {
    bgpkt_flowspec_numeric proto = FsNum(0, 0, 0, 1, 6);
    bgpkt_flowspec_numeric proto2 = FsNum(0, 0, 0, 1, 17);
    bgpkt_flowspec_component rule[3];
    bgpkt_flowspec_rule bad;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);

    /* Unknown component type. */
    rule[0] = FsPrefix(1, 24, 0xC6, 0x33, 0x64, 0x00);
    memset(&rule[1], 0, sizeof(rule[1]));
    rule[1].type = 14;
    bad.components = rule;
    bad.component_count = 2;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, &bad, 1),
              BGPKT_ERR_INVALID);

    /* Empty rule. */
    bad.components = rule;
    bad.component_count = 0;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, &bad, 1),
              BGPKT_ERR_INVALID);

    /* Out-of-order components. */
    rule[0] = FsNumeric(3, &proto, 1);
    rule[1] = FsPrefix(1, 24, 0xC6, 0x33, 0x64, 0x00);
    bad.components = rule;
    bad.component_count = 2;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);

    /* Duplicate component type. */
    rule[0] = FsNumeric(3, &proto, 1);
    rule[1] = FsNumeric(3, &proto2, 1);
    bad.components = rule;
    bad.component_count = 2;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);

    /* Empty numeric list. */
    rule[0] = FsPrefix(1, 24, 0xC6, 0x33, 0x64, 0x00);
    rule[1] = FsNumeric(3, NULL, 0);
    bad.components = rule;
    bad.component_count = 2;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);

    /* IPv6 prefix in the IPv4-only setter. */
    rule[0] = FsPrefix(1, 24, 0xC6, 0x33, 0x64, 0x00);
    rule[0].prefix_is_v6 = 1;
    rule[1] = FsNumeric(3, &proto, 1);
    bad.components = rule;
    bad.component_count = 2;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, &bad, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);

    /* Trailing bits in the prefix. */
    rule[0] = FsPrefix(1, 25, 0xC0, 0x00, 0x02, 0x40);
    rule[1] = FsNumeric(3, &proto, 1);
    bad.components = rule;
    bad.component_count = 2;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, &bad, 1),
              BGPKT_ERR_BAD_PREFIX);

    /* Prefix length over 32. */
    rule[0] = FsPrefix(1, 33, 0xC0, 0x00, 0x02, 0x00);
    rule[1] = FsNumeric(3, &proto, 1);
    bad.components = rule;
    bad.component_count = 2;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, &bad, 1),
              BGPKT_ERR_BAD_PREFIX);
    bgpkt_msg_free(msg);
}

TEST(Flowspec, SetReachRawRejectsFlowspec) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nlri[2] = {1, 0};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 133, NULL, 0, nlri,
                                            sizeof(nlri)),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 1, 133, nlri,
                                              sizeof(nlri)),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

TEST(Flowspec, SetReachEmptyIsEndOfRib) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, NULL, 0),
              BGPKT_OK);
    bgpkt_msg *msg2 = DecodeOkVec(Encode(msg));
    ASSERT_NE(msg2, nullptr);
    EXPECT_NE(bgpkt_update_mp_reach(msg2), nullptr);
    bgpkt_msg_free(msg);
    bgpkt_msg_free(msg2);
}

TEST(Flowspec, SetReachLongRuleTwoByteLength) {
    /* 120 port terms: the rule payload is 241 bytes, so the length
     * prefix is the 2-byte 0xF000 | 241 form. */
    bgpkt_flowspec_numeric terms[120];
    bgpkt_flowspec_component rule[1];
    bgpkt_flowspec_rule rules[1];
    size_t i;
    for (i = 0; i < 120; i++) {
        terms[i] = FsNum(0, 0, 0, 1, i);
    }
    rule[0] = FsNumeric(4, terms, 120);
    rules[0].components = rule;
    rules[0].component_count = 1;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, rules, 1),
              BGPKT_OK);
    std::vector<uint8_t> wire = Encode(msg);
    /* The 2-byte length prefix 0xF0 0xF1 sits at the start of the
     * NLRI: header 23 + ORIGIN 4 + AS_PATH 9 + attr header 3 +
     * value header 5. */
    ASSERT_GT(wire.size(), 46u);
    EXPECT_EQ(wire[44], 0xF0);
    EXPECT_EQ(wire[45], 0xF1);
    bgpkt_msg *msg2 = DecodeOkVec(wire);
    ASSERT_NE(msg2, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg2);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->flowspec_count, 1u);
    ASSERT_EQ(reach->flowspec[0].component_count, 1u);
    ASSERT_EQ(reach->flowspec[0].components[0].numeric_count, 120u);
    EXPECT_EQ(reach->flowspec[0].components[0].numeric[0].value, 0u);
    EXPECT_EQ(reach->flowspec[0].components[0].numeric[119].value,
              119u);
    EXPECT_EQ(Encode(msg2), wire);
    bgpkt_msg_free(msg);
    bgpkt_msg_free(msg2);
}

/* IPv6 FlowSpec (AFI 2, SAFI 133, RFC 8956): same rule shape as
 * IPv4, but prefix components carry 128-bit addresses plus an
 * offset byte. */

std::vector<uint8_t> FsReachValue6(const std::vector<uint8_t> &nlri) {
    return MpReachValue(2, 133, {}, nlri);
}

std::vector<uint8_t> FsReachUpdate6(const std::vector<uint8_t> &nlri) {
    return MakeUpdate(
        Concat3(Origin(), AsPath(), Attr(0x80, 14, FsReachValue6(nlri))));
}

std::vector<uint8_t> FsUnreachValue6(const std::vector<uint8_t> &nlri) {
    std::vector<uint8_t> v;
    v.push_back(0);
    v.push_back(2);
    v.push_back(133);
    v.insert(v.end(), nlri.begin(), nlri.end());
    return v;
}

std::vector<uint8_t> FsUnreachUpdate6(const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 15, FsUnreachValue6(nlri))));
}

/* One IPv6 prefix component for a builder rule. */
bgpkt_flowspec_component FsPrefix6(uint8_t type, uint8_t len,
                                   uint8_t offset,
                                   const uint8_t *addr, size_t addr_len) {
    bgpkt_flowspec_component comp;
    memset(&comp, 0, sizeof(comp));
    comp.type = type;
    comp.prefix_is_v6 = 1;
    comp.prefix_len = len;
    comp.prefix_offset = offset;
    memcpy(comp.prefix_addr, addr, addr_len);
    return comp;
}

TEST(Flowspec6, ReachDecodes) {
    /* Destination 2001:db8::/64 offset 0 + IP protocol = 6. */
    std::vector<uint8_t> payload = {0x01, 0x40, 0x00, 0x20, 0x01,
                                    0x0d, 0xb8, 0x00, 0x00, 0x00,
                                    0x00, 0x03, 0x81, 0x06};
    std::vector<uint8_t> wire =
        FsReachUpdate6(FsRuleWire(payload));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 2);
    EXPECT_EQ(reach->safi, 133);
    EXPECT_EQ(reach->next_hop, nullptr);
    EXPECT_EQ(reach->next_hop_len, 0u);
    ASSERT_NE(reach->flowspec, nullptr);
    ASSERT_EQ(reach->flowspec_count, 1u);
    ASSERT_EQ(reach->flowspec[0].component_count, 2u);
    const bgpkt_flowspec_component *c =
        reach->flowspec[0].components;
    EXPECT_EQ(c[0].type, 1);
    EXPECT_EQ(c[0].prefix_is_v6, 1);
    EXPECT_EQ(c[0].prefix_len, 64);
    EXPECT_EQ(c[0].prefix_offset, 0);
    EXPECT_EQ(c[0].prefix_addr[0], 0x20);
    EXPECT_EQ(c[0].prefix_addr[1], 0x01);
    EXPECT_EQ(c[0].prefix_addr[2], 0x0d);
    EXPECT_EQ(c[0].prefix_addr[3], 0xb8);
    EXPECT_EQ(c[0].prefix_addr[7], 0x00);
    EXPECT_EQ(c[1].type, 3);
    ASSERT_EQ(c[1].numeric_count, 1u);
    ExpectNumeric(c[1].numeric[0], 0, 0, 0, 1, 6);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Flowspec6, UnreachDecodes) {
    /* Source 2001:db8:1::/48 offset 16. */
    std::vector<uint8_t> payload = {0x02, 0x30, 0x10, 0x20, 0x01,
                                    0x0d, 0xb8, 0x00, 0x01};
    std::vector<uint8_t> wire =
        FsUnreachUpdate6(FsRuleWire(payload));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 2);
    EXPECT_EQ(unreach->safi, 133);
    ASSERT_NE(unreach->flowspec, nullptr);
    ASSERT_EQ(unreach->flowspec_count, 1u);
    ASSERT_EQ(unreach->flowspec[0].component_count, 1u);
    const bgpkt_flowspec_component *c =
        unreach->flowspec[0].components;
    EXPECT_EQ(c[0].type, 2);
    EXPECT_EQ(c[0].prefix_is_v6, 1);
    EXPECT_EQ(c[0].prefix_len, 48);
    EXPECT_EQ(c[0].prefix_offset, 16);
    EXPECT_EQ(c[0].prefix_addr[0], 0x20);
    EXPECT_EQ(c[0].prefix_addr[4], 0x00);
    EXPECT_EQ(c[0].prefix_addr[5], 0x01);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Flowspec6, ReachMultiDecodes) {
    /* Two rules: /32 destination, then /64 source + port &80 |=443. */
    std::vector<uint8_t> r1 =
        FsRuleWire({0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8});
    std::vector<uint8_t> r2 = FsRuleWire(
        {0x02, 0x40, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00,
         0x00, 0x04, 0x50, 0x00, 0x50, 0x91, 0x01, 0xbb});
    std::vector<uint8_t> wire = FsReachUpdate6(Concat(r1, r2));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->flowspec_count, 2u);
    ASSERT_EQ(reach->flowspec[0].component_count, 1u);
    EXPECT_EQ(reach->flowspec[0].components[0].prefix_len, 32);
    EXPECT_EQ(reach->flowspec[0].components[0].prefix_is_v6, 1);
    ASSERT_EQ(reach->flowspec[1].component_count, 2u);
    const bgpkt_flowspec_component *c =
        reach->flowspec[1].components;
    EXPECT_EQ(c[0].type, 2);
    EXPECT_EQ(c[0].prefix_len, 64);
    EXPECT_EQ(c[1].type, 4);
    ASSERT_EQ(c[1].numeric_count, 2u);
    ExpectNumeric(c[1].numeric[0], 1, 0, 0, 0, 80);
    ExpectNumeric(c[1].numeric[1], 0, 0, 0, 1, 443);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Flowspec6, ReachOffsetPreserved) {
    /* Destination 2001:db8::1/128 offset 5 + TCP flags match 0x02. */
    const uint8_t addr[16] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00,
                              0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                              0x00, 0x00, 0x00, 0x01};
    std::vector<uint8_t> payload = {0x01, 0x80, 0x05};
    payload.insert(payload.end(), addr, addr + 16);
    payload.push_back(0x09);
    payload.push_back(0x81);
    payload.push_back(0x02);
    std::vector<uint8_t> wire =
        FsReachUpdate6(FsRuleWire(payload));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->flowspec_count, 1u);
    ASSERT_EQ(reach->flowspec[0].component_count, 2u);
    const bgpkt_flowspec_component *c =
        reach->flowspec[0].components;
    EXPECT_EQ(c[0].prefix_len, 128);
    EXPECT_EQ(c[0].prefix_offset, 5);
    EXPECT_EQ(c[0].prefix_addr[15], 0x01);
    EXPECT_EQ(c[1].type, 9);
    ASSERT_EQ(c[1].bitmask_count, 1u);
    ExpectBitmask(c[1].bitmask[0], 0, 0, 1, 0x02);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Flowspec6, ReachTrailingBitsRejected) {
    /* 2001:db8::1/63: a bit beyond /63 is set. The oracle masks
     * it; bgpkt rejects it (same as the IPv4 trailing vector). */
    std::vector<uint8_t> payload = {0x01, 0x3f, 0x00, 0x20, 0x01,
                                    0x0d, 0xb8, 0x00, 0x00, 0x00,
                                    0x01};
    DecodeFailsAt(FsReachUpdate6(FsRuleWire(payload)),
                  BGPKT_ERR_BAD_PREFIX, 46);
}

TEST(Flowspec6, SetReachFlowspec6) {
    const uint8_t addr[8] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00,
                             0x00, 0x00};
    bgpkt_flowspec_numeric proto = FsNum(0, 0, 0, 1, 6);
    bgpkt_flowspec_component rule[2];
    bgpkt_flowspec_rule rules[1];
    rule[0] = FsPrefix6(1, 64, 0, addr, 8);
    rule[1] = FsNumeric(3, &proto, 1);
    rules[0].components = rule;
    rules[0].component_count = 2;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_reach_flowspec6(msg, rules, 1),
              BGPKT_OK);
    std::vector<uint8_t> payload = {0x01, 0x40, 0x00, 0x20, 0x01,
                                    0x0d, 0xb8, 0x00, 0x00, 0x00,
                                    0x00, 0x03, 0x81, 0x06};
    EXPECT_EQ(Encode(msg), FsReachUpdate6(FsRuleWire(payload)));
    std::vector<uint8_t> wire = Encode(msg);
    bgpkt_msg *msg2 = DecodeOkVec(wire);
    ASSERT_NE(msg2, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg2);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 2);
    EXPECT_EQ(reach->safi, 133);
    ASSERT_EQ(reach->flowspec_count, 1u);
    EXPECT_EQ(reach->flowspec[0].components[0].prefix_offset, 0);
    EXPECT_EQ(reach->flowspec[0].components[0].prefix_is_v6, 1);
    bgpkt_msg_free(msg);
    bgpkt_msg_free(msg2);
}

TEST(Flowspec6, SetUnreachFlowspec6) {
    const uint8_t addr[6] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01};
    bgpkt_flowspec_component rule[1];
    bgpkt_flowspec_rule rules[1];
    rule[0] = FsPrefix6(2, 48, 16, addr, 6);
    rules[0].components = rule;
    rules[0].component_count = 1;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_unreach_flowspec6(msg, rules, 1),
              BGPKT_OK);
    std::vector<uint8_t> payload = {0x02, 0x30, 0x10, 0x20, 0x01,
                                    0x0d, 0xb8, 0x00, 0x01};
    EXPECT_EQ(Encode(msg), FsUnreachUpdate6(FsRuleWire(payload)));
    bgpkt_msg_free(msg);
}

TEST(Flowspec6, SetReachWrongFamilyPrefix) {
    /* A v6 prefix under the IPv4 setter, and a v4 prefix under
     * the IPv6 setter, are both rejected. */
    const uint8_t addr6[8] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00,
                              0x00, 0x00};
    bgpkt_flowspec_component rule6[1];
    bgpkt_flowspec_component rule4[1];
    bgpkt_flowspec_rule rules[1];
    rule6[0] = FsPrefix6(1, 64, 0, addr6, 8);
    rules[0].components = rule6;
    rules[0].component_count = 1;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec(msg, rules, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    rule4[0] = FsPrefix(1, 24, 0xC6, 0x33, 0x64, 0x00);
    rules[0].components = rule4;
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec6(msg, rules, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Flowspec6, SetReachRawRejectsFlowspec6) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nlri[2] = {1, 0};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 2, 133, NULL, 0, nlri,
                                            sizeof(nlri)),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 2, 133, nlri,
                                              sizeof(nlri)),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

TEST(Flowspec6, SetReachDuplicate6) {
    const uint8_t addr[8] = {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00,
                             0x00, 0x00};
    bgpkt_flowspec_component rule[1];
    bgpkt_flowspec_rule rules[1];
    rule[0] = FsPrefix6(1, 64, 0, addr, 8);
    rules[0].components = rule;
    rules[0].component_count = 1;
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    ASSERT_EQ(bgpkt_update_set_mp_reach_flowspec6(msg, rules, 1),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_mp_reach_flowspec6(msg, rules, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}
