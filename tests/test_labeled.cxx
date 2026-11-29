/* bgpkt labeled-unicast tests (AFI 1/2, SAFI 4, RFC 8277): decode,
 * accessors, encode round-trip, builders, and the hostile-input
 * rejections. The wire layout is the VPN layout minus the Route
 * Distinguisher: length byte | label stack | prefix. */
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

/* One 3-byte label entry: label[20] | TC[3] | S[1]. */
std::vector<uint8_t> LabelBytes(uint32_t label, uint8_t tc, int bos) {
    uint32_t raw = ((label & 0xFFFFF) << 4) | ((tc & 7) << 1) |
                   (bos ? 1u : 0u);
    return {(uint8_t)((raw >> 16) & 0xFF), (uint8_t)((raw >> 8) & 0xFF),
            (uint8_t)(raw & 0xFF)};
}

bgpkt_mpls_label Label(uint32_t label, uint8_t tc, int bos) {
    bgpkt_mpls_label l;
    l.label = label;
    l.traffic_class = tc;
    l.bottom_of_stack = bos;
    return l;
}

/* One labeled NLRI entry: length byte | label bytes | prefix bytes
 * (prefix is length byte + address bytes, as in Prefix()). */
std::vector<uint8_t> LabeledNlri(
    const std::vector<uint8_t> &labels,
    const std::vector<uint8_t> &prefix) {
    std::vector<uint8_t> out;
    uint8_t prefix_len = prefix[0];
    out.push_back((uint8_t)(labels.size() * 8 + prefix_len));
    out.insert(out.end(), labels.begin(), labels.end());
    out.insert(out.end(), prefix.begin() + 1, prefix.end());
    return out;
}

/* One labeled withdraw NLRI entry: length byte | 0x800000 |
 * prefix bytes. */
std::vector<uint8_t> LabeledWithdrawNlri(
    const std::vector<uint8_t> &prefix) {
    std::vector<uint8_t> out;
    uint8_t prefix_len = prefix[0];
    out.push_back((uint8_t)(24 + prefix_len));
    out.push_back(0x80);
    out.push_back(0x00);
    out.push_back(0x00);
    out.insert(out.end(), prefix.begin() + 1, prefix.end());
    return out;
}

/* One IPv4 prefix: length byte + ceil(len/8) bytes. */
std::vector<uint8_t> Prefix4(uint8_t len,
                             const std::vector<uint8_t> &addr) {
    std::vector<uint8_t> out;
    out.push_back(len);
    out.insert(out.end(), addr.begin(), addr.end());
    return out;
}

/* One IPv6 prefix: length byte + ceil(len/8) bytes. */
std::vector<uint8_t> Prefix6(uint8_t len,
                             const std::vector<uint8_t> &addr) {
    std::vector<uint8_t> out;
    out.push_back(len);
    out.insert(out.end(), addr.begin(), addr.end());
    return out;
}

std::vector<uint8_t> LabeledReachUpdate4(
    const std::vector<uint8_t> &nh,
    const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 14,
                                   MpReachValue(1, 4, nh, nlri))));
}

std::vector<uint8_t> LabeledReachUpdate6(
    const std::vector<uint8_t> &nh,
    const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 14,
                                   MpReachValue(2, 4, nh, nlri))));
}

std::vector<uint8_t> LabeledUnreachUpdate4(
    const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 15, MpUnreachValue(1, 4, nlri))));
}

std::vector<uint8_t> LabeledUnreachUpdate6(
    const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 15, MpUnreachValue(2, 4, nlri))));
}

const std::array<uint8_t, 4> kNhV4 = {0xC0, 0x00, 0x02, 0x01};
const std::array<uint8_t, 16> kNhV6 = {0x20, 0x01, 0x0D, 0xB8, 0x00,
                                       0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x01};
const std::array<uint8_t, 16> kLlV6 = {0xFE, 0x80, 0x00, 0x00, 0x00,
                                       0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x01};

TEST(Labeled, ReachV4Decodes) {
    /* Label 100 (BOS) + 192.0.2.0/24. */
    std::vector<uint8_t> nlri = LabeledNlri(
        LabelBytes(100, 0, 1), Prefix4(24, {0xC0, 0x00, 0x02}));
    std::vector<uint8_t> wire = LabeledReachUpdate4(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 1);
    EXPECT_EQ(reach->safi, 4);
    ASSERT_EQ(reach->next_hop_len, 4u);
    EXPECT_EQ(reach->next_hop[0], 0xC0);
    ASSERT_EQ(reach->labeled4_count, 1u);
    ASSERT_NE(reach->labeled4, nullptr);
    EXPECT_EQ(reach->labeled4[0].label_count, 1u);
    EXPECT_EQ(reach->labeled4[0].labels[0].label, 100u);
    EXPECT_EQ(reach->labeled4[0].labels[0].traffic_class, 0);
    EXPECT_EQ(reach->labeled4[0].labels[0].bottom_of_stack, 1);
    EXPECT_EQ(reach->labeled4[0].prefix.len, 24);
    EXPECT_EQ(reach->labeled4[0].prefix.addr[0], 0xC0);
    EXPECT_EQ(reach->labeled4[0].prefix.addr[2], 0x02);
    EXPECT_EQ(reach->labeled6_count, 0u);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Labeled, ReachV4MultiLabelDecodes) {
    /* Labels 100, 200 (BOS), TC 3 on the second + 198.51.100.0/24. */
    std::vector<uint8_t> labels = Concat2(LabelBytes(100, 0, 0),
                                          LabelBytes(200, 3, 1));
    std::vector<uint8_t> nlri = LabeledNlri(
        labels, Prefix4(24, {0xC6, 0x33, 0x64}));
    std::vector<uint8_t> wire = LabeledReachUpdate4(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->labeled4_count, 1u);
    EXPECT_EQ(reach->labeled4[0].label_count, 2u);
    EXPECT_EQ(reach->labeled4[0].labels[0].label, 100u);
    EXPECT_EQ(reach->labeled4[0].labels[0].bottom_of_stack, 0);
    EXPECT_EQ(reach->labeled4[0].labels[1].label, 200u);
    EXPECT_EQ(reach->labeled4[0].labels[1].traffic_class, 3);
    EXPECT_EQ(reach->labeled4[0].labels[1].bottom_of_stack, 1);
    EXPECT_EQ(reach->labeled4[0].prefix.len, 24);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Labeled, ReachV6Decodes) {
    /* Label 16 (BOS, implicit-null) + 2001:db8::/64, 32-byte NH. */
    std::vector<uint8_t> nlri = LabeledNlri(
        LabelBytes(16, 0, 1),
        Prefix6(64, {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00}));
    std::vector<uint8_t> nh = {kNhV6.begin(), kNhV6.end()};
    nh.insert(nh.end(), kLlV6.begin(), kLlV6.end());
    std::vector<uint8_t> wire = LabeledReachUpdate6(nh, nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 2);
    EXPECT_EQ(reach->safi, 4);
    ASSERT_EQ(reach->next_hop_len, 32u);
    EXPECT_EQ(reach->next_hop[0], 0x20);
    ASSERT_NE(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->link_local_next_hop[0], 0xFE);
    EXPECT_EQ(reach->link_local_next_hop[1], 0x80);
    ASSERT_EQ(reach->labeled6_count, 1u);
    EXPECT_EQ(reach->labeled6[0].label_count, 1u);
    EXPECT_EQ(reach->labeled6[0].labels[0].label, 16u);
    EXPECT_EQ(reach->labeled6[0].prefix.len, 64);
    EXPECT_EQ(reach->labeled6[0].prefix.addr[0], 0x20);
    EXPECT_EQ(reach->labeled6[0].prefix.addr[3], 0xB8);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Labeled, ReachMultiDecodes) {
    std::vector<uint8_t> n1 = LabeledNlri(
        LabelBytes(100, 0, 1), Prefix4(24, {0xC0, 0x00, 0x02}));
    std::vector<uint8_t> n2 = LabeledNlri(
        LabelBytes(200, 0, 1), Prefix4(25, {0xC0, 0x00, 0x02, 0x80}));
    std::vector<uint8_t> wire = LabeledReachUpdate4(
        {kNhV4.begin(), kNhV4.end()}, Concat2(n1, n2));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->labeled4_count, 2u);
    EXPECT_EQ(reach->labeled4[0].prefix.len, 24);
    EXPECT_EQ(reach->labeled4[1].prefix.len, 25);
    EXPECT_EQ(reach->labeled4[1].labels[0].label, 200u);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Labeled, UnreachV4Decodes) {
    /* Compatibility field 0x800000: labels discarded. */
    std::vector<uint8_t> nlri =
        LabeledWithdrawNlri(Prefix4(24, {0xC0, 0x00, 0x02}));
    std::vector<uint8_t> wire = LabeledUnreachUpdate4(nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 1);
    EXPECT_EQ(unreach->safi, 4);
    ASSERT_EQ(unreach->labeled4_count, 1u);
    EXPECT_EQ(unreach->labeled4[0].label_count, 0u);
    EXPECT_EQ(unreach->labeled4[0].labels, nullptr);
    EXPECT_EQ(unreach->labeled4[0].prefix.len, 24);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Labeled, UnreachEchoedStackDiscarded) {
    /* GoBGP-style echo of the announced stack: labels discarded,
     * and the re-encode uses the compatibility field instead. */
    std::vector<uint8_t> nlri = LabeledNlri(
        LabelBytes(100, 0, 1), Prefix4(24, {0xC0, 0x00, 0x02}));
    std::vector<uint8_t> wire = LabeledUnreachUpdate4(nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    ASSERT_EQ(unreach->labeled4_count, 1u);
    EXPECT_EQ(unreach->labeled4[0].label_count, 0u);
    EXPECT_EQ(unreach->labeled4[0].prefix.len, 24);
    /* Attributes encode verbatim: the re-encode keeps the echoed
     * stack, it does not rewrite it to the compatibility field. */
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Labeled, UnreachZeroLabelDecodes) {
    /* GoBGP's 0x000000 withdraw label field: same as 0x800000. */
    std::vector<uint8_t> nlri;
    nlri.push_back(24 + 24);
    nlri.push_back(0x00);
    nlri.push_back(0x00);
    nlri.push_back(0x00);
    nlri.push_back(0xC0);
    nlri.push_back(0x00);
    nlri.push_back(0x02);
    std::vector<uint8_t> wire = LabeledUnreachUpdate4(nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    ASSERT_EQ(unreach->labeled4_count, 1u);
    EXPECT_EQ(unreach->labeled4[0].label_count, 0u);
    EXPECT_EQ(unreach->labeled4[0].prefix.len, 24);
    bgpkt_msg_free(msg);
}

TEST(Labeled, UnreachV6Decodes) {
    /* Compatibility field 0x800000 + 2001:db8::/64. */
    std::vector<uint8_t> nlri = LabeledWithdrawNlri(
        Prefix6(64, {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00}));
    std::vector<uint8_t> wire = LabeledUnreachUpdate6(nlri);
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 2);
    EXPECT_EQ(unreach->safi, 4);
    ASSERT_EQ(unreach->labeled6_count, 1u);
    EXPECT_EQ(unreach->labeled6[0].label_count, 0u);
    EXPECT_EQ(unreach->labeled6[0].prefix.len, 64);
    EXPECT_EQ(unreach->labeled6[0].prefix.addr[0], 0x20);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Labeled, ReachTrailingBitsRejected) {
    /* /25 with the 26th bit set (last byte 0x81). */
    std::vector<uint8_t> nlri = LabeledNlri(
        LabelBytes(100, 0, 1),
        Prefix4(25, {0xC0, 0x00, 0x02, 0x81}));
    std::vector<uint8_t> wire = LabeledReachUpdate4(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Labeled, ReachNoBottomOfStackRejected) {
    /* Two labels, neither with the S bit, total 48 bits. */
    std::vector<uint8_t> labels = Concat2(LabelBytes(100, 0, 0),
                                          LabelBytes(200, 0, 0));
    std::vector<uint8_t> nlri;
    nlri.push_back(48);
    nlri.insert(nlri.end(), labels.begin(), labels.end());
    std::vector<uint8_t> wire = LabeledReachUpdate4(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_PREFIX, 55);
}

TEST(Labeled, ReachShortLengthRejected) {
    /* Total length 16 bits: shorter than one label entry. */
    std::vector<uint8_t> nlri = {0x10, 0x00, 0x06};
    std::vector<uint8_t> wire = LabeledReachUpdate4(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Labeled, ReachPrefixTooLongRejected) {
    /* IPv4 prefix length 33. */
    std::vector<uint8_t> nlri = LabeledNlri(
        LabelBytes(100, 0, 1),
        Prefix4(33, {0xC0, 0x00, 0x02, 0x00, 0x00}));
    std::vector<uint8_t> wire = LabeledReachUpdate4(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_PREFIX, 48);
}

TEST(Labeled, ReachTruncatedRejected) {
    /* Length byte claims 48 bits, only 4 bytes follow. */
    std::vector<uint8_t> nlri = {0x30, 0x00, 0x06, 0x41, 0x18};
    std::vector<uint8_t> wire = LabeledReachUpdate4(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_TRUNCATED, 48);
}

TEST(Labeled, ReachWrongNextHopLen) {
    std::vector<uint8_t> nlri = LabeledNlri(
        LabelBytes(100, 0, 1), Prefix4(24, {0xC0, 0x00, 0x02}));
    std::vector<uint8_t> nh(8, 0x01);
    std::vector<uint8_t> wire = LabeledReachUpdate4(nh, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Labeled, ReachZeroNextHop) {
    std::vector<uint8_t> nlri = LabeledNlri(
        LabelBytes(100, 0, 1), Prefix4(24, {0xC0, 0x00, 0x02}));
    std::vector<uint8_t> nh(4, 0x00);
    std::vector<uint8_t> wire = LabeledReachUpdate4(nh, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 43);
}

/* --- Builders --- */

TEST(Labeled, SetReachLabeled4) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_mpls_label labels[1] = {Label(100, 0, 1)};
    bgpkt_labeled4_nlri entries[1];
    entries[0].labels = labels;
    entries[0].label_count = 1;
    memset(entries[0].prefix.addr, 0, 4);
    entries[0].prefix.addr[0] = 0xC0;
    entries[0].prefix.addr[1] = 0x00;
    entries[0].prefix.addr[2] = 0x02;
    entries[0].prefix.len = 24;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_labeled4(msg, nh, entries, 1),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->labeled4_count, 1u);
    EXPECT_EQ(reach->labeled4[0].labels[0].label, 100u);
    /* The view owns a copy: the labels pointer is not the caller's. */
    EXPECT_NE(reach->labeled4[0].labels, labels);
    std::vector<uint8_t> nlri = LabeledNlri(
        LabelBytes(100, 0, 1), Prefix4(24, {0xC0, 0x00, 0x02}));
    EXPECT_EQ(Encode(msg), LabeledReachUpdate4(
                               {kNhV4.begin(), kNhV4.end()}, nlri));
    bgpkt_msg_free(msg);
}

TEST(Labeled, SetReachLabeled6) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_mpls_label labels[2] = {Label(100, 0, 0), Label(200, 3, 1)};
    bgpkt_labeled6_nlri entries[1];
    entries[0].labels = labels;
    entries[0].label_count = 2;
    memset(entries[0].prefix.addr, 0, 16);
    entries[0].prefix.addr[0] = 0x20;
    entries[0].prefix.addr[1] = 0x01;
    entries[0].prefix.addr[2] = 0x0D;
    entries[0].prefix.addr[3] = 0xB8;
    entries[0].prefix.len = 64;
    const uint8_t nh[16] = {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x01};
    const uint8_t ll[16] = {0xFE, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_labeled6(msg, nh, ll, entries,
                                                 1),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->labeled6_count, 1u);
    EXPECT_EQ(reach->labeled6[0].label_count, 2u);
    EXPECT_EQ(reach->labeled6[0].labels[1].label, 200u);
    EXPECT_EQ(reach->labeled6[0].labels[1].traffic_class, 3);
    ASSERT_EQ(reach->next_hop_len, 32u);
    ASSERT_NE(reach->link_local_next_hop, nullptr);
    EXPECT_EQ(reach->link_local_next_hop[0], 0xFE);
    std::vector<uint8_t> labels_wire =
        Concat2(LabelBytes(100, 0, 0), LabelBytes(200, 3, 1));
    std::vector<uint8_t> nlri = LabeledNlri(
        labels_wire,
        Prefix6(64, {0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00}));
    std::vector<uint8_t> nh32 = {kNhV6.begin(), kNhV6.end()};
    nh32.insert(nh32.end(), kLlV6.begin(), kLlV6.end());
    EXPECT_EQ(Encode(msg), LabeledReachUpdate6(nh32, nlri));
    bgpkt_msg_free(msg);
}

TEST(Labeled, SetUnreachLabeled4) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_labeled4_nlri entries[1];
    entries[0].labels = nullptr;
    entries[0].label_count = 0;
    memset(entries[0].prefix.addr, 0, 4);
    entries[0].prefix.addr[0] = 0xC0;
    entries[0].prefix.addr[1] = 0x00;
    entries[0].prefix.addr[2] = 0x02;
    entries[0].prefix.len = 24;
    ASSERT_EQ(bgpkt_update_set_mp_unreach_labeled4(msg, entries, 1),
              BGPKT_OK);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    ASSERT_EQ(unreach->labeled4_count, 1u);
    EXPECT_EQ(unreach->labeled4[0].label_count, 0u);
    EXPECT_EQ(unreach->labeled4[0].prefix.len, 24);
    EXPECT_EQ(Encode(msg), LabeledUnreachUpdate4(LabeledWithdrawNlri(
                               Prefix4(24, {0xC0, 0x00, 0x02}))));
    bgpkt_msg_free(msg);
}

TEST(Labeled, SetReachDuplicate) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_mpls_label labels[1] = {Label(100, 0, 1)};
    bgpkt_labeled4_nlri entries[1];
    entries[0].labels = labels;
    entries[0].label_count = 1;
    memset(entries[0].prefix.addr, 0, 4);
    entries[0].prefix.addr[0] = 0xC0;
    entries[0].prefix.addr[1] = 0x00;
    entries[0].prefix.addr[2] = 0x02;
    entries[0].prefix.len = 24;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_labeled4(msg, nh, entries, 1),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_mp_reach_labeled4(msg, nh, entries, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Labeled, SetReachEmptyStack) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_labeled4_nlri entries[1];
    entries[0].labels = nullptr;
    entries[0].label_count = 0;
    memset(entries[0].prefix.addr, 0, 4);
    entries[0].prefix.addr[0] = 0xC0;
    entries[0].prefix.addr[1] = 0x00;
    entries[0].prefix.addr[2] = 0x02;
    entries[0].prefix.len = 24;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_labeled4(msg, nh, entries, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Labeled, SetReachBosNotLast) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_mpls_label labels[2] = {Label(100, 0, 1), Label(200, 0, 1)};
    bgpkt_labeled4_nlri entries[1];
    entries[0].labels = labels;
    entries[0].label_count = 2;
    memset(entries[0].prefix.addr, 0, 4);
    entries[0].prefix.addr[0] = 0xC0;
    entries[0].prefix.addr[1] = 0x00;
    entries[0].prefix.addr[2] = 0x02;
    entries[0].prefix.len = 24;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_labeled4(msg, nh, entries, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Labeled, SetReachLabelTooBig) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_mpls_label labels[1] = {Label(0x100000, 0, 1)};
    bgpkt_labeled4_nlri entries[1];
    entries[0].labels = labels;
    entries[0].label_count = 1;
    memset(entries[0].prefix.addr, 0, 4);
    entries[0].prefix.addr[0] = 0xC0;
    entries[0].prefix.addr[1] = 0x00;
    entries[0].prefix.addr[2] = 0x02;
    entries[0].prefix.len = 24;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_labeled4(msg, nh, entries, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Labeled, SetReachRawRejectsLabeled) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nlri[3] = {0x01, 0x02, 0x03};
    const uint8_t nh[4] = {0x0A, 0x00, 0x00, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 1, 4, nh, 4, nlri, 3),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 2, 4, nh, 4, nlri, 3),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 1, 4, nlri, 3),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 2, 4, nlri, 3),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

}  // namespace
