/* bgpkt BGP-LS tests (AFI 16388, SAFI 71, RFC 9552): typed NLRI
 * (Node / Link / Prefix descriptors) and the BGP-LS Attribute
 * (type 29). Decode, accessors, encode round-trip, builders, and
 * the hostile-input rejections. */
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

/* One BGP-LS TLV: 2-byte type + 2-byte length + value. */
std::vector<uint8_t> Tlv(uint16_t type,
                         const std::vector<uint8_t> &value) {
    std::vector<uint8_t> out;
    out.push_back((uint8_t)(type >> 8));
    out.push_back((uint8_t)(type & 0xFF));
    out.push_back((uint8_t)(value.size() >> 8));
    out.push_back((uint8_t)(value.size() & 0xFF));
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

/* One known BGP-LS NLRI: type + total length + protocol ID +
 * 8-byte identifier + descriptor TLVs. */
std::vector<uint8_t> Nlri(uint16_t type, uint8_t protocol_id,
                          uint64_t identifier,
                          const std::vector<uint8_t> &descriptors) {
    std::vector<uint8_t> payload;
    payload.push_back(protocol_id);
    for (int i = 7; i >= 0; i--) {
        payload.push_back((uint8_t)(identifier >> (i * 8)));
    }
    payload.insert(payload.end(), descriptors.begin(),
                   descriptors.end());
    std::vector<uint8_t> out;
    out.push_back((uint8_t)(type >> 8));
    out.push_back((uint8_t)(type & 0xFF));
    out.push_back((uint8_t)(payload.size() >> 8));
    out.push_back((uint8_t)(payload.size() & 0xFF));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

/* One unknown BGP-LS NLRI: type + total length + opaque payload. */
std::vector<uint8_t> NlriRaw(uint16_t type,
                             const std::vector<uint8_t> &payload) {
    std::vector<uint8_t> out;
    out.push_back((uint8_t)(type >> 8));
    out.push_back((uint8_t)(type & 0xFF));
    out.push_back((uint8_t)(payload.size() >> 8));
    out.push_back((uint8_t)(payload.size() & 0xFF));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

std::vector<uint8_t> BgplsReachValue(
    const std::vector<uint8_t> &nh,
    const std::vector<uint8_t> &nlri) {
    return MpReachValue(16388, 71, nh, nlri);
}

std::vector<uint8_t> BgplsUnreachValue(
    const std::vector<uint8_t> &nlri) {
    return MpUnreachValue(16388, 71, nlri);
}

std::vector<uint8_t> BgplsReachUpdate(
    const std::vector<uint8_t> &nh,
    const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 14, BgplsReachValue(nh, nlri))));
}

std::vector<uint8_t> BgplsUnreachUpdate(
    const std::vector<uint8_t> &nlri) {
    return MakeUpdate(Concat3(Origin(), AsPath(),
                              Attr(0x80, 15, BgplsUnreachValue(nlri))));
}

std::vector<uint8_t> BgplsAttrUpdate(
    const std::vector<uint8_t> &value) {
    return MakeUpdate(
        Concat3(Origin(), AsPath(), Attr(0x80, 29, value)));
}

/* Node NLRI (type 1, IS-IS L1, identifier 0): a single Local
 * Node Descriptors container (256) holding an AS sub-TLV (512), a
 * BGP-LS ID sub-TLV (513) and an IGP Router-ID sub-TLV (515).
 * 512/513 are sub-TLVs, not top-level descriptors. */
std::vector<uint8_t> NodeNlri() {
    std::vector<uint8_t> subs = Concat3(
        Tlv(512, {0x00, 0x00, 0xFD, 0xE9}),
        Tlv(513, {0x00, 0x00, 0x00, 0x01}),
        Tlv(515, {0x0A, 0x00, 0x00, 0x01}));
    return Nlri(1, 1, 0, Tlv(256, subs));
}

/* Link NLRI (type 2, OSPFv2, identifier 1): local/remote link
 * identifiers (258), IPv4 interface (259) and neighbor (260),
 * MT-ID (263). */
std::vector<uint8_t> LinkNlri() {
    std::vector<uint8_t> descs = Concat2(
        Concat2(
            Tlv(258,
                {0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04}),
            Tlv(259, {0xC0, 0x00, 0x02, 0x01})),
        Concat2(Tlv(260, {0xC0, 0x00, 0x02, 0x02}),
                Tlv(263, {0x00, 0x00})));
    return Nlri(2, 2, 1, descs);
}

/* IPv4 Prefix NLRI (type 3, IS-IS L1): MT-ID (263), OSPF route
 * type (264), IP reachability 192.0.2.0/24 (265). */
std::vector<uint8_t> Prefix4Nlri() {
    std::vector<uint8_t> descs = Concat3(
        Tlv(263, {0x00, 0x00}), Tlv(264, {0x01}),
        Tlv(265, {0x18, 0xC0, 0x00, 0x02}));
    return Nlri(3, 1, 0, descs);
}

/* IPv6 Prefix NLRI (type 4, OSPFv2): IP reachability
 * 2001:db8::/64 (265). */
std::vector<uint8_t> Prefix6Nlri() {
    std::vector<uint8_t> descs = Tlv(
        265,
        {0x40, 0x20, 0x01, 0x0D, 0xB8, 0x00, 0x00, 0x00, 0x00});
    return Nlri(4, 2, 0, descs);
}

const std::array<uint8_t, 4> kNhV4 = {0xC0, 0x00, 0x02, 0x01};

TEST(Bgpls, ReachNodeDecodes) {
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, NodeNlri());
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->afi, 16388);
    EXPECT_EQ(reach->safi, 71);
    ASSERT_EQ(reach->next_hop_len, 4u);
    EXPECT_EQ(reach->next_hop[0], 0xC0);
    EXPECT_EQ(reach->next_hop[3], 0x01);
    ASSERT_NE(reach->bgpls, nullptr);
    ASSERT_EQ(reach->bgpls_count, 1u);
    EXPECT_EQ(reach->bgpls_discarded, 0u);
    const bgpkt_bgpls_nlri *n = &reach->bgpls[0];
    EXPECT_EQ(n->type, 1);
    EXPECT_EQ(n->protocol_id, 1);
    EXPECT_EQ(n->identifier, 0u);
    EXPECT_EQ(n->raw_len, 0u);
    ASSERT_EQ(n->descriptor_count, 1u);
    EXPECT_EQ(n->raw_descriptor_count, 0u);
    EXPECT_EQ(n->descriptors[0].type, 256);
    ASSERT_EQ(n->descriptors[0].sub_tlv_count, 3u);
    EXPECT_EQ(n->descriptors[0].raw_sub_tlv_count, 0u);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[0].type, 512);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[0].value_len, 4u);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[0].value[2], 0xFD);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[0].value[3], 0xE9);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[1].type, 513);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[1].value_len, 4u);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[1].value[3], 0x01);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[2].type, 515);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[2].value_len, 4u);
    EXPECT_EQ(n->descriptors[0].sub_tlvs[2].value[0], 0x0A);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, ReachLinkDecodes) {
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, LinkNlri());
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->bgpls_count, 1u);
    const bgpkt_bgpls_nlri *n = &reach->bgpls[0];
    EXPECT_EQ(n->type, 2);
    EXPECT_EQ(n->protocol_id, 2);
    EXPECT_EQ(n->identifier, 1u);
    ASSERT_EQ(n->descriptor_count, 4u);
    EXPECT_EQ(n->descriptors[0].type, 258);
    EXPECT_EQ(n->descriptors[0].value_len, 8u);
    EXPECT_EQ(n->descriptors[0].value[3], 0x03);
    EXPECT_EQ(n->descriptors[0].value[7], 0x04);
    EXPECT_EQ(n->descriptors[1].type, 259);
    EXPECT_EQ(n->descriptors[2].type, 260);
    EXPECT_EQ(n->descriptors[3].type, 263);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, ReachPrefix4Decodes) {
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, Prefix4Nlri());
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->bgpls_count, 1u);
    const bgpkt_bgpls_nlri *n = &reach->bgpls[0];
    EXPECT_EQ(n->type, 3);
    ASSERT_EQ(n->descriptor_count, 3u);
    EXPECT_EQ(n->descriptors[2].type, 265);
    EXPECT_EQ(n->descriptors[2].value_len, 4u);
    EXPECT_EQ(n->descriptors[2].value[0], 0x18);
    EXPECT_EQ(n->descriptors[2].value[1], 0xC0);
    EXPECT_EQ(n->descriptors[2].value[3], 0x02);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, ReachPrefix6Decodes) {
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, Prefix6Nlri());
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->bgpls_count, 1u);
    const bgpkt_bgpls_nlri *n = &reach->bgpls[0];
    EXPECT_EQ(n->type, 4);
    ASSERT_EQ(n->descriptor_count, 1u);
    EXPECT_EQ(n->descriptors[0].type, 265);
    EXPECT_EQ(n->descriptors[0].value_len, 9u);
    EXPECT_EQ(n->descriptors[0].value[0], 0x40);
    EXPECT_EQ(n->descriptors[0].value[1], 0x20);
    EXPECT_EQ(n->descriptors[0].value[2], 0x01);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, ReachUnknownTypeDecodes) {
    /* Type 99 is not defined by RFC 9552: the payload is carried
     * verbatim, never dropped. */
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()},
        NlriRaw(99, {0xDE, 0xAD, 0xBE, 0xEF}));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->bgpls_count, 1u);
    const bgpkt_bgpls_nlri *n = &reach->bgpls[0];
    EXPECT_EQ(n->type, 99);
    EXPECT_EQ(n->descriptor_count, 0u);
    EXPECT_EQ(n->raw_len, 4u);
    EXPECT_EQ(n->raw[0], 0xDE);
    EXPECT_EQ(n->raw[3], 0xEF);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, ReachMultiDecodes) {
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()},
        Concat2(NodeNlri(), LinkNlri()));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->bgpls_count, 2u);
    EXPECT_EQ(reach->bgpls[0].type, 1);
    EXPECT_EQ(reach->bgpls[1].type, 2);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, ReachOutOfOrderDiscarded) {
    /* Descriptors 512 then 256 violate the canonical order
     * (RFC 9552 section 5.2.1): the NLRI is dropped and counted,
     * the session survives. The encode drops the NLRI too, so no
     * round-trip equality is asserted here. */
    std::vector<uint8_t> descs = Concat2(
        Tlv(512, {0x00, 0x00, 0xFD, 0xE9}),
        Tlv(256, Tlv(512, {0x00, 0x00, 0xFD, 0xE9})));
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, Nlri(1, 1, 0, descs));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->bgpls_count, 0u);
    EXPECT_EQ(reach->bgpls_discarded, 1u);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, ReachTruncatedNlriHeader) {
    /* NLRI section ends after 2 bytes: no room for a header. */
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, {0x00, 0x01});
    DecodeFailsAt(wire, BGPKT_ERR_TRUNCATED, 48);
}

TEST(Bgpls, ReachTruncatedNlriPayload) {
    /* Total length 0x20 but only 5 payload bytes follow. */
    std::vector<uint8_t> nlri = {0x00, 0x01, 0x00, 0x20,
                                 0x01, 0x00, 0x00, 0x00, 0x00};
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, nlri);
    DecodeFailsAt(wire, BGPKT_ERR_TRUNCATED, 48);
}

TEST(Bgpls, ReachShortPayload) {
    /* Known type 1 with a 5-byte payload: below the 9-byte header. */
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()},
        NlriRaw(1, {0x01, 0x00, 0x00, 0x00, 0x00}));
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 52);
}

TEST(Bgpls, ReachTruncatedDescriptor) {
    /* Descriptor TLV header truncated after 2 bytes. */
    std::vector<uint8_t> payload = {0x01};
    payload.insert(payload.end(), 8, 0x00);
    payload.push_back(0x01);
    payload.push_back(0x00);
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, NlriRaw(1, payload));
    DecodeFailsAt(wire, BGPKT_ERR_TRUNCATED, 61);
}

TEST(Bgpls, ReachTruncatedDescriptorValue) {
    /* Descriptor 512 claims 4 bytes, only 1 follows. */
    std::vector<uint8_t> payload = {0x01};
    payload.insert(payload.end(), 8, 0x00);
    payload.push_back(0x02);
    payload.push_back(0x00);
    payload.push_back(0x00);
    payload.push_back(0x04);
    payload.push_back(0x00);
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, NlriRaw(1, payload));
    DecodeFailsAt(wire, BGPKT_ERR_TRUNCATED, 65);
}

TEST(Bgpls, ReachTrailingPrefixBits) {
    /* 265: /25 with the 26th bit set (last byte 0x81). */
    std::vector<uint8_t> descs = Tlv(
        265, {0x19, 0xC0, 0x00, 0x02, 0x81});
    std::vector<uint8_t> wire = BgplsReachUpdate(
        {kNhV4.begin(), kNhV4.end()}, Nlri(3, 1, 0, descs));
    DecodeFailsAt(wire, BGPKT_ERR_BAD_PREFIX, 65);
}

TEST(Bgpls, ReachWrongNextHopLen) {
    std::vector<uint8_t> nh(8, 0x01);
    std::vector<uint8_t> wire =
        BgplsReachUpdate(nh, NodeNlri());
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 42);
}

TEST(Bgpls, ReachZeroNextHop) {
    std::vector<uint8_t> nh(4, 0x00);
    std::vector<uint8_t> wire =
        BgplsReachUpdate(nh, NodeNlri());
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 43);
}

TEST(Bgpls, UnreachDecodes) {
    std::vector<uint8_t> wire =
        BgplsUnreachUpdate(LinkNlri());
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->afi, 16388);
    EXPECT_EQ(unreach->safi, 71);
    ASSERT_EQ(unreach->bgpls_count, 1u);
    EXPECT_EQ(unreach->bgpls[0].type, 2);
    EXPECT_EQ(unreach->bgpls[0].descriptor_count, 4u);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, UnreachOutOfOrderDiscarded) {
    std::vector<uint8_t> descs = Concat2(
        Tlv(512, {0x00, 0x00, 0xFD, 0xE9}),
        Tlv(256, Tlv(512, {0x00, 0x00, 0xFD, 0xE9})));
    std::vector<uint8_t> wire =
        BgplsUnreachUpdate(Nlri(1, 1, 0, descs));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    EXPECT_EQ(unreach->bgpls_count, 0u);
    EXPECT_EQ(unreach->bgpls_discarded, 1u);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, Safi72StaysRaw) {
    /* SAFI 72 (BGP-LS VPN) is not typed: the NLRI is carried as
     * validated raw bytes. */
    std::vector<uint8_t> wire = MakeUpdate(Concat3(
        Origin(), AsPath(),
        Attr(0x80, 14,
             MpReachValue(16388, 72, {kNhV4.begin(), kNhV4.end()},
                          {0x01, 0x02, 0x03}))));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    EXPECT_EQ(reach->safi, 72);
    EXPECT_EQ(reach->bgpls_count, 0u);
    EXPECT_EQ(reach->raw_len, 3u);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

/* BGP-LS Attribute (type 29) value: Node Flag Bits (1024), Node
 * Name (1025), TE Default Metric (1092), Prefix Metric (1155),
 * and an unknown TLV (9999) that must be carried and counted. */
std::vector<uint8_t> AttrValue() {
    std::vector<uint8_t> v = Concat2(
        Tlv(1024, {0x02}), Tlv(1025, {0x72, 0x31}));
    v = Concat2(v, Tlv(1092, {0x00, 0x00, 0x00, 0x0A}));
    v = Concat2(v, Tlv(1155, {0x00, 0x00, 0x00, 0x05}));
    v = Concat2(v, Tlv(9999, {0xAA, 0xBB}));
    return v;
}

TEST(Bgpls, AttrDecodes) {
    std::vector<uint8_t> wire = BgplsAttrUpdate(AttrValue());
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_bgpls_attr *attr = bgpkt_msg_bgpls_attr(msg);
    ASSERT_NE(attr, nullptr);
    ASSERT_EQ(attr->tlv_count, 5u);
    EXPECT_EQ(attr->raw_tlv_count, 1u);
    EXPECT_EQ(attr->tlvs[0].type, 1024);
    EXPECT_EQ(attr->tlvs[0].value_len, 1u);
    EXPECT_EQ(attr->tlvs[0].value[0], 0x02);
    EXPECT_EQ(attr->tlvs[1].type, 1025);
    EXPECT_EQ(attr->tlvs[1].value_len, 2u);
    EXPECT_EQ(attr->tlvs[1].value[0], 0x72);
    EXPECT_EQ(attr->tlvs[2].type, 1092);
    EXPECT_EQ(attr->tlvs[3].type, 1155);
    EXPECT_EQ(attr->tlvs[4].type, 9999);
    EXPECT_EQ(attr->tlvs[4].value_len, 2u);
    uint8_t u8 = 0;
    EXPECT_EQ(bgpkt_bgpls_tlv_u8(&attr->tlvs[0], &u8), BGPKT_OK);
    EXPECT_EQ(u8, 0x02);
    uint32_t u32 = 0;
    EXPECT_EQ(bgpkt_bgpls_tlv_u32(&attr->tlvs[2], &u32), BGPKT_OK);
    EXPECT_EQ(u32, 10u);
    EXPECT_EQ(bgpkt_bgpls_tlv_u32(&attr->tlvs[3], &u32), BGPKT_OK);
    EXPECT_EQ(u32, 5u);
    /* Wrong-length readers report BAD_ATTRIBUTE. */
    EXPECT_EQ(bgpkt_bgpls_tlv_u32(&attr->tlvs[0], &u32),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_bgpls_tlv_u16(&attr->tlvs[0], nullptr),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, AttrOnlyDecodes) {
    /* An UPDATE with only the BGP-LS Attribute and no NLRI needs
     * no ORIGIN or AS_PATH (the requirement is tied to NLRI). */
    std::vector<uint8_t> wire =
        MakeUpdate(Attr(0x80, 29, AttrValue()));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    EXPECT_NE(bgpkt_msg_bgpls_attr(msg), nullptr);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, AttrWrongFlags) {
    /* BGP-LS Attribute flags must be 0x80 (optional). */
    std::vector<uint8_t> wire = MakeUpdate(Concat3(
        Origin(), AsPath(), Attr(0x40, 29, AttrValue())));
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 36);
}

TEST(Bgpls, AttrTruncatedTlv) {
    /* TLV header truncated: only 2 bytes of the value remain. */
    std::vector<uint8_t> wire =
        BgplsAttrUpdate({0x04, 0x00});
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 39);
}

TEST(Bgpls, AttrTruncatedTlvValue) {
    /* TLV 1024 claims 4 bytes, only 1 follows. */
    std::vector<uint8_t> wire = BgplsAttrUpdate(
        {0x04, 0x00, 0x00, 0x04, 0x01});
    DecodeFailsAt(wire, BGPKT_ERR_BAD_ATTRIBUTE, 39);
}

TEST(Bgpls, AttrWrongLengthCarried) {
    /* RFC 9552 section 8.2.2: a known TLV with the wrong length
     * is carried verbatim on decode; the readers report it. */
    std::vector<uint8_t> wire = BgplsAttrUpdate(
        Tlv(1024, {0x01, 0x02}));
    bgpkt_msg *msg = DecodeOkVec(wire);
    ASSERT_NE(msg, nullptr);
    const bgpkt_bgpls_attr *attr = bgpkt_msg_bgpls_attr(msg);
    ASSERT_NE(attr, nullptr);
    ASSERT_EQ(attr->tlv_count, 1u);
    EXPECT_EQ(attr->raw_tlv_count, 0u);
    uint8_t u8 = 0;
    EXPECT_EQ(bgpkt_bgpls_tlv_u8(&attr->tlvs[0], &u8),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(Encode(msg), wire);
    bgpkt_msg_free(msg);
}

/* --- Builders --- */

TEST(Bgpls, SetReachBgpls) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t as_value[4] = {0x00, 0x00, 0xFD, 0xE9};
    const uint8_t id_value[4] = {0x00, 0x00, 0x00, 0x01};
    const uint8_t router_value[4] = {0x0A, 0x00, 0x00, 0x01};
    bgpkt_bgpls_tlv subs[3];
    subs[0].type = 512;
    subs[0].value = as_value;
    subs[0].value_len = 4;
    subs[1].type = 513;
    subs[1].value = id_value;
    subs[1].value_len = 4;
    subs[2].type = 515;
    subs[2].value = router_value;
    subs[2].value_len = 4;
    for (int i = 0; i < 3; i++) {
        subs[i].sub_tlvs = nullptr;
        subs[i].sub_tlv_count = 0;
        subs[i].raw_sub_tlv_count = 0;
    }
    bgpkt_bgpls_tlv descs[1];
    descs[0].type = 256;
    descs[0].value = nullptr;
    descs[0].value_len = 0;
    descs[0].sub_tlvs = subs;
    descs[0].sub_tlv_count = 3;
    descs[0].raw_sub_tlv_count = 0;
    /* The container's wire length is the encoded sub-TLVs, not
     * zero: the builder computes it from the sub-TLVs. */
    bgpkt_bgpls_nlri nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.type = 1;
    nlri.protocol_id = 1;
    nlri.identifier = 0;
    nlri.descriptors = descs;
    nlri.descriptor_count = 1;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_bgpls(msg, nh, 4, &nlri, 1),
              BGPKT_OK);
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    ASSERT_NE(reach, nullptr);
    ASSERT_EQ(reach->bgpls_count, 1u);
    EXPECT_EQ(reach->bgpls[0].descriptors[0].sub_tlv_count, 3u);
    EXPECT_EQ(Encode(msg), BgplsReachUpdate(
                               {kNhV4.begin(), kNhV4.end()},
                               NodeNlri()));
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetUnreachBgpls) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t mtid[2] = {0x00, 0x00};
    bgpkt_bgpls_tlv descs[1];
    descs[0].type = 263;
    descs[0].value = mtid;
    descs[0].value_len = 2;
    descs[0].sub_tlvs = nullptr;
    descs[0].sub_tlv_count = 0;
    descs[0].raw_sub_tlv_count = 0;
    bgpkt_bgpls_nlri nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.type = 3;
    nlri.protocol_id = 1;
    nlri.identifier = 0;
    nlri.descriptors = descs;
    nlri.descriptor_count = 1;
    ASSERT_EQ(bgpkt_update_set_mp_unreach_bgpls(msg, &nlri, 1),
              BGPKT_OK);
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    ASSERT_NE(unreach, nullptr);
    ASSERT_EQ(unreach->bgpls_count, 1u);
    EXPECT_EQ(unreach->bgpls[0].type, 3);
    EXPECT_EQ(unreach->bgpls[0].descriptors[0].type, 263);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetReachDuplicate) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    bgpkt_bgpls_nlri nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.type = 1;
    nlri.protocol_id = 1;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    ASSERT_EQ(bgpkt_update_set_mp_reach_bgpls(msg, nh, 4, &nlri, 1),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_mp_reach_bgpls(msg, nh, 4, &nlri, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetReachWrongDescriptorLength) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t short_value[4] = {0x00, 0x00, 0x00, 0x03};
    bgpkt_bgpls_tlv descs[1];
    descs[0].type = 258;
    descs[0].value = short_value;
    descs[0].value_len = 4;
    descs[0].sub_tlvs = nullptr;
    descs[0].sub_tlv_count = 0;
    descs[0].raw_sub_tlv_count = 0;
    bgpkt_bgpls_nlri nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.type = 2;
    nlri.protocol_id = 2;
    nlri.descriptors = descs;
    nlri.descriptor_count = 1;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_bgpls(msg, nh, 4, &nlri, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetReachOutOfOrder) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t as_value[4] = {0x00, 0x00, 0xFD, 0xE9};
    bgpkt_bgpls_tlv descs[2];
    descs[0].type = 512;
    descs[0].value = as_value;
    descs[0].value_len = 4;
    descs[0].sub_tlvs = nullptr;
    descs[0].sub_tlv_count = 0;
    descs[0].raw_sub_tlv_count = 0;
    descs[1].type = 256;
    descs[1].value = nullptr;
    descs[1].value_len = 0;
    descs[1].sub_tlvs = nullptr;
    descs[1].sub_tlv_count = 0;
    descs[1].raw_sub_tlv_count = 0;
    bgpkt_bgpls_nlri nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.type = 1;
    nlri.protocol_id = 1;
    nlri.descriptors = descs;
    nlri.descriptor_count = 2;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_bgpls(msg, nh, 4, &nlri, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetReachUnknownTypeWithDescriptors) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t as_value[4] = {0x00, 0x00, 0xFD, 0xE9};
    bgpkt_bgpls_tlv descs[1];
    descs[0].type = 512;
    descs[0].value = as_value;
    descs[0].value_len = 4;
    descs[0].sub_tlvs = nullptr;
    descs[0].sub_tlv_count = 0;
    descs[0].raw_sub_tlv_count = 0;
    bgpkt_bgpls_nlri nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.type = 99;
    nlri.descriptors = descs;
    nlri.descriptor_count = 1;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_bgpls(msg, nh, 4, &nlri, 1),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetReachKnownTypeWithRaw) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t raw[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    bgpkt_bgpls_nlri nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.type = 1;
    nlri.protocol_id = 1;
    nlri.raw = raw;
    nlri.raw_len = 4;
    const uint8_t nh[4] = {0xC0, 0x00, 0x02, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_bgpls(msg, nh, 4, &nlri, 1),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetReachRawRejectsBgpls) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t nlri[3] = {0x01, 0x02, 0x03};
    const uint8_t nh[4] = {0x0A, 0x00, 0x00, 0x01};
    EXPECT_EQ(bgpkt_update_set_mp_reach_raw(msg, 16388, 71, nh, 4,
                                            nlri, 3),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_update_set_mp_unreach_raw(msg, 16388, 71, nlri,
                                              3),
              BGPKT_ERR_INVALID);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetAttrBgpls) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t flags[1] = {0x02};
    const uint8_t name[2] = {0x72, 0x31};
    const uint8_t te[4] = {0x00, 0x00, 0x00, 0x0A};
    const uint8_t metric[4] = {0x00, 0x00, 0x00, 0x05};
    const uint8_t raw[2] = {0xAA, 0xBB};
    bgpkt_bgpls_tlv tlvs[5];
    tlvs[0].type = 1024;
    tlvs[0].value = flags;
    tlvs[0].value_len = 1;
    tlvs[1].type = 1025;
    tlvs[1].value = name;
    tlvs[1].value_len = 2;
    tlvs[2].type = 1092;
    tlvs[2].value = te;
    tlvs[2].value_len = 4;
    tlvs[3].type = 1155;
    tlvs[3].value = metric;
    tlvs[3].value_len = 4;
    tlvs[4].type = 9999;
    tlvs[4].value = raw;
    tlvs[4].value_len = 2;
    for (int i = 0; i < 5; i++) {
        tlvs[i].sub_tlvs = nullptr;
        tlvs[i].sub_tlv_count = 0;
        tlvs[i].raw_sub_tlv_count = 0;
    }
    ASSERT_EQ(bgpkt_update_set_bgpls_attr(msg, tlvs, 5), BGPKT_OK);
    const bgpkt_bgpls_attr *attr = bgpkt_msg_bgpls_attr(msg);
    ASSERT_NE(attr, nullptr);
    EXPECT_EQ(attr->tlv_count, 5u);
    EXPECT_EQ(attr->raw_tlv_count, 1u);
    EXPECT_EQ(Encode(msg), BgplsAttrUpdate(AttrValue()));
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetAttrDuplicate) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t flags[1] = {0x02};
    bgpkt_bgpls_tlv tlvs[1];
    tlvs[0].type = 1024;
    tlvs[0].value = flags;
    tlvs[0].value_len = 1;
    tlvs[0].sub_tlvs = nullptr;
    tlvs[0].sub_tlv_count = 0;
    tlvs[0].raw_sub_tlv_count = 0;
    ASSERT_EQ(bgpkt_update_set_bgpls_attr(msg, tlvs, 1), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_bgpls_attr(msg, tlvs, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetAttrWrongLength) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t flags[2] = {0x01, 0x02};
    bgpkt_bgpls_tlv tlvs[1];
    tlvs[0].type = 1024;
    tlvs[0].value = flags;
    tlvs[0].value_len = 2;
    tlvs[0].sub_tlvs = nullptr;
    tlvs[0].sub_tlv_count = 0;
    tlvs[0].raw_sub_tlv_count = 0;
    EXPECT_EQ(bgpkt_update_set_bgpls_attr(msg, tlvs, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Bgpls, SetAttrUnknownCarried) {
    bgpkt_msg *msg = NewUpdateWithOriginAsPath();
    ASSERT_NE(msg, nullptr);
    const uint8_t raw[2] = {0xAA, 0xBB};
    bgpkt_bgpls_tlv tlvs[1];
    tlvs[0].type = 9999;
    tlvs[0].value = raw;
    tlvs[0].value_len = 2;
    tlvs[0].sub_tlvs = nullptr;
    tlvs[0].sub_tlv_count = 0;
    tlvs[0].raw_sub_tlv_count = 0;
    ASSERT_EQ(bgpkt_update_set_bgpls_attr(msg, tlvs, 1), BGPKT_OK);
    const bgpkt_bgpls_attr *attr = bgpkt_msg_bgpls_attr(msg);
    ASSERT_NE(attr, nullptr);
    EXPECT_EQ(attr->tlv_count, 1u);
    EXPECT_EQ(attr->raw_tlv_count, 1u);
    bgpkt_msg_free(msg);
}

}  // namespace
