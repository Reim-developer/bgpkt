/* bgpkt UPDATE tests: withdrawn routes, NLRI, typed attributes,
 * raw attributes, AS_PATH (including AS_SET and repeated AS),
 * 4-octet AS mode, and the UPDATE builders. */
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

bgpkt_msg *DecodeOkAs4(const uint8_t *bytes, size_t len) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    bgpkt_decode_opts opts;
    memset(&err, 0, sizeof(err));
    memset(&opts, 0, sizeof(opts));
    opts.as4_octet = 1;
    EXPECT_EQ(bgpkt_decode_with_opts(bytes, len, nullptr, &opts, &msg,
                                     &err),
              BGPKT_OK)
        << "decode failed: " << err.message << " at " << err.offset;
    return msg;
}

void ExpectPrefix(const bgpkt_prefix *p, uint8_t a0, uint8_t a1,
                  uint8_t a2, uint8_t a3, uint8_t len) {
    ASSERT_NE(p, nullptr);
    EXPECT_EQ(p->addr[0], a0);
    EXPECT_EQ(p->addr[1], a1);
    EXPECT_EQ(p->addr[2], a2);
    EXPECT_EQ(p->addr[3], a3);
    EXPECT_EQ(p->len, len);
}

bgpkt_prefix MakePrefix(uint8_t a0, uint8_t a1, uint8_t a2, uint8_t a3,
                        uint8_t len) {
    bgpkt_prefix p;
    memset(&p, 0, sizeof(p));
    p.addr[0] = a0;
    p.addr[1] = a1;
    p.addr[2] = a2;
    p.addr[3] = a3;
    p.len = len;
    return p;
}

}  // namespace

TEST(Update, Basic) {
    bgpkt_msg *msg = DecodeOk(kUpdateBasic, sizeof(kUpdateBasic));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_UPDATE);
    EXPECT_EQ(bgpkt_update_withdrawn_count(msg), 1u);
    ExpectPrefix(bgpkt_update_withdrawn_at(msg, 0), 10, 0, 0, 0, 8);
    EXPECT_EQ(bgpkt_update_withdrawn_at(msg, 1), nullptr);
    EXPECT_EQ(bgpkt_update_nlri_count(msg), 1u);
    ExpectPrefix(bgpkt_update_nlri_at(msg, 0), 203, 0, 113, 0, 24);
    EXPECT_EQ(bgpkt_update_nlri_at(msg, 1), nullptr);
    uint8_t origin = 99;
    EXPECT_EQ(bgpkt_update_origin(msg, &origin), 1);
    EXPECT_EQ(origin, 0);
    const bgpkt_as_path *path = bgpkt_update_as_path(msg);
    ASSERT_NE(path, nullptr);
    EXPECT_EQ(path->count, 1u);
    EXPECT_EQ(path->as4, 0);
    ASSERT_NE(path->segments, nullptr);
    EXPECT_EQ(path->segments[0].type, BGPKT_AS_SEQUENCE);
    EXPECT_EQ(path->segments[0].count, 2u);
    EXPECT_EQ(path->segments[0].asns[0], 65001u);
    EXPECT_EQ(path->segments[0].asns[1], 65002u);
    const uint8_t *nh = bgpkt_update_next_hop(msg);
    ASSERT_NE(nh, nullptr);
    EXPECT_EQ(nh[0], 0xC0);
    EXPECT_EQ(nh[3], 0x01);
    uint32_t v = 0;
    EXPECT_EQ(bgpkt_update_med(msg, &v), 0);
    EXPECT_EQ(bgpkt_update_local_pref(msg, &v), 0);
    EXPECT_EQ(bgpkt_update_atomic_aggregate(msg), 0);
    uint32_t as = 0;
    uint8_t addr[4];
    EXPECT_EQ(bgpkt_update_aggregator(msg, &as, addr), 0);
    EXPECT_EQ(bgpkt_update_attr_count(msg), 3u);
    const bgpkt_attr *a0 = bgpkt_update_attr_at(msg, 0);
    ASSERT_NE(a0, nullptr);
    EXPECT_EQ(a0->flags, 0x40);
    EXPECT_EQ(a0->type, 1);
    EXPECT_EQ(a0->value_len, 1u);
    EXPECT_EQ(a0->value[0], 0);
    EXPECT_EQ(bgpkt_update_attr_at(msg, 3), nullptr);
    EXPECT_NE(bgpkt_update_find_attr(msg, 2), nullptr);
    EXPECT_EQ(bgpkt_update_find_attr(msg, 4), nullptr);
    bgpkt_msg_free(msg);
}

TEST(Update, WithdrawOnly) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateWithdrawOnly, sizeof(kUpdateWithdrawOnly));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_withdrawn_count(msg), 1u);
    ExpectPrefix(bgpkt_update_withdrawn_at(msg, 0), 192, 0, 2, 0, 24);
    EXPECT_EQ(bgpkt_update_nlri_count(msg), 0u);
    EXPECT_EQ(bgpkt_update_attr_count(msg), 0u);
    EXPECT_EQ(bgpkt_update_as_path(msg), nullptr);
    EXPECT_EQ(bgpkt_update_next_hop(msg), nullptr);
    bgpkt_msg_free(msg);
}

TEST(Update, Full) {
    bgpkt_msg *msg = DecodeOk(kUpdateFull, sizeof(kUpdateFull));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_withdrawn_count(msg), 0u);
    EXPECT_EQ(bgpkt_update_nlri_count(msg), 1u);
    ExpectPrefix(bgpkt_update_nlri_at(msg, 0), 198, 51, 100, 0, 24);
    uint8_t origin = 99;
    EXPECT_EQ(bgpkt_update_origin(msg, &origin), 1);
    EXPECT_EQ(origin, 0);
    const bgpkt_as_path *path = bgpkt_update_as_path(msg);
    ASSERT_NE(path, nullptr);
    EXPECT_EQ(path->count, 1u);
    EXPECT_EQ(path->segments[0].count, 1u);
    EXPECT_EQ(path->segments[0].asns[0], 64512u);
    const uint8_t *nh = bgpkt_update_next_hop(msg);
    ASSERT_NE(nh, nullptr);
    EXPECT_EQ(nh[0], 198);
    EXPECT_EQ(nh[1], 51);
    EXPECT_EQ(nh[2], 100);
    EXPECT_EQ(nh[3], 1);
    uint32_t v = 0;
    EXPECT_EQ(bgpkt_update_med(msg, &v), 1);
    EXPECT_EQ(v, 100u);
    EXPECT_EQ(bgpkt_update_local_pref(msg, &v), 1);
    EXPECT_EQ(v, 200u);
    EXPECT_EQ(bgpkt_update_atomic_aggregate(msg), 1);
    uint32_t as = 0;
    uint8_t addr[4];
    memset(addr, 0, sizeof(addr));
    EXPECT_EQ(bgpkt_update_aggregator(msg, &as, addr), 1);
    EXPECT_EQ(as, 64512u);
    EXPECT_EQ(addr[0], 198);
    EXPECT_EQ(addr[3], 1);
    EXPECT_EQ(bgpkt_update_attr_count(msg), 7u);
    bgpkt_msg_free(msg);
}

TEST(Update, As4Mode) {
    bgpkt_msg *msg = DecodeOkAs4(kUpdateAs4, sizeof(kUpdateAs4));
    ASSERT_NE(msg, nullptr);
    const bgpkt_as_path *path = bgpkt_update_as_path(msg);
    ASSERT_NE(path, nullptr);
    EXPECT_EQ(path->count, 1u);
    EXPECT_EQ(path->as4, 1);
    EXPECT_EQ(path->segments[0].count, 1u);
    EXPECT_EQ(path->segments[0].asns[0], 131072u);
    uint32_t as = 0;
    uint8_t addr[4];
    memset(addr, 0, sizeof(addr));
    EXPECT_EQ(bgpkt_update_aggregator(msg, &as, addr), 1);
    EXPECT_EQ(as, 131072u);
    bgpkt_msg_free(msg);
}

TEST(Update, As4BytesAreNotTwoOctetAsns) {
    /* The same bytes decoded in default (2-octet) mode read the
     * 4-octet AS_PATH value as one 2-octet segment plus two leftover
     * bytes, which parse as a segment of type 0: BAD_AS_PATH. */
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(kUpdateAs4, sizeof(kUpdateAs4), nullptr,
                           &msg, &err),
              BGPKT_ERR_BAD_AS_PATH);
    EXPECT_EQ(msg, nullptr);
}

TEST(Update, UnknownAttributesCarriedRaw) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateUnknown, sizeof(kUpdateUnknown));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_attr_count(msg), 6u);
    const bgpkt_attr *comm = bgpkt_update_find_attr(msg, 8);
    ASSERT_NE(comm, nullptr);
    EXPECT_EQ(comm->flags, 0xC0);
    EXPECT_EQ(comm->value_len, 8u);
    EXPECT_EQ(comm->value[0], 0xFD);
    const bgpkt_attr *t99 = bgpkt_update_find_attr(msg, 99);
    ASSERT_NE(t99, nullptr);
    EXPECT_EQ(t99->flags, 0xC0);
    EXPECT_EQ(t99->value_len, 3u);
    EXPECT_EQ(t99->value[2], 0x03);
    const bgpkt_attr *t100 = bgpkt_update_find_attr(msg, 100);
    ASSERT_NE(t100, nullptr);
    EXPECT_EQ(t100->flags, 0xD0); /* optional + transitive + extended */
    EXPECT_EQ(t100->value_len, 3u);
    ExpectPrefix(bgpkt_update_nlri_at(msg, 0), 10, 1, 0, 0, 16);
    bgpkt_msg_free(msg);
}

TEST(Update, DefaultRoute) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateDefault, sizeof(kUpdateDefault));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_nlri_count(msg), 1u);
    ExpectPrefix(bgpkt_update_nlri_at(msg, 0), 0, 0, 0, 0, 0);
    bgpkt_msg_free(msg);
}

TEST(Update, AsSetAndRepeatedAsAreLegal) {
    bgpkt_msg *msg = DecodeOk(kUpdateAsSet, sizeof(kUpdateAsSet));
    ASSERT_NE(msg, nullptr);
    const bgpkt_as_path *path = bgpkt_update_as_path(msg);
    ASSERT_NE(path, nullptr);
    EXPECT_EQ(path->count, 2u);
    EXPECT_EQ(path->segments[0].type, BGPKT_AS_SET);
    EXPECT_EQ(path->segments[0].count, 2u);
    EXPECT_EQ(path->segments[0].asns[0], 65001u);
    EXPECT_EQ(path->segments[0].asns[1], 65002u);
    EXPECT_EQ(path->segments[1].type, BGPKT_AS_SEQUENCE);
    EXPECT_EQ(path->segments[1].count, 3u);
    /* The repeated AS is AS prepending: legal, never rejected. */
    EXPECT_EQ(path->segments[1].asns[0], 65001u);
    EXPECT_EQ(path->segments[1].asns[1], 65001u);
    EXPECT_EQ(path->segments[1].asns[2], 65003u);
    bgpkt_msg_free(msg);
}

TEST(Update, EmptyAsPathIsLegal) {
    bgpkt_msg *msg =
        DecodeOk(kUpdateEmptyAsPath, sizeof(kUpdateEmptyAsPath));
    ASSERT_NE(msg, nullptr);
    const bgpkt_as_path *path = bgpkt_update_as_path(msg);
    ASSERT_NE(path, nullptr);
    EXPECT_EQ(path->count, 0u);
    bgpkt_msg_free(msg);
}

TEST(Update, BuilderFullRoundTrip) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_set_origin(msg, 0), BGPKT_OK);
    uint32_t asns[1];
    asns[0] = 64512;
    bgpkt_as_path_segment seg;
    memset(&seg, 0, sizeof(seg));
    seg.type = BGPKT_AS_SEQUENCE;
    seg.asns = asns;
    seg.count = 1;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0), BGPKT_OK);
    uint8_t nh[4];
    nh[0] = 198;
    nh[1] = 51;
    nh[2] = 100;
    nh[3] = 1;
    EXPECT_EQ(bgpkt_update_set_next_hop(msg, nh), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_med(msg, 100), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_local_pref(msg, 200), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_atomic_aggregate(msg), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_aggregator(msg, 64512, nh, 0), BGPKT_OK);
    bgpkt_prefix nlri = MakePrefix(198, 51, 100, 0, 24);
    EXPECT_EQ(bgpkt_update_add_nlri(msg, &nlri), BGPKT_OK);
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    ASSERT_NE(wire, nullptr);
    EXPECT_EQ(wire_len, sizeof(kUpdateFull));
    EXPECT_EQ(memcmp(wire, kUpdateFull, wire_len), 0);
    free(wire);
    bgpkt_msg_free(msg);
}

TEST(Update, BuilderBasicRoundTrip) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    bgpkt_prefix wd = MakePrefix(10, 0, 0, 0, 8);
    EXPECT_EQ(bgpkt_update_add_withdrawn(msg, &wd), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_origin(msg, 0), BGPKT_OK);
    uint32_t asns[2];
    asns[0] = 65001;
    asns[1] = 65002;
    bgpkt_as_path_segment seg;
    memset(&seg, 0, sizeof(seg));
    seg.type = BGPKT_AS_SEQUENCE;
    seg.asns = asns;
    seg.count = 2;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0), BGPKT_OK);
    uint8_t nh[4];
    nh[0] = 192;
    nh[1] = 0;
    nh[2] = 2;
    nh[3] = 1;
    EXPECT_EQ(bgpkt_update_set_next_hop(msg, nh), BGPKT_OK);
    bgpkt_prefix nlri = MakePrefix(203, 0, 113, 0, 24);
    EXPECT_EQ(bgpkt_update_add_nlri(msg, &nlri), BGPKT_OK);
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    ASSERT_NE(wire, nullptr);
    EXPECT_EQ(wire_len, sizeof(kUpdateBasic));
    EXPECT_EQ(memcmp(wire, kUpdateBasic, wire_len), 0);
    free(wire);
    bgpkt_msg_free(msg);
}

TEST(Update, BuilderAs4RoundTrip) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_set_origin(msg, 0), BGPKT_OK);
    uint32_t asns[1];
    asns[0] = 131072;
    bgpkt_as_path_segment seg;
    memset(&seg, 0, sizeof(seg));
    seg.type = BGPKT_AS_SEQUENCE;
    seg.asns = asns;
    seg.count = 1;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 1), BGPKT_OK);
    uint8_t nh[4];
    nh[0] = 192;
    nh[1] = 0;
    nh[2] = 2;
    nh[3] = 1;
    EXPECT_EQ(bgpkt_update_set_next_hop(msg, nh), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_aggregator(msg, 131072, nh, 1),
              BGPKT_OK);
    bgpkt_prefix nlri = MakePrefix(192, 0, 2, 0, 24);
    EXPECT_EQ(bgpkt_update_add_nlri(msg, &nlri), BGPKT_OK);
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    ASSERT_NE(wire, nullptr);
    EXPECT_EQ(wire_len, sizeof(kUpdateAs4));
    EXPECT_EQ(memcmp(wire, kUpdateAs4, wire_len), 0);
    free(wire);
    bgpkt_msg_free(msg);
}

TEST(Update, BuilderValidation) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_update_set_origin(msg, 3), BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_update_set_origin(msg, 1), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_origin(msg, 0),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    uint8_t zero[4];
    memset(zero, 0, sizeof(zero));
    EXPECT_EQ(bgpkt_update_set_next_hop(msg, zero),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_update_set_next_hop(msg, nullptr),
              BGPKT_ERR_INVALID);
    /* Prefix with nonzero trailing bits is rejected. */
    bgpkt_prefix bad = MakePrefix(10, 0, 0, 1, 8);
    EXPECT_EQ(bgpkt_update_add_nlri(msg, &bad), BGPKT_ERR_BAD_PREFIX);
    bgpkt_prefix too_long = MakePrefix(10, 0, 0, 0, 33);
    EXPECT_EQ(bgpkt_update_add_nlri(msg, &too_long),
              BGPKT_ERR_BAD_PREFIX);
    EXPECT_EQ(bgpkt_update_add_nlri(msg, nullptr), BGPKT_ERR_INVALID);
    /* Raw attribute: well-known types must use the typed setters. */
    uint8_t raw[1];
    raw[0] = 0;
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x00, 1, raw, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    /* Unused flag bits are rejected. */
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0x01, 99, raw, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0xC0, 99, raw, 1),
              BGPKT_OK);
    EXPECT_EQ(bgpkt_update_add_attribute_raw(msg, 0xC0, 99, raw, 1),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    /* AS_PATH: bad segment type, zero count, NULL asns. */
    bgpkt_as_path_segment seg;
    memset(&seg, 0, sizeof(seg));
    uint32_t asns[1];
    asns[0] = 65001;
    seg.type = 3;
    seg.asns = asns;
    seg.count = 1;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0),
              BGPKT_ERR_BAD_AS_PATH);
    seg.type = BGPKT_AS_SEQUENCE;
    seg.count = 0;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0),
              BGPKT_ERR_BAD_AS_PATH);
    seg.count = 1;
    seg.asns = nullptr;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0),
              BGPKT_ERR_INVALID);
    seg.asns = asns;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0), BGPKT_OK);
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0),
              BGPKT_ERR_DUPLICATE_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Update, BuilderAs4Mismatch) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    uint32_t asns[1];
    asns[0] = 65001;
    bgpkt_as_path_segment seg;
    memset(&seg, 0, sizeof(seg));
    seg.type = BGPKT_AS_SEQUENCE;
    seg.asns = asns;
    seg.count = 1;
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0), BGPKT_OK);
    uint8_t nh[4];
    nh[0] = 192;
    nh[1] = 0;
    nh[2] = 2;
    nh[3] = 1;
    /* Aggregator with a 4-octet AS disagrees with the recorded
     * 2-octet mode. */
    EXPECT_EQ(bgpkt_update_set_aggregator(msg, 131072, nh, 1),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_update_set_aggregator(msg, 65001, nh, 0), BGPKT_OK);
    bgpkt_msg_free(msg);

    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    /* An AS that does not fit 2 octets cannot be encoded there. */
    EXPECT_EQ(bgpkt_update_set_aggregator(msg, 131072, nh, 0),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(bgpkt_update_set_aggregator(msg, 131072, nh, 1),
              BGPKT_OK);
    /* Now AS_PATH in 2-octet mode disagrees with the recorded
     * 4-octet mode. */
    EXPECT_EQ(bgpkt_update_set_as_path(msg, &seg, 1, 0),
              BGPKT_ERR_BAD_ATTRIBUTE);
    bgpkt_msg_free(msg);
}

TEST(Update, BuilderKeepaliveAndNotification) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_keepalive(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_KEEPALIVE);
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    EXPECT_EQ(wire_len, sizeof(kKeepalive));
    EXPECT_EQ(memcmp(wire, kKeepalive, wire_len), 0);
    free(wire);
    bgpkt_msg_free(msg);

    uint8_t data[2];
    data[0] = 0x01;
    data[1] = 0x02;
    ASSERT_EQ(bgpkt_msg_new_notification(nullptr, 3, 2, data,
                                         sizeof(data), &msg),
              BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_notification_code(msg), 3);
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    EXPECT_EQ(wire_len, sizeof(kNotifData));
    EXPECT_EQ(memcmp(wire, kNotifData, wire_len), 0);
    free(wire);
    bgpkt_msg_free(msg);
    ASSERT_EQ(bgpkt_msg_new_notification(nullptr, 6, 0, nullptr, 0,
                                         &msg),
              BGPKT_OK);
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    EXPECT_EQ(wire_len, sizeof(kNotifCease));
    EXPECT_EQ(memcmp(wire, kNotifCease, wire_len), 0);
    free(wire);
    bgpkt_msg_free(msg);
    EXPECT_EQ(bgpkt_msg_new_notification(nullptr, 6, 0, nullptr, 1,
                                         &msg),
              BGPKT_ERR_INVALID);
}
