/* bgpkt encode tests: decode -> encode is byte-identical for every
 * valid vector, and encode re-validates what the builders allowed. */
#include <cstring>

#include <gtest/gtest.h>

#include "bgpkt.h"
#include "vectors.h"

namespace {

struct ValidVector {
    const uint8_t *bytes;
    size_t len;
    int as4;
};

const ValidVector kValidVectors[] = {
    {kOpen, sizeof(kOpen), 0},
    {kOpenCaps, sizeof(kOpenCaps), 0},
    {kOpenParam, sizeof(kOpenParam), 0},
    {kKeepalive, sizeof(kKeepalive), 0},
    {kNotifCease, sizeof(kNotifCease), 0},
    {kNotifData, sizeof(kNotifData), 0},
    {kUpdateBasic, sizeof(kUpdateBasic), 0},
    {kUpdateWithdrawOnly, sizeof(kUpdateWithdrawOnly), 0},
    {kUpdateFull, sizeof(kUpdateFull), 0},
    {kUpdateAs4, sizeof(kUpdateAs4), 1},
    {kUpdateUnknown, sizeof(kUpdateUnknown), 0},
    {kUpdateDefault, sizeof(kUpdateDefault), 0},
    {kUpdateAsSet, sizeof(kUpdateAsSet), 0},
    {kUpdateEmptyAsPath, sizeof(kUpdateEmptyAsPath), 0},
};

}  // namespace

TEST(Encode, RoundTripIsByteIdentical) {
    for (size_t vi = 0; vi < sizeof(kValidVectors) / sizeof(*kValidVectors);
         vi++) {
        const ValidVector &v = kValidVectors[vi];
        bgpkt_msg *msg = nullptr;
        bgpkt_decode_error err;
        bgpkt_decode_opts opts;
        memset(&err, 0, sizeof(err));
        memset(&opts, 0, sizeof(opts));
        opts.as4_octet = v.as4;
        ASSERT_EQ(bgpkt_decode_with_opts(v.bytes, v.len, nullptr, &opts,
                                         &msg, &err),
                  BGPKT_OK)
            << "vector " << vi << " failed to decode: " << err.message;
        ASSERT_NE(msg, nullptr);
        uint8_t *wire = nullptr;
        size_t wire_len = 0;
        ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len),
                  BGPKT_OK)
            << "vector " << vi << " failed to encode";
        ASSERT_NE(wire, nullptr);
        EXPECT_EQ(wire_len, v.len) << "vector " << vi;
        EXPECT_EQ(memcmp(wire, v.bytes, v.len), 0)
            << "vector " << vi << " re-encoded differently";
        free(wire);
        bgpkt_msg_free(msg);
    }
}

TEST(Encode, NullArgsAreInvalid) {
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    EXPECT_EQ(bgpkt_encode(nullptr, nullptr, &wire, &wire_len),
              BGPKT_ERR_INVALID);
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_keepalive(nullptr, &msg), BGPKT_OK);
    EXPECT_EQ(bgpkt_encode(msg, nullptr, nullptr, &wire_len),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(bgpkt_encode(msg, nullptr, &wire, nullptr),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(wire, nullptr);
    bgpkt_msg_free(msg);
}

TEST(Encode, UpdateWithoutRequiredAttributesFails) {
    /* An UPDATE built with NLRI but no ORIGIN / AS_PATH / NEXT_HOP
     * cannot encode: the wire rules are re-checked here. */
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    bgpkt_prefix nlri;
    memset(&nlri, 0, sizeof(nlri));
    nlri.addr[0] = 10;
    nlri.len = 8;
    ASSERT_EQ(bgpkt_update_add_nlri(msg, &nlri), BGPKT_OK);
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    EXPECT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len),
              BGPKT_ERR_BAD_ATTRIBUTE);
    EXPECT_EQ(wire, nullptr);
    /* Withdraw-only is legal and encodes: 19 header + 2 withdrawn
     * length + 2 prefix bytes + 2 attribute length. */
    bgpkt_msg *wd = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &wd), BGPKT_OK);
    ASSERT_NE(wd, nullptr);
    ASSERT_EQ(bgpkt_update_add_withdrawn(wd, &nlri), BGPKT_OK);
    ASSERT_EQ(bgpkt_encode(wd, nullptr, &wire, &wire_len), BGPKT_OK);
    ASSERT_NE(wire, nullptr);
    EXPECT_EQ(wire_len, 25u);
    free(wire);
    wire = nullptr;
    bgpkt_msg_free(wd);
    bgpkt_msg_free(msg);
}

TEST(Encode, WithdrawOnlyBytes) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_update(nullptr, &msg), BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    bgpkt_prefix wd;
    memset(&wd, 0, sizeof(wd));
    wd.addr[0] = 192;
    wd.addr[2] = 2;
    wd.len = 24;
    ASSERT_EQ(bgpkt_update_add_withdrawn(msg, &wd), BGPKT_OK);
    uint8_t *wire = nullptr;
    size_t wire_len = 0;
    ASSERT_EQ(bgpkt_encode(msg, nullptr, &wire, &wire_len), BGPKT_OK);
    ASSERT_NE(wire, nullptr);
    EXPECT_EQ(wire_len, sizeof(kUpdateWithdrawOnly));
    EXPECT_EQ(memcmp(wire, kUpdateWithdrawOnly, wire_len), 0);
    free(wire);
    bgpkt_msg_free(msg);
}
