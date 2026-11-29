/* bgpkt ROUTE-REFRESH tests (RFC 2918, RFC 7313): decode, encode
 * round-trip, builders, subtypes, and the ORF rejection. */
#include <cstring>

#include <gtest/gtest.h>

#include "bgpkt.h"
#include "vectors.h"

namespace {

void ExpectDecodeError(const uint8_t *bytes, size_t len,
                       bgpkt_error code) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(bytes, len, nullptr, &msg, &err), code)
        << "expected " << bgpkt_strerror(code) << ", got "
        << err.message << " at " << err.offset;
    EXPECT_EQ(msg, nullptr);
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

}  // namespace

TEST(RouteRefresh, DecodeNormal) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    ASSERT_EQ(bgpkt_decode(kRouteRefresh, sizeof(kRouteRefresh), nullptr,
                           &msg, &err),
              BGPKT_OK)
        << err.message << " at " << err.offset;
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_ROUTE_REFRESH);
    EXPECT_EQ(bgpkt_route_refresh_afi(msg), 1);
    EXPECT_EQ(bgpkt_route_refresh_subtype(msg),
              (uint8_t)BGPKT_RR_SUBTYPE_NORMAL);
    EXPECT_EQ(bgpkt_route_refresh_safi(msg), 1);
    EXPECT_STREQ(bgpkt_route_refresh_subtype_name(
                     bgpkt_route_refresh_subtype(msg)),
                 "Normal");
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kRouteRefresh,
                                   kRouteRefresh + sizeof(kRouteRefresh)));
    bgpkt_msg_free(msg);
}

TEST(RouteRefresh, DecodeBorr) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    ASSERT_EQ(bgpkt_decode(kRouteRefreshBorr, sizeof(kRouteRefreshBorr),
                           nullptr, &msg, &err),
              BGPKT_OK)
        << err.message << " at " << err.offset;
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_route_refresh_afi(msg), 2);
    EXPECT_EQ(bgpkt_route_refresh_subtype(msg),
              (uint8_t)BGPKT_RR_SUBTYPE_BORR);
    EXPECT_EQ(bgpkt_route_refresh_safi(msg), 1);
    EXPECT_STREQ(bgpkt_route_refresh_subtype_name(
                     bgpkt_route_refresh_subtype(msg)),
                 "Beginning of Route Refresh");
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kRouteRefreshBorr,
                                   kRouteRefreshBorr +
                                       sizeof(kRouteRefreshBorr)));
    bgpkt_msg_free(msg);
}

TEST(RouteRefresh, DecodeEorr) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    ASSERT_EQ(bgpkt_decode(kRouteRefreshEorr, sizeof(kRouteRefreshEorr),
                           nullptr, &msg, &err),
              BGPKT_OK)
        << err.message << " at " << err.offset;
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_route_refresh_afi(msg), 1);
    EXPECT_EQ(bgpkt_route_refresh_subtype(msg),
              (uint8_t)BGPKT_RR_SUBTYPE_EORR);
    EXPECT_EQ(bgpkt_route_refresh_safi(msg), 1);
    EXPECT_STREQ(bgpkt_route_refresh_subtype_name(
                     bgpkt_route_refresh_subtype(msg)),
                 "End of Route Refresh");
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kRouteRefreshEorr,
                                   kRouteRefreshEorr +
                                       sizeof(kRouteRefreshEorr)));
    bgpkt_msg_free(msg);
}

TEST(RouteRefresh, UnknownSubtypeRoundTrips) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    ASSERT_EQ(bgpkt_decode(kRouteRefreshSubtype7,
                           sizeof(kRouteRefreshSubtype7), nullptr, &msg,
                           &err),
              BGPKT_OK)
        << err.message << " at " << err.offset;
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_route_refresh_subtype(msg), 7);
    EXPECT_STREQ(bgpkt_route_refresh_subtype_name(7), "Unknown subtype");
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kRouteRefreshSubtype7,
                                   kRouteRefreshSubtype7 +
                                       sizeof(kRouteRefreshSubtype7)));
    bgpkt_msg_free(msg);
}

TEST(RouteRefresh, ShortBodyIsTruncated) {
    ExpectDecodeError(kRouteRefreshShort, sizeof(kRouteRefreshShort),
                      BGPKT_ERR_TRUNCATED);
}

TEST(RouteRefresh, EmptyBodyIsTruncated) {
    /* A bare type-5 header with no body at all. */
    uint8_t bare[] = {BGPKT_M, 0x00, 0x13, 0x05};
    ExpectDecodeError(bare, sizeof(bare), BGPKT_ERR_TRUNCATED);
}

TEST(RouteRefresh, OrfBodyIsRejected) {
    /* RFC 5291 ORF sections are out of scope: rejected, not silently
     * dropped. The oracle accepts them (see DIVERGENCES.md). */
    ExpectDecodeError(kRouteRefreshOrf, sizeof(kRouteRefreshOrf),
                      BGPKT_ERR_BAD_LENGTH);
}

TEST(RouteRefresh, Builder) {
    bgpkt_msg *msg = nullptr;
    ASSERT_EQ(bgpkt_msg_new_route_refresh(nullptr, 2,
                                          BGPKT_RR_SUBTYPE_BORR, 1, &msg),
              BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_ROUTE_REFRESH);
    EXPECT_EQ(bgpkt_route_refresh_afi(msg), 2);
    EXPECT_EQ(bgpkt_route_refresh_subtype(msg),
              (uint8_t)BGPKT_RR_SUBTYPE_BORR);
    EXPECT_EQ(bgpkt_route_refresh_safi(msg), 1);
    EXPECT_EQ(Encode(msg),
              std::vector<uint8_t>(kRouteRefreshBorr,
                                   kRouteRefreshBorr +
                                       sizeof(kRouteRefreshBorr)));
    bgpkt_msg_free(msg);
}

TEST(RouteRefresh, BuilderNullOutIsInvalid) {
    EXPECT_EQ(bgpkt_msg_new_route_refresh(nullptr, 1, 0, 1, nullptr),
              BGPKT_ERR_INVALID);
}

TEST(RouteRefresh, AccessorsOnNullAreZero) {
    EXPECT_EQ(bgpkt_route_refresh_afi(nullptr), 0);
    EXPECT_EQ(bgpkt_route_refresh_subtype(nullptr), 0);
    EXPECT_EQ(bgpkt_route_refresh_safi(nullptr), 0);
}
