/* bgpkt decode tests: header validation, all four message kinds,
 * error codes and offsets, version and error strings. */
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
    EXPECT_NE(msg, nullptr);
    return msg;
}

void DecodeFailsAt(const uint8_t *bytes, size_t len, bgpkt_error code,
                   size_t offset) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(bytes, len, nullptr, &msg, &err), code);
    EXPECT_EQ(err.code, code);
    EXPECT_EQ(err.offset, offset) << "error message: " << err.message;
    EXPECT_EQ(msg, nullptr);
}

}  // namespace

TEST(Decode, VersionAndStrerror) {
    EXPECT_STREQ(bgpkt_version_string(), "0.1.0");
    EXPECT_EQ(BGPKT_VERSION_MAJOR, 0);
    EXPECT_EQ(BGPKT_VERSION_MINOR, 1);
    EXPECT_EQ(BGPKT_VERSION_PATCH, 0);
    EXPECT_NE(bgpkt_strerror(BGPKT_OK), nullptr);
    EXPECT_NE(bgpkt_strerror(BGPKT_ERR_BAD_MARKER), nullptr);
    EXPECT_NE(bgpkt_strerror(BGPKT_ERR_UNSUPPORTED), nullptr);
    EXPECT_NE(bgpkt_strerror((bgpkt_error)-999), nullptr);
    EXPECT_STREQ(bgpkt_notification_code_name(1),
                 "Message Header Error");
    EXPECT_STREQ(bgpkt_notification_code_name(2), "OPEN Message Error");
    EXPECT_STREQ(bgpkt_notification_code_name(3),
                 "UPDATE Message Error");
    EXPECT_STREQ(bgpkt_notification_code_name(4), "Hold Timer Expired");
    EXPECT_STREQ(bgpkt_notification_code_name(5),
                 "Finite State Machine Error");
    EXPECT_STREQ(bgpkt_notification_code_name(6), "Cease");
    EXPECT_STREQ(bgpkt_notification_code_name(99),
                 "Unknown notification code");
}

TEST(Decode, Keepalive) {
    bgpkt_msg *msg = DecodeOk(kKeepalive, sizeof(kKeepalive));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_KEEPALIVE);
    bgpkt_msg_free(msg);
    bgpkt_msg_free(nullptr);
}

TEST(Decode, NotificationCease) {
    bgpkt_msg *msg = DecodeOk(kNotifCease, sizeof(kNotifCease));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_msg_kind(msg), BGPKT_MSG_NOTIFICATION);
    EXPECT_EQ(bgpkt_notification_code(msg), 6);
    EXPECT_EQ(bgpkt_notification_subcode(msg), 0);
    size_t data_len = 99;
    EXPECT_EQ(bgpkt_notification_data(msg, &data_len), nullptr);
    EXPECT_EQ(data_len, 0u);
    bgpkt_msg_free(msg);
}

TEST(Decode, NotificationWithData) {
    bgpkt_msg *msg = DecodeOk(kNotifData, sizeof(kNotifData));
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(bgpkt_notification_code(msg), 3);
    EXPECT_EQ(bgpkt_notification_subcode(msg), 2);
    size_t data_len = 0;
    const uint8_t *data = bgpkt_notification_data(msg, &data_len);
    ASSERT_NE(data, nullptr);
    EXPECT_EQ(data_len, 2u);
    EXPECT_EQ(data[0], 0x01);
    EXPECT_EQ(data[1], 0x02);
    bgpkt_msg_free(msg);
}

TEST(Decode, EmptyInput) {
    DecodeFailsAt(nullptr, 0, BGPKT_ERR_INVALID, 0);
    uint8_t one = 0xFF;
    DecodeFailsAt(&one, 1, BGPKT_ERR_TRUNCATED, 1);
    uint8_t eighteen[18];
    memset(eighteen, 0xFF, sizeof(eighteen));
    DecodeFailsAt(eighteen, sizeof(eighteen), BGPKT_ERR_TRUNCATED, 18);
}

TEST(Decode, BadMarker) {
    std::vector<uint8_t> v(kKeepalive, kKeepalive + sizeof(kKeepalive));
    v[0] = 0xFE;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_MARKER, 0);
    v[0] = 0xFF;
    v[7] = 0x00;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_MARKER, 7);
    v[7] = 0xFF;
    v[15] = 0x00;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_MARKER, 15);
}

TEST(Decode, BadLength) {
    /* Length field 18, input 19 bytes. */
    std::vector<uint8_t> v(kKeepalive, kKeepalive + sizeof(kKeepalive));
    v[16] = 0x00;
    v[17] = 0x12;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_LENGTH, 16);
    /* Length field 20, input 19 bytes. */
    v[17] = 0x14;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_LENGTH, 16);
    /* Length field 4097 in a 4097-byte message. */
    std::vector<uint8_t> big(4097, 0);
    memset(big.data(), 0xFF, 16);
    big[16] = 0x10;
    big[17] = 0x01;
    big[18] = 0x04;
    DecodeFailsAt(big.data(), big.size(), BGPKT_ERR_BAD_LENGTH, 16);
}

TEST(Decode, UnknownType) {
    std::vector<uint8_t> v(kKeepalive, kKeepalive + sizeof(kKeepalive));
    v[18] = 6;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_TYPE, 18);
    v[18] = 0;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_TYPE, 18);
    v[18] = 255;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_BAD_TYPE, 18);
}

TEST(Decode, RouteRefreshIsUnsupportedNotBadType) {
    std::vector<uint8_t> v(kKeepalive, kKeepalive + sizeof(kKeepalive));
    v[18] = 5;
    DecodeFailsAt(v.data(), v.size(), BGPKT_ERR_UNSUPPORTED, 18);
}

TEST(Decode, NullOutIsInvalid) {
    bgpkt_decode_error err;
    EXPECT_EQ(bgpkt_decode(kKeepalive, sizeof(kKeepalive), nullptr,
                           nullptr, &err),
              BGPKT_ERR_INVALID);
}

TEST(Decode, ErrIsZeroedOnSuccess) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    err.code = BGPKT_ERR_BAD_TYPE;
    err.offset = 123;
    err.message[0] = 'x';
    err.message[1] = '\0';
    EXPECT_EQ(bgpkt_decode(kKeepalive, sizeof(kKeepalive), nullptr, &msg,
                           &err),
              BGPKT_OK);
    EXPECT_EQ(err.code, BGPKT_OK);
    EXPECT_EQ(err.offset, 0u);
    EXPECT_EQ(err.message[0], '\0');
    bgpkt_msg_free(msg);
}

/* A counting allocator: proves the library routes every allocation
 * through the caller-supplied allocator, and that decode + free is
 * balanced (no leak). */
namespace {

struct CountingCtx {
    size_t allocs = 0;
    size_t frees = 0;
};

void *CountingAlloc(size_t size, void *ctx) {
    CountingCtx *c = static_cast<CountingCtx *>(ctx);
    c->allocs++;
    return malloc(size == 0 ? 1 : size);
}

void *CountingRealloc(void *ptr, size_t size, void *ctx) {
    CountingCtx *c = static_cast<CountingCtx *>(ctx);
    if (ptr == nullptr) {
        c->allocs++;
    }
    return realloc(ptr, size == 0 ? 1 : size);
}

void CountingFree(void *ptr, void *ctx) {
    CountingCtx *c = static_cast<CountingCtx *>(ctx);
    if (ptr != nullptr) {
        c->frees++;
    }
    free(ptr);
}

}  // namespace

TEST(Decode, CountingAllocatorIsBalanced) {
    CountingCtx ctx;
    bgpkt_allocator alloc;
    memset(&alloc, 0, sizeof(alloc));
    alloc.alloc = CountingAlloc;
    alloc.realloc = CountingRealloc;
    alloc.free = CountingFree;
    alloc.ctx = &ctx;
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    ASSERT_EQ(bgpkt_decode(kUpdateFull, sizeof(kUpdateFull), &alloc,
                           &msg, &err),
              BGPKT_OK);
    ASSERT_NE(msg, nullptr);
    EXPECT_GT(ctx.allocs, 0u);
    bgpkt_msg_free(msg);
    EXPECT_EQ(ctx.allocs, ctx.frees);
}

TEST(Decode, FailingAllocatorReportsNospace) {
    bgpkt_allocator alloc;
    memset(&alloc, 0, sizeof(alloc));
    alloc.alloc = [](size_t /*size*/, void * /*ctx*/) -> void * {
        return nullptr;
    };
    alloc.realloc = [](void * /*ptr*/, size_t /*size*/,
                       void * /*ctx*/) -> void * { return nullptr; };
    alloc.free = [](void * /*ptr*/, void * /*ctx*/) {};
    alloc.ctx = nullptr;
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    EXPECT_EQ(bgpkt_decode(kKeepalive, sizeof(kKeepalive), &alloc, &msg,
                           &err),
              BGPKT_ERR_NOSPACE);
    EXPECT_EQ(msg, nullptr);
}

TEST(Decode, BadAllocatorIsInvalid) {
    bgpkt_allocator alloc;
    memset(&alloc, 0, sizeof(alloc));
    /* alloc.fn is NULL. */
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    EXPECT_EQ(bgpkt_decode(kKeepalive, sizeof(kKeepalive), &alloc, &msg,
                           &err),
              BGPKT_ERR_INVALID);
    EXPECT_EQ(msg, nullptr);
}
