/* bgpkt adversarial tests: every hostile vector in the corpus must
 * be rejected with a precise error code (and offset where the spec
 * pins one). Truncations are tested twice: with the original length
 * field (BAD_LENGTH, the length no longer matches the input) and
 * with the length field adjusted to the truncated input (the
 * structural error underneath).
 *
 * Offsets used below, for kUpdateBasic (49 bytes):
 *   19..20 withdrawn_len, 21..22 withdrawn, 23..24 attr_len,
 *   25..44 attributes, 45..48 NLRI.
 * For kOpenCaps (49 bytes): 19 version, 20..21 my_as, 22..23 hold,
 * 24..27 router id, 28 opt_param_len, 29.. params.
 */
#include <cstring>
#include <vector>

#include <gtest/gtest.h>

#include "bgpkt.h"
#include "vectors.h"

namespace {

void ExpectErrorAt(const std::vector<uint8_t> &v, bgpkt_error code,
                   size_t offset) {
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(v.data(), v.size(), nullptr, &msg, &err),
              code);
    EXPECT_EQ(err.code, code);
    EXPECT_EQ(err.offset, offset) << "error message: " << err.message;
    EXPECT_EQ(msg, nullptr);
}

std::vector<uint8_t> Vec(const uint8_t *bytes, size_t len) {
    return std::vector<uint8_t>(bytes, bytes + len);
}

/* Cut the vector to n bytes, keeping the original length field. */
std::vector<uint8_t> TruncKeepLen(const uint8_t *bytes, size_t len,
                                  size_t n) {
    std::vector<uint8_t> v(bytes, bytes + len);
    v.resize(n);
    return v;
}

/* Cut the vector to n bytes and fix the length field to n. */
std::vector<uint8_t> TruncFixLen(const uint8_t *bytes, size_t len,
                                 size_t n) {
    std::vector<uint8_t> v(bytes, bytes + len);
    v.resize(n);
    v[16] = static_cast<uint8_t>(n >> 8);
    v[17] = static_cast<uint8_t>(n);
    return v;
}

/* Set a 2-byte big-endian field. */
void PutU16(std::vector<uint8_t> &v, size_t off, uint16_t value) {
    v[off] = static_cast<uint8_t>(value >> 8);
    v[off + 1] = static_cast<uint8_t>(value);
}

}  // namespace

TEST(Adversarial, TruncatedUpdateOriginalLength) {
    /* Any truncation with the original length field is a length
     * mismatch: the field says 49, the input is shorter. */
    for (size_t n = 19; n < sizeof(kUpdateBasic); n++) {
        ExpectErrorAt(TruncKeepLen(kUpdateBasic, sizeof(kUpdateBasic),
                                   n),
                      BGPKT_ERR_BAD_LENGTH, 16);
    }
}

TEST(Adversarial, TruncatedUpdateAdjustedLength) {
    /* Header cut: body is 1 byte, need 2 for withdrawn_len. */
    ExpectErrorAt(TruncFixLen(kUpdateBasic, sizeof(kUpdateBasic), 20),
                  BGPKT_ERR_TRUNCATED, 20);
    /* Withdrawn cut: withdrawn_len says 2, only 1 byte present. */
    ExpectErrorAt(TruncFixLen(kUpdateBasic, sizeof(kUpdateBasic), 22),
                  BGPKT_ERR_TRUNCATED, 19);
    /* Attribute length field cut: 1 of its 2 bytes present. */
    ExpectErrorAt(TruncFixLen(kUpdateBasic, sizeof(kUpdateBasic), 24),
                  BGPKT_ERR_TRUNCATED, 23);
    /* Attribute block cut: attr_len says 20, only 5 bytes present. */
    ExpectErrorAt(TruncFixLen(kUpdateBasic, sizeof(kUpdateBasic), 30),
                  BGPKT_ERR_TRUNCATED, 23);
    /* NLRI cut: length byte present, no address bytes. */
    ExpectErrorAt(TruncFixLen(kUpdateBasic, sizeof(kUpdateBasic), 46),
                  BGPKT_ERR_TRUNCATED, 45);
    /* NLRI cut mid-prefix: 2 of 3 address bytes. */
    ExpectErrorAt(TruncFixLen(kUpdateBasic, sizeof(kUpdateBasic), 48),
                  BGPKT_ERR_TRUNCATED, 45);
}

TEST(Adversarial, TruncatedOpenAdjustedLength) {
    /* Body is 1 byte, need 10 for the fixed OPEN fields. */
    ExpectErrorAt(TruncFixLen(kOpenCaps, sizeof(kOpenCaps), 20),
                  BGPKT_ERR_TRUNCATED, 20);
    /* Optional parameters cut mid-capability value. */
    ExpectErrorAt(TruncFixLen(kOpenCaps, sizeof(kOpenCaps), 40),
                  BGPKT_ERR_TRUNCATED, 29);
}

TEST(Adversarial, AsPathBadSegmentType) {
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[32] = 3; /* segment type byte: AS_PATH value starts at 32 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_AS_PATH, 32);
}

TEST(Adversarial, AsPathZeroCountSegment) {
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[33] = 0; /* segment count byte */
    ExpectErrorAt(v, BGPKT_ERR_BAD_AS_PATH, 33);
}

TEST(Adversarial, AsPathTruncatedSegment) {
    /* AS_PATH declares 6 value bytes but the segment needs 2 ASNs
     * and only 1 fits: shrink the value length to 4. */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[31] = 4; /* AS_PATH length byte */
    /* The message is now 2 bytes shorter: fix lengths. */
    v.resize(sizeof(kUpdateBasic) - 2);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 18); /* attr_len 20 -> 18 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_AS_PATH, 32);
}

TEST(Adversarial, DuplicateOrigin) {
    /* Append a second ORIGIN attribute; fix attr_len and total. */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    /* Insert 4 bytes (ORIGIN) before the NLRI at offset 45. */
    v.insert(v.begin() + 45, {0x40, 0x01, 0x01, 0x00});
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 24); /* attr_len 20 -> 24 */
    ExpectErrorAt(v, BGPKT_ERR_DUPLICATE_ATTRIBUTE, 45);
}

TEST(Adversarial, DuplicateOptionalAttribute) {
    /* Append a second MED attribute. */
    std::vector<uint8_t> v = Vec(kUpdateFull, sizeof(kUpdateFull));
    /* Duplicate the MED attribute at the end of the attribute block
     * (offset 67, before NLRI). */
    v.insert(v.begin() + 67,
             {0x80, 0x04, 0x04, 0x00, 0x00, 0x00, 0x64});
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 21, 51); /* attr_len 44 -> 51 */
    ExpectErrorAt(v, BGPKT_ERR_DUPLICATE_ATTRIBUTE, 67);
}

TEST(Adversarial, UnknownWellKnownAttribute) {
    /* Insert flags 0x00 type 99 len 0 at the end of the attribute
     * block. */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.insert(v.begin() + 45, {0x00, 0x63, 0x00});
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 23); /* attr_len 20 -> 23 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 45);
}

TEST(Adversarial, OriginWrongFlags) {
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[25] = 0x80; /* ORIGIN flags */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 25);
    v[25] = 0x20; /* Partial bit on a well-known attribute */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 25);
    v[25] = 0x01; /* Unused flag bit */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 25);
}

TEST(Adversarial, OriginBadValueAndLength) {
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[28] = 3; /* ORIGIN value 3 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 28);
    /* ORIGIN len 2: value bytes 00 00, message grows by 1. */
    std::vector<uint8_t> w = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    w[27] = 2;
    w.insert(w.begin() + 29, 0x00);
    PutU16(w, 16, static_cast<uint16_t>(w.size()));
    PutU16(w, 23, 21); /* attr_len 20 -> 21 */
    ExpectErrorAt(w, BGPKT_ERR_BAD_ATTRIBUTE, 28);
}

TEST(Adversarial, NextHopBadLengthAndZero) {
    /* NEXT_HOP attribute starts at 38; length byte at 40, value at
     * 41..44. */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[40] = 3; /* NEXT_HOP length byte */
    v.resize(sizeof(kUpdateBasic) - 1);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 19); /* attr_len 20 -> 19 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 41);
    std::vector<uint8_t> w = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    w[41] = 0;
    w[42] = 0;
    w[43] = 0;
    w[44] = 0;
    ExpectErrorAt(w, BGPKT_ERR_BAD_ATTRIBUTE, 41);
}

TEST(Adversarial, NlriPrefixLen33) {
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[45] = 33;
    ExpectErrorAt(v, BGPKT_ERR_BAD_PREFIX, 45);
}

TEST(Adversarial, NlriTrailingBitsNonZero) {
    /* A /24 has no trailing bits, so test with a /25: the last
     * address byte must have its low 7 bits clear. Build NLRI
     * 203.0.113.128/25, then set the low bit. */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[45] = 25;
    v.insert(v.begin() + 49, 0x80);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    bgpkt_msg *msg = nullptr;
    bgpkt_decode_error err;
    memset(&err, 0, sizeof(err));
    EXPECT_EQ(bgpkt_decode(v.data(), v.size(), nullptr, &msg, &err),
              BGPKT_OK);
    bgpkt_msg_free(msg);
    v[49] = 0x81;
    ExpectErrorAt(v, BGPKT_ERR_BAD_PREFIX, 45);
}

TEST(Adversarial, NlriTruncatedMidPrefix) {
    ExpectErrorAt(TruncFixLen(kUpdateBasic, sizeof(kUpdateBasic), 47),
                  BGPKT_ERR_TRUNCATED, 45);
}

TEST(Adversarial, WithdrawnPrefixLen33) {
    std::vector<uint8_t> v =
        Vec(kUpdateWithdrawOnly, sizeof(kUpdateWithdrawOnly));
    v[21] = 33; /* withdrawn prefix length byte */
    ExpectErrorAt(v, BGPKT_ERR_BAD_PREFIX, 21);
}

TEST(Adversarial, AttributeLengthOverrun) {
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[27] = 60; /* ORIGIN declares 60 value bytes */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 25);
}

TEST(Adversarial, ExtendedLengthTruncated) {
    /* ORIGIN with the extended-length bit set but only 1 of the 2
     * length bytes present before the attribute block ends. */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v[25] = 0x10; /* flags: extended length, still well-known */
    /* Shrink the attribute block to end right after the first
     * length byte: attr_len 20 -> 3 (flags, type, 1 length byte),
     * and drop the rest of the message. */
    PutU16(v, 23, 3);
    v.resize(19 + 2 + 2 + 2 + 3);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 25);
}

TEST(Adversarial, AttributeUnusedFlagBits) {
    std::vector<uint8_t> v = Vec(kUpdateUnknown, sizeof(kUpdateUnknown));
    /* The type-99 attribute starts at offset 52 in kUpdateUnknown. */
    v[52] = 0xC1;
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 52);
}

TEST(Adversarial, MissingRequiredAttributes) {
    /* NLRI present, ORIGIN removed: rebuild the attribute block
     * without ORIGIN (attr_len 20 -> 16). */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.erase(v.begin() + 25, v.begin() + 29);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 23, 16);
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 41);
    /* NLRI present, AS_PATH removed (attr_len 20 -> 11). */
    std::vector<uint8_t> w = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    w.erase(w.begin() + 29, w.begin() + 38);
    PutU16(w, 16, static_cast<uint16_t>(w.size()));
    PutU16(w, 23, 11);
    ExpectErrorAt(w, BGPKT_ERR_BAD_ATTRIBUTE, 36);
    /* NLRI present, NEXT_HOP removed (attr_len 20 -> 13). */
    std::vector<uint8_t> x = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    x.erase(x.begin() + 38, x.begin() + 45);
    PutU16(x, 16, static_cast<uint16_t>(x.size()));
    PutU16(x, 23, 13);
    ExpectErrorAt(x, BGPKT_ERR_BAD_ATTRIBUTE, 38);
}

TEST(Adversarial, TrailingGarbageAfterNlri) {
    /* 0xFF after a complete NLRI is a prefix length of 255. */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    v.push_back(0xFF);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    ExpectErrorAt(v, BGPKT_ERR_BAD_PREFIX, 49);
    /* A trailing length byte with no address bytes is truncated. */
    std::vector<uint8_t> w = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    w.push_back(0x18);
    PutU16(w, 16, static_cast<uint16_t>(w.size()));
    ExpectErrorAt(w, BGPKT_ERR_TRUNCATED, 49);
}

TEST(Adversarial, WithdrawnLengthOverrun) {
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    PutU16(v, 19, 40); /* withdrawn_len 40 > remaining body */
    ExpectErrorAt(v, BGPKT_ERR_TRUNCATED, 19);
}

TEST(Adversarial, AttributeLengthFieldOverrun) {
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    PutU16(v, 23, 400); /* attr_len 400 > remaining body */
    ExpectErrorAt(v, BGPKT_ERR_TRUNCATED, 23);
}

TEST(Adversarial, AttributeBlockTooShortForHeader) {
    /* Attribute block of 1 byte: not enough for flags + type. */
    std::vector<uint8_t> v = Vec(kUpdateBasic, sizeof(kUpdateBasic));
    PutU16(v, 23, 1);
    v.resize(19 + 2 + 2 + 2 + 1);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 25);
}

TEST(Adversarial, LocalPrefWrongLength) {
    std::vector<uint8_t> v = Vec(kUpdateFull, sizeof(kUpdateFull));
    /* LOCAL_PREF starts at offset 48; length byte at 50, value at
     * 51..54. */
    v[50] = 3;
    v.erase(v.begin() + 52); /* drop one value byte */
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 21, 43); /* attr_len 44 -> 43 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 51);
}

TEST(Adversarial, AtomicAggregateWrongLength) {
    std::vector<uint8_t> v = Vec(kUpdateFull, sizeof(kUpdateFull));
    /* ATOMIC_AGGREGATE starts at offset 55; length byte at 57,
     * value (none) at 58. */
    v[57] = 1;
    v.insert(v.begin() + 58, 0x00);
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 21, 45); /* attr_len 44 -> 45 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 58);
}

TEST(Adversarial, MedWrongFlags) {
    std::vector<uint8_t> v = Vec(kUpdateFull, sizeof(kUpdateFull));
    v[41] = 0x40; /* MED flags must be 0x80 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 41);
}

TEST(Adversarial, AggregatorWrongLength) {
    std::vector<uint8_t> v = Vec(kUpdateFull, sizeof(kUpdateFull));
    /* AGGREGATOR starts at offset 58; length byte at 60, value at
     * 61..66. */
    v[60] = 5;
    v.erase(v.begin() + 62); /* drop one value byte */
    PutU16(v, 16, static_cast<uint16_t>(v.size()));
    PutU16(v, 21, 43); /* attr_len 44 -> 43 */
    ExpectErrorAt(v, BGPKT_ERR_BAD_ATTRIBUTE, 61);
}
