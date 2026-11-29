/* bgpkt core types: allocator, errors, messages, prefixes, AS paths. */
#ifndef BGPKT_TYPES_H
#define BGPKT_TYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Pluggable allocator. The library never calls malloc directly except in
 * the default allocator. Pass NULL for the heap default. A non-NULL
 * allocator must provide all three function pointers. Ownership: the
 * caller owns the allocator struct and its context; the library copies
 * the struct into the message, so the caller's struct may be freed after
 * the call returns, but the context must stay alive as long as any
 * message allocated with it is alive. */
typedef struct bgpkt_allocator {
    void *(*alloc)(size_t size, void *ctx);
    void *(*realloc)(void *ptr, size_t size, void *ctx);
    void (*free)(void *ptr, void *ctx);
    void *ctx;
} bgpkt_allocator;

/* Error codes. All are negative except BGPKT_OK. See bgpkt_strerror()
 * for a message. */
typedef enum bgpkt_error {
    BGPKT_OK = 0,
    BGPKT_ERR_TRUNCATED = -1,           /* input ends mid-structure */
    BGPKT_ERR_BAD_MARKER = -2,          /* header marker is not all 0xFF */
    BGPKT_ERR_BAD_LENGTH = -3,          /* length field out of range or
                                           inconsistent with the input */
    BGPKT_ERR_BAD_TYPE = -4,            /* unknown message type */
    BGPKT_ERR_BAD_VERSION = -5,         /* OPEN version is not 4 */
    BGPKT_ERR_BAD_AS_PATH = -6,         /* malformed AS_PATH segment */
    BGPKT_ERR_BAD_ATTRIBUTE = -7,       /* malformed path attribute */
    BGPKT_ERR_DUPLICATE_ATTRIBUTE = -8, /* attribute type appears twice */
    BGPKT_ERR_BAD_PREFIX = -9,          /* malformed prefix */
    BGPKT_ERR_BAD_CAPABILITY = -10,     /* malformed capability */
    BGPKT_ERR_NOSPACE = -11,            /* allocation failure */
    BGPKT_ERR_INVALID = -12,            /* invalid argument */
    BGPKT_ERR_BAD_HOLD_TIME = -13,      /* OPEN hold time is 1 or 2 */
    BGPKT_ERR_UNSUPPORTED = -14         /* reserved: no message type
                                           currently returns this; kept
                                           for API compatibility */
} bgpkt_error;

/* Decode failure detail. code is the bgpkt_error, offset is the byte
 * offset where the failure was detected, message is a short
 * human-readable string. */
typedef struct bgpkt_decode_error {
    bgpkt_error code;
    size_t offset;
    char message[160];
} bgpkt_decode_error;

/* Message kinds. The values match the wire type numbers (RFC 4271 4.1).
 * The enum tag shares its name with the bgpkt_msg_kind() accessor;
 * use the elaborated form `enum bgpkt_msg_kind` for the type where
 * the accessor is also in scope. */
enum bgpkt_msg_kind {
    BGPKT_MSG_OPEN = 1,
    BGPKT_MSG_UPDATE = 2,
    BGPKT_MSG_NOTIFICATION = 3,
    BGPKT_MSG_KEEPALIVE = 4,
    BGPKT_MSG_ROUTE_REFRESH = 5
};

/* Opaque decoded or built message. Owns all of its memory. Free with
 * bgpkt_msg_free(). */
typedef struct bgpkt_msg bgpkt_msg;

/* An IPv4 prefix: addr is the network address in wire order, len is
 * the prefix length in bits (0..32). Trailing bits beyond len in addr
 * must be zero. */
typedef struct bgpkt_prefix {
    uint8_t addr[4];
    uint8_t len;
} bgpkt_prefix;

/* An IPv6 prefix: addr is the network address in wire order, len is
 * the prefix length in bits (0..128). Trailing bits beyond len in addr
 * must be zero. */
typedef struct bgpkt_prefix6 {
    uint8_t addr[16];
    uint8_t len;
} bgpkt_prefix6;

/* AS_PATH segment types (RFC 4271 5.1.2). */
#define BGPKT_AS_SET 1
#define BGPKT_AS_SEQUENCE 2

/* One AS_PATH segment. asns points to count AS numbers, owned by the
 * message (borrowed from the accessor's point of view). */
typedef struct bgpkt_as_path_segment {
    uint8_t type; /* BGPKT_AS_SET or BGPKT_AS_SEQUENCE */
    uint32_t *asns;
    size_t count;
} bgpkt_as_path_segment;

/* A decoded AS_PATH. segments is borrowed from the message; as4 is
 * nonzero when the AS numbers are 4-octet (RFC 6793). */
typedef struct bgpkt_as_path {
    const bgpkt_as_path_segment *segments;
    size_t count;
    int as4;
} bgpkt_as_path;

/* One OPEN optional parameter (RFC 4271 4.2). value is borrowed from
 * the message. */
typedef struct bgpkt_opt_param {
    uint8_t type;
    const uint8_t *value;
    size_t len;
} bgpkt_opt_param;

/* One OPEN capability, parsed out of a type-2 optional parameter.
 * value is borrowed from the message. */
typedef struct bgpkt_capability {
    uint8_t code;
    const uint8_t *value;
    size_t len;
} bgpkt_capability;

/* One UPDATE path attribute (RFC 4271 4.3). value is the attribute
 * value bytes only (no flags/type/length), borrowed from the message.
 * For the typed attributes (types 1-7) value is the canonical wire
 * encoding of the typed value. */
typedef struct bgpkt_attr {
    uint8_t flags;
    uint8_t type;
    const uint8_t *value;
    size_t value_len;
} bgpkt_attr;

/* MP_REACH_NLRI (type 14) typed view (RFC 4760 section 3).
 * next_hop points to next_hop_len bytes owned by the message (4, 16
 * or 32 bytes); when the next hop is 32 bytes the second 16 bytes
 * are the IPv6 link-local next hop (RFC 4760 section 3, RFC 2545
 * section 3) and link_local_next_hop points at them, else it is
 * NULL. Exactly one of the NLRI views is populated: v4/v4_count
 * when afi is 1 and safi is 1, v6/v6_count when afi is 2 and safi
 * is 1, raw/raw_len for any other AFI/SAFI (carried as validated
 * bytes, never dropped). */
typedef struct bgpkt_mp_reach {
    uint16_t afi;
    uint8_t safi;
    const uint8_t *next_hop;
    size_t next_hop_len;
    const uint8_t *link_local_next_hop;
    const bgpkt_prefix *v4;
    size_t v4_count;
    const bgpkt_prefix6 *v6;
    size_t v6_count;
    const uint8_t *raw;
    size_t raw_len;
} bgpkt_mp_reach;

/* MP_UNREACH_NLRI (type 15) typed view (RFC 4760 section 4). Same
 * NLRI rule as bgpkt_mp_reach; no next hop. */
typedef struct bgpkt_mp_unreach {
    uint16_t afi;
    uint8_t safi;
    const bgpkt_prefix *v4;
    size_t v4_count;
    const bgpkt_prefix6 *v6;
    size_t v6_count;
    const uint8_t *raw;
    size_t raw_len;
} bgpkt_mp_unreach;

/* Decode options. as4_octet nonzero decodes AS_PATH and AGGREGATOR
 * with 4-octet AS numbers (RFC 6793). The default (zero, or a NULL
 * options pointer) is 2-octet AS numbers per RFC 4271. */
typedef struct bgpkt_decode_opts {
    int as4_octet;
} bgpkt_decode_opts;

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_TYPES_H */
