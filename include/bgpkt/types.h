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

/* One MPLS label-stack entry (RFC 8277 section 2.1): a 20-bit label,
 * a 3-bit traffic class, and the bottom-of-stack bit. The wire packs
 * them as label[20] | traffic_class[3] | bottom_of_stack[1] in one
 * 3-byte big-endian value. In a label stack the bottom-of-stack bit
 * is set exactly on the last entry; in an EVPN single label it is
 * carried verbatim. */
typedef struct bgpkt_mpls_label {
    uint32_t label;        /* 0..0xFFFFF */
    uint8_t traffic_class; /* 0..7 */
    int bottom_of_stack;   /* nonzero when the S bit is set */
} bgpkt_mpls_label;

/* A Route Distinguisher (RFC 4364 section 4.2): a 2-byte type plus a
 * 6-byte value. Type 0 carries AS(2) + assigned number(4), type 1
 * carries IPv4 address(4) + assigned number(2), type 2 carries
 * AS(4) + assigned number(2); other type values are carried
 * verbatim, never interpreted. */
typedef struct bgpkt_rd {
    uint16_t type;
    uint8_t value[6];
} bgpkt_rd;

/* One VPNv4 NLRI (AFI 1, SAFI 128, RFC 4364): an MPLS label stack
 * (BOS-terminated; empty for a withdraw, where the wire carries the
 * 0x800000 compatibility field instead), a Route Distinguisher, and
 * an IPv4 prefix. labels is borrowed from the message; it is NULL
 * when label_count is 0. */
typedef struct bgpkt_vpn4_nlri {
    const bgpkt_mpls_label *labels;
    size_t label_count;
    bgpkt_rd rd;
    bgpkt_prefix prefix;
} bgpkt_vpn4_nlri;

/* One VPNv6 NLRI (AFI 2, SAFI 128, RFC 4364). Same shape as
 * bgpkt_vpn4_nlri with an IPv6 prefix. */
typedef struct bgpkt_vpn6_nlri {
    const bgpkt_mpls_label *labels;
    size_t label_count;
    bgpkt_rd rd;
    bgpkt_prefix6 prefix;
} bgpkt_vpn6_nlri;

/* One labeled-unicast NLRI (AFI 1, SAFI 4, RFC 8277): an MPLS
 * label stack (BOS-terminated; empty for a withdraw, where the wire
 * carries the 0x800000 compatibility field instead) and an IPv4
 * prefix. The VPN layout minus the Route Distinguisher. labels is
 * borrowed from the message; it is NULL when label_count is 0. */
typedef struct bgpkt_labeled4_nlri {
    const bgpkt_mpls_label *labels;
    size_t label_count;
    bgpkt_prefix prefix;
} bgpkt_labeled4_nlri;

/* One labeled-unicast NLRI (AFI 2, SAFI 4, RFC 8277). Same shape as
 * bgpkt_labeled4_nlri with an IPv6 prefix. */
typedef struct bgpkt_labeled6_nlri {
    const bgpkt_mpls_label *labels;
    size_t label_count;
    bgpkt_prefix6 prefix;
} bgpkt_labeled6_nlri;

/* One RT-Constrain NLRI (AFI 1, SAFI 132, RFC 4684): a 0-96 bit
 * prefix over the origin AS (4 octets) + route target (8 octets).
 * The zero-length prefix is the default/wildcard membership
 * (interest in every Route Target); a non-default prefix is
 * 32..96 bits — lengths 1-31 cannot cover the origin-AS field
 * and are malformed. Bits past prefix_len must be zero. The
 * route target is the raw 8-octet extended-community value,
 * big-endian; only the bytes the prefix covers are meaningful. */
typedef struct {
    uint32_t origin_as;
    uint8_t route_target[8];
    uint8_t prefix_len; /* 0 (default) or 32..96 */
} bgpkt_rtc_nlri;

/* One EVPN Ethernet Auto-Discovery route, type 1 (RFC 7432
 * section 7.1). ethernet_tag == 0xFFFFFFFF is the per-ES route
 * (MAX_ET); any other tag is per-EVI. esi is never all-zero. */
typedef struct bgpkt_evpn_ead {
    bgpkt_rd rd;
    uint8_t esi[10];
    uint32_t ethernet_tag;
    bgpkt_mpls_label label;
} bgpkt_evpn_ead;

/* One EVPN MAC/IP Advertisement route, type 2 (RFC 7432 section
 * 7.2). esi may be all-zero (single-homed). ip_len is 0 (no IP
 * carried), 4 (IPv4, first 4 bytes of ip) or 16 (IPv6). label2 is
 * present only when label2_present is nonzero. */
typedef struct bgpkt_evpn_mac_ip {
    bgpkt_rd rd;
    uint8_t esi[10];
    uint32_t ethernet_tag;
    uint8_t mac[6];
    uint8_t ip[16];
    uint8_t ip_len;
    bgpkt_mpls_label label1;
    int label2_present;
    bgpkt_mpls_label label2;
} bgpkt_evpn_mac_ip;

/* One EVPN Inclusive Multicast Ethernet Tag route, type 3 (RFC 7432
 * section 7.3). originator_ip_len is 4 (IPv4) or 16 (IPv6). */
typedef struct bgpkt_evpn_imet {
    bgpkt_rd rd;
    uint32_t ethernet_tag;
    uint8_t originator_ip[16];
    uint8_t originator_ip_len;
} bgpkt_evpn_imet;

/* One EVPN Ethernet Segment route, type 4 (RFC 7432 section 7.4).
 * esi is never all-zero. originator_ip_len is 4 or 16. */
typedef struct bgpkt_evpn_es {
    bgpkt_rd rd;
    uint8_t esi[10];
    uint8_t originator_ip[16];
    uint8_t originator_ip_len;
} bgpkt_evpn_es;

/* One EVPN IP Prefix route, type 5 (RFC 9136). prefix_is_v6 selects
 * the family: prefix_len is 0..32 with prefix_addr holding 4 bytes,
 * or 0..128 with 16 bytes. gateway_len is 4 or 16, always the same
 * family as the prefix. */
typedef struct bgpkt_evpn_ip_prefix {
    bgpkt_rd rd;
    uint8_t esi[10];
    uint32_t ethernet_tag;
    uint8_t prefix_addr[16];
    uint8_t prefix_len;
    int prefix_is_v6;
    uint8_t gateway[16];
    uint8_t gateway_len;
    bgpkt_mpls_label label;
} bgpkt_evpn_ip_prefix;

/* One EVPN Selective Multicast Ethernet Tag route, type 6 (RFC
 * 9251). source_ip_len and group_ip_len are 0 (wildcard, no address
 * carried), 4 or 16; a wildcard group with a non-wildcard source is
 * invalid. originator_ip_len is 4 or 16. flags is carried verbatim,
 * including reserved bits; announcement flag profiles (RFC 9251
 * section 9.7) are not validated. */
typedef struct bgpkt_evpn_smet {
    bgpkt_rd rd;
    uint32_t ethernet_tag;
    uint8_t source_ip[16];
    uint8_t source_ip_len;
    uint8_t group_ip[16];
    uint8_t group_ip_len;
    uint8_t originator_ip[16];
    uint8_t originator_ip_len;
    uint8_t flags;
} bgpkt_evpn_smet;

/* One EVPN NLRI entry (AFI 25, SAFI 70): a route-type tag plus the
 * per-type payload. type is 1..6. */
typedef struct bgpkt_evpn_route {
    uint8_t type;
    union {
        bgpkt_evpn_ead ead;             /* type 1 */
        bgpkt_evpn_mac_ip mac_ip;       /* type 2 */
        bgpkt_evpn_imet imet;           /* type 3 */
        bgpkt_evpn_es es;               /* type 4 */
        bgpkt_evpn_ip_prefix ip_prefix; /* type 5 */
        bgpkt_evpn_smet smet;           /* type 6 */
    } u;
} bgpkt_evpn_route;

/* One numeric FlowSpec match term (RFC 8955 section 3.1): a list of
 * terms is ANDed/ORed by the and_bit of each term after the first
 * (and_bit set joins with AND, clear joins with OR); the first
 * term's and_bit is carried verbatim. lt/gt/eq select the comparison
 * (==, <, >, <=, >=, <>; all three set matches every value, no bits
 * set is a degenerate term, carried verbatim). value is the match
 * value. */
typedef struct bgpkt_flowspec_numeric {
    int and_bit;
    int lt;
    int gt;
    int eq;
    uint64_t value;
} bgpkt_flowspec_numeric;

/* One bitmask FlowSpec match term (RFC 8955 section 3.2): not_bit
 * inverts the match, match_bit set requires every set bit in value
 * to be present, clear requires any. value is 1 or 2 bytes. */
typedef struct bgpkt_flowspec_bitmask {
    int and_bit;
    int not_bit;
    int match_bit;
    uint16_t value;
} bgpkt_flowspec_bitmask;

/* One FlowSpec component (RFC 8955 section 4, RFC 8956 for IPv6
 * prefixes). type is 1..13. Exactly one payload is populated:
 *  - types 1, 2 (destination/source prefix): prefix_addr holds 4
 *    bytes (IPv4) or 16 bytes (IPv6, prefix_is_v6 nonzero);
 *    prefix_offset is the IPv6 offset byte, 0 for IPv4.
 *  - types 3-8, 10, 11, 13 (numeric): numeric/numeric_count.
 *  - types 9, 12 (bitmask): bitmask/bitmask_count.
 * The borrowed term arrays belong to the message. */
typedef struct bgpkt_flowspec_component {
    uint8_t type;
    uint8_t prefix_addr[16];
    uint8_t prefix_len;
    uint8_t prefix_offset;
    int prefix_is_v6;
    const bgpkt_flowspec_numeric *numeric;
    size_t numeric_count;
    const bgpkt_flowspec_bitmask *bitmask;
    size_t bitmask_count;
} bgpkt_flowspec_component;

/* One FlowSpec rule (RFC 8955 section 4): an ordered list of
 * components, strictly ascending by type code, at most one per type,
 * never empty. components is borrowed from the message. */
typedef struct bgpkt_flowspec_rule {
    const bgpkt_flowspec_component *components;
    size_t component_count;
} bgpkt_flowspec_rule;

/* One BGP-LS TLV (RFC 9552 section 5.1: type code + 2-byte length +
 * value). value is borrowed from the message. A TLV is used for NLRI
 * descriptors, node-descriptor sub-TLVs and BGP-LS Attribute
 * (type 29) TLVs alike. sub_tlvs is populated only for node
 * descriptor containers (256 Local Node Descriptors, 257 Remote
 * Node Descriptors): the sub-TLVs parsed out of value, in wire
 * order. raw_sub_tlv_count counts sub-TLVs of unknown type inside
 * the container, carried verbatim. */
typedef struct bgpkt_bgpls_tlv {
    uint16_t type;
    const uint8_t *value;
    size_t value_len;
    const struct bgpkt_bgpls_tlv *sub_tlvs;
    size_t sub_tlv_count;
    size_t raw_sub_tlv_count;
} bgpkt_bgpls_tlv;

/* One BGP-LS NLRI (AFI 16388, SAFI 71, RFC 9552 section 5.2). For
 * the four known types (1 Node, 2 Link, 3 IPv4 Topology Prefix,
 * 4 IPv6 Topology Prefix) the payload is a 1-byte protocol ID, an
 * 8-byte instance identifier, then descriptor TLVs in canonical
 * ascending order (type, then length, then value bytes; RFC 9552
 * section 5.2.1). descriptors and raw_descriptor_count are borrowed
 * from the message; raw_descriptor_count counts descriptors of
 * unknown type, carried verbatim. Any other NLRI type is opaque:
 * raw/raw_len hold the payload verbatim, protocol_id and identifier
 * are 0 and descriptors is NULL. */
typedef struct bgpkt_bgpls_nlri {
    uint16_t type;
    uint8_t protocol_id;
    uint64_t identifier;
    const bgpkt_bgpls_tlv *descriptors;
    size_t descriptor_count;
    size_t raw_descriptor_count;
    const uint8_t *raw;
    size_t raw_len;
} bgpkt_bgpls_nlri;

/* The BGP-LS Attribute (path attribute type 29, RFC 9552
 * section 5.3) as a parsed TLV list, in wire order. tlvs is
 * borrowed from the message; raw_tlv_count counts TLVs of unknown
 * type, carried verbatim. */
typedef struct bgpkt_bgpls_attr {
    const bgpkt_bgpls_tlv *tlvs;
    size_t tlv_count;
    size_t raw_tlv_count;
} bgpkt_bgpls_attr;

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
 * or 32 bytes for unicast; for VPN the next hop is the RD-stripped
 * address, 4 or 16 bytes, see below); when the next hop is 32 bytes
 * the second 16 bytes are the IPv6 link-local next hop (RFC 4760
 * section 3, RFC 2545 section 3) and link_local_next_hop points at
 * them, else it is NULL. Exactly one of the NLRI views is populated:
 * v4/v4_count when afi is 1 and safi is 1, v6/v6_count when afi is 2
 * and safi is 1, vpn4/vpn4_count when afi is 1 and safi is 128
 * (RFC 4364), vpn6/vpn6_count when afi is 2 and safi is 128,
 * evpn/evpn_count when afi is 25 and safi is 70 (RFC 7432),
 * flowspec/flowspec_count when afi is 1 and safi is 133
 * (RFC 8955) or afi is 2 and safi is 133 (RFC 8956),
 * bgpls/bgpls_count when afi is 16388 and safi is 71 (RFC 9552),
 * labeled4/labeled4_count when afi is 1 and safi is 4 (RFC 8277),
 * labeled6/labeled6_count when afi is 2 and safi is 4,
 * raw/raw_len for any validated bytes, never dropped). For VPN the stored next hop is
 * 12, 24 or 48 bytes (RD + address, RD + address + RD + link-local);
 * next_hop points past the RD at the address (4 or 16 bytes) and
 * link_local_next_hop points at the link-local address when the
 * stored form is 48 bytes. evpn_discarded counts EVPN routes
 * discarded as unrecognized types (RFC 7606 section 5.4, RFC 9136
 * section 3); their bytes are still carried in the message and
 * re-encoded verbatim. bgpls_discarded counts BGP-LS NLRIs
 * discarded for out-of-order descriptor TLVs (RFC 9552
 * section 5.2.1); their bytes are likewise carried and
 * re-encoded verbatim. */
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
    const bgpkt_vpn4_nlri *vpn4;
    size_t vpn4_count;
    const bgpkt_vpn6_nlri *vpn6;
    size_t vpn6_count;
    const bgpkt_evpn_route *evpn;
    size_t evpn_count;
    size_t evpn_discarded;
    const bgpkt_flowspec_rule *flowspec;
    size_t flowspec_count;
    const bgpkt_bgpls_nlri *bgpls;
    size_t bgpls_count;
    size_t bgpls_discarded;
    const bgpkt_labeled4_nlri *labeled4;
    size_t labeled4_count;
    const bgpkt_labeled6_nlri *labeled6;
    size_t labeled6_count;
    const bgpkt_rtc_nlri *rtc;
    size_t rtc_count;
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
    const bgpkt_vpn4_nlri *vpn4;
    size_t vpn4_count;
    const bgpkt_vpn6_nlri *vpn6;
    size_t vpn6_count;
    const bgpkt_evpn_route *evpn;
    size_t evpn_count;
    size_t evpn_discarded;
    const bgpkt_flowspec_rule *flowspec;
    size_t flowspec_count;
    const bgpkt_bgpls_nlri *bgpls;
    size_t bgpls_count;
    size_t bgpls_discarded;
    const bgpkt_labeled4_nlri *labeled4;
    size_t labeled4_count;
    const bgpkt_labeled6_nlri *labeled6;
    size_t labeled6_count;
    const bgpkt_rtc_nlri *rtc;
    size_t rtc_count;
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
