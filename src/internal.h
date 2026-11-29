/* bgpkt private helpers. Not installed; only the library itself
 * includes this file. */
#ifndef BGPKT_INTERNAL_H
#define BGPKT_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "bgpkt.h"

/* Allocator helpers (alloc.c). The default allocator is the ONLY place
 * in the library that calls malloc/realloc/free directly. */
int bgpkt_alloc_init(bgpkt_allocator *out, const bgpkt_allocator *in);
void *bgpkt_alloc(const bgpkt_allocator *a, size_t size);
void *bgpkt_realloc(const bgpkt_allocator *a, void *ptr, size_t size);
void bgpkt_free(const bgpkt_allocator *a, void *ptr);
uint8_t *bgpkt_alloc_copy_bytes(const bgpkt_allocator *a, const uint8_t *src,
                                size_t len);

/* Big-endian reads. The caller guarantees the bytes are in range. */
uint16_t bgpkt_rd_u16(const uint8_t *p);
uint32_t bgpkt_rd_u32(const uint8_t *p);
void bgpkt_wr_u16(uint8_t *p, uint16_t v);
void bgpkt_wr_u32(uint8_t *p, uint32_t v);

/* One stored capability (owned value bytes). The layout matches the
 * public bgpkt_capability view (code, value pointer, length), so the
 * accessor can return a pointer into this array. */
typedef struct bgpkt_raw_cap {
    uint8_t code;
    uint8_t *value;
    size_t len;
} bgpkt_raw_cap;

/* One stored optional parameter (owned value bytes). */
typedef struct bgpkt_raw_param {
    uint8_t type;
    uint8_t *value;
    size_t len;
} bgpkt_raw_param;

/* One stored path attribute (owned value bytes, no flags/type/length). */
typedef struct bgpkt_raw_attr {
    uint8_t flags;
    uint8_t type;
    uint8_t *value;
    size_t len;
} bgpkt_raw_attr;

/* The message. The public header only declares it opaque. */
struct bgpkt_msg {
    bgpkt_allocator alloc;
    enum bgpkt_msg_kind kind;
    /* AS size recorded for AS_PATH / AGGREGATOR: as4_known is set by
     * decode options or by the first AS_PATH / AGGREGATOR setter. */
    int as4;
    int as4_known;
    /* OPEN */
    uint16_t my_as;
    uint16_t hold_time;
    uint8_t router_id[4];
    bgpkt_raw_param *params;
    size_t param_count;
    size_t param_cap;
    bgpkt_raw_cap *caps;
    size_t cap_count;
    size_t cap_cap;
    /* UPDATE */
    bgpkt_prefix *withdrawn;
    size_t withdrawn_count;
    size_t withdrawn_cap;
    bgpkt_prefix *nlri;
    size_t nlri_count;
    size_t nlri_cap;
    bgpkt_raw_attr *attrs;
    size_t attr_count;
    size_t attr_cap;
    /* Typed attribute views, parsed from attrs at decode time and set
     * by the setters at build time. */
    int has_origin;
    uint8_t origin;
    int has_as_path;
    bgpkt_as_path_segment *as_path_segments;
    size_t as_path_count;
    size_t as_path_cap;
    /* Borrowed view of the AS_PATH, kept in sync with the segments
     * above; bgpkt_update_as_path() returns a pointer to this slot. */
    bgpkt_as_path as_path_view;
    int has_next_hop;
    uint8_t next_hop[4];
    int has_med;
    uint32_t med;
    int has_local_pref;
    uint32_t local_pref;
    int has_atomic;
    int has_aggregator;
    uint32_t agg_as;
    uint8_t agg_addr[4];
    /* BGP-LS Attribute (type 29) typed view, parsed at decode time
     * and set by bgpkt_update_set_bgpls_attr at build time. The TLV
     * array points into bgpls_attr_block, one owned copy of the
     * attribute value bytes. */
    bgpkt_bgpls_tlv *bgpls_attr_tlvs;
    size_t bgpls_attr_count;
    size_t bgpls_attr_cap;
    size_t bgpls_attr_raw_count;
    uint8_t *bgpls_attr_block;
    int has_bgpls_attr;
    bgpkt_bgpls_attr bgpls_attr_view;
    /* MP_REACH_NLRI (type 14) typed view. next_hop is stored inline
     * (at most 48 bytes inline: 32 for unicast global +
     * link-local, 48 for a VPN next hop with two RDs; a raw
     * family's next hop longer than 48 bytes spills to the heap
     * buffer mp_reach_nh_heap, up to the 255-byte wire cap).
     * Exactly one of the NLRI lists is populated: v4 for AFI 1 /
     * SAFI 1, v6 for AFI 2 / SAFI 1, vpn4 for AFI 1 / SAFI 128,
     * vpn6 for AFI 2 / SAFI 128, evpn for
     * AFI 25 / SAFI 70, flowspec for AFI 1 / SAFI 133, bgpls for
     * AFI 16388 / SAFI 71, raw for any other AFI/SAFI. Each VPN
     * entry owns its label array; EVPN routes are self-contained
     * values; each FlowSpec rule owns one block holding its
     * components and their term arrays; each BGP-LS NLRI owns one
     * block holding its descriptors, their value bytes and their
     * node sub-TLV arrays. evpn_discarded counts EVPN routes
     * discarded as unrecognized types (RFC 7606 section 5.4);
     * bgpls_discarded counts BGP-LS NLRIs discarded for
     * out-of-order descriptor TLVs (RFC 9552 section 5.2.1). */
    int has_mp_reach;
    uint16_t mp_reach_afi;
    uint8_t mp_reach_safi;
    uint8_t mp_reach_nh[48];
    /* Heap overflow for a raw family's next hop longer than the
     * 48-byte inline buffer (the wire NH-Len is one octet, so up
     * to 255 bytes). NULL when the inline buffer holds the next
     * hop. Typed families never use this: their next-hop lengths
     * are at most 48. */
    uint8_t *mp_reach_nh_heap;
    size_t mp_reach_nh_len;
    bgpkt_prefix *mp_reach_v4;
    size_t mp_reach_v4_count;
    size_t mp_reach_v4_cap;
    bgpkt_prefix6 *mp_reach_v6;
    size_t mp_reach_v6_count;
    size_t mp_reach_v6_cap;
    bgpkt_vpn4_nlri *mp_reach_vpn4;
    size_t mp_reach_vpn4_count;
    size_t mp_reach_vpn4_cap;
    bgpkt_vpn6_nlri *mp_reach_vpn6;
    size_t mp_reach_vpn6_count;
    size_t mp_reach_vpn6_cap;
    bgpkt_evpn_route *mp_reach_evpn;
    size_t mp_reach_evpn_count;
    size_t mp_reach_evpn_cap;
    size_t mp_reach_evpn_discarded;
    bgpkt_flowspec_rule *mp_reach_flowspec;
    size_t mp_reach_flowspec_count;
    size_t mp_reach_flowspec_cap;
    uint8_t **mp_reach_flowspec_blocks;
    size_t mp_reach_flowspec_blocks_cap;
    bgpkt_bgpls_nlri *mp_reach_bgpls;
    size_t mp_reach_bgpls_count;
    size_t mp_reach_bgpls_cap;
    size_t mp_reach_bgpls_discarded;
    uint8_t **mp_reach_bgpls_blocks;
    size_t mp_reach_bgpls_blocks_cap;
    bgpkt_labeled4_nlri *mp_reach_labeled4;
    size_t mp_reach_labeled4_count;
    size_t mp_reach_labeled4_cap;
    bgpkt_labeled6_nlri *mp_reach_labeled6;
    size_t mp_reach_labeled6_count;
    size_t mp_reach_labeled6_cap;
    bgpkt_rtc_nlri *mp_reach_rtc;
    size_t mp_reach_rtc_count;
    size_t mp_reach_rtc_cap;
    uint8_t *mp_reach_raw;
    size_t mp_reach_raw_len;
    bgpkt_mp_reach mp_reach_view;
    /* MP_UNREACH_NLRI (type 15) typed view. Same NLRI rule as above;
     * no next hop. Withdrawn VPN entries carry no labels: the wire
     * holds the 0x800000 compatibility field instead. */
    int has_mp_unreach;
    uint16_t mp_unreach_afi;
    uint8_t mp_unreach_safi;
    bgpkt_prefix *mp_unreach_v4;
    size_t mp_unreach_v4_count;
    size_t mp_unreach_v4_cap;
    bgpkt_prefix6 *mp_unreach_v6;
    size_t mp_unreach_v6_count;
    size_t mp_unreach_v6_cap;
    bgpkt_vpn4_nlri *mp_unreach_vpn4;
    size_t mp_unreach_vpn4_count;
    size_t mp_unreach_vpn4_cap;
    bgpkt_vpn6_nlri *mp_unreach_vpn6;
    size_t mp_unreach_vpn6_count;
    size_t mp_unreach_vpn6_cap;
    bgpkt_evpn_route *mp_unreach_evpn;
    size_t mp_unreach_evpn_count;
    size_t mp_unreach_evpn_cap;
    size_t mp_unreach_evpn_discarded;
    bgpkt_flowspec_rule *mp_unreach_flowspec;
    size_t mp_unreach_flowspec_count;
    size_t mp_unreach_flowspec_cap;
    uint8_t **mp_unreach_flowspec_blocks;
    size_t mp_unreach_flowspec_blocks_cap;
    bgpkt_bgpls_nlri *mp_unreach_bgpls;
    size_t mp_unreach_bgpls_count;
    size_t mp_unreach_bgpls_cap;
    size_t mp_unreach_bgpls_discarded;
    uint8_t **mp_unreach_bgpls_blocks;
    bgpkt_labeled4_nlri *mp_unreach_labeled4;
    size_t mp_unreach_labeled4_count;
    size_t mp_unreach_labeled4_cap;
    bgpkt_labeled6_nlri *mp_unreach_labeled6;
    size_t mp_unreach_labeled6_count;
    size_t mp_unreach_labeled6_cap;
    bgpkt_rtc_nlri *mp_unreach_rtc;
    size_t mp_unreach_rtc_count;
    size_t mp_unreach_rtc_cap;
    size_t mp_unreach_bgpls_blocks_cap;
    uint8_t *mp_unreach_raw;
    size_t mp_unreach_raw_len;
    bgpkt_mp_unreach mp_unreach_view;
    /* NOTIFICATION */
    uint8_t notif_code;
    uint8_t notif_subcode;
    uint8_t *notif_data;
    size_t notif_data_len;
    /* ROUTE-REFRESH (RFC 2918, RFC 7313) */
    uint16_t rr_afi;
    uint8_t rr_subtype;
    uint8_t rr_safi;
};

/* MP NLRI families (RFC 4760/4364/7432/8955/8956/9552). The
 * classifier decides which typed parser/builder owns an (AFI, SAFI)
 * pair; anything else is carried as validated raw bytes. */
enum bgpkt_mp_family {
    BGPKT_MP_UNICAST,  /* (1, 1), (2, 1) */
    BGPKT_MP_VPN,      /* (1, 128), (2, 128) */
    BGPKT_MP_EVPN,     /* (25, 70) */
    BGPKT_MP_FLOWSPEC, /* (1, 133), (2, 133) */
    BGPKT_MP_BGP_LS,   /* (16388, 71) */
    BGPKT_MP_LABELED,  /* (1, 4), (2, 4) */
    BGPKT_MP_RTC,      /* (1, 132) */
    BGPKT_MP_RAW       /* anything else */
};
enum bgpkt_mp_family bgpkt_mp_classify(uint16_t afi, uint8_t safi);

/* Setter helpers shared by the MP builders in mp.c and
 * mp_families.c (previously duplicated statics in both files). */
int bgpkt_mp_is_update(const bgpkt_msg *msg);
int bgpkt_mp_has_attr(const bgpkt_msg *msg, uint8_t type);
int bgpkt_mp_next_hop_is_zero(const uint8_t *nh, size_t len);
bgpkt_msg *bgpkt_msg_new(const bgpkt_allocator *alloc,
                         enum bgpkt_msg_kind kind);
bgpkt_error bgpkt_msg_add_param(bgpkt_msg *msg, uint8_t type,
                                const uint8_t *value, size_t len);
bgpkt_error bgpkt_msg_add_cap(bgpkt_msg *msg, uint8_t code,
                              const uint8_t *value, size_t len);
bgpkt_error bgpkt_msg_add_attr(bgpkt_msg *msg, uint8_t flags, uint8_t type,
                               const uint8_t *value, size_t len);
bgpkt_error bgpkt_msg_add_prefix(bgpkt_msg *msg, int withdrawn,
                                 const bgpkt_prefix *prefix);
bgpkt_error bgpkt_msg_set_as_path_segments(
    bgpkt_msg *msg, const bgpkt_as_path_segment *segments, size_t count);
void bgpkt_msg_free_segments(bgpkt_msg *msg);

/* Prefix validation shared by decode and builders: len 0..32 and
 * trailing bits beyond len zero. Returns BGPKT_OK or
 * BGPKT_ERR_BAD_PREFIX. */
bgpkt_error bgpkt_prefix_validate(const bgpkt_prefix *prefix);

/* Attribute flags for a builder: set the extended-length bit when
 * the value needs two length octets (RFC 4271 section 4.3). Decode
 * keeps wire flags verbatim; only builders normalize. */
uint8_t bgpkt_attr_flags_for_len(uint8_t flags, size_t len);

/* IPv6 prefix validation: len 0..128 and trailing bits beyond len
 * zero. Returns BGPKT_OK or BGPKT_ERR_BAD_PREFIX. */
bgpkt_error bgpkt_prefix6_validate(const bgpkt_prefix6 *prefix);

/* MP_REACH_NLRI / MP_UNREACH_NLRI view storage (msg.c). reach is
 * nonzero for MP_REACH, zero for MP_UNREACH. */
bgpkt_error bgpkt_msg_set_mp_header(bgpkt_msg *msg, int reach,
                                    uint16_t afi, uint8_t safi,
                                    const uint8_t *nh, size_t nh_len);
bgpkt_error bgpkt_msg_add_mp_prefix(bgpkt_msg *msg, int reach, int v6,
                                    const bgpkt_prefix *p4,
                                    const bgpkt_prefix6 *p6);
/* Append one VPN NLRI entry (deep copy: the entry's label array is
 * copied). For MP_UNREACH the labels are dropped: a withdraw carries
 * the 0x800000 compatibility field, not a stack. */
bgpkt_error bgpkt_msg_add_mp_vpn(bgpkt_msg *msg, int reach, int v6,
                                 const bgpkt_vpn4_nlri *e4,
                                 const bgpkt_vpn6_nlri *e6);

/* Deep-copy one labeled-unicast NLRI (labels copied; a withdraw
 * carries no labels, like VPN). */
bgpkt_error bgpkt_msg_add_mp_labeled(bgpkt_msg *msg, int reach, int v6,
                                     const bgpkt_labeled4_nlri *e4,
                                     const bgpkt_labeled6_nlri *e6);
/* Append one RT-Constrain NLRI (by value: entries are flat). */
bgpkt_error bgpkt_msg_add_mp_rtc(bgpkt_msg *msg, int reach,
                                 const bgpkt_rtc_nlri *entry);
/* Append one EVPN route (by value: routes are self-contained). */
bgpkt_error bgpkt_msg_add_mp_evpn(bgpkt_msg *msg, int reach,
                                  const bgpkt_evpn_route *route);
/* Count one EVPN route discarded as an unrecognized type (RFC 7606
 * section 5.4). */
void bgpkt_msg_count_mp_evpn_discarded(bgpkt_msg *msg, int reach);
/* Append one FlowSpec rule (deep copy: the rule's components and
 * their term arrays are copied into one owned block). */
bgpkt_error bgpkt_msg_add_mp_flowspec(bgpkt_msg *msg, int reach,
                                      const bgpkt_flowspec_rule *rule);
/* Append one BGP-LS NLRI (deep copy: the NLRI's descriptors, their
 * value bytes and their node sub-TLV arrays are copied into one
 * owned block). */
bgpkt_error bgpkt_msg_add_mp_bgpls(bgpkt_msg *msg, int reach,
                                   const bgpkt_bgpls_nlri *nlri);
/* Count one BGP-LS NLRI discarded for out-of-order descriptor TLVs
 * (RFC 9552 section 5.2.1). */
void bgpkt_msg_count_mp_bgpls_discarded(bgpkt_msg *msg, int reach);
/* Store the parsed BGP-LS Attribute view (deep copy of the TLV
 * list; the TLV values point into one owned copy of the attribute
 * value bytes). A second call replaces the view. */
bgpkt_error bgpkt_msg_set_bgpls_attr(bgpkt_msg *msg,
                                     const bgpkt_bgpls_tlv *tlvs,
                                     size_t count, size_t raw_count,
                                     const uint8_t *value,
                                     size_t value_len);

/* Drop a previously stored BGP-LS Attribute view (used when the
 * attribute add that follows the view fails). */
void bgpkt_msg_clear_bgpls_attr(bgpkt_msg *msg);
/* BGP-LS codec (bgpls.c): validate one NLRI section (MP_REACH /
 * MP_UNREACH value bytes after the next-hop/reserved framing) or
 * one BGP-LS Attribute value and record the typed views. */
bgpkt_error bgpkt_bgpls_parse_nlri(bgpkt_msg *msg, int reach,
                                   const uint8_t *v, size_t nlri_start,
                                   size_t vlen, size_t value_off,
                                   bgpkt_decode_error *err);
bgpkt_error bgpkt_bgpls_parse_attr(bgpkt_msg *msg, const uint8_t *v,
                                   size_t vlen, size_t value_off,
                                   bgpkt_decode_error *err);

/* Which typed entry list a builder hands to bgpkt_mpf_store. */
enum mpf_entries {
    MPF_ENTRIES_VPN4,
    MPF_ENTRIES_VPN6,
    MPF_ENTRIES_EVPN,
    MPF_ENTRIES_FLOWSPEC,
    MPF_ENTRIES_BGP_LS,
    MPF_ENTRIES_LABELED4,
    MPF_ENTRIES_LABELED6,
    MPF_ENTRIES_RTC
};

/* Store one MP attribute for the typed families (mp_families.c):
 * fill the typed view first, then the raw attribute bytes. On
 * failure the view is cleared, so a failed setter leaves the
 * message unchanged. The caller has already validated and encoded
 * the value bytes. */
bgpkt_error bgpkt_mpf_store(bgpkt_msg *msg, int reach, uint8_t type,
                            const uint8_t *value, size_t total,
                            uint16_t afi, uint8_t safi,
                            const uint8_t *nh, size_t nh_len,
                            int entries_kind, const void *entries,
                            size_t count);
bgpkt_error bgpkt_msg_set_mp_raw(bgpkt_msg *msg, int reach, uint16_t afi,
                                 uint8_t safi, const uint8_t *nh,
                                 size_t nh_len, const uint8_t *raw,
                                 size_t raw_len);
void bgpkt_msg_clear_mp(bgpkt_msg *msg, int reach);
void bgpkt_msg_free_mp(bgpkt_msg *msg);

/* Nonzero when the MP attribute carries NLRI (a parsed prefix or a
 * nonempty raw NLRI section). */
int bgpkt_msg_mp_has_nlri(const bgpkt_msg *msg, int reach);

/* Known capability length checks (open.c): returns BGPKT_OK when the
 * capability length is acceptable, BGPKT_ERR_BAD_CAPABILITY otherwise.
 * Codes 1, 2, 65 and 128 have fixed lengths; all other codes accept
 * any length. */
bgpkt_error bgpkt_capability_length_check(uint8_t code, size_t len);

/* Attribute flag rules (update.c): expected flags for the typed
 * attributes, ignoring the extended-length bit. Returns 1 when type
 * is a typed attribute (1-7). */
int bgpkt_attr_is_typed(uint8_t type);
uint8_t bgpkt_attr_expected_flags(uint8_t type);

#endif /* BGPKT_INTERNAL_H */
