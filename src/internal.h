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

/* Message lifecycle and growth helpers (msg.c). */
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
