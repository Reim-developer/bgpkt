/* bgpkt UPDATE accessors and builders (RFC 4271 4.3).
 *
 * All returned pointers are BORROWED from the message, valid until the
 * message is freed. An accessor for an absent attribute returns NULL
 * (pointer accessors) or 0 (presence accessors).
 */
#ifndef BGPKT_UPDATE_H
#define BGPKT_UPDATE_H

#include <stddef.h>
#include <stdint.h>

#include "bgpkt/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A new, empty UPDATE message. Attributes, withdrawn routes and NLRI
 * are added with the setters below. */
bgpkt_error bgpkt_msg_new_update(const bgpkt_allocator *alloc,
                                 bgpkt_msg **out);

/* Number of withdrawn routes. */
size_t bgpkt_update_withdrawn_count(const bgpkt_msg *msg);

/* The i-th withdrawn route (0-based). Returns NULL when i is out of
 * range. Borrowed. */
const bgpkt_prefix *bgpkt_update_withdrawn_at(const bgpkt_msg *msg,
                                              size_t i);

/* Number of announced (NLRI) routes. */
size_t bgpkt_update_nlri_count(const bgpkt_msg *msg);

/* The i-th announced route (0-based). Returns NULL when i is out of
 * range. Borrowed. */
const bgpkt_prefix *bgpkt_update_nlri_at(const bgpkt_msg *msg, size_t i);

/* ORIGIN (type 1): 0 IGP, 1 EGP, 2 INCOMPLETE. Returns 1 and sets
 * *out when present, else 0. */
int bgpkt_update_origin(const bgpkt_msg *msg, uint8_t *out);

/* AS_PATH (type 2). Returns NULL when absent. Borrowed; the segments
 * and their AS arrays belong to the message. */
const bgpkt_as_path *bgpkt_update_as_path(const bgpkt_msg *msg);

/* NEXT_HOP (type 3): the 4-byte address in wire order, or NULL when
 * absent. Borrowed. */
const uint8_t *bgpkt_update_next_hop(const bgpkt_msg *msg);

/* MULTI_EXIT_DISC (type 4). Returns 1 and sets *out when present. */
int bgpkt_update_med(const bgpkt_msg *msg, uint32_t *out);

/* LOCAL_PREF (type 5). Returns 1 and sets *out when present. */
int bgpkt_update_local_pref(const bgpkt_msg *msg, uint32_t *out);

/* ATOMIC_AGGREGATE (type 6). Returns 1 when present, else 0. */
int bgpkt_update_atomic_aggregate(const bgpkt_msg *msg);

/* AGGREGATOR (type 7). Returns 1 and sets *as_out and addr_out[4]
 * when present, else 0. */
int bgpkt_update_aggregator(const bgpkt_msg *msg, uint32_t *as_out,
                            uint8_t addr_out[4]);

/* Number of path attributes, in wire order. */
size_t bgpkt_update_attr_count(const bgpkt_msg *msg);

/* The i-th path attribute (0-based). Returns NULL when i is out of
 * range. Borrowed. */
const bgpkt_attr *bgpkt_update_attr_at(const bgpkt_msg *msg, size_t i);

/* The first attribute with this type code, or NULL when absent.
 * Borrowed. */
const bgpkt_attr *bgpkt_update_find_attr(const bgpkt_msg *msg, uint8_t type);

/* Builders. Each returns BGPKT_OK on success; on failure the message
 * is unchanged. Setting an attribute that is already present returns
 * BGPKT_ERR_DUPLICATE_ATTRIBUTE. */

/* Add a withdrawn route / an announced route. The prefix length must
 * be 0..32 and trailing bits beyond the length must be zero, else
 * BGPKT_ERR_BAD_PREFIX. The prefix is copied. */
bgpkt_error bgpkt_update_add_withdrawn(bgpkt_msg *msg,
                                       const bgpkt_prefix *prefix);
bgpkt_error bgpkt_update_add_nlri(bgpkt_msg *msg,
                                  const bgpkt_prefix *prefix);

/* Set ORIGIN (0 IGP, 1 EGP, 2 INCOMPLETE). Any other value returns
 * BGPKT_ERR_BAD_ATTRIBUTE. */
bgpkt_error bgpkt_update_set_origin(bgpkt_msg *msg, uint8_t origin);

/* Set AS_PATH from segments. segments is an array of count segments;
 * each segment's asns array (count entries) is copied. A segment with
 * type other than BGPKT_AS_SET / BGPKT_AS_SEQUENCE, or with count 0,
 * returns BGPKT_ERR_BAD_AS_PATH. as4 nonzero encodes 4-octet AS
 * numbers (RFC 6793), zero encodes 2-octet. The message records one
 * AS size for AS_PATH and AGGREGATOR: a later setter that disagrees
 * with the recorded size returns BGPKT_ERR_BAD_ATTRIBUTE. */
bgpkt_error bgpkt_update_set_as_path(bgpkt_msg *msg,
                                     const bgpkt_as_path_segment *segments,
                                     size_t count, int as4);

/* Set NEXT_HOP. The address must not be 0.0.0.0 (else
 * BGPKT_ERR_BAD_ATTRIBUTE). */
bgpkt_error bgpkt_update_set_next_hop(bgpkt_msg *msg,
                                      const uint8_t addr[4]);

/* Set MULTI_EXIT_DISC / LOCAL_PREF. */
bgpkt_error bgpkt_update_set_med(bgpkt_msg *msg, uint32_t med);
bgpkt_error bgpkt_update_set_local_pref(bgpkt_msg *msg, uint32_t value);

/* Set ATOMIC_AGGREGATE (zero-length attribute). */
bgpkt_error bgpkt_update_set_atomic_aggregate(bgpkt_msg *msg);

/* Set AGGREGATOR. as4 selects the encoding width: zero encodes a
 * 2-octet AS (6 value bytes), nonzero a 4-octet AS (8 value bytes).
 * An AS that does not fit the selected width returns
 * BGPKT_ERR_BAD_ATTRIBUTE. The message records one AS size for
 * AS_PATH and AGGREGATOR: a later setter that disagrees with the
 * recorded size returns BGPKT_ERR_BAD_ATTRIBUTE. */
bgpkt_error bgpkt_update_set_aggregator(bgpkt_msg *msg, uint32_t as,
                                        const uint8_t addr[4], int as4);

/* Add an attribute by raw value bytes. The value bytes are copied.
 * Well-known types 1-7 are rejected (use the typed setters);
 * adding a type that is already present returns
 * BGPKT_ERR_DUPLICATE_ATTRIBUTE. flags must have the unused low
 * four bits clear, else BGPKT_ERR_BAD_ATTRIBUTE. The extended-length
 * bit (0x10) is honored at encode time when set. */
bgpkt_error bgpkt_update_add_attribute_raw(bgpkt_msg *msg, uint8_t flags,
                                           uint8_t type,
                                           const uint8_t *value,
                                           size_t value_len);

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_UPDATE_H */
