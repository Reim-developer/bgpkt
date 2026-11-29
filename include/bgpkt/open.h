/* bgpkt OPEN accessors and builders (RFC 4271 4.2).
 *
 * All returned pointers are BORROWED from the message, valid until the
 * message is freed.
 */
#ifndef BGPKT_OPEN_H
#define BGPKT_OPEN_H

#include <stddef.h>
#include <stdint.h>

#include "bgpkt/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The 2-octet AS number from the OPEN body, as sent on the wire. When
 * the peer's AS exceeds 65535 this is AS_TRANS (23456) and the true AS
 * is in the 4-octet AS capability; see bgpkt_open_effective_as(). */
uint16_t bgpkt_open_my_as(const bgpkt_msg *msg);

/* Proposed hold time in seconds (0 or >= 3). */
uint16_t bgpkt_open_hold_time(const bgpkt_msg *msg);

/* The 4-byte BGP Identifier (router ID), in wire order. Borrowed. */
const uint8_t *bgpkt_open_router_id(const bgpkt_msg *msg);

/* Number of optional parameters carried by the OPEN. */
size_t bgpkt_open_opt_param_count(const bgpkt_msg *msg);

/* The i-th optional parameter (0-based). Returns NULL when i is out of
 * range. Borrowed. */
const bgpkt_opt_param *bgpkt_open_opt_param_at(const bgpkt_msg *msg,
                                               size_t i);

/* Number of capabilities, summed over all type-2 optional parameters. */
size_t bgpkt_open_capability_count(const bgpkt_msg *msg);

/* The i-th capability (0-based, in wire order). Returns NULL when i is
 * out of range. Borrowed. */
const bgpkt_capability *bgpkt_open_capability_at(const bgpkt_msg *msg,
                                                 size_t i);

/* Nonzero when a capability with this code is present. */
int bgpkt_open_has_capability(const bgpkt_msg *msg, uint8_t code);

/* The value of the first capability with this code, or NULL when
 * absent. *len is the value length (0 when absent). Borrowed. */
const uint8_t *bgpkt_open_capability_value(const bgpkt_msg *msg,
                                           uint8_t code, size_t *len);

/* Nonzero when the 4-octet AS capability (code 65) is present, and
 * *as_out is the 4-octet AS number. Returns 0 and leaves *as_out
 * unchanged when the capability is absent. */
int bgpkt_open_as4(const bgpkt_msg *msg, uint32_t *as_out);

/* The peer's effective AS: the 4-octet AS capability value when
 * present, else my_as. */
uint32_t bgpkt_open_effective_as(const bgpkt_msg *msg);

/* Add a capability to an OPEN message under construction. value may be
 * NULL when value_len is 0; the value bytes are copied. Known
 * capabilities are length-checked (code 1 MP-BGP: 4, code 2 Route
 * Refresh: 0, code 65 4-octet AS: 4, code 128 Route Refresh: 0) and a
 * bad length returns BGPKT_ERR_BAD_CAPABILITY. The capability is
 * appended to the type-2 optional parameter (created when absent),
 * preserving wire order. */
bgpkt_error bgpkt_open_add_capability(bgpkt_msg *msg, uint8_t code,
                                      const uint8_t *value, size_t value_len);

/* Add the 4-octet AS capability (code 65) with the given AS number. */
bgpkt_error bgpkt_open_add_capability_as4(bgpkt_msg *msg, uint32_t as4);

/* Add a Multiprotocol Extensions capability (code 1, RFC 4760 section
 * 8): AFI (2 bytes), reserved byte 0, SAFI (1 byte). A speaker that
 * supports several <AFI, SAFI> pairs advertises one capability per
 * pair. */
bgpkt_error bgpkt_open_add_capability_mp(bgpkt_msg *msg, uint16_t afi,
                                         uint8_t safi);

/* Nonzero when a Multiprotocol Extensions capability for this
 * <AFI, SAFI> pair is present. */
int bgpkt_open_has_mp(const bgpkt_msg *msg, uint16_t afi, uint8_t safi);

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_OPEN_H */
