/* bgpkt MP_REACH_NLRI / MP_UNREACH_NLRI accessors and builders
 * (RFC 4760).
 *
 * All returned pointers are BORROWED from the message, valid until the
 * message is freed. An accessor for an absent attribute returns NULL.
 */
#ifndef BGPKT_MP_H
#define BGPKT_MP_H

#include <stddef.h>
#include <stdint.h>

#include "bgpkt/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* MP_REACH_NLRI (type 14). Returns NULL when absent. Borrowed; the
 * prefixes and the raw bytes belong to the message. */
const bgpkt_mp_reach *bgpkt_update_mp_reach(const bgpkt_msg *msg);

/* MP_UNREACH_NLRI (type 15). Returns NULL when absent. Borrowed. */
const bgpkt_mp_unreach *bgpkt_update_mp_unreach(const bgpkt_msg *msg);

/* Set MP_REACH_NLRI for IPv4 unicast (AFI 1, SAFI 1): next_hop is 4
 * bytes, prefixes are IPv4. An empty prefix list is the End-of-RIB
 * marker. Fails with BGPKT_ERR_DUPLICATE_ATTRIBUTE when MP_REACH is
 * already present, BGPKT_ERR_BAD_ATTRIBUTE when next_hop is 0.0.0.0,
 * BGPKT_ERR_BAD_PREFIX for an invalid prefix. The extended-length
 * bit is set automatically when the value exceeds 255 bytes. */
bgpkt_error bgpkt_update_set_mp_reach(bgpkt_msg *msg,
                                      const uint8_t *next_hop,
                                      const bgpkt_prefix *prefixes,
                                      size_t count);

/* Set MP_REACH_NLRI for IPv6 unicast (AFI 2, SAFI 1): next_hop is 16
 * bytes; link_local_next_hop is NULL for a 16-byte next hop or 16
 * bytes for the 32-byte form (global + link-local). Same errors as
 * bgpkt_update_set_mp_reach; an all-zero global next hop is
 * rejected. */
bgpkt_error bgpkt_update_set_mp_reach6(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const uint8_t *link_local_next_hop, const bgpkt_prefix6 *prefixes,
    size_t count);

/* Set MP_REACH_NLRI for VPNv4 (AFI 1, SAFI 128, RFC 4364): the next
 * hop is a 4-byte IPv4 address, stored on the wire as a 12-byte
 * next hop (zero RD + address). Each entry carries an MPLS label
 * stack (non-empty, bottom-of-stack exactly on the last entry), a
 * Route Distinguisher and an IPv4 prefix. An empty entry list is
 * the End-of-RIB marker. Same duplicate error as
 * bgpkt_update_set_mp_reach; an all-zero next hop or an invalid
 * entry fails with BGPKT_ERR_BAD_ATTRIBUTE. */
bgpkt_error bgpkt_update_set_mp_reach_vpn4(bgpkt_msg *msg,
                                           const uint8_t *next_hop,
                                           const bgpkt_vpn4_nlri *entries,
                                           size_t count);

/* Set MP_REACH_NLRI for VPNv6 (AFI 2, SAFI 128): the next hop is a
 * 16-byte IPv6 address; link_local_next_hop is NULL for a 24-byte
 * next hop or 16 bytes for the 48-byte form (global + link-local).
 * Same errors as bgpkt_update_set_mp_reach_vpn4. */
bgpkt_error bgpkt_update_set_mp_reach_vpn6(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const uint8_t *link_local_next_hop,
    const bgpkt_vpn6_nlri *entries, size_t count);

/* Set MP_REACH_NLRI for labeled unicast IPv4 (AFI 1, SAFI 4,
 * RFC 8277): the next hop is a 4-byte IPv4 address. Each entry
 * carries an MPLS label stack (non-empty, bottom-of-stack exactly
 * on the last entry) and an IPv4 prefix — the VPN layout minus the
 * Route Distinguisher. An empty entry list is the End-of-RIB
 * marker. Same duplicate error as bgpkt_update_set_mp_reach; an
 * all-zero next hop or an invalid entry fails with
 * BGPKT_ERR_BAD_ATTRIBUTE. */
bgpkt_error bgpkt_update_set_mp_reach_labeled4(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const bgpkt_labeled4_nlri *entries, size_t count);

/* Set MP_REACH_NLRI for labeled unicast IPv6 (AFI 2, SAFI 4,
 * RFC 8277): the next hop is a 16-byte IPv6 address;
 * link_local_next_hop is NULL for a 16-byte next hop or 16 bytes
 * for the 32-byte form (global + link-local). Same errors as
 * bgpkt_update_set_mp_reach_labeled4. */
bgpkt_error bgpkt_update_set_mp_reach_labeled6(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const uint8_t *link_local_next_hop,
    const bgpkt_labeled6_nlri *entries, size_t count);

/* Set MP_UNREACH_NLRI for labeled unicast IPv4 (AFI 1, SAFI 4):
 * the wire carries the RFC 8277 section 2.4 compatibility field
 * (0x800000) in the label position; each entry's labels are
 * ignored and only its prefix is validated. Same duplicate error
 * as bgpkt_update_set_mp_unreach. */
bgpkt_error bgpkt_update_set_mp_unreach_labeled4(
    bgpkt_msg *msg, const bgpkt_labeled4_nlri *entries, size_t count);

/* Set MP_UNREACH_NLRI for labeled unicast IPv6 (AFI 2, SAFI 4).
 * Same errors as bgpkt_update_set_mp_unreach_labeled4. */
bgpkt_error bgpkt_update_set_mp_unreach_labeled6(
    bgpkt_msg *msg, const bgpkt_labeled6_nlri *entries, size_t count);

/* Set MP_REACH_NLRI for RT-Constrain (AFI 1, SAFI 132, RFC 4684):
 * the next hop is a 4-byte IPv4 address. Each entry is an origin
 * AS + route target prefix: length 0 is the default/wildcard
 * membership (origin AS and route target must be zero), any other
 * length is 32..96 with no bits set past it. An empty entry list
 * is the End-of-RIB marker. Same duplicate error as
 * bgpkt_update_set_mp_reach; an all-zero next hop or an invalid
 * entry fails with BGPKT_ERR_BAD_ATTRIBUTE (or BGPKT_ERR_BAD_PREFIX
 * for a bad length or trailing bits). */
bgpkt_error bgpkt_update_set_mp_reach_rtc(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const bgpkt_rtc_nlri *entries, size_t count);

/* Set MP_UNREACH_NLRI for RT-Constrain (AFI 1, SAFI 132). Same
 * errors as bgpkt_update_set_mp_reach_rtc, minus the next hop. */
bgpkt_error bgpkt_update_set_mp_unreach_rtc(
    bgpkt_msg *msg, const bgpkt_rtc_nlri *entries, size_t count);

/* Set MP_REACH_NLRI for EVPN (AFI 25, SAFI 70, RFC 7432): the next
 * hop is a 4-byte IPv4 or 16-byte IPv6 address, given by next_hop
 * and next_hop_len. Each route is one of types 1-6 with its typed
 * payload (see bgpkt_evpn_route); an unknown type fails with
 * BGPKT_ERR_INVALID. An empty route list is the End-of-RIB marker.
 * Same duplicate error as bgpkt_update_set_mp_reach; an all-zero
 * next hop or an invalid route fails with BGPKT_ERR_BAD_ATTRIBUTE.
 * Announcement flag profiles (RFC 9251 section 9.7) are not
 * validated. */
bgpkt_error bgpkt_update_set_mp_reach_evpn(bgpkt_msg *msg,
                                           const uint8_t *next_hop,
                                           size_t next_hop_len,
                                           const bgpkt_evpn_route *routes,
                                           size_t count);

/* Set MP_UNREACH_NLRI for EVPN (AFI 25, SAFI 70). Same errors as
 * bgpkt_update_set_mp_reach_evpn, minus the next-hop rules. */
bgpkt_error bgpkt_update_set_mp_unreach_evpn(bgpkt_msg *msg,
                                             const bgpkt_evpn_route *routes,
                                             size_t count);

/* Set MP_REACH_NLRI for IPv4 FlowSpec (AFI 1, SAFI 133, RFC 8955):
 * the next-hop length is 0 (FlowSpec carries no next hop). Each
 * rule is an ordered list of components, strictly ascending by type
 * code, at most one per type, never empty; a rule payload over 4095
 * bytes cannot be represented and fails with
 * BGPKT_ERR_BAD_ATTRIBUTE. An empty rule list is the End-of-RIB
 * marker. Same duplicate error as bgpkt_update_set_mp_reach; an
 * invalid rule fails with BGPKT_ERR_INVALID (unknown component
 * type, empty rule) or BGPKT_ERR_BAD_ATTRIBUTE (out-of-order or
 * duplicate components, empty op list, bad prefix, or a prefix of
 * the wrong family). */
bgpkt_error bgpkt_update_set_mp_reach_flowspec(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count);

/* Set MP_UNREACH_NLRI for IPv4 FlowSpec (AFI 1, SAFI 133). Same
 * errors as bgpkt_update_set_mp_reach_flowspec. */
bgpkt_error bgpkt_update_set_mp_unreach_flowspec(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count);

/* Set MP_REACH_NLRI for IPv6 FlowSpec (AFI 2, SAFI 133, RFC 8956):
 * same shape as the IPv4 setter, but prefix components carry
 * 128-bit addresses plus an offset byte (prefix_offset). Same
 * errors as bgpkt_update_set_mp_reach_flowspec. */
bgpkt_error bgpkt_update_set_mp_reach_flowspec6(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count);

/* Set MP_UNREACH_NLRI for IPv6 FlowSpec (AFI 2, SAFI 133). Same
 * errors as bgpkt_update_set_mp_reach_flowspec6. */
bgpkt_error bgpkt_update_set_mp_unreach_flowspec6(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count);

/* Set MP_REACH_NLRI for any other AFI/SAFI as raw NLRI bytes: the
 * NLRI is stored verbatim and never interpreted. next_hop_len is at
 * most 32. (1, 1), (2, 1), (1, 128), (2, 128), (25, 70),
 * (1, 133) and (2, 133) are rejected: use the typed setters. Same
 * duplicate error as above. */
bgpkt_error bgpkt_update_set_mp_reach_raw(bgpkt_msg *msg, uint16_t afi,
                                          uint8_t safi,
                                          const uint8_t *next_hop,
                                          size_t next_hop_len,
                                          const uint8_t *nlri,
                                          size_t nlri_len);

/* Set MP_UNREACH_NLRI for IPv4 unicast (AFI 1, SAFI 1). Same errors
 * as bgpkt_update_set_mp_reach, minus the next-hop rules. */
bgpkt_error bgpkt_update_set_mp_unreach(bgpkt_msg *msg,
                                        const bgpkt_prefix *prefixes,
                                        size_t count);

/* Set MP_UNREACH_NLRI for IPv6 unicast (AFI 2, SAFI 1). */
bgpkt_error bgpkt_update_set_mp_unreach6(bgpkt_msg *msg,
                                         const bgpkt_prefix6 *prefixes,
                                         size_t count);

/* Set MP_UNREACH_NLRI for VPNv4 (AFI 1, SAFI 128). The entries'
 * label stacks are ignored: a withdraw carries the 0x800000
 * compatibility field in the label position (RFC 8277 section 2.4),
 * so the stored view has no labels. Same errors as
 * bgpkt_update_set_mp_reach_vpn4, minus the next-hop rules. */
bgpkt_error bgpkt_update_set_mp_unreach_vpn4(bgpkt_msg *msg,
                                             const bgpkt_vpn4_nlri *entries,
                                             size_t count);

/* Set MP_UNREACH_NLRI for VPNv6 (AFI 2, SAFI 128). */
bgpkt_error bgpkt_update_set_mp_unreach_vpn6(bgpkt_msg *msg,
                                             const bgpkt_vpn6_nlri *entries,
                                             size_t count);

/* Set MP_UNREACH_NLRI for any other AFI/SAFI as raw NLRI bytes.
 * (1, 1), (2, 1), (1, 128), (2, 128), (25, 70), (1, 133) and
 * (2, 133) are rejected: use the typed setters. */
bgpkt_error bgpkt_update_set_mp_unreach_raw(bgpkt_msg *msg, uint16_t afi,
                                            uint8_t safi,
                                            const uint8_t *nlri,
                                            size_t nlri_len);

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_MP_H */
