/* bgpkt ROUTE-REFRESH accessors and builder (RFC 2918, RFC 7313).
 *
 * All returned pointers are BORROWED from the message, valid until the
 * message is freed.
 */
#ifndef BGPKT_ROUTE_REFRESH_H
#define BGPKT_ROUTE_REFRESH_H

#include <stddef.h>
#include <stdint.h>

#include "bgpkt/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ROUTE-REFRESH subtypes (RFC 2918, RFC 7313). The subtype byte is
 * stored raw, so values other than these three round-trip unchanged. */
#define BGPKT_RR_SUBTYPE_NORMAL 0 /* normal route refresh (RFC 2918) */
#define BGPKT_RR_SUBTYPE_BORR 1   /* Beginning of Route Refresh (RFC 7313) */
#define BGPKT_RR_SUBTYPE_EORR 2   /* End of Route Refresh (RFC 7313) */

/* The Address Family Identifier carried by the message. */
uint16_t bgpkt_route_refresh_afi(const bgpkt_msg *msg);

/* The subtype byte (0 normal, 1 BoRR, 2 EoRR, other values raw). */
uint8_t bgpkt_route_refresh_subtype(const bgpkt_msg *msg);

/* The Subsequent Address Family Identifier carried by the message. */
uint8_t bgpkt_route_refresh_safi(const bgpkt_msg *msg);

/* A short name for a subtype value: "Normal", "Beginning of Route
 * Refresh", "End of Route Refresh", or "Unknown subtype". Never NULL. */
const char *bgpkt_route_refresh_subtype_name(uint8_t subtype);

/* A ROUTE-REFRESH message for the given AFI, subtype and SAFI. Any
 * AFI/SAFI/subtype value is accepted and stored raw. */
bgpkt_error bgpkt_msg_new_route_refresh(const bgpkt_allocator *alloc,
                                        uint16_t afi, uint8_t subtype,
                                        uint8_t safi, bgpkt_msg **out);

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_ROUTE_REFRESH_H */
