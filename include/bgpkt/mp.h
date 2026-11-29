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

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_MP_H */
