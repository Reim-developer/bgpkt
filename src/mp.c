/* bgpkt MP_REACH_NLRI / MP_UNREACH_NLRI accessors and builders
 * (RFC 4760).
 *
 * The message stores every attribute verbatim (flags, type, value
 * bytes) in wire order, plus a typed view of the MP attributes. The
 * setters write the value bytes and the typed view together, so the
 * two never disagree.
 */
#include "internal.h"

const bgpkt_mp_reach *bgpkt_update_mp_reach(const bgpkt_msg *msg) {
    if (msg == NULL || !msg->has_mp_reach) {
        return NULL;
    }
    return &msg->mp_reach_view;
}

const bgpkt_mp_unreach *bgpkt_update_mp_unreach(const bgpkt_msg *msg) {
    if (msg == NULL || !msg->has_mp_unreach) {
        return NULL;
    }
    return &msg->mp_unreach_view;
}
