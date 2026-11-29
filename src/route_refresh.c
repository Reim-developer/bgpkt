/* bgpkt ROUTE-REFRESH accessors and builder (RFC 2918, RFC 7313). */
#include "internal.h"

uint16_t bgpkt_route_refresh_afi(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->rr_afi;
}

uint8_t bgpkt_route_refresh_subtype(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->rr_subtype;
}

uint8_t bgpkt_route_refresh_safi(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->rr_safi;
}

const char *bgpkt_route_refresh_subtype_name(uint8_t subtype) {
    switch (subtype) {
    case BGPKT_RR_SUBTYPE_NORMAL:
        return "Normal";
    case BGPKT_RR_SUBTYPE_BORR:
        return "Beginning of Route Refresh";
    case BGPKT_RR_SUBTYPE_EORR:
        return "End of Route Refresh";
    default:
        return "Unknown subtype";
    }
}

bgpkt_error bgpkt_msg_new_route_refresh(const bgpkt_allocator *alloc,
                                        uint16_t afi, uint8_t subtype,
                                        uint8_t safi, bgpkt_msg **out) {
    bgpkt_msg *msg;
    if (out == NULL) {
        return BGPKT_ERR_INVALID;
    }
    *out = NULL;
    msg = bgpkt_msg_new(alloc, BGPKT_MSG_ROUTE_REFRESH);
    if (msg == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    msg->rr_afi = afi;
    msg->rr_subtype = subtype;
    msg->rr_safi = safi;
    *out = msg;
    return BGPKT_OK;
}
