/* bgpkt error strings and NOTIFICATION code names. */
#include "bgpkt/error.h"

const char *bgpkt_strerror(bgpkt_error err) {
    switch (err) {
    case BGPKT_OK:
        return "ok";
    case BGPKT_ERR_TRUNCATED:
        return "input ends mid-structure";
    case BGPKT_ERR_BAD_MARKER:
        return "header marker is not all 0xFF";
    case BGPKT_ERR_BAD_LENGTH:
        return "bad message length";
    case BGPKT_ERR_BAD_TYPE:
        return "unknown message type";
    case BGPKT_ERR_BAD_VERSION:
        return "unsupported BGP version (expected 4)";
    case BGPKT_ERR_BAD_AS_PATH:
        return "malformed AS_PATH";
    case BGPKT_ERR_BAD_ATTRIBUTE:
        return "malformed path attribute";
    case BGPKT_ERR_DUPLICATE_ATTRIBUTE:
        return "duplicate path attribute";
    case BGPKT_ERR_BAD_PREFIX:
        return "malformed prefix";
    case BGPKT_ERR_BAD_CAPABILITY:
        return "malformed capability";
    case BGPKT_ERR_NOSPACE:
        return "allocation failure";
    case BGPKT_ERR_INVALID:
        return "invalid argument";
    case BGPKT_ERR_BAD_HOLD_TIME:
        return "hold time must be 0 or >= 3";
    case BGPKT_ERR_UNSUPPORTED:
        return "message type not supported in this version";
    default:
        return "unknown error";
    }
}

const char *bgpkt_notification_code_name(uint8_t code) {
    switch (code) {
    case 1:
        return "Message Header Error";
    case 2:
        return "OPEN Message Error";
    case 3:
        return "UPDATE Message Error";
    case 4:
        return "Hold Timer Expired";
    case 5:
        return "Finite State Machine Error";
    case 6:
        return "Cease";
    default:
        return "Unknown notification code";
    }
}
