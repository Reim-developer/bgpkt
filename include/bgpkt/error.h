/* bgpkt error strings and NOTIFICATION code names. */
#ifndef BGPKT_ERROR_H
#define BGPKT_ERROR_H

#include <stdint.h>

#include "bgpkt/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Short message for an error code. Never NULL. */
const char *bgpkt_strerror(bgpkt_error err);

/* Name of a NOTIFICATION error code (RFC 4271 4.5): 1 Message Header
 * Error, 2 OPEN Message Error, 3 UPDATE Message Error, 4 Hold Timer
 * Expired, 5 Finite State Machine Error, 6 Cease. Any other code
 * returns "Unknown notification code". Never NULL. */
const char *bgpkt_notification_code_name(uint8_t code);

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_ERROR_H */
