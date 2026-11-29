/* bgpkt: strict BGP-4 wire codec (RFC 4271, RFC 6793).
 *
 * Bytes in, typed message out, and back. No sockets, no session, no
 * RIB: this library only encodes and decodes BGP messages.
 *
 * Ownership: a decoded or built bgpkt_msg owns all of its memory.
 * Every accessor that returns a pointer returns a BORROWED pointer,
 * valid until the message is freed. The input to bgpkt_decode is
 * borrowed only for the duration of the call.
 */
#ifndef BGPKT_H
#define BGPKT_H

#include "bgpkt/version.h"
#include "bgpkt/types.h"
#include "bgpkt/error.h"
#include "bgpkt/decode.h"
#include "bgpkt/open.h"
#include "bgpkt/update.h"
#include "bgpkt/mp.h"
#include "bgpkt/bgpls.h"
#include "bgpkt/route_refresh.h"

#endif /* BGPKT_H */
