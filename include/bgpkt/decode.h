/* bgpkt decode/encode and message builders.
 *
 * Decode copies everything it needs: the input bytes are borrowed only
 * for the duration of the call, and the message owns all of its memory
 * afterwards. Encode validates the message (required attributes, no
 * duplicates, prefix rules) and returns an error code on failure.
 * All accessor-returned pointers are BORROWED, valid until the message
 * is freed.
 */
#ifndef BGPKT_DECODE_H
#define BGPKT_DECODE_H

#include <stddef.h>
#include <stdint.h>

#include "bgpkt/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Decode one complete BGP message from bytes. len must be the exact
 * message length (the length field must equal len, and len must be
 * 19..4096). alloc may be NULL for the heap default. On success
 * returns BGPKT_OK and *out is a new message owned by the caller; on
 * failure returns the error code, *out is NULL, and err (if non-NULL)
 * carries the code, the byte offset where the failure was detected,
 * and a message. err is zeroed (code BGPKT_OK) on success. */
bgpkt_error bgpkt_decode(const uint8_t *bytes, size_t len,
                         const bgpkt_allocator *alloc, bgpkt_msg **out,
                         bgpkt_decode_error *err);

/* Like bgpkt_decode, with options. opts may be NULL (same as default
 * options: 2-octet AS numbers). */
bgpkt_error bgpkt_decode_with_opts(const uint8_t *bytes, size_t len,
                                   const bgpkt_allocator *alloc,
                                   const bgpkt_decode_opts *opts,
                                   bgpkt_msg **out,
                                   bgpkt_decode_error *err);

/* Free a message and all memory it owns. NULL is a no-op. */
void bgpkt_msg_free(bgpkt_msg *msg);

/* The kind of a message. */
enum bgpkt_msg_kind bgpkt_msg_kind(const bgpkt_msg *msg);

/* Encode a message to wire bytes. alloc may be NULL for the heap
 * default. On success returns BGPKT_OK and *out is a new buffer of
 * *out_len bytes owned by the caller (free with free(), or with the
 * allocator's free when a custom allocator was used); on failure
 * returns the error code and *out is NULL. Encode is a validation
 * pass too: a message that breaks the wire rules (missing required
 * attributes, duplicate attributes, bad prefixes) fails here. */
bgpkt_error bgpkt_encode(const bgpkt_msg *msg, const bgpkt_allocator *alloc,
                         uint8_t **out, size_t *out_len);

/* Builders. Each returns BGPKT_OK on success, or an error code; on
 * failure *out is NULL (for the constructors) or the message is
 * unchanged (for the mutators). alloc may be NULL for the heap
 * default. */

/* A KEEPALIVE message. */
bgpkt_error bgpkt_msg_new_keepalive(const bgpkt_allocator *alloc,
                                    bgpkt_msg **out);

/* A NOTIFICATION message. data may be NULL when data_len is 0; the
 * data bytes are copied. */
bgpkt_error bgpkt_msg_new_notification(const bgpkt_allocator *alloc,
                                       uint8_t code, uint8_t subcode,
                                       const uint8_t *data, size_t data_len,
                                       bgpkt_msg **out);

/* An OPEN message. hold_time must be 0 or >= 3 (else
 * BGPKT_ERR_BAD_HOLD_TIME); router_id must not be 0.0.0.0 (else
 * BGPKT_ERR_INVALID). */
bgpkt_error bgpkt_msg_new_open(const bgpkt_allocator *alloc, uint16_t my_as,
                               uint16_t hold_time,
                               const uint8_t router_id[4], bgpkt_msg **out);

/* NOTIFICATION accessors. data is borrowed from the message; *data_len
 * is 0 and *data is NULL when the message carries no data. */
uint8_t bgpkt_notification_code(const bgpkt_msg *msg);
uint8_t bgpkt_notification_subcode(const bgpkt_msg *msg);
const uint8_t *bgpkt_notification_data(const bgpkt_msg *msg,
                                       size_t *data_len);

#ifdef __cplusplus
}
#endif

#endif /* BGPKT_DECODE_H */
