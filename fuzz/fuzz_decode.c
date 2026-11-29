/* libFuzzer target for bgpkt_decode.
 *
 * Invariants checked on every input:
 * - decoding never crashes, hangs, or leaks (ASan owns the last two);
 * - when decoding succeeds, encoding succeeds and reproduces the
 *   input bytes exactly (decode -> encode round-trip);
 * - the same holds in 4-octet AS mode.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "bgpkt.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    bgpkt_msg *msg = NULL;
    bgpkt_decode_error err;
    bgpkt_decode_opts opts;
    uint8_t *wire = NULL;
    size_t wire_len = 0;

    memset(&err, 0, sizeof(err));
    memset(&opts, 0, sizeof(opts));
    if (bgpkt_decode(data, size, NULL, &msg, &err) == BGPKT_OK) {
        if (bgpkt_encode(msg, NULL, &wire, &wire_len) != BGPKT_OK) {
            abort();
        }
        if (wire_len != size || memcmp(wire, data, size) != 0) {
            abort();
        }
        free(wire);
        wire = NULL;
        bgpkt_msg_free(msg);
        msg = NULL;
    }

    opts.as4_octet = 1;
    if (bgpkt_decode_with_opts(data, size, NULL, &opts, &msg, &err) ==
        BGPKT_OK) {
        if (bgpkt_encode(msg, NULL, &wire, &wire_len) != BGPKT_OK) {
            abort();
        }
        if (wire_len != size || memcmp(wire, data, size) != 0) {
            abort();
        }
        free(wire);
        wire = NULL;
        bgpkt_msg_free(msg);
        msg = NULL;
    }
    return 0;
}
