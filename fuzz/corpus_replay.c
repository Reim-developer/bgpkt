/* Corpus replay: run every seed file through the library.
 *
 * Usage: bgpkt_corpus_replay <file> ...
 *
 * Seeds are lowercase hex text, one line per file (see
 * tools/gen_corpus.cxx): hex text, not raw bytes, because the
 * push route reads every snapshot file as UTF-8. Each file is
 * hex-decoded on load, then decoded (2-octet and 4-octet AS
 * modes). A successful decode must re-encode to the exact input
 * bytes. Any violation fails the run. A crash fails the test by
 * itself (the process dies nonzero).
 *
 * Plain ISO C99 only: no POSIX calls, no VLAs, no compound literals,
 * no designated initializers, only constant static initializers, so
 * this builds under MSVC on Windows CI as well as gcc/clang.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bgpkt.h"

/* A corpus seed larger than this is rejected, not read. Seeds are
 * small by design; the cap only stops a stray huge file from
 * eating memory in a test run. */
#define MAX_SEED_SIZE (16u * 1024u * 1024u)

static int hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Decode lowercase hex text in place: two hex digits per byte,
 * whitespace (the trailing newline) skipped. The decoded bytes
 * never exceed the text length, so in-place decoding is safe.
 * Returns 0 on success, -1 on malformed input (odd digit count
 * or a non-hex character). */
static int hex_decode(uint8_t *buf, size_t len, size_t *out_len) {
    size_t r = 0;
    size_t w = 0;
    while (r < len) {
        unsigned char c = buf[r];
        int hi = 0;
        int lo = 0;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            r++;
            continue;
        }
        hi = hex_val(c);
        if (hi < 0 || r + 1 >= len) {
            return -1;
        }
        lo = hex_val(buf[r + 1]);
        if (lo < 0) {
            return -1;
        }
        buf[w++] = (uint8_t)((hi << 4) | lo);
        r += 2;
    }
    *out_len = w;
    return 0;
}

static uint8_t *read_file(const char *path, size_t *out_size) {
    FILE *fp = fopen(path, "rb");
    uint8_t *buf = NULL;
    size_t size = 0;
    size_t cap = 0;
    size_t n = 0;
    uint8_t chunk[4096];

    if (fp == NULL) {
        return NULL;
    }
    for (;;) {
        n = fread(chunk, 1, sizeof(chunk), fp);
        if (n == 0) {
            break;
        }
        if (size > MAX_SEED_SIZE - n) {
            fclose(fp);
            free(buf);
            return NULL;
        }
        if (size + n > cap) {
            size_t next = cap == 0 ? 256 : cap * 2;
            uint8_t *grown = NULL;
            while (next < size + n) {
                next *= 2;
            }
            grown = (uint8_t *)realloc(buf, next);
            if (grown == NULL) {
                fclose(fp);
                free(buf);
                return NULL;
            }
            buf = grown;
            cap = next;
        }
        memcpy(buf + size, chunk, n);
        size += n;
    }
    if (ferror(fp)) {
        fclose(fp);
        free(buf);
        return NULL;
    }
    fclose(fp);
    if (buf == NULL) {
        buf = (uint8_t *)malloc(1);
        if (buf == NULL) {
            return NULL;
        }
    }
    {
        /* Seeds are hex text: decode to the raw bytes before use. */
        size_t decoded = 0;
        if (hex_decode(buf, size, &decoded) != 0) {
            free(buf);
            return NULL;
        }
        size = decoded;
    }
    *out_size = size;
    return buf;
}

static int check_one(const char *path, const uint8_t *bytes, size_t len,
                     int as4) {
    bgpkt_msg *msg = NULL;
    bgpkt_decode_error err;
    bgpkt_decode_opts opts;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    int ok = 1;

    memset(&err, 0, sizeof(err));
    memset(&opts, 0, sizeof(opts));
    opts.as4_octet = as4;
    if (bgpkt_decode_with_opts(bytes, len, NULL, &opts, &msg, &err) !=
        BGPKT_OK) {
        return 1; /* rejected inputs are fine */
    }
    if (bgpkt_encode(msg, NULL, &wire, &wire_len) != BGPKT_OK) {
        fprintf(stderr, "%s (as4=%d): decoded but did not encode\n",
                path, as4);
        ok = 0;
    } else if (wire_len != len || memcmp(wire, bytes, len) != 0) {
        fprintf(stderr,
                "%s (as4=%d): re-encode differs from input "
                "(%u bytes vs %u)\n",
                path, as4, (unsigned)wire_len, (unsigned)len);
        ok = 0;
    }
    free(wire);
    bgpkt_msg_free(msg);
    return ok;
}

int main(int argc, char **argv) {
    int files = 0;
    int decoded = 0;
    int failed = 0;
    int i = 0;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <file> ...\n", argv[0]);
        return 1;
    }
    for (i = 1; i < argc; i++) {
        uint8_t *bytes = NULL;
        size_t len = 0;
        bgpkt_msg *probe = NULL;
        bgpkt_decode_error err;
        bytes = read_file(argv[i], &len);
        if (bytes == NULL) {
            fprintf(stderr, "%s: cannot read\n", argv[i]);
            failed = 1;
            continue;
        }
        files++;
        memset(&err, 0, sizeof(err));
        if (bgpkt_decode(bytes, len, NULL, &probe, &err) == BGPKT_OK) {
            decoded++;
            bgpkt_msg_free(probe);
        }
        if (!check_one(argv[i], bytes, len, 0)) {
            failed = 1;
        }
        if (!check_one(argv[i], bytes, len, 1)) {
            failed = 1;
        }
        free(bytes);
    }
    printf("%d files, %d decoded\n", files, decoded);
    return failed ? 1 : 0;
}
