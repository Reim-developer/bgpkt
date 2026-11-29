/* bgpkt benchmark: decode+encode round-trip throughput on
 * realistic UPDATE streams.
 *
 * Workloads: a full IPv4 UPDATE (the kUpdateFull test vector),
 * an MP_REACH IPv6 UPDATE, and a generated feed of 1,000 distinct
 * UPDATEs built with the public builder API. Each round-trip must
 * re-encode byte-identical, so the benchmark also self-checks
 * correctness while it measures.
 *
 * Baseline only: no optimization work is done here. Build with
 * -DCMAKE_BUILD_TYPE=Release for meaningful numbers; a -O0 build
 * measures the compiler's debug codegen, not the library.
 *
 * Plain ISO C99 only (clock() timing, no POSIX calls), so this
 * builds under MSVC on Windows CI as well as gcc/clang.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "bgpkt.h"

/* Full IPv4 UPDATE (tests/vectors.h kUpdateFull): ORIGIN IGP,
 * AS_PATH SEQ 64512, NEXT_HOP 198.51.100.1, MED 100, LOCAL_PREF
 * 200, ATOMIC_AGGREGATE, AGGREGATOR 64512 198.51.100.1, NLRI
 * 198.51.100.0/24. */
static const char kUpdateFullHex[] =
    "ffffffffffffffffffffffffffffffff0047020000002c400101004002040201"
    "fc00400304c633640180040400000064400504000000c8400600c00706fc00"
    "c633640118c63364";

/* MP_REACH IPv6 UPDATE (the dump_mp_reach_v6 test vector):
 * ORIGIN IGP, AS_PATH SEQ 65001 65002, MP_REACH_NLRI AFI 2 SAFI 1
 * with next hop 2001:db8::1 and NLRI 2001:db8::/32,
 * 2001:db8:1:3000::/32. */
static const char kMpReachV6Hex[] =
    "ffffffffffffffffffffffffffffffff004a02000000334001010040020602"
    "02fde9fdea800e230002011020010db8000000000000000000000001003020"
    "010db800013020010db80002";

#define FEED_SIZE 1000

static int hex_val(char c) {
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

static uint8_t *hex_decode(const char *hex, size_t *out_len) {
    size_t text_len = strlen(hex);
    size_t n = text_len / 2;
    size_t i;
    uint8_t *bytes = (uint8_t *)malloc(n == 0 ? 1 : n);
    if (bytes == NULL) {
        return NULL;
    }
    for (i = 0; i < n; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(bytes);
            return NULL;
        }
        bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return bytes;
}

/* One decode+encode round-trip; returns 0 on success and a
 * byte-identical re-encode, nonzero otherwise. */
static int roundtrip_once(const uint8_t *wire, size_t len) {
    bgpkt_msg *msg = NULL;
    bgpkt_decode_error err;
    uint8_t *out = NULL;
    size_t out_len = 0;
    int rc = 1;
    memset(&err, 0, sizeof(err));
    if (bgpkt_decode(wire, len, NULL, &msg, &err) != BGPKT_OK) {
        return 1;
    }
    if (bgpkt_encode(msg, NULL, &out, &out_len) != BGPKT_OK) {
        goto done;
    }
    if (out_len != len || memcmp(out, wire, len) != 0) {
        goto done;
    }
    rc = 0;
done:
    free(out);
    bgpkt_msg_free(msg);
    return rc;
}

static void report(const char *workload, const char *metric,
                   size_t iters, double seconds) {
    double msgs_per_sec = (double)iters / seconds;
    double ns_per_msg = seconds * 1e9 / (double)iters;
    printf("%-14s %-10s %8u %8.3f %14.0f %10.0f\n", workload, metric,
           (unsigned)iters, seconds, msgs_per_sec, ns_per_msg);
}

static int bench_roundtrip(const char *name, const uint8_t *wire,
                           size_t len, size_t iters) {
    size_t i;
    clock_t start;
    double seconds;
    for (i = 0; i < 2000; i++) {
        if (roundtrip_once(wire, len) != 0) {
            fprintf(stderr, "%s: round-trip self-check failed\n",
                    name);
            return 1;
        }
    }
    start = clock();
    for (i = 0; i < iters; i++) {
        if (roundtrip_once(wire, len) != 0) {
            fprintf(stderr, "%s: round-trip failed at %u\n", name,
                    (unsigned)i);
            return 1;
        }
    }
    seconds = (double)(clock() - start) / (double)CLOCKS_PER_SEC;
    report(name, "roundtrip", iters, seconds);
    return 0;
}

static int bench_decode(const char *name, const uint8_t *wire,
                        size_t len, size_t iters) {
    size_t i;
    clock_t start;
    double seconds;
    for (i = 0; i < 2000; i++) {
        bgpkt_msg *msg = NULL;
        bgpkt_decode_error err;
        memset(&err, 0, sizeof(err));
        if (bgpkt_decode(wire, len, NULL, &msg, &err) != BGPKT_OK) {
            fprintf(stderr, "%s: decode self-check failed\n", name);
            return 1;
        }
        bgpkt_msg_free(msg);
    }
    start = clock();
    for (i = 0; i < iters; i++) {
        bgpkt_msg *msg = NULL;
        bgpkt_decode_error err;
        memset(&err, 0, sizeof(err));
        if (bgpkt_decode(wire, len, NULL, &msg, &err) != BGPKT_OK) {
            fprintf(stderr, "%s: decode failed at %u\n", name,
                    (unsigned)i);
            return 1;
        }
        bgpkt_msg_free(msg);
    }
    seconds = (double)(clock() - start) / (double)CLOCKS_PER_SEC;
    report(name, "decode", iters, seconds);
    return 0;
}

static int bench_encode(const char *name, const uint8_t *wire,
                        size_t len, size_t iters) {
    bgpkt_msg *msg = NULL;
    bgpkt_decode_error err;
    size_t i;
    clock_t start;
    double seconds;
    memset(&err, 0, sizeof(err));
    if (bgpkt_decode(wire, len, NULL, &msg, &err) != BGPKT_OK) {
        fprintf(stderr, "%s: decode for encode bench failed\n", name);
        return 1;
    }
    for (i = 0; i < 2000; i++) {
        uint8_t *out = NULL;
        size_t out_len = 0;
        if (bgpkt_encode(msg, NULL, &out, &out_len) != BGPKT_OK) {
            fprintf(stderr, "%s: encode self-check failed\n", name);
            bgpkt_msg_free(msg);
            return 1;
        }
        free(out);
    }
    start = clock();
    for (i = 0; i < iters; i++) {
        uint8_t *out = NULL;
        size_t out_len = 0;
        if (bgpkt_encode(msg, NULL, &out, &out_len) != BGPKT_OK) {
            fprintf(stderr, "%s: encode failed at %u\n", name,
                    (unsigned)i);
            bgpkt_msg_free(msg);
            return 1;
        }
        free(out);
    }
    seconds = (double)(clock() - start) / (double)CLOCKS_PER_SEC;
    report(name, "encode", iters, seconds);
    bgpkt_msg_free(msg);
    return 0;
}

/* Build the generated feed: FEED_SIZE distinct UPDATEs, each with
 * its own prefix and AS_PATH, encoded to wire form. Returns 0 on
 * success. */
static int build_feed(uint8_t ***wires_out, size_t **lens_out) {
    uint8_t **wires = NULL;
    size_t *lens = NULL;
    size_t i;
    wires = (uint8_t **)calloc(FEED_SIZE, sizeof(*wires));
    lens = (size_t *)calloc(FEED_SIZE, sizeof(*lens));
    if (wires == NULL || lens == NULL) {
        free(wires);
        free(lens);
        return 1;
    }
    for (i = 0; i < FEED_SIZE; i++) {
        bgpkt_msg *msg = NULL;
        uint32_t asns[3];
        bgpkt_as_path_segment seg;
        uint8_t nh[4];
        bgpkt_prefix nlri;
        uint8_t *wire = NULL;
        size_t wire_len = 0;
        if (bgpkt_msg_new_update(NULL, &msg) != BGPKT_OK) {
            goto fail;
        }
        if (bgpkt_update_set_origin(msg, 0) != BGPKT_OK) {
            bgpkt_msg_free(msg);
            goto fail;
        }
        asns[0] = 64512;
        asns[1] = 65001 + (uint32_t)(i % 100);
        asns[2] = 65002 + (uint32_t)(i % 50);
        memset(&seg, 0, sizeof(seg));
        seg.type = BGPKT_AS_SEQUENCE;
        seg.asns = asns;
        seg.count = 3;
        if (bgpkt_update_set_as_path(msg, &seg, 1, 0) != BGPKT_OK) {
            bgpkt_msg_free(msg);
            goto fail;
        }
        nh[0] = 192;
        nh[1] = 0;
        nh[2] = 2;
        nh[3] = 1;
        if (bgpkt_update_set_next_hop(msg, nh) != BGPKT_OK) {
            bgpkt_msg_free(msg);
            goto fail;
        }
        memset(&nlri, 0, sizeof(nlri));
        nlri.addr[0] = 10;
        nlri.addr[1] = (uint8_t)(i / 256);
        nlri.addr[2] = (uint8_t)(i % 256);
        nlri.addr[3] = 0;
        nlri.len = 24;
        if (bgpkt_update_add_nlri(msg, &nlri) != BGPKT_OK) {
            bgpkt_msg_free(msg);
            goto fail;
        }
        if (bgpkt_encode(msg, NULL, &wire, &wire_len) != BGPKT_OK) {
            bgpkt_msg_free(msg);
            goto fail;
        }
        bgpkt_msg_free(msg);
        wires[i] = wire;
        lens[i] = wire_len;
    }
    *wires_out = wires;
    *lens_out = lens;
    return 0;
fail:
    for (i = 0; i < FEED_SIZE; i++) {
        free(wires[i]);
    }
    free(wires);
    free(lens);
    return 1;
}

static int bench_feed(uint8_t **wires, size_t *lens, size_t iters) {
    size_t i;
    size_t j;
    clock_t start;
    double seconds;
    for (j = 0; j < 2; j++) {
        for (i = 0; i < FEED_SIZE; i++) {
            if (roundtrip_once(wires[i], lens[i]) != 0) {
                fprintf(stderr, "feed: self-check failed at %u\n",
                        (unsigned)i);
                return 1;
            }
        }
    }
    start = clock();
    for (j = 0; j < iters; j++) {
        for (i = 0; i < FEED_SIZE; i++) {
            if (roundtrip_once(wires[i], lens[i]) != 0) {
                fprintf(stderr, "feed: round-trip failed at %u/%u\n",
                        (unsigned)j, (unsigned)i);
                return 1;
            }
        }
    }
    seconds = (double)(clock() - start) / (double)CLOCKS_PER_SEC;
    report("feed-1000", "roundtrip", iters * FEED_SIZE, seconds);
    return 0;
}

static const char *compiler_string(void) {
#if defined(_MSC_VER)
    static char buf[32];
    snprintf(buf, sizeof(buf), "MSVC %d", _MSC_VER);
    return buf;
#elif defined(__clang__)
    return "clang " __clang_version__;
#elif defined(__GNUC__)
    return "gcc " __VERSION__;
#else
    return "unknown";
#endif
}

int main(void) {
    uint8_t *full = NULL;
    uint8_t *v6 = NULL;
    size_t full_len = 0;
    size_t v6_len = 0;
    uint8_t **feed_wires = NULL;
    size_t *feed_lens = NULL;
    size_t i;
    int rc = 0;
    printf("bgpkt-bench %s (%s)\n", bgpkt_version_string(),
           compiler_string());
    printf("%-14s %-10s %8s %8s %14s %10s\n", "workload", "metric",
           "iters", "seconds", "msgs/sec", "ns/msg");
    full = hex_decode(kUpdateFullHex, &full_len);
    v6 = hex_decode(kMpReachV6Hex, &v6_len);
    if (full == NULL || v6 == NULL) {
        fprintf(stderr, "hex decode failed\n");
        rc = 1;
        goto out;
    }
    if (bench_roundtrip("update-full", full, full_len, 500000) != 0 ||
        bench_decode("update-full", full, full_len, 500000) != 0 ||
        bench_encode("update-full", full, full_len, 500000) != 0 ||
        bench_roundtrip("mp-reach-v6", v6, v6_len, 500000) != 0 ||
        bench_decode("mp-reach-v6", v6, v6_len, 500000) != 0 ||
        bench_encode("mp-reach-v6", v6, v6_len, 500000) != 0) {
        rc = 1;
        goto out;
    }
    if (build_feed(&feed_wires, &feed_lens) != 0) {
        fprintf(stderr, "feed build failed\n");
        rc = 1;
        goto out;
    }
    if (bench_feed(feed_wires, feed_lens, 50) != 0) {
        rc = 1;
        goto out;
    }
out:
    if (feed_wires != NULL) {
        for (i = 0; i < FEED_SIZE; i++) {
            free(feed_wires[i]);
        }
    }
    free(feed_wires);
    free(feed_lens);
    free(full);
    free(v6);
    return rc;
}
