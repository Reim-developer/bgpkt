/* Standalone mutation fuzzer for local runs where libFuzzer is
 * unavailable (this VM's clang ships no compiler-rt runtimes).
 * Drives the same LLVMFuzzerTestOneInput as fuzz/fuzz_decode.c:
 * load the corpus seeds, then apply random mutations in a loop.
 *
 * Usage: fuzz_standalone <corpus-dir> <seconds>
 *
 * Deterministic: the PRNG is seeded with a fixed constant, so a
 * run is reproducible. Any ASan/UBSan violation or invariant
 * abort fails the run (nonzero exit). Compile with gcc:
 *   gcc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined
 *       -Iinclude fuzz/fuzz_decode.c fuzz/standalone_main.c src/alloc.c
 *       src/error.c src/version.c src/msg.c src/decode.c src/open.c
 *       src/update.c src/encode.c -o fuzz_standalone
 *
 * Plain ISO C99 only (plus rand/srand from stdlib).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

/* Read a whole file. Seeds are lowercase hex text, one line per
 * file (see tools/gen_corpus.cxx), hex-decoded on load. Returns
 * NULL on error or malformed hex. */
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

/* Decode hex text in place: two hex digits per byte, whitespace
 * (the trailing newline) skipped. Returns 0 on success, -1 on
 * malformed input (odd digit count or a non-hex character). */
static int hex_decode(unsigned char *buf, size_t len, size_t *out_len) {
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
        buf[w++] = (unsigned char)((hi << 4) | lo);
        r += 2;
    }
    *out_len = w;
    return 0;
}

static unsigned char *read_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    unsigned char *buf = NULL;
    size_t size = 0;
    size_t cap = 0;
    size_t n = 0;
    unsigned char chunk[4096];
    if (fp == NULL) {
        return NULL;
    }
    for (;;) {
        n = fread(chunk, 1, sizeof(chunk), fp);
        if (n == 0) {
            break;
        }
        if (size + n > cap) {
            size_t next = cap == 0 ? 256 : cap * 2;
            unsigned char *grown;
            while (next < size + n) {
                next *= 2;
            }
            grown = (unsigned char *)realloc(buf, next);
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
        buf = (unsigned char *)malloc(1);
        if (buf == NULL) {
            return NULL;
        }
    }
    {
        size_t decoded = 0;
        if (hex_decode(buf, size, &decoded) != 0) {
            free(buf);
            return NULL;
        }
        size = decoded;
    }
    *out_len = size;
    return buf;
}

#define MAX_SEEDS 256
#define MAX_SEED_LEN 8192

static unsigned char *seeds[MAX_SEEDS];
static size_t seed_lens[MAX_SEEDS];
static size_t nseeds = 0;

static unsigned rand_u(unsigned n) {
    return (unsigned)(rand() % (int)n);
}

static void mutate(unsigned char *buf, size_t len) {
    unsigned ops = 1 + rand_u(8);
    unsigned k;
    for (k = 0; k < ops; k++) {
        unsigned what = rand_u(6);
        size_t at;
        if (len == 0) {
            return;
        }
        at = rand_u((unsigned)len);
        switch (what) {
        case 0: /* flip a byte */
            buf[at] = (unsigned char)rand_u(256);
            break;
        case 1: /* flip one bit */
            buf[at] ^= (unsigned char)(1u << rand_u(8));
            break;
        case 2: /* set a length-ish byte to an extreme */
            buf[at] = (rand_u(2) == 0) ? 0x00 : 0xFF;
            break;
        case 3: /* copy a byte from elsewhere */
            buf[at] = buf[rand_u((unsigned)len)];
            break;
        case 4: /* increment / decrement */
            buf[at] = (unsigned char)(buf[at] + (rand_u(2) == 0 ? 1 : 255));
            break;
        default: /* swap two bytes */
            if (len > 1) {
                size_t other = rand_u((unsigned)len);
                unsigned char tmp = buf[at];
                buf[at] = buf[other];
                buf[other] = tmp;
            }
            break;
        }
    }
}

int main(int argc, char **argv) {
    long seconds;
    time_t deadline;
    unsigned long execs = 0;
    unsigned long mutated = 0;
    size_t i;
    /* Seeds are passed as explicit file arguments (no directory
     * listing, so this stays plain ISO C99). */
    if (argc < 3) {
        fprintf(stderr,
                "usage: %s <seconds> <seed-file> [seed-file ...]\n",
                argv[0]);
        return 1;
    }
    seconds = atol(argv[1]);
    if (seconds <= 0) {
        seconds = 30;
    }
    for (i = 2; i < (size_t)argc && nseeds < MAX_SEEDS; i++) {
        size_t len = 0;
        unsigned char *data = read_file(argv[i], &len);
        if (data == NULL) {
            fprintf(stderr, "cannot read %s\n", argv[i]);
            return 1;
        }
        if (len > MAX_SEED_LEN) {
            free(data);
            continue;
        }
        seeds[nseeds] = data;
        seed_lens[nseeds] = len;
        nseeds++;
    }
    if (nseeds == 0) {
        fprintf(stderr, "no seeds\n");
        return 1;
    }
    /* Baseline: every seed once, unmutated. */
    for (i = 0; i < nseeds; i++) {
        LLVMFuzzerTestOneInput(seeds[i], seed_lens[i]);
        execs++;
    }
    srand(12345);
    deadline = time(NULL) + seconds;
    {
        unsigned char buf[MAX_SEED_LEN + 64];
        while (time(NULL) < deadline) {
            size_t pick = rand_u((unsigned)nseeds);
            size_t len = seed_lens[pick];
            size_t mlen = len;
            /* Sometimes truncate or extend the input. */
            if (len > 0 && rand_u(10) == 0) {
                mlen = rand_u((unsigned)len + 1);
            } else if (rand_u(20) == 0) {
                mlen = len + rand_u(16);
                if (mlen > sizeof(buf)) {
                    mlen = sizeof(buf);
                }
            }
            if (mlen > len) {
                size_t j;
                memcpy(buf, seeds[pick], len);
                for (j = len; j < mlen; j++) {
                    buf[j] = (unsigned char)rand_u(256);
                }
            } else {
                memcpy(buf, seeds[pick], mlen);
            }
            mutate(buf, mlen);
            LLVMFuzzerTestOneInput(buf, mlen);
            execs++;
            mutated++;
        }
    }
    for (i = 0; i < nseeds; i++) {
        free(seeds[i]);
    }
    printf("%lu executions (%lu mutated), %lu seeds, no crashes\n",
           execs, mutated, (unsigned long)nseeds);
    return 0;
}
