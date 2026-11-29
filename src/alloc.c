/* bgpkt allocator: heap default plus allocation helpers. The default
 * allocator is the ONLY place in the library that calls
 * malloc/realloc/free directly. */
#include "internal.h"

#include <stdlib.h>
#include <string.h>

static void *bgpkt_heap_alloc(size_t size, void *ctx) {
    (void)ctx;
    return malloc(size == 0 ? 1 : size);
}

static void *bgpkt_heap_realloc(void *ptr, size_t size, void *ctx) {
    (void)ctx;
    return realloc(ptr, size == 0 ? 1 : size);
}

static void bgpkt_heap_free(void *ptr, void *ctx) {
    (void)ctx;
    free(ptr);
}

static const bgpkt_allocator bgpkt_heap_allocator = {
    bgpkt_heap_alloc, bgpkt_heap_realloc, bgpkt_heap_free, NULL
};

int bgpkt_alloc_init(bgpkt_allocator *out, const bgpkt_allocator *in) {
    if (in == NULL) {
        *out = bgpkt_heap_allocator;
        return 0;
    }
    if (in->alloc == NULL || in->realloc == NULL || in->free == NULL) {
        return -1;
    }
    *out = *in;
    return 0;
}

void *bgpkt_alloc(const bgpkt_allocator *a, size_t size) {
    if (a == NULL || a->alloc == NULL) {
        return NULL;
    }
    return a->alloc(size, a->ctx);
}

void *bgpkt_realloc(const bgpkt_allocator *a, void *ptr, size_t size) {
    if (a == NULL || a->realloc == NULL) {
        return NULL;
    }
    return a->realloc(ptr, size, a->ctx);
}

void bgpkt_free(const bgpkt_allocator *a, void *ptr) {
    if (a == NULL || a->free == NULL || ptr == NULL) {
        return;
    }
    a->free(ptr, a->ctx);
}

uint8_t *bgpkt_alloc_copy_bytes(const bgpkt_allocator *a, const uint8_t *src,
                                size_t len) {
    uint8_t *out;
    if (len == 0) {
        return NULL;
    }
    out = (uint8_t *)bgpkt_alloc(a, len);
    if (out == NULL) {
        return NULL;
    }
    if (src != NULL) {
        memcpy(out, src, len);
    }
    return out;
}

uint16_t bgpkt_rd_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

uint32_t bgpkt_rd_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

void bgpkt_wr_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

void bgpkt_wr_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
