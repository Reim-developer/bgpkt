/* bgpkt decode: common header, OPEN, UPDATE, NOTIFICATION, KEEPALIVE,
 * ROUTE-REFRESH.
 *
 * Error discipline: every failure reports the error code and the byte
 * offset where it was detected. Running out of bytes mid-structure is
 * TRUNCATED; a value that is present but wrong is the specific error
 * for that field (BAD_MARKER, BAD_LENGTH, BAD_VERSION, BAD_AS_PATH,
 * BAD_ATTRIBUTE, DUPLICATE_ATTRIBUTE, BAD_PREFIX, BAD_CAPABILITY,
 * BAD_HOLD_TIME). A length that overruns its enclosing block is
 * BAD_ATTRIBUTE (attributes) or BAD_PREFIX (prefixes); a block length
 * that overruns the message is TRUNCATED.
 */
#include "internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define BGPKT_HEADER_LEN 19
#define BGPKT_MAX_LEN 4096
#define BGPKT_MARKER_BYTE 0xFF

static bgpkt_error fail(bgpkt_decode_error *err, bgpkt_error code,
                        size_t offset, const char *fmt, ...) {
    va_list ap;
    if (err != NULL) {
        err->code = code;
        err->offset = offset;
        va_start(ap, fmt);
        vsnprintf(err->message, sizeof(err->message), fmt, ap);
        va_end(ap);
    }
    return code;
}

static void clear_err(bgpkt_decode_error *err) {
    if (err != NULL) {
        err->code = BGPKT_OK;
        err->offset = 0;
        err->message[0] = '\0';
    }
}

/* Parse one prefix at *pos within [pos, end). Advances *pos. Error
 * offsets are reported relative to off_base (0 for body prefixes,
 * the attribute value offset for MP NLRI). */
static bgpkt_error parse_prefix(const uint8_t *bytes, size_t *pos,
                                size_t end, bgpkt_prefix *out,
                                size_t off_base, bgpkt_decode_error *err) {
    size_t start = *pos;
    uint8_t len;
    size_t nbytes;
    size_t i;
    if (*pos >= end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "prefix truncated at end of block");
    }
    len = bytes[*pos];
    if (len > 32) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "prefix length %u exceeds 32", len);
    }
    nbytes = (size_t)((len + 7) / 8);
    if (*pos + 1 + nbytes > end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "prefix address truncated");
    }
    memset(out->addr, 0, sizeof(out->addr));
    for (i = 0; i < nbytes; i++) {
        out->addr[i] = bytes[*pos + 1 + i];
    }
    out->len = len;
    if (bgpkt_prefix_validate(out) != BGPKT_OK) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "prefix has nonzero trailing bits");
    }
    *pos += 1 + nbytes;
    return BGPKT_OK;
}

/* Parse one IPv6 prefix at *pos within [pos, end). Advances *pos.
 * Same offset convention as parse_prefix. */
static bgpkt_error parse_prefix6(const uint8_t *bytes, size_t *pos,
                                 size_t end, bgpkt_prefix6 *out,
                                 size_t off_base,
                                 bgpkt_decode_error *err) {
    size_t start = *pos;
    uint8_t len;
    size_t nbytes;
    size_t i;
    if (*pos >= end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "IPv6 prefix truncated at end of block");
    }
    len = bytes[*pos];
    if (len > 128) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "IPv6 prefix length %u exceeds 128", len);
    }
    nbytes = (size_t)((len + 7) / 8);
    if (*pos + 1 + nbytes > end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "IPv6 prefix address truncated");
    }
    memset(out->addr, 0, sizeof(out->addr));
    for (i = 0; i < nbytes; i++) {
        out->addr[i] = bytes[*pos + 1 + i];
    }
    out->len = len;
    if (bgpkt_prefix6_validate(out) != BGPKT_OK) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "IPv6 prefix has nonzero trailing bits");
    }
    *pos += 1 + nbytes;
    return BGPKT_OK;
}

/* Parse an AS_PATH value into the message's segment storage. An empty
 * value (zero segments) is legal: a locally originated route sent
 * over iBGP carries no AS_PATH segments. A repeated AS inside the
 * path is legal (AS prepending); only malformed segment structure
 * is rejected. */
static bgpkt_error decode_as_path(bgpkt_msg *msg, const uint8_t *v,
                                  size_t vlen, size_t voff, int as4,
                                  bgpkt_decode_error *err) {
    size_t pos = 0;
    size_t nseg = 0;
    size_t width = as4 ? 4u : 2u;
    size_t i;
    bgpkt_as_path_segment *segs = NULL;
    size_t filled = 0;

    /* Pass 1: validate the structure and count segments. */
    while (pos < vlen) {
        uint8_t type;
        uint8_t count;
        size_t need;
        if (vlen - pos < 2) {
            return fail(err, BGPKT_ERR_BAD_AS_PATH, voff + pos,
                        "AS_PATH segment header truncated");
        }
        type = v[pos];
        count = v[pos + 1];
        if (type != BGPKT_AS_SET && type != BGPKT_AS_SEQUENCE) {
            return fail(err, BGPKT_ERR_BAD_AS_PATH, voff + pos,
                        "AS_PATH segment type %u is not AS_SET or "
                        "AS_SEQUENCE",
                        type);
        }
        if (count == 0) {
            return fail(err, BGPKT_ERR_BAD_AS_PATH, voff + pos + 1,
                        "AS_PATH segment has zero AS numbers");
        }
        need = (size_t)count * width;
        if (vlen - pos - 2 < need) {
            return fail(err, BGPKT_ERR_BAD_AS_PATH, voff + pos,
                        "AS_PATH segment truncated");
        }
        pos += 2 + need;
        nseg++;
    }

    /* Pass 2: fill the message's segment storage. */
    if (nseg > 0) {
        segs = (bgpkt_as_path_segment *)bgpkt_alloc(
            &msg->alloc, nseg * sizeof(*segs));
        if (segs == NULL) {
            return fail(err, BGPKT_ERR_NOSPACE, voff,
                        "out of memory");
        }
        for (i = 0; i < nseg; i++) {
            segs[i].type = 0;
            segs[i].asns = NULL;
            segs[i].count = 0;
        }
    }
    pos = 0;
    while (pos < vlen) {
        uint8_t count = v[pos + 1];
        uint32_t *asns = NULL;
        size_t j;
        if (count > 0) {
            asns = (uint32_t *)bgpkt_alloc(
                &msg->alloc, (size_t)count * sizeof(uint32_t));
            if (asns == NULL) {
                for (j = 0; j < filled; j++) {
                    bgpkt_free(&msg->alloc, segs[j].asns);
                }
                bgpkt_free(&msg->alloc, segs);
                return fail(err, BGPKT_ERR_NOSPACE, voff,
                            "out of memory");
            }
            for (j = 0; j < count; j++) {
                if (as4) {
                    asns[j] = bgpkt_rd_u32(v + pos + 2 + j * 4);
                } else {
                    asns[j] = bgpkt_rd_u16(v + pos + 2 + j * 2);
                }
            }
        }
        segs[filled].type = v[pos];
        segs[filled].asns = asns;
        segs[filled].count = count;
        filled++;
        pos += 2 + (size_t)count * width;
    }
    bgpkt_msg_free_segments(msg);
    msg->as_path_segments = segs;
    msg->as_path_count = nseg;
    msg->as_path_cap = nseg;
    msg->has_as_path = 1;
    msg->as_path_view.segments = segs;
    msg->as_path_view.count = nseg;
    msg->as_path_view.as4 = as4;
    return BGPKT_OK;
}

/* --- VPN NLRI (AFI 1/2, SAFI 128, RFC 4364 / RFC 8277) --- */

/* One VPN NLRI entry under construction: labels in a bounded stack
 * array (a u8 length field caps the stack at 10 entries), RD, and
 * the prefix address bytes. */
#define BGPKT_VPN_MAX_LABELS 10

struct vpn_scratch {
    bgpkt_mpls_label labels[BGPKT_VPN_MAX_LABELS];
    size_t label_count;
    bgpkt_rd rd;
    uint8_t prefix_addr[16];
    uint8_t prefix_len;
};

/* Decode one 3-byte MPLS label entry: label[20] | TC[3] | S[1].
 * Shared by the VPN label stack and the EVPN single labels. */
static void mpls_label_from_wire(const uint8_t *p,
                                 bgpkt_mpls_label *out) {
    uint32_t raw =
        ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
    out->label = (raw >> 4) & 0xFFFFFu;
    out->traffic_class = (uint8_t)((raw >> 1) & 0x7u);
    out->bottom_of_stack = (int)(raw & 0x1u);
}

/* Nonzero when the 8 bytes at v[off..off+8) are all zero. */
static int vpn_rd_is_zero(const uint8_t *v, size_t off) {
    size_t i;
    for (i = 0; i < 8; i++) {
        if (v[off + i] != 0) {
            return 0;
        }
    }
    return 1;
}

/* Walk a BOS-terminated label stack at v[*pos..end), bounded by
 * total_bits (the NLRI length field). Writes at most
 * BGPKT_VPN_MAX_LABELS entries into labels, returns the count and
 * advances *pos past the stack. Fails when the stack runs past
 * total_bits without a bottom-of-stack marker or runs out of bytes.
 * Mirrors the oracle's decode_label_stack. */
static bgpkt_error vpn_parse_label_stack(const uint8_t *v, size_t *pos,
                                         size_t end, unsigned total_bits,
                                         bgpkt_mpls_label *labels,
                                         size_t *count_out,
                                         size_t off_base,
                                         bgpkt_decode_error *err) {
    size_t count = 0;
    unsigned label_bits = 0;
    for (;;) {
        bgpkt_mpls_label entry;
        if (label_bits + 24 > total_bits) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + *pos,
                        "VPN NLRI label stack has no bottom-of-stack "
                        "marker");
        }
        if (*pos + 3 > end) {
            return fail(err, BGPKT_ERR_TRUNCATED, off_base + *pos,
                        "VPN NLRI truncated inside label stack");
        }
        if (count >= BGPKT_VPN_MAX_LABELS) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + *pos,
                        "VPN NLRI label stack exceeds %u entries",
                        BGPKT_VPN_MAX_LABELS);
        }
        mpls_label_from_wire(v + *pos, &entry);
        labels[count] = entry;
        count++;
        *pos += 3;
        label_bits += 24;
        if (entry.bottom_of_stack) {
            *count_out = count;
            return BGPKT_OK;
        }
    }
}

/* Parse one VPN NLRI entry at *pos within the MP NLRI value
 * [nlri_start, vlen). The entry is length-prefixed in bits:
 * total_len | label stack | RD | prefix. Advances *pos past the
 * entry. When withdraw is nonzero the label position holds the
 * RFC 8277 section 2.4 compatibility field (0x800000, or GoBGP's
 * 0x000000) or an echoed announce-mode stack; either way the labels
 * are discarded and scratch->label_count is 0. Mirrors the oracle's
 * decode_one_vpn_nlri / decode_one_vpn_withdraw_nlri; trailing
 * prefix bits are rejected here (the oracle masks them). */
static bgpkt_error vpn_parse_nlri(const uint8_t *v, size_t *pos,
                                  size_t vlen, int v6, int withdraw,
                                  struct vpn_scratch *scratch,
                                  size_t off_base,
                                  bgpkt_decode_error *err) {
    size_t start = *pos;
    unsigned total_bits;
    size_t value_len;
    size_t value_end;
    size_t p;
    unsigned label_bits;
    unsigned prefix_len;
    size_t prefix_bytes;
    size_t i;
    if (*pos >= vlen) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "VPN NLRI truncated at end of attribute");
    }
    total_bits = v[*pos];
    value_len = (size_t)((total_bits + 7) / 8);
    if (*pos + 1 + value_len > vlen) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "VPN NLRI truncated: length %u bits requires %u "
                    "bytes",
                    total_bits, (unsigned)value_len);
    }
    value_end = *pos + 1 + value_len;
    if (total_bits < 88) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "VPN NLRI length %u bits is shorter than "
                    "label+RD",
                    total_bits);
    }
    p = *pos + 1;
    scratch->label_count = 0;
    if (withdraw && v[p] == 0x80 && v[p + 1] == 0 && v[p + 2] == 0) {
        /* RFC 8277 section 2.4 compatibility field: one 3-octet
         * entry, labels discarded. */
        p += 3;
        label_bits = 24;
    } else if (withdraw && v[p] == 0 && v[p + 1] == 0 &&
               v[p + 2] == 0) {
        /* GoBGP's ZERO_LABEL: same single-field shape. */
        p += 3;
        label_bits = 24;
    } else {
        bgpkt_error rc;
        size_t stack_end = p;
        size_t walked = 0;
        rc = vpn_parse_label_stack(v, &stack_end, value_end, total_bits,
                                   scratch->labels, &walked, off_base,
                                   err);
        if (rc != BGPKT_OK) {
            return rc;
        }
        label_bits = (unsigned)(walked * 24);
        if (!withdraw) {
            scratch->label_count = walked;
        }
        p = stack_end;
    }
    /* RD: 8 bytes after the label field. */
    if (p + 8 > value_end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "VPN NLRI truncated before Route Distinguisher");
    }
    scratch->rd.type = bgpkt_rd_u16(v + p);
    memcpy(scratch->rd.value, v + p + 2, 6);
    p += 8;
    /* The remaining length bits are the prefix. */
    if (label_bits + 64 > total_bits) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "VPN NLRI length %u bits cannot hold the label "
                    "field plus Route Distinguisher",
                    total_bits);
    }
    prefix_len = total_bits - label_bits - 64;
    if ((v6 && prefix_len > 128) || (!v6 && prefix_len > 32)) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "VPN NLRI prefix length %u exceeds %u", prefix_len,
                    v6 ? 128 : 32);
    }
    prefix_bytes = (size_t)((prefix_len + 7) / 8);
    if (p + prefix_bytes > value_end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "VPN NLRI truncated before prefix");
    }
    memset(scratch->prefix_addr, 0, sizeof(scratch->prefix_addr));
    for (i = 0; i < prefix_bytes; i++) {
        scratch->prefix_addr[i] = v[p + i];
    }
    scratch->prefix_len = (uint8_t)prefix_len;
    if (v6) {
        bgpkt_prefix6 prefix6;
        memcpy(prefix6.addr, scratch->prefix_addr, 16);
        prefix6.len = (uint8_t)prefix_len;
        if (bgpkt_prefix6_validate(&prefix6) != BGPKT_OK) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                        "VPN NLRI prefix has nonzero trailing bits");
        }
    } else {
        bgpkt_prefix prefix;
        memcpy(prefix.addr, scratch->prefix_addr, 4);
        prefix.len = (uint8_t)prefix_len;
        if (bgpkt_prefix_validate(&prefix) != BGPKT_OK) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                        "VPN NLRI prefix has nonzero trailing bits");
        }
    }
    *pos = value_end;
    return BGPKT_OK;
}

/* Parse one labeled-unicast NLRI entry at *pos within the MP NLRI
 * value [nlri_start, vlen). The entry is length-prefixed in bits:
 * total_len | label stack | prefix — the VPN layout minus the
 * 8-byte Route Distinguisher. Advances *pos past the entry. When
 * withdraw is nonzero the label position holds the RFC 8277
 * section 2.4 compatibility field (0x800000, or GoBGP's 0x000000)
 * or an echoed announce-mode stack; either way the labels are
 * discarded and scratch->label_count is 0. Mirrors the oracle's
 * decode_one_labeled_nlri / decode_one_labeled_withdraw_nlri;
 * trailing prefix bits are rejected here (the oracle masks them). */
/* Parse one RT-Constrain NLRI (AFI 1, SAFI 132, RFC 4684): a
 * 0-96 bit prefix over origin AS (4 octets) + route target
 * (8 octets). The zero-length prefix is the default membership;
 * a non-default prefix is 32..96 bits. Lengths 1-31 and over 96,
 * truncated values and non-zero bits past prefix_len are errors,
 * at the NLRI start. */
static bgpkt_error rtc_parse_nlri(const uint8_t *v, size_t *pos,
                                  size_t vlen, bgpkt_rtc_nlri *entry,
                                  size_t off_base,
                                  bgpkt_decode_error *err) {
    size_t start = *pos;
    unsigned prefix_len;
    size_t value_len;
    if (*pos + 1 > vlen) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "RT-Constrain NLRI truncated");
    }
    prefix_len = v[*pos];
    *pos += 1;
    if (prefix_len != 0 && (prefix_len < 32 || prefix_len > 96)) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "RT-Constrain NLRI prefix length %u is not 0 or "
                    "32..96",
                    prefix_len);
    }
    value_len = (prefix_len + 7) / 8;
    if (*pos + value_len > vlen) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "RT-Constrain NLRI truncated");
    }
    /* Trailing bits: any bit past prefix_len in the last value
     * byte must be zero (the oracle masks them; bgpkt rejects). */
    if (prefix_len != 0 && (prefix_len % 8) != 0) {
        uint8_t last = v[*pos + value_len - 1];
        uint8_t mask = (uint8_t)(0xFFu >> (prefix_len % 8));
        if ((last & mask) != 0) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                        "RT-Constrain NLRI has trailing bits set");
        }
    }
    memset(entry, 0, sizeof(*entry));
    entry->prefix_len = (uint8_t)prefix_len;
    if (value_len >= 4) {
        entry->origin_as = ((uint32_t)v[*pos] << 24) |
                           ((uint32_t)v[*pos + 1] << 16) |
                           ((uint32_t)v[*pos + 2] << 8) |
                           (uint32_t)v[*pos + 3];
        memcpy(entry->route_target, v + *pos + 4, value_len - 4);
    }
    *pos += value_len;
    return BGPKT_OK;
}

static bgpkt_error labeled_parse_nlri(const uint8_t *v, size_t *pos,
                                      size_t vlen, int v6, int withdraw,
                                      struct vpn_scratch *scratch,
                                      size_t off_base,
                                      bgpkt_decode_error *err) {
    size_t start = *pos;
    unsigned total_bits;
    size_t value_len;
    size_t value_end;
    size_t p;
    unsigned label_bits;
    unsigned prefix_len;
    size_t prefix_bytes;
    size_t i;
    if (*pos >= vlen) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "labeled NLRI truncated at end of attribute");
    }
    total_bits = v[*pos];
    value_len = (size_t)((total_bits + 7) / 8);
    if (*pos + 1 + value_len > vlen) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "labeled NLRI truncated: length %u bits requires "
                    "%u bytes",
                    total_bits, (unsigned)value_len);
    }
    value_end = *pos + 1 + value_len;
    if (total_bits < 24) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "labeled NLRI length %u bits is shorter than "
                    "one label entry",
                    total_bits);
    }
    p = *pos + 1;
    scratch->label_count = 0;
    if (withdraw && v[p] == 0x80 && v[p + 1] == 0 && v[p + 2] == 0) {
        /* RFC 8277 section 2.4 compatibility field: one 3-octet
         * entry, labels discarded. */
        p += 3;
        label_bits = 24;
    } else if (withdraw && v[p] == 0 && v[p + 1] == 0 &&
               v[p + 2] == 0) {
        /* GoBGP's ZERO_LABEL: same single-field shape. */
        p += 3;
        label_bits = 24;
    } else {
        bgpkt_error rc;
        size_t stack_end = p;
        size_t walked = 0;
        rc = vpn_parse_label_stack(v, &stack_end, value_end, total_bits,
                                   scratch->labels, &walked, off_base,
                                   err);
        if (rc != BGPKT_OK) {
            return rc;
        }
        label_bits = (unsigned)(walked * 24);
        if (!withdraw) {
            scratch->label_count = walked;
        }
        p = stack_end;
    }
    /* The remaining length bits are the prefix. */
    prefix_len = total_bits - label_bits;
    if ((v6 && prefix_len > 128) || (!v6 && prefix_len > 32)) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                    "labeled NLRI prefix length %u exceeds %u",
                    prefix_len, v6 ? 128 : 32);
    }
    prefix_bytes = (size_t)((prefix_len + 7) / 8);
    if (p + prefix_bytes > value_end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + start,
                    "labeled NLRI truncated before prefix");
    }
    memset(scratch->prefix_addr, 0, sizeof(scratch->prefix_addr));
    for (i = 0; i < prefix_bytes; i++) {
        scratch->prefix_addr[i] = v[p + i];
    }
    scratch->prefix_len = (uint8_t)prefix_len;
    if (v6) {
        bgpkt_prefix6 prefix6;
        memcpy(prefix6.addr, scratch->prefix_addr, 16);
        prefix6.len = (uint8_t)prefix_len;
        if (bgpkt_prefix6_validate(&prefix6) != BGPKT_OK) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                        "labeled NLRI prefix has nonzero trailing "
                        "bits");
        }
    } else {
        bgpkt_prefix prefix;
        memcpy(prefix.addr, scratch->prefix_addr, 4);
        prefix.len = (uint8_t)prefix_len;
        if (bgpkt_prefix_validate(&prefix) != BGPKT_OK) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + start,
                        "labeled NLRI prefix has nonzero trailing "
                        "bits");
        }
    }
    *pos = value_end;
    return BGPKT_OK;
}

/* --- EVPN NLRI (AFI 25, SAFI 70, RFC 7432 / RFC 9136 / RFC 9251) --- */

/* Read a Route Distinguisher from p: type(2) + value(6). */
static void evpn_rd_from_wire(const uint8_t *p, bgpkt_rd *out) {
    out->type = bgpkt_rd_u16(p);
    memcpy(out->value, p + 2, 6);
}

/* Nonzero when all 10 ESI bytes are zero. */
static int evpn_esi_is_zero(const uint8_t *esi) {
    size_t i;
    for (i = 0; i < 10; i++) {
        if (esi[i] != 0) {
            return 0;
        }
    }
    return 1;
}

/* Type 1: RD(8) | ESI(10) | Tag(4) | Label(3) = 25 bytes. */
static bgpkt_error evpn_parse_type1(const uint8_t *p, size_t len,
                                    bgpkt_evpn_route *route,
                                    size_t off_base,
                                    bgpkt_decode_error *err) {
    if (len != 25) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 1 payload length %u (expected 25)",
                    (unsigned)len);
    }
    route->type = 1;
    evpn_rd_from_wire(p, &route->u.ead.rd);
    memcpy(route->u.ead.esi, p + 8, 10);
    if (evpn_esi_is_zero(route->u.ead.esi)) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 1 EAD route with all-zero ESI");
    }
    route->u.ead.ethernet_tag = bgpkt_rd_u32(p + 18);
    mpls_label_from_wire(p + 22, &route->u.ead.label);
    return BGPKT_OK;
}

/* Type 2: RD(8) | ESI(10) | Tag(4) | MAC Len(1) | MAC(6) |
 * IP Len(1) | IP(0/4/16) | Label1(3) | [Label2(3)]. */
static bgpkt_error evpn_parse_type2(const uint8_t *p, size_t len,
                                    bgpkt_evpn_route *route,
                                    size_t off_base,
                                    bgpkt_decode_error *err) {
    size_t ip_bytes;
    size_t label1_start;
    size_t label2_start;
    if (len < 25) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 2 payload length %u (need at least 25)",
                    (unsigned)len);
    }
    if (p[22] != 48) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 2 MAC Addr Length %u (expected 48)",
                    p[22]);
    }
    if (len < 30) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base,
                    "EVPN Type 2 truncated before IP Addr Length "
                    "byte");
    }
    switch (p[29]) {
    case 0:
        ip_bytes = 0;
        break;
    case 32:
        ip_bytes = 4;
        break;
    case 128:
        ip_bytes = 16;
        break;
    default:
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 2 IP Addr Length %u bits (expected 0, "
                    "32, 128)",
                    p[29]);
    }
    if (len < 30 + ip_bytes + 3) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base,
                    "EVPN Type 2 truncated before Label1");
    }
    route->type = 2;
    evpn_rd_from_wire(p, &route->u.mac_ip.rd);
    memcpy(route->u.mac_ip.esi, p + 8, 10);
    route->u.mac_ip.ethernet_tag = bgpkt_rd_u32(p + 18);
    memcpy(route->u.mac_ip.mac, p + 23, 6);
    route->u.mac_ip.ip_len = (uint8_t)ip_bytes;
    memset(route->u.mac_ip.ip, 0, sizeof(route->u.mac_ip.ip));
    if (ip_bytes > 0) {
        memcpy(route->u.mac_ip.ip, p + 30, ip_bytes);
    }
    label1_start = 30 + ip_bytes;
    mpls_label_from_wire(p + label1_start, &route->u.mac_ip.label1);
    label2_start = label1_start + 3;
    route->u.mac_ip.label2_present = 0;
    if (len - label2_start == 3) {
        mpls_label_from_wire(p + label2_start,
                             &route->u.mac_ip.label2);
        route->u.mac_ip.label2_present = 1;
    } else if (len - label2_start != 0) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 2 trailing bytes %u (expected 0 or 3 "
                    "for optional Label2)",
                    (unsigned)(len - label2_start));
    }
    return BGPKT_OK;
}

/* Type 3: RD(8) | Tag(4) | IP Len(1) | Originator IP(4/16). */
static bgpkt_error evpn_parse_type3(const uint8_t *p, size_t len,
                                    bgpkt_evpn_route *route,
                                    size_t off_base,
                                    bgpkt_decode_error *err) {
    size_t ip_bytes;
    if (len < 13) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 3 payload length %u (need at least 13)",
                    (unsigned)len);
    }
    switch (p[12]) {
    case 32:
        ip_bytes = 4;
        break;
    case 128:
        ip_bytes = 16;
        break;
    default:
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 3 IP Addr Length %u bits (expected 32 "
                    "or 128)",
                    p[12]);
    }
    if (len != 13 + ip_bytes) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 3 payload length %u (expected %u)",
                    (unsigned)len, (unsigned)(13 + ip_bytes));
    }
    route->type = 3;
    evpn_rd_from_wire(p, &route->u.imet.rd);
    route->u.imet.ethernet_tag = bgpkt_rd_u32(p + 8);
    route->u.imet.originator_ip_len = (uint8_t)ip_bytes;
    memset(route->u.imet.originator_ip, 0,
           sizeof(route->u.imet.originator_ip));
    memcpy(route->u.imet.originator_ip, p + 13, ip_bytes);
    return BGPKT_OK;
}

/* Type 4: RD(8) | ESI(10) | IP Len(1) | Originator IP(4/16). */
static bgpkt_error evpn_parse_type4(const uint8_t *p, size_t len,
                                    bgpkt_evpn_route *route,
                                    size_t off_base,
                                    bgpkt_decode_error *err) {
    size_t ip_bytes;
    if (len < 19) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 4 payload length %u (need at least 19)",
                    (unsigned)len);
    }
    switch (p[18]) {
    case 32:
        ip_bytes = 4;
        break;
    case 128:
        ip_bytes = 16;
        break;
    default:
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 4 IP Addr Length %u bits (expected 32 "
                    "or 128)",
                    p[18]);
    }
    if (len != 19 + ip_bytes) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 4 payload length %u (expected %u)",
                    (unsigned)len, (unsigned)(19 + ip_bytes));
    }
    route->type = 4;
    evpn_rd_from_wire(p, &route->u.es.rd);
    memcpy(route->u.es.esi, p + 8, 10);
    if (evpn_esi_is_zero(route->u.es.esi)) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 4 ES route with all-zero ESI");
    }
    route->u.es.originator_ip_len = (uint8_t)ip_bytes;
    memset(route->u.es.originator_ip, 0,
           sizeof(route->u.es.originator_ip));
    memcpy(route->u.es.originator_ip, p + 19, ip_bytes);
    return BGPKT_OK;
}

/* Type 5: RD(8) | ESI(10) | Tag(4) | Prefix Len(1) | Prefix(4/16) |
 * Gateway(4/16) | Label(3): 34 bytes for IPv4, 58 for IPv6. */
static bgpkt_error evpn_parse_type5(const uint8_t *p, size_t len,
                                    bgpkt_evpn_route *route,
                                    size_t off_base,
                                    bgpkt_decode_error *err) {
    int is_v6;
    uint8_t prefix_len;
    size_t prefix_bytes;
    size_t gateway_start;
    size_t label_start;
    if (len != 34 && len != 58) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 5 payload length %u (expected 34 or "
                    "58)",
                    (unsigned)len);
    }
    is_v6 = len == 58;
    prefix_len = p[22];
    if ((!is_v6 && prefix_len > 32) || (is_v6 && prefix_len > 128)) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 5 prefix length %u exceeds %u",
                    prefix_len, is_v6 ? 128 : 32);
    }
    prefix_bytes = is_v6 ? 16 : 4;
    route->type = 5;
    evpn_rd_from_wire(p, &route->u.ip_prefix.rd);
    memcpy(route->u.ip_prefix.esi, p + 8, 10);
    route->u.ip_prefix.ethernet_tag = bgpkt_rd_u32(p + 18);
    route->u.ip_prefix.prefix_is_v6 = is_v6;
    route->u.ip_prefix.prefix_len = prefix_len;
    memset(route->u.ip_prefix.prefix_addr, 0,
           sizeof(route->u.ip_prefix.prefix_addr));
    memcpy(route->u.ip_prefix.prefix_addr, p + 23, prefix_bytes);
    /* Trailing prefix bits are rejected (the oracle masks). */
    if (is_v6) {
        bgpkt_prefix6 prefix6;
        memcpy(prefix6.addr, route->u.ip_prefix.prefix_addr, 16);
        prefix6.len = prefix_len;
        if (bgpkt_prefix6_validate(&prefix6) != BGPKT_OK) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                        "EVPN Type 5 prefix has nonzero trailing "
                        "bits");
        }
    } else {
        bgpkt_prefix prefix;
        memcpy(prefix.addr, route->u.ip_prefix.prefix_addr, 4);
        prefix.len = prefix_len;
        if (bgpkt_prefix_validate(&prefix) != BGPKT_OK) {
            return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                        "EVPN Type 5 prefix has nonzero trailing "
                        "bits");
        }
    }
    gateway_start = 23 + prefix_bytes;
    route->u.ip_prefix.gateway_len = (uint8_t)prefix_bytes;
    memset(route->u.ip_prefix.gateway, 0,
           sizeof(route->u.ip_prefix.gateway));
    memcpy(route->u.ip_prefix.gateway, p + gateway_start, prefix_bytes);
    label_start = gateway_start + prefix_bytes;
    mpls_label_from_wire(p + label_start, &route->u.ip_prefix.label);
    return BGPKT_OK;
}

/* Parse one SMET address at *pos within [pos, end): a length byte
 * (0 = wildcard when wildcard is allowed, 32, 128) plus the address
 * bytes. Returns the address length (0, 4 or 16). */
static bgpkt_error evpn_parse_smet_addr(const uint8_t *p, size_t *pos,
                                        size_t end, int wildcard,
                                        uint8_t *addr_out,
                                        uint8_t *len_out,
                                        size_t off_base,
                                        bgpkt_decode_error *err) {
    uint8_t bits;
    size_t nbytes;
    if (*pos >= end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + *pos,
                    "EVPN Type 6 truncated before address length");
    }
    bits = p[*pos];
    if (bits == 0 && wildcard) {
        *len_out = 0;
        memset(addr_out, 0, 16);
        (*pos)++;
        return BGPKT_OK;
    }
    switch (bits) {
    case 32:
        nbytes = 4;
        break;
    case 128:
        nbytes = 16;
        break;
    default:
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base + *pos,
                    "EVPN Type 6 invalid address length %u", bits);
    }
    if (*pos + 1 + nbytes > end) {
        return fail(err, BGPKT_ERR_TRUNCATED, off_base + *pos,
                    "EVPN Type 6 truncated inside address");
    }
    *len_out = (uint8_t)nbytes;
    memset(addr_out, 0, 16);
    memcpy(addr_out, p + *pos + 1, nbytes);
    *pos += 1 + nbytes;
    return BGPKT_OK;
}

/* Type 6: RD(8) | Tag(4) | Source | Group | Originator | Flags(1).
 * Each address is a length byte (0 = wildcard for source/group,
 * 32, 128) plus the address bytes. */
static bgpkt_error evpn_parse_type6(const uint8_t *p, size_t len,
                                    bgpkt_evpn_route *route,
                                    size_t off_base,
                                    bgpkt_decode_error *err) {
    size_t pos;
    bgpkt_error rc;
    if (len < 13) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 6 payload length %u (need at least 13)",
                    (unsigned)len);
    }
    route->type = 6;
    evpn_rd_from_wire(p, &route->u.smet.rd);
    route->u.smet.ethernet_tag = bgpkt_rd_u32(p + 8);
    pos = 12;
    rc = evpn_parse_smet_addr(p, &pos, len, 1,
                              route->u.smet.source_ip,
                              &route->u.smet.source_ip_len, off_base,
                              err);
    if (rc != BGPKT_OK) {
        return rc;
    }
    rc = evpn_parse_smet_addr(p, &pos, len, 1,
                              route->u.smet.group_ip,
                              &route->u.smet.group_ip_len, off_base,
                              err);
    if (rc != BGPKT_OK) {
        return rc;
    }
    rc = evpn_parse_smet_addr(p, &pos, len, 0,
                              route->u.smet.originator_ip,
                              &route->u.smet.originator_ip_len, off_base,
                              err);
    if (rc != BGPKT_OK) {
        return rc;
    }
    if (pos + 1 != len) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 6 requires exactly one Flags octet "
                    "after its key");
    }
    route->u.smet.flags = p[pos];
    /* Shape rule (RFC 9251): a wildcard group with a non-wildcard
     * source is invalid; source and group must be the same family
     * when both are present. Announcement flag profiles (RFC 9251
     * section 9.7) are not validated. */
    if (route->u.smet.source_ip_len != 0 &&
        route->u.smet.group_ip_len == 0) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 6 source present with wildcard group");
    }
    if (route->u.smet.source_ip_len != 0 &&
        route->u.smet.group_ip_len != 0 &&
        route->u.smet.source_ip_len !=
            route->u.smet.group_ip_len) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, off_base,
                    "EVPN Type 6 source and group families disagree");
    }
    return BGPKT_OK;
}

/* Parse the EVPN NLRI section at v[nlri_start..vlen) into the
 * message. Each route is framed as type(1) | length(1) | payload.
 * Unknown route types are discarded per RFC 7606 section 5.4
 * (counted in the view's evpn_discarded); truncation or a malformed
 * recognized type still errors. */
static bgpkt_error evpn_parse_nlri(bgpkt_msg *msg, int reach,
                                   const uint8_t *v, size_t nlri_start,
                                   size_t vlen, size_t value_off,
                                   bgpkt_decode_error *err) {
    size_t pos = nlri_start;
    while (pos < vlen) {
        uint8_t route_type;
        size_t route_len;
        size_t route_start;
        bgpkt_evpn_route route;
        bgpkt_error rc;
        if (pos + 2 > vlen) {
            return fail(err, BGPKT_ERR_TRUNCATED, value_off + pos,
                        "EVPN NLRI truncated: need route-type + "
                        "length bytes");
        }
        route_type = v[pos];
        route_len = v[pos + 1];
        if (pos + 2 + route_len > vlen) {
            return fail(err, BGPKT_ERR_TRUNCATED, value_off + pos,
                        "EVPN NLRI truncated: route type %u claims "
                        "length %u",
                        route_type, (unsigned)route_len);
        }
        route_start = pos;
        memset(&route, 0, sizeof(route));
        switch (route_type) {
        case 1:
            rc = evpn_parse_type1(v + pos + 2, route_len, &route,
                                  value_off + route_start, err);
            break;
        case 2:
            rc = evpn_parse_type2(v + pos + 2, route_len, &route,
                                  value_off + route_start, err);
            break;
        case 3:
            rc = evpn_parse_type3(v + pos + 2, route_len, &route,
                                  value_off + route_start, err);
            break;
        case 4:
            rc = evpn_parse_type4(v + pos + 2, route_len, &route,
                                  value_off + route_start, err);
            break;
        case 5:
            rc = evpn_parse_type5(v + pos + 2, route_len, &route,
                                  value_off + route_start, err);
            break;
        case 6:
            rc = evpn_parse_type6(v + pos + 2, route_len, &route,
                                  value_off + route_start, err);
            break;
        default:
            /* RFC 7606 section 5.4: discard an unrecognized typed
             * NLRI. The bytes stay in the message and re-encode
             * verbatim; only the typed view drops the route. */
            bgpkt_msg_count_mp_evpn_discarded(msg, reach);
            pos += 2 + route_len;
            continue;
        }
        if (rc != BGPKT_OK) {
            return rc;
        }
        rc = bgpkt_msg_add_mp_evpn(msg, reach, &route);
        if (rc != BGPKT_OK) {
            return fail(err, rc, value_off, "out of memory");
        }
        pos += 2 + route_len;
    }
    return BGPKT_OK;
}

/* --- FlowSpec (AFI 1, SAFI 133, RFC 8955) --- */

/* A rule carries at most one component per type code (1..13). */
#define BGPKT_FLOWSPEC_MAX_COMPONENTS 13

/* Value length in bytes for a numeric/bitmask op byte's length
 * code (bits 5-4): 0 -> 1, 1 -> 2, 2 -> 4, 3 -> 8. */
static size_t flowspec_op_value_len(uint8_t op) {
    return (size_t)1 << ((op >> 4) & 0x03);
}

/* Parse a numeric-op list at *pos (within v[0..end)); the list ends
 * at the term with the end-of-list bit. On success *terms_out points
 * to a heap array of *count_out terms owned by the caller and *pos
 * advances past the list. On failure the scratch is freed here. */
static bgpkt_error flowspec_parse_numeric(const uint8_t *v, size_t *pos,
                                          size_t end,
                                          const bgpkt_allocator *alloc,
                                          const bgpkt_flowspec_numeric **terms_out,
                                          size_t *count_out,
                                          size_t base_off,
                                          bgpkt_decode_error *err) {
    bgpkt_flowspec_numeric *terms;
    size_t count = 0;
    size_t cap = (end - *pos) / 2 + 1;
    size_t p = *pos;
    terms = (bgpkt_flowspec_numeric *)bgpkt_alloc(
        alloc, cap * sizeof(*terms));
    if (terms == NULL) {
        return fail(err, BGPKT_ERR_NOSPACE, base_off + p,
                    "out of memory");
    }
    for (;;) {
        uint8_t op;
        size_t value_len;
        uint64_t value = 0;
        size_t i;
        if (p >= end) {
            bgpkt_free(alloc, terms);
            return fail(err, BGPKT_ERR_TRUNCATED, base_off + p,
                        "FlowSpec numeric list has no end-of-list "
                        "term");
        }
        op = v[p];
        p++;
        value_len = flowspec_op_value_len(op);
        if (p + value_len > end) {
            bgpkt_free(alloc, terms);
            return fail(err, BGPKT_ERR_TRUNCATED, base_off + p,
                        "FlowSpec numeric value truncated");
        }
        for (i = 0; i < value_len; i++) {
            value = (value << 8) | v[p + i];
        }
        p += value_len;
        terms[count].and_bit = (op & 0x40) != 0;
        terms[count].lt = (op & 0x04) != 0;
        terms[count].gt = (op & 0x02) != 0;
        terms[count].eq = (op & 0x01) != 0;
        terms[count].value = value;
        count++;
        if (op & 0x80) {
            break;
        }
    }
    *terms_out = terms;
    *count_out = count;
    *pos = p;
    return BGPKT_OK;
}

/* Parse a bitmask-op list: same shape as the numeric list, but the
 * value is 1 or 2 bytes. A length code for 4 or 8 bytes is malformed
 * (same as the oracle, which checks truncation first). */
static bgpkt_error flowspec_parse_bitmask(const uint8_t *v, size_t *pos,
                                          size_t end,
                                          const bgpkt_allocator *alloc,
                                          const bgpkt_flowspec_bitmask **terms_out,
                                          size_t *count_out,
                                          size_t base_off,
                                          bgpkt_decode_error *err) {
    bgpkt_flowspec_bitmask *terms;
    size_t count = 0;
    size_t cap = (end - *pos) / 2 + 1;
    size_t p = *pos;
    terms = (bgpkt_flowspec_bitmask *)bgpkt_alloc(
        alloc, cap * sizeof(*terms));
    if (terms == NULL) {
        return fail(err, BGPKT_ERR_NOSPACE, base_off + p,
                    "out of memory");
    }
    for (;;) {
        uint8_t op;
        size_t value_len;
        uint16_t value;
        if (p >= end) {
            bgpkt_free(alloc, terms);
            return fail(err, BGPKT_ERR_TRUNCATED, base_off + p,
                        "FlowSpec bitmask list has no end-of-list "
                        "term");
        }
        op = v[p];
        p++;
        value_len = flowspec_op_value_len(op);
        if (p + value_len > end) {
            bgpkt_free(alloc, terms);
            return fail(err, BGPKT_ERR_TRUNCATED, base_off + p,
                        "FlowSpec bitmask value truncated");
        }
        if (value_len > 2) {
            bgpkt_free(alloc, terms);
            return fail(err, BGPKT_ERR_BAD_PREFIX, base_off + p - 1,
                        "FlowSpec bitmask value length %u is not 1 "
                        "or 2",
                        (unsigned)value_len);
        }
        value = value_len == 1
                    ? v[p]
                    : (uint16_t)(((uint16_t)v[p] << 8) | v[p + 1]);
        p += value_len;
        terms[count].and_bit = (op & 0x40) != 0;
        terms[count].not_bit = (op & 0x02) != 0;
        terms[count].match_bit = (op & 0x01) != 0;
        terms[count].value = value;
        count++;
        if (op & 0x80) {
            break;
        }
    }
    *terms_out = terms;
    *count_out = count;
    *pos = p;
    return BGPKT_OK;
}

/* Parse one prefix component (types 1, 2) at *pos: IPv4 is a
 * length byte + ceil(len/8) address bytes; IPv6 (RFC 8956
 * section 3.1) adds an offset byte after the length byte.
 * Trailing prefix bits are rejected (the oracle masks them). */
static bgpkt_error flowspec_parse_prefix(const uint8_t *v, size_t *pos,
                                         size_t end, int type, int is_v6,
                                         bgpkt_flowspec_component *comp,
                                         size_t base_off,
                                         bgpkt_decode_error *err) {
    uint8_t len;
    uint8_t offset = 0;
    size_t byte_count;
    size_t header_len;
    size_t i;
    if (*pos >= end) {
        return fail(err, BGPKT_ERR_TRUNCATED, base_off + *pos,
                    "FlowSpec prefix truncated");
    }
    len = v[*pos];
    header_len = is_v6 ? 2 : 1;
    if (is_v6) {
        if (*pos + 1 >= end) {
            return fail(err, BGPKT_ERR_TRUNCATED, base_off + *pos,
                        "FlowSpec IPv6 prefix truncated before the "
                        "offset byte");
        }
        offset = v[*pos + 1];
    }
    if (len > (is_v6 ? 128 : 32)) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, base_off + *pos,
                    "FlowSpec prefix length %u exceeds %u",
                    (unsigned)len, is_v6 ? 128 : 32);
    }
    byte_count = (len + 7) / 8;
    if (*pos + header_len + byte_count > end) {
        return fail(err, BGPKT_ERR_TRUNCATED, base_off + *pos,
                    "FlowSpec prefix truncated");
    }
    comp->type = (uint8_t)type;
    comp->prefix_len = len;
    comp->prefix_offset = offset;
    comp->prefix_is_v6 = is_v6;
    memset(comp->prefix_addr, 0, sizeof(comp->prefix_addr));
    for (i = 0; i < byte_count; i++) {
        comp->prefix_addr[i] = v[*pos + header_len + i];
    }
    if (is_v6) {
        bgpkt_prefix6 prefix6;
        bgpkt_error rc;
        memcpy(prefix6.addr, comp->prefix_addr, 16);
        prefix6.len = len;
        rc = bgpkt_prefix6_validate(&prefix6);
        if (rc != BGPKT_OK) {
            return fail(err, rc, base_off + *pos,
                        "FlowSpec prefix has trailing bits set");
        }
    } else {
        bgpkt_prefix prefix;
        bgpkt_error rc;
        memset(&prefix, 0, sizeof(prefix));
        prefix.len = len;
        memcpy(prefix.addr, comp->prefix_addr, 4);
        rc = bgpkt_prefix_validate(&prefix);
        if (rc != BGPKT_OK) {
            return fail(err, rc, base_off + *pos,
                        "FlowSpec prefix has trailing bits set");
        }
    }
    *pos += header_len + byte_count;
    return BGPKT_OK;
}

/* Free the scratch term arrays of a partially built rule. */
static void flowspec_free_scratch(const bgpkt_allocator *alloc,
                                  bgpkt_flowspec_component *components,
                                  size_t component_count) {
    size_t i;
    for (i = 0; i < component_count; i++) {
        bgpkt_free(alloc, (void *)components[i].numeric);
        bgpkt_free(alloc, (void *)components[i].bitmask);
    }
}

/* Parse one FlowSpec rule from v[start..end) and append it to the
 * message. Components must be strictly ascending by type code and
 * the rule must not be empty (same as the oracle's validate()). */
static bgpkt_error flowspec_parse_rule(bgpkt_msg *msg, int reach,
                                       const uint8_t *v, size_t start,
                                       size_t end, int is_v6,
                                       size_t base_off,
                                       bgpkt_decode_error *err) {
    bgpkt_flowspec_component components[BGPKT_FLOWSPEC_MAX_COMPONENTS];
    size_t component_count = 0;
    size_t pos = start;
    bgpkt_flowspec_rule rule;
    bgpkt_error rc;
    size_t i;
    while (pos < end) {
        int type;
        bgpkt_flowspec_component *comp;
        if (component_count >= BGPKT_FLOWSPEC_MAX_COMPONENTS) {
            rc = fail(err, BGPKT_ERR_BAD_PREFIX, base_off + pos,
                      "FlowSpec rule has more than 13 components");
            goto fail;
        }
        type = v[pos];
        comp = &components[component_count];
        memset(comp, 0, sizeof(*comp));
        pos++;
        if (type == 1 || type == 2) {
            rc = flowspec_parse_prefix(v, &pos, end, type, is_v6, comp,
                                       base_off, err);
            if (rc != BGPKT_OK) {
                goto fail;
            }
        } else if (type == 9 || type == 12) {
            rc = flowspec_parse_bitmask(v, &pos, end, &msg->alloc,
                                        &comp->bitmask,
                                        &comp->bitmask_count, base_off,
                                        err);
            if (rc != BGPKT_OK) {
                goto fail;
            }
            comp->type = (uint8_t)type;
        } else if ((type >= 3 && type <= 8) || type == 10 ||
                   type == 11 || type == 13) {
            rc = flowspec_parse_numeric(v, &pos, end, &msg->alloc,
                                        &comp->numeric,
                                        &comp->numeric_count, base_off,
                                        err);
            if (rc != BGPKT_OK) {
                goto fail;
            }
            comp->type = (uint8_t)type;
        } else {
            /* An unknown component type makes the whole NLRI
             * malformed (RFC 8955 section 4.2): components carry
             * no length, so the type cannot be skipped. */
            rc = fail(err, BGPKT_ERR_BAD_PREFIX, base_off + pos - 1,
                      "FlowSpec component type %d is unknown", type);
            goto fail;
        }
        component_count++;
    }
    if (component_count == 0) {
        return fail(err, BGPKT_ERR_BAD_PREFIX, base_off + start,
                    "FlowSpec rule has no components");
    }
    for (i = 1; i < component_count; i++) {
        if (components[i - 1].type >= components[i].type) {
            rc = fail(err, BGPKT_ERR_BAD_PREFIX, base_off + start,
                      "FlowSpec components out of order");
            goto fail;
        }
    }
    rule.components = components;
    rule.component_count = component_count;
    rc = bgpkt_msg_add_mp_flowspec(msg, reach, &rule);
    if (rc != BGPKT_OK) {
        rc = fail(err, rc, base_off + start, "out of memory");
        goto fail;
    }
    flowspec_free_scratch(&msg->alloc, components, component_count);
    return BGPKT_OK;
fail:
    flowspec_free_scratch(&msg->alloc, components, component_count);
    return rc;
}

/* Parse the FlowSpec NLRI section: a sequence of rules, each with a
 * length prefix (1 byte below 0xF0, else 2-byte 0xF000 | length).
 * is_v6 selects the IPv6 prefix form (RFC 8956). */
static bgpkt_error flowspec_parse_nlri(bgpkt_msg *msg, int reach,
                                       const uint8_t *v, size_t nlri_start,
                                       size_t vlen, int is_v6,
                                       size_t value_off,
                                       bgpkt_decode_error *err) {
    size_t pos = nlri_start;
    while (pos < vlen) {
        size_t rule_len;
        size_t consumed;
        size_t rule_start;
        bgpkt_error rc;
        if (v[pos] < 0xF0) {
            rule_len = v[pos];
            consumed = 1;
        } else {
            if (pos + 1 >= vlen) {
                return fail(err, BGPKT_ERR_TRUNCATED, value_off + pos,
                            "FlowSpec rule length truncated");
            }
            rule_len =
                (size_t)(((v[pos] << 8) | v[pos + 1]) & 0x0FFF);
            consumed = 2;
        }
        rule_start = pos + consumed;
        if (rule_start + rule_len > vlen) {
            return fail(err, BGPKT_ERR_TRUNCATED, value_off + pos,
                        "FlowSpec rule truncated: needs %u bytes",
                        (unsigned)rule_len);
        }
        rc = flowspec_parse_rule(msg, reach, v, rule_start,
                                 rule_start + rule_len, is_v6, value_off,
                                 err);
        if (rc != BGPKT_OK) {
            return rc;
        }
        pos = rule_start + rule_len;
    }
    return BGPKT_OK;
}

/* Parse the NLRI list of one MP_REACH (reach != 0) or MP_UNREACH
 * (reach == 0) value for the unicast and VPN families, from pos
 * to vlen. EVPN and FlowSpec have their own parsers. A withdraw
 * carries no label stack (the wire holds the 0x800000
 * compatibility field instead), so its entries get NULL labels. */
static bgpkt_error decode_mp_nlri(bgpkt_msg *msg, int reach,
                                  const uint8_t *v, size_t pos,
                                  size_t vlen,
                                  enum bgpkt_mp_family family,
                                  uint16_t afi, size_t value_off,
                                  bgpkt_decode_error *err) {
    bgpkt_error rc;
    while (pos < vlen) {
        if (family == BGPKT_MP_UNICAST) {
            if (afi == 1) {
                bgpkt_prefix prefix;
                rc = parse_prefix(v, &pos, vlen, &prefix, value_off,
                                  err);
                if (rc != BGPKT_OK) {
                    return rc;
                }
                rc = bgpkt_msg_add_mp_prefix(msg, reach, 0, &prefix,
                                             NULL);
            } else {
                bgpkt_prefix6 prefix6;
                rc = parse_prefix6(v, &pos, vlen, &prefix6, value_off,
                                   err);
                if (rc != BGPKT_OK) {
                    return rc;
                }
                rc = bgpkt_msg_add_mp_prefix(msg, reach, 1, NULL,
                                             &prefix6);
            }
        } else if (family == BGPKT_MP_LABELED) {
            struct vpn_scratch scratch;
            bgpkt_error vrc;
            memset(&scratch, 0, sizeof(scratch));
            vrc = labeled_parse_nlri(v, &pos, vlen, afi == 2, !reach,
                                     &scratch, value_off, err);
            if (vrc != BGPKT_OK) {
                return vrc;
            }
            if (afi == 1) {
                bgpkt_labeled4_nlri entry;
                entry.labels =
                    reach && scratch.label_count > 0
                        ? scratch.labels
                        : NULL;
                entry.label_count =
                    reach ? scratch.label_count : 0;
                memcpy(entry.prefix.addr, scratch.prefix_addr, 4);
                entry.prefix.len = scratch.prefix_len;
                rc = bgpkt_msg_add_mp_labeled(msg, reach, 0, &entry,
                                              NULL);
            } else {
                bgpkt_labeled6_nlri entry;
                entry.labels =
                    reach && scratch.label_count > 0
                        ? scratch.labels
                        : NULL;
                entry.label_count =
                    reach ? scratch.label_count : 0;
                memcpy(entry.prefix.addr, scratch.prefix_addr, 16);
                entry.prefix.len = scratch.prefix_len;
                rc = bgpkt_msg_add_mp_labeled(msg, reach, 1, NULL,
                                              &entry);
            }
        } else if (family == BGPKT_MP_RTC) {
            bgpkt_rtc_nlri entry;
            rc = rtc_parse_nlri(v, &pos, vlen, &entry, value_off, err);
            if (rc != BGPKT_OK) {
                return rc;
            }
            rc = bgpkt_msg_add_mp_rtc(msg, reach, &entry);
        } else {
            struct vpn_scratch scratch;
            bgpkt_error vrc;
            memset(&scratch, 0, sizeof(scratch));
            vrc = vpn_parse_nlri(v, &pos, vlen, afi == 2, !reach,
                                 &scratch, value_off, err);
            if (vrc != BGPKT_OK) {
                return vrc;
            }
            if (afi == 1) {
                bgpkt_vpn4_nlri entry;
                entry.labels =
                    reach && scratch.label_count > 0
                        ? scratch.labels
                        : NULL;
                entry.label_count =
                    reach ? scratch.label_count : 0;
                entry.rd = scratch.rd;
                memcpy(entry.prefix.addr, scratch.prefix_addr, 4);
                entry.prefix.len = scratch.prefix_len;
                rc = bgpkt_msg_add_mp_vpn(msg, reach, 0, &entry, NULL);
            } else {
                bgpkt_vpn6_nlri entry;
                entry.labels =
                    reach && scratch.label_count > 0
                        ? scratch.labels
                        : NULL;
                entry.label_count =
                    reach ? scratch.label_count : 0;
                entry.rd = scratch.rd;
                memcpy(entry.prefix.addr, scratch.prefix_addr, 16);
                entry.prefix.len = scratch.prefix_len;
                rc = bgpkt_msg_add_mp_vpn(msg, reach, 1, NULL, &entry);
            }
        }
        if (rc != BGPKT_OK) {
            return fail(err, rc, value_off, "out of memory");
        }
    }
    return BGPKT_OK;
}

/* Validate one MP_REACH_NLRI value (RFC 4760 section 3) and record
 * the typed view in the message. value_off is the offset of the
 * value bytes in the input. */
static bgpkt_error decode_mp_reach(bgpkt_msg *msg, const uint8_t *v,
                                   size_t vlen, size_t value_off,
                                   bgpkt_decode_error *err) {
    uint16_t afi;
    uint8_t safi;
    size_t nh_len;
    size_t nlri_start;
    bgpkt_error rc;
    enum bgpkt_mp_family family;
    if (vlen < 4) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                    "MP_REACH_NLRI length %u is below 4",
                    (unsigned)vlen);
    }
    afi = bgpkt_rd_u16(v);
    safi = v[2];
    nh_len = v[3];
    if (vlen < 4 + nh_len + 1) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 3,
                    "MP_REACH_NLRI next-hop length %u overruns the "
                    "value",
                    (unsigned)nh_len);
    }
    nlri_start = 4 + nh_len + 1;
    family = bgpkt_mp_classify(afi, safi);
    if (family == BGPKT_MP_RAW) {
        /* Any other AFI/SAFI: carry the NLRI as validated raw bytes.
         * Only the framing (AFI/SAFI/NH-len/reserved) is checked. */
        rc = bgpkt_msg_set_mp_raw(msg, 1, afi, safi, v + 4, nh_len,
                                  v + nlri_start, vlen - nlri_start);
        if (rc != BGPKT_OK) {
            return fail(err, rc, value_off, "out of memory");
        }
        return BGPKT_OK;
    }
    /* Next-hop length rules per family (same as the oracle). */
    if (family == BGPKT_MP_UNICAST || family == BGPKT_MP_LABELED ||
        family == BGPKT_MP_RTC) {
        /* IPv4 unicast takes 4, 16 or 32 bytes (RFC 8950 allows an
         * IPv6 next hop for IPv4 NLRI), IPv6 unicast takes 16 or
         * 32. A 32-byte next hop is the global address followed by
         * the IPv6 link-local address. Labeled unicast and
         * RT-Constrain share the unicast next-hop decoder. */
        if (afi == 1) {
            if (nh_len != 4 && nh_len != 16 && nh_len != 32) {
                return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 3,
                            "MP_REACH_NLRI IPv4 next-hop length %u is "
                            "not 4, 16 or 32",
                            (unsigned)nh_len);
            }
        } else {
            if (nh_len != 16 && nh_len != 32) {
                return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 3,
                            "MP_REACH_NLRI IPv6 next-hop length %u is "
                            "not 16 or 32",
                            (unsigned)nh_len);
            }
        }
    } else if (family == BGPKT_MP_VPN) {
        /* VPN next hop (same as the oracle): 12 bytes (zero RD +
         * IPv4), 24 bytes (zero RD + IPv6 global), or 48 bytes
         * (zero RD + IPv6 global + zero RD + IPv6 link-local).
         * Each 8-byte RD slot must be all zero. */
        if (nh_len != 12 && nh_len != 24 && nh_len != 48) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 3,
                        "MP_REACH_NLRI VPN next-hop length %u is not "
                        "12, 24 or 48",
                        (unsigned)nh_len);
        }
        if (!vpn_rd_is_zero(v, 4) ||
            (nh_len == 48 && !vpn_rd_is_zero(v, 28))) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 4,
                        "MP_REACH_NLRI VPN next-hop Route "
                        "Distinguisher must be zero");
        }
    } else if (family == BGPKT_MP_FLOWSPEC) {
        /* FlowSpec carries no next hop (same as the oracle): the
         * next-hop length is 0. */
        if (nh_len != 0) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 3,
                        "MP_REACH_NLRI FlowSpec next-hop length %u is "
                        "not 0",
                        (unsigned)nh_len);
        }
    } else if (family == BGPKT_MP_BGP_LS) {
        /* BGP-LS (RFC 9552 section 5.2): 4, 16 or 32 bytes, same
         * as a plain NLRI next hop. */
        if (nh_len != 4 && nh_len != 16 && nh_len != 32) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 3,
                        "MP_REACH_NLRI BGP-LS next-hop length %u is "
                        "not 4, 16 or 32",
                        (unsigned)nh_len);
        }
    } else {
        /* EVPN next hop (same as the oracle): 4 or 16 bytes. */
        if (nh_len != 4 && nh_len != 16) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 3,
                        "MP_REACH_NLRI EVPN next-hop length %u is not "
                        "4 or 16",
                        (unsigned)nh_len);
        }
    }
    /* The next-hop rules are the same as for the NEXT_HOP attribute
     * (RFC 4760 section 3): an all-zero next hop is rejected, like
     * 0.0.0.0 for NEXT_HOP. The reserved byte is ignored on receipt
     * (RFC 4760: set to 0, SHOULD be ignored). FlowSpec has no next
     * hop, so the check is skipped when the length is 0. */
    {
        size_t i;
        int all_zero = 1;
        for (i = 0; i < nh_len; i++) {
            if (v[4 + i] != 0) {
                all_zero = 0;
                break;
            }
        }
        if (nh_len > 0 && all_zero) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 4,
                        "MP_REACH_NLRI next hop must not be all zero");
        }
    }
    rc = bgpkt_msg_set_mp_header(msg, 1, afi, safi, v + 4, nh_len);
    if (rc != BGPKT_OK) {
        return fail(err, rc, value_off, "out of memory");
    }
    if (family == BGPKT_MP_EVPN) {
        return evpn_parse_nlri(msg, 1, v, nlri_start, vlen, value_off,
                               err);
    }
    if (family == BGPKT_MP_FLOWSPEC) {
        return flowspec_parse_nlri(msg, 1, v, nlri_start, vlen,
                                   afi == 2, value_off, err);
    }
    if (family == BGPKT_MP_BGP_LS) {
        return bgpkt_bgpls_parse_nlri(msg, 1, v, nlri_start, vlen,
                                     value_off, err);
    }
    return decode_mp_nlri(msg, 1, v, nlri_start, vlen, family, afi,
                          value_off, err);
}

/* Validate one MP_UNREACH_NLRI value (RFC 4760 section 4) and
 * record the typed view in the message. */
static bgpkt_error decode_mp_unreach(bgpkt_msg *msg, const uint8_t *v,
                                     size_t vlen, size_t value_off,
                                     bgpkt_decode_error *err) {
    uint16_t afi;
    uint8_t safi;
    bgpkt_error rc;
    enum bgpkt_mp_family family;
    if (vlen < 3) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                    "MP_UNREACH_NLRI length %u is below 3",
                    (unsigned)vlen);
    }
    afi = bgpkt_rd_u16(v);
    safi = v[2];
    family = bgpkt_mp_classify(afi, safi);
    if (family == BGPKT_MP_RAW) {
        rc = bgpkt_msg_set_mp_raw(msg, 0, afi, safi, NULL, 0, v + 3,
                                  vlen - 3);
        if (rc != BGPKT_OK) {
            return fail(err, rc, value_off, "out of memory");
        }
        return BGPKT_OK;
    }
    rc = bgpkt_msg_set_mp_header(msg, 0, afi, safi, NULL, 0);
    if (rc != BGPKT_OK) {
        return fail(err, rc, value_off, "out of memory");
    }
    if (family == BGPKT_MP_EVPN) {
        return evpn_parse_nlri(msg, 0, v, 3, vlen, value_off, err);
    }
    if (family == BGPKT_MP_FLOWSPEC) {
        return flowspec_parse_nlri(msg, 0, v, 3, vlen, afi == 2,
                                   value_off, err);
    }
    if (family == BGPKT_MP_BGP_LS) {
        return bgpkt_bgpls_parse_nlri(msg, 0, v, 3, vlen, value_off,
                                     err);
    }
    return decode_mp_nlri(msg, 0, v, 3, vlen, family, afi, value_off,
                          err);
}

/* Validate one typed attribute value and record the typed view in the
 * message. value_off is the offset of the value bytes in the input. */
static bgpkt_error decode_typed_attr(bgpkt_msg *msg, uint8_t type,
                                     const uint8_t *v, size_t vlen,
                                     size_t value_off, int as4,
                                     bgpkt_decode_error *err) {
    switch (type) {
    case 1: /* ORIGIN */
        if (vlen != 1) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                        "ORIGIN length %u is not 1", (unsigned)vlen);
        }
        if (v[0] > 2) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                        "ORIGIN value %u is not 0, 1 or 2", v[0]);
        }
        msg->has_origin = 1;
        msg->origin = v[0];
        return BGPKT_OK;
    case 2: /* AS_PATH */
        return decode_as_path(msg, v, vlen, value_off, as4, err);
    case 3: /* NEXT_HOP */
        if (vlen != 4) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                        "NEXT_HOP length %u is not 4", (unsigned)vlen);
        }
        if (v[0] == 0 && v[1] == 0 && v[2] == 0 && v[3] == 0) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                        "NEXT_HOP must not be 0.0.0.0");
        }
        msg->has_next_hop = 1;
        memcpy(msg->next_hop, v, 4);
        return BGPKT_OK;
    case 4: /* MULTI_EXIT_DISC */
        if (vlen != 4) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                        "MULTI_EXIT_DISC length %u is not 4",
                        (unsigned)vlen);
        }
        msg->has_med = 1;
        msg->med = bgpkt_rd_u32(v);
        return BGPKT_OK;
    case 5: /* LOCAL_PREF */
        if (vlen != 4) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                        "LOCAL_PREF length %u is not 4", (unsigned)vlen);
        }
        msg->has_local_pref = 1;
        msg->local_pref = bgpkt_rd_u32(v);
        return BGPKT_OK;
    case 6: /* ATOMIC_AGGREGATE */
        if (vlen != 0) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                        "ATOMIC_AGGREGATE length %u is not 0",
                        (unsigned)vlen);
        }
        msg->has_atomic = 1;
        return BGPKT_OK;
    case 7: /* AGGREGATOR */
        if (vlen != (as4 ? 8u : 6u)) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off,
                        "AGGREGATOR length %u is not %u",
                        (unsigned)vlen, as4 ? 8u : 6u);
        }
        msg->has_aggregator = 1;
        if (as4) {
            msg->agg_as = bgpkt_rd_u32(v);
            memcpy(msg->agg_addr, v + 4, 4);
        } else {
            msg->agg_as = bgpkt_rd_u16(v);
            memcpy(msg->agg_addr, v + 2, 4);
        }
        return BGPKT_OK;
    case 14: /* MP_REACH_NLRI */
        return decode_mp_reach(msg, v, vlen, value_off, err);
    case 15: /* MP_UNREACH_NLRI */
        return decode_mp_unreach(msg, v, vlen, value_off, err);
    case 29: /* BGP-LS Attribute */
        return bgpkt_bgpls_parse_attr(msg, v, vlen, value_off, err);
    default:
        return fail(err, BGPKT_ERR_INVALID, value_off,
                    "internal error: untyped attribute in typed path");
    }
}

/* Validate the capabilities inside one type-2 optional parameter
 * value. value_off is the offset of the value bytes in the input. */
static bgpkt_error decode_capabilities(const uint8_t *v, size_t vlen,
                                       size_t value_off,
                                       bgpkt_decode_error *err) {
    size_t pos = 0;
    while (pos < vlen) {
        uint8_t code;
        uint8_t clen;
        bgpkt_error rc;
        if (vlen - pos < 2) {
            return fail(err, BGPKT_ERR_BAD_CAPABILITY, value_off + pos,
                        "capability header truncated");
        }
        code = v[pos];
        clen = v[pos + 1];
        if (vlen - pos - 2 < clen) {
            return fail(err, BGPKT_ERR_BAD_CAPABILITY, value_off + pos,
                        "capability value truncated");
        }
        rc = bgpkt_capability_length_check(code, clen);
        if (rc != BGPKT_OK) {
            return fail(err, BGPKT_ERR_BAD_CAPABILITY, value_off + pos,
                        "capability %u has wrong length %u", code, clen);
        }
        pos += 2u + (size_t)clen;
    }
    return BGPKT_OK;
}

static bgpkt_error decode_open(bgpkt_msg *msg, const uint8_t *bytes,
                               size_t len, bgpkt_decode_error *err) {
    size_t body_len = len - BGPKT_HEADER_LEN;
    uint8_t opt_len;
    size_t params_end;
    size_t pos;
    if (body_len < 10) {
        return fail(err, BGPKT_ERR_TRUNCATED, len,
                    "OPEN body is %u bytes, need at least 10",
                    (unsigned)body_len);
    }
    if (bytes[19] != 4) {
        return fail(err, BGPKT_ERR_BAD_VERSION, 19,
                    "OPEN version %u is not 4", bytes[19]);
    }
    msg->my_as = bgpkt_rd_u16(bytes + 20);
    msg->hold_time = bgpkt_rd_u16(bytes + 22);
    if (msg->hold_time == 1 || msg->hold_time == 2) {
        return fail(err, BGPKT_ERR_BAD_HOLD_TIME, 22,
                    "OPEN hold time %u must be 0 or >= 3",
                    msg->hold_time);
    }
    memcpy(msg->router_id, bytes + 24, 4);
    if (msg->router_id[0] == 0 && msg->router_id[1] == 0 &&
        msg->router_id[2] == 0 && msg->router_id[3] == 0) {
        return fail(err, BGPKT_ERR_INVALID, 24,
                    "OPEN router id must not be 0.0.0.0");
    }
    opt_len = bytes[28];
    params_end = BGPKT_HEADER_LEN + 10u + (size_t)opt_len;
    if (params_end > len) {
        return fail(err, BGPKT_ERR_TRUNCATED, BGPKT_HEADER_LEN + 10,
                    "optional parameters overrun the message");
    }
    if (params_end < len) {
        return fail(err, BGPKT_ERR_BAD_LENGTH, params_end,
                    "trailing bytes after optional parameters");
    }
    pos = BGPKT_HEADER_LEN + 10;
    while (pos < params_end) {
        uint8_t ptype;
        uint8_t plen;
        bgpkt_error rc;
        if (params_end - pos < 2) {
            return fail(err, BGPKT_ERR_TRUNCATED, pos,
                        "optional parameter header truncated");
        }
        ptype = bytes[pos];
        plen = bytes[pos + 1];
        if (params_end - pos - 2 < plen) {
            return fail(err, BGPKT_ERR_TRUNCATED, pos,
                        "optional parameter value truncated");
        }
        if (ptype == 2) {
            rc = decode_capabilities(bytes + pos + 2, plen, pos + 2,
                                     err);
            if (rc != BGPKT_OK) {
                return rc;
            }
        }
        rc = bgpkt_msg_add_param(msg, ptype, bytes + pos + 2, plen);
        if (rc != BGPKT_OK) {
            return fail(err, rc, pos, "out of memory");
        }
        if (ptype == 2) {
            /* Materialize the capability views from the stored
             * parameter value. */
            size_t cpos = 0;
            while (cpos + 2 <= (size_t)plen) {
                size_t clen = bytes[pos + 2 + cpos + 1];
                rc = bgpkt_msg_add_cap(msg, bytes[pos + 2 + cpos],
                                       bytes + pos + 2 + cpos + 2, clen);
                if (rc != BGPKT_OK) {
                    return fail(err, rc, pos, "out of memory");
                }
                cpos += 2 + clen;
            }
        }
        pos += 2u + (size_t)plen;
    }
    return BGPKT_OK;
}

static bgpkt_error decode_route_refresh(bgpkt_msg *msg,
                                        const uint8_t *bytes, size_t len,
                                        bgpkt_decode_error *err) {
    size_t body_len = len - BGPKT_HEADER_LEN;
    /* The base body is AFI (2) + subtype (1) + SAFI (1). A longer
     * body is an RFC 5291 ORF section, which v0.2.0 does not decode:
     * reject it rather than silently dropping the ORF bytes. */
    if (body_len < 4) {
        return fail(err, BGPKT_ERR_TRUNCATED, len,
                    "ROUTE-REFRESH body is %u bytes, need 4",
                    (unsigned)body_len);
    }
    if (body_len > 4) {
        return fail(err, BGPKT_ERR_BAD_LENGTH, BGPKT_HEADER_LEN + 4,
                    "ROUTE-REFRESH body is %u bytes, expected 4 "
                    "(ORF sections are not decoded)",
                    (unsigned)body_len);
    }
    msg->rr_afi = bgpkt_rd_u16(bytes + 19);
    msg->rr_subtype = bytes[21];
    msg->rr_safi = bytes[22];
    return BGPKT_OK;
}

static bgpkt_error decode_notification(bgpkt_msg *msg, const uint8_t *bytes,
                                       size_t len,
                                       bgpkt_decode_error *err) {
    size_t body_len = len - BGPKT_HEADER_LEN;
    if (body_len < 2) {
        return fail(err, BGPKT_ERR_TRUNCATED, len,
                    "NOTIFICATION body is %u bytes, need at least 2",
                    (unsigned)body_len);
    }
    msg->notif_code = bytes[19];
    msg->notif_subcode = bytes[20];
    if (body_len > 2) {
        msg->notif_data = bgpkt_alloc_copy_bytes(
            &msg->alloc, bytes + 21, body_len - 2);
        if (msg->notif_data == NULL) {
            return fail(err, BGPKT_ERR_NOSPACE, 21, "out of memory");
        }
        msg->notif_data_len = body_len - 2;
    }
    return BGPKT_OK;
}

/* A parsed path-attribute header: flags, type, value length and the
 * offset of the value within the message. */
struct attr_header {
    uint8_t flags;
    uint8_t type;
    size_t vlen;
    size_t value_off;
};

/* Parse one path-attribute header at pos within [pos, aend): flags,
 * type, value length and value offset. Also validates the flags
 * against the attribute type and rejects duplicates. On failure
 * reports the error at pos (the attribute start). */
static bgpkt_error parse_attr_header(const uint8_t *bytes, size_t pos,
                                     size_t aend, bgpkt_msg *msg,
                                     bgpkt_decode_error *err,
                                     struct attr_header *out) {
    size_t i;
    out->flags = 0;
    out->type = 0;
    out->vlen = 0;
    out->value_off = 0;
    if (aend - pos < 2) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, pos,
                    "attribute header truncated");
    }
    out->flags = bytes[pos];
    out->type = bytes[pos + 1];
    if ((out->flags & 0x0Fu) != 0) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, pos,
                    "attribute has unused flag bits set");
    }
    if (bgpkt_attr_is_typed(out->type)) {
        if ((uint8_t)(out->flags & ~0x10u) !=
            bgpkt_attr_expected_flags(out->type)) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, pos,
                        "attribute type %u has wrong flags 0x%02x",
                        out->type, out->flags);
        }
    } else if ((out->flags & 0x80u) == 0) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, pos,
                    "unknown well-known attribute type %u", out->type);
    }
    for (i = 0; i < msg->attr_count; i++) {
        if (msg->attrs[i].type == out->type) {
            return fail(err, BGPKT_ERR_DUPLICATE_ATTRIBUTE, pos,
                        "duplicate attribute type %u", out->type);
        }
    }
    if ((out->flags & 0x10u) != 0) {
        if (aend - pos < 4) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, pos,
                        "extended attribute length truncated");
        }
        out->vlen = bgpkt_rd_u16(bytes + pos + 2);
        out->value_off = pos + 4;
    } else {
        if (aend - pos < 3) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, pos,
                        "attribute length truncated");
        }
        out->vlen = bytes[pos + 2];
        out->value_off = pos + 3;
    }
    if (aend - out->value_off < out->vlen) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, pos,
                    "attribute length %u overruns the attribute block",
                    (unsigned)out->vlen);
    }
    return BGPKT_OK;
}

/* Require ORIGIN and AS_PATH (and NEXT_HOP when want_next_hop is
 * set) whenever the named NLRI family is present. The label is part
 * of the error message, so "NLRI" and "MP_REACH_NLRI" produce the
 * same messages the inline checks did. */
static bgpkt_error require_attrs(bgpkt_msg *msg, const char *label,
                                 int want_next_hop, size_t offset,
                                 bgpkt_decode_error *err) {
    if (!msg->has_origin) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, offset,
                    "%s present but ORIGIN is missing", label);
    }
    if (!msg->has_as_path) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, offset,
                    "%s present but AS_PATH is missing", label);
    }
    if (want_next_hop && !msg->has_next_hop) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, offset,
                    "%s present but NEXT_HOP is missing", label);
    }
    return BGPKT_OK;
}

static bgpkt_error decode_update(bgpkt_msg *msg, const uint8_t *bytes,
                                 size_t len, bgpkt_decode_error *err) {
    size_t body_len = len - BGPKT_HEADER_LEN;
    uint16_t withdrawn_len;
    uint16_t attr_len;
    size_t wend;
    size_t astart;
    size_t aend;
    size_t pos;
    bgpkt_error rc;
    if (body_len < 2) {
        return fail(err, BGPKT_ERR_TRUNCATED, len,
                    "UPDATE body is %u bytes, need at least 2",
                    (unsigned)body_len);
    }
    withdrawn_len = bgpkt_rd_u16(bytes + 19);
    wend = BGPKT_HEADER_LEN + 2u + (size_t)withdrawn_len;
    if (wend > len) {
        return fail(err, BGPKT_ERR_TRUNCATED, 19,
                    "withdrawn routes overrun the message");
    }
    pos = BGPKT_HEADER_LEN + 2;
    while (pos < wend) {
        bgpkt_prefix prefix;
        rc = parse_prefix(bytes, &pos, wend, &prefix, 0, err);
        if (rc != BGPKT_OK) {
            return rc;
        }
        rc = bgpkt_msg_add_prefix(msg, 1, &prefix);
        if (rc != BGPKT_OK) {
            return fail(err, rc, pos, "out of memory");
        }
    }
    if (wend + 2 > len) {
        return fail(err, BGPKT_ERR_TRUNCATED, wend,
                    "attribute length field truncated");
    }
    attr_len = bgpkt_rd_u16(bytes + wend);
    astart = wend + 2;
    aend = astart + (size_t)attr_len;
    if (aend > len) {
        return fail(err, BGPKT_ERR_TRUNCATED, wend,
                    "path attributes overrun the message");
    }
    pos = astart;
    while (pos < aend) {
        struct attr_header hdr;
        size_t attr_start = pos;
        rc = parse_attr_header(bytes, pos, aend, msg, err, &hdr);
        if (rc != BGPKT_OK) {
            return rc;
        }
        if (bgpkt_attr_is_typed(hdr.type)) {
            rc = decode_typed_attr(msg, hdr.type, bytes + hdr.value_off,
                                   hdr.vlen, hdr.value_off, msg->as4, err);
            if (rc != BGPKT_OK) {
                return rc;
            }
        }
        rc = bgpkt_msg_add_attr(msg, hdr.flags, hdr.type,
                                bytes + hdr.value_off, hdr.vlen);
        if (rc != BGPKT_OK) {
            return fail(err, rc, attr_start, "out of memory");
        }
        pos = hdr.value_off + hdr.vlen;
    }
    pos = aend;
    while (pos < len) {
        bgpkt_prefix prefix;
        rc = parse_prefix(bytes, &pos, len, &prefix, 0, err);
        if (rc != BGPKT_OK) {
            return rc;
        }
        rc = bgpkt_msg_add_prefix(msg, 0, &prefix);
        if (rc != BGPKT_OK) {
            return fail(err, rc, pos, "out of memory");
        }
    }
    if (msg->nlri_count > 0) {
        rc = require_attrs(msg, "NLRI", 1, aend, err);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    if (bgpkt_msg_mp_has_nlri(msg, 1)) {
        /* RFC 4760 section 3: an UPDATE carrying MP_REACH_NLRI MUST
         * also carry ORIGIN and AS_PATH. An empty MP_REACH (the
         * End-of-RIB marker) is exempt. The NEXT_HOP attribute is
         * not required here: MP_REACH carries its own next hop, and
         * a message with no body NLRI SHOULD NOT carry NEXT_HOP. */
        rc = require_attrs(msg, "MP_REACH_NLRI", 0, aend, err);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    return BGPKT_OK;
}

bgpkt_error bgpkt_decode_with_opts(const uint8_t *bytes, size_t len,
                                   const bgpkt_allocator *alloc,
                                   const bgpkt_decode_opts *opts,
                                   bgpkt_msg **out,
                                   bgpkt_decode_error *err) {
    bgpkt_allocator checked;
    bgpkt_msg *msg = NULL;
    uint16_t total;
    uint8_t type;
    size_t i;
    bgpkt_error rc;
    if (out == NULL) {
        return BGPKT_ERR_INVALID;
    }
    *out = NULL;
    clear_err(err);
    if (bytes == NULL) {
        return fail(err, BGPKT_ERR_INVALID, 0, "NULL input");
    }
    if (bgpkt_alloc_init(&checked, alloc) != 0) {
        return fail(err, BGPKT_ERR_INVALID, 0, "bad allocator");
    }
    if (len < BGPKT_HEADER_LEN) {
        return fail(err, BGPKT_ERR_TRUNCATED, len,
                    "message is %u bytes, shorter than the 19-byte "
                    "header",
                    (unsigned)len);
    }
    for (i = 0; i < 16; i++) {
        if (bytes[i] != BGPKT_MARKER_BYTE) {
            return fail(err, BGPKT_ERR_BAD_MARKER, i,
                        "marker byte %u is 0x%02x, not 0xFF",
                        (unsigned)i, bytes[i]);
        }
    }
    total = bgpkt_rd_u16(bytes + 16);
    if (total < BGPKT_HEADER_LEN || total > BGPKT_MAX_LEN) {
        return fail(err, BGPKT_ERR_BAD_LENGTH, 16,
                    "length %u is outside 19..4096", total);
    }
    if ((size_t)total != len) {
        return fail(err, BGPKT_ERR_BAD_LENGTH, 16,
                    "length field %u does not match input length %u",
                    total, (unsigned)len);
    }
    type = bytes[18];
    if (type < 1 || type > 5) {
        return fail(err, BGPKT_ERR_BAD_TYPE, 18,
                    "unknown message type %u", type);
    }
    if (type == 4 && total != BGPKT_HEADER_LEN) {
        return fail(err, BGPKT_ERR_BAD_LENGTH, 16,
                    "KEEPALIVE length %u is not 19", total);
    }
    msg = bgpkt_msg_new(alloc, (enum bgpkt_msg_kind)type);
    if (msg == NULL) {
        return fail(err, BGPKT_ERR_NOSPACE, 0, "out of memory");
    }
    msg->as4 = (opts != NULL && opts->as4_octet != 0) ? 1 : 0;
    msg->as4_known = 1;
    switch (type) {
    case 1:
        rc = decode_open(msg, bytes, len, err);
        break;
    case 2:
        rc = decode_update(msg, bytes, len, err);
        break;
    case 3:
        rc = decode_notification(msg, bytes, len, err);
        break;
    case 5:
        rc = decode_route_refresh(msg, bytes, len, err);
        break;
    default: /* KEEPALIVE: no body */
        rc = BGPKT_OK;
        break;
    }
    if (rc != BGPKT_OK) {
        bgpkt_msg_free(msg);
        return rc;
    }
    *out = msg;
    return BGPKT_OK;
}

bgpkt_error bgpkt_decode(const uint8_t *bytes, size_t len,
                         const bgpkt_allocator *alloc, bgpkt_msg **out,
                         bgpkt_decode_error *err) {
    return bgpkt_decode_with_opts(bytes, len, alloc, NULL, out, err);
}

enum bgpkt_msg_kind bgpkt_msg_kind(const bgpkt_msg *msg) {
    if (msg == NULL) {
        return (enum bgpkt_msg_kind)0;
    }
    return msg->kind;
}

bgpkt_error bgpkt_msg_new_keepalive(const bgpkt_allocator *alloc,
                                    bgpkt_msg **out) {
    bgpkt_msg *msg;
    if (out == NULL) {
        return BGPKT_ERR_INVALID;
    }
    *out = NULL;
    msg = bgpkt_msg_new(alloc, BGPKT_MSG_KEEPALIVE);
    if (msg == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    *out = msg;
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_new_notification(const bgpkt_allocator *alloc,
                                       uint8_t code, uint8_t subcode,
                                       const uint8_t *data, size_t data_len,
                                       bgpkt_msg **out) {
    bgpkt_msg *msg;
    if (out == NULL) {
        return BGPKT_ERR_INVALID;
    }
    *out = NULL;
    if (data == NULL && data_len != 0) {
        return BGPKT_ERR_INVALID;
    }
    msg = bgpkt_msg_new(alloc, BGPKT_MSG_NOTIFICATION);
    if (msg == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    msg->notif_code = code;
    msg->notif_subcode = subcode;
    if (data_len > 0) {
        msg->notif_data =
            bgpkt_alloc_copy_bytes(&msg->alloc, data, data_len);
        if (msg->notif_data == NULL) {
            bgpkt_msg_free(msg);
            return BGPKT_ERR_NOSPACE;
        }
        msg->notif_data_len = data_len;
    }
    *out = msg;
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_new_open(const bgpkt_allocator *alloc, uint16_t my_as,
                               uint16_t hold_time,
                               const uint8_t router_id[4],
                               bgpkt_msg **out) {
    bgpkt_msg *msg;
    if (out == NULL) {
        return BGPKT_ERR_INVALID;
    }
    *out = NULL;
    if (router_id == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (hold_time == 1 || hold_time == 2) {
        return BGPKT_ERR_BAD_HOLD_TIME;
    }
    if (router_id[0] == 0 && router_id[1] == 0 && router_id[2] == 0 &&
        router_id[3] == 0) {
        return BGPKT_ERR_INVALID;
    }
    msg = bgpkt_msg_new(alloc, BGPKT_MSG_OPEN);
    if (msg == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    msg->my_as = my_as;
    msg->hold_time = hold_time;
    memcpy(msg->router_id, router_id, 4);
    *out = msg;
    return BGPKT_OK;
}

uint8_t bgpkt_notification_code(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->notif_code;
}

uint8_t bgpkt_notification_subcode(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->notif_subcode;
}

const uint8_t *bgpkt_notification_data(const bgpkt_msg *msg,
                                       size_t *data_len) {
    if (data_len != NULL) {
        *data_len = msg == NULL ? 0 : msg->notif_data_len;
    }
    return msg == NULL ? NULL : msg->notif_data;
}
