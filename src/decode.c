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

/* Decode one 3-byte MPLS label-stack entry: label[20] | TC[3] | S[1]. */
static void vpn_label_from_wire(const uint8_t *p,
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
        vpn_label_from_wire(v + *pos, &entry);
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
    size_t pos;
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
    if (family == BGPKT_MP_UNICAST) {
        /* IPv4 unicast takes 4, 16 or 32 bytes (RFC 8950 allows an
         * IPv6 next hop for IPv4 NLRI), IPv6 unicast takes 16 or
         * 32. A 32-byte next hop is the global address followed by
         * the IPv6 link-local address. */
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
    } else {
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
    }
    /* The next-hop rules are the same as for the NEXT_HOP attribute
     * (RFC 4760 section 3): an all-zero next hop is rejected, like
     * 0.0.0.0 for NEXT_HOP. The reserved byte is ignored on receipt
     * (RFC 4760: set to 0, SHOULD be ignored). */
    {
        size_t i;
        int all_zero = 1;
        for (i = 0; i < nh_len; i++) {
            if (v[4 + i] != 0) {
                all_zero = 0;
                break;
            }
        }
        if (all_zero) {
            return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, value_off + 4,
                        "MP_REACH_NLRI next hop must not be all zero");
        }
    }
    rc = bgpkt_msg_set_mp_header(msg, 1, afi, safi, v + 4, nh_len);
    if (rc != BGPKT_OK) {
        return fail(err, rc, value_off, "out of memory");
    }
    pos = nlri_start;
    while (pos < vlen) {
        if (family == BGPKT_MP_UNICAST) {
            if (afi == 1) {
                bgpkt_prefix prefix;
                rc = parse_prefix(v, &pos, vlen, &prefix, value_off,
                                  err);
                if (rc != BGPKT_OK) {
                    return rc;
                }
                rc = bgpkt_msg_add_mp_prefix(msg, 1, 0, &prefix, NULL);
            } else {
                bgpkt_prefix6 prefix6;
                rc = parse_prefix6(v, &pos, vlen, &prefix6, value_off,
                                   err);
                if (rc != BGPKT_OK) {
                    return rc;
                }
                rc = bgpkt_msg_add_mp_prefix(msg, 1, 1, NULL, &prefix6);
            }
        } else {
            struct vpn_scratch scratch;
            bgpkt_error vrc;
            memset(&scratch, 0, sizeof(scratch));
            vrc = vpn_parse_nlri(v, &pos, vlen, afi == 2, 0, &scratch,
                                 value_off, err);
            if (vrc != BGPKT_OK) {
                return vrc;
            }
            if (afi == 1) {
                bgpkt_vpn4_nlri entry;
                entry.labels = scratch.label_count > 0
                                   ? scratch.labels
                                   : NULL;
                entry.label_count = scratch.label_count;
                entry.rd = scratch.rd;
                memcpy(entry.prefix.addr, scratch.prefix_addr, 4);
                entry.prefix.len = scratch.prefix_len;
                rc = bgpkt_msg_add_mp_vpn(msg, 1, 0, &entry, NULL);
            } else {
                bgpkt_vpn6_nlri entry;
                entry.labels = scratch.label_count > 0
                                   ? scratch.labels
                                   : NULL;
                entry.label_count = scratch.label_count;
                entry.rd = scratch.rd;
                memcpy(entry.prefix.addr, scratch.prefix_addr, 16);
                entry.prefix.len = scratch.prefix_len;
                rc = bgpkt_msg_add_mp_vpn(msg, 1, 1, NULL, &entry);
            }
        }
        if (rc != BGPKT_OK) {
            return fail(err, rc, value_off, "out of memory");
        }
    }
    return BGPKT_OK;
}

/* Validate one MP_UNREACH_NLRI value (RFC 4760 section 4) and
 * record the typed view in the message. */
static bgpkt_error decode_mp_unreach(bgpkt_msg *msg, const uint8_t *v,
                                     size_t vlen, size_t value_off,
                                     bgpkt_decode_error *err) {
    uint16_t afi;
    uint8_t safi;
    size_t pos;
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
    pos = 3;
    while (pos < vlen) {
        if (family == BGPKT_MP_UNICAST) {
            if (afi == 1) {
                bgpkt_prefix prefix;
                rc = parse_prefix(v, &pos, vlen, &prefix, value_off,
                                  err);
                if (rc != BGPKT_OK) {
                    return rc;
                }
                rc = bgpkt_msg_add_mp_prefix(msg, 0, 0, &prefix, NULL);
            } else {
                bgpkt_prefix6 prefix6;
                rc = parse_prefix6(v, &pos, vlen, &prefix6, value_off,
                                   err);
                if (rc != BGPKT_OK) {
                    return rc;
                }
                rc = bgpkt_msg_add_mp_prefix(msg, 0, 1, NULL, &prefix6);
            }
        } else {
            struct vpn_scratch scratch;
            bgpkt_error vrc;
            memset(&scratch, 0, sizeof(scratch));
            vrc = vpn_parse_nlri(v, &pos, vlen, afi == 2, 1, &scratch,
                                 value_off, err);
            if (vrc != BGPKT_OK) {
                return vrc;
            }
            if (afi == 1) {
                bgpkt_vpn4_nlri entry;
                entry.labels = NULL;
                entry.label_count = 0;
                entry.rd = scratch.rd;
                memcpy(entry.prefix.addr, scratch.prefix_addr, 4);
                entry.prefix.len = scratch.prefix_len;
                rc = bgpkt_msg_add_mp_vpn(msg, 0, 0, &entry, NULL);
            } else {
                bgpkt_vpn6_nlri entry;
                entry.labels = NULL;
                entry.label_count = 0;
                entry.rd = scratch.rd;
                memcpy(entry.prefix.addr, scratch.prefix_addr, 16);
                entry.prefix.len = scratch.prefix_len;
                rc = bgpkt_msg_add_mp_vpn(msg, 0, 1, NULL, &entry);
            }
        }
        if (rc != BGPKT_OK) {
            return fail(err, rc, value_off, "out of memory");
        }
    }
    return BGPKT_OK;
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
