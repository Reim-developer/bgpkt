/* bgpkt BGP-LS codec (AFI 16388, SAFI 71, RFC 9552, obsoletes
 * RFC 7752): typed NLRI (Node / Link / Prefix descriptors) and
 * the BGP-LS Attribute (path attribute type 29).
 *
 * Decoder rules (mirror the oracle rustbgpd-wire 0.23.0):
 *  - NLRI framing is exact: type + 2-byte total length, payload
 *    of at least 9 bytes for the four known types (protocol ID +
 *    8-byte identifier + descriptor TLVs).
 *  - Descriptor TLV framing is exact; a truncated TLV is an error.
 *  - Descriptor TLVs must be in canonical ascending order (type,
 *    then length, then value bytes; RFC 9552 section 5.2.1): an
 *    out-of-order NLRI is DISCARDED and counted
 *    (bgpls_discarded), the session survives.
 *  - Unknown NLRI types are opaque: the payload is carried verbatim.
 *  - Value lengths are NOT validated on decode (RFC 9552 section
 *    8.2.2): a known TLV with the wrong length is carried verbatim
 *    and the scalar readers report it. The one exception is the IP
 *    Reachability prefix (TLV 265), which is validated like every
 *    other prefix in this codec.
 * Builders are strict: they reject wrong-length known TLVs,
 * out-of-order descriptors and malformed prefixes.
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "internal.h"

/* Fill a decode error (same shape as decode.c's local helper). */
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

/* --- Classification --- */

int bgpkt_bgpls_descriptor_is_known(uint16_t type) {
    return type >= 256 && type <= 265;
}

int bgpkt_bgpls_node_subtlv_is_known(uint16_t type) {
    return type >= 512 && type <= 517;
}

int bgpkt_bgpls_attr_tlv_is_known(uint16_t type) {
    switch (type) {
    case 1024:
    case 1025:
    case 1026:
    case 1028:
    case 1029:
    case 1030:
    case 1031:
    case 1088:
    case 1089:
    case 1090:
    case 1091:
    case 1092:
    case 1093:
    case 1094:
    case 1095:
    case 1096:
    case 1097:
    case 1098:
    case 1152:
    case 1153:
    case 1154:
    case 1155:
    case 1156:
    case 1157:
        return 1;
    default:
        return 0;
    }
}

/* --- Scalar readers --- */

bgpkt_error bgpkt_bgpls_tlv_u8(const bgpkt_bgpls_tlv *tlv,
                               uint8_t *out) {
    if (tlv == NULL || out == NULL || tlv->value_len != 1) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    *out = tlv->value[0];
    return BGPKT_OK;
}

bgpkt_error bgpkt_bgpls_tlv_u16(const bgpkt_bgpls_tlv *tlv,
                                uint16_t *out) {
    if (tlv == NULL || out == NULL || tlv->value_len != 2) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    *out = bgpkt_rd_u16(tlv->value);
    return BGPKT_OK;
}

bgpkt_error bgpkt_bgpls_tlv_u32(const bgpkt_bgpls_tlv *tlv,
                                uint32_t *out) {
    if (tlv == NULL || out == NULL || tlv->value_len != 4) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    *out = bgpkt_rd_u32(tlv->value);
    return BGPKT_OK;
}

/* Canonical "less or equal" for descriptor TLVs (RFC 9552 section
 * 5.2.1, same as the oracle): ascending type, then ascending value
 * length, then ascending value bytes. */
static int bgpls_tlv_le(uint16_t lt, size_t llen, const uint8_t *lv,
                        uint16_t rt, size_t rlen, const uint8_t *rv) {
    int cmp;
    if (lt != rt) {
        return lt < rt;
    }
    if (llen != rlen) {
        return llen < rlen;
    }
    if (llen == 0) {
        return 1;
    }
    cmp = memcmp(lv, rv, llen);
    return cmp <= 0;
}

/* Read one TLV header at *pos: fills type/value/value_len and
 * advances *pos past the TLV. Truncation fails with
 * BGPKT_ERR_TRUNCATED at base_off + *pos. */
static bgpkt_error bgpls_next_tlv(const uint8_t *v, size_t *pos,
                                  size_t end, uint16_t *type,
                                  const uint8_t **value,
                                  size_t *value_len, size_t base_off,
                                  bgpkt_decode_error *err) {
    size_t len;
    if (end - *pos < 4) {
        return fail(err, BGPKT_ERR_TRUNCATED, base_off + *pos,
                    "BGP-LS TLV header truncated");
    }
    *type = bgpkt_rd_u16(v + *pos);
    len = bgpkt_rd_u16(v + *pos + 2);
    if (end - *pos - 4 < len) {
        return fail(err, BGPKT_ERR_TRUNCATED, base_off + *pos + 4,
                    "BGP-LS TLV %u value truncated", (unsigned)*type);
    }
    *value = v + *pos + 4;
    *value_len = len;
    *pos += 4 + len;
    return BGPKT_OK;
}

/* Validate one IP Reachability prefix value (TLV 265, RFC 9552
 * section 5.2.3.2): a length byte + ceil(len/8) bytes, minimal
 * length, no trailing bits. max_bits is 32 for an IPv4 Topology
 * Prefix NLRI and 128 otherwise. Returns BGPKT_OK or
 * BGPKT_ERR_BAD_PREFIX. */
static bgpkt_error bgpls_prefix_validate(const uint8_t *value,
                                         size_t value_len,
                                         uint8_t max_bits) {
    uint8_t len;
    size_t need;
    size_t i;
    if (value_len < 1) {
        return BGPKT_ERR_BAD_PREFIX;
    }
    len = value[0];
    if (len > max_bits) {
        return BGPKT_ERR_BAD_PREFIX;
    }
    need = 1 + (len + 7) / 8;
    if (value_len != need) {
        return BGPKT_ERR_BAD_PREFIX;
    }
    if (max_bits == 32) {
        bgpkt_prefix prefix;
        memset(&prefix, 0, sizeof(prefix));
        prefix.len = len;
        for (i = 1; i < value_len; i++) {
            prefix.addr[i - 1] = value[i];
        }
        return bgpkt_prefix_validate(&prefix);
    } else {
        bgpkt_prefix6 prefix6;
        memset(&prefix6, 0, sizeof(prefix6));
        prefix6.len = len;
        for (i = 1; i < value_len; i++) {
            prefix6.addr[i - 1] = value[i];
        }
        return bgpkt_prefix6_validate(&prefix6);
    }
}

/* --- Decode: NLRI --- */

/* Free a scratch descriptor list (sub-TLV arrays first). */
static void bgpls_free_scratch(const bgpkt_allocator *alloc,
                               bgpkt_bgpls_tlv *descriptors,
                               size_t count) {
    size_t i;
    for (i = 0; i < count; i++) {
        bgpkt_free(alloc, (void *)descriptors[i].sub_tlvs);
    }
    bgpkt_free(alloc, descriptors);
}

/* Parse the sub-TLVs of one node descriptor container (256/257)
 * into the descriptor's sub_tlvs array. Framing only: a truncated
 * sub-TLV is an error (the container is defined as a TLV sequence).
 * Unknown sub-TLVs are counted, never dropped. */
static bgpkt_error bgpls_parse_sub_tlvs(bgpkt_msg *msg,
                                        bgpkt_bgpls_tlv *desc,
                                        size_t base_off,
                                        bgpkt_decode_error *err) {
    const uint8_t *v = desc->value;
    size_t end = desc->value_len;
    size_t pos = 0;
    bgpkt_bgpls_tlv *subs = NULL;
    size_t count = 0;
    size_t cap = 0;
    size_t raw_count = 0;
    bgpkt_error rc;
    while (pos < end) {
        uint16_t type = 0;
        const uint8_t *value = NULL;
        size_t value_len = 0;
        bgpkt_bgpls_tlv *grown;
        rc = bgpls_next_tlv(v, &pos, end, &type, &value, &value_len,
                            base_off, err);
        if (rc != BGPKT_OK) {
            bgpkt_free(&msg->alloc, subs);
            return rc;
        }
        if (count == cap) {
            size_t next = cap == 0 ? 4 : cap * 2;
            grown = (bgpkt_bgpls_tlv *)bgpkt_realloc(
                &msg->alloc, subs, next * sizeof(*grown));
            if (grown == NULL) {
                bgpkt_free(&msg->alloc, subs);
                return fail(err, BGPKT_ERR_NOSPACE, base_off,
                            "out of memory");
            }
            subs = grown;
            cap = next;
        }
        subs[count].type = type;
        subs[count].value = value;
        subs[count].value_len = value_len;
        subs[count].sub_tlvs = NULL;
        subs[count].sub_tlv_count = 0;
        subs[count].raw_sub_tlv_count = 0;
        if (!bgpkt_bgpls_node_subtlv_is_known(type)) {
            raw_count++;
        }
        count++;
    }
    desc->sub_tlvs = count > 0 ? subs : NULL;
    desc->sub_tlv_count = count;
    desc->raw_sub_tlv_count = raw_count;
    return BGPKT_OK;
}

/* Parse one BGP-LS NLRI at payload (payload_len bytes after the
 * type + total-length header). base_off is the message offset of
 * payload[0]. */
static bgpkt_error bgpls_parse_one_nlri(bgpkt_msg *msg, int reach,
                                        uint16_t type,
                                        const uint8_t *payload,
                                        size_t payload_len,
                                        size_t base_off,
                                        bgpkt_decode_error *err) {
    bgpkt_bgpls_nlri nlri;
    bgpkt_bgpls_tlv *descriptors = NULL;
    size_t count = 0;
    size_t cap = 0;
    size_t raw_count = 0;
    size_t pos;
    size_t i;
    int ordered = 1;
    uint16_t prev_type = 0;
    size_t prev_len = 0;
    const uint8_t *prev_value = NULL;
    bgpkt_error rc;
    memset(&nlri, 0, sizeof(nlri));
    nlri.type = type;
    if (type < 1 || type > 4) {
        /* Unknown NLRI type: opaque payload, no validation beyond
         * the framing the caller already checked. */
        nlri.raw = payload_len > 0 ? payload : NULL;
        nlri.raw_len = payload_len;
        rc = bgpkt_msg_add_mp_bgpls(msg, reach, &nlri);
        if (rc != BGPKT_OK) {
            return fail(err, rc, base_off, "out of memory");
        }
        return BGPKT_OK;
    }
    if (payload_len < 9) {
        return fail(err, BGPKT_ERR_BAD_ATTRIBUTE, base_off,
                    "BGP-LS NLRI type %u payload %u is below 9",
                    (unsigned)type, (unsigned)payload_len);
    }
    nlri.protocol_id = payload[0];
    nlri.identifier = ((uint64_t)payload[1] << 56) |
                      ((uint64_t)payload[2] << 48) |
                      ((uint64_t)payload[3] << 40) |
                      ((uint64_t)payload[4] << 32) |
                      ((uint64_t)payload[5] << 24) |
                      ((uint64_t)payload[6] << 16) |
                      ((uint64_t)payload[7] << 8) |
                      (uint64_t)payload[8];
    /* Phase 1: framing walk + canonical-order check. A truncated
     * descriptor fails the message; an out-of-order list discards
     * just this NLRI (checked before any semantic validation, so
     * the discard matches the oracle). */
    pos = 9;
    while (pos < payload_len) {
        uint16_t dtype = 0;
        const uint8_t *dvalue = NULL;
        size_t dlen = 0;
        bgpkt_bgpls_tlv *grown;
        rc = bgpls_next_tlv(payload, &pos, payload_len, &dtype,
                            &dvalue, &dlen, base_off, err);
        if (rc != BGPKT_OK) {
            bgpls_free_scratch(&msg->alloc, descriptors, count);
            return rc;
        }
        if (count > 0 &&
            !bgpls_tlv_le(prev_type, prev_len, prev_value, dtype,
                          dlen, dvalue)) {
            ordered = 0;
        }
        if (count == cap) {
            size_t next = cap == 0 ? 4 : cap * 2;
            grown = (bgpkt_bgpls_tlv *)bgpkt_realloc(
                &msg->alloc, descriptors, next * sizeof(*grown));
            if (grown == NULL) {
                bgpls_free_scratch(&msg->alloc, descriptors, count);
                return fail(err, BGPKT_ERR_NOSPACE, base_off,
                            "out of memory");
            }
            descriptors = grown;
            cap = next;
        }
        descriptors[count].type = dtype;
        descriptors[count].value = dvalue;
        descriptors[count].value_len = dlen;
        descriptors[count].sub_tlvs = NULL;
        descriptors[count].sub_tlv_count = 0;
        descriptors[count].raw_sub_tlv_count = 0;
        if (!bgpkt_bgpls_descriptor_is_known(dtype)) {
            raw_count++;
        }
        prev_type = dtype;
        prev_len = dlen;
        prev_value = dvalue;
        count++;
    }
    if (!ordered) {
        bgpls_free_scratch(&msg->alloc, descriptors, count);
        bgpkt_msg_count_mp_bgpls_discarded(msg, reach);
        return BGPKT_OK;
    }
    /* Phase 2: node containers and the 265 prefix. */
    for (i = 0; i < count; i++) {
        if (descriptors[i].type == 256 ||
            descriptors[i].type == 257) {
            rc = bgpls_parse_sub_tlvs(
                msg, &descriptors[i],
                base_off + (size_t)(descriptors[i].value - payload),
                err);
            if (rc != BGPKT_OK) {
                bgpls_free_scratch(&msg->alloc, descriptors, count);
                return rc;
            }
        } else if (descriptors[i].type == 265) {
            uint8_t max_bits = type == 3 ? 32 : 128;
            rc = bgpls_prefix_validate(descriptors[i].value,
                                       descriptors[i].value_len,
                                       max_bits);
            if (rc != BGPKT_OK) {
                /* Capture the offset before freeing the scratch:
                 * the descriptor value pointer lives in it. */
                size_t fail_off =
                    base_off +
                    (size_t)(descriptors[i].value - payload);
                bgpls_free_scratch(&msg->alloc, descriptors, count);
                return fail(err, rc, fail_off,
                            "BGP-LS IP Reachability prefix is "
                            "malformed");
            }
        }
    }
    nlri.descriptors = count > 0 ? descriptors : NULL;
    nlri.descriptor_count = count;
    nlri.raw_descriptor_count = raw_count;
    rc = bgpkt_msg_add_mp_bgpls(msg, reach, &nlri);
    bgpls_free_scratch(&msg->alloc, descriptors, count);
    if (rc != BGPKT_OK) {
        return fail(err, rc, base_off, "out of memory");
    }
    return BGPKT_OK;
}

/* Parse the BGP-LS NLRI section of an MP_REACH_NLRI /
 * MP_UNREACH_NLRI value: a sequence of NLRI headers (type +
 * total length + payload). */
bgpkt_error bgpkt_bgpls_parse_nlri(bgpkt_msg *msg, int reach,
                                   const uint8_t *v, size_t nlri_start,
                                   size_t vlen, size_t value_off,
                                   bgpkt_decode_error *err) {
    size_t pos = nlri_start;
    while (pos < vlen) {
        uint16_t type;
        size_t total_len;
        bgpkt_error rc;
        if (vlen - pos < 4) {
            return fail(err, BGPKT_ERR_TRUNCATED, value_off + pos,
                        "BGP-LS NLRI header truncated");
        }
        type = bgpkt_rd_u16(v + pos);
        total_len = bgpkt_rd_u16(v + pos + 2);
        if (vlen - pos - 4 < total_len) {
            return fail(err, BGPKT_ERR_TRUNCATED, value_off + pos,
                        "BGP-LS NLRI type %u truncated",
                        (unsigned)type);
        }
        rc = bgpls_parse_one_nlri(msg, reach, type, v + pos + 4,
                                  total_len, value_off + pos + 4, err);
        if (rc != BGPKT_OK) {
            return rc;
        }
        pos += 4 + total_len;
    }
    return BGPKT_OK;
}

/* --- Decode: BGP-LS Attribute (type 29) --- */

/* Parse one BGP-LS Attribute value: a TLV sequence. Framing only
 * (RFC 9552 section 8.2.2); unknown TLVs are counted, never
 * dropped. */
bgpkt_error bgpkt_bgpls_parse_attr(bgpkt_msg *msg, const uint8_t *v,
                                   size_t vlen, size_t value_off,
                                   bgpkt_decode_error *err) {
    bgpkt_bgpls_tlv *tlvs = NULL;
    size_t count = 0;
    size_t cap = 0;
    size_t raw_count = 0;
    size_t pos = 0;
    bgpkt_error rc;
    while (pos < vlen) {
        uint16_t type = 0;
        const uint8_t *value = NULL;
        size_t value_len = 0;
        bgpkt_bgpls_tlv *grown;
        rc = bgpls_next_tlv(v, &pos, vlen, &type, &value, &value_len,
                            value_off, err);
        if (rc != BGPKT_OK) {
            bgpkt_free(&msg->alloc, tlvs);
            /* A truncated attribute value is an attribute length
             * error, not a TLV truncation: the attribute boundary
             * itself is intact but a TLV inside it overruns. */
            if (rc == BGPKT_ERR_TRUNCATED) {
                return fail(err, BGPKT_ERR_BAD_ATTRIBUTE,
                            value_off + pos,
                            "BGP-LS Attribute TLV %u truncated",
                            (unsigned)type);
            }
            return rc;
        }
        if (count == cap) {
            size_t next = cap == 0 ? 4 : cap * 2;
            grown = (bgpkt_bgpls_tlv *)bgpkt_realloc(
                &msg->alloc, tlvs, next * sizeof(*grown));
            if (grown == NULL) {
                bgpkt_free(&msg->alloc, tlvs);
                return fail(err, BGPKT_ERR_NOSPACE, value_off,
                            "out of memory");
            }
            tlvs = grown;
            cap = next;
        }
        tlvs[count].type = type;
        tlvs[count].value = value;
        tlvs[count].value_len = value_len;
        tlvs[count].sub_tlvs = NULL;
        tlvs[count].sub_tlv_count = 0;
        tlvs[count].raw_sub_tlv_count = 0;
        if (!bgpkt_bgpls_attr_tlv_is_known(type)) {
            raw_count++;
        }
        count++;
    }
    rc = bgpkt_msg_set_bgpls_attr(msg, tlvs, count, raw_count, v,
                                  vlen);
    bgpkt_free(&msg->alloc, tlvs);
    if (rc != BGPKT_OK) {
        return fail(err, rc, value_off, "out of memory");
    }
    return BGPKT_OK;
}

/* --- Builders --- */

/* Expected value length of a known descriptor TLV, or -1 when the
 * length is variable (256/257 containers, 265 prefix). */
static int bgpls_descriptor_len(uint16_t type) {
    switch (type) {
    case 258:
        return 8;
    case 259:
    case 260:
        return 4;
    case 261:
    case 262:
        return 16;
    case 263:
        return 2;
    case 264:
        return 1;
    default:
        return -1;
    }
}

/* Expected value length of a known node sub-TLV, or -1 when the
 * length is variable (515 IGP Router-ID: 4 or 6). */
static int bgpls_node_subtlv_len(uint16_t type) {
    switch (type) {
    case 512:
    case 513:
    case 514:
    case 516:
    case 517:
        return 4;
    default:
        return -1;
    }
}

/* Validate one node descriptor container's sub-TLVs for a builder:
 * canonical ascending order and the RFC lengths for known
 * sub-TLVs. */
static bgpkt_error bgpls_sub_tlvs_validate(
    const bgpkt_bgpls_tlv *subs, size_t count) {
    size_t i;
    for (i = 0; i < count; i++) {
        int want;
        if (i > 0 &&
            !bgpls_tlv_le(subs[i - 1].type, subs[i - 1].value_len,
                          subs[i - 1].value, subs[i].type,
                          subs[i].value_len, subs[i].value)) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        if (!bgpkt_bgpls_node_subtlv_is_known(subs[i].type)) {
            continue;
        }
        want = bgpls_node_subtlv_len(subs[i].type);
        if (want >= 0) {
            if (subs[i].value_len != (size_t)want) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        } else if (subs[i].type == 515) {
            if (subs[i].value_len != 4 && subs[i].value_len != 6) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        }
        if (subs[i].value == NULL && subs[i].value_len != 0) {
            return BGPKT_ERR_INVALID;
        }
    }
    return BGPKT_OK;
}

/* Validate one NLRI for a builder: known types carry descriptors
 * (canonical order, RFC lengths, well-formed 265 prefixes),
 * unknown types carry a raw payload. */
static bgpkt_error bgpls_nlri_validate(const bgpkt_bgpls_nlri *nlri) {
    size_t i;
    if (nlri == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (nlri->type >= 1 && nlri->type <= 4) {
        if (nlri->raw != NULL || nlri->raw_len != 0) {
            return BGPKT_ERR_INVALID;
        }
        if (nlri->descriptors == NULL && nlri->descriptor_count != 0) {
            return BGPKT_ERR_INVALID;
        }
        for (i = 0; i < nlri->descriptor_count; i++) {
            const bgpkt_bgpls_tlv *d = &nlri->descriptors[i];
            int want;
            if (i > 0 &&
                !bgpls_tlv_le(nlri->descriptors[i - 1].type,
                              nlri->descriptors[i - 1].value_len,
                              nlri->descriptors[i - 1].value, d->type,
                              d->value_len, d->value)) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
            if (d->value == NULL && d->value_len != 0) {
                return BGPKT_ERR_INVALID;
            }
            if (!bgpkt_bgpls_descriptor_is_known(d->type)) {
                continue;
            }
            want = bgpls_descriptor_len(d->type);
            if (want >= 0) {
                if (d->value_len != (size_t)want) {
                    return BGPKT_ERR_BAD_ATTRIBUTE;
                }
            } else if (d->type == 256 || d->type == 257) {
                bgpkt_error rc;
                if (d->sub_tlvs == NULL && d->sub_tlv_count != 0) {
                    return BGPKT_ERR_INVALID;
                }
                rc = bgpls_sub_tlvs_validate(d->sub_tlvs,
                                             d->sub_tlv_count);
                if (rc != BGPKT_OK) {
                    return rc;
                }
            } else if (d->type == 265) {
                uint8_t max_bits = nlri->type == 3 ? 32 : 128;
                if (bgpls_prefix_validate(d->value, d->value_len,
                                          max_bits) != BGPKT_OK) {
                    return BGPKT_ERR_BAD_PREFIX;
                }
            }
        }
        return BGPKT_OK;
    }
    if (nlri->descriptors != NULL || nlri->descriptor_count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (nlri->raw == NULL && nlri->raw_len != 0) {
        return BGPKT_ERR_INVALID;
    }
    return BGPKT_OK;
}

/* Wire length of one descriptor value: a node container (256/257)
 * is encoded from its sub-TLV list, which is authoritative for
 * builders (the caller's value is ignored); every other descriptor
 * is encoded from its value bytes. */
static size_t bgpls_descriptor_wire_len(const bgpkt_bgpls_tlv *d) {
    size_t vlen = d->value_len;
    size_t j;
    if (d->type == 256 || d->type == 257) {
        vlen = 0;
        for (j = 0; j < d->sub_tlv_count; j++) {
            vlen += 4 + d->sub_tlvs[j].value_len;
        }
    }
    return 4 + vlen;
}

/* Wire length of one NLRI (header + payload). */
static size_t bgpls_nlri_wire_len(const bgpkt_bgpls_nlri *nlri) {
    size_t len = 4;
    size_t i;
    if (nlri->type >= 1 && nlri->type <= 4) {
        len += 9;
        for (i = 0; i < nlri->descriptor_count; i++) {
            len += bgpls_descriptor_wire_len(&nlri->descriptors[i]);
        }
        return len;
    }
    return len + nlri->raw_len;
}

/* Encode one NLRI at out (already sized). Returns the bytes used. */
static size_t bgpls_nlri_put(uint8_t *out,
                             const bgpkt_bgpls_nlri *nlri) {
    size_t pos = 0;
    size_t i;
    size_t payload_len;
    bgpkt_wr_u16(out, nlri->type);
    if (nlri->type >= 1 && nlri->type <= 4) {
        payload_len = bgpls_nlri_wire_len(nlri) - 4;
        bgpkt_wr_u16(out + 2, (uint16_t)payload_len);
        pos = 4;
        out[pos++] = nlri->protocol_id;
        bgpkt_wr_u16(out + pos, (uint16_t)(nlri->identifier >> 48));
        bgpkt_wr_u16(out + pos + 2,
                     (uint16_t)((nlri->identifier >> 32) & 0xFFFFu));
        bgpkt_wr_u16(out + pos + 4,
                     (uint16_t)((nlri->identifier >> 16) & 0xFFFFu));
        bgpkt_wr_u16(out + pos + 6,
                     (uint16_t)(nlri->identifier & 0xFFFFu));
        pos += 8;
        for (i = 0; i < nlri->descriptor_count; i++) {
            const bgpkt_bgpls_tlv *d = &nlri->descriptors[i];
            size_t j;
            size_t vlen = d->value_len;
            if (d->type == 256 || d->type == 257) {
                vlen = 0;
                for (j = 0; j < d->sub_tlv_count; j++) {
                    vlen += 4 + d->sub_tlvs[j].value_len;
                }
            }
            bgpkt_wr_u16(out + pos, d->type);
            bgpkt_wr_u16(out + pos + 2, (uint16_t)vlen);
            pos += 4;
            if (d->type == 256 || d->type == 257) {
                for (j = 0; j < d->sub_tlv_count; j++) {
                    const bgpkt_bgpls_tlv *sub = &d->sub_tlvs[j];
                    bgpkt_wr_u16(out + pos, sub->type);
                    bgpkt_wr_u16(out + pos + 2,
                                 (uint16_t)sub->value_len);
                    pos += 4;
                    if (sub->value_len > 0) {
                        memcpy(out + pos, sub->value, sub->value_len);
                        pos += sub->value_len;
                    }
                }
            } else if (d->value_len > 0) {
                memcpy(out + pos, d->value, d->value_len);
                pos += d->value_len;
            }
        }
        return pos;
    }
    bgpkt_wr_u16(out + 2, (uint16_t)nlri->raw_len);
    pos = 4;
    if (nlri->raw_len > 0) {
        memcpy(out + pos, nlri->raw, nlri->raw_len);
        pos += nlri->raw_len;
    }
    return pos;
}

/* Shared MP setter core: reach selects MP_REACH (type 14) with a
 * next hop, unreach selects MP_UNREACH (type 15). */
static bgpkt_error bgpls_set_mp(bgpkt_msg *msg, int reach,
                                const uint8_t *next_hop,
                                size_t next_hop_len,
                                const bgpkt_bgpls_nlri *nlris,
                                size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    uint8_t type = reach ? 14 : 15;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (nlris == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, type)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (reach) {
        if (next_hop == NULL && next_hop_len != 0) {
            return BGPKT_ERR_INVALID;
        }
        if (next_hop_len != 4 && next_hop_len != 16 &&
            next_hop_len != 32) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        if (bgpkt_mp_next_hop_is_zero(next_hop, next_hop_len)) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
    }
    for (i = 0; i < count; i++) {
        rc = bgpls_nlri_validate(&nlris[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = reach ? 5 + next_hop_len : 3;
    for (i = 0; i < count; i++) {
        total += bgpls_nlri_wire_len(&nlris[i]);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 16388);
    value[2] = 71;
    pos = 3;
    if (reach) {
        value[3] = (uint8_t)next_hop_len;
        if (next_hop_len > 0) {
            memcpy(value + 4, next_hop, next_hop_len);
        }
        value[4 + next_hop_len] = 0;
        pos = 5 + next_hop_len;
    }
    for (i = 0; i < count; i++) {
        pos += bgpls_nlri_put(value + pos, &nlris[i]);
    }
    rc = bgpkt_mpf_store(msg, reach, type, value, total, 16388, 71,
                         next_hop, next_hop_len, MPF_ENTRIES_BGP_LS,
                         nlris, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_reach_bgpls(
    bgpkt_msg *msg, const uint8_t *next_hop, size_t next_hop_len,
    const bgpkt_bgpls_nlri *nlris, size_t count) {
    return bgpls_set_mp(msg, 1, next_hop, next_hop_len, nlris, count);
}

bgpkt_error bgpkt_update_set_mp_unreach_bgpls(
    bgpkt_msg *msg, const bgpkt_bgpls_nlri *nlris, size_t count) {
    return bgpls_set_mp(msg, 0, NULL, 0, nlris, count);
}

/* Expected value length of a known BGP-LS Attribute TLV, or -1
 * when the length is variable. 1095 (IGP Metric) is 1-3 bytes,
 * 1096/1153/1154 are counted in 4/4/8-byte units. */
static int bgpls_attr_tlv_len(uint16_t type) {
    switch (type) {
    case 1024:
    case 1094:
    case 1152:
        return 1;
    case 1093:
        return 2;
    case 1028:
    case 1030:
    case 1088:
    case 1089:
    case 1090:
    case 1092:
    case 1155:
    case 1156:
        return 4;
    case 1029:
    case 1031:
        return 16;
    case 1091:
        return 32;
    default:
        return -1;
    }
}

bgpkt_error bgpkt_update_set_bgpls_attr(
    bgpkt_msg *msg, const bgpkt_bgpls_tlv *tlvs, size_t count) {
    size_t i;
    size_t total = 0;
    size_t raw_count = 0;
    uint8_t *value;
    size_t pos = 0;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (tlvs == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 29)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        int want;
        if (tlvs[i].value == NULL && tlvs[i].value_len != 0) {
            return BGPKT_ERR_INVALID;
        }
        total += 4 + tlvs[i].value_len;
        if (!bgpkt_bgpls_attr_tlv_is_known(tlvs[i].type)) {
            raw_count++;
            continue;
        }
        want = bgpls_attr_tlv_len(tlvs[i].type);
        if (want >= 0) {
            if (tlvs[i].value_len != (size_t)want) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        } else if (tlvs[i].type == 1095) {
            if (tlvs[i].value_len < 1 || tlvs[i].value_len > 3) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        } else if (tlvs[i].type == 1096 ||
                   tlvs[i].type == 1153) {
            if (tlvs[i].value_len == 0 ||
                tlvs[i].value_len % 4 != 0) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        } else if (tlvs[i].type == 1154) {
            if (tlvs[i].value_len == 0 ||
                tlvs[i].value_len % 8 != 0) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        }
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc,
                                   total == 0 ? 1 : total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    for (i = 0; i < count; i++) {
        bgpkt_wr_u16(value + pos, tlvs[i].type);
        bgpkt_wr_u16(value + pos + 2, (uint16_t)tlvs[i].value_len);
        pos += 4;
        if (tlvs[i].value_len > 0) {
            memcpy(value + pos, tlvs[i].value, tlvs[i].value_len);
            pos += tlvs[i].value_len;
        }
    }
    /* The view's TLV values must point into the stored attribute
     * bytes: build a scratch list over the value just encoded. */
    {
        bgpkt_bgpls_tlv *scratch = NULL;
        size_t off = 0;
        if (count > 0) {
            scratch = (bgpkt_bgpls_tlv *)bgpkt_alloc(
                &msg->alloc, count * sizeof(*scratch));
            if (scratch == NULL) {
                bgpkt_free(&msg->alloc, value);
                return BGPKT_ERR_NOSPACE;
            }
            for (i = 0; i < count; i++) {
                scratch[i].type = tlvs[i].type;
                scratch[i].value = value + off + 4;
                scratch[i].value_len = tlvs[i].value_len;
                scratch[i].sub_tlvs = NULL;
                scratch[i].sub_tlv_count = 0;
                scratch[i].raw_sub_tlv_count = 0;
                off += 4 + tlvs[i].value_len;
            }
        }
        rc = bgpkt_msg_set_bgpls_attr(msg, scratch, count, raw_count,
                                      value, total);
        bgpkt_free(&msg->alloc, scratch);
        if (rc != BGPKT_OK) {
            bgpkt_free(&msg->alloc, value);
            return rc;
        }
    }
    rc = bgpkt_msg_add_attr(msg, bgpkt_attr_flags_for_len(0x80, total),
                            29, value, total);
    bgpkt_free(&msg->alloc, value);
    if (rc != BGPKT_OK) {
        bgpkt_msg_clear_bgpls_attr(msg);
        return rc;
    }
    return BGPKT_OK;
}

const bgpkt_bgpls_attr *bgpkt_msg_bgpls_attr(const bgpkt_msg *msg) {
    if (msg == NULL || !msg->has_bgpls_attr) {
        return NULL;
    }
    return &msg->bgpls_attr_view;
}
