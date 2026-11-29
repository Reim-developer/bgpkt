/* bgpkt MP_REACH_NLRI / MP_UNREACH_NLRI accessors and builders
 * (RFC 4760).
 *
 * The message stores every attribute verbatim (flags, type, value
 * bytes) in wire order, plus a typed view of the MP attributes. The
 * setters write the value bytes and the typed view together, so the
 * two never disagree. Like the other setters, an MP setter is
 * set-once: a second call for the same attribute fails with
 * BGPKT_ERR_DUPLICATE_ATTRIBUTE, and a failed setter leaves the
 * message unchanged.
 */
#include <string.h>

#include "internal.h"

const bgpkt_mp_reach *bgpkt_update_mp_reach(const bgpkt_msg *msg) {
    if (msg == NULL || !msg->has_mp_reach) {
        return NULL;
    }
    return &msg->mp_reach_view;
}

const bgpkt_mp_unreach *bgpkt_update_mp_unreach(const bgpkt_msg *msg) {
    if (msg == NULL || !msg->has_mp_unreach) {
        return NULL;
    }
    return &msg->mp_unreach_view;
}

/* Store one MP attribute: fill the typed view first, then the raw
 * attribute bytes. On failure the view is cleared, so a failed
 * setter leaves the message unchanged. */
static int mp_store(bgpkt_msg *msg, int reach, uint8_t type,
                            const uint8_t *value, size_t total,
                            uint16_t afi, uint8_t safi,
                            const uint8_t *nh, size_t nh_len,
                            const bgpkt_prefix *p4, size_t p4_count,
                            const bgpkt_prefix6 *p6, size_t p6_count,
                            const uint8_t *raw, size_t raw_len) {
    bgpkt_error rc;
    size_t i;
    if (raw != NULL || raw_len > 0) {
        rc = bgpkt_msg_set_mp_raw(msg, reach, afi, safi, nh, nh_len,
                                  raw, raw_len);
    } else {
        rc = bgpkt_msg_set_mp_header(msg, reach, afi, safi, nh, nh_len);
        if (rc != BGPKT_OK) {
            return rc;
        }
        for (i = 0; i < p4_count; i++) {
            rc = bgpkt_msg_add_mp_prefix(msg, reach, 0, &p4[i], NULL);
            if (rc != BGPKT_OK) {
                bgpkt_msg_clear_mp(msg, reach);
                return rc;
            }
        }
        for (i = 0; i < p6_count; i++) {
            rc = bgpkt_msg_add_mp_prefix(msg, reach, 1, NULL, &p6[i]);
            if (rc != BGPKT_OK) {
                bgpkt_msg_clear_mp(msg, reach);
                return rc;
            }
        }
    }
    if (rc != BGPKT_OK) {
        return rc;
    }
    rc = bgpkt_msg_add_attr(
        msg, bgpkt_attr_flags_for_len(0x80, total), type, value, total);
    if (rc != BGPKT_OK) {
        bgpkt_msg_clear_mp(msg, reach);
        return rc;
    }
    return BGPKT_OK;
}

/* Encode one IPv4 prefix at pos; returns the next position. */
static size_t mp_put_prefix(uint8_t *value, size_t pos,
                            const bgpkt_prefix *prefix) {
    size_t nbytes = (size_t)((prefix->len + 7) / 8);
    value[pos] = prefix->len;
    memcpy(value + pos + 1, prefix->addr, nbytes);
    return pos + 1 + nbytes;
}

/* Encode one IPv6 prefix at pos; returns the next position. */
static size_t mp_put_prefix6(uint8_t *value, size_t pos,
                             const bgpkt_prefix6 *prefix) {
    size_t nbytes = (size_t)((prefix->len + 7) / 8);
    value[pos] = prefix->len;
    memcpy(value + pos + 1, prefix->addr, nbytes);
    return pos + 1 + nbytes;
}

bgpkt_error bgpkt_update_set_mp_reach(bgpkt_msg *msg,
                                      const uint8_t *next_hop,
                                      const bgpkt_prefix *prefixes,
                                      size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (prefixes == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (bgpkt_mp_next_hop_is_zero(next_hop, 4)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = bgpkt_prefix_validate(&prefixes[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 9;
    for (i = 0; i < count; i++) {
        total += 1 + (size_t)((prefixes[i].len + 7) / 8);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 1);
    value[2] = 1;
    value[3] = 4;
    memcpy(value + 4, next_hop, 4);
    value[8] = 0;
    pos = 9;
    for (i = 0; i < count; i++) {
        pos = mp_put_prefix(value, pos, &prefixes[i]);
    }
    rc = mp_store(msg, 1, 14, value, total, 1, 1, next_hop, 4,
                  prefixes, count, NULL, 0, NULL, 0);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_reach6(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const uint8_t *link_local_next_hop, const bgpkt_prefix6 *prefixes,
    size_t count) {
    size_t i;
    size_t total;
    size_t nh_len;
    uint8_t *value;
    uint8_t nh[32];
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (prefixes == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (bgpkt_mp_next_hop_is_zero(next_hop, 16)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = bgpkt_prefix6_validate(&prefixes[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    nh_len = link_local_next_hop != NULL ? 32 : 16;
    total = 4 + nh_len + 1;
    for (i = 0; i < count; i++) {
        total += 1 + (size_t)((prefixes[i].len + 7) / 8);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    memcpy(nh, next_hop, 16);
    if (link_local_next_hop != NULL) {
        memcpy(nh + 16, link_local_next_hop, 16);
    }
    bgpkt_wr_u16(value, 2);
    value[2] = 1;
    value[3] = (uint8_t)nh_len;
    memcpy(value + 4, nh, nh_len);
    value[4 + nh_len] = 0;
    pos = 4 + nh_len + 1;
    for (i = 0; i < count; i++) {
        pos = mp_put_prefix6(value, pos, &prefixes[i]);
    }
    rc = mp_store(msg, 1, 14, value, total, 2, 1, nh, nh_len, NULL, 0,
                  prefixes, count, NULL, 0);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_reach_raw(bgpkt_msg *msg, uint16_t afi,
                                          uint8_t safi,
                                          const uint8_t *next_hop,
                                          size_t next_hop_len,
                                          const uint8_t *nlri,
                                          size_t nlri_len) {
    size_t total;
    uint8_t *value;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (next_hop == NULL && next_hop_len != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (nlri == NULL && nlri_len != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (next_hop_len > 255) {
        /* The wire NH-Len field is one octet; a longer next hop
         * cannot be represented. The stored form heap-allocates
         * past the 48-byte inline buffer. */
        return BGPKT_ERR_INVALID;
    }
    if ((afi == 1 || afi == 2) && (safi == 1 || safi == 128)) {
        return BGPKT_ERR_INVALID;
    }
    if (afi == 25 && safi == 70) {
        return BGPKT_ERR_INVALID;
    }
    if ((afi == 1 || afi == 2) && safi == 133) {
        return BGPKT_ERR_INVALID;
    }
    if (afi == 16388 && safi == 71) {
        return BGPKT_ERR_INVALID;
    }
    if ((afi == 1 || afi == 2) && safi == 4) {
        return BGPKT_ERR_INVALID;
    }
    if (afi == 1 && safi == 132) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    total = 4 + next_hop_len + 1 + nlri_len;
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, afi);
    value[2] = safi;
    value[3] = (uint8_t)next_hop_len;
    if (next_hop_len > 0) {
        memcpy(value + 4, next_hop, next_hop_len);
    }
    value[4 + next_hop_len] = 0;
    if (nlri_len > 0) {
        memcpy(value + 4 + next_hop_len + 1, nlri, nlri_len);
    }
    rc = mp_store(msg, 1, 14, value, total, afi, safi, next_hop,
                  next_hop_len, NULL, 0, NULL, 0, nlri, nlri_len);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach(bgpkt_msg *msg,
                                        const bgpkt_prefix *prefixes,
                                        size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (prefixes == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = bgpkt_prefix_validate(&prefixes[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 3;
    for (i = 0; i < count; i++) {
        total += 1 + (size_t)((prefixes[i].len + 7) / 8);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 1);
    value[2] = 1;
    pos = 3;
    for (i = 0; i < count; i++) {
        pos = mp_put_prefix(value, pos, &prefixes[i]);
    }
    rc = mp_store(msg, 0, 15, value, total, 1, 1, NULL, 0, prefixes,
                  count, NULL, 0, NULL, 0);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach6(bgpkt_msg *msg,
                                         const bgpkt_prefix6 *prefixes,
                                         size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (prefixes == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = bgpkt_prefix6_validate(&prefixes[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 3;
    for (i = 0; i < count; i++) {
        total += 1 + (size_t)((prefixes[i].len + 7) / 8);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 2);
    value[2] = 1;
    pos = 3;
    for (i = 0; i < count; i++) {
        pos = mp_put_prefix6(value, pos, &prefixes[i]);
    }
    rc = mp_store(msg, 0, 15, value, total, 2, 1, NULL, 0, NULL, 0,
                  prefixes, count, NULL, 0);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach_raw(bgpkt_msg *msg, uint16_t afi,
                                            uint8_t safi,
                                            const uint8_t *nlri,
                                            size_t nlri_len) {
    size_t total;
    uint8_t *value;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (nlri == NULL && nlri_len != 0) {
        return BGPKT_ERR_INVALID;
    }
    if ((afi == 1 || afi == 2) && (safi == 1 || safi == 128)) {
        return BGPKT_ERR_INVALID;
    }
    if (afi == 25 && safi == 70) {
        return BGPKT_ERR_INVALID;
    }
    if ((afi == 1 || afi == 2) && safi == 133) {
        return BGPKT_ERR_INVALID;
    }
    if (afi == 16388 && safi == 71) {
        return BGPKT_ERR_INVALID;
    }
    if ((afi == 1 || afi == 2) && safi == 4) {
        return BGPKT_ERR_INVALID;
    }
    if (afi == 1 && safi == 132) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    total = 3 + nlri_len;
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, afi);
    value[2] = safi;
    if (nlri_len > 0) {
        memcpy(value + 3, nlri, nlri_len);
    }
    rc = mp_store(msg, 0, 15, value, total, afi, safi, NULL, 0, NULL,
                  0, NULL, 0, nlri, nlri_len);
    bgpkt_free(&msg->alloc, value);
    return rc;
}
