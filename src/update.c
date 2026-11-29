/* bgpkt UPDATE accessors and builders (RFC 4271 4.3).
 *
 * The message stores every attribute verbatim (flags, type, value
 * bytes) in wire order, plus a typed view of the attributes the
 * library understands (ORIGIN, AS_PATH, NEXT_HOP, MED, LOCAL_PREF,
 * ATOMIC_AGGREGATE, AGGREGATOR). The setters write the value bytes
 * and the typed view together, so the two never disagree.
 */
#include "internal.h"

#include <string.h>

bgpkt_error bgpkt_msg_new_update(const bgpkt_allocator *alloc,
                                 bgpkt_msg **out) {
    bgpkt_msg *msg;
    if (out == NULL) {
        return BGPKT_ERR_INVALID;
    }
    *out = NULL;
    msg = bgpkt_msg_new(alloc, BGPKT_MSG_UPDATE);
    if (msg == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    *out = msg;
    return BGPKT_OK;
}

size_t bgpkt_update_withdrawn_count(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->withdrawn_count;
}

const bgpkt_prefix *bgpkt_update_withdrawn_at(const bgpkt_msg *msg,
                                              size_t i) {
    if (msg == NULL || i >= msg->withdrawn_count) {
        return NULL;
    }
    return &msg->withdrawn[i];
}

size_t bgpkt_update_nlri_count(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->nlri_count;
}

const bgpkt_prefix *bgpkt_update_nlri_at(const bgpkt_msg *msg, size_t i) {
    if (msg == NULL || i >= msg->nlri_count) {
        return NULL;
    }
    return &msg->nlri[i];
}

int bgpkt_update_origin(const bgpkt_msg *msg, uint8_t *out) {
    if (msg == NULL || !msg->has_origin) {
        return 0;
    }
    if (out != NULL) {
        *out = msg->origin;
    }
    return 1;
}

const bgpkt_as_path *bgpkt_update_as_path(const bgpkt_msg *msg) {
    if (msg == NULL || !msg->has_as_path) {
        return NULL;
    }
    return &msg->as_path_view;
}

const uint8_t *bgpkt_update_next_hop(const bgpkt_msg *msg) {
    if (msg == NULL || !msg->has_next_hop) {
        return NULL;
    }
    return msg->next_hop;
}

int bgpkt_update_med(const bgpkt_msg *msg, uint32_t *out) {
    if (msg == NULL || !msg->has_med) {
        return 0;
    }
    if (out != NULL) {
        *out = msg->med;
    }
    return 1;
}

int bgpkt_update_local_pref(const bgpkt_msg *msg, uint32_t *out) {
    if (msg == NULL || !msg->has_local_pref) {
        return 0;
    }
    if (out != NULL) {
        *out = msg->local_pref;
    }
    return 1;
}

int bgpkt_update_atomic_aggregate(const bgpkt_msg *msg) {
    return msg != NULL && msg->has_atomic ? 1 : 0;
}

int bgpkt_update_aggregator(const bgpkt_msg *msg, uint32_t *as_out,
                            uint8_t addr_out[4]) {
    if (msg == NULL || !msg->has_aggregator) {
        return 0;
    }
    if (as_out != NULL) {
        *as_out = msg->agg_as;
    }
    if (addr_out != NULL) {
        memcpy(addr_out, msg->agg_addr, 4);
    }
    return 1;
}

size_t bgpkt_update_attr_count(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->attr_count;
}

const bgpkt_attr *bgpkt_update_attr_at(const bgpkt_msg *msg, size_t i) {
    /* The stored attribute and the public view have the same layout:
     * flags, type, value pointer, length. */
    if (msg == NULL || i >= msg->attr_count) {
        return NULL;
    }
    return (const bgpkt_attr *)&msg->attrs[i];
}

const bgpkt_attr *bgpkt_update_find_attr(const bgpkt_msg *msg,
                                         uint8_t type) {
    size_t i;
    if (msg == NULL) {
        return NULL;
    }
    for (i = 0; i < msg->attr_count; i++) {
        if (msg->attrs[i].type == type) {
            return (const bgpkt_attr *)&msg->attrs[i];
        }
    }
    return NULL;
}

/* Shared builder checks. */

static int update_is_update(const bgpkt_msg *msg) {
    return msg != NULL && msg->kind == BGPKT_MSG_UPDATE;
}

static int update_has_attr(const bgpkt_msg *msg, uint8_t type) {
    size_t i;
    for (i = 0; i < msg->attr_count; i++) {
        if (msg->attrs[i].type == type) {
            return 1;
        }
    }
    return 0;
}

/* Record the message's AS size, or reject a setter that disagrees
 * with the size already recorded. as4_known is set by decode options
 * or by the first AS_PATH / AGGREGATOR setter. */
static bgpkt_error update_check_as4(bgpkt_msg *msg, int as4) {
    if (msg->as4_known && msg->as4 != (as4 != 0 ? 1 : 0)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    msg->as4 = as4 != 0 ? 1 : 0;
    msg->as4_known = 1;
    return BGPKT_OK;
}

bgpkt_error bgpkt_update_add_withdrawn(bgpkt_msg *msg,
                                       const bgpkt_prefix *prefix) {
    bgpkt_error rc;
    if (!update_is_update(msg) || prefix == NULL) {
        return BGPKT_ERR_INVALID;
    }
    rc = bgpkt_prefix_validate(prefix);
    if (rc != BGPKT_OK) {
        return rc;
    }
    return bgpkt_msg_add_prefix(msg, 1, prefix);
}

bgpkt_error bgpkt_update_add_nlri(bgpkt_msg *msg,
                                  const bgpkt_prefix *prefix) {
    bgpkt_error rc;
    if (!update_is_update(msg) || prefix == NULL) {
        return BGPKT_ERR_INVALID;
    }
    rc = bgpkt_prefix_validate(prefix);
    if (rc != BGPKT_OK) {
        return rc;
    }
    return bgpkt_msg_add_prefix(msg, 0, prefix);
}

bgpkt_error bgpkt_update_set_origin(bgpkt_msg *msg, uint8_t origin) {
    bgpkt_error rc;
    uint8_t value[1];
    if (!update_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (origin > 2) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    if (update_has_attr(msg, 1)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    value[0] = origin;
    rc = bgpkt_msg_add_attr(msg, 0x40, 1, value, sizeof(value));
    if (rc != BGPKT_OK) {
        return rc;
    }
    msg->has_origin = 1;
    msg->origin = origin;
    return BGPKT_OK;
}

bgpkt_error bgpkt_update_set_as_path(bgpkt_msg *msg,
                                     const bgpkt_as_path_segment *segments,
                                     size_t count, int as4) {
    bgpkt_error rc;
    size_t total = 0;
    size_t i;
    size_t j;
    uint8_t *value;
    size_t pos = 0;
    size_t width;
    if (!update_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (segments == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (update_has_attr(msg, 2)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        if (segments[i].type != BGPKT_AS_SET &&
            segments[i].type != BGPKT_AS_SEQUENCE) {
            return BGPKT_ERR_BAD_AS_PATH;
        }
        if (segments[i].count == 0) {
            return BGPKT_ERR_BAD_AS_PATH;
        }
        if (segments[i].count > 255) {
            /* The wire stores the count in one byte; a larger
             * segment would be truncated on encode while the
             * value bytes still carried every ASN. */
            return BGPKT_ERR_BAD_AS_PATH;
        }
        if (segments[i].asns == NULL) {
            return BGPKT_ERR_INVALID;
        }
        if (!as4) {
            for (j = 0; j < segments[i].count; j++) {
                if (segments[i].asns[j] > 0xFFFFu) {
                    return BGPKT_ERR_BAD_AS_PATH;
                }
            }
        }
        total += 2 + segments[i].count * (as4 ? 4u : 2u);
    }
    /* Record the AS size only after validation: a failed setter
     * must not change the message. Save the previous size so the
     * failure paths below can restore it. */
    int old_as4 = msg->as4;
    int old_as4_known = msg->as4_known;
    rc = update_check_as4(msg, as4);
    if (rc != BGPKT_OK) {
        return rc;
    }
    value = NULL;
    if (total > 0) {
        value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
        if (value == NULL) {
            rc = BGPKT_ERR_NOSPACE;
            goto fail_as4;
        }
    }
    width = as4 ? 4u : 2u;
    for (i = 0; i < count; i++) {
        value[pos] = segments[i].type;
        value[pos + 1] = (uint8_t)segments[i].count;
        pos += 2;
        for (j = 0; j < segments[i].count; j++) {
            if (as4) {
                bgpkt_wr_u32(value + pos, segments[i].asns[j]);
            } else {
                bgpkt_wr_u16(value + pos,
                             (uint16_t)segments[i].asns[j]);
            }
            pos += width;
        }
    }
    rc = bgpkt_msg_set_as_path_segments(msg, segments, count);
    if (rc != BGPKT_OK) {
        bgpkt_free(&msg->alloc, value);
        goto fail_as4;
    }
    rc = bgpkt_msg_add_attr(msg, bgpkt_attr_flags_for_len(0x40, total),
                            2, value, total);
    bgpkt_free(&msg->alloc, value);
    if (rc != BGPKT_OK) {
        /* Roll the segment view back: the attribute did not land. */
        bgpkt_msg_free_segments(msg);
        goto fail_as4;
    }
    return BGPKT_OK;

fail_as4:
    msg->as4 = old_as4;
    msg->as4_known = old_as4_known;
    return rc;
}

bgpkt_error bgpkt_update_set_next_hop(bgpkt_msg *msg,
                                      const uint8_t addr[4]) {
    bgpkt_error rc;
    if (!update_is_update(msg) || addr == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (addr[0] == 0 && addr[1] == 0 && addr[2] == 0 && addr[3] == 0) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    if (update_has_attr(msg, 3)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    rc = bgpkt_msg_add_attr(msg, 0x40, 3, addr, 4);
    if (rc != BGPKT_OK) {
        return rc;
    }
    msg->has_next_hop = 1;
    memcpy(msg->next_hop, addr, 4);
    return BGPKT_OK;
}

bgpkt_error bgpkt_update_set_med(bgpkt_msg *msg, uint32_t med) {
    bgpkt_error rc;
    uint8_t value[4];
    if (!update_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (update_has_attr(msg, 4)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    bgpkt_wr_u32(value, med);
    rc = bgpkt_msg_add_attr(msg, 0x80, 4, value, sizeof(value));
    if (rc != BGPKT_OK) {
        return rc;
    }
    msg->has_med = 1;
    msg->med = med;
    return BGPKT_OK;
}

bgpkt_error bgpkt_update_set_local_pref(bgpkt_msg *msg, uint32_t value) {
    bgpkt_error rc;
    uint8_t encoded[4];
    if (!update_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (update_has_attr(msg, 5)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    bgpkt_wr_u32(encoded, value);
    rc = bgpkt_msg_add_attr(msg, 0x40, 5, encoded, sizeof(encoded));
    if (rc != BGPKT_OK) {
        return rc;
    }
    msg->has_local_pref = 1;
    msg->local_pref = value;
    return BGPKT_OK;
}

bgpkt_error bgpkt_update_set_atomic_aggregate(bgpkt_msg *msg) {
    bgpkt_error rc;
    if (!update_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (update_has_attr(msg, 6)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    rc = bgpkt_msg_add_attr(msg, 0x40, 6, NULL, 0);
    if (rc != BGPKT_OK) {
        return rc;
    }
    msg->has_atomic = 1;
    return BGPKT_OK;
}

bgpkt_error bgpkt_update_set_aggregator(bgpkt_msg *msg, uint32_t as,
                                        const uint8_t addr[4], int as4) {
    bgpkt_error rc;
    uint8_t value[8];
    size_t vlen;
    if (!update_is_update(msg) || addr == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (update_has_attr(msg, 7)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (!as4 && as > 0xFFFFu) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    /* Record the AS size only after validation: a failed setter
     * must not change the message. Save the previous size so the
     * failure path below can restore it. */
    int old_as4 = msg->as4;
    int old_as4_known = msg->as4_known;
    rc = update_check_as4(msg, as4);
    if (rc != BGPKT_OK) {
        return rc;
    }
    if (as4) {
        bgpkt_wr_u32(value, as);
        memcpy(value + 4, addr, 4);
        vlen = 8;
    } else {
        bgpkt_wr_u16(value, (uint16_t)as);
        memcpy(value + 2, addr, 4);
        vlen = 6;
    }
    rc = bgpkt_msg_add_attr(msg, 0xC0, 7, value, vlen);
    if (rc != BGPKT_OK) {
        msg->as4 = old_as4;
        msg->as4_known = old_as4_known;
        return rc;
    }
    msg->has_aggregator = 1;
    msg->agg_as = as;
    memcpy(msg->agg_addr, addr, 4);
    return BGPKT_OK;
}

bgpkt_error bgpkt_update_add_attribute_raw(bgpkt_msg *msg, uint8_t flags,
                                           uint8_t type,
                                           const uint8_t *value,
                                           size_t value_len) {
    if (!update_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (value == NULL && value_len != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_attr_is_typed(type)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    if ((flags & 0x0Fu) != 0) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    if ((flags & 0x80u) == 0) {
        /* The decoder rejects an unknown attribute without the
         * Optional bit ("unknown well-known attribute"), so the
         * builder must not construct one. */
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    if (update_has_attr(msg, type)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    return bgpkt_msg_add_attr(msg, flags, type, value, value_len);
}
