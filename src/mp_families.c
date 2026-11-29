/* bgpkt MP_REACH_NLRI / MP_UNREACH_NLRI builders for the v0.3.0
 * families: VPN (RFC 4364 / RFC 8277), EVPN (RFC 7432 / RFC 9136 /
 * RFC 9251), FlowSpec (RFC 8955 / RFC 8956).
 *
 * Same contract as the unicast setters in mp.c: the message stores
 * every attribute verbatim plus a typed view, written together so
 * the two never disagree. A setter is set-once: a second call for
 * the same attribute fails with BGPKT_ERR_DUPLICATE_ATTRIBUTE, and
 * a failed setter leaves the message unchanged.
 */
#include <string.h>

#include "internal.h"

/* Store one MP attribute for the v0.3.0 families: fill the typed
 * view first, then the raw attribute bytes. On failure the view is
 * cleared, so a failed setter leaves the message unchanged. The
 * caller has already validated and encoded the value bytes. */
bgpkt_error bgpkt_mpf_store(bgpkt_msg *msg, int reach, uint8_t type,
                            const uint8_t *value, size_t total,
                            uint16_t afi, uint8_t safi,
                            const uint8_t *nh, size_t nh_len,
                            int entries_kind, const void *entries,
                            size_t count) {
    bgpkt_error rc;
    size_t i;
    rc = bgpkt_msg_set_mp_header(msg, reach, afi, safi, nh, nh_len);
    if (rc != BGPKT_OK) {
        return rc;
    }
    for (i = 0; i < count; i++) {
        switch (entries_kind) {
        case MPF_ENTRIES_VPN4:
            rc = bgpkt_msg_add_mp_vpn(
                msg, reach, 0,
                &((const bgpkt_vpn4_nlri *)entries)[i], NULL);
            break;
        case MPF_ENTRIES_VPN6:
            rc = bgpkt_msg_add_mp_vpn(
                msg, reach, 1, NULL,
                &((const bgpkt_vpn6_nlri *)entries)[i]);
            break;
        case MPF_ENTRIES_EVPN:
            rc = bgpkt_msg_add_mp_evpn(
                msg, reach,
                &((const bgpkt_evpn_route *)entries)[i]);
            break;
        case MPF_ENTRIES_FLOWSPEC:
            rc = bgpkt_msg_add_mp_flowspec(
                msg, reach,
                &((const bgpkt_flowspec_rule *)entries)[i]);
            break;
        case MPF_ENTRIES_BGP_LS:
            rc = bgpkt_msg_add_mp_bgpls(
                msg, reach,
                &((const bgpkt_bgpls_nlri *)entries)[i]);
            break;
        case MPF_ENTRIES_LABELED4:
            rc = bgpkt_msg_add_mp_labeled(
                msg, reach, 0,
                &((const bgpkt_labeled4_nlri *)entries)[i], NULL);
            break;
        case MPF_ENTRIES_LABELED6:
            rc = bgpkt_msg_add_mp_labeled(
                msg, reach, 1, NULL,
                &((const bgpkt_labeled6_nlri *)entries)[i]);
            break;
        case MPF_ENTRIES_RTC:
            rc = bgpkt_msg_add_mp_rtc(
                msg, reach,
                &((const bgpkt_rtc_nlri *)entries)[i]);
            break;
        }
        if (rc != BGPKT_OK) {
            bgpkt_msg_clear_mp(msg, reach);
            return rc;
        }
    }
    rc = bgpkt_msg_add_attr(msg, bgpkt_attr_flags_for_len(0x80, total),
                            type, value, total);
    if (rc != BGPKT_OK) {
        bgpkt_msg_clear_mp(msg, reach);
        return rc;
    }
    return BGPKT_OK;
}

/* --- VPN (AFI 1/2, SAFI 128, RFC 4364 / RFC 8277) --- */

/* Encode one 3-byte MPLS label entry: label[20] | TC[3] | S[1].
 * Shared by the VPN label stack and the EVPN single labels. */
static void mpls_label_to_wire(const bgpkt_mpls_label *label,
                               uint8_t *out) {
    uint32_t raw = ((label->label & 0xFFFFFu) << 4) |
                   ((uint32_t)(label->traffic_class & 0x7u) << 1) |
                   (label->bottom_of_stack ? 1u : 0u);
    out[0] = (uint8_t)((raw >> 16) & 0xFFu);
    out[1] = (uint8_t)((raw >> 8) & 0xFFu);
    out[2] = (uint8_t)(raw & 0xFFu);
}

/* Validate a label stack for an announce NLRI: non-empty, in-range
 * entries, bottom-of-stack set exactly on the last entry. Mirrors
 * the oracle's validate_label_stack. */
static bgpkt_error vpn_label_stack_validate(const bgpkt_mpls_label *labels,
                                            size_t count) {
    size_t i;
    if (count == 0) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        if (labels[i].label > 0xFFFFFu ||
            labels[i].traffic_class > 7) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        if (labels[i].bottom_of_stack && i + 1 != count) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
    }
    if (!labels[count - 1].bottom_of_stack) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    return BGPKT_OK;
}

/* Validate one VPN NLRI entry for a builder. When for_reach is set
 * the label stack is validated and the total length must fit in the
 * one-octet NLRI length field (24 * labels + 64 + prefix_len <=
 * 255); for a withdraw the labels are ignored (the wire carries the
 * 0x800000 compatibility field) and only the prefix is validated. */
static bgpkt_error vpn_entry_validate(const bgpkt_vpn4_nlri *v4,
                                      const bgpkt_vpn6_nlri *v6, int is_v6,
                                      int for_reach) {
    size_t label_count;
    uint8_t prefix_len;
    bgpkt_error rc;
    if (is_v6) {
        label_count = v6->label_count;
        prefix_len = v6->prefix.len;
        if (v6->labels == NULL && label_count != 0) {
            return BGPKT_ERR_INVALID;
        }
        rc = bgpkt_prefix6_validate(&v6->prefix);
    } else {
        label_count = v4->label_count;
        prefix_len = v4->prefix.len;
        if (v4->labels == NULL && label_count != 0) {
            return BGPKT_ERR_INVALID;
        }
        rc = bgpkt_prefix_validate(&v4->prefix);
    }
    if (rc != BGPKT_OK) {
        return rc;
    }
    if (!for_reach) {
        return BGPKT_OK;
    }
    rc = vpn_label_stack_validate(is_v6 ? v6->labels : v4->labels,
                                  label_count);
    if (rc != BGPKT_OK) {
        return rc;
    }
    if (label_count * 24 + 64 + prefix_len > 255) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    return BGPKT_OK;
}

/* Wire length of one VPN NLRI entry, including its length byte. */
static size_t vpn_entry_wire_len(size_t label_count, uint8_t prefix_len,
                                 int withdraw) {
    size_t labels = withdraw ? 1 : label_count;
    return 1 + labels * 3 + 8 + (size_t)((prefix_len + 7) / 8);
}

/* Encode one VPN NLRI entry at pos; returns the next position. */
static size_t vpn_put_entry(uint8_t *value, size_t pos,
                            const bgpkt_vpn4_nlri *v4,
                            const bgpkt_vpn6_nlri *v6, int is_v6,
                            int withdraw) {
    size_t label_count;
    uint8_t prefix_len;
    const uint8_t *prefix_addr;
    const bgpkt_rd *rd;
    size_t i;
    size_t nbytes;
    if (is_v6) {
        label_count = v6->label_count;
        prefix_len = v6->prefix.len;
        prefix_addr = v6->prefix.addr;
        rd = &v6->rd;
    } else {
        label_count = v4->label_count;
        prefix_len = v4->prefix.len;
        prefix_addr = v4->prefix.addr;
        rd = &v4->rd;
    }
    if (withdraw) {
        value[pos] = (uint8_t)(24 + 64 + prefix_len);
        value[pos + 1] = 0x80;
        value[pos + 2] = 0;
        value[pos + 3] = 0;
        pos += 4;
    } else {
        value[pos] =
            (uint8_t)(label_count * 24 + 64 + prefix_len);
        pos++;
        for (i = 0; i < label_count; i++) {
            mpls_label_to_wire(
                is_v6 ? &v6->labels[i] : &v4->labels[i], value + pos);
            pos += 3;
        }
    }
    bgpkt_wr_u16(value + pos, rd->type);
    memcpy(value + pos + 2, rd->value, 6);
    pos += 8;
    nbytes = (size_t)((prefix_len + 7) / 8);
    memcpy(value + pos, prefix_addr, nbytes);
    return pos + nbytes;
}

bgpkt_error bgpkt_update_set_mp_reach_vpn4(bgpkt_msg *msg,
                                           const uint8_t *next_hop,
                                           const bgpkt_vpn4_nlri *entries,
                                           size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    uint8_t nh[12];
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (bgpkt_mp_next_hop_is_zero(next_hop, 4)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = vpn_entry_validate(&entries[i], NULL, 0, 1);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 4 + 12 + 1;
    for (i = 0; i < count; i++) {
        total += vpn_entry_wire_len(entries[i].label_count,
                                    entries[i].prefix.len, 0);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    memset(nh, 0, sizeof(nh));
    memcpy(nh + 8, next_hop, 4);
    bgpkt_wr_u16(value, 1);
    value[2] = 128;
    value[3] = 12;
    memcpy(value + 4, nh, 12);
    value[16] = 0;
    pos = 17;
    for (i = 0; i < count; i++) {
        pos = vpn_put_entry(value, pos, &entries[i], NULL, 0, 0);
    }
    rc = bgpkt_mpf_store(msg, 1, 14, value, total, 1, 128, nh, 12,
                   MPF_ENTRIES_VPN4, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_reach_vpn6(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const uint8_t *link_local_next_hop,
    const bgpkt_vpn6_nlri *entries, size_t count) {
    size_t i;
    size_t total;
    size_t nh_len;
    uint8_t *value;
    uint8_t nh[48];
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (bgpkt_mp_next_hop_is_zero(next_hop, 16)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = vpn_entry_validate(NULL, &entries[i], 1, 1);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    nh_len = link_local_next_hop != NULL ? 48 : 24;
    total = 4 + nh_len + 1;
    for (i = 0; i < count; i++) {
        total += vpn_entry_wire_len(entries[i].label_count,
                                    entries[i].prefix.len, 0);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    memset(nh, 0, sizeof(nh));
    memcpy(nh + 8, next_hop, 16);
    if (link_local_next_hop != NULL) {
        memcpy(nh + 32, link_local_next_hop, 16);
    }
    bgpkt_wr_u16(value, 2);
    value[2] = 128;
    value[3] = (uint8_t)nh_len;
    memcpy(value + 4, nh, nh_len);
    value[4 + nh_len] = 0;
    pos = 4 + nh_len + 1;
    for (i = 0; i < count; i++) {
        pos = vpn_put_entry(value, pos, NULL, &entries[i], 1, 0);
    }
    rc = bgpkt_mpf_store(msg, 1, 14, value, total, 2, 128, nh, nh_len,
                   MPF_ENTRIES_VPN6, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach_vpn4(bgpkt_msg *msg,
                                             const bgpkt_vpn4_nlri *entries,
                                             size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = vpn_entry_validate(&entries[i], NULL, 0, 0);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 3;
    for (i = 0; i < count; i++) {
        total += vpn_entry_wire_len(entries[i].label_count,
                                    entries[i].prefix.len, 1);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 1);
    value[2] = 128;
    pos = 3;
    for (i = 0; i < count; i++) {
        pos = vpn_put_entry(value, pos, &entries[i], NULL, 0, 1);
    }
    rc = bgpkt_mpf_store(msg, 0, 15, value, total, 1, 128, NULL, 0,
                   MPF_ENTRIES_VPN4, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach_vpn6(bgpkt_msg *msg,
                                             const bgpkt_vpn6_nlri *entries,
                                             size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = vpn_entry_validate(NULL, &entries[i], 1, 0);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 3;
    for (i = 0; i < count; i++) {
        total += vpn_entry_wire_len(entries[i].label_count,
                                    entries[i].prefix.len, 1);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 2);
    value[2] = 128;
    pos = 3;
    for (i = 0; i < count; i++) {
        pos = vpn_put_entry(value, pos, NULL, &entries[i], 1, 1);
    }
    rc = bgpkt_mpf_store(msg, 0, 15, value, total, 2, 128, NULL, 0,
                   MPF_ENTRIES_VPN6, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

/* --- Labeled unicast (AFI 1/2, SAFI 4, RFC 8277) --- */

/* Validate one labeled-unicast NLRI entry for a builder. When
 * for_reach is set the label stack is validated and the total length
 * must fit in the one-octet NLRI length field (24 * labels +
 * prefix_len <= 255); for a withdraw the labels are ignored (the
 * wire carries the 0x800000 compatibility field) and only the prefix
 * is validated. */
static bgpkt_error labeled_entry_validate(
    const bgpkt_labeled4_nlri *e4, const bgpkt_labeled6_nlri *e6,
    int is_v6, int for_reach) {
    size_t label_count;
    uint8_t prefix_len;
    bgpkt_error rc;
    if (is_v6) {
        label_count = e6->label_count;
        prefix_len = e6->prefix.len;
        if (e6->labels == NULL && label_count != 0) {
            return BGPKT_ERR_INVALID;
        }
        rc = bgpkt_prefix6_validate(&e6->prefix);
    } else {
        label_count = e4->label_count;
        prefix_len = e4->prefix.len;
        if (e4->labels == NULL && label_count != 0) {
            return BGPKT_ERR_INVALID;
        }
        rc = bgpkt_prefix_validate(&e4->prefix);
    }
    if (rc != BGPKT_OK) {
        return rc;
    }
    if (!for_reach) {
        return BGPKT_OK;
    }
    rc = vpn_label_stack_validate(is_v6 ? e6->labels : e4->labels,
                                  label_count);
    if (rc != BGPKT_OK) {
        return rc;
    }
    if (label_count * 24 + prefix_len > 255) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    return BGPKT_OK;
}

/* Wire length of one labeled NLRI entry, including its length byte. */
static size_t labeled_entry_wire_len(size_t label_count,
                                     uint8_t prefix_len, int withdraw) {
    size_t labels = withdraw ? 1 : label_count;
    return 1 + labels * 3 + (size_t)((prefix_len + 7) / 8);
}

/* Encode one labeled NLRI entry at pos; returns the next position. */
static size_t labeled_put_entry(uint8_t *value, size_t pos,
                                const bgpkt_labeled4_nlri *e4,
                                const bgpkt_labeled6_nlri *e6, int is_v6,
                                int withdraw) {
    size_t label_count;
    uint8_t prefix_len;
    const uint8_t *prefix_addr;
    size_t i;
    size_t nbytes;
    if (is_v6) {
        label_count = e6->label_count;
        prefix_len = e6->prefix.len;
        prefix_addr = e6->prefix.addr;
    } else {
        label_count = e4->label_count;
        prefix_len = e4->prefix.len;
        prefix_addr = e4->prefix.addr;
    }
    if (withdraw) {
        value[pos] = (uint8_t)(24 + prefix_len);
        value[pos + 1] = 0x80;
        value[pos + 2] = 0;
        value[pos + 3] = 0;
        pos += 4;
    } else {
        value[pos] = (uint8_t)(label_count * 24 + prefix_len);
        pos++;
        for (i = 0; i < label_count; i++) {
            mpls_label_to_wire(
                is_v6 ? &e6->labels[i] : &e4->labels[i], value + pos);
            pos += 3;
        }
    }
    nbytes = (size_t)((prefix_len + 7) / 8);
    memcpy(value + pos, prefix_addr, nbytes);
    return pos + nbytes;
}

bgpkt_error bgpkt_update_set_mp_reach_labeled4(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const bgpkt_labeled4_nlri *entries, size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (bgpkt_mp_next_hop_is_zero(next_hop, 4)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = labeled_entry_validate(&entries[i], NULL, 0, 1);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 4 + 4 + 1;
    for (i = 0; i < count; i++) {
        total += labeled_entry_wire_len(entries[i].label_count,
                                        entries[i].prefix.len, 0);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 1);
    value[2] = 4;
    value[3] = 4;
    memcpy(value + 4, next_hop, 4);
    value[8] = 0;
    pos = 9;
    for (i = 0; i < count; i++) {
        pos = labeled_put_entry(value, pos, &entries[i], NULL, 0, 0);
    }
    rc = bgpkt_mpf_store(msg, 1, 14, value, total, 1, 4, next_hop, 4,
                   MPF_ENTRIES_LABELED4, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_reach_labeled6(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const uint8_t *link_local_next_hop,
    const bgpkt_labeled6_nlri *entries, size_t count) {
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
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (bgpkt_mp_next_hop_is_zero(next_hop, 16)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = labeled_entry_validate(NULL, &entries[i], 1, 1);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    nh_len = link_local_next_hop != NULL ? 32 : 16;
    total = 4 + nh_len + 1;
    for (i = 0; i < count; i++) {
        total += labeled_entry_wire_len(entries[i].label_count,
                                        entries[i].prefix.len, 0);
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
    value[2] = 4;
    value[3] = (uint8_t)nh_len;
    memcpy(value + 4, nh, nh_len);
    value[4 + nh_len] = 0;
    pos = 4 + nh_len + 1;
    for (i = 0; i < count; i++) {
        pos = labeled_put_entry(value, pos, NULL, &entries[i], 1, 0);
    }
    rc = bgpkt_mpf_store(msg, 1, 14, value, total, 2, 4, nh, nh_len,
                   MPF_ENTRIES_LABELED6, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach_labeled4(
    bgpkt_msg *msg, const bgpkt_labeled4_nlri *entries, size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = labeled_entry_validate(&entries[i], NULL, 0, 0);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 3;
    for (i = 0; i < count; i++) {
        total += labeled_entry_wire_len(entries[i].label_count,
                                        entries[i].prefix.len, 1);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 1);
    value[2] = 4;
    pos = 3;
    for (i = 0; i < count; i++) {
        pos = labeled_put_entry(value, pos, &entries[i], NULL, 0, 1);
    }
    rc = bgpkt_mpf_store(msg, 0, 15, value, total, 1, 4, NULL, 0,
                   MPF_ENTRIES_LABELED4, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach_labeled6(
    bgpkt_msg *msg, const bgpkt_labeled6_nlri *entries, size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = labeled_entry_validate(NULL, &entries[i], 1, 0);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 3;
    for (i = 0; i < count; i++) {
        total += labeled_entry_wire_len(entries[i].label_count,
                                        entries[i].prefix.len, 1);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 2);
    value[2] = 4;
    pos = 3;
    for (i = 0; i < count; i++) {
        pos = labeled_put_entry(value, pos, NULL, &entries[i], 1, 1);
    }
    rc = bgpkt_mpf_store(msg, 0, 15, value, total, 2, 4, NULL, 0,
                   MPF_ENTRIES_LABELED6, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

/* --- EVPN (AFI 25, SAFI 70, RFC 7432 / RFC 9136 / RFC 9251) --- */

/* Validate one MPLS label value for encoding: label and traffic
 * class in range. The bottom-of-stack bit is carried verbatim for
 * EVPN single labels (no stack shape to check). */
static bgpkt_error evpn_label_validate(const bgpkt_mpls_label *label) {
    if (label->label > 0xFFFFFu || label->traffic_class > 7) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    return BGPKT_OK;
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

/* Validate one EVPN route for a builder: the route type is known
 * and every per-type field is in range. Announcement flag profiles
 * (RFC 9251 section 9.7) are not validated. */
static bgpkt_error evpn_route_validate(const bgpkt_evpn_route *route) {
    bgpkt_error rc;
    switch (route->type) {
    case 1:
        if (evpn_esi_is_zero(route->u.ead.esi)) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        return evpn_label_validate(&route->u.ead.label);
    case 2:
        if (route->u.mac_ip.ip_len != 0 &&
            route->u.mac_ip.ip_len != 4 &&
            route->u.mac_ip.ip_len != 16) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        rc = evpn_label_validate(&route->u.mac_ip.label1);
        if (rc != BGPKT_OK) {
            return rc;
        }
        if (route->u.mac_ip.label2_present) {
            return evpn_label_validate(&route->u.mac_ip.label2);
        }
        return BGPKT_OK;
    case 3:
        if (route->u.imet.originator_ip_len != 4 &&
            route->u.imet.originator_ip_len != 16) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        return BGPKT_OK;
    case 4:
        if (evpn_esi_is_zero(route->u.es.esi)) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        if (route->u.es.originator_ip_len != 4 &&
            route->u.es.originator_ip_len != 16) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        return BGPKT_OK;
    case 5: {
        const bgpkt_evpn_ip_prefix *r = &route->u.ip_prefix;
        if (r->prefix_is_v6) {
            bgpkt_prefix6 prefix6;
            if (r->gateway_len != 16) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
            memcpy(prefix6.addr, r->prefix_addr, 16);
            prefix6.len = r->prefix_len;
            rc = bgpkt_prefix6_validate(&prefix6);
        } else {
            bgpkt_prefix prefix;
            if (r->gateway_len != 4) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
            memcpy(prefix.addr, r->prefix_addr, 4);
            prefix.len = r->prefix_len;
            rc = bgpkt_prefix_validate(&prefix);
        }
        if (rc != BGPKT_OK) {
            return rc;
        }
        return evpn_label_validate(&r->label);
    }
    case 6: {
        const bgpkt_evpn_smet *r = &route->u.smet;
        if ((r->source_ip_len != 0 && r->source_ip_len != 4 &&
             r->source_ip_len != 16) ||
            (r->group_ip_len != 0 && r->group_ip_len != 4 &&
             r->group_ip_len != 16) ||
            (r->originator_ip_len != 4 &&
             r->originator_ip_len != 16)) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        if (r->source_ip_len != 0 && r->group_ip_len == 0) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        if (r->source_ip_len != 0 && r->group_ip_len != 0 &&
            r->source_ip_len != r->group_ip_len) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        return BGPKT_OK;
    }
    default:
        return BGPKT_ERR_INVALID;
    }
}

/* Wire length of one EVPN route, including its type and length
 * bytes. */
static size_t evpn_route_wire_len(const bgpkt_evpn_route *route) {
    switch (route->type) {
    case 1:
        return 2 + 25;
    case 2:
        return 2 + 33 + route->u.mac_ip.ip_len +
               (route->u.mac_ip.label2_present ? 3 : 0);
    case 3:
        return 2 + 13 + route->u.imet.originator_ip_len;
    case 4:
        return 2 + 19 + route->u.es.originator_ip_len;
    case 5:
        return 2 + (route->u.ip_prefix.prefix_is_v6 ? 58 : 34);
    case 6:
        return 2 + 16 + route->u.smet.source_ip_len +
               route->u.smet.group_ip_len +
               route->u.smet.originator_ip_len;
    default:
        return 0;
    }
}

/* Encode one EVPN route at pos; returns the next position. */
static size_t evpn_put_route(uint8_t *value, size_t pos,
                             const bgpkt_evpn_route *route) {
    size_t start = pos;
    size_t payload_start;
    value[pos] = route->type;
    pos += 2; /* length byte filled in at the end */
    payload_start = pos;
    switch (route->type) {
    case 1: {
        const bgpkt_evpn_ead *r = &route->u.ead;
        bgpkt_wr_u16(value + pos, r->rd.type);
        memcpy(value + pos + 2, r->rd.value, 6);
        memcpy(value + pos + 8, r->esi, 10);
        bgpkt_wr_u32(value + pos + 18, r->ethernet_tag);
        mpls_label_to_wire(&r->label, value + pos + 22);
        pos += 25;
        break;
    }
    case 2: {
        const bgpkt_evpn_mac_ip *r = &route->u.mac_ip;
        bgpkt_wr_u16(value + pos, r->rd.type);
        memcpy(value + pos + 2, r->rd.value, 6);
        memcpy(value + pos + 8, r->esi, 10);
        bgpkt_wr_u32(value + pos + 18, r->ethernet_tag);
        value[pos + 22] = 48;
        memcpy(value + pos + 23, r->mac, 6);
        value[pos + 29] = (uint8_t)(r->ip_len * 8);
        if (r->ip_len > 0) {
            memcpy(value + pos + 30, r->ip, r->ip_len);
        }
        mpls_label_to_wire(&r->label1, value + pos + 30 + r->ip_len);
        pos += 33 + r->ip_len;
        if (r->label2_present) {
            mpls_label_to_wire(&r->label2, value + pos);
            pos += 3;
        }
        break;
    }
    case 3: {
        const bgpkt_evpn_imet *r = &route->u.imet;
        bgpkt_wr_u16(value + pos, r->rd.type);
        memcpy(value + pos + 2, r->rd.value, 6);
        bgpkt_wr_u32(value + pos + 8, r->ethernet_tag);
        value[pos + 12] = (uint8_t)(r->originator_ip_len * 8);
        memcpy(value + pos + 13, r->originator_ip,
               r->originator_ip_len);
        pos += 13 + r->originator_ip_len;
        break;
    }
    case 4: {
        const bgpkt_evpn_es *r = &route->u.es;
        bgpkt_wr_u16(value + pos, r->rd.type);
        memcpy(value + pos + 2, r->rd.value, 6);
        memcpy(value + pos + 8, r->esi, 10);
        value[pos + 18] = (uint8_t)(r->originator_ip_len * 8);
        memcpy(value + pos + 19, r->originator_ip,
               r->originator_ip_len);
        pos += 19 + r->originator_ip_len;
        break;
    }
    case 5: {
        const bgpkt_evpn_ip_prefix *r = &route->u.ip_prefix;
        size_t addr_len = r->prefix_is_v6 ? 16 : 4;
        bgpkt_wr_u16(value + pos, r->rd.type);
        memcpy(value + pos + 2, r->rd.value, 6);
        memcpy(value + pos + 8, r->esi, 10);
        bgpkt_wr_u32(value + pos + 18, r->ethernet_tag);
        value[pos + 22] = r->prefix_len;
        memcpy(value + pos + 23, r->prefix_addr, addr_len);
        memcpy(value + pos + 23 + addr_len, r->gateway, addr_len);
        mpls_label_to_wire(&r->label,
                           value + pos + 23 + addr_len + addr_len);
        pos += 23 + addr_len + addr_len + 3;
        break;
    }
    case 6: {
        const bgpkt_evpn_smet *r = &route->u.smet;
        size_t p = pos;
        bgpkt_wr_u16(value + p, r->rd.type);
        memcpy(value + p + 2, r->rd.value, 6);
        bgpkt_wr_u32(value + p + 8, r->ethernet_tag);
        p += 12;
        value[p] = (uint8_t)(r->source_ip_len * 8);
        p++;
        if (r->source_ip_len > 0) {
            memcpy(value + p, r->source_ip, r->source_ip_len);
            p += r->source_ip_len;
        }
        value[p] = (uint8_t)(r->group_ip_len * 8);
        p++;
        if (r->group_ip_len > 0) {
            memcpy(value + p, r->group_ip, r->group_ip_len);
            p += r->group_ip_len;
        }
        value[p] = (uint8_t)(r->originator_ip_len * 8);
        p++;
        memcpy(value + p, r->originator_ip, r->originator_ip_len);
        p += r->originator_ip_len;
        value[p] = r->flags;
        p++;
        pos = p;
        break;
    }
    default:
        break;
    }
    value[start + 1] = (uint8_t)(pos - payload_start);
    return pos;
}

bgpkt_error bgpkt_update_set_mp_reach_evpn(bgpkt_msg *msg,
                                           const uint8_t *next_hop,
                                           size_t next_hop_len,
                                           const bgpkt_evpn_route *routes,
                                           size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (next_hop_len != 4 && next_hop_len != 16) {
        return BGPKT_ERR_INVALID;
    }
    if (routes == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (bgpkt_mp_next_hop_is_zero(next_hop, next_hop_len)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = evpn_route_validate(&routes[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 4 + next_hop_len + 1;
    for (i = 0; i < count; i++) {
        total += evpn_route_wire_len(&routes[i]);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 25);
    value[2] = 70;
    value[3] = (uint8_t)next_hop_len;
    memcpy(value + 4, next_hop, next_hop_len);
    value[4 + next_hop_len] = 0;
    pos = 4 + next_hop_len + 1;
    for (i = 0; i < count; i++) {
        pos = evpn_put_route(value, pos, &routes[i]);
    }
    rc = bgpkt_mpf_store(msg, 1, 14, value, total, 25, 70, next_hop,
                   next_hop_len, MPF_ENTRIES_EVPN, routes, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach_evpn(bgpkt_msg *msg,
                                             const bgpkt_evpn_route *routes,
                                             size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (routes == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = evpn_route_validate(&routes[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 3;
    for (i = 0; i < count; i++) {
        total += evpn_route_wire_len(&routes[i]);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 25);
    value[2] = 70;
    pos = 3;
    for (i = 0; i < count; i++) {
        pos = evpn_put_route(value, pos, &routes[i]);
    }
    rc = bgpkt_mpf_store(msg, 0, 15, value, total, 25, 70, NULL, 0,
                   MPF_ENTRIES_EVPN, routes, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

/* --- FlowSpec (AFI 1, SAFI 133, RFC 8955) --- */

/* The FlowSpec rule length field is 12 bits (1-byte form below
 * 0xF0, else 2-byte 0xF000 | length). */
#define BGPKT_FLOWSPEC_MAX_RULE_LEN 4095

static int flowspec_is_numeric_type(uint8_t type) {
    return (type >= 3 && type <= 8) || type == 10 || type == 11 ||
           type == 13;
}

static int flowspec_is_bitmask_type(uint8_t type) {
    return type == 9 || type == 12;
}

/* Minimum value-length code for a numeric value: 0 -> 1 byte,
 * 1 -> 2, 2 -> 4, 3 -> 8. */
static uint8_t flowspec_numeric_len_code(uint64_t value) {
    if (value <= 0xFF) {
        return 0;
    }
    if (value <= 0xFFFF) {
        return 1;
    }
    if (value <= 0xFFFFFFFFu) {
        return 2;
    }
    return 3;
}

/* Validate one FlowSpec component for a builder: the type is known,
 * a prefix is IPv4 (or IPv6, RFC 8956) with a valid length and no
 * trailing bits, and an op list is non-empty. */
static bgpkt_error flowspec_component_validate(
    const bgpkt_flowspec_component *c) {
    if (c->type == 1 || c->type == 2) {
        if (c->prefix_is_v6) {
            bgpkt_prefix6 prefix6;
            memset(&prefix6, 0, sizeof(prefix6));
            memcpy(prefix6.addr, c->prefix_addr, 16);
            prefix6.len = c->prefix_len;
            return bgpkt_prefix6_validate(&prefix6);
        }
        {
            bgpkt_prefix prefix;
            memset(&prefix, 0, sizeof(prefix));
            memcpy(prefix.addr, c->prefix_addr, 4);
            prefix.len = c->prefix_len;
            return bgpkt_prefix_validate(&prefix);
        }
    }
    if (flowspec_is_numeric_type(c->type)) {
        if (c->numeric_count == 0 || c->numeric == NULL) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        return BGPKT_OK;
    }
    if (flowspec_is_bitmask_type(c->type)) {
        if (c->bitmask_count == 0 || c->bitmask == NULL) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        return BGPKT_OK;
    }
    return BGPKT_ERR_INVALID;
}

/* Wire length of one numeric term (op byte + value). */
static size_t flowspec_numeric_wire_len(
    const bgpkt_flowspec_numeric *term) {
    return 1 +
           ((size_t)1 << flowspec_numeric_len_code(term->value));
}

/* Wire length of one bitmask term (op byte + 1 or 2 value bytes). */
static size_t flowspec_bitmask_wire_len(
    const bgpkt_flowspec_bitmask *term) {
    return 1 + (term->value > 0xFF ? 2 : 1);
}

/* Wire length of one component, excluding no length prefix:
 * type byte + payload. A prefix is a length byte + address bytes
 * (IPv4), or length + offset + address bytes (IPv6, RFC 8956). */
static size_t flowspec_component_wire_len(
    const bgpkt_flowspec_component *c) {
    size_t len = 1;
    size_t i;
    if (c->type == 1 || c->type == 2) {
        if (c->prefix_is_v6) {
            return 1 + 1 + 1 + (c->prefix_len + 7) / 8;
        }
        return 1 + 1 + (c->prefix_len + 7) / 8;
    }
    for (i = 0; i < c->numeric_count; i++) {
        len += flowspec_numeric_wire_len(&c->numeric[i]);
    }
    for (i = 0; i < c->bitmask_count; i++) {
        len += flowspec_bitmask_wire_len(&c->bitmask[i]);
    }
    return len;
}

/* Wire length of one rule's payload (components only, no length
 * prefix). */
static size_t flowspec_rule_wire_len(const bgpkt_flowspec_rule *rule) {
    size_t len = 0;
    size_t i;
    for (i = 0; i < rule->component_count; i++) {
        len += flowspec_component_wire_len(&rule->components[i]);
    }
    return len;
}

/* Validate one FlowSpec rule for a builder: non-empty, components
 * strictly ascending by type, each component valid, and the payload
 * fits the 12-bit length field. */
static bgpkt_error flowspec_rule_validate(
    const bgpkt_flowspec_rule *rule) {
    size_t i;
    bgpkt_error rc;
    if (rule->component_count == 0 || rule->components == NULL) {
        return BGPKT_ERR_INVALID;
    }
    for (i = 0; i < rule->component_count; i++) {
        rc = flowspec_component_validate(&rule->components[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
        if (i > 0 &&
            rule->components[i - 1].type >= rule->components[i].type) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
    }
    if (flowspec_rule_wire_len(rule) > BGPKT_FLOWSPEC_MAX_RULE_LEN) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    return BGPKT_OK;
}

/* Encode one numeric term at pos; last sets the end-of-list bit.
 * The and_bit is written verbatim (including on the first term). */
static size_t flowspec_put_numeric(uint8_t *out, size_t pos,
                                   const bgpkt_flowspec_numeric *term,
                                   int last) {
    uint8_t len_code = flowspec_numeric_len_code(term->value);
    uint8_t op = (uint8_t)(len_code << 4);
    size_t value_len = (size_t)1 << len_code;
    size_t i;
    if (last) {
        op |= 0x80;
    }
    if (term->and_bit) {
        op |= 0x40;
    }
    if (term->lt) {
        op |= 0x04;
    }
    if (term->gt) {
        op |= 0x02;
    }
    if (term->eq) {
        op |= 0x01;
    }
    out[pos] = op;
    pos++;
    for (i = 0; i < value_len; i++) {
        out[pos + i] =
            (uint8_t)(term->value >> (8 * (value_len - 1 - i)));
    }
    return pos + value_len;
}

/* Encode one bitmask term at pos; last sets the end-of-list bit. */
static size_t flowspec_put_bitmask(uint8_t *out, size_t pos,
                                   const bgpkt_flowspec_bitmask *term,
                                   int last) {
    uint8_t op = 0;
    int two = term->value > 0xFF;
    if (last) {
        op |= 0x80;
    }
    if (term->and_bit) {
        op |= 0x40;
    }
    if (two) {
        op |= 0x10;
    }
    if (term->not_bit) {
        op |= 0x02;
    }
    if (term->match_bit) {
        op |= 0x01;
    }
    out[pos] = op;
    if (two) {
        out[pos + 1] = (uint8_t)(term->value >> 8);
        out[pos + 2] = (uint8_t)term->value;
        return pos + 3;
    }
    out[pos + 1] = (uint8_t)term->value;
    return pos + 2;
}

/* Encode one rule at pos (length prefix + components); returns the
 * next position. */
static size_t flowspec_put_rule(uint8_t *value, size_t pos,
                                const bgpkt_flowspec_rule *rule) {
    size_t payload_len = flowspec_rule_wire_len(rule);
    size_t i;
    size_t j;
    if (payload_len < 0xF0) {
        value[pos] = (uint8_t)payload_len;
        pos++;
    } else {
        value[pos] = (uint8_t)(0xF0 | ((payload_len >> 8) & 0x0F));
        value[pos + 1] = (uint8_t)(payload_len & 0xFF);
        pos += 2;
    }
    for (i = 0; i < rule->component_count; i++) {
        const bgpkt_flowspec_component *c = &rule->components[i];
        value[pos] = c->type;
        pos++;
        if (c->type == 1 || c->type == 2) {
            size_t byte_count = (c->prefix_len + 7) / 8;
            value[pos] = c->prefix_len;
            if (c->prefix_is_v6) {
                value[pos + 1] = c->prefix_offset;
                memcpy(value + pos + 2, c->prefix_addr, byte_count);
                pos += 2 + byte_count;
            } else {
                memcpy(value + pos + 1, c->prefix_addr, byte_count);
                pos += 1 + byte_count;
            }
        } else if (flowspec_is_numeric_type(c->type)) {
            for (j = 0; j < c->numeric_count; j++) {
                pos = flowspec_put_numeric(
                    value, pos, &c->numeric[j],
                    j + 1 == c->numeric_count);
            }
        } else {
            for (j = 0; j < c->bitmask_count; j++) {
                pos = flowspec_put_bitmask(
                    value, pos, &c->bitmask[j],
                    j + 1 == c->bitmask_count);
            }
        }
    }
    return pos;
}

/* Shared FlowSpec setter core: reach selects MP_REACH (type 14)
 * with a zero next-hop length, unreach selects MP_UNREACH
 * (type 15). afi is 1 (RFC 8955) or 2 (RFC 8956). */
static bgpkt_error flowspec_set_mp(bgpkt_msg *msg, int reach,
                                   uint16_t afi,
                                   const bgpkt_flowspec_rule *rules,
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
    if (rules == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, type)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        size_t j;
        rc = flowspec_rule_validate(&rules[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
        /* A rule's prefix components must belong to the setter's
         * family: IPv6 prefixes only under AFI 2, IPv4 only
         * under AFI 1. */
        for (j = 0; j < rules[i].component_count; j++) {
            const bgpkt_flowspec_component *c =
                &rules[i].components[j];
            if ((c->type == 1 || c->type == 2) &&
                c->prefix_is_v6 != (afi == 2)) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        }
    }
    total = reach ? 5 : 3;
    for (i = 0; i < count; i++) {
        size_t payload = flowspec_rule_wire_len(&rules[i]);
        total += (payload < 0xF0 ? 1 : 2) + payload;
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, afi);
    value[2] = 133;
    pos = 3;
    if (reach) {
        value[3] = 0;
        value[4] = 0;
        pos = 5;
    }
    for (i = 0; i < count; i++) {
        pos = flowspec_put_rule(value, pos, &rules[i]);
    }
    rc = bgpkt_mpf_store(msg, reach, type, value, total, afi, 133, NULL, 0,
                   MPF_ENTRIES_FLOWSPEC, rules, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_reach_flowspec(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count) {
    return flowspec_set_mp(msg, 1, 1, rules, count);
}

bgpkt_error bgpkt_update_set_mp_unreach_flowspec(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count) {
    return flowspec_set_mp(msg, 0, 1, rules, count);
}

bgpkt_error bgpkt_update_set_mp_reach_flowspec6(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count) {
    return flowspec_set_mp(msg, 1, 2, rules, count);
}

bgpkt_error bgpkt_update_set_mp_unreach_flowspec6(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count) {
    return flowspec_set_mp(msg, 0, 2, rules, count);
}

/* Validate one RT-Constrain NLRI for the builders. */
static bgpkt_error rtc_entry_validate(const bgpkt_rtc_nlri *entry) {
    uint8_t len = entry->prefix_len;
    size_t j;
    if (len != 0 && (len < 32 || len > 96)) {
        return BGPKT_ERR_BAD_PREFIX;
    }
    if (len == 0) {
        /* The default membership is all-zero by construction; a
         * caller passing an origin AS or route target with a zero
         * length is a mistake, not a wildcard. */
        if (entry->origin_as != 0) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        for (j = 0; j < sizeof(entry->route_target); j++) {
            if (entry->route_target[j] != 0) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        }
        return BGPKT_OK;
    }
    /* Bits past prefix_len in the last covered byte must be zero. */
    if ((len % 8) != 0) {
        uint8_t wire[12];
        size_t last = (size_t)((len + 7) / 8) - 1;
        uint8_t mask = (uint8_t)(0xFFu >> (len % 8));
        wire[0] = (uint8_t)(entry->origin_as >> 24);
        wire[1] = (uint8_t)(entry->origin_as >> 16);
        wire[2] = (uint8_t)(entry->origin_as >> 8);
        wire[3] = (uint8_t)entry->origin_as;
        memcpy(wire + 4, entry->route_target, 8);
        if ((wire[last] & mask) != 0) {
            return BGPKT_ERR_BAD_PREFIX;
        }
    }
    return BGPKT_OK;
}

/* Wire length of one RT-Constrain NLRI entry, including its
 * length byte. */
static size_t rtc_entry_wire_len(uint8_t prefix_len) {
    return 1 + (size_t)((prefix_len + 7) / 8);
}

/* Encode one RT-Constrain NLRI entry at pos; returns the next
 * position. */
static size_t rtc_put_entry(uint8_t *value, size_t pos,
                            const bgpkt_rtc_nlri *entry) {
    size_t nbytes = (size_t)((entry->prefix_len + 7) / 8);
    value[pos] = entry->prefix_len;
    pos++;
    if (nbytes >= 4) {
        value[pos] = (uint8_t)(entry->origin_as >> 24);
        value[pos + 1] = (uint8_t)(entry->origin_as >> 16);
        value[pos + 2] = (uint8_t)(entry->origin_as >> 8);
        value[pos + 3] = (uint8_t)entry->origin_as;
        memcpy(value + pos + 4, entry->route_target, nbytes - 4);
    }
    return pos + nbytes;
}

bgpkt_error bgpkt_update_set_mp_reach_rtc(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const bgpkt_rtc_nlri *entries, size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (bgpkt_mp_next_hop_is_zero(next_hop, 4)) {
        return BGPKT_ERR_BAD_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = rtc_entry_validate(&entries[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 4 + 4 + 1;
    for (i = 0; i < count; i++) {
        total += rtc_entry_wire_len(entries[i].prefix_len);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 1);
    value[2] = 132;
    value[3] = 4;
    memcpy(value + 4, next_hop, 4);
    value[8] = 0;
    pos = 9;
    for (i = 0; i < count; i++) {
        pos = rtc_put_entry(value, pos, &entries[i]);
    }
    rc = bgpkt_mpf_store(msg, 1, 14, value, total, 1, 132, next_hop, 4,
                         MPF_ENTRIES_RTC, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}

bgpkt_error bgpkt_update_set_mp_unreach_rtc(
    bgpkt_msg *msg, const bgpkt_rtc_nlri *entries, size_t count) {
    size_t i;
    size_t total;
    uint8_t *value;
    size_t pos;
    bgpkt_error rc;
    if (!bgpkt_mp_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (bgpkt_mp_has_attr(msg, 15)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    for (i = 0; i < count; i++) {
        rc = rtc_entry_validate(&entries[i]);
        if (rc != BGPKT_OK) {
            return rc;
        }
    }
    total = 3;
    for (i = 0; i < count; i++) {
        total += rtc_entry_wire_len(entries[i].prefix_len);
    }
    value = (uint8_t *)bgpkt_alloc(&msg->alloc, total);
    if (value == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    bgpkt_wr_u16(value, 1);
    value[2] = 132;
    pos = 3;
    for (i = 0; i < count; i++) {
        pos = rtc_put_entry(value, pos, &entries[i]);
    }
    rc = bgpkt_mpf_store(msg, 0, 15, value, total, 1, 132, NULL, 0,
                         MPF_ENTRIES_RTC, entries, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}
