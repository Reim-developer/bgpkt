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

/* File-local copies of the mp.c setter helpers (mp.c keeps its own
 * statics; the two files do not share them). */
static int mpf_is_update(const bgpkt_msg *msg) {
    return msg != NULL && msg->kind == BGPKT_MSG_UPDATE;
}

static int mpf_has_attr(const bgpkt_msg *msg, uint8_t type) {
    size_t i;
    for (i = 0; i < msg->attr_count; i++) {
        if (msg->attrs[i].type == type) {
            return 1;
        }
    }
    return 0;
}

static int mpf_next_hop_is_zero(const uint8_t *nh, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        if (nh[i] != 0) {
            return 0;
        }
    }
    return 1;
}

/* Which typed entry list a builder hands to mpf_store. */
enum mpf_entries {
    MPF_ENTRIES_VPN4,
    MPF_ENTRIES_VPN6,
    MPF_ENTRIES_EVPN
};

/* Store one MP attribute for the v0.3.0 families: fill the typed
 * view first, then the raw attribute bytes. On failure the view is
 * cleared, so a failed setter leaves the message unchanged. The
 * caller has already validated and encoded the value bytes. */
static bgpkt_error mpf_store(bgpkt_msg *msg, int reach, uint8_t type,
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
    if (!mpf_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (mpf_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (mpf_next_hop_is_zero(next_hop, 4)) {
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
    rc = mpf_store(msg, 1, 14, value, total, 1, 128, nh, 12,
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
    if (!mpf_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (mpf_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (mpf_next_hop_is_zero(next_hop, 16)) {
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
    rc = mpf_store(msg, 1, 14, value, total, 2, 128, nh, nh_len,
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
    if (!mpf_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (mpf_has_attr(msg, 15)) {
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
    rc = mpf_store(msg, 0, 15, value, total, 1, 128, NULL, 0,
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
    if (!mpf_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (entries == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (mpf_has_attr(msg, 15)) {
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
    rc = mpf_store(msg, 0, 15, value, total, 2, 128, NULL, 0,
                   MPF_ENTRIES_VPN6, entries, count);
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
    if (!mpf_is_update(msg) || next_hop == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (next_hop_len != 4 && next_hop_len != 16) {
        return BGPKT_ERR_INVALID;
    }
    if (routes == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (mpf_has_attr(msg, 14)) {
        return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
    }
    if (mpf_next_hop_is_zero(next_hop, next_hop_len)) {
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
    rc = mpf_store(msg, 1, 14, value, total, 25, 70, next_hop,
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
    if (!mpf_is_update(msg)) {
        return BGPKT_ERR_INVALID;
    }
    if (routes == NULL && count != 0) {
        return BGPKT_ERR_INVALID;
    }
    if (mpf_has_attr(msg, 15)) {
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
    rc = mpf_store(msg, 0, 15, value, total, 25, 70, NULL, 0,
                   MPF_ENTRIES_EVPN, routes, count);
    bgpkt_free(&msg->alloc, value);
    return rc;
}
