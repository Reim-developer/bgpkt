/* bgpkt message lifecycle: allocation, free, and the growable
 * arrays (optional parameters, attributes, prefixes, AS_PATH
 * segments). All allocation goes through the message's allocator. */
#include "internal.h"

#include <string.h>

bgpkt_msg *bgpkt_msg_new(const bgpkt_allocator *alloc,
                         enum bgpkt_msg_kind kind) {
    bgpkt_allocator a;
    bgpkt_msg *msg;
    if (bgpkt_alloc_init(&a, alloc) != 0) {
        return NULL;
    }
    msg = (bgpkt_msg *)bgpkt_alloc(&a, sizeof(*msg));
    if (msg == NULL) {
        return NULL;
    }
    memset(msg, 0, sizeof(*msg));
    msg->alloc = a;
    msg->kind = kind;
    return msg;
}

void bgpkt_msg_free_segments(bgpkt_msg *msg) {
    size_t i;
    if (msg->as_path_segments != NULL) {
        for (i = 0; i < msg->as_path_count; i++) {
            bgpkt_free(&msg->alloc, msg->as_path_segments[i].asns);
        }
        bgpkt_free(&msg->alloc, msg->as_path_segments);
        msg->as_path_segments = NULL;
    }
    msg->as_path_count = 0;
    msg->as_path_cap = 0;
    msg->has_as_path = 0;
    msg->as_path_view.segments = NULL;
    msg->as_path_view.count = 0;
    msg->as_path_view.as4 = 0;
}

void bgpkt_msg_free(bgpkt_msg *msg) {
    size_t i;
    if (msg == NULL) {
        return;
    }
    for (i = 0; i < msg->param_count; i++) {
        bgpkt_free(&msg->alloc, msg->params[i].value);
    }
    bgpkt_free(&msg->alloc, msg->params);
    for (i = 0; i < msg->cap_count; i++) {
        bgpkt_free(&msg->alloc, msg->caps[i].value);
    }
    bgpkt_free(&msg->alloc, msg->caps);
    bgpkt_free(&msg->alloc, msg->withdrawn);
    bgpkt_free(&msg->alloc, msg->nlri);
    for (i = 0; i < msg->attr_count; i++) {
        bgpkt_free(&msg->alloc, msg->attrs[i].value);
    }
    bgpkt_free(&msg->alloc, msg->attrs);
    bgpkt_msg_free_segments(msg);
    bgpkt_msg_free_mp(msg);
    bgpkt_free(&msg->alloc, msg->notif_data);
    bgpkt_free(&msg->alloc, msg->bgpls_attr_tlvs);
    bgpkt_free(&msg->alloc, msg->bgpls_attr_block);
    bgpkt_free(&msg->alloc, msg);
}

bgpkt_error bgpkt_msg_add_param(bgpkt_msg *msg, uint8_t type,
                                const uint8_t *value, size_t len) {
    bgpkt_raw_param *grown;
    uint8_t *copy;
    if (msg->param_count == msg->param_cap) {
        size_t next = msg->param_cap == 0 ? 4 : msg->param_cap * 2;
        grown = (bgpkt_raw_param *)bgpkt_realloc(
            &msg->alloc, msg->params, next * sizeof(*grown));
        if (grown == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
        msg->params = grown;
        msg->param_cap = next;
    }
    copy = bgpkt_alloc_copy_bytes(&msg->alloc, value, len);
    if (len > 0 && copy == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    msg->params[msg->param_count].type = type;
    msg->params[msg->param_count].value = copy;
    msg->params[msg->param_count].len = len;
    msg->param_count++;
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_add_cap(bgpkt_msg *msg, uint8_t code,
                              const uint8_t *value, size_t len) {
    bgpkt_raw_cap *grown;
    uint8_t *copy;
    if (msg->cap_count == msg->cap_cap) {
        size_t next = msg->cap_cap == 0 ? 4 : msg->cap_cap * 2;
        grown = (bgpkt_raw_cap *)bgpkt_realloc(
            &msg->alloc, msg->caps, next * sizeof(*grown));
        if (grown == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
        msg->caps = grown;
        msg->cap_cap = next;
    }
    copy = bgpkt_alloc_copy_bytes(&msg->alloc, value, len);
    if (len > 0 && copy == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    msg->caps[msg->cap_count].code = code;
    msg->caps[msg->cap_count].value = copy;
    msg->caps[msg->cap_count].len = len;
    msg->cap_count++;
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_add_attr(bgpkt_msg *msg, uint8_t flags, uint8_t type,
                               const uint8_t *value, size_t len) {
    bgpkt_raw_attr *grown;
    uint8_t *copy;
    if (msg->attr_count == msg->attr_cap) {
        size_t next = msg->attr_cap == 0 ? 4 : msg->attr_cap * 2;
        grown = (bgpkt_raw_attr *)bgpkt_realloc(
            &msg->alloc, msg->attrs, next * sizeof(*grown));
        if (grown == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
        msg->attrs = grown;
        msg->attr_cap = next;
    }
    copy = bgpkt_alloc_copy_bytes(&msg->alloc, value, len);
    if (len > 0 && copy == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    msg->attrs[msg->attr_count].flags = flags;
    msg->attrs[msg->attr_count].type = type;
    msg->attrs[msg->attr_count].value = copy;
    msg->attrs[msg->attr_count].len = len;
    msg->attr_count++;
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_add_prefix(bgpkt_msg *msg, int withdrawn,
                                 const bgpkt_prefix *prefix) {
    bgpkt_prefix **list;
    size_t *count;
    size_t *cap;
    bgpkt_prefix *grown;
    if (withdrawn) {
        list = &msg->withdrawn;
        count = &msg->withdrawn_count;
        cap = &msg->withdrawn_cap;
    } else {
        list = &msg->nlri;
        count = &msg->nlri_count;
        cap = &msg->nlri_cap;
    }
    if (*count == *cap) {
        size_t next = *cap == 0 ? 4 : *cap * 2;
        grown = (bgpkt_prefix *)bgpkt_realloc(&msg->alloc, *list,
                                              next * sizeof(*grown));
        if (grown == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
        *list = grown;
        *cap = next;
    }
    (*list)[*count] = *prefix;
    (*count)++;
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_set_as_path_segments(
    bgpkt_msg *msg, const bgpkt_as_path_segment *segments, size_t count) {
    bgpkt_as_path_segment *copy = NULL;
    size_t i;
    size_t j;
    if (count > 0) {
        copy = (bgpkt_as_path_segment *)bgpkt_alloc(
            &msg->alloc, count * sizeof(*copy));
        if (copy == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
        for (i = 0; i < count; i++) {
            copy[i].type = segments[i].type;
            copy[i].count = segments[i].count;
            copy[i].asns = NULL;
            if (segments[i].count > 0) {
                copy[i].asns = (uint32_t *)bgpkt_alloc(
                    &msg->alloc, segments[i].count * sizeof(uint32_t));
                if (copy[i].asns == NULL) {
                    for (j = 0; j < i; j++) {
                        bgpkt_free(&msg->alloc, copy[j].asns);
                    }
                    bgpkt_free(&msg->alloc, copy);
                    return BGPKT_ERR_NOSPACE;
                }
                memcpy(copy[i].asns, segments[i].asns,
                       segments[i].count * sizeof(uint32_t));
            }
        }
    }
    bgpkt_msg_free_segments(msg);
    msg->as_path_segments = copy;
    msg->as_path_count = count;
    msg->as_path_cap = count;
    msg->has_as_path = 1;
    msg->as_path_view.segments = copy;
    msg->as_path_view.count = count;
    msg->as_path_view.as4 = msg->as4;
    return BGPKT_OK;
}

bgpkt_error bgpkt_prefix_validate(const bgpkt_prefix *prefix) {
    size_t i;
    size_t first_beyond;
    uint8_t mask;
    if (prefix == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (prefix->len > 32) {
        return BGPKT_ERR_BAD_PREFIX;
    }
    if (prefix->len == 32) {
        return BGPKT_OK;
    }
    /* Bits beyond len in the last significant byte must be zero. */
    if (prefix->len % 8 != 0) {
        mask = (uint8_t)(0xFFu >> (prefix->len % 8));
        if ((prefix->addr[prefix->len / 8] & mask) != 0) {
            return BGPKT_ERR_BAD_PREFIX;
        }
    }
    /* Every address byte past the prefix must be zero: a prefix is
     * a network address, not a host address with trailing bits. */
    first_beyond = (size_t)((prefix->len + 7) / 8);
    for (i = first_beyond; i < 4; i++) {
        if (prefix->addr[i] != 0) {
            return BGPKT_ERR_BAD_PREFIX;
        }
    }
    return BGPKT_OK;
}

bgpkt_error bgpkt_prefix6_validate(const bgpkt_prefix6 *prefix) {
    size_t i;
    size_t first_beyond;
    uint8_t mask;
    if (prefix == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (prefix->len > 128) {
        return BGPKT_ERR_BAD_PREFIX;
    }
    if (prefix->len == 128) {
        return BGPKT_OK;
    }
    /* Bits beyond len in the last significant byte must be zero. */
    if (prefix->len % 8 != 0) {
        mask = (uint8_t)(0xFFu >> (prefix->len % 8));
        if ((prefix->addr[prefix->len / 8] & mask) != 0) {
            return BGPKT_ERR_BAD_PREFIX;
        }
    }
    /* Every address byte past the prefix must be zero. */
    first_beyond = (size_t)((prefix->len + 7) / 8);
    for (i = first_beyond; i < 16; i++) {
        if (prefix->addr[i] != 0) {
            return BGPKT_ERR_BAD_PREFIX;
        }
    }
    return BGPKT_OK;
}

enum bgpkt_mp_family bgpkt_mp_classify(uint16_t afi, uint8_t safi) {
    if ((afi == 1 || afi == 2) && safi == 1) {
        return BGPKT_MP_UNICAST;
    }
    if ((afi == 1 || afi == 2) && safi == 128) {
        return BGPKT_MP_VPN;
    }
    if (afi == 25 && safi == 70) {
        return BGPKT_MP_EVPN;
    }
    if ((afi == 1 || afi == 2) && safi == 133) {
        return BGPKT_MP_FLOWSPEC;
    }
    if (afi == 16388 && safi == 71) {
        return BGPKT_MP_BGP_LS;
    }
    if ((afi == 1 || afi == 2) && safi == 4) {
        return BGPKT_MP_LABELED;
    }
    if (afi == 1 && safi == 132) {
        return BGPKT_MP_RTC;
    }
    return BGPKT_MP_RAW;
}

int bgpkt_mp_is_update(const bgpkt_msg *msg) {
    return msg != NULL && msg->kind == BGPKT_MSG_UPDATE;
}

int bgpkt_mp_has_attr(const bgpkt_msg *msg, uint8_t type) {
    size_t i;
    for (i = 0; i < msg->attr_count; i++) {
        if (msg->attrs[i].type == type) {
            return 1;
        }
    }
    return 0;
}

int bgpkt_mp_next_hop_is_zero(const uint8_t *nh, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        if (nh[i] != 0) {
            return 0;
        }
    }
    return 1;
}

/* The next-hop storage base: the heap buffer for a long raw
 * next hop, the inline buffer otherwise. */
static uint8_t *mp_reach_nh_base(bgpkt_msg *msg) {
    return msg->mp_reach_nh_heap != NULL ? msg->mp_reach_nh_heap
                                         : msg->mp_reach_nh;
}

/* Sync the borrowed MP view pointers from the owned arrays. */
static void sync_mp_reach_view(bgpkt_msg *msg) {
    bgpkt_mp_reach *view = &msg->mp_reach_view;
    view->afi = msg->mp_reach_afi;
    view->safi = msg->mp_reach_safi;
    if (bgpkt_mp_classify(msg->mp_reach_afi, msg->mp_reach_safi) ==
        BGPKT_MP_VPN) {
        /* Stored form is RD(8) + address + [RD(8) + link-local]:
         * the view exposes the address past the first RD, and the
         * link-local address when the stored form is 48 bytes. */
        view->next_hop =
            msg->mp_reach_nh_len > 0 ? mp_reach_nh_base(msg) + 8 : NULL;
        view->next_hop_len =
            msg->mp_reach_nh_len == 12 ? 4 : 16;
        view->link_local_next_hop =
            msg->mp_reach_nh_len == 48 ? mp_reach_nh_base(msg) + 32
                                       : NULL;
    } else {
        view->next_hop =
            msg->mp_reach_nh_len > 0 ? mp_reach_nh_base(msg) : NULL;
        view->next_hop_len = msg->mp_reach_nh_len;
        view->link_local_next_hop =
            msg->mp_reach_nh_len == 32 ? mp_reach_nh_base(msg) + 16
                                       : NULL;
    }
    view->v4 = msg->mp_reach_v4_count > 0 ? msg->mp_reach_v4 : NULL;
    view->v4_count = msg->mp_reach_v4_count;
    view->v6 = msg->mp_reach_v6_count > 0 ? msg->mp_reach_v6 : NULL;
    view->v6_count = msg->mp_reach_v6_count;
    view->vpn4 =
        msg->mp_reach_vpn4_count > 0 ? msg->mp_reach_vpn4 : NULL;
    view->vpn4_count = msg->mp_reach_vpn4_count;
    view->vpn6 =
        msg->mp_reach_vpn6_count > 0 ? msg->mp_reach_vpn6 : NULL;
    view->vpn6_count = msg->mp_reach_vpn6_count;
    view->evpn =
        msg->mp_reach_evpn_count > 0 ? msg->mp_reach_evpn : NULL;
    view->evpn_count = msg->mp_reach_evpn_count;
    view->evpn_discarded = msg->mp_reach_evpn_discarded;
    view->flowspec =
        msg->mp_reach_flowspec_count > 0 ? msg->mp_reach_flowspec : NULL;
    view->flowspec_count = msg->mp_reach_flowspec_count;
    view->bgpls =
        msg->mp_reach_bgpls_count > 0 ? msg->mp_reach_bgpls : NULL;
    view->bgpls_count = msg->mp_reach_bgpls_count;
    view->bgpls_discarded = msg->mp_reach_bgpls_discarded;
    view->labeled4 =
        msg->mp_reach_labeled4_count > 0 ? msg->mp_reach_labeled4
                                        : NULL;
    view->labeled4_count = msg->mp_reach_labeled4_count;
    view->labeled6 =
        msg->mp_reach_labeled6_count > 0 ? msg->mp_reach_labeled6
                                        : NULL;
    view->labeled6_count = msg->mp_reach_labeled6_count;
    view->rtc = msg->mp_reach_rtc_count > 0 ? msg->mp_reach_rtc : NULL;
    view->rtc_count = msg->mp_reach_rtc_count;
    view->raw = msg->mp_reach_raw_len > 0 ? msg->mp_reach_raw : NULL;
    view->raw_len = msg->mp_reach_raw_len;
}

static void sync_mp_unreach_view(bgpkt_msg *msg) {
    bgpkt_mp_unreach *view = &msg->mp_unreach_view;
    view->afi = msg->mp_unreach_afi;
    view->safi = msg->mp_unreach_safi;
    view->v4 = msg->mp_unreach_v4_count > 0 ? msg->mp_unreach_v4 : NULL;
    view->v4_count = msg->mp_unreach_v4_count;
    view->v6 = msg->mp_unreach_v6_count > 0 ? msg->mp_unreach_v6 : NULL;
    view->v6_count = msg->mp_unreach_v6_count;
    view->vpn4 =
        msg->mp_unreach_vpn4_count > 0 ? msg->mp_unreach_vpn4 : NULL;
    view->vpn4_count = msg->mp_unreach_vpn4_count;
    view->vpn6 =
        msg->mp_unreach_vpn6_count > 0 ? msg->mp_unreach_vpn6 : NULL;
    view->vpn6_count = msg->mp_unreach_vpn6_count;
    view->evpn =
        msg->mp_unreach_evpn_count > 0 ? msg->mp_unreach_evpn : NULL;
    view->evpn_count = msg->mp_unreach_evpn_count;
    view->evpn_discarded = msg->mp_unreach_evpn_discarded;
    view->flowspec =
        msg->mp_unreach_flowspec_count > 0 ? msg->mp_unreach_flowspec
                                           : NULL;
    view->flowspec_count = msg->mp_unreach_flowspec_count;
    view->bgpls =
        msg->mp_unreach_bgpls_count > 0 ? msg->mp_unreach_bgpls : NULL;
    view->bgpls_count = msg->mp_unreach_bgpls_count;
    view->bgpls_discarded = msg->mp_unreach_bgpls_discarded;
    view->labeled4 =
        msg->mp_unreach_labeled4_count > 0 ? msg->mp_unreach_labeled4
                                          : NULL;
    view->labeled4_count = msg->mp_unreach_labeled4_count;
    view->labeled6 =
        msg->mp_unreach_labeled6_count > 0 ? msg->mp_unreach_labeled6
                                          : NULL;
    view->labeled6_count = msg->mp_unreach_labeled6_count;
    view->rtc =
        msg->mp_unreach_rtc_count > 0 ? msg->mp_unreach_rtc : NULL;
    view->rtc_count = msg->mp_unreach_rtc_count;
    view->raw =
        msg->mp_unreach_raw_len > 0 ? msg->mp_unreach_raw : NULL;
    view->raw_len = msg->mp_unreach_raw_len;
}

bgpkt_error bgpkt_msg_set_mp_header(bgpkt_msg *msg, int reach,
                                    uint16_t afi, uint8_t safi,
                                    const uint8_t *nh, size_t nh_len) {
    if (reach) {
        if (nh == NULL && nh_len != 0) {
            return BGPKT_ERR_INVALID;
        }
        if (nh_len > sizeof(msg->mp_reach_nh)) {
            /* A raw family's next hop may be up to 255 bytes
             * (the wire NH-Len is one octet); heap-allocate it.
             * The old heap buffer is freed only after the new
             * one is allocated, so a failed setter leaves the
             * message unchanged. */
            uint8_t *heap =
                bgpkt_alloc_copy_bytes(&msg->alloc, nh, nh_len);
            if (heap == NULL) {
                return BGPKT_ERR_NOSPACE;
            }
            bgpkt_free(&msg->alloc, msg->mp_reach_nh_heap);
            msg->mp_reach_nh_heap = heap;
        } else {
            if (nh_len > 0) {
                memcpy(msg->mp_reach_nh, nh, nh_len);
            }
            bgpkt_free(&msg->alloc, msg->mp_reach_nh_heap);
            msg->mp_reach_nh_heap = NULL;
        }
        msg->mp_reach_afi = afi;
        msg->mp_reach_safi = safi;
        msg->mp_reach_nh_len = nh_len;
        msg->has_mp_reach = 1;
        sync_mp_reach_view(msg);
    } else {
        if (nh_len != 0) {
            return BGPKT_ERR_INVALID;
        }
        msg->mp_unreach_afi = afi;
        msg->mp_unreach_safi = safi;
        msg->has_mp_unreach = 1;
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_add_mp_prefix(bgpkt_msg *msg, int reach, int v6,
                                    const bgpkt_prefix *p4,
                                    const bgpkt_prefix6 *p6) {
    bgpkt_prefix **list4;
    size_t *count4;
    size_t *cap4;
    bgpkt_prefix6 **list6;
    size_t *count6;
    size_t *cap6;
    if (reach) {
        list4 = &msg->mp_reach_v4;
        count4 = &msg->mp_reach_v4_count;
        cap4 = &msg->mp_reach_v4_cap;
        list6 = &msg->mp_reach_v6;
        count6 = &msg->mp_reach_v6_count;
        cap6 = &msg->mp_reach_v6_cap;
    } else {
        list4 = &msg->mp_unreach_v4;
        count4 = &msg->mp_unreach_v4_count;
        cap4 = &msg->mp_unreach_v4_cap;
        list6 = &msg->mp_unreach_v6;
        count6 = &msg->mp_unreach_v6_count;
        cap6 = &msg->mp_unreach_v6_cap;
    }
    if (v6) {
        bgpkt_prefix6 *grown;
        if (*count6 == *cap6) {
            size_t next = *cap6 == 0 ? 4 : *cap6 * 2;
            grown = (bgpkt_prefix6 *)bgpkt_realloc(
                &msg->alloc, *list6, next * sizeof(*grown));
            if (grown == NULL) {
                return BGPKT_ERR_NOSPACE;
            }
            *list6 = grown;
            *cap6 = next;
        }
        (*list6)[*count6] = *p6;
        (*count6)++;
    } else {
        bgpkt_prefix *grown;
        if (*count4 == *cap4) {
            size_t next = *cap4 == 0 ? 4 : *cap4 * 2;
            grown = (bgpkt_prefix *)bgpkt_realloc(
                &msg->alloc, *list4, next * sizeof(*grown));
            if (grown == NULL) {
                return BGPKT_ERR_NOSPACE;
            }
            *list4 = grown;
            *cap4 = next;
        }
        (*list4)[*count4] = *p4;
        (*count4)++;
    }
    if (reach) {
        sync_mp_reach_view(msg);
    } else {
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_add_mp_vpn(bgpkt_msg *msg, int reach, int v6,
                                 const bgpkt_vpn4_nlri *e4,
                                 const bgpkt_vpn6_nlri *e6) {
    bgpkt_vpn4_nlri **list4;
    size_t *count4;
    size_t *cap4;
    bgpkt_vpn6_nlri **list6;
    size_t *count6;
    size_t *cap6;
    bgpkt_mpls_label *labels = NULL;
    size_t label_count;
    if (reach) {
        list4 = &msg->mp_reach_vpn4;
        count4 = &msg->mp_reach_vpn4_count;
        cap4 = &msg->mp_reach_vpn4_cap;
        list6 = &msg->mp_reach_vpn6;
        count6 = &msg->mp_reach_vpn6_count;
        cap6 = &msg->mp_reach_vpn6_cap;
    } else {
        list4 = &msg->mp_unreach_vpn4;
        count4 = &msg->mp_unreach_vpn4_count;
        cap4 = &msg->mp_unreach_vpn4_cap;
        list6 = &msg->mp_unreach_vpn6;
        count6 = &msg->mp_unreach_vpn6_count;
        cap6 = &msg->mp_unreach_vpn6_cap;
    }
    /* A withdraw carries no labels; the caller's stack, if any, is
     * dropped here so the view matches the wire. */
    label_count = reach ? (v6 ? e6->label_count : e4->label_count) : 0;
    if (label_count > 0) {
        labels = (bgpkt_mpls_label *)bgpkt_alloc_copy_bytes(
            &msg->alloc,
            (const uint8_t *)(v6 ? e6->labels : e4->labels),
            label_count * sizeof(*labels));
        if (labels == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
    }
    if (v6) {
        bgpkt_vpn6_nlri *grown;
        if (*count6 == *cap6) {
            size_t next = *cap6 == 0 ? 4 : *cap6 * 2;
            grown = (bgpkt_vpn6_nlri *)bgpkt_realloc(
                &msg->alloc, *list6, next * sizeof(*grown));
            if (grown == NULL) {
                bgpkt_free(&msg->alloc, labels);
                return BGPKT_ERR_NOSPACE;
            }
            *list6 = grown;
            *cap6 = next;
        }
        (*list6)[*count6] = *e6;
        (*list6)[*count6].labels = labels;
        (*list6)[*count6].label_count = label_count;
        (*count6)++;
    } else {
        bgpkt_vpn4_nlri *grown;
        if (*count4 == *cap4) {
            size_t next = *cap4 == 0 ? 4 : *cap4 * 2;
            grown = (bgpkt_vpn4_nlri *)bgpkt_realloc(
                &msg->alloc, *list4, next * sizeof(*grown));
            if (grown == NULL) {
                bgpkt_free(&msg->alloc, labels);
                return BGPKT_ERR_NOSPACE;
            }
            *list4 = grown;
            *cap4 = next;
        }
        (*list4)[*count4] = *e4;
        (*list4)[*count4].labels = labels;
        (*list4)[*count4].label_count = label_count;
        (*count4)++;
    }
    if (reach) {
        sync_mp_reach_view(msg);
    } else {
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

/* Deep-copy one labeled-unicast NLRI: the VPN adder minus the
 * Route Distinguisher. A withdraw carries no labels; the caller's
 * stack, if any, is dropped here so the view matches the wire. */
bgpkt_error bgpkt_msg_add_mp_labeled(bgpkt_msg *msg, int reach, int v6,
                                     const bgpkt_labeled4_nlri *e4,
                                     const bgpkt_labeled6_nlri *e6) {
    bgpkt_labeled4_nlri **list4;
    size_t *count4;
    size_t *cap4;
    bgpkt_labeled6_nlri **list6;
    size_t *count6;
    size_t *cap6;
    bgpkt_mpls_label *labels = NULL;
    size_t label_count;
    if (reach) {
        list4 = &msg->mp_reach_labeled4;
        count4 = &msg->mp_reach_labeled4_count;
        cap4 = &msg->mp_reach_labeled4_cap;
        list6 = &msg->mp_reach_labeled6;
        count6 = &msg->mp_reach_labeled6_count;
        cap6 = &msg->mp_reach_labeled6_cap;
    } else {
        list4 = &msg->mp_unreach_labeled4;
        count4 = &msg->mp_unreach_labeled4_count;
        cap4 = &msg->mp_unreach_labeled4_cap;
        list6 = &msg->mp_unreach_labeled6;
        count6 = &msg->mp_unreach_labeled6_count;
        cap6 = &msg->mp_unreach_labeled6_cap;
    }
    label_count = reach ? (v6 ? e6->label_count : e4->label_count) : 0;
    if (label_count > 0) {
        labels = (bgpkt_mpls_label *)bgpkt_alloc_copy_bytes(
            &msg->alloc,
            (const uint8_t *)(v6 ? e6->labels : e4->labels),
            label_count * sizeof(*labels));
        if (labels == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
    }
    if (v6) {
        bgpkt_labeled6_nlri *grown;
        if (*count6 == *cap6) {
            size_t next = *cap6 == 0 ? 4 : *cap6 * 2;
            grown = (bgpkt_labeled6_nlri *)bgpkt_realloc(
                &msg->alloc, *list6, next * sizeof(*grown));
            if (grown == NULL) {
                bgpkt_free(&msg->alloc, labels);
                return BGPKT_ERR_NOSPACE;
            }
            *list6 = grown;
            *cap6 = next;
        }
        (*list6)[*count6] = *e6;
        (*list6)[*count6].labels = labels;
        (*list6)[*count6].label_count = label_count;
        (*count6)++;
    } else {
        bgpkt_labeled4_nlri *grown;
        if (*count4 == *cap4) {
            size_t next = *cap4 == 0 ? 4 : *cap4 * 2;
            grown = (bgpkt_labeled4_nlri *)bgpkt_realloc(
                &msg->alloc, *list4, next * sizeof(*grown));
            if (grown == NULL) {
                bgpkt_free(&msg->alloc, labels);
                return BGPKT_ERR_NOSPACE;
            }
            *list4 = grown;
            *cap4 = next;
        }
        (*list4)[*count4] = *e4;
        (*list4)[*count4].labels = labels;
        (*list4)[*count4].label_count = label_count;
        (*count4)++;
    }
    if (reach) {
        sync_mp_reach_view(msg);
    } else {
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

/* Append one RT-Constrain NLRI (by value: entries are flat). */
bgpkt_error bgpkt_msg_add_mp_rtc(bgpkt_msg *msg, int reach,
                                 const bgpkt_rtc_nlri *entry) {
    bgpkt_rtc_nlri **list;
    size_t *count;
    size_t *cap;
    bgpkt_rtc_nlri *grown;
    if (reach) {
        list = &msg->mp_reach_rtc;
        count = &msg->mp_reach_rtc_count;
        cap = &msg->mp_reach_rtc_cap;
    } else {
        list = &msg->mp_unreach_rtc;
        count = &msg->mp_unreach_rtc_count;
        cap = &msg->mp_unreach_rtc_cap;
    }
    if (*count == *cap) {
        size_t next = *cap == 0 ? 4 : *cap * 2;
        grown = (bgpkt_rtc_nlri *)bgpkt_realloc(
            &msg->alloc, *list, next * sizeof(*grown));
        if (grown == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
        *list = grown;
        *cap = next;
    }
    (*list)[*count] = *entry;
    (*count)++;
    if (reach) {
        sync_mp_reach_view(msg);
    } else {
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

bgpkt_error bgpkt_msg_add_mp_evpn(bgpkt_msg *msg, int reach,
                                  const bgpkt_evpn_route *route) {
    bgpkt_evpn_route **list;
    size_t *count;
    size_t *cap;
    bgpkt_evpn_route *grown;
    if (reach) {
        list = &msg->mp_reach_evpn;
        count = &msg->mp_reach_evpn_count;
        cap = &msg->mp_reach_evpn_cap;
    } else {
        list = &msg->mp_unreach_evpn;
        count = &msg->mp_unreach_evpn_count;
        cap = &msg->mp_unreach_evpn_cap;
    }
    if (*count == *cap) {
        size_t next = *cap == 0 ? 4 : *cap * 2;
        grown = (bgpkt_evpn_route *)bgpkt_realloc(
            &msg->alloc, *list, next * sizeof(*grown));
        if (grown == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
        *list = grown;
        *cap = next;
    }
    (*list)[*count] = *route;
    (*count)++;
    if (reach) {
        sync_mp_reach_view(msg);
    } else {
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

/* Append one FlowSpec rule (deep copy into one owned block holding
 * the components and their term arrays). */
bgpkt_error bgpkt_msg_add_mp_flowspec(bgpkt_msg *msg, int reach,
                                      const bgpkt_flowspec_rule *rule) {
    bgpkt_flowspec_rule **list;
    size_t *count;
    size_t *cap;
    uint8_t ***blocks;
    size_t *blocks_cap;
    size_t i;
    size_t block_size;
    uint8_t *block;
    uint8_t *pos;
    bgpkt_flowspec_component *components;
    bgpkt_flowspec_rule *grown;
    uint8_t **grown_blocks;
    if (rule->component_count == 0) {
        return BGPKT_ERR_INVALID;
    }
    if (reach) {
        list = &msg->mp_reach_flowspec;
        count = &msg->mp_reach_flowspec_count;
        cap = &msg->mp_reach_flowspec_cap;
        blocks = &msg->mp_reach_flowspec_blocks;
        blocks_cap = &msg->mp_reach_flowspec_blocks_cap;
    } else {
        list = &msg->mp_unreach_flowspec;
        count = &msg->mp_unreach_flowspec_count;
        cap = &msg->mp_unreach_flowspec_cap;
        blocks = &msg->mp_unreach_flowspec_blocks;
        blocks_cap = &msg->mp_unreach_flowspec_blocks_cap;
    }
    /* Block layout: the components array, then each component's
     * numeric term array, then each component's bitmask term array. */
    block_size = rule->component_count * sizeof(*components);
    for (i = 0; i < rule->component_count; i++) {
        block_size += rule->components[i].numeric_count *
                      sizeof(bgpkt_flowspec_numeric);
        block_size += rule->components[i].bitmask_count *
                      sizeof(bgpkt_flowspec_bitmask);
    }
    block = (uint8_t *)bgpkt_alloc(&msg->alloc, block_size);
    if (block == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    components = (bgpkt_flowspec_component *)block;
    pos = block + rule->component_count * sizeof(*components);
    for (i = 0; i < rule->component_count; i++) {
        const bgpkt_flowspec_component *src = &rule->components[i];
        size_t bytes;
        components[i] = *src;
        if (src->numeric_count > 0) {
            bytes = src->numeric_count *
                    sizeof(bgpkt_flowspec_numeric);
            memcpy(pos, src->numeric, bytes);
            components[i].numeric =
                (const bgpkt_flowspec_numeric *)pos;
            pos += bytes;
        } else {
            components[i].numeric = NULL;
        }
        if (src->bitmask_count > 0) {
            bytes = src->bitmask_count *
                    sizeof(bgpkt_flowspec_bitmask);
            memcpy(pos, src->bitmask, bytes);
            components[i].bitmask =
                (const bgpkt_flowspec_bitmask *)pos;
            pos += bytes;
        } else {
            components[i].bitmask = NULL;
        }
    }
    if (*count == *cap) {
        size_t next = *cap == 0 ? 4 : *cap * 2;
        grown = (bgpkt_flowspec_rule *)bgpkt_realloc(
            &msg->alloc, *list, next * sizeof(*grown));
        if (grown == NULL) {
            bgpkt_free(&msg->alloc, block);
            return BGPKT_ERR_NOSPACE;
        }
        *list = grown;
        *cap = next;
    }
    if (*count == *blocks_cap) {
        size_t next = *blocks_cap == 0 ? 4 : *blocks_cap * 2;
        grown_blocks = (uint8_t **)bgpkt_realloc(
            &msg->alloc, *blocks, next * sizeof(*grown_blocks));
        if (grown_blocks == NULL) {
            bgpkt_free(&msg->alloc, block);
            return BGPKT_ERR_NOSPACE;
        }
        *blocks = grown_blocks;
        *blocks_cap = next;
    }
    (*list)[*count].components = components;
    (*list)[*count].component_count = rule->component_count;
    (*blocks)[*count] = block;
    (*count)++;
    if (reach) {
        sync_mp_reach_view(msg);
    } else {
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

/* Free one FlowSpec rule list and every rule's owned block. */
static void free_flowspec_list(const bgpkt_allocator *alloc,
                               bgpkt_flowspec_rule *list, size_t count,
                               uint8_t **blocks) {
    size_t i;
    for (i = 0; i < count; i++) {
        bgpkt_free(alloc, blocks[i]);
    }
    bgpkt_free(alloc, blocks);
    bgpkt_free(alloc, list);
}

/* Append one BGP-LS NLRI (deep copy into one owned block holding
 * the descriptors, their value bytes, their node sub-TLV arrays,
 * and the raw payload for unknown NLRI types). */
bgpkt_error bgpkt_msg_add_mp_bgpls(bgpkt_msg *msg, int reach,
                                   const bgpkt_bgpls_nlri *nlri) {
    bgpkt_bgpls_nlri **list;
    size_t *count;
    size_t *cap;
    uint8_t ***blocks;
    size_t *blocks_cap;
    size_t i;
    size_t block_size;
    uint8_t *block;
    uint8_t *pos;
    bgpkt_bgpls_tlv *descriptors;
    bgpkt_bgpls_nlri *grown;
    uint8_t **grown_blocks;
    if (reach) {
        list = &msg->mp_reach_bgpls;
        count = &msg->mp_reach_bgpls_count;
        cap = &msg->mp_reach_bgpls_cap;
        blocks = &msg->mp_reach_bgpls_blocks;
        blocks_cap = &msg->mp_reach_bgpls_blocks_cap;
    } else {
        list = &msg->mp_unreach_bgpls;
        count = &msg->mp_unreach_bgpls_count;
        cap = &msg->mp_unreach_bgpls_cap;
        blocks = &msg->mp_unreach_bgpls_blocks;
        blocks_cap = &msg->mp_unreach_bgpls_blocks_cap;
    }
    /* Block layout: the descriptors array, then each descriptor's
     * value bytes, then each node container's sub-TLV array, then
     * the raw payload for unknown NLRI types. Sub-TLV values point
     * into the copied descriptor value bytes, so they need no
     * separate copy. Sub-TLV arrays are aligned to a pointer
     * boundary: value bytes have arbitrary lengths. */
    block_size = nlri->descriptor_count * sizeof(*descriptors);
    for (i = 0; i < nlri->descriptor_count; i++) {
        block_size += nlri->descriptors[i].value_len;
        if (nlri->descriptors[i].sub_tlv_count > 0) {
            block_size = (block_size + sizeof(void *) - 1) &
                         ~(sizeof(void *) - 1);
            block_size += nlri->descriptors[i].sub_tlv_count *
                          sizeof(bgpkt_bgpls_tlv);
        }
    }
    block_size += nlri->raw_len;
    block = (uint8_t *)bgpkt_alloc(
        &msg->alloc, block_size == 0 ? 1 : block_size);
    if (block == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    descriptors = (bgpkt_bgpls_tlv *)block;
    pos = block + nlri->descriptor_count * sizeof(*descriptors);
    for (i = 0; i < nlri->descriptor_count; i++) {
        const bgpkt_bgpls_tlv *src = &nlri->descriptors[i];
        size_t j;
        descriptors[i] = *src;
        if (src->value_len > 0) {
            memcpy(pos, src->value, src->value_len);
            descriptors[i].value = pos;
            pos += src->value_len;
        } else {
            descriptors[i].value = NULL;
        }
        if (src->sub_tlv_count > 0) {
            bgpkt_bgpls_tlv *subs;
            uintptr_t aligned = ((uintptr_t)pos + sizeof(void *) - 1) &
                                ~(uintptr_t)(sizeof(void *) - 1);
            pos = (uint8_t *)aligned;
            subs = (bgpkt_bgpls_tlv *)pos;
            pos += src->sub_tlv_count * sizeof(bgpkt_bgpls_tlv);
            for (j = 0; j < src->sub_tlv_count; j++) {
                subs[j] = src->sub_tlvs[j];
                /* The sub-TLV value is a slice of the descriptor
                 * value: re-point it into the copied bytes. */
                if (src->sub_tlvs[j].value != NULL) {
                    subs[j].value =
                        descriptors[i].value +
                        (size_t)(src->sub_tlvs[j].value - src->value);
                }
                subs[j].sub_tlvs = NULL;
                subs[j].sub_tlv_count = 0;
                subs[j].raw_sub_tlv_count = 0;
            }
            descriptors[i].sub_tlvs = subs;
        } else {
            descriptors[i].sub_tlvs = NULL;
        }
    }
    if (*count == *cap) {
        size_t next = *cap == 0 ? 4 : *cap * 2;
        grown = (bgpkt_bgpls_nlri *)bgpkt_realloc(
            &msg->alloc, *list, next * sizeof(*grown));
        if (grown == NULL) {
            bgpkt_free(&msg->alloc, block);
            return BGPKT_ERR_NOSPACE;
        }
        *list = grown;
        *cap = next;
    }
    if (*count == *blocks_cap) {
        size_t next = *blocks_cap == 0 ? 4 : *blocks_cap * 2;
        grown_blocks = (uint8_t **)bgpkt_realloc(
            &msg->alloc, *blocks, next * sizeof(*grown_blocks));
        if (grown_blocks == NULL) {
            bgpkt_free(&msg->alloc, block);
            return BGPKT_ERR_NOSPACE;
        }
        *blocks = grown_blocks;
        *blocks_cap = next;
    }
    (*list)[*count].type = nlri->type;
    (*list)[*count].protocol_id = nlri->protocol_id;
    (*list)[*count].identifier = nlri->identifier;
    (*list)[*count].descriptors =
        nlri->descriptor_count > 0 ? descriptors : NULL;
    (*list)[*count].descriptor_count = nlri->descriptor_count;
    (*list)[*count].raw_descriptor_count = nlri->raw_descriptor_count;
    if (nlri->raw_len > 0) {
        memcpy(pos, nlri->raw, nlri->raw_len);
        (*list)[*count].raw = pos;
        pos += nlri->raw_len;
    } else {
        (*list)[*count].raw = NULL;
    }
    (*list)[*count].raw_len = nlri->raw_len;
    (*blocks)[*count] = block;
    (*count)++;
    if (reach) {
        sync_mp_reach_view(msg);
    } else {
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

void bgpkt_msg_count_mp_bgpls_discarded(bgpkt_msg *msg, int reach) {
    if (reach) {
        msg->mp_reach_bgpls_discarded++;
        sync_mp_reach_view(msg);
    } else {
        msg->mp_unreach_bgpls_discarded++;
        sync_mp_unreach_view(msg);
    }
}

/* Store the parsed BGP-LS Attribute view: one owned copy of the
 * attribute value bytes plus the TLV array pointing into it. */
bgpkt_error bgpkt_msg_set_bgpls_attr(bgpkt_msg *msg,
                                     const bgpkt_bgpls_tlv *tlvs,
                                     size_t count, size_t raw_count,
                                     const uint8_t *value,
                                     size_t value_len) {
    uint8_t *block = NULL;
    bgpkt_bgpls_tlv *grown = NULL;
    size_t i;
    if (count > 0 && (tlvs == NULL || value == NULL)) {
        return BGPKT_ERR_INVALID;
    }
    if (value_len > 0) {
        block = bgpkt_alloc_copy_bytes(&msg->alloc, value, value_len);
        if (block == NULL) {
            return BGPKT_ERR_NOSPACE;
        }
    }
    if (count > 0) {
        grown = (bgpkt_bgpls_tlv *)bgpkt_alloc(
            &msg->alloc, count * sizeof(*grown));
        if (grown == NULL) {
            bgpkt_free(&msg->alloc, block);
            return BGPKT_ERR_NOSPACE;
        }
        for (i = 0; i < count; i++) {
            grown[i] = tlvs[i];
            if (tlvs[i].value != NULL) {
                grown[i].value =
                    block + (size_t)(tlvs[i].value - value);
            }
            grown[i].sub_tlvs = NULL;
            grown[i].sub_tlv_count = 0;
            grown[i].raw_sub_tlv_count = 0;
        }
    }
    bgpkt_free(&msg->alloc, msg->bgpls_attr_tlvs);
    bgpkt_free(&msg->alloc, msg->bgpls_attr_block);
    msg->bgpls_attr_tlvs = grown;
    msg->bgpls_attr_count = count;
    msg->bgpls_attr_cap = count;
    msg->bgpls_attr_raw_count = raw_count;
    msg->bgpls_attr_block = block;
    msg->has_bgpls_attr = 1;
    msg->bgpls_attr_view.tlvs = count > 0 ? grown : NULL;
    msg->bgpls_attr_view.tlv_count = count;
    msg->bgpls_attr_view.raw_tlv_count = raw_count;
    return BGPKT_OK;
}

void bgpkt_msg_clear_bgpls_attr(bgpkt_msg *msg) {
    if (msg == NULL || !msg->has_bgpls_attr) {
        return;
    }
    bgpkt_free(&msg->alloc, msg->bgpls_attr_tlvs);
    bgpkt_free(&msg->alloc, msg->bgpls_attr_block);
    msg->bgpls_attr_tlvs = NULL;
    msg->bgpls_attr_count = 0;
    msg->bgpls_attr_cap = 0;
    msg->bgpls_attr_raw_count = 0;
    msg->bgpls_attr_block = NULL;
    msg->has_bgpls_attr = 0;
    msg->bgpls_attr_view.tlvs = NULL;
    msg->bgpls_attr_view.tlv_count = 0;
    msg->bgpls_attr_view.raw_tlv_count = 0;
}

/* Free one BGP-LS NLRI list and every NLRI's owned block. */
static void free_bgpls_list(const bgpkt_allocator *alloc,
                            bgpkt_bgpls_nlri *list, size_t count,
                            uint8_t **blocks) {
    size_t i;
    for (i = 0; i < count; i++) {
        bgpkt_free(alloc, blocks[i]);
    }
    bgpkt_free(alloc, blocks);
    bgpkt_free(alloc, list);
}

void bgpkt_msg_count_mp_evpn_discarded(bgpkt_msg *msg, int reach) {
    if (reach) {
        msg->mp_reach_evpn_discarded++;
        sync_mp_reach_view(msg);
    } else {
        msg->mp_unreach_evpn_discarded++;
        sync_mp_unreach_view(msg);
    }
}

bgpkt_error bgpkt_msg_set_mp_raw(bgpkt_msg *msg, int reach, uint16_t afi,
                                 uint8_t safi, const uint8_t *nh,
                                 size_t nh_len, const uint8_t *raw,
                                 size_t raw_len) {
    bgpkt_error rc;
    uint8_t *copy = NULL;
    rc = bgpkt_msg_set_mp_header(msg, reach, afi, safi, nh, nh_len);
    if (rc != BGPKT_OK) {
        return rc;
    }
    if (raw_len > 0) {
        copy = bgpkt_alloc_copy_bytes(&msg->alloc, raw, raw_len);
        if (copy == NULL) {
            /* Roll the header back: a failed setter must not
             * change the message. */
            bgpkt_msg_clear_mp(msg, reach);
            return BGPKT_ERR_NOSPACE;
        }
    }
    if (reach) {
        msg->mp_reach_raw = copy;
        msg->mp_reach_raw_len = raw_len;
        sync_mp_reach_view(msg);
    } else {
        msg->mp_unreach_raw = copy;
        msg->mp_unreach_raw_len = raw_len;
        sync_mp_unreach_view(msg);
    }
    return BGPKT_OK;
}

/* Free one VPN entry list and every entry's owned label array. */
/* Free a labeled-unicast NLRI list and every entry's label copy. */
static void free_labeled_list(const bgpkt_allocator *alloc,
                              bgpkt_labeled4_nlri *list4, size_t count4,
                              bgpkt_labeled6_nlri *list6, size_t count6) {
    size_t i;
    for (i = 0; i < count4; i++) {
        bgpkt_free(alloc, (void *)list4[i].labels);
    }
    for (i = 0; i < count6; i++) {
        bgpkt_free(alloc, (void *)list6[i].labels);
    }
    bgpkt_free(alloc, list4);
    bgpkt_free(alloc, list6);
}

static void free_vpn_list(const bgpkt_allocator *alloc,
                          bgpkt_vpn4_nlri *list4, size_t count4,
                          bgpkt_vpn6_nlri *list6, size_t count6) {
    size_t i;
    for (i = 0; i < count4; i++) {
        bgpkt_free(alloc, (void *)list4[i].labels);
    }
    for (i = 0; i < count6; i++) {
        bgpkt_free(alloc, (void *)list6[i].labels);
    }
    bgpkt_free(alloc, list4);
    bgpkt_free(alloc, list6);
}

void bgpkt_msg_clear_mp(bgpkt_msg *msg, int reach) {
    if (reach) {
        bgpkt_free(&msg->alloc, msg->mp_reach_v4);
        bgpkt_free(&msg->alloc, msg->mp_reach_v6);
        free_vpn_list(&msg->alloc, msg->mp_reach_vpn4,
                      msg->mp_reach_vpn4_count, msg->mp_reach_vpn6,
                      msg->mp_reach_vpn6_count);
        bgpkt_free(&msg->alloc, msg->mp_reach_evpn);
        free_flowspec_list(&msg->alloc, msg->mp_reach_flowspec,
                           msg->mp_reach_flowspec_count,
                           msg->mp_reach_flowspec_blocks);
        free_bgpls_list(&msg->alloc, msg->mp_reach_bgpls,
                        msg->mp_reach_bgpls_count,
                        msg->mp_reach_bgpls_blocks);
        free_labeled_list(&msg->alloc, msg->mp_reach_labeled4,
                          msg->mp_reach_labeled4_count,
                          msg->mp_reach_labeled6,
                          msg->mp_reach_labeled6_count);
        bgpkt_free(&msg->alloc, msg->mp_reach_rtc);
        bgpkt_free(&msg->alloc, msg->mp_reach_raw);
        bgpkt_free(&msg->alloc, msg->mp_reach_nh_heap);
        msg->mp_reach_v4 = NULL;
        msg->mp_reach_v4_count = 0;
        msg->mp_reach_v4_cap = 0;
        msg->mp_reach_v6 = NULL;
        msg->mp_reach_v6_count = 0;
        msg->mp_reach_v6_cap = 0;
        msg->mp_reach_vpn4 = NULL;
        msg->mp_reach_vpn4_count = 0;
        msg->mp_reach_vpn4_cap = 0;
        msg->mp_reach_vpn6 = NULL;
        msg->mp_reach_vpn6_count = 0;
        msg->mp_reach_vpn6_cap = 0;
        msg->mp_reach_evpn = NULL;
        msg->mp_reach_evpn_count = 0;
        msg->mp_reach_evpn_cap = 0;
        msg->mp_reach_evpn_discarded = 0;
        msg->mp_reach_flowspec = NULL;
        msg->mp_reach_flowspec_count = 0;
        msg->mp_reach_flowspec_cap = 0;
        msg->mp_reach_flowspec_blocks = NULL;
        msg->mp_reach_flowspec_blocks_cap = 0;
        msg->mp_reach_bgpls = NULL;
        msg->mp_reach_bgpls_count = 0;
        msg->mp_reach_bgpls_cap = 0;
        msg->mp_reach_bgpls_discarded = 0;
        msg->mp_reach_bgpls_blocks = NULL;
        msg->mp_reach_bgpls_blocks_cap = 0;
        msg->mp_reach_labeled4 = NULL;
        msg->mp_reach_labeled4_count = 0;
        msg->mp_reach_labeled4_cap = 0;
        msg->mp_reach_labeled6 = NULL;
        msg->mp_reach_labeled6_count = 0;
        msg->mp_reach_labeled6_cap = 0;
        msg->mp_reach_rtc = NULL;
        msg->mp_reach_rtc_count = 0;
        msg->mp_reach_rtc_cap = 0;
        msg->mp_reach_raw = NULL;
        msg->mp_reach_raw_len = 0;
        msg->mp_reach_nh_heap = NULL;
        msg->mp_reach_nh_len = 0;
        msg->has_mp_reach = 0;
        memset(&msg->mp_reach_view, 0, sizeof(msg->mp_reach_view));
    } else {
        bgpkt_free(&msg->alloc, msg->mp_unreach_v4);
        bgpkt_free(&msg->alloc, msg->mp_unreach_v6);
        free_vpn_list(&msg->alloc, msg->mp_unreach_vpn4,
                      msg->mp_unreach_vpn4_count, msg->mp_unreach_vpn6,
                      msg->mp_unreach_vpn6_count);
        bgpkt_free(&msg->alloc, msg->mp_unreach_evpn);
        free_flowspec_list(&msg->alloc, msg->mp_unreach_flowspec,
                           msg->mp_unreach_flowspec_count,
                           msg->mp_unreach_flowspec_blocks);
        free_bgpls_list(&msg->alloc, msg->mp_unreach_bgpls,
                        msg->mp_unreach_bgpls_count,
                        msg->mp_unreach_bgpls_blocks);
        free_labeled_list(&msg->alloc, msg->mp_unreach_labeled4,
                          msg->mp_unreach_labeled4_count,
                          msg->mp_unreach_labeled6,
                          msg->mp_unreach_labeled6_count);
        bgpkt_free(&msg->alloc, msg->mp_unreach_rtc);
        bgpkt_free(&msg->alloc, msg->mp_unreach_raw);
        msg->mp_unreach_v4 = NULL;
        msg->mp_unreach_v4_count = 0;
        msg->mp_unreach_v4_cap = 0;
        msg->mp_unreach_v6 = NULL;
        msg->mp_unreach_v6_count = 0;
        msg->mp_unreach_v6_cap = 0;
        msg->mp_unreach_vpn4 = NULL;
        msg->mp_unreach_vpn4_count = 0;
        msg->mp_unreach_vpn4_cap = 0;
        msg->mp_unreach_vpn6 = NULL;
        msg->mp_unreach_vpn6_count = 0;
        msg->mp_unreach_vpn6_cap = 0;
        msg->mp_unreach_evpn = NULL;
        msg->mp_unreach_evpn_count = 0;
        msg->mp_unreach_evpn_cap = 0;
        msg->mp_unreach_evpn_discarded = 0;
        msg->mp_unreach_flowspec = NULL;
        msg->mp_unreach_flowspec_count = 0;
        msg->mp_unreach_flowspec_cap = 0;
        msg->mp_unreach_flowspec_blocks = NULL;
        msg->mp_unreach_flowspec_blocks_cap = 0;
        msg->mp_unreach_bgpls = NULL;
        msg->mp_unreach_bgpls_count = 0;
        msg->mp_unreach_bgpls_cap = 0;
        msg->mp_unreach_bgpls_discarded = 0;
        msg->mp_unreach_bgpls_blocks = NULL;
        msg->mp_unreach_bgpls_blocks_cap = 0;
        msg->mp_unreach_labeled4 = NULL;
        msg->mp_unreach_labeled4_count = 0;
        msg->mp_unreach_labeled4_cap = 0;
        msg->mp_unreach_labeled6 = NULL;
        msg->mp_unreach_labeled6_count = 0;
        msg->mp_unreach_labeled6_cap = 0;
        msg->mp_unreach_rtc = NULL;
        msg->mp_unreach_rtc_count = 0;
        msg->mp_unreach_rtc_cap = 0;
        msg->mp_unreach_raw = NULL;
        msg->mp_unreach_raw_len = 0;
        msg->has_mp_unreach = 0;
        memset(&msg->mp_unreach_view, 0, sizeof(msg->mp_unreach_view));
    }
}

void bgpkt_msg_free_mp(bgpkt_msg *msg) {
    bgpkt_msg_clear_mp(msg, 1);
    bgpkt_msg_clear_mp(msg, 0);
}

int bgpkt_msg_mp_has_nlri(const bgpkt_msg *msg, int reach) {
    if (reach) {
        return msg->mp_reach_v4_count > 0 ||
               msg->mp_reach_v6_count > 0 ||
               msg->mp_reach_vpn4_count > 0 ||
               msg->mp_reach_vpn6_count > 0 ||
               msg->mp_reach_evpn_count > 0 ||
               msg->mp_reach_evpn_discarded > 0 ||
               msg->mp_reach_flowspec_count > 0 ||
               msg->mp_reach_bgpls_count > 0 ||
               msg->mp_reach_bgpls_discarded > 0 ||
               msg->mp_reach_labeled4_count > 0 ||
               msg->mp_reach_labeled6_count > 0 ||
               msg->mp_reach_rtc_count > 0 ||
               msg->mp_reach_raw_len > 0;
    }
    return msg->mp_unreach_v4_count > 0 ||
           msg->mp_unreach_v6_count > 0 ||
           msg->mp_unreach_vpn4_count > 0 ||
           msg->mp_unreach_vpn6_count > 0 ||
           msg->mp_unreach_evpn_count > 0 ||
           msg->mp_unreach_evpn_discarded > 0 ||
           msg->mp_unreach_flowspec_count > 0 ||
           msg->mp_unreach_bgpls_count > 0 ||
           msg->mp_unreach_bgpls_discarded > 0 ||
           msg->mp_unreach_labeled4_count > 0 ||
           msg->mp_unreach_labeled6_count > 0 ||
           msg->mp_unreach_rtc_count > 0 ||
           msg->mp_unreach_raw_len > 0;
}

uint8_t bgpkt_attr_flags_for_len(uint8_t flags, size_t len) {
    if (len > 255) {
        return (uint8_t)(flags | 0x10u);
    }
    return flags;
}

bgpkt_error bgpkt_capability_length_check(uint8_t code, size_t len) {
    switch (code) {
    case 1: /* Multiprotocol Extensions: AFI(2) + reserved(1) + SAFI(1) */
        return len == 4 ? BGPKT_OK : BGPKT_ERR_BAD_CAPABILITY;
    case 2: /* Route Refresh (RFC 2918) */
        return len == 0 ? BGPKT_OK : BGPKT_ERR_BAD_CAPABILITY;
    case 65: /* 4-octet AS (RFC 6793) */
        return len == 4 ? BGPKT_OK : BGPKT_ERR_BAD_CAPABILITY;
    case 128: /* Route Refresh (Cisco) */
        return len == 0 ? BGPKT_OK : BGPKT_ERR_BAD_CAPABILITY;
    default:
        return BGPKT_OK;
    }
}

int bgpkt_attr_is_typed(uint8_t type) {
    return (type >= 1 && type <= 7) || type == 14 || type == 15 ||
           type == 29;
}

uint8_t bgpkt_attr_expected_flags(uint8_t type) {
    switch (type) {
    case 1: /* ORIGIN: well-known mandatory (transitive) */
        return 0x40;
    case 2: /* AS_PATH: well-known mandatory (transitive) */
        return 0x40;
    case 3: /* NEXT_HOP: well-known mandatory (transitive) */
        return 0x40;
    case 4: /* MULTI_EXIT_DISC: optional non-transitive */
        return 0x80;
    case 5: /* LOCAL_PREF: well-known discretionary */
        return 0x40;
    case 6: /* ATOMIC_AGGREGATE: well-known discretionary */
        return 0x40;
    case 7: /* AGGREGATOR: optional transitive */
        return 0xC0;
    case 14: /* MP_REACH_NLRI: optional non-transitive (RFC 4760 3) */
    case 15: /* MP_UNREACH_NLRI: optional non-transitive (RFC 4760 4) */
    case 29: /* BGP-LS Attribute: optional non-transitive (RFC 9552) */
        return 0x80;
    default:
        return 0x00;
    }
}
