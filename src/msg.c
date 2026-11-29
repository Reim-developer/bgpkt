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
    bgpkt_free(&msg->alloc, msg->notif_data);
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
    return type >= 1 && type <= 7;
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
    default:
        return 0x00;
    }
}
