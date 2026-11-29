/* bgpkt OPEN accessors and capability builders (RFC 4271 4.2).
 *
 * Capabilities live inside type-2 optional parameters. The message
 * stores the parameters verbatim and a materialized capability list
 * (owned value copies) built from them, so the capability accessors
 * return borrowed views that stay valid until the message is freed.
 * bgpkt_open_add_capability appends to the last type-2 optional
 * parameter (or creates one) and to the capability list together.
 */
#include "internal.h"

#include <string.h>

uint16_t bgpkt_open_my_as(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->my_as;
}

uint16_t bgpkt_open_hold_time(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->hold_time;
}

const uint8_t *bgpkt_open_router_id(const bgpkt_msg *msg) {
    return msg == NULL ? NULL : msg->router_id;
}

size_t bgpkt_open_opt_param_count(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->param_count;
}

const bgpkt_opt_param *bgpkt_open_opt_param_at(const bgpkt_msg *msg,
                                               size_t i) {
    /* The stored parameter and the public view have the same layout:
     * type, value pointer, length. */
    if (msg == NULL || i >= msg->param_count) {
        return NULL;
    }
    return (const bgpkt_opt_param *)&msg->params[i];
}

size_t bgpkt_open_capability_count(const bgpkt_msg *msg) {
    return msg == NULL ? 0 : msg->cap_count;
}

const bgpkt_capability *bgpkt_open_capability_at(const bgpkt_msg *msg,
                                                 size_t i) {
    /* The stored capability and the public view have the same layout:
     * code, value pointer, length. */
    if (msg == NULL || i >= msg->cap_count) {
        return NULL;
    }
    return (const bgpkt_capability *)&msg->caps[i];
}

int bgpkt_open_has_capability(const bgpkt_msg *msg, uint8_t code) {
    size_t i;
    if (msg == NULL) {
        return 0;
    }
    for (i = 0; i < msg->cap_count; i++) {
        if (msg->caps[i].code == code) {
            return 1;
        }
    }
    return 0;
}

const uint8_t *bgpkt_open_capability_value(const bgpkt_msg *msg,
                                           uint8_t code, size_t *len) {
    size_t i;
    if (len != NULL) {
        *len = 0;
    }
    if (msg == NULL) {
        return NULL;
    }
    for (i = 0; i < msg->cap_count; i++) {
        if (msg->caps[i].code == code) {
            if (len != NULL) {
                *len = msg->caps[i].len;
            }
            return msg->caps[i].value;
        }
    }
    return NULL;
}

int bgpkt_open_as4(const bgpkt_msg *msg, uint32_t *as_out) {
    size_t len = 0;
    const uint8_t *v;
    if (msg == NULL || as_out == NULL) {
        return 0;
    }
    v = bgpkt_open_capability_value(msg, 65, &len);
    if (v == NULL || len != 4) {
        return 0;
    }
    *as_out = bgpkt_rd_u32(v);
    return 1;
}

uint32_t bgpkt_open_effective_as(const bgpkt_msg *msg) {
    uint32_t as4 = 0;
    if (msg == NULL) {
        return 0;
    }
    if (bgpkt_open_as4(msg, &as4)) {
        return as4;
    }
    return msg->my_as;
}

bgpkt_error bgpkt_open_add_capability(bgpkt_msg *msg, uint8_t code,
                                      const uint8_t *value,
                                      size_t value_len) {
    bgpkt_error rc;
    bgpkt_raw_param *param = NULL;
    size_t i;
    uint8_t *grown;
    if (msg == NULL) {
        return BGPKT_ERR_INVALID;
    }
    if (msg->kind != BGPKT_MSG_OPEN) {
        return BGPKT_ERR_INVALID;
    }
    if (value_len > 255) {
        return BGPKT_ERR_BAD_CAPABILITY;
    }
    rc = bgpkt_capability_length_check(code, value_len);
    if (rc != BGPKT_OK) {
        return rc;
    }
    if (value == NULL && value_len != 0) {
        return BGPKT_ERR_INVALID;
    }
    /* Append to the last type-2 parameter, so new capabilities go
     * after all existing ones. */
    for (i = 0; i < msg->param_count; i++) {
        if (msg->params[i].type == 2) {
            param = &msg->params[i];
        }
    }
    {
        int created = param == NULL;
        size_t old_len = 0;
        if (param == NULL) {
            rc = bgpkt_msg_add_param(msg, 2, NULL, 0);
            if (rc != BGPKT_OK) {
                return rc;
            }
            param = &msg->params[msg->param_count - 1];
        }
        old_len = param->len;
        grown = (uint8_t *)bgpkt_realloc(&msg->alloc, param->value,
                                         param->len + 2 + value_len);
        if (grown == NULL) {
            /* Roll back a parameter this call created: a failed
             * setter must not change the message. */
            if (created) {
                bgpkt_free(&msg->alloc, param->value);
                msg->param_count--;
            }
            return BGPKT_ERR_NOSPACE;
        }
        param->value = grown;
        param->value[param->len] = code;
        param->value[param->len + 1] = (uint8_t)value_len;
        if (value_len > 0) {
            memcpy(param->value + param->len + 2, value, value_len);
        }
        param->len += 2 + value_len;
        rc = bgpkt_msg_add_cap(msg, code, value, value_len);
        if (rc != BGPKT_OK) {
            /* Roll back the parameter bytes too: without the cap
             * entry the message's view and its wire form would
             * disagree. */
            param->len = old_len;
            if (created) {
                bgpkt_free(&msg->alloc, param->value);
                msg->param_count--;
            }
            return rc;
        }
    }
    return BGPKT_OK;
}

bgpkt_error bgpkt_open_add_capability_as4(bgpkt_msg *msg, uint32_t as4) {
    uint8_t value[4];
    bgpkt_wr_u32(value, as4);
    return bgpkt_open_add_capability(msg, 65, value, sizeof(value));
}

bgpkt_error bgpkt_open_add_capability_mp(bgpkt_msg *msg, uint16_t afi,
                                         uint8_t safi) {
    uint8_t value[4];
    bgpkt_wr_u16(value, afi);
    value[2] = 0; /* reserved: RFC 4760 section 8, set to 0 */
    value[3] = safi;
    return bgpkt_open_add_capability(msg, 1, value, sizeof(value));
}

int bgpkt_open_has_mp(const bgpkt_msg *msg, uint16_t afi, uint8_t safi) {
    size_t i;
    if (msg == NULL) {
        return 0;
    }
    for (i = 0; i < msg->cap_count; i++) {
        if (msg->caps[i].code == 1 && msg->caps[i].len == 4 &&
            bgpkt_rd_u16(msg->caps[i].value) == afi &&
            msg->caps[i].value[3] == safi) {
            return 1;
        }
    }
    return 0;
}
