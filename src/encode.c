/* bgpkt encode: message to wire bytes (RFC 4271 4.1-4.3).
 *
 * Encode is a validation pass too: the message is re-checked against
 * the wire rules (required attributes when NLRI is present, no
 * duplicates, prefix rules) and any violation fails with an error
 * code instead of emitting bad bytes. A builder-built message that
 * passes its setters always encodes; a decoded message always
 * re-encodes to the exact input bytes.
 */
#include "internal.h"

#include <string.h>

#define BGPKT_HEADER_LEN 19
#define BGPKT_MAX_LEN 4096

/* Length of one encoded attribute (header + value). */
static size_t attr_encoded_len(const bgpkt_raw_attr *attr) {
    size_t header = (attr->flags & 0x10u) != 0 ? 4 : 3;
    return header + attr->len;
}

/* Length of one encoded prefix. */
static size_t prefix_encoded_len(const bgpkt_prefix *prefix) {
    return 1u + (size_t)((prefix->len + 7) / 8);
}

/* Length of one encoded optional parameter. */
static size_t param_encoded_len(const bgpkt_raw_param *param) {
    return 2u + param->len;
}

static bgpkt_error encode_validate_update(const bgpkt_msg *msg) {
    size_t i;
    size_t j;
    for (i = 0; i < msg->withdrawn_count; i++) {
        if (bgpkt_prefix_validate(&msg->withdrawn[i]) != BGPKT_OK) {
            return BGPKT_ERR_BAD_PREFIX;
        }
    }
    for (i = 0; i < msg->nlri_count; i++) {
        if (bgpkt_prefix_validate(&msg->nlri[i]) != BGPKT_OK) {
            return BGPKT_ERR_BAD_PREFIX;
        }
    }
    for (i = 0; i < msg->attr_count; i++) {
        for (j = i + 1; j < msg->attr_count; j++) {
            if (msg->attrs[i].type == msg->attrs[j].type) {
                return BGPKT_ERR_DUPLICATE_ATTRIBUTE;
            }
        }
        if ((msg->attrs[i].flags & 0x0Fu) != 0) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
        if ((msg->attrs[i].flags & 0x10u) == 0) {
            /* A one-octet length field holds at most 255. */
            if (msg->attrs[i].len > 255) {
                return BGPKT_ERR_BAD_ATTRIBUTE;
            }
        } else if (msg->attrs[i].len > 65535) {
            /* A two-octet length field holds at most 65,535. */
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
    }
    if (msg->nlri_count > 0) {
        if (!msg->has_origin || !msg->has_as_path ||
            !msg->has_next_hop) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
    }
    if (bgpkt_msg_mp_has_nlri(msg, 1)) {
        /* RFC 4760 section 3: MP_REACH_NLRI requires ORIGIN and
         * AS_PATH (an empty MP_REACH, the End-of-RIB marker, is
         * exempt). */
        if (!msg->has_origin || !msg->has_as_path) {
            return BGPKT_ERR_BAD_ATTRIBUTE;
        }
    }
    return BGPKT_OK;
}

static bgpkt_error encode_validate_open(const bgpkt_msg *msg) {
    size_t i;
    size_t j;
    if (msg->hold_time == 1 || msg->hold_time == 2) {
        return BGPKT_ERR_BAD_HOLD_TIME;
    }
    if (msg->router_id[0] == 0 && msg->router_id[1] == 0 &&
        msg->router_id[2] == 0 && msg->router_id[3] == 0) {
        return BGPKT_ERR_INVALID;
    }
    for (i = 0; i < msg->param_count; i++) {
        if (msg->params[i].type == 2) {
            size_t pos = 0;
            while (pos + 2 <= msg->params[i].len) {
                uint8_t code = msg->params[i].value[pos];
                size_t clen = msg->params[i].value[pos + 1];
                bgpkt_error rc;
                if (pos + 2 + clen > msg->params[i].len) {
                    return BGPKT_ERR_BAD_CAPABILITY;
                }
                rc = bgpkt_capability_length_check(code, clen);
                if (rc != BGPKT_OK) {
                    return rc;
                }
                pos += 2 + clen;
            }
            if (pos != msg->params[i].len) {
                return BGPKT_ERR_BAD_CAPABILITY;
            }
        }
    }
    (void)j;
    return BGPKT_OK;
}

static void encode_prefix(uint8_t *dst, const bgpkt_prefix *prefix) {
    size_t nbytes = (size_t)((prefix->len + 7) / 8);
    size_t i;
    dst[0] = prefix->len;
    for (i = 0; i < nbytes; i++) {
        dst[1 + i] = prefix->addr[i];
    }
}

bgpkt_error bgpkt_encode(const bgpkt_msg *msg,
                         const bgpkt_allocator *alloc, uint8_t **out,
                         size_t *out_len) {
    bgpkt_allocator a;
    size_t body_len = 0;
    size_t total;
    size_t i;
    size_t pos;
    uint8_t *buf;
    bgpkt_error rc;
    if (msg == NULL || out == NULL || out_len == NULL) {
        return BGPKT_ERR_INVALID;
    }
    *out = NULL;
    *out_len = 0;
    if (bgpkt_alloc_init(&a, alloc) != 0) {
        return BGPKT_ERR_INVALID;
    }
    switch (msg->kind) {
    case BGPKT_MSG_KEEPALIVE:
        body_len = 0;
        break;
    case BGPKT_MSG_NOTIFICATION:
        body_len = 2 + msg->notif_data_len;
        break;
    case BGPKT_MSG_ROUTE_REFRESH:
        body_len = 4;
        break;
    case BGPKT_MSG_OPEN:
        rc = encode_validate_open(msg);
        if (rc != BGPKT_OK) {
            return rc;
        }
        body_len = 10;
        for (i = 0; i < msg->param_count; i++) {
            body_len += param_encoded_len(&msg->params[i]);
        }
        break;
    case BGPKT_MSG_UPDATE:
        rc = encode_validate_update(msg);
        if (rc != BGPKT_OK) {
            return rc;
        }
        body_len = 2 + 2;
        for (i = 0; i < msg->withdrawn_count; i++) {
            body_len += prefix_encoded_len(&msg->withdrawn[i]);
        }
        for (i = 0; i < msg->attr_count; i++) {
            body_len += attr_encoded_len(&msg->attrs[i]);
        }
        for (i = 0; i < msg->nlri_count; i++) {
            body_len += prefix_encoded_len(&msg->nlri[i]);
        }
        break;
    default:
        return BGPKT_ERR_INVALID;
    }
    total = BGPKT_HEADER_LEN + body_len;
    if (total > BGPKT_MAX_LEN) {
        return BGPKT_ERR_BAD_LENGTH;
    }
    buf = (uint8_t *)bgpkt_alloc(&a, total);
    if (buf == NULL) {
        return BGPKT_ERR_NOSPACE;
    }
    memset(buf, 0xFF, 16);
    bgpkt_wr_u16(buf + 16, (uint16_t)total);
    buf[18] = (uint8_t)msg->kind;
    pos = BGPKT_HEADER_LEN;
    switch (msg->kind) {
    case BGPKT_MSG_OPEN: {
        size_t opt_len = 0;
        for (i = 0; i < msg->param_count; i++) {
            opt_len += param_encoded_len(&msg->params[i]);
        }
        if (opt_len > 255) {
            /* Optional parameters longer than 255 bytes need the
             * extended form (RFC 9072), which v0.1.0 does not emit. */
            bgpkt_free(&a, buf);
            return BGPKT_ERR_BAD_LENGTH;
        }
        buf[pos] = 4;
        bgpkt_wr_u16(buf + pos + 1, msg->my_as);
        bgpkt_wr_u16(buf + pos + 3, msg->hold_time);
        memcpy(buf + pos + 5, msg->router_id, 4);
        buf[pos + 9] = (uint8_t)opt_len;
        pos += 10;
        for (i = 0; i < msg->param_count; i++) {
            buf[pos] = msg->params[i].type;
            buf[pos + 1] = (uint8_t)msg->params[i].len;
            if (msg->params[i].len > 0) {
                memcpy(buf + pos + 2, msg->params[i].value,
                       msg->params[i].len);
            }
            pos += 2 + msg->params[i].len;
        }
        break;
    }
    case BGPKT_MSG_UPDATE: {
        size_t wlen = 0;
        size_t alen = 0;
        for (i = 0; i < msg->withdrawn_count; i++) {
            wlen += prefix_encoded_len(&msg->withdrawn[i]);
        }
        for (i = 0; i < msg->attr_count; i++) {
            alen += attr_encoded_len(&msg->attrs[i]);
        }
        bgpkt_wr_u16(buf + pos, (uint16_t)wlen);
        pos += 2;
        for (i = 0; i < msg->withdrawn_count; i++) {
            encode_prefix(buf + pos, &msg->withdrawn[i]);
            pos += prefix_encoded_len(&msg->withdrawn[i]);
        }
        bgpkt_wr_u16(buf + pos, (uint16_t)alen);
        pos += 2;
        for (i = 0; i < msg->attr_count; i++) {
            const bgpkt_raw_attr *attr = &msg->attrs[i];
            buf[pos] = attr->flags;
            buf[pos + 1] = attr->type;
            if ((attr->flags & 0x10u) != 0) {
                bgpkt_wr_u16(buf + pos + 2, (uint16_t)attr->len);
                if (attr->len > 0) {
                    memcpy(buf + pos + 4, attr->value, attr->len);
                }
                pos += 4 + attr->len;
            } else {
                buf[pos + 2] = (uint8_t)attr->len;
                if (attr->len > 0) {
                    memcpy(buf + pos + 3, attr->value, attr->len);
                }
                pos += 3 + attr->len;
            }
        }
        for (i = 0; i < msg->nlri_count; i++) {
            encode_prefix(buf + pos, &msg->nlri[i]);
            pos += prefix_encoded_len(&msg->nlri[i]);
        }
        break;
    }
    case BGPKT_MSG_NOTIFICATION:
        buf[pos] = msg->notif_code;
        buf[pos + 1] = msg->notif_subcode;
        if (msg->notif_data_len > 0) {
            memcpy(buf + pos + 2, msg->notif_data, msg->notif_data_len);
        }
        pos += 2 + msg->notif_data_len;
        break;
    case BGPKT_MSG_ROUTE_REFRESH:
        bgpkt_wr_u16(buf + pos, msg->rr_afi);
        buf[pos + 2] = msg->rr_subtype;
        buf[pos + 3] = msg->rr_safi;
        pos += 4;
        break;
    default:
        break;
    }
    (void)pos;
    *out = buf;
    *out_len = total;
    return BGPKT_OK;
}
