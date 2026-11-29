/* bgpkt-dump: decode one BGP message and print it in readable form.
 *
 * Usage: bgpkt-dump <hex-string> | bgpkt-dump -f <binary-file>
 *
 * Exit 0 when the message decodes, 1 on a decode error (the error
 * code, offset and message are printed).
 *
 * Plain ISO C99 only: no POSIX calls, so this builds under MSVC on
 * Windows CI as well as gcc/clang.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bgpkt.h"

static void print_prefix(const bgpkt_prefix *p) {
    printf("%u.%u.%u.%u/%u", p->addr[0], p->addr[1], p->addr[2],
           p->addr[3], p->len);
}

/* IPv6 addresses print as 32 lowercase hex digits: no RFC 5952
 * compressor in ISO C99. */
static void print_prefix6(const bgpkt_prefix6 *p) {
    size_t i;
    for (i = 0; i < 16; i++) {
        printf("%02x", p->addr[i]);
    }
    printf("/%u", p->len);
}

static void print_hex(const uint8_t *bytes, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        printf("%02x", bytes[i]);
    }
}

static void print_rd(const bgpkt_rd *rd) {
    printf("%04x", rd->type);
    print_hex(rd->value, 6);
}

static void print_label(const bgpkt_mpls_label *label) {
    printf("%u:%u:%d", label->label, label->traffic_class,
           label->bottom_of_stack ? 1 : 0);
}

static void print_vpn4(const bgpkt_vpn4_nlri *e) {
    size_t i;
    printf("    mp_nlri vpn4 ");
    if (e->label_count == 0) {
        printf("-");
    } else {
        for (i = 0; i < e->label_count; i++) {
            printf("%s", i == 0 ? "" : "+");
            print_label(&e->labels[i]);
        }
    }
    printf(" rd=");
    print_rd(&e->rd);
    printf(" ");
    print_prefix(&e->prefix);
    printf("\n");
}

static void print_vpn6(const bgpkt_vpn6_nlri *e) {
    size_t i;
    printf("    mp_nlri vpn6 ");
    if (e->label_count == 0) {
        printf("-");
    } else {
        for (i = 0; i < e->label_count; i++) {
            printf("%s", i == 0 ? "" : "+");
            print_label(&e->labels[i]);
        }
    }
    printf(" rd=");
    print_rd(&e->rd);
    printf(" ");
    print_prefix6(&e->prefix);
    printf("\n");
}

static void print_ip(const uint8_t *ip, uint8_t len) {
    if (len == 4) {
        printf("%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    } else if (len == 16) {
        print_hex(ip, 16);
    } else {
        printf("-");
    }
}

static void print_evpn(const bgpkt_evpn_route *r) {
    printf("    mp_nlri evpn type=%u rd=", r->type);
    switch (r->type) {
    case 1:
        print_rd(&r->u.ead.rd);
        printf(" esi=");
        print_hex(r->u.ead.esi, 10);
        if (r->u.ead.ethernet_tag == 0xFFFFFFFFu) {
            printf(" tag=MAX_ET");
        } else {
            printf(" tag=%u", r->u.ead.ethernet_tag);
        }
        printf(" label=");
        print_label(&r->u.ead.label);
        break;
    case 2:
        print_rd(&r->u.mac_ip.rd);
        printf(" esi=");
        print_hex(r->u.mac_ip.esi, 10);
        printf(" tag=%u mac=", r->u.mac_ip.ethernet_tag);
        print_hex(r->u.mac_ip.mac, 6);
        printf(" ip=");
        print_ip(r->u.mac_ip.ip, r->u.mac_ip.ip_len);
        printf(" label1=");
        print_label(&r->u.mac_ip.label1);
        if (r->u.mac_ip.label2_present) {
            printf(" label2=");
            print_label(&r->u.mac_ip.label2);
        }
        break;
    case 3:
        print_rd(&r->u.imet.rd);
        printf(" tag=%u orig=", r->u.imet.ethernet_tag);
        print_ip(r->u.imet.originator_ip, r->u.imet.originator_ip_len);
        break;
    case 4:
        print_rd(&r->u.es.rd);
        printf(" esi=");
        print_hex(r->u.es.esi, 10);
        printf(" orig=");
        print_ip(r->u.es.originator_ip, r->u.es.originator_ip_len);
        break;
    case 5:
        print_rd(&r->u.ip_prefix.rd);
        printf(" esi=");
        print_hex(r->u.ip_prefix.esi, 10);
        printf(" tag=%u pfx=", r->u.ip_prefix.ethernet_tag);
        if (r->u.ip_prefix.prefix_is_v6) {
            print_hex(r->u.ip_prefix.prefix_addr, 16);
        } else {
            printf("%u.%u.%u.%u", r->u.ip_prefix.prefix_addr[0],
                   r->u.ip_prefix.prefix_addr[1],
                   r->u.ip_prefix.prefix_addr[2],
                   r->u.ip_prefix.prefix_addr[3]);
        }
        printf("/%u gw=", r->u.ip_prefix.prefix_len);
        print_ip(r->u.ip_prefix.gateway, r->u.ip_prefix.gateway_len);
        printf(" label=");
        print_label(&r->u.ip_prefix.label);
        break;
    case 6:
        print_rd(&r->u.smet.rd);
        printf(" tag=%u src=", r->u.smet.ethernet_tag);
        print_ip(r->u.smet.source_ip, r->u.smet.source_ip_len);
        printf(" grp=");
        print_ip(r->u.smet.group_ip, r->u.smet.group_ip_len);
        printf(" orig=");
        print_ip(r->u.smet.originator_ip, r->u.smet.originator_ip_len);
        printf(" flags=%02x", r->u.smet.flags);
        break;
    default:
        printf("?");
        break;
    }
    printf("\n");
}

static void print_flowspec_rule(const bgpkt_flowspec_rule *rule) {
    size_t i;
    size_t j;
    printf("    mp_nlri flowspec ");
    for (i = 0; i < rule->component_count; i++) {
        const bgpkt_flowspec_component *c = &rule->components[i];
        if (i > 0) {
            printf(";");
        }
        printf("%u:", c->type);
        if (c->type == 1 || c->type == 2) {
            if (c->prefix_is_v6) {
                print_hex(c->prefix_addr, 16);
                printf("/%u@%u", c->prefix_len, c->prefix_offset);
            } else {
                printf("%u.%u.%u.%u/%u", c->prefix_addr[0],
                       c->prefix_addr[1], c->prefix_addr[2],
                       c->prefix_addr[3], c->prefix_len);
            }
        } else if (c->type == 9 || c->type == 12) {
            for (j = 0; j < c->bitmask_count; j++) {
                const bgpkt_flowspec_bitmask *t = &c->bitmask[j];
                if (j == 0) {
                    if (t->and_bit) {
                        printf("&");
                    }
                } else {
                    printf("%s", t->and_bit ? "&" : "|");
                }
                if (t->not_bit) {
                    printf("!");
                }
                printf("%s0x%04x", t->match_bit ? "*" : "+",
                       t->value);
            }
        } else {
            for (j = 0; j < c->numeric_count; j++) {
                const bgpkt_flowspec_numeric *t = &c->numeric[j];
                const char *cmp;
                if (j == 0) {
                    if (t->and_bit) {
                        printf("&");
                    }
                } else {
                    printf("%s", t->and_bit ? "&" : "|");
                }
                if (t->lt && t->gt && t->eq) {
                    cmp = "<=>";
                } else if (t->lt && t->eq) {
                    cmp = "<=";
                } else if (t->gt && t->eq) {
                    cmp = ">=";
                } else if (t->lt && t->gt) {
                    cmp = "<>";
                } else if (t->lt) {
                    cmp = "<";
                } else if (t->gt) {
                    cmp = ">";
                } else if (t->eq) {
                    cmp = "=";
                } else {
                    cmp = "~";
                }
                printf("%s%llu", cmp,
                       (unsigned long long)t->value);
            }
        }
    }
    printf("\n");
}

static void print_as_path(const bgpkt_as_path *path) {
    size_t i;
    size_t j;
    if (path == NULL) {
        printf("(absent)");
        return;
    }
    printf("%s", path->as4 ? "4-octet " : "");
    for (i = 0; i < path->count; i++) {
        printf("%s{", path->segments[i].type == BGPKT_AS_SET ? "SET "
                                                             : "SEQ ");
        for (j = 0; j < path->segments[i].count; j++) {
            printf("%s%u", j == 0 ? "" : " ",
                   path->segments[i].asns[j]);
        }
        printf("} ");
    }
    if (path->count == 0) {
        printf("(empty)");
    }
}

static void dump_open(const bgpkt_msg *msg) {
    const uint8_t *rid = bgpkt_open_router_id(msg);
    size_t i;
    printf("OPEN my_as=%u hold=%u router_id=%u.%u.%u.%u\n",
           bgpkt_open_my_as(msg), bgpkt_open_hold_time(msg), rid[0],
           rid[1], rid[2], rid[3]);
    printf("  effective_as=%u\n", bgpkt_open_effective_as(msg));
    for (i = 0; i < bgpkt_open_opt_param_count(msg); i++) {
        const bgpkt_opt_param *param = bgpkt_open_opt_param_at(msg, i);
        printf("  opt_param type=%u len=%u value=", param->type,
               (unsigned)param->len);
        print_hex(param->value, param->len);
        printf("\n");
    }
    for (i = 0; i < bgpkt_open_capability_count(msg); i++) {
        const bgpkt_capability *cap = bgpkt_open_capability_at(msg, i);
        printf("  capability code=%u len=%u value=", cap->code,
               (unsigned)cap->len);
        print_hex(cap->value, cap->len);
        printf("\n");
    }
}

static void dump_update(const bgpkt_msg *msg) {
    size_t i;
    uint8_t origin = 0;
    uint32_t v = 0;
    uint32_t as = 0;
    uint8_t addr[4];
    const bgpkt_mp_reach *reach;
    const bgpkt_mp_unreach *unreach;
    printf("UPDATE withdrawn=%u nlri=%u attrs=%u\n",
           (unsigned)bgpkt_update_withdrawn_count(msg),
           (unsigned)bgpkt_update_nlri_count(msg),
           (unsigned)bgpkt_update_attr_count(msg));
    for (i = 0; i < bgpkt_update_withdrawn_count(msg); i++) {
        printf("  withdraw ");
        print_prefix(bgpkt_update_withdrawn_at(msg, i));
        printf("\n");
    }
    if (bgpkt_update_origin(msg, &origin)) {
        printf("  ORIGIN %u\n", origin);
    }
    printf("  AS_PATH ");
    print_as_path(bgpkt_update_as_path(msg));
    printf("\n");
    if (bgpkt_update_next_hop(msg) != NULL) {
        const uint8_t *nh = bgpkt_update_next_hop(msg);
        printf("  NEXT_HOP %u.%u.%u.%u\n", nh[0], nh[1], nh[2], nh[3]);
    }
    if (bgpkt_update_med(msg, &v)) {
        printf("  MULTI_EXIT_DISC %u\n", v);
    }
    if (bgpkt_update_local_pref(msg, &v)) {
        printf("  LOCAL_PREF %u\n", v);
    }
    if (bgpkt_update_atomic_aggregate(msg)) {
        printf("  ATOMIC_AGGREGATE\n");
    }
    if (bgpkt_update_aggregator(msg, &as, addr)) {
        printf("  AGGREGATOR %u %u.%u.%u.%u\n", as, addr[0], addr[1],
               addr[2], addr[3]);
    }
    reach = bgpkt_update_mp_reach(msg);
    if (reach != NULL) {
        printf("  MP_REACH_NLRI afi=%u safi=%u nh_len=%u nh=",
               reach->afi, reach->safi, (unsigned)reach->next_hop_len);
        print_hex(reach->next_hop, reach->next_hop_len);
        if (reach->link_local_next_hop != NULL) {
            printf(" link_local=");
            print_hex(reach->link_local_next_hop, 16);
        }
        printf("\n");
        for (i = 0; i < reach->v4_count; i++) {
            printf("    mp_nlri ");
            print_prefix(&reach->v4[i]);
            printf("\n");
        }
        for (i = 0; i < reach->v6_count; i++) {
            printf("    mp_nlri ");
            print_prefix6(&reach->v6[i]);
            printf("\n");
        }
        for (i = 0; i < reach->vpn4_count; i++) {
            print_vpn4(&reach->vpn4[i]);
        }
        for (i = 0; i < reach->vpn6_count; i++) {
            print_vpn6(&reach->vpn6[i]);
        }
        for (i = 0; i < reach->evpn_count; i++) {
            print_evpn(&reach->evpn[i]);
        }
        if (reach->evpn_discarded > 0) {
            printf("    mp_nlri evpn_discarded=%u\n",
                   (unsigned)reach->evpn_discarded);
        }
        for (i = 0; i < reach->flowspec_count; i++) {
            print_flowspec_rule(&reach->flowspec[i]);
        }
        if (reach->raw_len > 0) {
            printf("    mp_nlri_raw len=%u value=",
                   (unsigned)reach->raw_len);
            print_hex(reach->raw, reach->raw_len);
            printf("\n");
        }
    }
    unreach = bgpkt_update_mp_unreach(msg);
    if (unreach != NULL) {
        printf("  MP_UNREACH_NLRI afi=%u safi=%u\n", unreach->afi,
               unreach->safi);
        for (i = 0; i < unreach->v4_count; i++) {
            printf("    mp_nlri ");
            print_prefix(&unreach->v4[i]);
            printf("\n");
        }
        for (i = 0; i < unreach->v6_count; i++) {
            printf("    mp_nlri ");
            print_prefix6(&unreach->v6[i]);
            printf("\n");
        }
        for (i = 0; i < unreach->vpn4_count; i++) {
            print_vpn4(&unreach->vpn4[i]);
        }
        for (i = 0; i < unreach->vpn6_count; i++) {
            print_vpn6(&unreach->vpn6[i]);
        }
        for (i = 0; i < unreach->evpn_count; i++) {
            print_evpn(&unreach->evpn[i]);
        }
        if (unreach->evpn_discarded > 0) {
            printf("    mp_nlri evpn_discarded=%u\n",
                   (unsigned)unreach->evpn_discarded);
        }
        for (i = 0; i < unreach->flowspec_count; i++) {
            print_flowspec_rule(&unreach->flowspec[i]);
        }
        if (unreach->raw_len > 0) {
            printf("    mp_nlri_raw len=%u value=",
                   (unsigned)unreach->raw_len);
            print_hex(unreach->raw, unreach->raw_len);
            printf("\n");
        }
    }
    for (i = 0; i < bgpkt_update_attr_count(msg); i++) {
        const bgpkt_attr *attr = bgpkt_update_attr_at(msg, i);
        if ((attr->type >= 1 && attr->type <= 7) || attr->type == 14 ||
            attr->type == 15) {
            continue; /* already printed above */
        }
        printf("  attr flags=0x%02x type=%u len=%u value=", attr->flags,
               attr->type, (unsigned)attr->value_len);
        print_hex(attr->value, attr->value_len);
        printf("\n");
    }
    for (i = 0; i < bgpkt_update_nlri_count(msg); i++) {
        printf("  nlri ");
        print_prefix(bgpkt_update_nlri_at(msg, i));
        printf("\n");
    }
}

static void dump_notification(const bgpkt_msg *msg) {
    size_t data_len = 0;
    const uint8_t *data = bgpkt_notification_data(msg, &data_len);
    printf("NOTIFICATION code=%u (%s) subcode=%u data_len=%u",
           bgpkt_notification_code(msg),
           bgpkt_notification_code_name(bgpkt_notification_code(msg)),
           bgpkt_notification_subcode(msg), (unsigned)data_len);
    if (data_len > 0) {
        printf(" data=");
        print_hex(data, data_len);
    }
    printf("\n");
}

static void dump_route_refresh(const bgpkt_msg *msg) {
    printf("ROUTE-REFRESH afi=%u subtype=%u (%s) safi=%u\n",
           bgpkt_route_refresh_afi(msg),
           bgpkt_route_refresh_subtype(msg),
           bgpkt_route_refresh_subtype_name(
               bgpkt_route_refresh_subtype(msg)),
           bgpkt_route_refresh_safi(msg));
}

static int hex_value(int c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* Decode a hex string into bytes. Returns NULL on error. */
static uint8_t *parse_hex(const char *s, size_t *out_len) {
    size_t slen = strlen(s);
    size_t i;
    uint8_t *out;
    if (slen == 0 || slen % 2 != 0) {
        return NULL;
    }
    out = (uint8_t *)malloc(slen / 2);
    if (out == NULL) {
        return NULL;
    }
    for (i = 0; i < slen / 2; i++) {
        int hi = hex_value((unsigned char)s[2 * i]);
        int lo = hex_value((unsigned char)s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(out);
            return NULL;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = slen / 2;
    return out;
}

/* Read a whole file as bytes. Returns NULL on error. */
static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    uint8_t *buf = NULL;
    size_t size = 0;
    size_t cap = 0;
    size_t n = 0;
    uint8_t chunk[4096];
    if (fp == NULL) {
        return NULL;
    }
    for (;;) {
        n = fread(chunk, 1, sizeof(chunk), fp);
        if (n == 0) {
            break;
        }
        if (size + n > cap) {
            size_t next = cap == 0 ? 256 : cap * 2;
            uint8_t *grown;
            while (next < size + n) {
                next *= 2;
            }
            grown = (uint8_t *)realloc(buf, next);
            if (grown == NULL) {
                fclose(fp);
                free(buf);
                return NULL;
            }
            buf = grown;
            cap = next;
        }
        memcpy(buf + size, chunk, n);
        size += n;
    }
    if (ferror(fp)) {
        fclose(fp);
        free(buf);
        return NULL;
    }
    fclose(fp);
    if (buf == NULL) {
        buf = (uint8_t *)malloc(1);
        if (buf == NULL) {
            return NULL;
        }
    }
    *out_len = size;
    return buf;
}

int main(int argc, char **argv) {
    uint8_t *bytes = NULL;
    size_t len = 0;
    bgpkt_msg *msg = NULL;
    bgpkt_decode_error err;
    bgpkt_error rc;
    if (argc == 3 && strcmp(argv[1], "-f") == 0) {
        bytes = read_file(argv[2], &len);
        if (bytes == NULL) {
            fprintf(stderr, "cannot read %s\n", argv[2]);
            return 1;
        }
    } else if (argc == 2) {
        bytes = parse_hex(argv[1], &len);
        if (bytes == NULL) {
            fprintf(stderr, "bad hex string\n");
            return 1;
        }
    } else {
        fprintf(stderr, "usage: %s <hex-string> | %s -f <file>\n",
                argv[0], argv[0]);
        return 1;
    }
    rc = bgpkt_decode(bytes, len, NULL, &msg, &err);
    if (rc != BGPKT_OK) {
        printf("decode error: %s (code %d) at offset %u: %s\n",
               bgpkt_strerror(rc), (int)rc, (unsigned)err.offset,
               err.message);
        free(bytes);
        return 1;
    }
    printf("bgpkt %s: %u bytes\n", bgpkt_version_string(),
           (unsigned)len);
    switch (bgpkt_msg_kind(msg)) {
    case BGPKT_MSG_OPEN:
        dump_open(msg);
        break;
    case BGPKT_MSG_UPDATE:
        dump_update(msg);
        break;
    case BGPKT_MSG_NOTIFICATION:
        dump_notification(msg);
        break;
    case BGPKT_MSG_ROUTE_REFRESH:
        dump_route_refresh(msg);
        break;
    case BGPKT_MSG_KEEPALIVE:
        printf("KEEPALIVE\n");
        break;
    default:
        printf("unknown kind\n");
        break;
    }
    bgpkt_msg_free(msg);
    free(bytes);
    return 0;
}
