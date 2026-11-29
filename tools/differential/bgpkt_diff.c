/* Differential driver: decode test vectors with bgpkt and print one
 * canonical line per vector, in the exact format of the Rust oracle
 * (tools/differential/src/main.rs).
 *
 * Input: a file of lines "<name> <as4:0|1> <hex>" (hex may be empty).
 * Output: "<name> <dump>" where dump is KEEPALIVE, an OPEN / UPDATE /
 * NOTIFICATION dump, or ERR when bgpkt rejects the vector.
 *
 * Plain ISO C99 only (no POSIX calls), so this builds anywhere the
 * library builds.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bgpkt.h"

static void print_hex(FILE *out, const uint8_t *bytes, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        fprintf(out, "%02x", bytes[i]);
    }
}

static void dump_caps(FILE *out, const bgpkt_msg *msg) {
    size_t i;
    fprintf(out, "[");
    for (i = 0; i < bgpkt_open_capability_count(msg); i++) {
        const bgpkt_capability *cap = bgpkt_open_capability_at(msg, i);
        if (i > 0) {
            fprintf(out, ",");
        }
        if (cap->code == 1 && cap->len == 4) {
            /* Multiprotocol Extensions: the reserved byte is
             * normalized to 00, matching the oracle (RFC 4760
             * section 8: ignored on receipt). */
            fprintf(out, "1:%02x%02x00%02x", cap->value[0],
                    cap->value[1], cap->value[3]);
        } else {
            fprintf(out, "%u:", cap->code);
            print_hex(out, cap->value, cap->len);
        }
    }
    fprintf(out, "]");
}

/* Print one IPv6 prefix as 32 lowercase hex digits + /len. */
static void dump_prefix6(FILE *out, const bgpkt_prefix6 *p) {
    size_t i;
    for (i = 0; i < 16; i++) {
        fprintf(out, "%02x", p->addr[i]);
    }
    fprintf(out, "/%u", p->len);
}

static void dump_mp_reach(FILE *out, const bgpkt_msg *msg) {
    const bgpkt_mp_reach *reach = bgpkt_update_mp_reach(msg);
    size_t i;
    if (reach == NULL) {
        fprintf(out, "14:mp_reach=absent");
        return;
    }
    fprintf(out, "14:mp_reach=afi=%u safi=%u nh=", reach->afi,
            reach->safi);
    if (reach->next_hop_len == 4) {
        fprintf(out, "%u.%u.%u.%u", reach->next_hop[0],
                reach->next_hop[1], reach->next_hop[2],
                reach->next_hop[3]);
    } else if (reach->next_hop_len == 32) {
        print_hex(out, reach->next_hop, 16);
    } else {
        print_hex(out, reach->next_hop, reach->next_hop_len);
    }
    fprintf(out, " ll=");
    if (reach->link_local_next_hop != NULL) {
        print_hex(out, reach->link_local_next_hop, 16);
    } else {
        fprintf(out, "-");
    }
    fprintf(out, " v4=[");
    for (i = 0; i < reach->v4_count; i++) {
        const bgpkt_prefix *p = &reach->v4[i];
        if (i > 0) {
            fprintf(out, ",");
        }
        fprintf(out, "%u.%u.%u.%u/%u", p->addr[0], p->addr[1],
                p->addr[2], p->addr[3], p->len);
    }
    fprintf(out, "] v6=[");
    for (i = 0; i < reach->v6_count; i++) {
        if (i > 0) {
            fprintf(out, ",");
        }
        dump_prefix6(out, &reach->v6[i]);
    }
    fprintf(out, "] raw=");
    if (reach->raw_len > 0) {
        print_hex(out, reach->raw, reach->raw_len);
    } else {
        fprintf(out, "-");
    }
}

static void dump_mp_unreach(FILE *out, const bgpkt_msg *msg) {
    const bgpkt_mp_unreach *unreach = bgpkt_update_mp_unreach(msg);
    size_t i;
    if (unreach == NULL) {
        fprintf(out, "15:mp_unreach=absent");
        return;
    }
    fprintf(out, "15:mp_unreach=afi=%u safi=%u v4=[", unreach->afi,
            unreach->safi);
    for (i = 0; i < unreach->v4_count; i++) {
        const bgpkt_prefix *p = &unreach->v4[i];
        if (i > 0) {
            fprintf(out, ",");
        }
        fprintf(out, "%u.%u.%u.%u/%u", p->addr[0], p->addr[1],
                p->addr[2], p->addr[3], p->len);
    }
    fprintf(out, "] v6=[");
    for (i = 0; i < unreach->v6_count; i++) {
        if (i > 0) {
            fprintf(out, ",");
        }
        dump_prefix6(out, &unreach->v6[i]);
    }
    fprintf(out, "] raw=");
    if (unreach->raw_len > 0) {
        print_hex(out, unreach->raw, unreach->raw_len);
    } else {
        fprintf(out, "-");
    }
}

static void dump_update(FILE *out, const bgpkt_msg *msg) {
    size_t i;
    fprintf(out, "UPDATE withdrawn=");
    /* Withdrawn and NLRI are printed from the accessor arrays. */
    {
        size_t n = bgpkt_update_withdrawn_count(msg);
        fprintf(out, "[");
        for (i = 0; i < n; i++) {
            const bgpkt_prefix *p = bgpkt_update_withdrawn_at(msg, i);
            if (i > 0) {
                fprintf(out, ",");
            }
            fprintf(out, "%u.%u.%u.%u/%u", p->addr[0], p->addr[1],
                    p->addr[2], p->addr[3], p->len);
        }
        fprintf(out, "]");
    }
    fprintf(out, " attrs=[");
    for (i = 0; i < bgpkt_update_attr_count(msg); i++) {
        const bgpkt_attr *attr = bgpkt_update_attr_at(msg, i);
        if (i > 0) {
            fprintf(out, ",");
        }
        switch (attr->type) {
        case 1: {
            uint8_t origin = 0;
            bgpkt_update_origin(msg, &origin);
            fprintf(out, "1:origin=%u", origin);
            break;
        }
        case 2: {
            const bgpkt_as_path *path = bgpkt_update_as_path(msg);
            size_t s;
            size_t j;
            fprintf(out, "2:aspath=");
            if (path != NULL) {
                for (s = 0; s < path->count; s++) {
                    if (s > 0) {
                        fprintf(out, ";");
                    }
                    fprintf(out, "%s[",
                            path->segments[s].type == BGPKT_AS_SET
                                ? "SET"
                                : "SEQ");
                    for (j = 0; j < path->segments[s].count; j++) {
                        if (j > 0) {
                            fprintf(out, ",");
                        }
                        fprintf(out, "%u",
                                path->segments[s].asns[j]);
                    }
                    fprintf(out, "]");
                }
            }
            break;
        }
        case 3: {
            const uint8_t *nh = bgpkt_update_next_hop(msg);
            fprintf(out, "3:nexthop=%u.%u.%u.%u", nh[0], nh[1], nh[2],
                    nh[3]);
            break;
        }
        case 4: {
            uint32_t v = 0;
            bgpkt_update_med(msg, &v);
            fprintf(out, "4:med=%u", v);
            break;
        }
        case 5: {
            uint32_t v = 0;
            bgpkt_update_local_pref(msg, &v);
            fprintf(out, "5:localpref=%u", v);
            break;
        }
        case 6:
            fprintf(out, "6:atomic");
            break;
        case 7: {
            uint32_t as = 0;
            uint8_t addr[4];
            memset(addr, 0, sizeof(addr));
            bgpkt_update_aggregator(msg, &as, addr);
            fprintf(out, "7:agg=%u@%u.%u.%u.%u", as, addr[0], addr[1],
                    addr[2], addr[3]);
            break;
        }
        case 14:
            dump_mp_reach(out, msg);
            break;
        case 15:
            dump_mp_unreach(out, msg);
            break;
        default:
            fprintf(out, "%u:raw:%02x:", attr->type, attr->flags);
            print_hex(out, attr->value, attr->value_len);
            break;
        }
    }
    fprintf(out, "] nlri=");
    {
        size_t n = bgpkt_update_nlri_count(msg);
        fprintf(out, "[");
        for (i = 0; i < n; i++) {
            const bgpkt_prefix *p = bgpkt_update_nlri_at(msg, i);
            if (i > 0) {
                fprintf(out, ",");
            }
            fprintf(out, "%u.%u.%u.%u/%u", p->addr[0], p->addr[1],
                    p->addr[2], p->addr[3], p->len);
        }
        fprintf(out, "]");
    }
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

int main(int argc, char **argv) {
    FILE *fp;
    char line[8192];
    if (argc != 2) {
        fprintf(stderr, "usage: %s <vectors-file>\n", argv[0]);
        return 1;
    }
    fp = fopen(argv[1], "r");
    if (fp == NULL) {
        fprintf(stderr, "cannot read %s\n", argv[1]);
        return 1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char name[256];
        char hexstr[8192];
        int as4 = 0;
        size_t hexlen;
        size_t i;
        uint8_t *bytes = NULL;
        bgpkt_msg *msg = NULL;
        bgpkt_decode_error err;
        bgpkt_decode_opts opts;
        int scanned;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }
        name[0] = '\0';
        hexstr[0] = '\0';
        scanned = sscanf(line, "%255s %d %8191s", name, &as4, hexstr);
        if (scanned < 1) {
            continue;
        }
        if (scanned < 3) {
            hexstr[0] = '\0';
        }
        hexlen = strlen(hexstr);
        bytes = (uint8_t *)malloc(hexlen / 2 + 1);
        if (bytes == NULL) {
            fclose(fp);
            return 1;
        }
        for (i = 0; i + 1 < hexlen; i += 2) {
            int hi = hex_value((unsigned char)hexstr[i]);
            int lo = hex_value((unsigned char)hexstr[i + 1]);
            bytes[i / 2] = (uint8_t)((hi << 4) | lo);
        }
        memset(&err, 0, sizeof(err));
        memset(&opts, 0, sizeof(opts));
        opts.as4_octet = as4;
        if (bgpkt_decode_with_opts(bytes, hexlen / 2, NULL, &opts,
                                   &msg, &err) != BGPKT_OK) {
            printf("%s ERR\n", name);
            free(bytes);
            continue;
        }
        printf("%s ", name);
        switch (bgpkt_msg_kind(msg)) {
        case BGPKT_MSG_KEEPALIVE:
            printf("KEEPALIVE\n");
            break;
        case BGPKT_MSG_OPEN: {
            const uint8_t *rid = bgpkt_open_router_id(msg);
            printf("OPEN my_as=%u hold=%u router=%u.%u.%u.%u caps=",
                   bgpkt_open_my_as(msg), bgpkt_open_hold_time(msg),
                   rid[0], rid[1], rid[2], rid[3]);
            dump_caps(stdout, msg);
            printf("\n");
            break;
        }
        case BGPKT_MSG_NOTIFICATION: {
            size_t data_len = 0;
            const uint8_t *data =
                bgpkt_notification_data(msg, &data_len);
            printf("NOTIFICATION code=%u subcode=%u data=",
                   bgpkt_notification_code(msg),
                   bgpkt_notification_subcode(msg));
            print_hex(stdout, data, data_len);
            printf("\n");
            break;
        }
        case BGPKT_MSG_UPDATE:
            dump_update(stdout, msg);
            printf("\n");
            break;
        case BGPKT_MSG_ROUTE_REFRESH:
            printf("ROUTEREFRESH afi=%u subtype=%u safi=%u orf=0\n",
                   bgpkt_route_refresh_afi(msg),
                   bgpkt_route_refresh_subtype(msg),
                   bgpkt_route_refresh_safi(msg));
            break;
        default:
            printf("ERR\n");
            break;
        }
        bgpkt_msg_free(msg);
        free(bytes);
    }
    fclose(fp);
    return 0;
}
