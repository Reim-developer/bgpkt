# bgpkt API reference (v0.5.0)

Umbrella header: `bgpkt.h`. All public functions use the `bgpkt_`
prefix. The library is C99, dependency-free, and builds with
`-Wall -Wextra -Werror` and zero warnings on gcc and clang.

## Ownership rules

- A `bgpkt_msg` owns all of its memory. Free it with
  `bgpkt_msg_free()`. `NULL` is a no-op.
- `bgpkt_decode` copies everything it needs. The input bytes are
  borrowed only for the duration of the call.
- `bgpkt_encode` returns a new buffer owned by the caller. Free it
  with `free()`, or with the custom allocator's `free` when a
  custom allocator was used.
- Every accessor that returns a pointer returns a BORROWED pointer,
  valid until the message is freed. Never free it, and never use
  it after the message is freed.
- The allocator struct is copied into the message; the caller's
  struct may be freed after the call, but the allocator's context
  must stay alive as long as any message allocated with it is
  alive. The default allocator is the only place in the library
  that calls `malloc`/`realloc`/`free` directly.
- Builders return `BGPKT_OK` on success. On failure the message
  is unchanged (constructors leave `*out` as `NULL`).

## Errors

`bgpkt_error` (negative, except `BGPKT_OK = 0`):

| code | value | meaning |
| --- | --- | --- |
| `BGPKT_OK` | 0 | success |
| `BGPKT_ERR_TRUNCATED` | -1 | input ends mid-structure |
| `BGPKT_ERR_BAD_MARKER` | -2 | header marker is not all `0xFF` |
| `BGPKT_ERR_BAD_LENGTH` | -3 | length field out of range, or inconsistent with the input |
| `BGPKT_ERR_BAD_TYPE` | -4 | unknown message type |
| `BGPKT_ERR_BAD_VERSION` | -5 | OPEN version is not 4 |
| `BGPKT_ERR_BAD_AS_PATH` | -6 | malformed AS_PATH segment |
| `BGPKT_ERR_BAD_ATTRIBUTE` | -7 | malformed path attribute |
| `BGPKT_ERR_DUPLICATE_ATTRIBUTE` | -8 | attribute type appears twice in one UPDATE |
| `BGPKT_ERR_BAD_PREFIX` | -9 | malformed prefix |
| `BGPKT_ERR_BAD_CAPABILITY` | -10 | malformed capability |
| `BGPKT_ERR_NOSPACE` | -11 | allocation failure |
| `BGPKT_ERR_INVALID` | -12 | invalid argument |
| `BGPKT_ERR_BAD_HOLD_TIME` | -13 | OPEN hold time is 1 or 2 |
| `BGPKT_ERR_UNSUPPORTED` | -14 | reserved; no message type currently returns it |

`bgpkt_strerror()` returns a short message for a code, never
`NULL`. `bgpkt_decode` fills a `bgpkt_decode_error` (when
non-`NULL`) with the code, the byte offset where the failure was
detected, and a message. On success the struct is zeroed
(`code == BGPKT_OK`).

`bgpkt_notification_code_name()` names NOTIFICATION codes 1-6
(Message Header Error, OPEN Message Error, UPDATE Message Error,
Hold Timer Expired, Finite State Machine Error, Cease). Any other
code returns "Unknown notification code".

## Decode and encode

```c
bgpkt_error bgpkt_decode(const uint8_t *bytes, size_t len,
                         const bgpkt_allocator *alloc, bgpkt_msg **out,
                         bgpkt_decode_error *err);
bgpkt_error bgpkt_decode_with_opts(const uint8_t *bytes, size_t len,
                                   const bgpkt_allocator *alloc,
                                   const bgpkt_decode_opts *opts,
                                   bgpkt_msg **out,
                                   bgpkt_decode_error *err);
void bgpkt_msg_free(bgpkt_msg *msg);
enum bgpkt_msg_kind bgpkt_msg_kind(const bgpkt_msg *msg);
bgpkt_error bgpkt_encode(const bgpkt_msg *msg,
                         const bgpkt_allocator *alloc, uint8_t **out,
                         size_t *out_len);
```

`bgpkt_decode_opts` has one field, `as4_octet`: nonzero decodes
AS_PATH and AGGREGATOR with 4-octet AS numbers (RFC 6793). The
default (`NULL` options, or zero) is 2-octet AS numbers per
RFC 4271. `len` must be the exact message length: the length
field must equal `len`, and `len` must be 19..4096.

Message kinds match the wire type numbers: `BGPKT_MSG_OPEN = 1`,
`BGPKT_MSG_UPDATE = 2`, `BGPKT_MSG_NOTIFICATION = 3`,
`BGPKT_MSG_KEEPALIVE = 4`, `BGPKT_MSG_ROUTE_REFRESH = 5`.

Encode is a validation pass too: a message that breaks the wire
rules (missing required attributes, duplicate attributes, bad
prefixes) fails here instead of emitting bad bytes. An attribute
length the wire cannot represent is `BGPKT_ERR_BAD_ATTRIBUTE`:
over 255 bytes without the extended-length bit, over 65,535
with it. That is distinct from the total-message cap, which is
`BGPKT_ERR_BAD_LENGTH`. A decoded message always re-encodes to
the exact input bytes.

## OPEN

```c
uint16_t bgpkt_open_my_as(const bgpkt_msg *msg);
uint16_t bgpkt_open_hold_time(const bgpkt_msg *msg);
const uint8_t *bgpkt_open_router_id(const bgpkt_msg *msg);
size_t bgpkt_open_opt_param_count(const bgpkt_msg *msg);
const bgpkt_opt_param *bgpkt_open_opt_param_at(const bgpkt_msg *msg,
                                               size_t i);
size_t bgpkt_open_capability_count(const bgpkt_msg *msg);
const bgpkt_capability *bgpkt_open_capability_at(const bgpkt_msg *msg,
                                                 size_t i);
int bgpkt_open_has_capability(const bgpkt_msg *msg, uint8_t code);
const uint8_t *bgpkt_open_capability_value(const bgpkt_msg *msg,
                                           uint8_t code, size_t *len);
int bgpkt_open_as4(const bgpkt_msg *msg, uint32_t *as_out);
uint32_t bgpkt_open_effective_as(const bgpkt_msg *msg);
```

`bgpkt_open_my_as()` is the 2-octet AS from the OPEN body as sent
on the wire. When the peer's AS exceeds 65535 this is AS_TRANS
(23456) and the true AS is in the 4-octet AS capability;
`bgpkt_open_effective_as()` returns the capability value when
present, else `my_as`. `bgpkt_open_capability_value()` returns
the first capability with the code, or `NULL` when absent.

Builders:

```c
bgpkt_error bgpkt_msg_new_open(const bgpkt_allocator *alloc,
                               uint16_t my_as, uint16_t hold_time,
                               const uint8_t router_id[4],
                               bgpkt_msg **out);
bgpkt_error bgpkt_open_add_capability(bgpkt_msg *msg, uint8_t code,
                                      const uint8_t *value,
                                      size_t value_len);
bgpkt_error bgpkt_open_add_capability_as4(bgpkt_msg *msg, uint32_t as4);
```

`bgpkt_msg_new_open()` rejects hold times 1 and 2
(`BGPKT_ERR_BAD_HOLD_TIME`) and a zero router id
(`BGPKT_ERR_INVALID`). `bgpkt_open_add_capability()` appends to
the type-2 optional parameter, preserving wire order. Known
capabilities are length-checked: code 1 (MP-BGP) 4 bytes, code 2
(Route Refresh) 0, code 65 (4-octet AS) 4, code 128 (Route
Refresh) 0. Other capabilities accept any length.

```c
bgpkt_error bgpkt_open_add_capability_mp(bgpkt_msg *msg, uint16_t afi,
                                         uint8_t safi);
int bgpkt_open_has_mp(const bgpkt_msg *msg, uint16_t afi, uint8_t safi);
```

`bgpkt_open_add_capability_mp()` adds a Multiprotocol Extensions
capability (code 1, RFC 4760 section 8): AFI (2 bytes), reserved
byte 0, SAFI (1 byte). `bgpkt_open_has_mp()` is nonzero when a
capability for that `<AFI, SAFI>` pair is present. The reserved
byte is ignored on receipt (RFC 4760: set to 0, ignored by the
receiver), so a nonzero reserved byte still decodes and still
matches; the builder always writes 0.

## UPDATE

```c
size_t bgpkt_update_withdrawn_count(const bgpkt_msg *msg);
const bgpkt_prefix *bgpkt_update_withdrawn_at(const bgpkt_msg *msg,
                                              size_t i);
size_t bgpkt_update_nlri_count(const bgpkt_msg *msg);
const bgpkt_prefix *bgpkt_update_nlri_at(const bgpkt_msg *msg, size_t i);
int bgpkt_update_origin(const bgpkt_msg *msg, uint8_t *out);
const bgpkt_as_path *bgpkt_update_as_path(const bgpkt_msg *msg);
const uint8_t *bgpkt_update_next_hop(const bgpkt_msg *msg);
int bgpkt_update_med(const bgpkt_msg *msg, uint32_t *out);
int bgpkt_update_local_pref(const bgpkt_msg *msg, uint32_t *out);
int bgpkt_update_atomic_aggregate(const bgpkt_msg *msg);
int bgpkt_update_aggregator(const bgpkt_msg *msg, uint32_t *as_out,
                            uint8_t addr_out[4]);
size_t bgpkt_update_attr_count(const bgpkt_msg *msg);
const bgpkt_attr *bgpkt_update_attr_at(const bgpkt_msg *msg, size_t i);
const bgpkt_attr *bgpkt_update_find_attr(const bgpkt_msg *msg,
                                         uint8_t type);
```

Presence accessors return 1 when the attribute is present, else
0. `bgpkt_update_as_path()` returns `NULL` when AS_PATH is
absent; otherwise a borrowed `bgpkt_as_path` with `segments`,
`count` and `as4` (nonzero for 4-octet AS numbers). Each segment
has `type` (`BGPKT_AS_SET = 1`, `BGPKT_AS_SEQUENCE = 2`), `asns`
and `count`. `bgpkt_update_next_hop()` returns the 4-byte address
in wire order, or `NULL` when absent.

Builders:

```c
bgpkt_error bgpkt_msg_new_update(const bgpkt_allocator *alloc,
                                 bgpkt_msg **out);
bgpkt_error bgpkt_update_add_withdrawn(bgpkt_msg *msg,
                                       const bgpkt_prefix *prefix);
bgpkt_error bgpkt_update_add_nlri(bgpkt_msg *msg,
                                  const bgpkt_prefix *prefix);
bgpkt_error bgpkt_update_set_origin(bgpkt_msg *msg, uint8_t origin);
bgpkt_error bgpkt_update_set_as_path(bgpkt_msg *msg,
                                     const bgpkt_as_path_segment *segments,
                                     size_t count, int as4);
bgpkt_error bgpkt_update_set_next_hop(bgpkt_msg *msg,
                                      const uint8_t addr[4]);
bgpkt_error bgpkt_update_set_med(bgpkt_msg *msg, uint32_t med);
bgpkt_error bgpkt_update_set_local_pref(bgpkt_msg *msg, uint32_t value);
bgpkt_error bgpkt_update_set_atomic_aggregate(bgpkt_msg *msg);
bgpkt_error bgpkt_update_set_aggregator(bgpkt_msg *msg, uint32_t as,
                                        const uint8_t addr[4], int as4);
bgpkt_error bgpkt_update_add_attribute_raw(bgpkt_msg *msg, uint8_t flags,
                                           uint8_t type,
                                           const uint8_t *value,
                                           size_t value_len);
bgpkt_error bgpkt_update_set_mp_reach(bgpkt_msg *msg,
                                      const uint8_t *next_hop,
                                      const bgpkt_prefix *prefixes,
                                      size_t count);
bgpkt_error bgpkt_update_set_mp_reach6(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const uint8_t *link_local_next_hop, const bgpkt_prefix6 *prefixes,
    size_t count);
bgpkt_error bgpkt_update_set_mp_reach_raw(bgpkt_msg *msg, uint16_t afi,
                                          uint8_t safi,
                                          const uint8_t *next_hop,
                                          size_t next_hop_len,
                                          const uint8_t *nlri,
                                          size_t nlri_len);
bgpkt_error bgpkt_update_set_mp_unreach(bgpkt_msg *msg,
                                        const bgpkt_prefix *prefixes,
                                        size_t count);
bgpkt_error bgpkt_update_set_mp_unreach6(bgpkt_msg *msg,
                                         const bgpkt_prefix6 *prefixes,
                                         size_t count);
bgpkt_error bgpkt_update_set_mp_unreach_raw(bgpkt_msg *msg, uint16_t afi,
                                            uint8_t safi,
                                            const uint8_t *nlri,
                                            size_t nlri_len);
```

Setting an attribute that is already present returns
`BGPKT_ERR_DUPLICATE_ATTRIBUTE`. The message records one AS size
for AS_PATH and AGGREGATOR: a later setter that disagrees with
the recorded size returns `BGPKT_ERR_BAD_ATTRIBUTE`. An AS that
does not fit the selected width is `BGPKT_ERR_BAD_ATTRIBUTE`.
`bgpkt_update_add_attribute_raw()` rejects typed types 1-7 and
14-15 (use the typed setters) and flags with unused low bits set.
An unknown type also requires the Optional bit: the decoder
rejects an unknown attribute without it, so the builder does
too. A setter that takes a value longer than 255 bytes sets the
extended-length bit (`0x10`) automatically; decode keeps wire
flags verbatim.

## MP_REACH_NLRI / MP_UNREACH_NLRI

```c
typedef struct {
    uint16_t afi;
    uint8_t safi;
    const uint8_t *next_hop;            /* borrowed, NULL when empty */
    size_t next_hop_len;                /* 4, 16 or 32; up to 255 for raw families */
    const uint8_t *link_local_next_hop; /* borrowed, NULL unless 32 */
    const bgpkt_prefix *v4;             /* borrowed, NULL when empty */
    size_t v4_count;
    const bgpkt_prefix6 *v6;            /* borrowed, NULL when empty */
    size_t v6_count;
    const bgpkt_vpn4_nlri *vpn4;        /* borrowed, NULL when empty */
    size_t vpn4_count;
    const bgpkt_vpn6_nlri *vpn6;        /* borrowed, NULL when empty */
    size_t vpn6_count;
    const bgpkt_evpn_route *evpn;       /* borrowed, NULL when empty */
    size_t evpn_count;
    size_t evpn_discarded;
    const bgpkt_flowspec_rule *flowspec; /* borrowed, NULL when empty */
    size_t flowspec_count;
    const uint8_t *raw;                 /* borrowed, NULL when empty */
    size_t raw_len;
} bgpkt_mp_reach;

typedef struct {
    uint16_t afi;
    uint8_t safi;
    const bgpkt_prefix *v4;
    size_t v4_count;
    const bgpkt_prefix6 *v6;
    size_t v6_count;
    const bgpkt_vpn4_nlri *vpn4;
    size_t vpn4_count;
    const bgpkt_vpn6_nlri *vpn6;
    size_t vpn6_count;
    const bgpkt_evpn_route *evpn;
    size_t evpn_count;
    size_t evpn_discarded;
    const bgpkt_flowspec_rule *flowspec;
    size_t flowspec_count;
    const uint8_t *raw;
    size_t raw_len;
} bgpkt_mp_unreach;

const bgpkt_mp_reach *bgpkt_update_mp_reach(const bgpkt_msg *msg);
const bgpkt_mp_unreach *bgpkt_update_mp_unreach(const bgpkt_msg *msg);
```

The accessors return `NULL` when the attribute is absent; otherwise
a borrowed view of the attribute (see the ownership rules).

Exactly one NLRI view is populated, by AFI/SAFI:

- IPv4 unicast (AFI 1, SAFI 1): `v4` / `v4_count`.
- IPv6 unicast (AFI 2, SAFI 1): `v6` / `v6_count`.
- VPNv4 (AFI 1, SAFI 128): `vpn4` / `vpn4_count` (see below).
- VPNv6 (AFI 2, SAFI 128): `vpn6` / `vpn6_count`.
- Labeled unicast IPv4 (AFI 1, SAFI 4): `labeled4` / `labeled4_count`
  (see below).
- Labeled unicast IPv6 (AFI 2, SAFI 4): `labeled6` / `labeled6_count`.
- RT-Constrain (AFI 1, SAFI 132): `rtc` / `rtc_count` (see below).
- EVPN (AFI 25, SAFI 70): `evpn` / `evpn_count`.
- IPv4 FlowSpec (AFI 1, SAFI 133): `flowspec` / `flowspec_count`.
- IPv6 FlowSpec (AFI 2, SAFI 133): `flowspec` / `flowspec_count`
  (RFC 8956; prefix components carry an offset byte).
- BGP-LS (AFI 16388, SAFI 71): `bgpls` / `bgpls_count` (see
  below); `bgpls_discarded` counts NLRIs dropped for out-of-order
  descriptor TLVs.
- Any other AFI/SAFI: `raw` / `raw_len` — carried as validated
  raw bytes. Only the framing is checked (AFI, SAFI, next-hop
  length, reserved byte); the NLRI bytes are never interpreted
  and never dropped.

MP_REACH next-hop rules (RFC 4760 section 3): IPv4 unicast takes
a 4, 16 or 32-byte next hop (16/32 is an IPv6 next hop, RFC 8950),
IPv6 unicast takes 16 or 32 bytes. A 32-byte next hop is the
global address followed by the IPv6 link-local address, exposed
separately as `link_local_next_hop`. An all-zero next hop is
rejected, like 0.0.0.0 for NEXT_HOP. The reserved byte after the
next hop is ignored on receipt and written as 0 by the builders.
FlowSpec takes a zero-length next hop (it carries none).
BGP-LS takes a 4, 16 or 32-byte next hop. Labeled unicast takes a
4, 16 or 32-byte next hop, like IPv4 unicast (the oracle reuses
the unicast next-hop decoder for it). RT-Constrain takes a 4, 16
or 32-byte next hop too (RFC 4684 section 4 defines 4- and
16-byte next hops; the 32-byte IPv6 global/link-local form is
accepted as well).

The typed setters take IPv4 or IPv6 prefixes; the raw setters take
verbatim NLRI bytes for any other AFI/SAFI and reject (1, 1),
(2, 1), (1, 4), (2, 4), (1, 128), (2, 128), (25, 70), (1, 133),
(2, 133), (1, 132) and (16388, 71) — use the typed setters for
those. (2, 132) is not rejected: RT-Constrain is AFI 1 only
(RFC 4684 section 7), so an IPv6 RT-Constrain NLRI stays
raw-carried. The raw setters accept a next hop up to the
255-byte wire cap (the view stores up to 48 bytes inline and
heap-allocates past that). An empty prefix list is legal: an
empty MP_REACH is the End-of-RIB marker, an empty MP_UNREACH
withdraws nothing.

An UPDATE whose MP_REACH carries NLRI must also carry ORIGIN and
AS_PATH (RFC 4760 section 3); an empty MP_REACH is exempt, and
MP_UNREACH requires no other attributes. A type-3 NEXT_HOP
alongside MP_REACH is accepted and ignored, as the RFC directs.

### VPNv4 / VPNv6 (AFI 1/2, SAFI 128, RFC 4364)

```c
typedef struct {
    uint32_t label;        /* 0..0xFFFFF */
    uint8_t traffic_class; /* 0..7 */
    int bottom_of_stack;   /* nonzero when the S bit is set */
} bgpkt_mpls_label;

typedef struct {
    uint16_t type;
    uint8_t value[6];
} bgpkt_rd;

typedef struct {
    const bgpkt_mpls_label *labels; /* borrowed, NULL when empty */
    size_t label_count;
    bgpkt_rd rd;
    bgpkt_prefix prefix;
} bgpkt_vpn4_nlri;

typedef struct {
    const bgpkt_mpls_label *labels;
    size_t label_count;
    bgpkt_rd rd;
    bgpkt_prefix6 prefix;
} bgpkt_vpn6_nlri;

bgpkt_error bgpkt_update_set_mp_reach_vpn4(bgpkt_msg *msg,
                                           const uint8_t *next_hop,
                                           const bgpkt_vpn4_nlri *entries,
                                           size_t count);
bgpkt_error bgpkt_update_set_mp_reach_vpn6(
    bgpkt_msg *msg, const uint8_t *next_hop,
    const uint8_t *link_local_next_hop,
    const bgpkt_vpn6_nlri *entries, size_t count);
bgpkt_error bgpkt_update_set_mp_unreach_vpn4(
    bgpkt_msg *msg, const bgpkt_vpn4_nlri *entries, size_t count);
bgpkt_error bgpkt_update_set_mp_unreach_vpn6(
    bgpkt_msg *msg, const bgpkt_vpn6_nlri *entries, size_t count);
```

Each NLRI entry is an MPLS label stack, a Route Distinguisher and
a prefix. The RD is opaque: type 0 carries AS(2) + assigned
number(4), type 1 carries IPv4(4) + assigned number(2), type 2
carries AS(4) + assigned number(2); other type values are carried
verbatim, never interpreted. The label stack must be non-empty,
every label is at most `0xFFFFF`, every traffic class at most 7,
and the bottom-of-stack bit is set exactly on the last entry.
The total NLRI length must fit in one byte of bits (at most 255
bits), so a stack of 10 entries with a /32 prefix is the practical
limit.

The next hop on the wire is 12 bytes (zero RD + IPv4 address),
24 bytes (zero RD + IPv6 address) or 48 bytes (zero RD + IPv6
global + zero RD + IPv6 link-local). The view strips the RDs:
`next_hop` points at the address (4 or 16 bytes) and
`link_local_next_hop` points at the link-local address when the
stored form is 48 bytes. Each RD slot in the next hop must be
all zero, and a 16-byte next hop is rejected (it is neither of
the three forms).

A withdraw carries the `0x800000` compatibility field in the
label position (RFC 8277 section 2.4) instead of a stack, so the
stored view has no labels (`label_count` is 0). On decode, a
withdraw whose label field is neither `0x800000` nor `0x000000`
is walked as an echoed announce-mode stack and the labels are
discarded — the withdraw identity is RD + prefix only.

### EVPN (AFI 25, SAFI 70, RFC 7432 / RFC 9136 / RFC 9251)

```c
typedef struct {
    bgpkt_rd rd;
    uint8_t esi[10];
    uint32_t ethernet_tag;
    bgpkt_mpls_label label;
} bgpkt_evpn_ead;             /* type 1 */

typedef struct {
    bgpkt_rd rd;
    uint8_t esi[10];
    uint32_t ethernet_tag;
    uint8_t mac[6];
    uint8_t ip[16];
    uint8_t ip_len;           /* 0, 4 or 16 */
    bgpkt_mpls_label label1;
    int label2_present;
    bgpkt_mpls_label label2;
} bgpkt_evpn_mac_ip;          /* type 2 */

typedef struct {
    bgpkt_rd rd;
    uint32_t ethernet_tag;
    uint8_t originator_ip[16];
    uint8_t originator_ip_len; /* 4 or 16 */
} bgpkt_evpn_imet;            /* type 3 */

typedef struct {
    bgpkt_rd rd;
    uint8_t esi[10];
    uint8_t originator_ip[16];
    uint8_t originator_ip_len; /* 4 or 16 */
} bgpkt_evpn_es;              /* type 4 */

typedef struct {
    bgpkt_rd rd;
    uint8_t esi[10];
    uint32_t ethernet_tag;
    uint8_t prefix_addr[16];
    uint8_t prefix_len;       /* 0..32 (v4) or 0..128 (v6) */
    int prefix_is_v6;
    uint8_t gateway[16];
    uint8_t gateway_len;      /* 4 or 16, same family as prefix */
    bgpkt_mpls_label label;
} bgpkt_evpn_ip_prefix;       /* type 5 */

typedef struct {
    bgpkt_rd rd;
    uint32_t ethernet_tag;
    uint8_t source_ip[16];
    uint8_t source_ip_len;    /* 0 (wildcard), 4 or 16 */
    uint8_t group_ip[16];
    uint8_t group_ip_len;     /* 0 (wildcard), 4 or 16 */
    uint8_t originator_ip[16];
    uint8_t originator_ip_len; /* 4 or 16 */
    uint8_t flags;            /* carried verbatim */
} bgpkt_evpn_smet;            /* type 6 */

typedef struct {
    uint8_t type;             /* 1..6 */
    union {
        bgpkt_evpn_ead ead;
        bgpkt_evpn_mac_ip mac_ip;
        bgpkt_evpn_imet imet;
        bgpkt_evpn_es es;
        bgpkt_evpn_ip_prefix ip_prefix;
        bgpkt_evpn_smet smet;
    } u;
} bgpkt_evpn_route;

bgpkt_error bgpkt_update_set_mp_reach_evpn(bgpkt_msg *msg,
                                           const uint8_t *next_hop,
                                           size_t next_hop_len,
                                           const bgpkt_evpn_route *routes,
                                           size_t count);
bgpkt_error bgpkt_update_set_mp_unreach_evpn(bgpkt_msg *msg,
                                             const bgpkt_evpn_route *routes,
                                             size_t count);
```

All six route types are typed. Type 1: `ethernet_tag ==
0xFFFFFFFF` is the per-ES route (MAX_ET), any other tag is
per-EVI; the ESI must be non-zero. Type 2: the ESI may be
all-zero (single-homed); the MAC length must be 48; the IP is
absent (`ip_len` 0), IPv4 (4) or IPv6 (16); a second MPLS label
is present only when `label2_present` is set. Type 3: the IP
length is 32 or 128 only. Type 4: the ESI must be non-zero; the
IP length is 32 or 128 only. Type 5: the prefix and the gateway
are the same family, the prefix length is at most 32 (IPv4) or
128 (IPv6), and trailing prefix bits are rejected. Type 6: a
wildcard source with a wildcard group is legal, a wildcard group
with a non-wildcard source is not; the originator IP has no
wildcard. EVPN MPLS labels are raw 24-bit values carried
verbatim — the S bit is not a stack structure here, so it is
neither validated nor normalized.

Unknown route types (outside 1–6) are discarded per RFC 7606
section 5.4 and RFC 9136 section 3: they are not an error, they
do not appear in the view, and `evpn_discarded` counts them.
Their bytes are still carried in the message and re-encoded
verbatim. A truncated route, or a malformed recognized route, is
still an error. The EVPN next hop is 4 or 16 bytes.

Announcement flag profiles for type 6 (RFC 9251 section 9.7)
are NOT validated: only the structural shape is checked. The
`flags` byte is carried verbatim, including reserved bits.

### Labeled unicast (AFI 1/2, SAFI 4, RFC 8277)

```c
typedef struct {
    bgpkt_mpls_label *labels; /* owned, one per stack entry */
    size_t label_count;
    bgpkt_prefix4 prefix;
} bgpkt_labeled4_nlri;

typedef struct {
    bgpkt_mpls_label *labels; /* owned, one per stack entry */
    size_t label_count;
    bgpkt_prefix6 prefix;
} bgpkt_labeled6_nlri;
```

A labeled NLRI is the VPN layout minus the Route Distinguisher:
a length byte, a bottom-of-stack-terminated MPLS label stack
(3 bytes per label), then the prefix. The length byte counts
label bits plus prefix bits, so a one-label IPv4 /24 is 48.
Labels carry a 20-bit value, a 3-bit traffic class and the
bottom-of-stack bit; the stack must be non-empty on announce and
the S bit must sit exactly on the last entry. Trailing prefix
bits are rejected, and a prefix length over 32 (IPv4) or 128
(IPv6) is rejected.

A withdraw carries no labels: the wire has the RFC 8277 section
2.4 compatibility field (`0x800000`) in the label position, and
the view reports `label_count` 0. Some speakers instead echo the
announced stack (GoBGP writes `0x000000`); the decoder accepts
either form and discards the labels, because the withdraw
identity is the prefix only. A decoded withdraw re-encodes
verbatim, so an echoed stack survives a round-trip; a withdraw
built with the setters always uses the compatibility field.

Add-Path is not supported: a path identifier is never read or
written, the same boundary as VPN.

### RT-Constrain (AFI 1, SAFI 132, RFC 4684)

```c
typedef struct {
    uint32_t origin_as;
    uint8_t route_target[8]; /* raw extended-community bytes */
    uint8_t prefix_len;      /* 0 (default) or 32..96 */
} bgpkt_rtc_nlri;
```

An RT-Constrain NLRI is a prefix over 96 bits: the origin AS
(4 octets) followed by the route target (8 octets, the raw
extended-community value, big-endian). The length byte counts
the covered bits; the value is `ceil(len/8)` bytes. Length 0 is
the default/wildcard membership — interest in every Route
Target — encoded as a single `0x00` byte. A non-default length
is 32..96: lengths 1-31 cannot cover the origin-AS field and
are malformed, and bits past the length must be zero. A partial
prefix (32..95 bits) covers only the leading route-target
bytes; the rest are zero in the view. The next hop is the
advertising router's address, not a VPN next hop: it is 4, 16
or 32 bytes, like unicast.

RT-Constrain is AFI 1 only (RFC 4684 section 7): (2, 132) is
rejected by the oracle too, and bgpkt carries it as validated
raw bytes. Add-Path is not supported, the same boundary as VPN.

### FlowSpec (AFI 1, SAFI 133, RFC 8955; AFI 2, SAFI 133, RFC 8956)

```c
typedef struct {
    int and_bit;
    int lt;
    int gt;
    int eq;
    uint64_t value;
} bgpkt_flowspec_numeric;

typedef struct {
    int and_bit;
    int not_bit;
    int match_bit;
    uint16_t value;
} bgpkt_flowspec_bitmask;

typedef struct {
    uint8_t type;             /* 1..13 */
    uint8_t prefix_addr[16];
    uint8_t prefix_len;
    uint8_t prefix_offset;    /* IPv6 offset byte, 0 for IPv4 */
    int prefix_is_v6;
    const bgpkt_flowspec_numeric *numeric;
    size_t numeric_count;
    const bgpkt_flowspec_bitmask *bitmask;
    size_t bitmask_count;
} bgpkt_flowspec_component;

typedef struct {
    const bgpkt_flowspec_component *components;
    size_t component_count;
} bgpkt_flowspec_rule;

bgpkt_error bgpkt_update_set_mp_reach_flowspec(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count);
bgpkt_error bgpkt_update_set_mp_unreach_flowspec(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count);
bgpkt_error bgpkt_update_set_mp_reach_flowspec6(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count);
bgpkt_error bgpkt_update_set_mp_unreach_flowspec6(
    bgpkt_msg *msg, const bgpkt_flowspec_rule *rules, size_t count);
```

A rule is an ordered list of components, strictly ascending by
type code, at most one per type, never empty. Component types:
1 destination prefix, 2 source prefix, 3 IP protocol, 4 port,
5 destination port, 6 source port, 7 ICMP type, 8 ICMP code,
9 TCP flags, 10 packet length, 11 DSCP, 12 fragment, 13 flow
label. Types 1 and 2 carry a prefix: IPv4 is a length byte +
address bytes (length at most 32); IPv6 (RFC 8956) is a length
byte, an offset byte, then address bytes (length at most 128).
A prefix component carries exactly one family: the IPv4
setters reject a component with `prefix_is_v6` set and the
IPv6 setters reject one without it. Types 3–8, 10, 11, 13
carry a list of numeric terms; types 9 and 12 carry a list of
bitmask terms.

A numeric term's `lt`/`gt`/`eq` select the comparison (`==`,
`<`, `>`, `<=`, `>=`, `<>`; all three set matches every value,
no bits set is a degenerate term, carried verbatim). A bitmask
term's `not_bit` inverts the match; `match_bit` set requires
every set bit in `value` to be present, clear requires any.
Terms in a list are joined by the `and_bit` of each term after
the first (set joins with AND, clear with OR); the first term's
`and_bit` is carried verbatim. On encode the end-of-list bit is
set on the last term of each list and minimal length codes are
used (1, 2, 4 or 8 bytes for numeric values; 1 or 2 bytes for
bitmask values). A rule whose payload exceeds 4095 bytes cannot
be represented and fails with `BGPKT_ERR_BAD_ATTRIBUTE`.

### BGP-LS (AFI 16388, SAFI 71, RFC 9552)

```c
typedef struct {
    uint16_t type;
    const uint8_t *value;
    size_t value_len;
    const bgpkt_bgpls_tlv *sub_tlvs;  /* 256/257 containers only */
    size_t sub_tlv_count;
    size_t raw_sub_tlv_count;
} bgpkt_bgpls_tlv;

typedef struct {
    uint16_t type;             /* 1..4 known, other values opaque */
    uint8_t protocol_id;
    uint64_t identifier;
    const bgpkt_bgpls_tlv *descriptors;
    size_t descriptor_count;
    size_t raw_descriptor_count;
    const uint8_t *raw;        /* unknown types only */
    size_t raw_len;
} bgpkt_bgpls_nlri;

typedef struct {
    const bgpkt_bgpls_tlv *tlvs;
    size_t tlv_count;
    size_t raw_tlv_count;
} bgpkt_bgpls_attr;

bgpkt_error bgpkt_update_set_mp_reach_bgpls(
    bgpkt_msg *msg, const uint8_t *next_hop, size_t next_hop_len,
    const bgpkt_bgpls_nlri *nlris, size_t count);
bgpkt_error bgpkt_update_set_mp_unreach_bgpls(
    bgpkt_msg *msg, const bgpkt_bgpls_nlri *nlris, size_t count);
bgpkt_error bgpkt_update_set_bgpls_attr(
    bgpkt_msg *msg, const bgpkt_bgpls_tlv *tlvs, size_t count);
const bgpkt_bgpls_attr *bgpkt_msg_bgpls_attr(const bgpkt_msg *msg);
```

A BGP-LS NLRI is a type (1 Node, 2 Link, 3 IPv4 Topology Prefix,
4 IPv6 Topology Prefix) plus a 9-byte header (protocol ID + 8-byte
instance identifier) and a list of descriptor TLVs. Descriptor
TLVs must be in canonical ascending order (type, then length,
then value bytes; RFC 9552 section 5.2.1): a decoded NLRI whose
descriptors are out of order is dropped and counted in
`bgpls_discarded`, never an error. Unknown NLRI types are carried
verbatim in `raw` with no validation beyond framing.

Typed descriptor TLVs (RFC 9552 section 5.2): 256 Local Node
Descriptors and 257 Remote Node Descriptors (containers whose
sub-TLVs are 512 AS, 513 BGP-LS Identifier, 514 OSPF Area-ID,
515 IGP Router-ID, 516 BGP Router-ID, 517 Member ASN), 258 Link
Local/Remote Identifiers, 259 IPv4 Interface Address, 260 IPv4
Neighbor Address, 261 IPv6 Interface Address, 262 IPv6 Neighbor
Address, 263 Multi-Topology Identifier, 264 OSPF Route Type,
265 IP Reachability Information. Any other descriptor TLV is
carried verbatim and counted in `raw_descriptor_count`; unknown
sub-TLVs inside a container are counted in `raw_sub_tlv_count`.

Typed BGP-LS Attribute TLVs (path attribute type 29, RFC 9552
section 5.3; flags must be optional, 0x80): 1024 Node Flag Bits,
1025 Node Name, 1026 IS-IS Area Identifier, 1028 IPv4 Router-ID
of Local Node, 1029 IPv6 Router-ID of Local Node, 1030 IPv4
Router-ID of Remote Node, 1031 IPv6 Router-ID of Remote Node,
1088 Administrative Group, 1089 Maximum Link Bandwidth, 1090
Maximum Reservable Link Bandwidth, 1091 Unreserved Bandwidth,
1092 TE Default Metric, 1093 Link Protection Type, 1094 MPLS
Protocol Mask, 1095 IGP Metric, 1096 Shared Risk Link Group,
1097 Opaque Link Attribute, 1098 Link Name, 1152 IGP Flags,
1153 IGP Route Tag, 1154 IGP Extended Route Tag, 1155 Prefix
Metric, 1156 OSPF Forwarding Address, 1157 Opaque Prefix
Attribute. Any other attribute TLV is carried verbatim and
counted in `raw_tlv_count`. The attribute value is validated for
framing only (RFC 9552 section 8.2.2): the accessors
`bgpkt_bgpls_tlv_u8`, `bgpkt_bgpls_tlv_u16` and
`bgpkt_bgpls_tlv_u32` read a scalar of the exact expected length
and report `BGPKT_ERR_BAD_ATTRIBUTE` otherwise.

Decoding is lenient about value lengths (RFC 9552 section 8.2.2):
a known TLV with the wrong length is carried verbatim, never
rejected. The one exception is the IP Reachability prefix (265),
which is validated like every other prefix in this codec: the
length byte plus the minimal address bytes, no trailing bits
(32 bits maximum in an IPv4 Topology Prefix NLRI, 128 elsewhere).
Builders are strict: they reject wrong-length known TLVs,
out-of-order descriptors and sub-TLVs, and malformed 265
prefixes. A node container's value is encoded from its sub-TLV
list, which is authoritative for builders. BGP-LS VPN
(SAFI 72) stays raw-carried.

### Example: VPNv4, EVPN and FlowSpec

Build an UPDATE carrying each family, encode it, decode it back
and read the typed view. The program below (run against the
0.3.0 library) prints:

```
vpn4 wire (72 bytes): ffffffffffffffffffffffffffffffff00480200000031400101004002040201fde9800e230001800c0000000000000000c00002010088000640000c830000fde900000064c63364
vpn4 view: afi=1 safi=128 nh=192.0.2.1 count=1
  entry: labels=100,200 rd_type=0 prefix=198.51.100.0/24
evpn wire (112 bytes): ffffffffffffffffffffffffffffffff00700200000059400101004002040201fde9800e4b00194604c00002010001190000fde90000006400000000000000000009ffffffff003e8102250000fde90000006400000000000000000000000000c83002000000000320c000020a002bc1
evpn view: afi=25 safi=70 count=2 discarded=0
  route0: type=1 tag=MAX_ET label=1000
  route1: type=2 tag=200 mac=02:03 ip=192.0.2.10
flowspec wire (51 bytes): ffffffffffffffffffffffffffffffff0033020000001c400101004002040201fde9800e0e0001850000080118c63364038106
flowspec view: afi=1 safi=133 nh_len=0 rules=1
  rule0: components=2 type0=1 prefix=198.51.100.0/24 type1=3 proto==6
```

```c
bgpkt_msg *msg = NULL;
uint8_t nh4[4] = {192, 0, 2, 1};

/* VPNv4: 198.51.100.0/24, RD 65001:100, labels 100, 200 tc 1. */
bgpkt_mpls_label labels[2] = {{100, 0, 0}, {200, 1, 1}};
bgpkt_vpn4_nlri vpn = {0};
vpn.labels = labels;
vpn.label_count = 2;
vpn.rd.type = 0;
vpn.rd.value[0] = 0xFD; vpn.rd.value[1] = 0xE9;
vpn.rd.value[5] = 100;
vpn.prefix.addr[0] = 198; vpn.prefix.addr[1] = 51;
vpn.prefix.addr[2] = 100; vpn.prefix.addr[3] = 0;
vpn.prefix.len = 24;

bgpkt_msg_new_update(NULL, &msg);
bgpkt_update_set_origin(msg, 0);
bgpkt_update_set_as_path(msg, &seg, 1, 0); /* SEQ [65001] */
bgpkt_update_set_mp_reach_vpn4(msg, nh4, &vpn, 1);
```

Each family goes on its own UPDATE (a message carries one
MP_REACH); the EVPN and FlowSpec blocks below are the same shape
on a fresh UPDATE:

```c
/* EVPN: type 1 per-ES (tag MAX_ET) + type 2 MAC/IP. */
bgpkt_evpn_route evpn[2] = {0};
evpn[0].type = 1;
evpn[0].u.ead.rd.type = 0;
evpn[0].u.ead.rd.value[0] = 0xFD; evpn[0].u.ead.rd.value[1] = 0xE9;
evpn[0].u.ead.rd.value[5] = 100;
evpn[0].u.ead.esi[9] = 9;
evpn[0].u.ead.ethernet_tag = 0xFFFFFFFFu;
evpn[0].u.ead.label.label = 1000;
evpn[0].u.ead.label.bottom_of_stack = 1;
evpn[1].type = 2;
evpn[1].u.mac_ip.rd.type = 0;
evpn[1].u.mac_ip.rd.value[0] = 0xFD; evpn[1].u.mac_ip.rd.value[1] = 0xE9;
evpn[1].u.mac_ip.rd.value[5] = 100;
evpn[1].u.mac_ip.ethernet_tag = 200;
evpn[1].u.mac_ip.mac[0] = 0x02; evpn[1].u.mac_ip.mac[5] = 0x03;
evpn[1].u.mac_ip.ip[0] = 192; evpn[1].u.mac_ip.ip[1] = 0;
evpn[1].u.mac_ip.ip[2] = 2; evpn[1].u.mac_ip.ip[3] = 10;
evpn[1].u.mac_ip.ip_len = 4;
evpn[1].u.mac_ip.label1.label = 700;
evpn[1].u.mac_ip.label1.bottom_of_stack = 1;
bgpkt_update_set_mp_reach_evpn(msg, nh4, 4, evpn, 2);

/* FlowSpec: dst 198.51.100.0/24 + proto == 6. */
bgpkt_flowspec_numeric proto[1] = {{0, 0, 0, 1, 6}};
bgpkt_flowspec_component comps[2] = {0};
comps[0].type = 1;
comps[0].prefix_addr[0] = 198; comps[0].prefix_addr[1] = 51;
comps[0].prefix_addr[2] = 100; comps[0].prefix_addr[3] = 0;
comps[0].prefix_len = 24;
comps[1].type = 3;
comps[1].numeric = proto;
comps[1].numeric_count = 1;
bgpkt_flowspec_rule fs[1] = {{comps, 2}};
bgpkt_update_set_mp_reach_flowspec(msg, fs, 1);
```

## ROUTE-REFRESH

```c
bgpkt_error bgpkt_msg_new_route_refresh(const bgpkt_allocator *alloc,
                                        uint16_t afi, uint8_t subtype,
                                        uint8_t safi, bgpkt_msg **out);
uint16_t bgpkt_route_refresh_afi(const bgpkt_msg *msg);
uint8_t bgpkt_route_refresh_subtype(const bgpkt_msg *msg);
uint8_t bgpkt_route_refresh_safi(const bgpkt_msg *msg);
const char *bgpkt_route_refresh_subtype_name(uint8_t subtype);
```

A ROUTE-REFRESH body is AFI (2), subtype (1), SAFI (1). Subtype 0
is a normal refresh (RFC 2918), 1 is Beginning of Route Refresh and
2 is End of Route Refresh (RFC 7313); any other subtype value is
stored and re-encoded raw. AFI and SAFI are stored raw too: unknown
values are not an error. A body shorter than 4 bytes is
`BGPKT_ERR_TRUNCATED`; a body longer than 4 bytes (an RFC 5291 ORF
section) is `BGPKT_ERR_BAD_LENGTH` — ORF is out of scope and is
rejected rather than silently dropped.

## NOTIFICATION and KEEPALIVE

```c
bgpkt_error bgpkt_msg_new_keepalive(const bgpkt_allocator *alloc,
                                    bgpkt_msg **out);
bgpkt_error bgpkt_msg_new_notification(const bgpkt_allocator *alloc,
                                       uint8_t code, uint8_t subcode,
                                       const uint8_t *data, size_t data_len,
                                       bgpkt_msg **out);
uint8_t bgpkt_notification_code(const bgpkt_msg *msg);
uint8_t bgpkt_notification_subcode(const bgpkt_msg *msg);
const uint8_t *bgpkt_notification_data(const bgpkt_msg *msg,
                                       size_t *data_len);
```

## Wire format and validation rules

Common header, 19 bytes: 16-byte marker, all `0xFF` (else
`BGPKT_ERR_BAD_MARKER` at the first bad byte); length, uint16
big-endian, 19..4096, must equal the input length exactly (else
`BGPKT_ERR_BAD_LENGTH`); type 1 OPEN, 2 UPDATE, 3 NOTIFICATION,
4 KEEPALIVE, 5 ROUTE-REFRESH. Any other type is
`BGPKT_ERR_BAD_TYPE`.

OPEN body: version must be 4 (`BGPKT_ERR_BAD_VERSION`); hold
time must be 0 or >= 3 (`BGPKT_ERR_BAD_HOLD_TIME`); router id
must be non-zero (`BGPKT_ERR_INVALID`); optional parameters must
fit exactly (`BGPKT_ERR_TRUNCATED` when they overrun,
`BGPKT_ERR_BAD_LENGTH` on trailing bytes). Capabilities inside a
type-2 parameter are length-checked per code (see above);
truncated capabilities are `BGPKT_ERR_BAD_CAPABILITY`.
Non-capability optional parameters are carried raw.

KEEPALIVE: total length must be exactly 19.

NOTIFICATION body: code (1), subcode (1), data (the rest, may
be empty).

UPDATE body: withdrawn length (2), withdrawn prefixes,
attribute length (2), attributes, NLRI. Attribute header:
flags (1), type (1), length (1 byte, or 2 bytes when the
extended-length bit `0x10` is set). Flag bits: `0x80` Optional,
`0x40` Transitive, `0x20` Partial, `0x10` Extended-length.
Unused bits `0x0F` must be zero. A block length that overruns
the message is `BGPKT_ERR_TRUNCATED`; an attribute length that
overruns its block is `BGPKT_ERR_BAD_ATTRIBUTE`.

Typed attributes, with expected flags (well-known attributes
are transitive, so ORIGIN, AS_PATH and NEXT_HOP carry `0x40`):

| type | name | flags | value |
| --- | --- | --- | --- |
| 1 | ORIGIN | `0x40` | 1 byte: 0 IGP, 1 EGP, 2 INCOMPLETE |
| 2 | AS_PATH | `0x40` | segments: type 1 AS_SET / 2 AS_SEQUENCE, 0 < count <= 255, then count ASNs of 2 bytes (4 in 4-octet mode) |
| 3 | NEXT_HOP | `0x40` | 4 bytes, must not be 0.0.0.0 |
| 4 | MULTI_EXIT_DISC | `0x80` | 4-byte uint32 |
| 5 | LOCAL_PREF | `0x40` | 4-byte uint32 |
| 6 | ATOMIC_AGGREGATE | `0x40` | 0 bytes |
| 7 | AGGREGATOR | `0xC0` | 6 bytes (2-octet AS + IPv4) or 8 in 4-octet mode |
| 14 | MP_REACH_NLRI | `0x80` | AFI (2), SAFI (1), NH-len (1), next hop, reserved (1), NLRI; see above |
| 15 | MP_UNREACH_NLRI | `0x80` | AFI (2), SAFI (1), NLRI; see above |

Flags that do not match the type, and the Partial bit on a
well-known attribute, are `BGPKT_ERR_BAD_ATTRIBUTE`. A duplicate
attribute type in one UPDATE is `BGPKT_ERR_DUPLICATE_ATTRIBUTE`.
An unknown attribute with the Optional bit clear is
`BGPKT_ERR_BAD_ATTRIBUTE`. Unknown optional attributes (including
EXTENDED_COMMUNITIES (16), AS4_PATH (17), AS4_AGGREGATOR (18))
are carried as raw bytes with length validation, never silently
dropped.

An empty AS_PATH (zero segments) is legal: a locally originated
route sent over iBGP carries no segments. A repeated AS inside
AS_PATH is legal (AS prepending) and never rejected. "AS_PATH
loop" in the adversarial corpus means malformed segment
structure (bad segment type, zero-count segment, truncated
segment), not a repeated AS.

When NLRI is non-empty, ORIGIN, AS_PATH and NEXT_HOP must be
present, else `BGPKT_ERR_BAD_ATTRIBUTE`. The same rule applies
to MP_REACH_NLRI with non-empty NLRI, except NEXT_HOP is not
required there (MP_REACH carries its own next hop). A
pure-withdraw UPDATE (empty NLRI, empty attributes) is legal.

Prefixes (withdrawn and NLRI): length byte 0..32 for IPv4, 0..128
for IPv6 (else `BGPKT_ERR_BAD_PREFIX`), then `ceil(len/8)` bytes;
trailing bits beyond the length must be zero (else
`BGPKT_ERR_BAD_PREFIX`), and every address byte past the prefix
must be zero (a prefix is a network address, not a host address).
A prefix cut short by the end of its block is
`BGPKT_ERR_TRUNCATED`. NLRI parsing must consume exactly to the
end of the message.

## Version

`BGPKT_VERSION_MAJOR 0`, `BGPKT_VERSION_MINOR 5`,
`BGPKT_VERSION_PATCH 0`. `bgpkt_version_string()` returns
`"0.5.0"`.
