# bgpkt API reference (v0.1.0)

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
prefixes) fails here instead of emitting bad bytes. A decoded
message always re-encodes to the exact input bytes.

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
```

Setting an attribute that is already present returns
`BGPKT_ERR_DUPLICATE_ATTRIBUTE`. The message records one AS size
for AS_PATH and AGGREGATOR: a later setter that disagrees with
the recorded size returns `BGPKT_ERR_BAD_ATTRIBUTE`. An AS that
does not fit the selected width is `BGPKT_ERR_BAD_ATTRIBUTE`.
`bgpkt_update_add_attribute_raw()` rejects well-known types 1-7
(use the typed setters) and flags with unused low bits set.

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
| 2 | AS_PATH | `0x40` | segments: type 1 AS_SET / 2 AS_SEQUENCE, count > 0, then count ASNs of 2 bytes (4 in 4-octet mode) |
| 3 | NEXT_HOP | `0x40` | 4 bytes, must not be 0.0.0.0 |
| 4 | MULTI_EXIT_DISC | `0x80` | 4-byte uint32 |
| 5 | LOCAL_PREF | `0x40` | 4-byte uint32 |
| 6 | ATOMIC_AGGREGATE | `0x40` | 0 bytes |
| 7 | AGGREGATOR | `0xC0` | 6 bytes (2-octet AS + IPv4) or 8 in 4-octet mode |

Flags that do not match the type, and the Partial bit on a
well-known attribute, are `BGPKT_ERR_BAD_ATTRIBUTE`. A duplicate
attribute type in one UPDATE is `BGPKT_ERR_DUPLICATE_ATTRIBUTE`.
An unknown attribute with the Optional bit clear is
`BGPKT_ERR_BAD_ATTRIBUTE`. Unknown optional attributes (including
MP_REACH (14), MP_UNREACH (15), EXTENDED_COMMUNITIES (16),
AS4_PATH (17), AS4_AGGREGATOR (18)) are carried as raw bytes with
length validation, never silently dropped.

An empty AS_PATH (zero segments) is legal: a locally originated
route sent over iBGP carries no segments. A repeated AS inside
AS_PATH is legal (AS prepending) and never rejected. "AS_PATH
loop" in the adversarial corpus means malformed segment
structure (bad segment type, zero-count segment, truncated
segment), not a repeated AS.

When NLRI is non-empty, ORIGIN, AS_PATH and NEXT_HOP must be
present, else `BGPKT_ERR_BAD_ATTRIBUTE`. A pure-withdraw UPDATE
(empty NLRI, empty attributes) is legal.

Prefixes (withdrawn and NLRI): length byte 0..32 for IPv4 (else
`BGPKT_ERR_BAD_PREFIX`), then `ceil(len/8)` bytes; trailing bits
beyond the length must be zero (else `BGPKT_ERR_BAD_PREFIX`), and
every address byte past the prefix must be zero (a prefix is a
network address, not a host address). A prefix cut short by the
end of its block is `BGPKT_ERR_TRUNCATED`. NLRI parsing must
consume exactly to the end of the message.

## Version

`BGPKT_VERSION_MAJOR 0`, `BGPKT_VERSION_MINOR 1`,
`BGPKT_VERSION_PATCH 0`. `bgpkt_version_string()` returns
`"0.1.0"`.
