# Differential divergences: bgpkt vs rustbgpd-wire 0.23.0

The harness (`run_diff.sh`) compares bgpkt against rustbgpd-wire on
three files:

- `vectors.txt` — both implementations must agree exactly (same
  accept/reject, same canonical dump). 65 vectors.
- `vectors_strict.txt` — the oracle accepts, bgpkt rejects. 23
  vectors. Every one is a case where bgpkt is stricter than the
  oracle on purpose: the task's wire rules require rejection, and
  the oracle is lenient. None is a bgpkt bug.
- `vectors_lenient.txt` — the oracle rejects, bgpkt accepts. 6
  vectors. Every one is a case where bgpkt is deliberately more
  lenient: it carries bytes raw that the oracle parses typed or
  rejects outright. None is a bgpkt bug.

## Strict rejections (oracle accepts, bgpkt rejects)

| vector | oracle | bgpkt | rule |
| --- | --- | --- | --- |
| `duplicate_origin` | accepts, prints both ORIGINs | `DUPLICATE_ATTRIBUTE` | duplicate attribute type in one UPDATE is an error |
| `missing_origin`, `missing_aspath`, `missing_nexthop` | accepts, prints the UPDATE | `BAD_ATTRIBUTE` | NLRI present requires ORIGIN + AS_PATH + NEXT_HOP |
| `nexthop_zero` | accepts, prints `0.0.0.0` | `BAD_ATTRIBUTE` | NEXT_HOP must not be 0.0.0.0 |
| `nlri_trailing_bits` | accepts, masks host bits to `.128/25` | `BAD_PREFIX` | trailing bits beyond the prefix length must be zero |
| `unknown_wellknown` | accepts as unknown raw attribute | `BAD_ATTRIBUTE` | unknown attribute with the Optional bit clear is an error |
| `unused_flags` | accepts, preserves flags `0xc1` | `BAD_ATTRIBUTE` | unused flag bits `0x0F` must be zero |
| `open_hold1` | accepts hold time 1 | `BAD_HOLD_TIME` | hold time must be 0 or >= 3 |
| `open_router0` | accepts router id `0.0.0.0` | `INVALID` | router id must be non-zero |
| `mp_reach_nh_zero` | accepts, prints the all-zero next hop | `BAD_ATTRIBUTE` | MP_REACH next hop must not be all zero (same rule as NEXT_HOP, RFC 4760 section 3) |
| `mp_reach_trailing_bits`, `mp_reach_v4_trailing_bits`, `mp_unreach_trailing_bits` | accepts, masks host bits | `BAD_PREFIX` | trailing bits beyond the prefix length must be zero, in MP NLRI too |
| `mp_reach_missing_origin`, `mp_reach_missing_aspath` | accepts, prints the UPDATE | `BAD_ATTRIBUTE` | MP_REACH_NLRI with NLRI requires ORIGIN + AS_PATH (RFC 4760 section 3) |
| `mp_reach_duplicate` | accepts, prints both MP_REACH attributes | `DUPLICATE_ATTRIBUTE` | duplicate attribute type in one UPDATE is an error |
| `mp_cap_bad_len` | accepts, stores the 3-byte capability as Unknown | `BAD_CAPABILITY` | a Multiprotocol Extensions capability must be exactly 4 bytes (RFC 4760 section 8) |
| `route_refresh_orf` | accepts, parses the ORF section | `BAD_LENGTH` | ORF bodies (RFC 5291) are out of scope; a ROUTE-REFRESH body must be exactly 4 bytes |
| `vpn_trailing_v4`, `vpn_trailing_v6` | accepts, masks host bits | `BAD_PREFIX` | trailing bits beyond the prefix length must be zero, in VPN NLRI too |
| `evpn_type5_trailing` | accepts, masks host bits | `BAD_PREFIX` | trailing bits beyond the prefix length must be zero, in EVPN type 5 too |
| `flowspec_trailing`, `flowspec6_trailing` | accepts, masks host bits | `BAD_PREFIX` | trailing bits beyond the prefix length must be zero, in FlowSpec prefix components too (IPv4 and IPv6) |
| `labeled_trailing`, `labeled_trailing_v6` | accepts, masks host bits | `BAD_PREFIX` | trailing bits beyond the prefix length must be zero, in labeled NLRI too |
| `labeled_zero_nh` | accepts, prints the all-zero next hop | `BAD_ATTRIBUTE` | MP_REACH next hop must not be all zero (same rule as NEXT_HOP, RFC 4760 section 3); the oracle has no all-zero check in its next-hop decoder at all |

## Lenient acceptances (oracle rejects, bgpkt accepts)

| vector | oracle | bgpkt | rule |
| --- | --- | --- | --- |
| `open_param` | rejects every optional parameter that is not a capability (`UnsupportedOptionalParameter`) | preserves it raw | RFC 4271 defines optional parameters beyond capabilities, and a codec that drops them is lossy. The parameter is still length-checked and round-trips byte-identically. |
| `mp_reach_raw99`, `mp_unreach_raw99` | rejects the unknown AFI 99 / SAFI 99 at classification | carries the NLRI as validated raw bytes | same raw-carriage rule; only the framing (AFI/SAFI/NH-len/reserved) is checked |
| `mp_reach_raw_nh48`, `mp_reach_raw_nh100` | rejects the unknown AFI 99 / SAFI 99 at classification | carries the NLRI as validated raw bytes, including a next hop up to the 255-byte wire cap (100 bytes exercises the heap path past the 48-byte inline buffer) | same raw-carriage rule; a raw family's next hop is opaque bytes, not a typed address |
| `mp_reach_raw_bgpls_evpn` | rejects the AFI 16388 / SAFI 70 combination at classification | carries the NLRI as validated raw bytes | same raw-carriage rule; an AFI/SAFI pair the oracle knows individually but not as a pair is still raw-carried |

## Typed families (since v0.3.0; IPv6 FlowSpec and BGP-LS since v0.5.0)

VPNv4/VPNv6 (AFI 1/2, SAFI 128), EVPN (AFI 25, SAFI 70), IPv4
FlowSpec (AFI 1, SAFI 133), IPv6 FlowSpec (AFI 2, SAFI 133,
RFC 8956), BGP-LS (AFI 16388, SAFI 71, RFC 9552), labeled
unicast (AFI 1/2, SAFI 4, RFC 8277) and RT-Constrain (AFI 1,
SAFI 132, RFC 4684) are parsed typed by both implementations
now, so their vectors live in `vectors.txt`
(55 vectors: `vpn_reach4`, `vpn_reach6`,
`vpn_unreach4`, `vpn_unreach6_echoed`, `vpn_reach6_noll`,
`evpn_reach`, `evpn_unreach`, `evpn_reach_mixed`,
`flowspec_reach`, `flowspec_unreach`, `flowspec_multi`,
`flowspec_wide_value`, `flowspec_long`, `flowspec6_reach`,
`flowspec6_unreach`, `flowspec6_offset`, `flowspec6_multi`,
`bgpls_node`, `bgpls_link`, `bgpls_link_nodes`, `bgpls_prefix4`,
`bgpls_prefix6`, `bgpls_unknown`, `bgpls_multi`, `bgpls_unreach`,
`bgpls_attr`, `bgpls_nh16`, `bgpls_nh32`, `bgpls_short258`,
`bgpls_out_of_order`, `labeled_v4`, `labeled_v4_multi`,
`labeled_v6`, `labeled_unreach`, `labeled_unreach_echoed`,
`labeled_unreach_v6`, `labeled_unreach_zero`, `labeled_nh16`,
`labeled_nh32`, `labeled_no_bos`, `labeled_short`,
`labeled_prefix33`, `labeled_truncated`, `labeled_nh8`,
`rtc_reach`, `rtc_default`, `rtc_partial`, `rtc_multi`,
`rtc_unreach`, `rtc_nh16`, `rtc_nh32`, `rtc_len31`, `rtc_len97`,
`rtc_truncated`, `rtc_trailing`). The
canonical dump prints VPN label stacks as `label:tc:s` joined by
`+` (`-` for an empty stack), the RD as 16 hex digits, EVPN routes
per type (`1:ead`, `2:macip`, `3:imet`, `4:es`, `5:ipprefix`,
`6:smet`, with `MAX_ET` for tag `0xFFFFFFFF` and `flags` as two hex
digits), and FlowSpec components `;`-joined within a rule and
`,`-joined across rules, numeric terms as `<cmp><decimal>` with
`&`/`|` joiners and bitmask terms as `[!][*|+]0x%04x`. The first
term's `and_bit` is printed as a leading `&` (the oracle writes it
verbatim on encode, so the dump stays lossless). A BGP-LS NLRI
prints as `type:protocol:id:[descriptors]`, a descriptor as
`type:hex(value)`, a node container (256/257) as
`type:[sub-tlv,...]`, and an unknown NLRI type as `type:raw:hex`;
the BGP-LS Attribute (type 29) prints as raw bytes on both sides
(`29:raw:80:hex`), because the oracle stores it unparsed. A
labeled entry prints like a VPN entry minus the RD: label stacks
as `label:tc:s` joined by `+` (`-` for an empty stack, which is
what a withdraw reports), then the prefix. A withdraw whose wire
echoes the announced stack still prints `-`, because the labels
are discarded on decode. An RT-Constrain entry prints as
`origin-as:16-hex-route-target/len`, and the default membership
as `default`.

Two deliberate gaps remain in the dump:

- EVPN unknown route types are discarded by both implementations
  (RFC 7606 section 5.4), so they never appear in either dump; the
  count is exposed by bgpkt as `evpn_discarded` on the view and
  pinned by unit tests instead (`Evpn.ReachDecodes` asserts
  `evpn_discarded == 1` for `evpn_reach`, which carries an unknown
  type 9 route).
- BGP-LS VPN (AFI 16388, SAFI 72) is parsed typed by the
  oracle but carried raw by bgpkt. A valid vector would decode
  on both sides but print different dumps, so no such vector can
  live in any of the three files. The raw-carriage rule itself
  is witnessed by `mp_reach_raw_bgpls_evpn` in
  `vectors_lenient.txt`. (IPv6 FlowSpec, BGP-LS SAFI 71, labeled
  unicast SAFI 4 and RT-Constrain SAFI 132 left this list in
  v0.5.0: all four are typed now, with `flowspec6_trailing`,
  `bgpls_trailing`, `labeled_trailing` and `labeled_trailing_v6`
  in `vectors_strict.txt` witnessing the same trailing-bits
  divergence as `flowspec_trailing`, and `labeled_zero_nh`
  witnessing the all-zero next-hop divergence. RT-Constrain
  adds no strict vector: the oracle rejects trailing bits too,
  so `rtc_trailing` lives in `vectors.txt`. The AFI-1-only rule
  is witnessed by `rtc_v6_raw` in `vectors_lenient.txt`: the
  oracle rejects (2, 132), bgpkt carries it raw.)
  Two further BGP-LS strict vectors witness decoder strictness
  the oracle does not share: `bgpls_prefix33` and
  `bgpls_prefix_nonminimal`
  (a 265 prefix over 32 bits in an IPv4 NLRI, and a non-minimal
  prefix length), and `bgpls_subtlv_truncated` (a truncated
  sub-TLV inside a node container, which the oracle never looks
  inside). BGP-LS out-of-order discards are invisible to the
  dump on both sides — the discarded NLRI simply never appears —
  so `bgpls_out_of_order` lives in `vectors.txt` and the count
  is pinned by unit tests instead.)

## Vectors outside the shared corpus

- EVPN type 6 announcement flag profiles (RFC 9251 section 9.7):
  neither the oracle's primary parse path (used by the harness) nor
  bgpkt validates them, so an off-profile flags byte is accepted by
  both and appears verbatim in the dump (`evpn_reach_mixed` carries
  `flags=ff`).

## A bug the differential run caught

The first differential run showed the oracle rejecting every valid
UPDATE. The cause was a bgpkt bug: ORIGIN, AS_PATH and NEXT_HOP
were encoded with flags `0x00`. Well-known attributes are
transitive, so their wire flags are `0x40` (the oracle's
`expected_flags` requires it, and real captures show `40 01 01
00` for ORIGIN). The library, builders, test vectors and docs were
corrected to `0x40`; the run is green since.
