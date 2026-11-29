# Differential divergences: bgpkt vs rustbgpd-wire 0.23.0

The harness (`run_diff.sh`) compares bgpkt against rustbgpd-wire on
three files:

- `vectors.txt` — both implementations must agree exactly (same
  accept/reject, same canonical dump). 52 vectors.
- `vectors_strict.txt` — the oracle accepts, bgpkt rejects. 19
  vectors. Every one is a case where bgpkt is stricter than the
  oracle on purpose: the task's wire rules require rejection, and
  the oracle is lenient. None is a bgpkt bug.
- `vectors_lenient.txt` — the oracle rejects, bgpkt accepts. 4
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

## Lenient acceptances (oracle rejects, bgpkt accepts)

| vector | oracle | bgpkt | rule |
| --- | --- | --- | --- |
| `open_param` | rejects every optional parameter that is not a capability (`UnsupportedOptionalParameter`) | preserves it raw | RFC 4271 defines optional parameters beyond capabilities, and a codec that drops them is lossy. The parameter is still length-checked and round-trips byte-identically. |
| `mp_reach_raw` | tries to parse the NLRI as EVPN (AFI 25, SAFI 70) and rejects the bytes | carries the NLRI as validated raw bytes | any AFI/SAFI bgpkt does not parse typed is carried raw, never dropped |
| `mp_reach_raw99`, `mp_unreach_raw99` | rejects the unknown AFI 99 / SAFI 99 at classification | carries the NLRI as validated raw bytes | same raw-carriage rule; only the framing (AFI/SAFI/NH-len/reserved) is checked |

## Vectors outside the shared corpus

- EVPN / VPNv4 / VPNv6 / FlowSpec / BGP-LS / labeled-unicast /
  RT-Constrain MP NLRI: the oracle parses these families typed
  (its `MpReachNlri` carries `evpn_announced`, `vpn_announced`,
  `flowspec_announced` and friends); bgpkt carries them as raw
  bytes by design. A valid typed vector would decode on both sides
  but print different dumps, so no such vector can live in any of
  the three files. The divergence is witnessed by `mp_reach_raw`
  in `vectors_lenient.txt` (the oracle's typed EVPN parse rejects
  the bytes bgpkt carries raw).

## A bug the differential run caught

The first differential run showed the oracle rejecting every valid
UPDATE. The cause was a bgpkt bug: ORIGIN, AS_PATH and NEXT_HOP
were encoded with flags `0x00`. Well-known attributes are
transitive, so their wire flags are `0x40` (the oracle's
`expected_flags` requires it, and real captures show `40 01 01
00` for ORIGIN). The library, builders, test vectors and docs were
corrected to `0x40`; the run is green since.
