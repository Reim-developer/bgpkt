# Differential divergences: bgpkt vs rustbgpd-wire 0.23.0

The harness (`run_diff.sh`) compares bgpkt against rustbgpd-wire on
two files:

- `vectors.txt` — both implementations must agree exactly (same
  accept/reject, same canonical dump). 29 vectors.
- `vectors_strict.txt` — the oracle accepts, bgpkt rejects. 10
  vectors. Every one is a case where bgpkt is stricter than the
  oracle on purpose: the task's wire rules require rejection, and
  the oracle is lenient. None is a bgpkt bug.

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

## Vectors outside the shared corpus

- `route_refresh` — the oracle decodes ROUTE-REFRESH (type 5);
  bgpkt v0.1.0 returns `BGPKT_ERR_UNSUPPORTED` for it by design.
  ROUTE-REFRESH decoding is v0.2.0 scope. Excluded from both files.
- `open_param` — an OPEN with a non-capability optional parameter
  (type 1). The oracle rejects every optional parameter that is
  not a capability (`UnsupportedOptionalParameter`). bgpkt preserves
  it raw: RFC 4271 defines optional parameters beyond
  capabilities, and a codec that drops them is lossy. The
  parameter is still length-checked and round-trips byte-identically.
  Excluded from both files; covered by the unit tests.

## A bug the differential run caught

The first differential run showed the oracle rejecting every valid
UPDATE. The cause was a bgpkt bug: ORIGIN, AS_PATH and NEXT_HOP
were encoded with flags `0x00`. Well-known attributes are
transitive, so their wire flags are `0x40` (the oracle's
`expected_flags` requires it, and real captures show `40 01 01
00` for ORIGIN). The library, builders, test vectors and docs were
corrected to `0x40`; the run is green since.
