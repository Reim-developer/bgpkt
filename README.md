# bgpkt

Strict BGP-4 wire codec in C99 (RFC 4271, RFC 6793, RFC 4760,
RFC 2918).

Bytes in, typed message out, and back. Decode and encode OPEN,
UPDATE, KEEPALIVE, NOTIFICATION and ROUTE-REFRESH messages. No
sockets, no session, no RIB, no best-path selection: a codec only.

## What it does

- Decode a complete BGP message from bytes into a typed message,
  with a precise error (code + byte offset + message) on the first
  malformed field.
- Encode a typed message back to wire bytes. Decode followed by
  encode reproduces the input byte-identically.
- Build messages with a builder API: OPEN with capabilities
  (including 4-octet AS and Multiprotocol Extensions), UPDATE with
  typed path attributes, NOTIFICATION, KEEPALIVE, ROUTE-REFRESH.
- MP-BGP (RFC 4760): MP_REACH_NLRI and MP_UNREACH_NLRI typed for
  IPv4 unicast (AFI 1, SAFI 1) and IPv6 unicast (AFI 2, SAFI 1),
  including the 32-byte global + link-local next hop and the
  IPv6 next hop for IPv4 NLRI (RFC 8950). Any other AFI/SAFI is
  carried as validated raw bytes, never silently dropped.
- ROUTE-REFRESH (RFC 2918, RFC 7313): decode and encode, any
  AFI/SAFI/subtype, including the BoRR/EoRR demarcation
  subtypes. ORF sections (RFC 5291) are rejected, not decoded.
- Strict validation: header marker and length, OPEN version and
  hold time and router id, capability lengths, attribute flags
  and lengths, AS_PATH segment structure, prefix lengths and
  trailing bits, duplicate attributes, required attributes when
  NLRI is present. Unknown optional attributes are carried as raw
  bytes, never silently dropped. Unknown well-known attributes
  are an error.
- 4-octet AS numbers (RFC 6793) via decode options and the
  builder API. A repeated AS inside AS_PATH is legal (AS
  prepending) and never rejected.
- Pluggable allocator (NULL for the heap default). The caller
  owns every message; accessors return borrowed pointers.

## What it does not do

MP-BGP NLRI for IPv6 FlowSpec (AFI 2, SAFI 133), BGP-LS
(AFI 16388, SAFI 71/72), labeled unicast (SAFI 4) and
RT-Constrain (AFI 1, SAFI 132) is carried as validated raw
bytes, not parsed. ORF sections in ROUTE-REFRESH (RFC 5291) are
rejected, not decoded. Add-Path, sockets, FSM/session, RIB,
RPKI, BMP and MRT are out of scope.

## Build

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Requires CMake 3.16+, a C99 compiler and a C++17 compiler for the
tests (GoogleTest is fetched at configure time). The library
itself is dependency-free C99, builds with `-Wall -Wextra -Werror`
and zero warnings on gcc and clang, and is MSVC-clean.

## Use

```c
#include "bgpkt.h"

bgpkt_msg *msg = NULL;
bgpkt_decode_error err;
if (bgpkt_decode(bytes, len, NULL, &msg, &err) != BGPKT_OK) {
    fprintf(stderr, "decode failed at %u: %s\n",
            (unsigned)err.offset, err.message);
}
uint8_t *wire = NULL;
size_t wire_len = 0;
bgpkt_encode(msg, NULL, &wire, &wire_len);
bgpkt_msg_free(msg);
free(wire);
```

See `docs/api.md` for the full API reference, wire-format notes,
validation rules and ownership rules. See `examples/bgpkt-dump.c`
for the one-command demo: `bgpkt-dump <hex-string>`.

## Verification

- 195 GoogleTest tests, green on gcc and clang.
- Differential tests against rustbgpd-wire 0.23.0 on a shared
  corpus: 65/65 vectors match, 23/23 strict vectors rejected by
  bgpkt where the oracle is lenient, 6/6 lenient vectors accepted
  by bgpkt where the oracle rejects (see
  `tools/differential/DIVERGENCES.md`).
- libFuzzer target plus a 65-seed corpus, replayed as an
  ordinary test on every platform.
- `bgpkt-bench` measures decode+encode round-trip throughput
  (see `bench/README.md` for the v0.4.0 baseline numbers).

## License

Dual-licensed MIT + Apache-2.0. See LICENSE-MIT and
LICENSE-APACHE.
