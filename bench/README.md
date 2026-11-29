# bgpkt benchmark

`bgpkt-bench` measures decode+encode round-trip throughput on
realistic UPDATE streams. Baseline only: it exists to record
numbers, not to optimize against.

## Workloads

- `update-full`: a full IPv4 UPDATE (ORIGIN, AS_PATH, NEXT_HOP,
  MED, LOCAL_PREF, ATOMIC_AGGREGATE, AGGREGATOR, one NLRI).
- `mp-reach-v6`: an MP_REACH IPv6 UPDATE (ORIGIN, AS_PATH,
  MP_REACH_NLRI with two /32 NLRI).
- `feed-1000`: 1,000 distinct UPDATEs built with the public
  builder API (varying prefix and AS_PATH), round-tripped in
  sequence.

Each workload also reports decode-only and encode-only rates.
Every round-trip must re-encode byte-identical; a mismatch
fails the run, so the benchmark self-checks correctness while
it measures.

## Running it

Build with `-DCMAKE_BUILD_TYPE=Release`: a `-O0` build measures
the compiler's debug codegen, not the library.

```sh
cmake -S . -B build-bench -DCMAKE_BUILD_TYPE=Release
cmake --build build-bench --target bgpkt-bench -j4
./build-bench/bgpkt-bench
```

## Baseline (v0.4.0)

Measured 2026-11-29 on this VM (Linux x86_64), Release builds.
Run-to-run variance is about ±3%.

| workload | metric | gcc 13.3.0 (msgs/s) | gcc (ns/msg) | clang 18.1.8 (msgs/s) | clang (ns/msg) |
| --- | --- | --- | --- | --- | --- |
| update-full | roundtrip | 1,233,231 | 811 | 1,268,965 | 788 |
| update-full | decode | 1,515,946 | 660 | 1,555,466 | 643 |
| update-full | encode | 11,218,308 | 89 | 11,689,344 | 86 |
| mp-reach-v6 | roundtrip | 1,982,459 | 504 | 2,360,261 | 424 |
| mp-reach-v6 | decode | 2,155,395 | 464 | 2,857,061 | 350 |
| mp-reach-v6 | encode | 18,637,245 | 54 | 20,292,208 | 49 |
| feed-1000 | roundtrip | 2,312,460 | 432 | 2,760,144 | 362 |

What the numbers say: decode dominates the round-trip
(roughly 80% of the time); encode is about 10x faster than
decode. The generated feed is faster per message than the
full UPDATE because its messages are simpler (three-ASN path,
no MED/LOCAL_PREF/AGGREGATOR).
