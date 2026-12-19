---
name: bench
description: Use when measuring or improving Cipher's transfer speed, tuning chunk size or stream count, or when asked to benchmark, profile or find the bottleneck.
---

# Benchmark and speed work

Measure first, change one thing at a time, measure again.

## 1. Baseline the link
If both machines have `iperf3`, record the raw link speed (`iperf3 -s` on one, `iperf3 -c <ip>`
on the other). Cipher's target is ≥ 80% of this. Over localhost, record the loopback number too.

## 2. Run the benchmark
`scripts/bench.sh` (create it if missing) should:
- generate a random test file (default 2 GB) in a temp dir
- run receiver and sender for each combination of chunk size {256K, 1M, 4M} × streams {1, 2, 4, 8}
- print a table: chunk size | streams | MB/s | peak RSS | hash OK
- also run a "1,000 × 100 KB files" case
- write results to `bench/results-<date>.md`

## 3. Find the bottleneck
- **CPU:** `go test -bench` plus `-cpuprofile`, or `pprof` on the running binary. Look at
  crypto, hashing, copying and syscalls.
- **Disk:** compare against writing to `/dev/null` (or skipping writes) to see if storage
  is the limit.
- **Network:** compare against the iperf3 number.
- **Memory:** heap profile; check for per-chunk allocations (use a `sync.Pool` of buffers).

## 4. Common wins (try in this order)
1. More parallel data streams
2. Larger chunks (fewer syscalls and frames)
3. Reuse buffers (`sync.Pool`), no per-chunk allocation
4. Pipeline: read, send and hash in separate goroutines with bounded channels
5. Tune quic-go flow-control windows (stream and connection receive windows)
6. Batch resume-bitmap flushes

## 5. Report
Before vs after table, what changed, and the chosen defaults. Update the README's speed
section. Don't keep a change that doesn't measurably help.
