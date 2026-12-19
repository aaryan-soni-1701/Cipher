# Cipher benchmark, 2026-12-19 16:15

- Link: two network namespaces, virtual cable capped at 1gbit (4 CPUs shared)
- Raw link speed (iperf3, TCP): 958 Mbits/sec
- File: 1024 MiB random; small files: 1000 x 100 KB
- Go: go1.27.5, commit d02647f plus the stage 6 changes (measured before committing)

| what | chunk | streams | speed | sender RSS MiB | receiver RSS MiB | hash OK |
|---|---|---|---|---|---|---|
| big.bin | 256K | 1 | 113.4 MB/s | 22 | 19 | yes |
| big.bin | 256K | 2 | 114.6 MB/s | 21 | 19 | yes |
| big.bin | 256K | 4 | 114.8 MB/s | 22 | 19 | yes |
| big.bin | 256K | 8 | 114.7 MB/s | 24 | 21 | yes |
| big.bin | 1M | 1 | 114.8 MB/s | 22 | 19 | yes |
| big.bin | 1M | 2 | 114.4 MB/s | 23 | 21 | yes |
| big.bin | 1M | 4 | 114.4 MB/s | 28 | 26 | yes |
| big.bin | 1M | 8 | 113.8 MB/s | 35 | 34 | yes |
| big.bin | 4M | 1 | 114.6 MB/s | 29 | 28 | yes |
| big.bin | 4M | 2 | 114.7 MB/s | 35 | 33 | yes |
| big.bin | 4M | 4 | 114.6 MB/s | 51 | 53 | yes |
| big.bin | 4M | 8 | 114.6 MB/s | 81 | 78 | yes |
| small | 1M | 4 | 117.7 MB/s | 25 | 28 | yes |
