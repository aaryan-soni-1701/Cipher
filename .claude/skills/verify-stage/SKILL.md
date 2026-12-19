---
name: verify-stage
description: Use before calling any Cipher change done, before every commit or merge, or when asked to verify, check or test the work. Runs the full checks plus a real two-instance transfer.
---

# Verify stage

Prove the current change works. Show the output of every step. "Should work" doesn't count.

## 1. Static checks (all must be clean)
```bash
gofmt -l .          # must print nothing
go vet ./...
go build ./...
```

## 2. Tests
```bash
go test -race -count=1 ./...
```
If a test is flaky, treat it as a bug. Don't retry it until it passes.

## 3. Coverage of the change
- List the new or changed behaviour and the test that covers each item.
- Confirm there's at least one **failure-path** test (bad input, disconnect, wrong code,
  oversized message, path traversal), wherever the stage touches that area.

## 4. Real transfer (from stage 1 onward)
Run two instances locally and transfer a generated file:
```bash
mkdir -p /tmp/cipher-test && head -c 500M /dev/urandom > /tmp/cipher-test/big.bin
# start a receiver and a sender (use the flags from CLAUDE.md), send big.bin
b3sum /tmp/cipher-test/big.bin <received-path>     # or: go run a small hash helper
```
Hashes must match. While it runs, note peak memory (`/usr/bin/time -v` or Activity Monitor);
it must stay flat, not grow with file size.

## 5. Stage-specific checks
- **Resume stages:** kill the receiver at ~50%, restart, confirm only missing chunks are sent
  (log the chunk counts) and the final hash matches.
- **Pairing or security stages:** wrong code rejected; mismatched fingerprint rejected; SAS
  emojis identical on both sides.
- **Speed stages:** run `scripts/bench.sh` and compare with the previous numbers in the README.
- **UI stages:** open the page, do the full flow by hand, and check the browser console for errors.
- **Any stage:** confirm no network call leaves the LAN (search the code for `http://`,
  `https://` and hardcoded external hosts).

## 6. Report
A short table: check → pass/fail → evidence (a command-output excerpt). List anything that
failed and what was done about it.
