---
name: ship
description: Use when Cipher v1 (or a milestone) is ready to publish: final checks, README, release builds and demo checklist.
---

# Ship

## 1. Final gates
- Run the `verify-stage` skill on the whole project.
- Run the `security-review` skill in a fresh session; fix every Critical and High finding.
- Run the `bench` skill and keep the numbers.
- Manual run on two real laptops: 5 GB file over Wi-Fi, the same over hotspot, plus a forced
  disconnect and resume.
- Confirm SPEC.md v1 checklist is fully ticked, or move unfinished items to v2 honestly.

## 2. README.md
- One-line pitch and a GIF or screenshot of the UI with the speed graph
- Features (v1) and roadmap (v2 from SPEC.md)
- How it works: discovery → pairing (QR / emoji SAS) → QUIC/TLS 1.3 → parallel chunked
  streams → BLAKE3 verification → resume
- Privacy section: no internet, no accounts, no logs, ephemeral keys; threat model in brief
- Benchmarks table (link speed vs Cipher speed)
- Install and run instructions for Windows, macOS and Linux
- Known limitations (e.g. networks with client isolation; use a hotspot)

## 3. Release builds
```bash
GOOS=windows GOARCH=amd64 go build -o dist/cipher-windows-amd64.exe ./cmd/cipher
GOOS=darwin  GOARCH=arm64 go build -o dist/cipher-macos-arm64      ./cmd/cipher
GOOS=darwin  GOARCH=amd64 go build -o dist/cipher-macos-amd64      ./cmd/cipher
GOOS=linux   GOARCH=amd64 go build -o dist/cipher-linux-amd64      ./cmd/cipher
```
Smoke-test at least the platforms you have. Tag `v1.0.0`; attach the binaries to a GitHub
release only when the user says to publish.

## 4. Demo (60 seconds)
Two laptops → devices appear → QR scan / emoji match → drag a large file → live MB/s graph →
pull the Wi-Fi mid-transfer → reconnect and resume → "Verified ✓".
