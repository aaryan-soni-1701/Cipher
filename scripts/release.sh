#!/usr/bin/env bash
# Builds the release binaries into dist/ (not committed), with their SHA-256 sums.
#   scripts/release.sh            # version from `git describe`, e.g. v1.0.0
#   scripts/release.sh v1.0.0
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
rm -rf dist && mkdir dist
for t in windows/amd64/cipher-windows-amd64.exe darwin/arm64/cipher-darwin-arm64 \
         darwin/amd64/cipher-darwin-amd64 linux/amd64/cipher-linux-amd64; do
  IFS=/ read -r os arch out <<<"$t"
  echo "building $out ($VERSION)"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" -o "dist/$out" ./cmd/cipher
done
(cd dist && sha256sum cipher-* > SHA256SUMS)
ls -l dist
