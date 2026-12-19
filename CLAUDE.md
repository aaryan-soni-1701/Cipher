# CLAUDE.md — Cipher

## What this is
Cipher is a **fast, private, offline file sharer for two computers in the same room**.
Files go directly from one device to the other over the local network (same Wi-Fi, or one
laptop's hotspot), encrypted end to end. There are no servers, no accounts and no internet.

The full scope is in `SPEC.md`. **Only build what SPEC.md marks as v1.** If something new
comes up, add it to the v2 list in SPEC.md. Don't build it.

## About me (adjust how you explain things)
- Second-year CS student. Comfortable with Java and C++. **New to Go.**
- Explain non-obvious Go concepts in one or two lines when you first use them
  (goroutines, channels, contexts, interfaces, `defer`, error wrapping).
- I have **2 days** for v1. Prefer the simplest design that meets the spec.

## Where development happens
- I develop in **Claude Code on the web** (claude.ai/code). You run in a cloud Linux VM with this
  repo cloned. I can't run commands myself, so **you run every check and show me the output**.
- In the VM you can build, run tests and run two Cipher instances against each other on
  localhost. You **can't** test mDNS discovery between real machines, hotspots or the UI on a
  real screen. For those, I download the CI-built binaries (see SPEC.md stage 1) and test on
  two laptops. Tell me exactly what to try and which artifact to download.
- Push your work to a branch at the end of each stage so I can open a pull request.

## Stack
- **Language:** Go (latest stable). One module, one binary.
- **Transport:** QUIC via `github.com/quic-go/quic-go` (TLS 1.3 built in).
- **Discovery:** mDNS / DNS-SD (`github.com/grandcat/zeroconf` or `github.com/hashicorp/mdns`).
- **Hashing:** BLAKE3 (`github.com/zeebo/blake3` or `lukechampine.com/blake3`).
- **QR codes:** `github.com/skip2/go-qrcode`.
- **UI:** a local web page (plain HTML/CSS/JS, no framework, no build step) served by the
  Go binary and embedded with `go:embed`.
- Check each library's current API with `go doc` or its README before using it.
  Don't rely on memory, because APIs change.
- **Don't add any other dependency without asking me first.**

## Folder layout
```
cmd/cipher/main.go          entry point: flags, wiring, starts UI server
internal/protocol/        message types and chunk framing (pure, well tested)
internal/transport/       QUIC listener/dialer, ephemeral certs, stream helpers
internal/transfer/        sender, receiver, chunking, resume state, hashing
internal/discovery/       mDNS advertise and browse
internal/pairing/         pairing codes, QR payload, number verification (SAS)
internal/ui/              local HTTP server, REST + SSE endpoints
web/                      index.html, app.js, style.css (embedded)
testdata/                 small fixtures only; large test files are generated at runtime
scripts/bench.sh          throughput benchmark
```

## Hard rules (never break these)
1. **No internet.** The app must never contact anything outside the local network:
   no telemetry, update checks, CDNs, fonts or analytics. All web assets are embedded.
2. **Never weaken security** to make something work. That means no `InsecureSkipVerify`
   without the fingerprint pinning described in SPEC.md, no plaintext fallback, and no
   disabling verification "temporarily".
3. **Don't hand-roll cryptography.** Use TLS 1.3 from quic-go and Go's standard `crypto/*`.
4. **Treat everything from the peer as untrusted:** file names, paths, sizes, chunk indices,
   message lengths. Reject path traversal (`..`, absolute paths, drive letters, symlinks).
5. **The UI server binds to `127.0.0.1` only.** It requires a random session token and
   checks the `Host` header (to protect against DNS rebinding).
6. **Never load a whole file into memory.** Stream chunks to and from disk.
7. **No logging of file contents, keys or pairing codes.**

## How to work with me
- **Plan first.** For any new stage, propose the design and the files you'll touch, then
  wait for my approval before writing code.
- **Tests first** for `protocol`, `transfer` and `pairing`. Write the tests, show they fail,
  then implement.
- **One stage at a time** (see SPEC.md "Build stages"). Leave the code compiling and the tests
  passing at the end of each step. **When a stage is finished, stop** and tell me what to try
  by hand. Don't start the next stage until I say so.
- **Verify before saying "done".** Run the commands below and show me the output.
  "It should work" doesn't count.
- If you're unsure about a library API or a protocol detail, say so and check the docs.
- When you finish a stage, summarise: what changed, how it was verified, and any known gaps.

## Commands
```bash
go build ./...                      # build
go test ./...                       # unit + integration tests
go test -race ./...                 # run before every commit
go vet ./...                        # static checks
gofmt -l .                          # must print nothing
go run ./cmd/cipher                   # run the app (opens the UI on localhost)
go run ./cmd/cipher --name laptop-b --port 0   # second instance for local testing
./scripts/bench.sh                  # throughput benchmark
```

## Definition of done (for each stage)
- [ ] `go build`, `go vet`, `gofmt -l .` and `go test -race ./...` all clean
- [ ] New behaviour covered by tests, including at least one failure or edge case
- [ ] Tried for real: two instances transferring an actual file, hashes match
- [ ] SPEC.md checklist updated
- [ ] Committed with a clear message (`stage N: <what>`)

## Git
- One branch per stage (`stage-3-reliability`), merged after review.
- Never commit generated large test files, `.part` files or resume state.
