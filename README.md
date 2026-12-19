# Cipher

**Send files of any size between two computers in the same room, as fast as the network
allows, encrypted end to end, with no internet, no accounts and no servers.**

![Two Cipher windows: pair by checking a 6-digit number, swipe the file up, accept, watch it arrive](docs/demo.gif)

Open Cipher on both computers. They find each other on the network; you check that both
screens show the same 6-digit number; then you **swipe the file up** toward the other
computer. The other person accepts, and the file goes straight across the local network,
checked for integrity on arrival.

> **Made by Claude.** Cipher's code, tests, benchmark scripts, demo and this README were
> written by Claude, Anthropic's AI model, working in [Claude Code](https://claude.com/claude-code).
> The repository owner wrote the brief and the rules, made the design decisions and reviewed
> every stage. See [How it was built](#how-it-was-built).

## Features (v1)

- **Finds the other computer by itself** on the same Wi-Fi or hotspot (mDNS), showing only a
  random name like "Blue Otter" (never your hostname, username or OS).
- **Three ways to pair:** click the device and compare a 6-digit number, open its pairing link
  (or QR code), or type its address and 6-digit code when automatic discovery is blocked.
- **Swipe up to send** with a mouse, trackpad, touchscreen or pen (or press ↑ on the keyboard).
  The receiver always sees who is sending what, and must accept.
- **Files and folders** of any size; folder structure preserved; thousands of small files
  without slowing down.
- **Resume:** if the Wi-Fi drops, send again and only the missing parts are sent.
- **Verified:** every file is checked with BLAKE3 on arrival (✓ or ✗ per file).
- **Live progress:** speed graph (MB/s), time left, per-file status; light and dark mode.
- **Terminal mode** too (`cipher receive`, `cipher send`, `cipher peers`).
- One small program per platform. Nothing to install, nothing loaded from the internet.

## Install and run

Download the file for your computer from the
[Releases page](https://github.com/aaryan-soni-1701/Cipher/releases) (each release lists a
`SHA256SUMS` file to check the download against), or, for the newest code, from the
[latest CI run](https://github.com/aaryan-soni-1701/Cipher/actions) (the **Artifacts** section):

| Computer | File |
|---|---|
| Windows (Intel/AMD) | `cipher-windows-amd64.exe` |
| Mac with Apple silicon (M1 and later) | `cipher-darwin-arm64` |
| Mac with Intel | `cipher-darwin-amd64` |
| Linux (x86-64) | `cipher-linux-amd64` |

Then start it on **both** computers. Your browser opens the Cipher page. Received files go to
your Downloads folder (change it with `--dir`).

- **Windows:** double-click it. SmartScreen may warn about an unknown app: *More info → Run
  anyway*. When Windows Firewall asks, allow it on **private** networks.
- **macOS:** in Terminal, `chmod +x cipher-darwin-arm64 && ./cipher-darwin-arm64`. The app is
  not signed, so the first time macOS may block it: *System Settings → Privacy & Security →
  Open Anyway* (or run `xattr -d com.apple.quarantine cipher-darwin-arm64`). Allow incoming
  connections if asked.
- **Linux:** `chmod +x cipher-linux-amd64 && ./cipher-linux-amd64`. "Choose files" uses
  `zenity` or `kdialog` if installed (drag and drop works without them). If you run a firewall,
  allow UDP for Cipher's port (`--port`) and mDNS (UDP 5353).

Or build it yourself with Go 1.26+: `go build ./cmd/cipher`.

### Sending a file

1. Both computers show each other at the top. Click the other one; **check that both screens
   show the same 6-digit number** and press *Numbers match* on both.
   (No device showing up? Click *Pair a device* and use the link, QR code or 6-digit code.)
2. Drop files on the page or click *Choose files*. They appear on a card at the bottom.
3. **Swipe the card up** toward the device (or focus it and press ↑).
4. The other person sees the file list and size, and clicks *Accept*.

### Terminal mode

```
cipher receive [--dir DIR] [--qr]                 # shows its name, a link and a 6-digit code
cipher peers                                      # lists Cipher receivers on the network
cipher send --peer "Blue Otter" FILES...          # by name, then compare the 6-digit number
cipher send --link 'cipher://...' FILES...        # by link: no number check needed
cipher send --to 192.168.1.20:41234 --code 123456 FILES...
```

Options for `send`: `--streams N` (parallel streams, default 4), `--chunk-size 1M`.

## How it works

1. **Discovery.** Each running Cipher announces itself on the local network with mDNS
   (`_cipher._udp`): a random display name, its port and its certificate fingerprint.
2. **Identity.** Every launch creates a fresh Ed25519 key and self-signed certificate. There are
   no long-term keys and no accounts.
3. **Encrypted connection.** The computers talk over **QUIC with TLS 1.3** (via
   [quic-go](https://github.com/quic-go/quic-go)), so everything, file names included, is
   encrypted with forward secrecy.
4. **Pairing (proving it's really the other computer).**
   - *Clicking a discovered device or typing a code:* after the TLS handshake both sides derive
     a **6-digit number** from the TLS session (the keying-material exporter, plus a
     commit-then-reveal exchange of random nonces so an attacker can't search for a match).
     If someone were in the middle, the two screens would show different numbers.
   - *Link or QR code:* the link carries the receiver's certificate fingerprint and a one-time
     key, so the sender checks it's talking to exactly that certificate; no number check needed.
   - The typed code is one-time, rotates every 10 minutes, and allows 5 wrong tries in total.
5. **Offer and accept.** The sender lists the files and sizes; nothing is written to disk until
   the receiver accepts (and there's enough free space).
6. **Transfer.** Files are cut into 1 MiB chunks and sent over several parallel QUIC streams
   (default 4), written straight to a preallocated `<name>.part` file, never held whole in
   memory.
7. **Verification.** The sender hashes each file with **BLAKE3** while sending; the receiver
   checks the hash after writing, then renames the file into place.
8. **Resume.** A small `<name>.cipher-resume` file records which chunks arrived. Send again
   after a drop and only the missing chunks are sent.

## Privacy and security

- **No internet, ever.** No telemetry, update checks, fonts, CDNs or analytics. The web page is
  built into the program and only talks to it. Cipher refuses to connect to anything but
  local-network IP addresses (private, link-local, loopback), even if a link says otherwise.
- **No accounts, no servers, no logs** of file contents, keys or codes.
- **Ephemeral keys:** a new identity every launch.
- **What the network sees:** the mDNS announcement (a random name, a port and a certificate
  fingerprint) and encrypted QUIC packets.
- **The local page is locked down:** it listens on `127.0.0.1` only, needs a one-time login
  link that becomes a session cookie, checks the `Host` and `Origin` headers (against DNS
  rebinding and cross-site requests) and uses a strict Content Security Policy.
- **Everything from the other computer is treated as untrusted:** file names and paths
  (no `..`, absolute paths, drive letters, symlinks, control or text-direction characters;
  writes go through Go's `os.Root`), sizes, chunk numbers and message lengths are all checked.
  Its own words never reach your screen (only Cipher's fixed messages), and a computer that
  connects and goes quiet is dropped after 20 seconds.
- **Reviewed:** an independent security review (attacker on the same Wi-Fi, malicious website)
  found no critical issues; its one high and three medium findings are fixed, with tests.

**Threat model, in brief:** someone on the same Wi-Fi can watch, drop, replay or inject packets
and run their own (modified) Cipher, and may get you to visit a malicious website while Cipher
runs. Pairing defeats a man in the middle as long as you actually compare the numbers (or use
the link). Out of scope: a compromised computer, and someone who can see both screens and
click *Numbers match* for you.

## Benchmarks

Measured with [`scripts/bench.sh`](scripts/bench.sh) in a cloud VM (4 vCPUs), with two
"laptops" in separate network stacks joined by a virtual cable capped at 1 Gbit/s. Full
tables: [`bench/`](bench/).

| Link | Raw speed (`iperf3`, TCP) | Cipher | Share of link |
|---|---|---|---|
| 1 Gbit/s cable (simulated) | 958 Mbit/s | 113–115 MB/s (≈ 915 Mbit/s) | **96%** |
| Wi-Fi-like: 300 Mbit/s, 1% packet loss (simulated) | 300 Mbit/s cap | 34 MB/s (≈ 270 Mbit/s) | 90% |
| Hotspot-like: 50 Mbit/s, 2% packet loss (simulated) | 50 Mbit/s cap | 5.8 MB/s (≈ 47 Mbit/s) | 93% |
| Same computer (localhost, CPU-bound) | – | 250–330 MB/s | – |

- Every chunk size (256 KiB, 1 MiB, 4 MiB) and stream count (1, 2, 4, 8) reaches the same
  speed on the 1 Gbit/s link, so the defaults stay at **1 MiB chunks × 4 streams**, which use
  about **28 MiB of memory** per side (4 MiB × 8 streams uses about 80 MiB).
- 1,000 files of 100 KB go as fast as one big file (118 MB/s on the 1 Gbit/s link).
- A 5 GiB file: verified, with peak memory of 25 MiB (sender) and 30 MiB (receiver).
- These are simulated links. Real Wi-Fi adds latency and interference, so expect less; run
  `scripts/bench.sh` (Linux) to measure yours.

## Known limitations

- **Some Wi-Fi networks block devices from talking to each other** ("client isolation", common
  on campus, hotel and guest networks). Use one laptop's **hotspot** instead.
- If discovery is blocked but traffic isn't, pair with the link or the 6-digit code.
- One transfer at a time per computer; pairing lasts until the app is closed.
- Someone on the network can keep entering wrong codes, which makes your code and link change;
  pairing by clicking the device still works.
- On a computer with a VPN or Docker, the link may use an address the other computer can't
  reach; *Pair a device* lists all the addresses.
- Files dropped onto the page are first copied to a temporary staging folder (the browser
  doesn't reveal their location). *Choose files* doesn't copy.
- One send can hold up to about 10,000 files.
- The laptop can't scan the QR code itself; copy the link instead.
- Tested on Linux, including two simulated laptops on Wi-Fi-like and hotspot-like links with
  packet loss and dropouts. Not yet tried on two real laptops or real macOS and Windows dialogs.

## Roadmap (v2)

Android app, Wi-Fi Direct and automatic hotspot setup, trusted devices with key pinning,
visibility modes, an encrypted received-files vault, EXIF stripping, compression and
deduplication, text and clipboard sharing, sending to several devices at once, cable mode, a
bottleneck indicator, webcam QR scanning, larger folders, and dropping files without the
staging copy. See [SPEC.md](SPEC.md).

## How it was built

Cipher was built by **Claude** (Anthropic's AI model) in Claude Code on the web, in six stages,
each a pull request:

1. **Foundation:** protocol messages and chunk frames, QUIC/TLS transport, CI.
2. **Core transfer:** one file over parallel streams, BLAKE3 check.
3. **Reliability:** resume, folders, many small files, cancel, fault injection.
4. **Pairing and security:** discovery, the 6-digit number check, links and codes.
5. **The app:** the local web page with swipe-to-send.
6. **Finish and ship:** benchmark, security review, this README, release builds.

How the work was done:

- **Human in charge.** The repository owner wrote the brief ([CLAUDE.md](CLAUDE.md)) and the
  spec ([SPEC.md](SPEC.md)), set hard rules (no internet, never weaken security, no
  hand-rolled cryptography, treat the other computer as untrusted), approved a written plan
  before each stage, and made the design decisions (for example a 6-digit number instead of
  emojis, and native file dialogs instead of copying files).
- **Tests first** for the protocol, transfer and pairing code: each test was shown failing
  before the code that makes it pass. Every stage ends with gofmt, `go vet`, the race detector
  and a real transfer between two instances with matching hashes.
- **An independent security review** by a separate Claude agent that hadn't written the code
  and acted as an attacker. Its findings were fixed test-first, and its own attack tests were
  run again to confirm they no longer work.
- **Honest about limits.** Everything was run in a cloud Linux VM, with two laptops simulated
  as separate network stacks. It hasn't yet been tried on two real laptops, or with the real
  macOS and Windows file dialogs (see [Known limitations](#known-limitations)).

## Development

```
go build ./...
go test -race ./...
go vet ./...
gofmt -l .                       # prints nothing
node --test 'web/*.test.mjs'     # swipe-gesture logic
scripts/bench.sh                 # throughput benchmark (Linux)
scripts/release.sh v1.0.0        # the four release binaries and SHA256SUMS, in dist/
```

Publishing a release on GitHub runs `.github/workflows/release.yml`, which tests, builds the
binaries for that release's tag and attaches them.

Layout: `cmd/cipher` (entry point), `internal/protocol` (messages and chunk frames),
`internal/transport` (QUIC and certificates), `internal/transfer` (sending, receiving,
resume), `internal/discovery` (mDNS), `internal/pairing` (codes, links, the 6-digit number),
`internal/ui` (local web server), `web/` (the page).
