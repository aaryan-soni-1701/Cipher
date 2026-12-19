# SPEC.md — Cipher v1

## One-line pitch
Send files of any size between two computers in the same room, **as fast as the network
allows**, encrypted end to end, with **no internet, no accounts and no servers**.

## Goals
- **Fast:** saturate a local link. Target ≥ 80% of what `iperf3` measures on the same link.
- **Private:** end-to-end encrypted, authenticated pairing, nothing leaves the room.
- **Reliable:** large files and many small files, resume after drops, verified integrity.
- **Simple:** open the app, see the other device, verify, send.

## Non-goals for v1
Android or iOS, Wi-Fi Direct, Bluetooth, internet relay, accounts, cloud anything.

---

## v1 features (2-day scope)

### Connection
- [x] **Discovery:** each running instance advertises itself over mDNS
      (`_cipher._udp`), with a random display name and port. It must not advertise
      hostname, username or OS.
- [x] **Manual connect:** enter `ip:port` plus a pairing code (fallback when mDNS is blocked).
- [x] **QR pairing:** the receiver shows a QR code with `cipher://<ip>:<port>?fp=<cert-fingerprint>&key=<one-time key>`.
      *(Changed from `code=`: the link carries a long one-time key, never the 6-digit code, so a
      hand-typed code can't be relayed by a man in the middle to skip the number check.)*
- [ ] Works on the same Wi-Fi **and** over one laptop's hotspot.
      *(Not yet tried on real hardware. Passed in simulation (stage 6): two network namespaces
      joined by a virtual cable, shaped like Wi-Fi (300 Mbit/s, 1% loss) and a hotspot
      (50 Mbit/s, 2% loss), with 8 s and 45 s dropouts and with mDNS blocked; hashes matched.)*

### Security
- [x] **Ephemeral identity:** each app launch generates a fresh Ed25519 self-signed
      certificate. No long-term keys in v1.
- [x] **Transport:** QUIC with TLS 1.3 (forward secrecy from ephemeral key exchange).
- [x] **Authentication, two paths:**
  - *QR / code path:* the sender pins the receiver's certificate fingerprint from the QR code.
  - *Discovery and manual paths:* after the TLS handshake, both sides derive a **Short
    Authentication String (SAS)** from the TLS keying-material exporter plus a commit-reveal
    nonce exchange (so a man in the middle can't search for a match), and show it as a
    **6-digit number** (`715 204`). Both users confirm they match before anything is sent.
    A mismatch aborts. *(Changed from 4 emojis: digits look the same on every OS.)*
- [x] **Pairing code:** a 6-digit one-time code, sent inside the encrypted channel, required
      before the receiver will show an offer on the **manual** path. Max 5 attempts (counted
      across all connections), then the code rotates; it also rotates after use and after
      10 minutes. On the **discovery** path there's no code: the receiver's user confirming the
      matching number authorises the sender.
      *(The receiver can't tell the two paths apart, so the number check is what protects both;
      an incoming number check says it was started by the other computer and shows its IP.)* Pairing lasts for the app run, both directions.
      *(The receiver remembers paired devices for its run; "both directions" needs one process
      that both sends and receives, which is the stage 5 app. The CLI starts a fresh identity
      per `send`.)*
- [x] **Accept / reject:** the receiver sees the sender's name, file list and total size.
      Nothing is written to disk before acceptance. *(One transfer at a time: a second sender
      is told the receiver is busy.)*
- [x] **Untrusted input:** sanitise every path (no `..`, absolute paths, drive letters or
      symlinks); cap message sizes; check that file sizes and chunk indices are in range;
      check free disk space before accepting.
      *(Free space counts only the bytes still to receive, plus 1% and 1 MiB of headroom.
      Stage 6 review: names with control or text-direction characters are refused; the peer's
      free-text reasons are never shown (only Cipher's own fixed reasons); before an offer, each
      step from the sender has a 20 s limit (3 min during the number check), so a silent
      connection can't block the app; Cipher only dials local-network IP addresses; another
      program's `<name>.part` file is never replaced.)*
- [x] **Local UI hardening:** bind to 127.0.0.1, random token in the URL, `Host` header check.
      *(The URL's token is one-time: it becomes an HttpOnly, SameSite=Strict session cookie and a
      new link replaces it. Changes also need a same-origin `Origin`; strict CSP, no inline code.)*
- [x] **No logs** of file contents, keys or codes. No network calls outside the LAN.

### Transfer
- [x] Send **files and folders** (folder structure preserved).
- [x] **Chunking:** 1 MiB chunks (configurable), framed as
      `[fileID u32][chunkIndex u64][length u32][data]`.
- [x] **Parallel streams:** one control stream plus N data streams (default 4, configurable).
- [x] **Stream to disk:** preallocate the destination `<name>.part` and write with `WriteAt`.
      Rename on completion.
- [x] **Integrity:** the sender computes the BLAKE3 hash of each file while sending; the receiver
      verifies it after writing. A mismatch marks the file failed.
- [x] **Resume:** the receiver keeps a sidecar `<name>.cipher-resume` with a bitmap of completed
      chunks (flushed every ~64 chunks). On reconnect it sends `RESUME` with the bitmap, and
      the sender skips completed chunks.
- [x] **Small files:** many small files reuse streams; there's no per-file handshake.
- [x] **Cancel** from either side; partial files are kept for resume unless the user discards them.
      *(App: a "Discard partial files" button on the failed transfer. CLI: delete the `.part` / `.cipher-resume`.)*

### UI (local web page)
- [x] Nearby devices list with display names
- [x] Drag and drop files or folders, or pick with a file dialog. This **stages** them; it
      doesn't send them. *(The browser never reveals paths, so "Choose files / folder" opens the
      computer's own dialog (osascript, PowerShell, zenity or kdialog: no copy); dropped files are
      streamed into a temporary staging folder first and deleted after sending.)*
- [x] **Swipe up to send** (the only way to send). See "Swipe-to-send" below.
- [x] Pairing screen: QR code, 6-digit code, 6-digit number check with Confirm / Abort
- [x] Incoming offer dialog: accept / reject
- [x] Progress per file and overall, **live MB/s graph**, time remaining
- [x] Final result: verified ✓ / failed ✗ per file
- [x] Dark mode, and a clean, minimal design

### Swipe-to-send
Sending is a physical gesture: you flick the file up and away toward the other device.

- **Layout:** paired or nearby devices appear as bubbles along the **top** of the window.
  Staged files appear as a **card at the bottom** ("3 files · 1.2 GB").
- **Gesture:** press and drag the card **upward**. Use Pointer Events, so it works the same with
  mouse, trackpad drag, touchscreen and pen.
  - The card follows the pointer and scales down slightly as it rises.
  - A guide arrow and a glow on the target device show where it'll go.
  - **Send triggers** when the card is released after travelling up past **35% of the window
    height**, *or* with an upward flick velocity above a threshold (e.g. 0.8 px/ms over the
    last ~100 ms).
  - Released below the threshold → the card springs back to the bottom (nothing sent).
  - Dragging back down below the start point before releasing → cancel.
- **Choosing the device:**
  - Only one paired device → swiping straight up sends to it.
  - Several devices → the card goes to the bubble it's dragged closest to (the horizontal
    position at release picks the target, which gets highlighted while you drag).
  - No paired device → the swipe is blocked and the card shakes with the hint "Pair a device first".
- **After the swipe:** the card animates flying off the top toward the device bubble, then
  becomes a progress ring on that bubble with live MB/s. The receiver sees the file **drop in
  from the top** of their screen inside the accept/reject dialog.
- **Security isn't bypassed:** swiping only creates the OFFER. Pairing, number (SAS)
  confirmation and the receiver's accept/reject still apply exactly as before.
- **Accessibility:** keyboard equivalent, where focus on the card plus **↑ (Up arrow)** sends
  (arrow keys pick the device when there are several, Esc cancels). Honour
  `prefers-reduced-motion` (simple fade instead of the fly-off animation).
- **Tests:** unit-test the threshold and velocity logic and target selection as pure functions;
  manually test with mouse, trackpad and a touchscreen laptop if available.

---

## Protocol (control stream messages, length-prefixed JSON)
| Message | Direction | Purpose |
|---|---|---|
| `HELLO {name, version, port}` | both | identify, check version; `port` = where the app receives (so a paired device can send back) |
| `PAIR {method, code}` | sender → receiver | method `key` (link), `code` (typed), `sas` (discovery) or `paired` (earlier this run) |
| `PAIR_OK` / `PAIR_FAIL {attemptsLeft}` | receiver → sender | result |
| `SAS_COMMIT {commit}` | sender → receiver | SHA-256 of the sender's secret nonce |
| `SAS_NONCE {nonce}` | both | receiver's nonce, then the sender's (checked against the commit) |
| `SAS_CONFIRM {ok}` | both | user confirmed the numbers match |
| `OFFER {transferID, chunkSize, files:[{id, path, size, mtime}], dirs}` | sender → receiver | what will be sent |
| `ACCEPT {transferID, resume:{fileID: bitmapBase64}}` / `REJECT` | receiver → sender | decision, plus chunks already held |
| `FILE_DONE {fileID, blake3}` | sender → receiver | file finished, expected hash |
| `VERIFIED {fileID, ok}` | receiver → sender | integrity result |
| `CANCEL {reason}` | both | stop |
| `DONE` | sender → receiver | all files sent; sent instead of `OFFER` right after pairing, it means "pairing only" |

Data streams carry only chunk frames. Each message has a max size (control 1 MiB, chunk
header + configured chunk size).

---

## Build stages
Build one stage at a time. **After each stage, stop.** The user tests it by hand (the
"Try it" line) before the next stage starts. Day 1 = stages 1–3, day 2 = stages 4–6.

### Stage 1: Foundation (~2 h) ✅ done
- `go mod init`, folder skeleton from CLAUDE.md, `.gitignore`, GitHub Actions CI running
  `go vet` and `go test -race`.
- CI also **builds ready-to-run binaries** for Windows (amd64), macOS (arm64 + amd64) and
  Linux (amd64) on every push and uploads them as workflow artifacts, so the user can test
  on real laptops without installing Go.
- `internal/protocol`: control messages (length-prefixed JSON) and chunk-frame encode/decode,
  with max-size checks. Tests first, including malformed and oversized input.
- `internal/transport`: ephemeral Ed25519 self-signed cert, QUIC listener and dialer.
- **You'll have:** a compiling project with tested protocol code.
- **Try it:** `go test -race ./...` is green, and CI is green on GitHub.

### Stage 2: Core transfer (~3 h) ✅ done
- Send one file between two instances over QUIC (terminal only, `cipher send` / `cipher receive`).
- 1 MiB chunks, preallocated `.part` file, `WriteAt`, rename on completion.
- BLAKE3 hash while sending, verified on the receiver.
- Parallel data streams (default 4), then measure the speedup vs 1 stream.
- **You'll have:** a fast, encrypted file sender that runs in the terminal.
- **Try it:** send a 2–5 GB file between two terminals; hashes match; RAM stays flat.
- *Measured (cloud VM, 4 vCPU, localhost, 2 GiB, 1 MiB chunks):* 1 stream 310–331 MB/s,
  2 streams 330, 4 streams 324–374, 8 streams 321 MB/s; peak RSS 18–34 MiB per side.
  Localhost is CPU-bound (both peers share 4 vCPUs), so streams don't help here; re-measure
  on a real Wi-Fi link in stage 6.

### Stage 3: Reliability (~3 h) ✅ done
- Resume: bitmap sidecar, RESUME in ACCEPT; only missing chunks are re-sent.
- Folders (structure preserved) and many small files without per-file slowdown.
- Cancel from either side.
- Fault-injection test with a lossy/disconnecting UDP proxy.
- **You'll have:** a transfer engine that survives drops and handles real-world folders.
- **Try it:** kill the receiver at 50%, restart, confirm it resumes; send a folder of
  1,000 small files.
- *Measured (cloud VM, localhost):* `kill -9` of the receiver mid-way on 2 GiB → 1,119 of
  2,048 chunks kept, the rerun sent only the rest, SHA-256 matched. 1,000 × 64 KiB files in
  ~0.39 s vs ~0.21 s for one 62.5 MiB file (~0.2 ms per file); 10,000 files in 3.5 s.
  5% packet loss + 2 ms delay: transfer completes and verifies.

### Stage 4: Pairing and security (~3 h) ✅ done (terminal; UI in stage 5)
- mDNS discovery (random display name, nothing identifying).
- Pairing code (6 digits, attempt limit), QR with cert fingerprint, 6-digit number check
  (SAS) with commit-reveal from the TLS
  exporter, accept/reject flow.
- Path sanitisation, size and range checks, free-disk check.
- **You'll have:** two laptops that find each other and pair securely.
- **Try it:** on two real laptops (same Wi-Fi, then over a hotspot): they discover each other,
  the numbers match, a wrong code is rejected.
- *Verified (cloud VM, localhost, CLI):* `--peer` (mDNS), `--link` and `--to/--code` all
  transfer and verify; both screens show the same number; "no" on either side stops both
  in ~0.5 s; 5 wrong codes rotate the code; a used link and a link with another fingerprint
  are refused; a declined offer writes nothing; a second sender gets "busy". Not testable
  here: two real laptops, Wi-Fi and hotspot.

### Stage 5: The app (UI) (~4 h) ✅ done
- Local web UI (embedded, 127.0.0.1, session token, `Host` check), opened automatically.
- Device bubbles at the top, file staging card at the bottom, **swipe-up-to-send** with
  threshold/velocity/target logic and the Up-arrow fallback.
- Pairing screen (QR, code, number check), accept/reject dialog with drop-in animation.
- Progress rings, live MB/s graph, time remaining, verified ✓ / failed ✗, dark mode.
- **You'll have:** the full app.
- **Try it:** the whole flow by hand on two laptops, with a mouse and a trackpad.
- *Verified (cloud VM, two app instances, headless Chromium):* devices found over mDNS; pairing
  by clicking a bubble showed the same number on both pages; swipe with real pointer events sent
  1.57 GB at ~330 MB/s (SHA-256 matched); the offer dropped in on the receiver; sending back by
  keyboard (↑) needed no number check; swipe without a paired device was blocked; the used login
  link was refused. Not testable here: real file dialogs, trackpad/touch, two laptops.

### Stage 6: Finish and ship (~2–3 h) ✅ done (simulated; no second laptop)
- `bench` skill: tune chunk size and stream count; record numbers.
- `security-review` skill in a fresh session; fix every Critical and High finding.
- README (pitch, GIF, how it works, privacy, benchmarks, v2 roadmap), release builds.
- **You'll have:** v1 on GitHub, ready to demo.
- **Try it:** a 60-second demo run from scratch on two laptops.
- *Measured (cloud VM, 4 vCPUs):* `scripts/bench.sh --netns 1gbit` (two network namespaces,
  virtual cable capped at 1 Gbit/s, iperf3 958 Mbit/s): 113–115 MB/s for every chunk size ×
  stream count (≈ 96% of the link); 1,000 × 100 KB files 118 MB/s. Localhost is CPU-bound
  (250–330 MB/s, differences within noise). Defaults kept (1 MiB × 4 streams, ~28 MiB RSS;
  4 MiB × 8 uses ~80 MiB). 5 GiB file verified with peak RSS 25 / 30 MiB. Only local
  connections seen (`ss`: UDP listeners and 127.0.0.1 TCP; the page made no other request).
- *Security review* (independent agent, attacker on the LAN and a malicious website): no
  Critical; fixed High H1 (a peer's reason text with terminal escape codes printed by the CLI)
  and Medium M1 (a silent connection held the app busy), M2 (incoming number check didn't say
  who started it), M3 (a fake mDNS answer could rename, redirect and unpair a paired device);
  fixed Low L1 (another program's `.part` file replaced), L2 (control and bidi characters in
  names), L3 (folder under a file in an offer), L4 (dialling non-LAN addresses). L5, L6 and
  code-rotation by wrong guesses are in v2. Each fix has a regression test; the reviewer's
  proof-of-concept tests no longer reproduce.
- *Release:* `scripts/release.sh` builds the four binaries and `SHA256SUMS`; publishing a
  release on GitHub runs `.github/workflows/release.yml`, which tests, builds for that tag and
  attaches them.
- *Not done on hardware:* the 60-second demo on two laptops (the user has one); the README
  GIF was recorded from two app instances in one network namespace instead.

## Test plan
- **Unit:** protocol framing round-trips; malformed or oversized messages rejected; path
  sanitisation (`../../etc/passwd`, `C:\x`, absolute paths, symlinks); resume bitmap logic; SAS
  derivation identical on both sides.
- **Integration (in-process, two peers):** transfer a random 200 MB file, hashes match;
  a folder of 1,000 small files; cancel mid-way then resume; a wrong pairing code is rejected;
  a mismatched certificate fingerprint is rejected.
- **Fault injection:** a UDP proxy between the peers that drops or delays packets and
  disconnects mid-transfer. The transfer must finish (or resume) with correct hashes.
- **Manual (two real laptops):** 5 GB file over Wi-Fi and over hotspot; disconnect Wi-Fi
  mid-transfer and reconnect; watch RAM stay flat.
- **Benchmark:** `scripts/bench.sh` reports MB/s for chunk sizes {256K, 1M, 4M} × streams
  {1, 2, 4, 8}.

## Success criteria for v1
- 5 GB transfer completes and verifies; memory stays under ~200 MB throughout.
- Resume works after a forced disconnect.
- 1,000 small files transfer without per-file slowdown.
- No test or manual check finds a way to write outside the chosen download folder.
- No outbound connection outside the LAN (check with a firewall or `lsof`/`netstat`).

---

## v2 (later; do not build in v1)
- Android app (Flutter or Kotlin) with the same Go core (gomobile)
- Wi-Fi Direct / hotspot auto-setup
- Trusted devices with key pinning, plus a warning when a key changes
- Visibility modes (Off / Trusted only / Everyone for 10 min)
- Encrypted received-files vault, self-destructing files
- EXIF / location stripping
- Deduplication, smart compression (zstd for compressible types)
- Text and clipboard sharing, previews
- Multi-receiver broadcast
- Cable mode (Thunderbolt / Ethernet auto-detect)
- Benchmarks against LocalSend and Quick Share; bottleneck indicator (disk / CPU / network)
- Scanning a QR code with a laptop webcam (v1 shows the QR and a copyable link)
- Folders over ~10,000 files (v1 caps one OFFER at 1 MiB): paginated or streamed offers
- Resume without re-reading already-verified files on the sender (cache hashes)
- Dropping files without the staging copy (stream them from the browser on demand)
- Changing the download folder from the page (v1: `--dir`)
- From the stage 6 security review (Low, not fixed in v1): pass the login link to the browser
  without putting it on a command line (other local users can read it); advertise only
  addresses on LAN interfaces and pick the link's IP by the default route (v1 lists every
  non-loopback IPv4, VPN and Docker ones included); count wrong pairing codes per sender so a
  stranger can't keep rotating the code and link; ask "Allow?" before showing an incoming
  number check, or accept incoming pairing only while the pairing sheet is open
