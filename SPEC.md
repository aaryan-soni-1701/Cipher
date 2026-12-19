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
- [ ] **Discovery:** each running instance advertises itself over mDNS
      (`_cipher._udp`), with a random display name and port. It must not advertise
      hostname, username or OS.
- [ ] **Manual connect:** enter `ip:port` plus a pairing code (fallback when mDNS is blocked).
- [ ] **QR pairing:** the receiver shows a QR code with `cipher://<ip>:<port>?fp=<cert-fingerprint>&code=<code>`.
- [ ] Works on the same Wi-Fi **and** over one laptop's hotspot.

### Security
- [x] **Ephemeral identity:** each app launch generates a fresh Ed25519 self-signed
      certificate. No long-term keys in v1.
- [x] **Transport:** QUIC with TLS 1.3 (forward secrecy from ephemeral key exchange).
- [ ] **Authentication, two paths:**
  - *QR / code path:* the sender pins the receiver's certificate fingerprint from the QR code.
  - *Discovery path:* after the TLS handshake, both sides derive a **Short Authentication
    String (SAS)** from the TLS keying-material exporter and show it as **4 emojis**.
    Both users confirm they match before anything is sent. A mismatch aborts.
- [ ] **Pairing code:** a 6-digit one-time code, sent inside the encrypted channel, required
      before the receiver will show an offer. Max 5 attempts, then the code rotates.
- [ ] **Accept / reject:** the receiver sees the sender's name, file list and total size.
      Nothing is written to disk before acceptance.
- [ ] **Untrusted input:** sanitise every path (no `..`, absolute paths, drive letters or
      symlinks); cap message sizes; check that file sizes and chunk indices are in range;
      check free disk space before accepting.
      *(Done so far: paths, symlinks (via `os.Root`), message sizes, sizes and chunk ranges.
      Still to do in stage 4: the free-disk-space check.)*
- [ ] **Local UI hardening:** bind to 127.0.0.1, random token in the URL, `Host` header check.
- [ ] **No logs** of file contents, keys or codes. No network calls outside the LAN.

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
      *(CLI: delete the `.part` / `.cipher-resume` to discard; a Discard button comes with the UI in stage 5.)*

### UI (local web page)
- [ ] Nearby devices list with display names
- [ ] Drag and drop files or folders, or pick with a file dialog. This **stages** them; it
      doesn't send them.
- [ ] **Swipe up to send** (the only way to send). See "Swipe-to-send" below.
- [ ] Pairing screen: QR code, 6-digit code, 4-emoji SAS with Confirm / Abort
- [ ] Incoming offer dialog: accept / reject
- [ ] Progress per file and overall, **live MB/s graph**, time remaining
- [ ] Final result: verified ✓ / failed ✗ per file
- [ ] Dark mode, and a clean, minimal design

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
- **Security isn't bypassed:** swiping only creates the OFFER. Pairing, emoji SAS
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
| `HELLO {name, version}` | both | identify, check version |
| `PAIR {code}` | sender → receiver | prove knowledge of the pairing code |
| `PAIR_OK` / `PAIR_FAIL {attemptsLeft}` | receiver → sender | result |
| `SAS_CONFIRM {ok}` | both | user confirmed the emojis match |
| `OFFER {transferID, chunkSize, files:[{id, path, size, mtime}], dirs}` | sender → receiver | what will be sent |
| `ACCEPT {transferID, resume:{fileID: bitmapBase64}}` / `REJECT` | receiver → sender | decision, plus chunks already held |
| `FILE_DONE {fileID, blake3}` | sender → receiver | file finished, expected hash |
| `VERIFIED {fileID, ok}` | receiver → sender | integrity result |
| `CANCEL {reason}` | both | stop |
| `DONE` | sender → receiver | all files sent |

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

### Stage 4: Pairing and security (~3 h)
- mDNS discovery (random display name, nothing identifying).
- Pairing code (6 digits, attempt limit), QR with cert fingerprint, emoji SAS from the TLS
  exporter, accept/reject flow.
- Path sanitisation, size and range checks, free-disk check.
- **You'll have:** two laptops that find each other and pair securely.
- **Try it:** on two real laptops (same Wi-Fi, then over a hotspot): they discover each other,
  emojis match, a wrong code is rejected.

### Stage 5: The app (UI) (~4 h)
- Local web UI (embedded, 127.0.0.1, session token, `Host` check), opened automatically.
- Device bubbles at the top, file staging card at the bottom, **swipe-up-to-send** with
  threshold/velocity/target logic and the Up-arrow fallback.
- Pairing screen (QR, code, emojis), accept/reject dialog with drop-in animation.
- Progress rings, live MB/s graph, time remaining, verified ✓ / failed ✗, dark mode.
- **You'll have:** the full app.
- **Try it:** the whole flow by hand on two laptops, with a mouse and a trackpad.

### Stage 6: Finish and ship (~2–3 h)
- `bench` skill: tune chunk size and stream count; record numbers.
- `security-review` skill in a fresh session; fix every Critical and High finding.
- README (pitch, GIF, how it works, privacy, benchmarks, v2 roadmap), release builds.
- **You'll have:** v1 on GitHub, ready to demo.
- **Try it:** a 60-second demo run from scratch on two laptops.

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
- Folders over ~10,000 files (v1 caps one OFFER at 1 MiB): paginated or streamed offers
- Resume without re-reading already-verified files on the sender (cache hashes)
