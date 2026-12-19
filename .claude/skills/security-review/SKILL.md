---
name: security-review
description: Use when asked for a security review, audit or attack of Cipher, after finishing pairing or transfer code, and before any release. Best run in a fresh session or subagent that did not write the code.
---

# Security review

Act as an attacker who's on the same Wi-Fi, not as the author. Assume the code is wrong until
it's shown to be right. **Don't fix anything during the review**; report first.

If running inside the session that wrote the code, delegate this to a subagent with only
`CLAUDE.md`, `SPEC.md` and the source as context.

## Threat model
- An attacker on the same LAN can see, drop, replay and inject packets, and can run their
  own Cipher instance or a modified one.
- An attacker can trick the user into visiting a malicious website while Cipher is running
  (it'll target the local UI server).
- The attacker can't break TLS 1.3 or standard crypto primitives.

## Checklist (cite file:line for every finding)
**Pairing and authentication**
- Can a man-in-the-middle complete pairing without the users noticing? Check fingerprint
  pinning on the QR path and the SAS derivation (TLS exporter label, both sides identical,
  enough bits, shown before any data).
- Is any data accepted before pairing and SAS confirmation?
- Pairing code: attempt limit enforced server-side? Rotates after failure? Constant-time compare?
- Any `InsecureSkipVerify` without a custom fingerprint check?

**Untrusted peer input**
- Path traversal: `..`, absolute paths, `C:\`, UNC paths, symlinks, Unicode tricks, empty names,
  names that collide with existing files.
- Length fields: oversized messages, negative or overflowing sizes, chunk index out of range,
  file size lies (more chunks than declared).
- Resource exhaustion: unlimited streams, unlimited files, huge offers, disk fill before accept.
- Malformed JSON or protocol-state confusion (e.g. a chunk before ACCEPT, a duplicate FILE_DONE).

**Local UI server**
- Bound to 127.0.0.1 only? Session token required on every endpoint? `Host` header checked
  (DNS rebinding)? CORS closed? CSRF possible on accept/send endpoints?

**Privacy**
- What does the mDNS advertisement reveal? (Should be a random name and port only.)
- Any outbound connection outside the LAN, external asset or telemetry?
- Logs containing keys, codes, file names or contents?

**Crypto hygiene**
- Only standard library and quic-go TLS; no custom crypto.
- `crypto/rand` (not `math/rand`) for codes, names and keys.

## Output
Findings grouped by severity: **Critical / High / Medium / Low**. For each: what it is,
file:line, how to exploit it (concrete steps), and the suggested fix. End with "What looks solid"
and any tests that should be added to prevent regressions.
