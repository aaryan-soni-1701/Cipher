package transfer

import (
	"strings"
	"unicode"
)

// peerReasons are the only reasons a Cipher peer ever gives (reasonFor, the
// fixed REJECT and connection-close reasons). They are what we show.
var peerReasons = map[string]bool{
	"cancelled": true, "invalid offer": true, "unsafe file name": true, "invalid chunk": true,
	"integrity check failed": true, "protocol error": true, "rejected": true,
	"peer cancelled": true, "pairing failed": true, "declined": true, "not enough space": true,
	"transfer failed": true, "busy": true, "bad certificate": true, "bad options": true, "done": true,
}

// cleanPeerText turns a reason chosen by the peer into one safe to show.
// Anything but a known reason is replaced: a hostile peer could otherwise
// put its own words (or terminal escape codes) on our screen, such as a
// fake "re-pair using this link" message.
func cleanPeerText(s string) string {
	if peerReasons[s] {
		return s
	}
	return "no details given"
}

// hasControl reports whether s contains a control character or a
// text-direction override.
func hasControl(s string) bool {
	return strings.ContainsFunc(s, isControl)
}

// isControl matches C0 and C1 control codes and DEL, line and paragraph
// separators, and the text-direction controls.
func isControl(r rune) bool {
	return unicode.Is(unicode.Cc, r) || r == 0x2028 || r == 0x2029 || isBidiControl(r)
}

// isBidiControl reports whether r changes the direction text is shown in
// (it can make "invoice\u202efdp.exe" look like "invoiceexe.pdf").
func isBidiControl(r rune) bool {
	switch {
	case r == 0x061c, r == 0x200e, r == 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}
