package pairing

import (
	"bytes"
	"strings"
	"testing"

	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

func testLink(t *testing.T) Link {
	t.Helper()
	id, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return Link{Addr: "192.168.1.23:52987", FP: id.Fingerprint, Key: NewGuard().Key()}
}

func TestLinkRoundTrip(t *testing.T) {
	l := testLink(t)
	s := l.String()
	if !strings.HasPrefix(s, "cipher://192.168.1.23:52987?") {
		t.Fatalf("link %q", s)
	}
	got, err := ParseLink(s)
	if err != nil {
		t.Fatal(err)
	}
	if got != l {
		t.Fatalf("round trip: %+v != %+v", got, l)
	}
	if got, err := ParseLink("  " + s + "\n"); err != nil || got != l {
		t.Fatalf("pasted with spaces: %v", err)
	}
	v6 := Link{Addr: "[fd00::5]:7777", FP: l.FP, Key: l.Key}
	if got, err := ParseLink(v6.String()); err != nil || got != v6 {
		t.Fatalf("IPv6: %+v, %v", got, err)
	}
}

func TestParseLinkRejects(t *testing.T) {
	l := testLink(t)
	fp, key := l.FP.String(), l.Key
	bad := map[string]string{
		"empty":          "",
		"wrong scheme":   "https://192.168.1.23:52987?fp=" + fp + "&key=" + key,
		"hostname":       "cipher://evil.example.com:52987?fp=" + fp + "&key=" + key,
		"no port":        "cipher://192.168.1.23?fp=" + fp + "&key=" + key,
		"port 0":         "cipher://192.168.1.23:0?fp=" + fp + "&key=" + key,
		"port too big":   "cipher://192.168.1.23:70000?fp=" + fp + "&key=" + key,
		"no fp":          "cipher://192.168.1.23:52987?key=" + key,
		"short fp":       "cipher://192.168.1.23:52987?fp=abcd&key=" + key,
		"no key":         "cipher://192.168.1.23:52987?fp=" + fp,
		"6-digit code":   "cipher://192.168.1.23:52987?fp=" + fp + "&key=123456",
		"lowercase key":  "cipher://192.168.1.23:52987?fp=" + fp + "&key=" + strings.ToLower(key),
		"extra param":    "cipher://192.168.1.23:52987?fp=" + fp + "&key=" + key + "&x=1",
		"repeated param": "cipher://192.168.1.23:52987?fp=" + fp + "&fp=" + fp + "&key=" + key,
		"path":           "cipher://192.168.1.23:52987/x?fp=" + fp + "&key=" + key,
		"user info":      "cipher://me@192.168.1.23:52987?fp=" + fp + "&key=" + key,
	}
	for name, s := range bad {
		if _, err := ParseLink(s); err == nil {
			t.Errorf("%s: accepted %q", name, s)
		}
	}
}

func TestLinkQR(t *testing.T) {
	l := testLink(t)
	art, err := l.TerminalQR()
	if err != nil || len(strings.Split(art, "\n")) < 10 {
		t.Fatalf("terminal QR: %v\n%s", err, art)
	}
	png, err := l.PNG(256)
	if err != nil || !bytes.HasPrefix(png, []byte("\x89PNG")) {
		t.Fatalf("PNG: %v", err)
	}
}
