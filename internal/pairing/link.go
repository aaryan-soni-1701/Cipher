package pairing

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/skip2/go-qrcode"

	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// Link is what the receiver shows as a QR code and as text:
//
//	cipher://192.168.1.23:52987?fp=<certificate fingerprint>&key=<one-time key>
//
// The sender pins the fingerprint, so it can't be talking to anyone else,
// and proves it got the link from the receiver's screen with the key.
type Link struct {
	Addr string // ip:port
	FP   transport.Fingerprint
	Key  string
}

var keyRE = regexp.MustCompile(`^[A-Z2-7]{26}$`)

func (l Link) String() string {
	u := url.URL{Scheme: "cipher", Host: l.Addr, RawQuery: "fp=" + l.FP.String() + "&key=" + l.Key}
	return u.String()
}

// ParseLink parses and strictly checks a link (it may have come from
// anywhere: a QR code, a chat message, a typo).
func ParseLink(s string) (Link, error) {
	bad := func(why string) (Link, error) { return Link{}, fmt.Errorf("pairing: not a valid Cipher link: %s", why) }
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return bad(err.Error())
	}
	if u.Scheme != "cipher" || u.Opaque != "" || u.User != nil || u.Path != "" || u.Fragment != "" {
		return bad("expected cipher://IP:PORT?fp=...&key=...")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return bad("missing port")
	}
	if net.ParseIP(host) == nil {
		return bad("the address must be an IP address")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return bad("bad port")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 2 || len(q["fp"]) != 1 || len(q["key"]) != 1 {
		return bad("expected exactly fp and key")
	}
	fp, err := transport.ParseFingerprint(q.Get("fp"))
	if err != nil {
		return bad("bad fingerprint")
	}
	if !keyRE.MatchString(q.Get("key")) {
		return bad("bad key")
	}
	return Link{Addr: net.JoinHostPort(host, port), FP: fp, Key: q.Get("key")}, nil
}

// TerminalQR renders the link as a QR code made of text block characters.
func (l Link) TerminalQR() (string, error) {
	q, err := qrcode.New(l.String(), qrcode.Medium)
	if err != nil {
		return "", err
	}
	return q.ToSmallString(false), nil
}

// PNG renders the link as a size×size PNG QR code (for the UI).
func (l Link) PNG(size int) ([]byte, error) {
	if size < 64 {
		return nil, errors.New("pairing: QR too small to scan")
	}
	return qrcode.Encode(l.String(), qrcode.Medium, size)
}
