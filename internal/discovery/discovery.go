// Package discovery finds other Cipher devices on the local network with
// mDNS/DNS-SD (service "_cipher._udp"). An advertisement carries only a
// random per-launch ID, the random display name and the port: never the
// computer's host name, the user name or the OS.
//
// What discovery finds is not trusted: anyone on the network can advertise
// any name. Pairing (the number check) authenticates the device. The
// advertised certificate fingerprint only lets an app recognise a device it
// has already paired with; the connection is then pinned to it, so a fake
// advertisement can't impersonate that device.
package discovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/mdns"

	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// Service is the DNS-SD service type Cipher advertises.
const Service = "_cipher._udp"

const (
	domain     = "local."
	txtVersion = "1"
	maxNameLen = 64
	maxPeers   = 64 // ignore floods of fake advertisements beyond this
)

// quiet discards the mdns library's logging (it would otherwise print to
// stderr).
var quiet = log.New(io.Discard, "", 0)

// Peer is a Cipher device found on the network.
type Peer struct {
	ID   string                // random per launch
	Name string                // display name, e.g. "Blue Otter" (unverified)
	Addr string                // ip:port to dial
	FP   transport.Fingerprint // claimed certificate fingerprint (pin it, don't trust it)
}

// Advertiser announces this device until Close.
type Advertiser struct {
	id     string
	server *mdns.Server
}

// Advertise announces name on port at ips (this machine's LAN addresses),
// with this launch's certificate fingerprint fp.
func Advertise(name string, port int, ips []net.IP, fp transport.Fingerprint) (*Advertiser, error) {
	idb := make([]byte, 8)
	if _, err := rand.Read(idb); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(idb)
	svc, err := newService(name, id, port, ips, fp)
	if err != nil {
		return nil, err
	}
	server, err := mdns.NewServer(&mdns.Config{Zone: svc, Logger: quiet})
	if err != nil {
		return nil, fmt.Errorf("discovery: starting mDNS: %w", err)
	}
	return &Advertiser{id: id, server: server}, nil
}

// newService builds the advertisement. Every field is set explicitly: left
// empty, the mdns library would fill in the computer's real host name.
func newService(name, id string, port int, ips []net.IP, fp transport.Fingerprint) (*mdns.MDNSService, error) {
	if len(ips) == 0 {
		return nil, errors.New("discovery: no network address to advertise")
	}
	if !validName(name) {
		return nil, fmt.Errorf("discovery: bad display name %q", name)
	}
	instance := "cipher-" + id
	host := instance + "." + domain
	txt := []string{"v=" + txtVersion, "id=" + id, "name=" + name, "fp=" + fp.String()}
	return mdns.NewMDNSService(instance, Service, domain, host, port, ips, txt)
}

// ID is this device's random ID (Browse uses it to skip ourselves).
func (a *Advertiser) ID() string { return a.id }

// Close stops announcing.
func (a *Advertiser) Close() error { return a.server.Shutdown() }

var idRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

func validName(n string) bool {
	if n == "" || len(n) > maxNameLen || !utf8.ValidString(n) {
		return false
	}
	for _, r := range n {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// parseTXT checks a peer's TXT record (untrusted) and extracts its ID, name
// and claimed fingerprint.
func parseTXT(fields []string) (id, name string, fp transport.Fingerprint, ok bool) {
	var v, fpHex string
	for _, f := range fields {
		k, val, _ := strings.Cut(f, "=")
		switch k {
		case "v":
			v = val
		case "id":
			id = val
		case "name":
			name = val
		case "fp":
			fpHex = val
		}
	}
	fp, err := transport.ParseFingerprint(fpHex)
	if err != nil || fp.IsZero() || v != txtVersion || !idRE.MatchString(id) || !validName(name) {
		return "", "", transport.Fingerprint{}, false
	}
	return id, name, fp, true
}

// Browse lists Cipher devices that answer within wait, skipping selfID.
func Browse(ctx context.Context, wait time.Duration, selfID string) ([]Peer, error) {
	// The mdns library sends each result as a pointer and may keep writing
	// to it while the query runs, so results are only read after the query
	// has finished. Its sends never block (extra results are dropped), so
	// the buffer bounds how many we keep.
	entries := make(chan *mdns.ServiceEntry, maxPeers)
	qctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	err := mdns.QueryContext(qctx, &mdns.QueryParam{
		Service: Service, Domain: "local", Timeout: wait, Entries: entries, Logger: quiet,
	})
	close(entries)

	var peers []Peer
	seen := map[string]bool{}
	for e := range entries {
		id, name, fp, ok := parseTXT(e.InfoFields)
		if !ok || id == selfID || seen[id] || e.Port < 1 || e.Port > 65535 {
			continue
		}
		var ip net.IP
		switch {
		case e.AddrV4 != nil:
			ip = e.AddrV4
		case e.AddrV6IPAddr != nil && e.AddrV6IPAddr.Zone == "":
			ip = e.AddrV6IPAddr.IP
		default:
			continue
		}
		seen[id] = true
		peers = append(peers, Peer{ID: id, Name: name, FP: fp, Addr: net.JoinHostPort(ip.String(), fmt.Sprint(e.Port))})
	}
	if err != nil && len(peers) == 0 {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	return peers, nil
}
