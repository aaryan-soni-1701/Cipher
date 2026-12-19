package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// ErrNotLocal: Cipher only ever connects to addresses on the local network.
var ErrNotLocal = errors.New("transport: not a local network address")

// cgnat is the carrier-grade NAT range, which some hotspots hand out.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// IsLocal reports whether ip is on a local network: private ranges (home
// Wi-Fi and every common hotspot), link-local, carrier-grade NAT, or this
// computer (loopback).
func IsLocal(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	a, ok := netip.AddrFromSlice(ip)
	return ok && cgnat.Contains(a.Unmap())
}

// checkLocal accepts only "ip:port" with a local IP: no host names, which
// would need a DNS lookup.
func checkLocal(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrNotLocal, addr)
	}
	if ip := net.ParseIP(host); ip == nil || !IsLocal(ip) {
		return fmt.Errorf("%w: %s", ErrNotLocal, addr)
	}
	return nil
}
