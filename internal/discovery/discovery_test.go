package discovery

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

func lanIPs(t *testing.T) []net.IP {
	t.Helper()
	var ips []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			ips = append(ips, n.IP)
		}
	}
	if len(ips) == 0 {
		t.Skip("no LAN address")
	}
	return ips
}

func testFP(t *testing.T) transport.Fingerprint {
	id, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Fingerprint
}

func TestAdvertiseAndBrowse(t *testing.T) {
	ips := lanIPs(t)
	a, err := Advertise("Blue Otter", 52987, ips, testFP(t))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	bfp := testFP(t)
	b, err := Advertise("Green Fox", 40001, ips, bfp)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	peers, err := Browse(ctx, 2*time.Second, a.ID())
	// Some machines (e.g. hosted CI runners on macOS and Windows) have no
	// working multicast. That says nothing about our code, so skip; but if
	// answers do arrive, they must be right.
	if err != nil {
		t.Skipf("multicast unavailable here: %v", err)
	}
	if len(peers) == 0 {
		t.Skip("no mDNS answers at all (multicast may be blocked here)")
	}
	var found *Peer
	for i, p := range peers {
		if p.ID == a.ID() {
			t.Fatal("Browse returned ourselves")
		}
		if p.ID == b.ID() {
			found = &peers[i]
		}
	}
	if found == nil {
		t.Fatalf("other device not found; got %v", peers)
	}
	if found.Name != "Green Fox" || !strings.HasSuffix(found.Addr, ":40001") || found.FP != bfp {
		t.Fatalf("peer %+v", *found)
	}
}

// The advertisement must not carry the computer's real host name.
func TestAdvertisementHasNoHostName(t *testing.T) {
	host, err := os.Hostname()
	if err != nil || host == "" {
		t.Skip("no host name")
	}
	svc, err := newService("Blue Otter", "0123456789abcdef", 52987, []net.IP{net.IPv4(192, 168, 1, 5)}, testFP(t))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.ToLower(fmt.Sprintf("%+v", *svc)) // every field we advertise
	if strings.Contains(all, strings.ToLower(host)) {
		t.Fatalf("advertisement contains the host name %q:\n%s", host, all)
	}
	if !strings.HasPrefix(svc.HostName, "cipher-0123456789abcdef.") {
		t.Fatalf("host name %q is not the random one", svc.HostName)
	}
}

func TestParseTXT(t *testing.T) {
	fp := "fp=" + strings.Repeat("ab", 32)
	good := []string{"v=1", "id=0123456789abcdef", "name=Blue Otter", fp}
	id, name, gotFP, ok := parseTXT(good)
	if !ok || id != "0123456789abcdef" || name != "Blue Otter" || gotFP.String() != strings.Repeat("ab", 32) {
		t.Fatalf("good TXT rejected: %q %q %v %v", id, name, gotFP, ok)
	}
	bad := map[string][]string{
		"wrong version": {"v=2", "id=0123456789abcdef", "name=x", fp},
		"no id":         {"v=1", "name=x", fp},
		"short id":      {"v=1", "id=abc", "name=x", fp},
		"no name":       {"v=1", "id=0123456789abcdef", fp},
		"long name":     {"v=1", "id=0123456789abcdef", "name=" + strings.Repeat("x", 65), fp},
		"control char":  {"v=1", "id=0123456789abcdef", "name=a\x1bb", fp},
		"bad utf8":      {"v=1", "id=0123456789abcdef", "name=\xff", fp},
		"no fp":         {"v=1", "id=0123456789abcdef", "name=x"},
		"short fp":      {"v=1", "id=0123456789abcdef", "name=x", "fp=abcd"},
		"non-hex fp":    {"v=1", "id=0123456789abcdef", "name=x", "fp=" + strings.Repeat("zz", 32)},
		"zero fp":       {"v=1", "id=0123456789abcdef", "name=x", "fp=" + strings.Repeat("00", 32)},
	}
	for name, txt := range bad {
		if _, _, _, ok := parseTXT(txt); ok {
			t.Errorf("%s: accepted %q", name, txt)
		}
	}
}
