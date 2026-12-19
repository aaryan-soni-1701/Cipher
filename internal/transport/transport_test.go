package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func mustIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestNewIdentity(t *testing.T) {
	a, b := mustIdentity(t), mustIdentity(t)
	if a.Fingerprint == b.Fingerprint {
		t.Fatal("two identities share a fingerprint")
	}
	if a.Fingerprint != FingerprintOf(a.Cert.Certificate[0]) {
		t.Fatal("fingerprint does not match certificate")
	}
	if _, ok := a.Cert.Leaf.PublicKey.(ed25519.PublicKey); !ok {
		t.Fatalf("key type %T, want Ed25519", a.Cert.Leaf.PublicKey)
	}
	// Nothing identifying in the certificate.
	leaf := a.Cert.Leaf
	if leaf.Subject.CommonName != "cipher" || len(leaf.DNSNames) != 0 ||
		len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 ||
		len(leaf.Subject.Organization) != 0 {
		t.Fatalf("certificate carries identifying data: %+v", leaf.Subject)
	}
}

func TestFingerprintParse(t *testing.T) {
	id := mustIdentity(t)
	got, err := ParseFingerprint(id.Fingerprint.String())
	if err != nil || got != id.Fingerprint {
		t.Fatalf("round trip failed: %v", err)
	}
	for _, bad := range []string{"", "zz", strings.Repeat("a", 63), strings.Repeat("a", 66)} {
		if _, err := ParseFingerprint(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestTLSConfigsAreStrict(t *testing.T) {
	id := mustIdentity(t)
	for name, c := range map[string]*tls.Config{
		"server": ServerTLSConfig(id),
		"client": ClientTLSConfig(id, id.Fingerprint),
	} {
		if c == nil {
			t.Fatalf("%s: nil config", name)
		}
		if c.MinVersion != tls.VersionTLS13 {
			t.Errorf("%s: MinVersion %x, want TLS 1.3", name, c.MinVersion)
		}
		if len(c.NextProtos) != 1 || c.NextProtos[0] != ALPN {
			t.Errorf("%s: ALPN %v", name, c.NextProtos)
		}
		if !c.SessionTicketsDisabled {
			t.Errorf("%s: session tickets enabled", name)
		}
		if c.VerifyConnection == nil {
			t.Errorf("%s: no VerifyConnection", name)
		}
	}
	if ServerTLSConfig(id).ClientAuth != tls.RequireAnyClientCert {
		t.Error("server does not require a client certificate")
	}
}

// startEchoServer listens on localhost and echoes every stream back. It
// returns the address and a channel receiving each accepted connection.
func startEchoServer(t *testing.T, id *Identity) (string, <-chan *quic.Conn) {
	t.Helper()
	ln, err := Listen("127.0.0.1:0", id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conns := make(chan *quic.Conn, 4)
	// A goroutine is a lightweight thread; `go f()` runs f concurrently.
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			conns <- c
			go func() {
				for {
					s, err := c.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() { io.Copy(s, s); s.Close() }()
				}
			}()
		}
	}()
	return ln.Addr().String(), conns
}

func ctxTimeout(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestDialPinnedEcho(t *testing.T) {
	server, client := mustIdentity(t), mustIdentity(t)
	addr, conns := startEchoServer(t, server)

	c, err := Dial(ctxTimeout(t, 5*time.Second), addr, client, server.Fingerprint)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.CloseWithError(0, "")

	st := c.ConnectionState().TLS
	if st.Version != tls.VersionTLS13 || st.NegotiatedProtocol != ALPN {
		t.Fatalf("version %x alpn %q", st.Version, st.NegotiatedProtocol)
	}
	if fp, err := PeerFingerprint(c); err != nil || fp != server.Fingerprint {
		t.Fatalf("client sees peer %v (%v), want server", fp, err)
	}
	sc := <-conns
	if fp, err := PeerFingerprint(sc); err != nil || fp != client.Fingerprint {
		t.Fatalf("server sees peer %v (%v), want client", fp, err)
	}

	s, err := c.OpenStreamSync(ctxTimeout(t, 5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello over quic")
	if _, err := s.Write(msg); err != nil {
		t.Fatal(err)
	}
	s.Close() // closes our write side; the echo then closes its side
	got, err := io.ReadAll(s)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo %q, want %q", got, msg)
	}
}

func TestDialWrongFingerprint(t *testing.T) {
	server, client, other := mustIdentity(t), mustIdentity(t), mustIdentity(t)
	addr, conns := startEchoServer(t, server)

	c, err := Dial(ctxTimeout(t, 5*time.Second), addr, client, other.Fingerprint)
	if err == nil {
		c.CloseWithError(0, "")
		t.Fatal("dial succeeded with wrong fingerprint")
	}
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("got %v, want ErrFingerprintMismatch", err)
	}
	select {
	case <-conns:
		t.Fatal("server accepted a connection the client rejected")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestDialRefusesZeroFingerprint(t *testing.T) {
	_, err := Dial(context.Background(), "127.0.0.1:1", mustIdentity(t), Fingerprint{})
	if !errors.Is(err, ErrNoPin) {
		t.Fatalf("got %v, want ErrNoPin", err)
	}
}

// A client that presents no certificate must never get a connection.
func TestServerRejectsClientWithoutCert(t *testing.T) {
	server := mustIdentity(t)
	addr, conns := startEchoServer(t, server)

	tc := ClientTLSConfig(mustIdentity(t), server.Fingerprint)
	tc.Certificates = nil
	c, err := quic.DialAddr(ctxTimeout(t, 5*time.Second), addr, tc, nil)
	if err == nil {
		defer c.CloseWithError(0, "")
		// In TLS 1.3 the client may finish before the server checks its
		// certificate; the connection must then die, not carry data.
		if s, err := c.OpenStreamSync(ctxTimeout(t, 2*time.Second)); err == nil {
			s.Write([]byte("x"))
			if _, err := s.Read(make([]byte, 1)); err == nil {
				t.Fatal("unauthenticated client got data through")
			}
		}
	}
	select {
	case <-conns:
		t.Fatal("server accepted a client without a certificate")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestDialWrongALPN(t *testing.T) {
	server := mustIdentity(t)
	addr, _ := startEchoServer(t, server)
	tc := ClientTLSConfig(mustIdentity(t), server.Fingerprint)
	tc.NextProtos = []string{"something-else"}
	c, err := quic.DialAddr(ctxTimeout(t, 5*time.Second), addr, tc, nil)
	if err == nil {
		c.CloseWithError(0, "")
		t.Fatal("handshake succeeded with wrong ALPN")
	}
}

// The number check (SAS) is derived from the TLS keying-material exporter:
// both ends of one connection must get the same bytes, and a different
// connection must get different ones.
func TestExporterMatchesAcrossConnection(t *testing.T) {
	server, client := mustIdentity(t), mustIdentity(t)
	addr, conns := startEchoServer(t, server)
	export := func(c *quic.Conn) []byte {
		st := c.ConnectionState().TLS
		b, err := st.ExportKeyingMaterial("EXPORTER-cipher-test", nil, 32)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	c1, err := DialForSAS(ctxTimeout(t, 5*time.Second), addr, client)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.CloseWithError(0, "")
	s1 := <-conns
	if !bytes.Equal(export(c1), export(s1)) {
		t.Fatal("exporter differs between the two ends")
	}
	c2, err := Dial(ctxTimeout(t, 5*time.Second), addr, client, server.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.CloseWithError(0, "")
	if bytes.Equal(export(c1), export(c2)) {
		t.Fatal("two connections share exporter output")
	}
	if fp, err := PeerFingerprint(c1); err != nil || fp != server.Fingerprint {
		t.Fatalf("unpinned dial: peer %v, %v", fp, err)
	}
}

// Cipher never contacts anything outside the local network, even when a
// pasted link or a fake mDNS answer names a public address or a host name.
func TestDialOnlyLocalAddresses(t *testing.T) {
	id := mustIdentity(t)
	for _, addr := range []string{"8.8.8.8:4242", "[2001:4860:4860::8888]:4242", "example.com:4242", "1.1.1.1:1"} {
		ctx := ctxTimeout(t, 2*time.Second)
		if _, err := Dial(ctx, addr, id, id.Fingerprint); !errors.Is(err, ErrNotLocal) {
			t.Errorf("Dial(%s) = %v, want ErrNotLocal", addr, err)
		}
		if _, err := DialForSAS(ctx, addr, id); !errors.Is(err, ErrNotLocal) {
			t.Errorf("DialForSAS(%s) = %v, want ErrNotLocal", addr, err)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.1.2.3", "172.20.10.2", "192.168.137.1", "169.254.9.9", "100.64.0.1", "fd00::1", "fe80::1"} {
		if !IsLocal(net.ParseIP(ip)) {
			t.Errorf("IsLocal(%s) = false, want true", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:db8::1", "224.0.0.251", "0.0.0.0"} {
		if IsLocal(net.ParseIP(ip)) {
			t.Errorf("IsLocal(%s) = true, want false", ip)
		}
	}
}
