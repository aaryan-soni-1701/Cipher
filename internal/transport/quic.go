package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"
)

// ALPN is the application protocol negotiated in TLS. Peers that don't speak
// it fail the handshake.
const ALPN = "cipher/1"

var (
	// ErrFingerprintMismatch means the peer's certificate is not the pinned one.
	ErrFingerprintMismatch = errors.New("transport: peer certificate fingerprint mismatch")
	// ErrNoPin means Dial was called without a fingerprint to pin.
	ErrNoPin = errors.New("transport: refusing to dial without a pinned fingerprint")
	// ErrBadPeerCert means the peer sent no certificate, several, or not Ed25519.
	ErrBadPeerCert = errors.New("transport: peer must present exactly one Ed25519 certificate")
)

// Limits that bound memory per connection. MaxIncomingStreams must be at
// least 1 control + transfer.MaxStreams (16) data streams.
const (
	MaxIncomingStreams         = 32
	MaxStreamReceiveWindow     = 16 << 20 // per stream, bytes in flight
	MaxConnectionReceiveWindow = 64 << 20 // whole connection
)

// quicConfig holds QUIC settings shared by both sides. The receive windows
// start small and quic-go grows them up to the max as the link proves fast;
// larger windows keep a fast LAN busy at the cost of buffered memory.
func quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:       10 * time.Second,
		MaxIdleTimeout:             30 * time.Second,
		KeepAlivePeriod:            10 * time.Second,
		MaxIncomingStreams:         MaxIncomingStreams,
		MaxIncomingUniStreams:      -1, // we only use bidirectional streams
		MaxStreamReceiveWindow:     MaxStreamReceiveWindow,
		MaxConnectionReceiveWindow: MaxConnectionReceiveWindow,
	}
}

// checkPeerCert enforces "exactly one Ed25519 certificate" and returns its
// fingerprint. The TLS 1.3 handshake has already proved the peer holds the
// certificate's private key (CertificateVerify), so pinning the certificate
// hash authenticates the peer.
func checkPeerCert(cs tls.ConnectionState) (Fingerprint, error) {
	if len(cs.PeerCertificates) != 1 {
		return Fingerprint{}, ErrBadPeerCert
	}
	cert := cs.PeerCertificates[0]
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok {
		return Fingerprint{}, ErrBadPeerCert
	}
	return FingerprintOf(cert.Raw), nil
}

func baseTLSConfig(id *Identity) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{id.Cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{ALPN},
		// No resumption: every connection does a full handshake with fresh
		// ephemeral keys and a fresh certificate check.
		SessionTicketsDisabled: true,
	}
}

// ServerTLSConfig is the TLS config for the listening side. It requires the
// client to present a certificate (any self-signed one; the client is
// authenticated later by the pairing code or SAS), so both sides have an
// identity to derive the SAS from.
func ServerTLSConfig(id *Identity) *tls.Config {
	c := baseTLSConfig(id)
	c.ClientAuth = tls.RequireAnyClientCert
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := checkPeerCert(cs)
		return err
	}
	return c
}

// ClientTLSConfig is the TLS config for the dialing side, pinned to expected.
//
// InsecureSkipVerify only turns off CA-chain and hostname checks, which make
// no sense for an ephemeral self-signed certificate. It is safe here only
// because VerifyConnection then requires the exact pinned fingerprint.
// VerifyConnection (unlike VerifyPeerCertificate) runs on every handshake.
func ClientTLSConfig(id *Identity, expected Fingerprint) *tls.Config {
	c := baseTLSConfig(id)
	c.ServerName = "cipher"
	c.InsecureSkipVerify = true
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if expected.IsZero() {
			return ErrNoPin
		}
		got, err := checkPeerCert(cs)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(got[:], expected[:]) != 1 {
			return ErrFingerprintMismatch
		}
		return nil
	}
	return c
}

// Listen starts a QUIC listener on addr (e.g. "0.0.0.0:0" for any free port).
func Listen(addr string, id *Identity) (*quic.Listener, error) {
	ln, err := quic.ListenAddr(addr, ServerTLSConfig(id), quicConfig())
	if err != nil {
		return nil, fmt.Errorf("transport: listen %s: %w", addr, err)
	}
	return ln, nil
}

// Dial connects to addr and succeeds only if the peer's certificate matches
// expected. The context bounds how long the handshake may take.
func Dial(ctx context.Context, addr string, id *Identity, expected Fingerprint) (*quic.Conn, error) {
	if expected.IsZero() {
		return nil, ErrNoPin
	}
	if err := checkLocal(addr); err != nil {
		return nil, err
	}
	c, err := quic.DialAddr(ctx, addr, ClientTLSConfig(id, expected), quicConfig())
	if err != nil {
		return nil, fmt.Errorf("transport: dial %s: %w", addr, err)
	}
	return c, nil
}

// DialForSAS connects to addr WITHOUT pinning the peer's certificate, for
// the discovery and manual paths where no fingerprint is known yet. The
// connection is encrypted but not authenticated: a man in the middle is
// possible until both users have compared the number check (SAS) derived
// from it. The caller MUST run that check (package pairing does) before
// trusting the peer or sending anything secret.
func DialForSAS(ctx context.Context, addr string, id *Identity) (*quic.Conn, error) {
	if err := checkLocal(addr); err != nil {
		return nil, err
	}
	tc := baseTLSConfig(id)
	tc.ServerName = "cipher"
	tc.InsecureSkipVerify = true // authenticated by the SAS instead; see above
	tc.VerifyConnection = func(cs tls.ConnectionState) error {
		_, err := checkPeerCert(cs)
		return err
	}
	c, err := quic.DialAddr(ctx, addr, tc, quicConfig())
	if err != nil {
		return nil, fmt.Errorf("transport: dial %s: %w", addr, err)
	}
	return c, nil
}

// PeerFingerprint returns the fingerprint of the certificate the peer presented.
func PeerFingerprint(c *quic.Conn) (Fingerprint, error) {
	return checkPeerCert(c.ConnectionState().TLS)
}
