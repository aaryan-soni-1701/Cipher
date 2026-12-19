package pairing

import (
	"context"
	"fmt"
	"sync"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transfer"
	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// Server is the receiver's side of pairing. Use its Handshake as
// transfer.Options.Handshake.
type Server struct {
	Guard   *Guard
	Confirm Confirmer // asks the receiving user to compare the number

	mu     sync.Mutex
	paired map[transport.Fingerprint]bool
}

// NewServer returns a Server using g for codes and confirm for the number check.
func NewServer(g *Guard, confirm Confirmer) *Server {
	return &Server{Guard: g, Confirm: confirm, paired: map[transport.Fingerprint]bool{}}
}

// IsPaired reports whether the device with this certificate paired earlier
// in this run.
func (s *Server) IsPaired(fp transport.Fingerprint) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paired[fp]
}

// Remember marks a device as paired for the rest of this run (also used
// when we paired with it as the sender).
func (s *Server) Remember(fp transport.Fingerprint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paired[fp] = true
}

// Handshake authorises the sender on c, or returns an error wrapping
// transfer.ErrNotAuthorized.
func (s *Server) Handshake(ctx context.Context, c *transfer.Control) error {
	m, err := c.Recv()
	if err != nil {
		return err
	}
	p, ok := m.(protocol.Pair)
	if !ok {
		return fmt.Errorf("%w: expected PAIR, got %s", transfer.ErrProtocol, m.Type())
	}
	peer, err := transport.PeerFingerprint(c.Conn)
	if err != nil {
		return err
	}
	wrong := func(left int) error {
		sleepCtx(ctx, failDelay) // slow down guessing
		_ = c.Send(protocol.PairFail{AttemptsLeft: left})
		return &WrongCodeError{AttemptsLeft: left}
	}
	needSAS := false
	switch p.Method {
	case protocol.PairPaired:
		if !s.IsPaired(peer) {
			_ = c.Send(protocol.PairFail{})
			return ErrNotPaired
		}
	case protocol.PairKey:
		if ok, left := s.Guard.CheckKey(p.Code); !ok {
			return wrong(left)
		}
	case protocol.PairCode:
		if ok, left := s.Guard.CheckCode(p.Code); !ok {
			return wrong(left)
		}
		needSAS = true // the code was typed, not pinned: rule out a MITM
	case protocol.PairSAS:
		needSAS = true // our user confirming the number authorises the sender
	default:
		return fmt.Errorf("%w: unknown pairing method %q", transfer.ErrProtocol, p.Method)
	}
	if err := c.Send(protocol.PairOK{}); err != nil {
		return err
	}
	if needSAS {
		if err := checkNumbers(ctx, c, false, s.Confirm); err != nil {
			return err
		}
	}
	s.Remember(peer)
	return nil
}

// Client is the sender's side of pairing. Use its Handshake as
// transfer.Options.Handshake.
type Client struct {
	Method string // protocol.PairKey, PairCode, PairSAS or PairPaired
	Secret string // the link key (PairKey) or typed code (PairCode)
	// Pinned is the receiver fingerprint the connection was dialled with.
	// Required for PairKey and PairPaired: the key is only ever sent to the
	// certificate it belongs to.
	Pinned  transport.Fingerprint
	Confirm Confirmer // asks the sending user to compare the number
	// OnPaired, if set, receives the receiver's fingerprint after pairing,
	// so the app can send to it again without pairing.
	OnPaired func(transport.Fingerprint)
}

// Handshake pairs with the receiver on ctl.
func (c Client) Handshake(ctx context.Context, ctl *transfer.Control) error {
	peer, err := transport.PeerFingerprint(ctl.Conn)
	if err != nil {
		return err
	}
	if c.Method == protocol.PairKey || c.Method == protocol.PairPaired {
		if c.Pinned.IsZero() || peer != c.Pinned {
			return ErrUnpinned
		}
	}
	if err := ctl.Send(protocol.Pair{Method: c.Method, Code: c.Secret}); err != nil {
		return err
	}
	m, err := ctl.Recv()
	if err != nil {
		return err
	}
	switch r := m.(type) {
	case protocol.PairOK:
	case protocol.PairFail:
		if c.Method == protocol.PairPaired {
			return ErrNotPaired
		}
		return &WrongCodeError{AttemptsLeft: r.AttemptsLeft}
	default:
		return fmt.Errorf("%w: expected PAIR_OK, got %s", transfer.ErrProtocol, m.Type())
	}
	if c.Method == protocol.PairCode || c.Method == protocol.PairSAS {
		if err := checkNumbers(ctx, ctl, true, c.Confirm); err != nil {
			return err
		}
	}
	if c.OnPaired != nil {
		c.OnPaired(peer)
	}
	return nil
}

// checkNumbers runs the commit-reveal exchange, shows the number to the
// local user and requires both users to confirm it.
func checkNumbers(ctx context.Context, c *transfer.Control, initiator bool, confirm Confirmer) error {
	st := c.Conn.ConnectionState().TLS
	exporter, err := st.ExportKeyingMaterial(exporterLabel, nil, 32)
	if err != nil {
		return fmt.Errorf("pairing: TLS exporter: %w", err)
	}
	num, err := runSAS(ctx, c, exporter, initiator)
	if err != nil {
		return err
	}
	return confirmNumbers(ctx, c, c.Peer.Name, num, confirm)
}
