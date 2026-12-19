// Package pairing decides whether two Cipher devices trust each other.
//
// Three ways to pair, chosen by the sender:
//   - link/QR (PairKey): the receiver's link carries its certificate
//     fingerprint and a one-time key. The sender pins the fingerprint, so no
//     number check is needed.
//   - manual (PairCode): the sender types ip:port and the receiver's 6-digit
//     code; then both users compare a 6-digit number (SAS).
//   - discovery (PairSAS): no code; both users compare the number, and the
//     receiving user confirming it authorises the sender.
//
// Pairing is remembered for the app run (PairPaired), in both directions,
// by certificate fingerprint. Nothing is stored on disk.
package pairing

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transfer"
)

// Limits on the receiver's code and key.
const (
	MaxAttempts  = 5                // wrong guesses (all connections together) before rotating
	CodeLifetime = 10 * time.Minute // a code is replaced after this long
)

// failDelay slows down guessing after a wrong code. Tests shorten it.
var failDelay = time.Second

var (
	// ErrMismatch: a user said the numbers don't match, or aborted.
	ErrMismatch = fmt.Errorf("%w: the numbers didn't match", transfer.ErrNotAuthorized)
	// ErrNotPaired: PairPaired from a device we haven't paired with this run.
	ErrNotPaired = fmt.Errorf("%w: not paired with this device", transfer.ErrNotAuthorized)
	// ErrUnpinned: refusing to send a key over a connection whose certificate
	// wasn't pinned (it could be a man in the middle).
	ErrUnpinned = errors.New("pairing: refusing to send the key to an unverified device")
)

// WrongCodeError is returned to the sender when the code or key was wrong.
type WrongCodeError struct{ AttemptsLeft int }

func (e *WrongCodeError) Error() string {
	if e.AttemptsLeft <= 0 {
		return "pairing failed: wrong code (the receiver's code has changed; use the new one)"
	}
	if e.AttemptsLeft == 1 {
		return "pairing failed: wrong code (1 attempt left)"
	}
	return fmt.Sprintf("pairing failed: wrong code (%d attempts left)", e.AttemptsLeft)
}

func (e *WrongCodeError) Unwrap() error { return transfer.ErrNotAuthorized }

// Channel is the control-stream access a handshake needs. *transfer.Control
// implements it; tests use an in-memory pair.
type Channel interface {
	Send(protocol.Message) error
	Recv() (protocol.Message, error)
}

// Confirmer asks the local user whether the number on their screen matches
// the other device's. peer is the other device's display name. Returning
// false aborts.
type Confirmer func(ctx context.Context, peer, number string) bool

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
