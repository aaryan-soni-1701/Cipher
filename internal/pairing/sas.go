package pairing

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transfer"
)

// The number check (Short Authentication String).
//
// Both users compare a 6-digit number derived from (a) the TLS session's
// exporter, which is different on each leg if a man in the middle (MITM)
// relays the connection, and (b) a random nonce from each side, exchanged
// commit-then-reveal: the sender commits to SHA-256(nonceA) before it sees
// nonceB, and the receiver reveals nonceB before it sees nonceA. Neither
// side (nor a MITM playing either side) can therefore try many nonces to
// make the two legs' numbers match: it gets one 1-in-a-million guess, and a
// wrong guess shows up as a mismatch the users can see. This is the same
// idea as Bluetooth's "numeric comparison" pairing. Only standard SHA-256
// and HMAC from Go's library are used.

const (
	exporterLabel = "EXPORTER-cipher-sas-v1"
	nonceSize     = 32
)

// commitment is SHA-256 over a domain label and the nonce.
func commitment(nonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte("cipher sas commit v1"))
	h.Write(nonce)
	return h.Sum(nil)
}

// number derives the 6-digit check from the exporter and both nonces
// (nA from the sender, nB from the receiver), formatted "715 204".
func number(exporter, nA, nB []byte) string {
	mac := hmac.New(sha256.New, exporter)
	mac.Write([]byte("cipher sas v1"))
	mac.Write(nA)
	mac.Write(nB)
	v := binary.BigEndian.Uint64(mac.Sum(nil)[:8]) % 1_000_000 // bias ~1e-13: negligible
	return fmt.Sprintf("%03d %03d", v/1000, v%1000)
}

// runSAS runs the commit-reveal exchange and returns the number to show.
// The initiator is the sender (the side that dialled).
func runSAS(ctx context.Context, ch Channel, exporter []byte, initiator bool) (string, error) {
	if len(exporter) < 32 {
		return "", fmt.Errorf("pairing: no TLS exporter")
	}
	mine := make([]byte, nonceSize)
	if _, err := rand.Read(mine); err != nil {
		return "", err
	}
	if initiator {
		if err := ch.Send(protocol.SASCommit{Commit: commitment(mine)}); err != nil {
			return "", err
		}
		theirs, err := recvNonce(ch)
		if err != nil {
			return "", err
		}
		if err := ch.Send(protocol.SASNonce{Nonce: mine}); err != nil {
			return "", err
		}
		return number(exporter, mine, theirs), nil
	}

	m, err := ch.Recv()
	if err != nil {
		return "", err
	}
	c, ok := m.(protocol.SASCommit)
	if !ok || len(c.Commit) != sha256.Size {
		return "", fmt.Errorf("%w: expected SAS_COMMIT", transfer.ErrProtocol)
	}
	if err := ch.Send(protocol.SASNonce{Nonce: mine}); err != nil {
		return "", err
	}
	theirs, err := recvNonce(ch)
	if err != nil {
		return "", err
	}
	if !hmac.Equal(commitment(theirs), c.Commit) {
		return "", fmt.Errorf("%w: SAS nonce doesn't match its commitment", transfer.ErrProtocol)
	}
	return number(exporter, theirs, mine), nil
}

// ConfirmWait is how long the number check may wait for the other person's
// answer. Their app gives its user 2 minutes.
const ConfirmWait = 3 * time.Minute

// deadliner is a Channel whose reads can time out (transfer.Control).
type deadliner interface{ SetReadDeadline(time.Time) error }

func recvNonce(ch Channel) ([]byte, error) {
	m, err := ch.Recv()
	if err != nil {
		return nil, err
	}
	n, ok := m.(protocol.SASNonce)
	if !ok || len(n.Nonce) != nonceSize {
		return nil, fmt.Errorf("%w: expected SAS_NONCE", transfer.ErrProtocol)
	}
	return n.Nonce, nil
}

// confirmNumbers shows num to the local user and requires both users to say
// it matches. The peer's answer is read while our user is still deciding, so
// if the other user says no (or the connection drops) our question is
// withdrawn at once.
func confirmNumbers(ctx context.Context, ch Channel, peer, num string, confirm Confirmer) error {
	type answer struct {
		ok  bool
		err error
	}
	// People take a while to compare numbers: the peer's answer may take as
	// long as its user does (the receiver otherwise allows only a short wait
	// per step). Cleared on return; the receiver sets its own limit again.
	if d, ok := ch.(deadliner); ok {
		_ = d.SetReadDeadline(time.Now().Add(ConfirmWait))
		defer d.SetReadDeadline(time.Time{})
	}
	theirs := make(chan answer, 1)
	askCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A goroutine reads the peer's answer; the buffered channel lets it
	// finish even if we've already returned.
	go func() {
		m, err := ch.Recv()
		var a answer
		switch c, ok := m.(protocol.SASConfirm); {
		case err != nil:
			a.err = err
		case !ok:
			a.err = fmt.Errorf("%w: expected SAS_CONFIRM", transfer.ErrProtocol)
		default:
			a.ok = c.OK
		}
		if a.err != nil || !a.ok {
			cancel() // no point asking our user any more
		}
		theirs <- a
	}()

	mine := confirm != nil && confirm(askCtx, peer, num)
	if err := ch.Send(protocol.SASConfirm{OK: mine}); err != nil && mine {
		return err
	}
	if !mine {
		return ErrMismatch
	}
	a := <-theirs
	if a.err != nil {
		return a.err
	}
	if !a.ok {
		return ErrMismatch
	}
	return nil
}
