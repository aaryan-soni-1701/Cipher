package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/quic-go/quic-go"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// Pair connects, exchanges HELLO and runs o.Handshake, then ends without
// offering anything (it sends DONE where an OFFER would go). The app uses it
// to pair with a device before the user has chosen files. It returns the
// receiver's HELLO.
func Pair(ctx context.Context, conn *quic.Conn, o Options) (protocol.Hello, error) {
	s := newSession(ctx, conn)
	defer s.stop()
	var err error
	if s.ctl, err = conn.OpenStreamSync(s.ctx); err != nil {
		return protocol.Hello{}, s.fail(peerErr(err))
	}
	peer, err := s.exchangeHello(o.Name, o.Port, false)
	if err != nil {
		return peer, s.fail(err)
	}
	if o.Handshake != nil {
		if err := o.Handshake(s.ctx, &Control{Conn: conn, Peer: peer, s: s}); err != nil {
			return peer, s.fail(err)
		}
	}
	if err := s.send(protocol.Done{}); err != nil {
		return peer, s.fail(peerErr(err))
	}
	// The receiver answers by closing its side of the stream. Anything else
	// (a CANCEL, an error close) means it did not accept the pairing.
	m, err := protocol.ReadMessage(s.ctl)
	switch {
	case errors.Is(err, io.EOF):
	case err != nil:
		var ae *quic.ApplicationError
		if !errors.As(err, &ae) || !ae.Remote || ae.ErrorCode != codeDone {
			return peer, s.fail(peerErr(err))
		}
	default:
		if c, ok := m.(protocol.Cancel); ok {
			return peer, s.fail(fmt.Errorf("%w: %s", ErrCancelled, cleanPeerText(c.Reason)))
		}
		return peer, s.fail(fmt.Errorf("%w: unexpected %s after pairing", ErrProtocol, m.Type()))
	}
	s.finish(nil)
	conn.CloseWithError(codeDone, "done")
	return peer, nil
}

// DiscardPartial deletes what unfinished transfers left in dir for the given
// top-level items (names as offered): "<item>.part" and
// "<item>.cipher-resume". It never touches a finished file or anything
// outside dir (all access goes through os.Root, and a symlink is removed
// itself, not followed). Missing entries are fine.
func DiscardPartial(dir string, items []string) error {
	for _, it := range items {
		if err := CheckName(it); err != nil {
			return err
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("transfer: download folder: %w", err)
	}
	defer root.Close()
	for _, it := range items {
		for _, name := range []string{it + ".part", it + ".cipher-resume"} {
			if err := root.RemoveAll(name); err != nil {
				return fmt.Errorf("transfer: discarding %s: %w", name, err)
			}
		}
	}
	return nil
}
