package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/quic-go/quic-go"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// QUIC application close codes.
const (
	codeDone      quic.ApplicationErrorCode = 0
	codeError     quic.ApplicationErrorCode = 1
	codeCancelled quic.ApplicationErrorCode = 2
	codeBusy      quic.ApplicationErrorCode = 3
)

// lingerTimeout is how long the side that speaks last waits for the peer to
// close, so its final message isn't dropped by an immediate close.
const lingerTimeout = 5 * time.Second

// cancelGrace is how long a failing side waits for the peer to react to its
// CANCEL before closing the connection itself.
const cancelGrace = 500 * time.Millisecond

// session holds what both sides share while a transfer runs: the connection,
// the control stream and a "first error wins" shutdown.
//
// A context.Context carries a cancellation signal: s.ctx is cancelled once
// the session ends (by error or completion), which tells every goroutine of
// this transfer to stop.
type session struct {
	conn *quic.Conn
	ctl  *quic.Stream

	ctx    context.Context
	cancel context.CancelFunc
	stop   func() bool // unregisters the caller-context watcher

	wmu  sync.Mutex // serialises writes to ctl
	once sync.Once
	err  error
}

func newSession(ctx context.Context, conn *quic.Conn) *session {
	s := &session{conn: conn}
	// Values (but not cancellation) pass through to the handshake.
	s.ctx, s.cancel = context.WithCancel(context.WithoutCancel(ctx))
	// If the caller cancels (e.g. Ctrl-C), fail the session. Closing the
	// connection unblocks every pending read and write at once.
	s.stop = context.AfterFunc(ctx, func() { s.fail(ctx.Err()) })
	return s
}

func (s *session) send(m protocol.Message) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return protocol.WriteMessage(s.ctl, m)
}

// fail ends the session with err (only the first call counts): it stops our
// goroutines, tells the peer why (in generic words), closes the connection
// and returns the first error.
//
// The reason goes in a CANCEL on the control stream, and we wait briefly for
// the peer to close before closing ourselves. A QUIC CONNECTION_CLOSE alone
// is sent once and never retransmitted; if it is lost (e.g. the peer's socket
// buffer is full of data), the peer only notices at the idle timeout. Stream
// data is retransmitted, so CANCEL gets through.
func (s *session) fail(err error) error {
	s.once.Do(func() {
		s.err = err
		s.cancel()
		reason := reasonFor(err)
		if s.ctl != nil {
			// The deadline also unblocks any write stuck on a dead peer.
			s.ctl.SetWriteDeadline(time.Now().Add(cancelGrace))
			if s.send(protocol.Cancel{Reason: reason}) == nil {
				select {
				case <-s.conn.Context().Done():
				case <-time.After(cancelGrace):
				}
			}
		}
		code := codeError
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			code = codeCancelled
		}
		s.conn.CloseWithError(code, reason)
	})
	return s.err
}

// finish ends the session without closing the connection (the final message
// still has to reach the peer). Later fail calls become no-ops.
func (s *session) finish(err error) {
	s.once.Do(func() {
		s.err = err
		s.cancel()
	})
}

// failed reports whether the session has ended.
func (s *session) failed() bool { return s.ctx.Err() != nil }

// linger closes our side of the control stream and waits briefly for the peer
// to close the connection, then closes it ourselves.
func (s *session) linger() {
	if s.ctl != nil {
		s.ctl.Close()
	}
	select {
	case <-s.conn.Context().Done():
	case <-time.After(lingerTimeout):
	}
	s.conn.CloseWithError(codeDone, "done")
}

// readControl forwards control messages to the returned channel until the
// stream ends. The channel is closed on EOF or error.
func (s *session) readControl() <-chan protocol.Message {
	ch := make(chan protocol.Message, 4)
	go func() {
		defer close(ch)
		for {
			m, err := protocol.ReadMessage(s.ctl)
			if err != nil {
				if !errors.Is(err, io.EOF) {
					s.fail(peerErr(err))
				}
				return
			}
			select {
			case ch <- m:
			case <-s.ctx.Done():
				return
			}
		}
	}()
	return ch
}

// exchangeHello sends our HELLO and reads theirs (in the given order) and
// checks the version.
func (s *session) exchangeHello(name string, port uint16, readFirst bool) (protocol.Hello, error) {
	var peer protocol.Hello
	read := func() error {
		m, err := protocol.ReadMessage(s.ctl)
		if err != nil {
			return peerErr(err)
		}
		h, ok := m.(protocol.Hello)
		if !ok {
			return fmt.Errorf("%w: expected HELLO, got %s", ErrProtocol, m.Type())
		}
		if h.Version != Version {
			return fmt.Errorf("%w: peer speaks version %q, we speak %q", ErrProtocol, h.Version, Version)
		}
		if len(h.Name) > 64 || !utf8.ValidString(h.Name) || hasControl(h.Name) {
			return fmt.Errorf("%w: bad peer name", ErrProtocol)
		}
		peer = h
		return nil
	}
	write := func() error { return peerErr(s.send(protocol.Hello{Name: name, Version: Version, Port: port})) }
	steps := []func() error{write, read}
	if readFirst {
		steps = []func() error{read, write}
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return peer, err
		}
	}
	return peer, nil
}

// Busy turns away a sender that connected while the receiver is in another
// transfer. It only closes the connection, without reading anything from it.
func Busy(conn *quic.Conn) {
	conn.CloseWithError(codeBusy, "busy")
}

// peerErr turns "the peer closed the connection on us" into ErrCancelled
// with the peer's (generic) reason, and leaves other errors alone.
func peerErr(err error) error {
	var ae *quic.ApplicationError
	if errors.As(err, &ae) && ae.Remote {
		if ae.ErrorCode == codeBusy {
			return ErrBusy
		}
		return fmt.Errorf("%w: %s", ErrCancelled, cleanPeerText(ae.ErrorMessage))
	}
	var idle *quic.IdleTimeoutError
	if errors.As(err, &idle) {
		return fmt.Errorf("%w: the other device stopped responding", ErrConnLost)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() { // a read deadline (Options.SetupTimeout)
		return fmt.Errorf("%w: the other device took too long to answer", ErrConnLost)
	}
	return err
}

// reasonFor gives the peer a generic reason. It never includes our local
// error text, which could leak file paths or the user name.
func reasonFor(err error) string {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "cancelled"
	case errors.Is(err, ErrBadOffer):
		return "invalid offer"
	case errors.Is(err, ErrBadName):
		return "unsafe file name"
	case errors.Is(err, ErrBadChunk):
		return "invalid chunk"
	case errors.Is(err, ErrVerifyFailed):
		return "integrity check failed"
	case errors.Is(err, ErrProtocol):
		return "protocol error"
	case errors.Is(err, ErrRejected):
		return "rejected"
	case errors.Is(err, ErrCancelled):
		return "peer cancelled"
	case errors.Is(err, ErrNotAuthorized):
		return "pairing failed"
	case errors.Is(err, ErrDeclined):
		return "declined"
	case errors.Is(err, ErrNoSpace):
		return "not enough space"
	}
	return "transfer failed"
}
