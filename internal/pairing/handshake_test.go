package pairing

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transfer"
	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

func init() { failDelay = 10 * time.Millisecond }

// receiverSide is a listening receiver with its identity and pairing server.
type receiverSide struct {
	id    *transport.Identity
	addr  string
	conns chan *quic.Conn
	srv   *Server
}

func newReceiver(t *testing.T, confirm Confirmer) *receiverSide {
	t.Helper()
	id, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := transport.Listen("127.0.0.1:0", id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	r := &receiverSide{id: id, addr: ln.Addr().String(), conns: make(chan *quic.Conn, 4),
		srv: NewServer(NewGuard(), confirm)}
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			r.conns <- c
		}
	}()
	return r
}

type outcome struct {
	sendErr, recvErr error
	dst              string
}

// transferWith dials the receiver (pinned or not), runs one transfer of a
// small file with the given client handshake, and reports both sides.
func transferWith(t *testing.T, r *receiverSide, cliID *transport.Identity, pinned bool, cli Client) outcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	src, dst := t.TempDir(), t.TempDir()
	path := filepath.Join(src, "hello.txt")
	if err := os.WriteFile(path, []byte("hello, paired world"), 0o644); err != nil {
		t.Fatal(err)
	}
	var conn *quic.Conn
	var err error
	if pinned {
		conn, err = transport.Dial(ctx, r.addr, cliID, r.id.Fingerprint)
	} else {
		conn, err = transport.DialForSAS(ctx, r.addr, cliID)
	}
	if err != nil {
		t.Fatal(err)
	}
	rc := <-r.conns
	recvErr := make(chan error, 1)
	go func() {
		_, err := transfer.Receive(ctx, rc, dst, transfer.Options{Name: "Receiver", Handshake: r.srv.Handshake})
		recvErr <- err
	}()
	_, sendErr := transfer.Send(ctx, conn, []string{path}, transfer.Options{Name: "Sender", Handshake: cli.Handshake})
	return outcome{sendErr, <-recvErr, dst}
}

func mustID(t *testing.T) *transport.Identity {
	t.Helper()
	id, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func received(t *testing.T, dst string) bool {
	b, err := os.ReadFile(filepath.Join(dst, "hello.txt"))
	return err == nil && string(b) == "hello, paired world"
}

func assertNothingWritten(t *testing.T, dst string) {
	t.Helper()
	if es, _ := os.ReadDir(dst); len(es) != 0 {
		t.Fatalf("wrote %d entries without pairing", len(es))
	}
}

// recorder is a Confirmer that remembers the number it was shown.
type recorder struct {
	mu     sync.Mutex
	answer bool
	peer   string
	number string
	calls  int
}

func (r *recorder) confirm(_ context.Context, peer, number string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.peer, r.number = peer, number
	return r.answer
}

func neverAsked(t *testing.T) Confirmer {
	return func(context.Context, string, string) bool {
		t.Error("user was asked to compare numbers on a pinned connection")
		return false
	}
}

func TestLinkPathNeedsNoNumberCheck(t *testing.T) {
	r := newReceiver(t, neverAsked(t))
	key := r.srv.Guard.Key()
	out := transferWith(t, r, mustID(t), true,
		Client{Method: "key", Secret: key, Pinned: r.id.Fingerprint, Confirm: neverAsked(t)})
	if out.sendErr != nil || out.recvErr != nil || !received(t, out.dst) {
		t.Fatalf("send %v, receive %v", out.sendErr, out.recvErr)
	}
	if r.srv.Guard.Key() == key {
		t.Fatal("link key not rotated after use")
	}
}

func TestManualCodePathComparesNumbers(t *testing.T) {
	rUser, sUser := &recorder{answer: true}, &recorder{answer: true}
	r := newReceiver(t, rUser.confirm)
	out := transferWith(t, r, mustID(t), false,
		Client{Method: "code", Secret: r.srv.Guard.Code(), Confirm: sUser.confirm})
	if out.sendErr != nil || out.recvErr != nil || !received(t, out.dst) {
		t.Fatalf("send %v, receive %v", out.sendErr, out.recvErr)
	}
	if rUser.calls != 1 || sUser.calls != 1 || rUser.number == "" || rUser.number != sUser.number {
		t.Fatalf("numbers shown: receiver %q (%d calls), sender %q (%d calls)",
			rUser.number, rUser.calls, sUser.number, sUser.calls)
	}
	if rUser.peer != "Sender" || sUser.peer != "Receiver" {
		t.Fatalf("peer names shown: %q / %q", rUser.peer, sUser.peer)
	}
}

func TestWrongCodeRejected(t *testing.T) {
	r := newReceiver(t, (&recorder{answer: true}).confirm)
	wrong := "000000"
	if r.srv.Guard.Code() == wrong {
		wrong = "111111"
	}
	out := transferWith(t, r, mustID(t), false,
		Client{Method: "code", Secret: wrong, Confirm: (&recorder{answer: true}).confirm})
	var wc *WrongCodeError
	if !errors.As(out.sendErr, &wc) || wc.AttemptsLeft != MaxAttempts-1 {
		t.Fatalf("sender: got %v, want WrongCodeError with %d left", out.sendErr, MaxAttempts-1)
	}
	if !errors.Is(out.sendErr, transfer.ErrNotAuthorized) || !errors.Is(out.recvErr, transfer.ErrNotAuthorized) {
		t.Fatalf("want ErrNotAuthorized on both: %v / %v", out.sendErr, out.recvErr)
	}
	assertNothingWritten(t, out.dst)
}

func TestDiscoveryPathDeclined(t *testing.T) {
	for _, who := range []string{"receiver", "sender"} {
		t.Run(who+" says no", func(t *testing.T) {
			rUser, sUser := &recorder{answer: who != "receiver"}, &recorder{answer: who != "sender"}
			r := newReceiver(t, rUser.confirm)
			out := transferWith(t, r, mustID(t), false, Client{Method: "sas", Confirm: sUser.confirm})
			if !errors.Is(out.sendErr, ErrMismatch) || !errors.Is(out.recvErr, ErrMismatch) {
				t.Fatalf("want ErrMismatch on both: %v / %v", out.sendErr, out.recvErr)
			}
			assertNothingWritten(t, out.dst)
		})
	}
}

func TestDiscoveryPathAccepted(t *testing.T) {
	rUser, sUser := &recorder{answer: true}, &recorder{answer: true}
	r := newReceiver(t, rUser.confirm)
	out := transferWith(t, r, mustID(t), false, Client{Method: "sas", Confirm: sUser.confirm})
	if out.sendErr != nil || out.recvErr != nil || !received(t, out.dst) {
		t.Fatalf("send %v, receive %v", out.sendErr, out.recvErr)
	}
	if rUser.number == "" || rUser.number != sUser.number {
		t.Fatalf("numbers %q / %q", rUser.number, sUser.number)
	}
}

func TestPairingRememberedForTheRun(t *testing.T) {
	rUser := &recorder{answer: true}
	r := newReceiver(t, rUser.confirm)
	cli := mustID(t)
	var remembered transport.Fingerprint
	out := transferWith(t, r, cli, false, Client{Method: "code", Secret: r.srv.Guard.Code(),
		Confirm: (&recorder{answer: true}).confirm, OnPaired: func(fp transport.Fingerprint) { remembered = fp }})
	if out.sendErr != nil || out.recvErr != nil {
		t.Fatalf("first pairing: %v / %v", out.sendErr, out.recvErr)
	}
	if remembered != r.id.Fingerprint || !r.srv.IsPaired(cli.Fingerprint) {
		t.Fatal("pairing not remembered on both sides")
	}

	// Same sender, later: no code, no number check.
	before := rUser.calls
	out = transferWith(t, r, cli, true, Client{Method: "paired", Pinned: remembered, Confirm: neverAsked(t)})
	if out.sendErr != nil || out.recvErr != nil || !received(t, out.dst) || rUser.calls != before {
		t.Fatalf("paired send: %v / %v (receiver asked %d times)", out.sendErr, out.recvErr, rUser.calls-before)
	}

	// A different device can't claim to be paired.
	out = transferWith(t, r, mustID(t), true, Client{Method: "paired", Pinned: r.id.Fingerprint, Confirm: neverAsked(t)})
	if !errors.Is(out.sendErr, transfer.ErrNotAuthorized) || !errors.Is(out.recvErr, ErrNotPaired) {
		t.Fatalf("stranger claiming pairing: %v / %v", out.sendErr, out.recvErr)
	}
	assertNothingWritten(t, out.dst)
}

// The one-time key must never go out over a connection whose certificate
// wasn't pinned to the receiver's: that connection could be a man in the
// middle collecting it.
func TestClientRefusesKeyOverUnpinnedConnection(t *testing.T) {
	r := newReceiver(t, (&recorder{answer: true}).confirm)
	other := mustID(t)
	for name, cli := range map[string]Client{
		"no pin":    {Method: "key", Secret: r.srv.Guard.Key()},
		"wrong pin": {Method: "key", Secret: r.srv.Guard.Key(), Pinned: other.Fingerprint},
		"paired":    {Method: "paired"},
	} {
		t.Run(name, func(t *testing.T) {
			key := r.srv.Guard.Key()
			out := transferWith(t, r, mustID(t), false, cli)
			if !errors.Is(out.sendErr, ErrUnpinned) {
				t.Fatalf("got %v, want ErrUnpinned", out.sendErr)
			}
			if r.srv.Guard.Key() != key {
				t.Fatal("the key reached the receiver")
			}
		})
	}
}

func TestUnknownMethodRejected(t *testing.T) {
	r := newReceiver(t, (&recorder{answer: true}).confirm)
	out := transferWith(t, r, mustID(t), false, Client{Method: "please"})
	if out.recvErr == nil || out.sendErr == nil {
		t.Fatalf("unknown method accepted: %v / %v", out.sendErr, out.recvErr)
	}
	assertNothingWritten(t, out.dst)
}

// People take time to compare numbers: a number check slower than the
// receiver's setup limit still pairs.
func TestSlowNumberCheckStillPairs(t *testing.T) {
	slow := func(ctx context.Context, peer, number string) bool {
		time.Sleep(2500 * time.Millisecond)
		return true
	}
	r := newReceiver(t, slow)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	src, dst := t.TempDir(), t.TempDir()
	path := filepath.Join(src, "hello.txt")
	if err := os.WriteFile(path, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	conn, err := transport.DialForSAS(ctx, r.addr, mustID(t))
	if err != nil {
		t.Fatal(err)
	}
	rc := <-r.conns
	recvErr := make(chan error, 1)
	go func() {
		_, err := transfer.Receive(ctx, rc, dst, transfer.Options{Handshake: r.srv.Handshake, SetupTimeout: time.Second})
		recvErr <- err
	}()
	cli := Client{Method: protocol.PairSAS, Confirm: slow}
	if _, err := transfer.Send(ctx, conn, []string{path}, transfer.Options{Handshake: cli.Handshake}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-recvErr; err != nil {
		t.Fatalf("receive: %v", err)
	}
}
