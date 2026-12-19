package transfer

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// allowAll is a Handshake that authorises every sender. Real code uses the
// pairing package; transfer tests focus on moving data.
func allowAll(context.Context, *Control) error { return nil }

func TestReceiveRequiresHandshake(t *testing.T) {
	_, rc := newPair(t)
	if _, err := Receive(testCtx(t), rc, t.TempDir(), Options{}); err == nil {
		t.Fatal("Receive ran without a pairing handshake")
	}
}

// The handshake runs after HELLO and before the offer, on the control
// stream, and its failure stops everything before any disk access.
func TestHandshakeRunsBeforeOffer(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "x.bin", 1000)
	sc, rc := newPair(t)
	recvCh := make(chan recvOut, 1)
	go func() {
		r, err := Receive(testCtx(t), rc, dst, Options{Handshake: func(ctx context.Context, c *Control) error {
			if c.Peer.Name != "sender" {
				t.Errorf("peer name %q", c.Peer.Name)
			}
			m, err := c.Recv()
			if err != nil {
				return err
			}
			if p, ok := m.(protocol.Pair); !ok || p.Code != "letmein" {
				return ErrNotAuthorized
			}
			return c.Send(protocol.PairOK{})
		}})
		recvCh <- recvOut{r, err}
	}()
	sender := func(code string) func(context.Context, *Control) error {
		return func(ctx context.Context, c *Control) error {
			if err := c.Send(protocol.Pair{Method: protocol.PairCode, Code: code}); err != nil {
				return err
			}
			m, err := c.Recv()
			if err != nil {
				return err
			}
			if _, ok := m.(protocol.PairOK); !ok {
				return ErrNotAuthorized
			}
			return nil
		}
	}
	if _, err := Send(testCtx(t), sc, []string{path}, Options{Name: "sender", Handshake: sender("letmein")}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if rr := waitRecv(t, recvCh); rr.err != nil {
		t.Fatalf("receive: %v", rr.err)
	}

	// Wrong secret: the receiver refuses and writes nothing.
	dst2 := t.TempDir()
	sc2, rc2 := newPair(t)
	go func() {
		r, err := Receive(testCtx(t), rc2, dst2, Options{Handshake: func(ctx context.Context, c *Control) error {
			c.Recv()
			return ErrNotAuthorized
		}})
		recvCh <- recvOut{r, err}
	}()
	_, err := Send(testCtx(t), sc2, []string{path}, Options{Handshake: sender("guess")})
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("sender: got %v, want ErrCancelled", err)
	}
	if rr := waitRecv(t, recvCh); !errors.Is(rr.err, ErrNotAuthorized) {
		t.Fatalf("receiver: got %v, want ErrNotAuthorized", rr.err)
	}
	if names := listDir(t, dst2); len(names) != 0 {
		t.Fatalf("wrote %v without authorisation", names)
	}
}

func TestReceiverDeclines(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	top := makeTree(t, src, "album", 3, 2<<20)
	sc, rc := newPair(t)
	var seen OfferInfo
	recvCh := make(chan recvOut, 1)
	go func() {
		r, err := Receive(testCtx(t), rc, dst, Options{Handshake: allowAll,
			Decide: func(ctx context.Context, o OfferInfo) error {
				seen = o
				return errors.New("no thanks")
			}})
		recvCh <- recvOut{r, err}
	}()
	_, err := Send(testCtx(t), sc, []string{top}, Options{Name: "Blue Otter"})
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("sender: got %v, want ErrRejected (declined)", err)
	}
	rr := waitRecv(t, recvCh)
	if !errors.Is(rr.err, ErrDeclined) {
		t.Fatalf("receiver: got %v, want ErrDeclined", rr.err)
	}
	if seen.Peer != "Blue Otter" || seen.Files != 4 || len(seen.Items) != 1 || seen.Items[0] != "album" ||
		seen.Size == 0 || seen.Needed != seen.Size {
		t.Fatalf("offer shown to the user: %+v", seen)
	}
	if names := listDir(t, dst); len(names) != 0 {
		t.Fatalf("wrote %v for a declined offer", names)
	}
}

func TestReceiverChecksFreeSpace(t *testing.T) {
	orig := freeSpace
	t.Cleanup(func() { freeSpace = orig })
	freeSpace = func(string) (uint64, error) { return 1 << 20, nil } // 1 MiB free

	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "big.bin", 8<<20)
	decided := false
	sc, rc := newPair(t)
	recvCh := make(chan recvOut, 1)
	go func() {
		r, err := Receive(testCtx(t), rc, dst, Options{Handshake: allowAll,
			Decide: func(context.Context, OfferInfo) error { decided = true; return nil }})
		recvCh <- recvOut{r, err}
	}()
	_, err := Send(testCtx(t), sc, []string{path}, Options{})
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "not enough space") {
		t.Fatalf("sender: got %v, want ErrRejected (not enough space)", err)
	}
	if rr := waitRecv(t, recvCh); !errors.Is(rr.err, ErrNoSpace) {
		t.Fatalf("receiver: got %v, want ErrNoSpace", rr.err)
	}
	if decided {
		t.Fatal("user was asked about an offer that can't fit")
	}
	if names := listDir(t, dst); len(names) != 0 {
		t.Fatalf("wrote %v for an offer that can't fit", names)
	}

	// Enough space for what's left counts resumed data: with the file mostly
	// there already, the same 1 MiB is enough.
	freeSpace = orig
	partialSend(t, []string{path}, dst, 0.9)
	freeSpace = func(string) (uint64, error) { return 3 << 20, nil }
	if _, serr, _, rerr := sendOnce(t, []string{path}, dst, Options{}); serr != nil || rerr != nil {
		t.Fatalf("resume with little space left: send %v, receive %v", serr, rerr)
	}
	if hashPath(t, path) != hashPath(t, filepath.Join(dst, "big.bin")) {
		t.Fatal("file differs")
	}
}

func TestFreeSpaceReportsSomething(t *testing.T) {
	n, err := freeSpace(t.TempDir())
	if err != nil || n == 0 {
		t.Fatalf("freeSpace = %d, %v", n, err)
	}
}

// A receiver already in a transfer turns a second sender away with Busy;
// the sender gets a clear error quickly instead of hanging.
func TestBusy(t *testing.T) {
	src := t.TempDir()
	path := writeRandomFile(t, src, "x.bin", 1000)
	sc, rc := newPair(t)
	go Busy(rc)
	_, err := Send(testCtx(t), sc, []string{path}, Options{})
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v, want ErrBusy", err)
	}
}
