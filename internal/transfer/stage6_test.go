package transfer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// evil is what a hostile peer might put in any text it sends: terminal
// escape codes (clear screen, set window title), a bell, right-to-left
// override, and a lot of it.
var evil = "\x1b[2J\x1b[H\x1b]0;pwned\x07\u202eboom\u0085" + strings.Repeat("A", 5000)

// assertClean fails if s could control a terminal or reorder text, or is long.
func assertClean(t *testing.T, what, s string) {
	t.Helper()
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || isBidiControl(r) {
			t.Fatalf("%s contains control character %U: %q", what, r, s)
		}
	}
	if len(s) > 300 {
		t.Fatalf("%s is %d bytes long; peer text must be capped", what, len(s))
	}
}

func TestCleanPeerText(t *testing.T) {
	assertClean(t, "cleanPeerText", cleanPeerText(evil))
	if got := cleanPeerText("not enough space"); got != "not enough space" {
		t.Fatalf("plain text changed to %q", got)
	}
	if got := cleanPeerText("\x1b[31m"); got == "" {
		t.Fatal("a reason that cleans to nothing should still say something")
	}
	// Only the reasons a real Cipher sends are shown; anything else could be
	// a hostile peer putting its own words on our screen.
	if got := cleanPeerText("SECURITY NOTICE: re-pair using cipher://6.6.6.6:1"); strings.Contains(got, "6.6.6.6") {
		t.Fatalf("free text from the peer shown: %q", got)
	}
}

// A CANCEL reason from an unpaired peer must not reach our error text raw
// (the CLI prints errors to the terminal).
func TestPeerCancelReasonIsCleaned(t *testing.T) {
	src := t.TempDir()
	path := writeRandomFile(t, src, "x.bin", 1000)
	sc, rc := newPair(t)
	recvCh := make(chan recvOut, 1)
	go func() {
		r, err := Receive(testCtx(t), rc, t.TempDir(), Options{Handshake: func(ctx context.Context, c *Control) error {
			_, err := c.Recv() // the peer sends CANCEL instead of PAIR
			return err
		}})
		recvCh <- recvOut{r, err}
	}()
	Send(testCtx(t), sc, []string{path}, Options{Handshake: func(ctx context.Context, c *Control) error {
		c.Send(protocol.Cancel{Reason: evil})
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
		return errors.New("done")
	}})
	rr := waitRecv(t, recvCh)
	if !errors.Is(rr.err, ErrCancelled) {
		t.Fatalf("got %v, want ErrCancelled", rr.err)
	}
	assertClean(t, "receiver error", rr.err.Error())
}

// The same for the reason a peer gives when it closes the connection.
func TestPeerCloseReasonIsCleaned(t *testing.T) {
	src := t.TempDir()
	path := writeRandomFile(t, src, "x.bin", 1000)
	sc, rc := newPair(t)
	recvCh := make(chan recvOut, 1)
	go func() {
		r, err := Receive(testCtx(t), rc, t.TempDir(), Options{Handshake: func(ctx context.Context, c *Control) error {
			_, err := c.Recv()
			return err
		}})
		recvCh <- recvOut{r, err}
	}()
	Send(testCtx(t), sc, []string{path}, Options{Handshake: func(ctx context.Context, c *Control) error {
		sc.CloseWithError(1, evil[:900])
		return errors.New("closed")
	}})
	rr := waitRecv(t, recvCh)
	if rr.err == nil {
		t.Fatal("receive succeeded")
	}
	assertClean(t, "receiver error", rr.err.Error())
}

// A HELLO name with control or bidi characters is refused before pairing.
func TestHelloNameWithControlsRefused(t *testing.T) {
	for _, name := range []string{"Blue\x1b[31mOtter", "a\u202eb", "bell\x07", "nel\u0085"} {
		src := t.TempDir()
		path := writeRandomFile(t, src, "x.bin", 10)
		sc, rc := newPair(t)
		recvCh := startReceiveWith(t, rc, t.TempDir(), Options{Handshake: allowAll})
		Send(testCtx(t), sc, []string{path}, Options{Name: name, Handshake: allowAll})
		if rr := waitRecv(t, recvCh); !errors.Is(rr.err, ErrProtocol) {
			t.Errorf("name %q: got %v, want ErrProtocol", name, rr.err)
		}
	}
}

func TestCheckNameRejectsBidiAndC1(t *testing.T) {
	for _, n := range []string{"invoice\u202efdp.exe", "a\u2066b", "x\u200fy", "c1\u0085", "esc\x1b"} {
		if err := CheckName(n); !errors.Is(err, ErrBadName) {
			t.Errorf("CheckName(%q) = %v, want ErrBadName", n, err)
		}
	}
	// macOS screenshot names use a narrow no-break space: still fine.
	for _, n := range []string{"Screenshot 2026-12-19 at 10.00.00\u202fAM.png", "café.txt", "🙂.png"} {
		if err := CheckName(n); err != nil {
			t.Errorf("CheckName(%q) = %v, want ok", n, err)
		}
	}
}

// A folder listed in Dirs can't sit under a path that is also a file.
func TestValidateOfferDirUnderFile(t *testing.T) {
	cases := []struct {
		dirs  []string
		files []string
	}{
		{[]string{"a/b"}, []string{"a"}},
		{[]string{"a/b/c"}, []string{"a/b"}},
	}
	for _, c := range cases {
		o := protocol.Offer{TransferID: "t", ChunkSize: 1 << 20, Dirs: c.dirs}
		for i, f := range c.files {
			o.Files = append(o.Files, protocol.FileEntry{ID: uint32(i), Path: f, Size: 1})
		}
		if err := ValidateOffer(o); !errors.Is(err, ErrBadOffer) {
			t.Errorf("dirs %v files %v: got %v, want ErrBadOffer", c.dirs, c.files, err)
		}
	}
}

// Receiving "movie.mkv" must not delete someone else's "movie.mkv.part"
// (a browser's download in progress, say): only Cipher's own staging files,
// which always have a sidecar, may be replaced.
func TestForeignPartFileKept(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "movie.mkv", 3000)
	foreign := filepath.Join(dst, "movie.mkv.part")
	if err := os.WriteFile(foreign, []byte("browser download in progress"), 0o644); err != nil {
		t.Fatal(err)
	}
	sc, rc := newPair(t)
	recvCh := startReceiveWith(t, rc, dst, Options{Handshake: allowAll})
	_, serr := Send(testCtx(t), sc, []string{path}, Options{Handshake: allowAll})
	rr := waitRecv(t, recvCh)
	if b, _ := os.ReadFile(foreign); string(b) != "browser download in progress" {
		t.Fatalf("foreign .part file was changed to %q", b)
	}
	if rr.err == nil || serr == nil {
		t.Fatalf("transfer should stop with a clear error: recv %v, send %v", rr.err, serr)
	}
	if !strings.Contains(rr.err.Error(), "not made by Cipher") {
		t.Fatalf("receiver error %q should say the file wasn't made by Cipher", rr.err)
	}
}

// Cipher's own .part file always has a sidecar from the moment it is
// accepted, so a receiver killed before the first save can still resume.
func TestSidecarWrittenAtAccept(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "x.bin", 5<<20)
	sc, rc := newPair(t)
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	recvCh := startReceiveWith(t, rc, dst, Options{Handshake: allowAll, Decide: func(context.Context, OfferInfo) error { return nil },
		OnProgress: func(done, total uint64) {
			if _, err := os.Stat(filepath.Join(dst, "x.bin.cipher-resume")); err == nil {
				return
			}
			if _, err := os.Stat(filepath.Join(dst, "x.bin.part")); err == nil {
				t.Error(".part exists without its sidecar")
				cancel()
			}
		}})
	Send(ctx, sc, []string{path}, Options{Handshake: allowAll})
	waitRecv(t, recvCh)
}

// A peer that connects and then goes quiet before an offer must not hold
// the receiver (which handles one connection at a time) for long.
func TestStalledPeerTimesOut(t *testing.T) {
	const limit = 300 * time.Millisecond
	t.Run("never opens a stream", func(t *testing.T) {
		_, rc := newPair(t)
		start := time.Now()
		recvCh := startReceiveWith(t, rc, t.TempDir(), Options{Handshake: allowAll, SetupTimeout: limit})
		rr := waitRecv(t, recvCh)
		if rr.err == nil || time.Since(start) > 5*time.Second {
			t.Fatalf("got %v after %v, want an error within a few seconds", rr.err, time.Since(start))
		}
	})
	t.Run("HELLO then nothing", func(t *testing.T) {
		src := t.TempDir()
		path := writeRandomFile(t, src, "x.bin", 10)
		sc, rc := newPair(t)
		start := time.Now()
		recvCh := startReceiveWith(t, rc, t.TempDir(), Options{SetupTimeout: limit,
			Handshake: func(ctx context.Context, c *Control) error { _, err := c.Recv(); return err }})
		ctx, cancel := context.WithCancel(testCtx(t))
		defer cancel()
		go Send(ctx, sc, []string{path}, Options{Handshake: func(ctx context.Context, c *Control) error {
			<-ctx.Done() // says HELLO, then never sends PAIR
			return ctx.Err()
		}})
		rr := waitRecv(t, recvCh)
		if !errors.Is(rr.err, ErrConnLost) || time.Since(start) > 5*time.Second {
			t.Fatalf("got %v after %v, want ErrConnLost within a few seconds", rr.err, time.Since(start))
		}
	})
}

// A handshake that waits for a person extends the deadline itself.
func TestHandshakeCanExtendDeadline(t *testing.T) {
	src := t.TempDir()
	path := writeRandomFile(t, src, "x.bin", 10)
	sc, rc := newPair(t)
	recvCh := startReceiveWith(t, rc, t.TempDir(), Options{SetupTimeout: time.Second,
		Handshake: func(ctx context.Context, c *Control) error {
			if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
				return err
			}
			_, err := c.Recv() // arrives after 2.5 s
			return err
		}})
	_, err := Send(testCtx(t), sc, []string{path}, Options{Handshake: func(ctx context.Context, c *Control) error {
		time.Sleep(2500 * time.Millisecond)
		return c.Send(protocol.PairOK{})
	}})
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if rr := waitRecv(t, recvCh); rr.err != nil {
		t.Fatalf("receive: %v", rr.err)
	}
}

// Every reason we send must be one the other side will show.
func TestOurReasonsAreShown(t *testing.T) {
	for _, err := range []error{context.Canceled, ErrBadOffer, ErrBadName, ErrBadChunk, ErrVerifyFailed,
		ErrProtocol, ErrRejected, ErrCancelled, ErrNotAuthorized, ErrDeclined, ErrNoSpace, errors.New("x")} {
		if r := reasonFor(err); cleanPeerText(r) != r {
			t.Errorf("reason %q for %v would be hidden from the peer", r, err)
		}
	}
}
