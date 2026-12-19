package transfer

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/quic-go/quic-go"
)

func startReceiveWith(t *testing.T, conn *quic.Conn, dir string, o Options) <-chan recvOut {
	ch := make(chan recvOut, 1)
	go func() {
		r, err := Receive(testCtx(t), conn, dir, o)
		ch <- recvOut{r, err}
	}()
	return ch
}

// Pair runs only the handshake: the receiver learns it was a pairing
// connection, nothing is offered and nothing touches the disk.
func TestPairOnly(t *testing.T) {
	dst := t.TempDir()
	sc, rc := newPair(t)
	recvCh := startReceiveWith(t, rc, dst, Options{Name: "receiver", Handshake: allowAll})
	peer, err := Pair(testCtx(t), sc, Options{Name: "sender", Handshake: allowAll})
	if err != nil {
		t.Fatalf("pair: %v", err)
	}
	if peer.Name != "receiver" {
		t.Errorf("peer name %q", peer.Name)
	}
	rr := waitRecv(t, recvCh)
	if rr.err != nil || !rr.res.PairOnly {
		t.Fatalf("receiver: PairOnly=%v err=%v", rr.res.PairOnly, rr.err)
	}
	if got := listDir(t, dst); len(got) != 0 {
		t.Fatalf("pairing wrote files: %v", got)
	}
}

func TestPairOnlyRefused(t *testing.T) {
	sc, rc := newPair(t)
	refuse := func(context.Context, *Control) error { return ErrNotAuthorized }
	recvCh := startReceiveWith(t, rc, t.TempDir(), Options{Handshake: refuse})
	if _, err := Pair(testCtx(t), sc, Options{Handshake: allowAll}); err == nil {
		t.Fatal("pairing succeeded although the receiver refused")
	}
	if rr := waitRecv(t, recvCh); !errors.Is(rr.err, ErrNotAuthorized) {
		t.Fatalf("receiver: %v", rr.err)
	}
}

// fileLog records OnFiles and OnFile calls (which arrive concurrently).
type fileLog struct {
	mu    sync.Mutex
	files []FileResult
	done  map[int]uint64
	state map[int]FileState
	early bool // OnFile before OnFiles
}

func newFileLog() *fileLog { return &fileLog{done: map[int]uint64{}, state: map[int]FileState{}} }

func (l *fileLog) opts(o Options) Options {
	o.OnFiles = func(fs []FileResult) { l.mu.Lock(); l.files = fs; l.mu.Unlock() }
	o.OnFile = func(i int, done uint64, st FileState) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.files == nil {
			l.early = true
		}
		if done > l.done[i] {
			l.done[i] = done
		}
		if st != FileActive {
			l.state[i] = st
		}
	}
	return o
}

func TestFileCallbacks(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	dir := filepath.Join(src, "folder")
	os.MkdirAll(dir, 0o755)
	writeRandomFile(t, dir, "big.bin", 3*DefaultChunkSize+123)
	writeRandomFile(t, dir, "small.txt", 10)
	writeRandomFile(t, dir, "empty", 0)

	sl, rl := newFileLog(), newFileLog()
	sc, rc := newPair(t)
	recvCh := startReceiveWith(t, rc, dst, rl.opts(Options{Handshake: allowAll}))
	res, err := Send(testCtx(t), sc, []string{dir}, sl.opts(Options{}))
	if err != nil {
		t.Fatal(err)
	}
	if rr := waitRecv(t, recvCh); rr.err != nil {
		t.Fatal(rr.err)
	}
	for side, l := range map[string]*fileLog{"sender": sl, "receiver": rl} {
		if l.early {
			t.Errorf("%s: OnFile before OnFiles", side)
		}
		if len(l.files) != 3 {
			t.Fatalf("%s: OnFiles got %d files", side, len(l.files))
		}
		for i, f := range l.files {
			if f.Path != res.Files[i].Path || f.Size != res.Files[i].Size {
				t.Errorf("%s: file %d is %s/%d, sender result says %s/%d", side, i, f.Path, f.Size, res.Files[i].Path, res.Files[i].Size)
			}
			if l.done[i] != f.Size {
				t.Errorf("%s: %s: done %d of %d", side, f.Path, l.done[i], f.Size)
			}
			if l.state[i] != FileVerified {
				t.Errorf("%s: %s: state %v, want verified", side, f.Path, l.state[i])
			}
		}
	}
}

func TestFileCallbackReportsFailure(t *testing.T) {
	rl := newFileLog()
	sc, rc := newPair(t)
	recvCh := startReceiveWith(t, rc, t.TempDir(), rl.opts(Options{Handshake: allowAll}))
	ctl, _ := fakeSender(t, sc, fakeOffer(fakeChunk))
	ds, err := sc.OpenStreamSync(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	protocol.WriteChunk(ds, 5, 0, make([]byte, fakeChunk))
	ds.Close()
	protocol.WriteMessage(ctl, protocol.FileDone{FileID: 5, BLAKE3: hex.EncodeToString(make([]byte, 32))})
	protocol.WriteMessage(ctl, protocol.Done{})
	protocol.ReadMessage(ctl)
	sc.CloseWithError(0, "")
	waitRecv(t, recvCh)
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if rl.state[0] != FileFailed {
		t.Fatalf("state %v, want failed", rl.state[0])
	}
}

// Discard removes exactly the staging entries of the named items: never a
// finished file, never anything outside the folder, never another item.
func TestDiscardPartial(t *testing.T) {
	dst := t.TempDir()
	outside := t.TempDir()
	write := func(p string) {
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}
	write(filepath.Join(dst, "a.bin.part"))
	write(filepath.Join(dst, "a.bin.cipher-resume"))
	write(filepath.Join(dst, "a.bin")) // an earlier, finished file of the same name
	write(filepath.Join(dst, "folder.part", "sub", "x"))
	write(filepath.Join(dst, "folder.cipher-resume"))
	write(filepath.Join(dst, "other.part"))
	write(filepath.Join(outside, "precious"))
	if err := os.Symlink(outside, filepath.Join(dst, "evil.part")); err != nil {
		t.Skip("no symlinks here")
	}

	if err := DiscardPartial(dst, []string{"a.bin", "folder", "evil", "never-existed"}); err != nil {
		t.Fatal(err)
	}
	got := listDir(t, dst)
	want := map[string]bool{"a.bin": true, "other.part": true}
	if len(got) != len(want) {
		t.Fatalf("left %v, want only a.bin and other.part", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Fatalf("left %v, want only a.bin and other.part", got)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "precious")); err != nil {
		t.Fatal("discard followed a symlink out of the folder")
	}

	for _, bad := range []string{"", ".", "..", "../x", "a/b", `a\b`, "/etc", "C:x"} {
		if err := DiscardPartial(dst, []string{bad}); err == nil {
			t.Errorf("accepted item name %q", bad)
		}
	}
	if got := listDir(t, dst); len(got) != 2 {
		t.Fatalf("bad names removed something: %v", got)
	}
}

// End to end: an interrupted transfer, then Discard, leaves the folder empty.
func TestDiscardAfterInterruptedTransfer(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	dir := filepath.Join(src, "photos")
	os.MkdirAll(dir, 0o755)
	writeRandomFile(t, dir, "a.bin", 8*DefaultChunkSize)
	big := writeRandomFile(t, src, "big.bin", 8*DefaultChunkSize)
	partialSend(t, []string{dir, big}, dst, 0.5)
	if len(listDir(t, dst)) == 0 {
		t.Fatal("expected partial files")
	}
	if err := DiscardPartial(dst, []string{"photos", "big.bin"}); err != nil {
		t.Fatal(err)
	}
	if got := listDir(t, dst); len(got) != 0 {
		t.Fatalf("left %v", got)
	}
}
