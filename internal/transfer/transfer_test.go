package transfer

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime/pprof"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/zeebo/blake3"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// --- helpers ---------------------------------------------------------------

// newPair returns a connected (sender side, receiver side) pair over
// localhost QUIC with fingerprint pinning, like the real app.
func newPair(t *testing.T) (send, recv *quic.Conn) {
	t.Helper()
	srv, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cli, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := transport.Listen("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan *quic.Conn, 1)
	go func() {
		c, err := ln.Accept(context.Background())
		if err == nil {
			accepted <- c
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	send, err = transport.Dial(ctx, ln.Addr().String(), cli, srv.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case recv = <-accepted:
	case <-ctx.Done():
		t.Fatal("accept timed out")
	}
	t.Cleanup(func() {
		send.CloseWithError(0, "")
		recv.CloseWithError(0, "")
	})
	return send, recv
}

func writeRandomFile(t *testing.T, dir, name string, size int64) string {
	t.Helper()
	p := filepath.Join(dir, name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rng := rand.NewChaCha8([32]byte{byte(size), 1, 2, 3})
	if _, err := io.CopyN(f, rng, size); err != nil {
		t.Fatal(err)
	}
	return p
}

func hashPath(t *testing.T, p string) string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := blake3.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

type recvOut struct {
	res Result
	err error
}

// startReceive runs Receive in a goroutine and returns a channel for its result.
func startReceive(t *testing.T, conn *quic.Conn, dir string) <-chan recvOut {
	ch := make(chan recvOut, 1)
	go func() {
		r, err := Receive(testCtx(t), conn, dir, Options{Name: "receiver", Handshake: allowAll})
		ch <- recvOut{r, err}
	}()
	return ch
}

func waitRecv(t *testing.T, ch <-chan recvOut) recvOut {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(30 * time.Second):
		pprof.Lookup("goroutine").WriteTo(os.Stderr, 2) // show where it's stuck
		t.Fatal("Receive did not return")
		return recvOut{}
	}
}

// --- happy paths -----------------------------------------------------------

func transferAndCheck(t *testing.T, size int64, o Options) {
	t.Helper()
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "data.bin", size)
	want := hashPath(t, path)

	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)

	// OnProgress runs on several goroutines at once, so track the maximum
	// atomically (a compare-and-swap loop).
	var maxDone atomic.Uint64
	o.OnProgress = func(done, total uint64) {
		for {
			cur := maxDone.Load()
			if done <= cur || maxDone.CompareAndSwap(cur, done) {
				return
			}
		}
	}
	sres, err := Send(testCtx(t), sc, []string{path}, o)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	rr := waitRecv(t, recvCh)
	if rr.err != nil {
		t.Fatalf("receive: %v", rr.err)
	}
	if !sres.Verified() || !rr.res.Verified() {
		t.Fatalf("not verified: send %+v recv %+v", sres, rr.res)
	}
	if sres.Files[0].Hash != want || rr.res.Files[0].Hash != want {
		t.Fatalf("hash mismatch: file %s send %s recv %s", want, sres.Files[0].Hash, rr.res.Files[0].Hash)
	}
	if got := hashPath(t, filepath.Join(dst, "data.bin")); got != want {
		t.Fatalf("received file hash %s, want %s", got, want)
	}
	if len(rr.res.Items) != 1 || rr.res.Items[0] != filepath.Join(dst, "data.bin") {
		t.Fatalf("items %q", rr.res.Items)
	}
	if names := listDir(t, dst); len(names) != 1 {
		t.Fatalf("leftover files in dst: %v", names)
	}
	if got := maxDone.Load(); got != uint64(size) {
		t.Fatalf("progress ended at %d of %d", got, size)
	}
}

func TestTransferFourStreams(t *testing.T) {
	size := int64(200 << 20)
	if testing.Short() {
		size = 32 << 20
	}
	transferAndCheck(t, size, Options{Streams: 4})
}

func TestTransferOneStream(t *testing.T) {
	transferAndCheck(t, 16<<20+12345, Options{Streams: 1})
}

func TestTransferSmallChunksManyStreams(t *testing.T) {
	transferAndCheck(t, 5<<20+1, Options{Streams: 8, ChunkSize: 64 << 10})
}

func TestTransferEmptyFile(t *testing.T) {
	transferAndCheck(t, 0, Options{})
}

func TestTransferTinyFile(t *testing.T) {
	transferAndCheck(t, 1, Options{Streams: 1})
}

func TestReceiveDoesNotOverwrite(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "data.bin", 1000)
	if err := os.WriteFile(filepath.Join(dst, "data.bin"), []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)
	if _, err := Send(testCtx(t), sc, []string{path}, Options{}); err != nil {
		t.Fatal(err)
	}
	rr := waitRecv(t, recvCh)
	if rr.err != nil {
		t.Fatal(rr.err)
	}
	if len(rr.res.Items) != 1 || rr.res.Items[0] != filepath.Join(dst, "data (1).bin") {
		t.Fatalf("saved as %q", rr.res.Items)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "data.bin")); string(b) != "keep me" {
		t.Fatal("existing file was overwritten")
	}
}

// --- hostile sender --------------------------------------------------------

// fakeSender performs the handshake by hand and returns the control stream
// and the receiver's reply to the offer.
func fakeSender(t *testing.T, conn *quic.Conn, offer protocol.Offer) (*quic.Stream, protocol.Message) {
	t.Helper()
	ctx := testCtx(t)
	ctl, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteMessage(ctl, protocol.Hello{Name: "evil", Version: Version}); err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.ReadMessage(ctl); err != nil {
		t.Fatalf("hello: %v", err)
	}
	if err := protocol.WriteMessage(ctl, offer); err != nil {
		t.Fatal(err)
	}
	reply, err := protocol.ReadMessage(ctl)
	if err != nil {
		return ctl, nil
	}
	return ctl, reply
}

const fakeChunk = 1 << 20

func fakeOffer(size uint64) protocol.Offer {
	return protocol.Offer{TransferID: "t", ChunkSize: fakeChunk,
		Files: []protocol.FileEntry{{ID: 5, Path: "f.bin", Size: size}}}
}

func TestReceiverRejectsBadOffers(t *testing.T) {
	cases := map[string]protocol.Offer{
		"path traversal":   {TransferID: "t", ChunkSize: fakeChunk, Files: []protocol.FileEntry{{ID: 1, Path: "../evil", Size: 1}}},
		"absolute path":    {TransferID: "t", ChunkSize: fakeChunk, Files: []protocol.FileEntry{{ID: 1, Path: "/etc/passwd", Size: 1}}},
		"duplicate path":   {TransferID: "t", ChunkSize: fakeChunk, Files: []protocol.FileEntry{{ID: 1, Path: "a", Size: 1}, {ID: 2, Path: "A", Size: 1}}},
		"nested traversal": {TransferID: "t", ChunkSize: fakeChunk, Files: []protocol.FileEntry{{ID: 1, Path: "d/../../x", Size: 1}}},
		"no files":         {TransferID: "t", ChunkSize: fakeChunk},
		"zero chunk size":  {TransferID: "t", ChunkSize: 0, Files: []protocol.FileEntry{{ID: 1, Path: "a", Size: 1}}},
		"huge chunk size":  {TransferID: "t", ChunkSize: MaxChunkSize + 1, Files: []protocol.FileEntry{{ID: 1, Path: "a", Size: 1}}},
		"too many chunks":  {TransferID: "t", ChunkSize: 1, Files: []protocol.FileEntry{{ID: 1, Path: "a", Size: MaxChunks + 1}}},
		"empty transferID": {ChunkSize: fakeChunk, Files: []protocol.FileEntry{{ID: 1, Path: "a", Size: 1}}},
	}
	for name, offer := range cases {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			sc, rc := newPair(t)
			recvCh := startReceive(t, rc, dst)
			_, reply := fakeSender(t, sc, offer)
			if _, ok := reply.(protocol.Accept); ok {
				t.Fatal("receiver accepted a bad offer")
			}
			rr := waitRecv(t, recvCh)
			if !errors.Is(rr.err, ErrBadOffer) && !errors.Is(rr.err, ErrBadName) {
				t.Fatalf("got %v, want ErrBadOffer or ErrBadName", rr.err)
			}
			if names := listDir(t, dst); len(names) != 0 {
				t.Fatalf("wrote to disk before accepting: %v", names)
			}
		})
	}
}

func TestReceiverRejectsBadChunks(t *testing.T) {
	full := make([]byte, fakeChunk)
	cases := map[string]func(w io.Writer) error{
		"index out of range": func(w io.Writer) error { return protocol.WriteChunk(w, 5, 3, full) },
		"huge index":         func(w io.Writer) error { return protocol.WriteChunk(w, 5, 1<<63, full) },
		"wrong length":       func(w io.Writer) error { return protocol.WriteChunk(w, 5, 0, full[:10]) },
		"unknown file id":    func(w io.Writer) error { return protocol.WriteChunk(w, 9, 0, full) },
		"duplicate chunk": func(w io.Writer) error {
			if err := protocol.WriteChunk(w, 5, 1, full); err != nil {
				return err
			}
			return protocol.WriteChunk(w, 5, 1, full)
		},
	}
	for name, send := range cases {
		t.Run(name, func(t *testing.T) {
			dst := t.TempDir()
			sc, rc := newPair(t)
			recvCh := startReceive(t, rc, dst)
			_, reply := fakeSender(t, sc, fakeOffer(3*fakeChunk))
			if _, ok := reply.(protocol.Accept); !ok {
				t.Fatalf("offer not accepted: %#v", reply)
			}
			ds, err := sc.OpenStreamSync(testCtx(t))
			if err != nil {
				t.Fatal(err)
			}
			_ = send(ds) // may fail once the receiver aborts
			rr := waitRecv(t, recvCh)
			if !errors.Is(rr.err, ErrBadChunk) {
				t.Fatalf("got %v, want ErrBadChunk", rr.err)
			}
			for _, n := range listDir(t, dst) {
				if n == "f.bin" {
					t.Fatal("final file created after a bad chunk")
				}
			}
		})
	}
}

func TestReceiverDetectsHashMismatch(t *testing.T) {
	dst := t.TempDir()
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)
	ctl, reply := fakeSender(t, sc, fakeOffer(2*fakeChunk))
	if _, ok := reply.(protocol.Accept); !ok {
		t.Fatalf("offer not accepted: %#v", reply)
	}
	ds, err := sc.OpenStreamSync(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, fakeChunk)
	for i := uint64(0); i < 2; i++ {
		if err := protocol.WriteChunk(ds, 5, i, data); err != nil {
			t.Fatal(err)
		}
	}
	ds.Close()
	wrong := hex.EncodeToString(make([]byte, 32))
	protocol.WriteMessage(ctl, protocol.FileDone{FileID: 5, BLAKE3: wrong})
	protocol.WriteMessage(ctl, protocol.Done{})
	msg, err := protocol.ReadMessage(ctl)
	if err != nil {
		t.Fatalf("reading VERIFIED: %v", err)
	}
	if v, ok := msg.(protocol.Verified); !ok || v.OK || v.FileID != 5 {
		t.Fatalf("got %#v, want VERIFIED{5, false}", msg)
	}
	sc.CloseWithError(0, "")
	rr := waitRecv(t, recvCh)
	if !errors.Is(rr.err, ErrVerifyFailed) {
		t.Fatalf("got %v, want ErrVerifyFailed", rr.err)
	}
	assertPartial(t, dst, "f.bin")
}

func TestReceiverSenderDisconnectsMidway(t *testing.T) {
	dst := t.TempDir()
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)
	_, reply := fakeSender(t, sc, fakeOffer(4*fakeChunk))
	if _, ok := reply.(protocol.Accept); !ok {
		t.Fatalf("offer not accepted: %#v", reply)
	}
	ds, _ := sc.OpenStreamSync(testCtx(t))
	protocol.WriteChunk(ds, 5, 0, make([]byte, fakeChunk))
	time.Sleep(100 * time.Millisecond)
	sc.CloseWithError(1, "gone")
	rr := waitRecv(t, recvCh)
	if rr.err == nil {
		t.Fatal("receive succeeded after the sender vanished")
	}
	assertPartial(t, dst, "f.bin")
}

func TestReceiverRefusesSymlinkedPart(t *testing.T) {
	dst, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "victim")
	if err := os.WriteFile(target, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dst, "f.bin.part")); err != nil {
		if os.Getenv("CI") != "" { // CI must prove this protection on every OS
			t.Fatal("cannot create symlink on CI:", err)
		}
		t.Skip("symlinks not available:", err)
	}
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)
	_, reply := fakeSender(t, sc, fakeOffer(10))
	if _, ok := reply.(protocol.Accept); ok {
		t.Fatal("accepted while .part is a symlink")
	}
	if rr := waitRecv(t, recvCh); rr.err == nil {
		t.Fatal("expected an error")
	}
	if b, _ := os.ReadFile(target); string(b) != "precious" {
		t.Fatal("file outside the download folder was modified")
	}
}

// --- hostile or unwilling receiver -----------------------------------------

func TestSenderHandlesReject(t *testing.T) {
	src := t.TempDir()
	path := writeRandomFile(t, src, "x.bin", 100)
	sc, rc := newPair(t)
	go func() {
		ctl, err := rc.AcceptStream(context.Background())
		if err != nil {
			return
		}
		protocol.ReadMessage(ctl)
		protocol.WriteMessage(ctl, protocol.Hello{Name: "r", Version: Version})
		m, _ := protocol.ReadMessage(ctl)
		o, _ := m.(protocol.Offer)
		protocol.WriteMessage(ctl, protocol.Reject{TransferID: o.TransferID, Reason: "no thanks"})
	}()
	_, err := Send(testCtx(t), sc, []string{path}, Options{})
	if !errors.Is(err, ErrRejected) {
		t.Fatalf("got %v, want ErrRejected", err)
	}
}

func TestSenderHandlesVersionMismatch(t *testing.T) {
	src := t.TempDir()
	path := writeRandomFile(t, src, "x.bin", 100)
	sc, rc := newPair(t)
	go func() {
		ctl, err := rc.AcceptStream(context.Background())
		if err != nil {
			return
		}
		protocol.ReadMessage(ctl)
		protocol.WriteMessage(ctl, protocol.Hello{Name: "r", Version: "99"})
	}()
	_, err := Send(testCtx(t), sc, []string{path}, Options{})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("got %v, want ErrProtocol", err)
	}
}

func TestSendRejectsMissingPath(t *testing.T) {
	sc, _ := newPair(t)
	if _, err := Send(testCtx(t), sc, []string{filepath.Join(t.TempDir(), "nope")}, Options{}); err == nil {
		t.Fatal("sending a missing path should fail")
	}
}

// assertPartial checks that dst holds only the staged data and resume
// sidecar for item: no final file.
func assertPartial(t *testing.T, dst, item string) {
	t.Helper()
	names := listDir(t, dst)
	want := []string{item + ".cipher-resume", item + ".part"}
	if len(names) != 2 || names[0] != want[0] || names[1] != want[1] {
		t.Fatalf("dst = %v, want %v", names, want)
	}
}

func TestSendCancelledByContext(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "data.bin", 64<<20)
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)
	ctx, cancel := context.WithCancel(context.Background())
	o := Options{Streams: 1, OnProgress: func(done, total uint64) {
		if done > total/4 {
			cancel()
		}
	}}
	_, err := Send(ctx, sc, []string{path}, o)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if rr := waitRecv(t, recvCh); rr.err == nil {
		t.Fatal("receiver reported success for a cancelled transfer")
	}
	for _, n := range listDir(t, dst) {
		if n == "data.bin" {
			t.Fatal("final file exists after cancel")
		}
	}
}
