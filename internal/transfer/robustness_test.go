package transfer

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// A disk error on the receiver (e.g. disk full) must abort both sides and
// never produce a final file.
func TestReceiverWriteErrorAbortsBothSides(t *testing.T) {
	// Swap in a .part file opened read-only, so every WriteAt fails.
	orig := createPartFile
	t.Cleanup(func() { createPartFile = orig })
	createPartFile = func(path string, size uint64) (*os.File, error) {
		f, err := orig(path, size)
		if err != nil {
			return nil, err
		}
		f.Close()
		return os.Open(path)
	}

	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "data.bin", 4<<20)
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)
	_, err := Send(testCtx(t), sc, path, Options{})
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("sender: got %v, want ErrCancelled", err)
	}
	rr := waitRecv(t, recvCh)
	if rr.err == nil || !strings.Contains(rr.err.Error(), "writing to disk") {
		t.Fatalf("receiver: got %v, want a disk write error", rr.err)
	}
	for _, n := range listDir(t, dst) {
		if n == "data.bin" {
			t.Fatal("final file created despite write errors")
		}
	}
}

// If the file shrinks while it is being sent, the sender must stop with an
// error rather than send garbage or hang.
func TestSenderFileShrinksMidway(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "data.bin", 64<<20)
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)

	var once sync.Once
	o := Options{Streams: 1, OnProgress: func(done, total uint64) {
		if done > total/4 {
			once.Do(func() {
				if err := os.Truncate(path, 1<<20); err != nil {
					t.Error("truncate:", err)
				}
			})
		}
	}}
	_, err := Send(testCtx(t), sc, path, o)
	if err == nil {
		t.Fatal("send succeeded although the file shrank")
	}
	if rr := waitRecv(t, recvCh); rr.err == nil {
		t.Fatal("receiver reported success for a truncated source")
	}
	for _, n := range listDir(t, dst) {
		if n == "data.bin" {
			t.Fatal("final file created for a truncated source")
		}
	}
}

// Like `kill -9` on the sender: its socket goes silent without saying
// goodbye. The receiver must notice through QUIC's idle timeout and report
// ErrConnLost. QUIC uses the smaller of both sides' idle timeouts, so the
// fake sender asks for 1 s to keep the test fast.
func TestReceiverDetectsSilentSender(t *testing.T) {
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
	defer ln.Close()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		if c, err := ln.Accept(context.Background()); err == nil {
			accepted <- c
		}
	}()

	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udp}
	defer tr.Close()
	sc, err := tr.Dial(testCtx(t), ln.Addr(), transport.ClientTLSConfig(cli, srv.Fingerprint),
		&quic.Config{MaxIdleTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rc := <-accepted

	dst := t.TempDir()
	recvCh := startReceive(t, rc, dst)
	_, reply := fakeSender(t, sc, fakeOffer(4*fakeChunk))
	if _, ok := reply.(protocol.Accept); !ok {
		t.Fatalf("offer not accepted: %#v", reply)
	}
	ds, err := sc.OpenStreamSync(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	protocol.WriteChunk(ds, 5, 0, make([]byte, fakeChunk))
	time.Sleep(200 * time.Millisecond)

	start := time.Now()
	udp.Close() // the "process" dies: no CONNECTION_CLOSE can be sent
	rr := waitRecv(t, recvCh)
	if !errors.Is(rr.err, ErrConnLost) {
		t.Fatalf("got %v, want ErrConnLost", rr.err)
	}
	if d := time.Since(start); d > 25*time.Second { // ~1 s idle, but QUIC waits ≥ 3 PTOs
		t.Fatalf("took %v to notice", d)
	}
	if names := listDir(t, dst); len(names) != 1 || names[0] != "f.bin.part" {
		t.Fatalf("dst = %v, want only f.bin.part", names)
	}
}
