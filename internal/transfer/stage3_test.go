package transfer

import (
	"context"
	"errors"
	"io/fs"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aaryan-soni-1701/cipher/internal/transport"
)

// --- helpers ---------------------------------------------------------------

// makeTree builds root/<name>/ with nested folders, an empty folder, nFiles
// small files (0-8 KiB, some empty) and one larger file of bigSize bytes.
func makeTree(t *testing.T, root, name string, nFiles int, bigSize int64) string {
	t.Helper()
	top := filepath.Join(root, name)
	rng := rand.New(rand.NewPCG(uint64(nFiles), 7))
	for i := 0; i < nFiles; i++ {
		dir := filepath.Join(top, "d"+strconv.Itoa(i%10), "sub"+strconv.Itoa(i%3))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		data := make([]byte, rng.IntN(8<<10))
		for j := range data {
			data[j] = byte(rng.Uint32())
		}
		if err := os.WriteFile(filepath.Join(dir, "f"+strconv.Itoa(i)+".txt"), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(top, "empty", "also-empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if bigSize > 0 {
		writeRandomFile(t, top, "big.bin", bigSize)
	}
	return top
}

// treeHashes maps each relative path under dir to its hash ("dir" for folders).
func treeHashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if d.IsDir() {
			out[filepath.ToSlash(rel)] = "dir"
			return nil
		}
		out[filepath.ToSlash(rel)] = hashPath(t, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertSameTree(t *testing.T, want, got string) {
	t.Helper()
	a, b := treeHashes(t, want), treeHashes(t, got)
	if len(a) != len(b) {
		t.Fatalf("tree sizes differ: %d vs %d entries", len(a), len(b))
	}
	for p, h := range a {
		if b[p] != h {
			t.Fatalf("%s differs (want %s, got %s)", p, h, b[p])
		}
	}
}

// assertNoStaging fails if a .part or .cipher-resume is left in dst.
func assertNoStaging(t *testing.T, dst string) {
	t.Helper()
	for _, n := range listDir(t, dst) {
		if strings.HasSuffix(n, ".part") || strings.HasSuffix(n, ".cipher-resume") ||
			strings.HasSuffix(n, ".tmp") {
			t.Fatalf("leftover staging file %s in %v", n, listDir(t, dst))
		}
	}
}

// sendOnce runs one Send/Receive pair and returns both results.
func sendOnce(t *testing.T, paths []string, dst string, o Options) (Result, error, Result, error) {
	t.Helper()
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)
	sres, serr := Send(testCtx(t), sc, paths, o)
	rr := waitRecv(t, recvCh)
	return sres, serr, rr.res, rr.err
}

// cancelAt returns Options whose progress callback cancels the send once
// more than frac of the bytes are done.
func cancelAt(frac float64, streams int) (Options, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	return Options{Streams: streams, OnProgress: func(done, total uint64) {
		if float64(done) > frac*float64(total) {
			cancel()
		}
	}}, ctx
}

func partialSend(t *testing.T, paths []string, dst string, frac float64) {
	t.Helper()
	sc, rc := newPair(t)
	recvCh := startReceive(t, rc, dst)
	o, ctx := cancelAt(frac, 1)
	if _, err := Send(ctx, sc, paths, o); !errors.Is(err, context.Canceled) {
		t.Fatalf("partial send: got %v, want context.Canceled", err)
	}
	// The receiver must hear "cancelled" promptly, not discover a dead
	// connection at the idle timeout.
	start := time.Now()
	rr := waitRecv(t, recvCh)
	if !errors.Is(rr.err, ErrCancelled) {
		t.Fatalf("receiver: got %v, want ErrCancelled", rr.err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("receiver took %v to learn of the cancel", d)
	}
}

func chunksFor(t *testing.T, paths []string) uint64 {
	srcs, _, _, err := BuildOffer(paths)
	if err != nil {
		t.Fatal(err)
	}
	var n uint64
	for _, s := range srcs {
		n += NumChunks(s.Entry.Size, DefaultChunkSize)
	}
	return n
}

// --- folders and many files ------------------------------------------------

func TestTransferFolderOfManySmallFiles(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	top := makeTree(t, src, "photos", 1000, 3<<20+5)
	start := time.Now()
	sres, serr, rres, rerr := sendOnce(t, []string{top}, dst, Options{})
	if serr != nil || rerr != nil {
		t.Fatalf("send %v, receive %v", serr, rerr)
	}
	t.Logf("1,000 small files + 3 MiB in %v", time.Since(start))
	if !sres.Verified() || !rres.Verified() || len(sres.Files) != 1001 || len(rres.Files) != 1001 {
		t.Fatalf("verified %v/%v, files %d/%d", sres.Verified(), rres.Verified(), len(sres.Files), len(rres.Files))
	}
	if len(rres.Items) != 1 || rres.Items[0] != filepath.Join(dst, "photos") {
		t.Fatalf("items %v", rres.Items)
	}
	assertSameTree(t, top, filepath.Join(dst, "photos"))
	assertNoStaging(t, dst)
}

func TestTransferSeveralItems(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	top := makeTree(t, src, "docs", 20, 0)
	file := writeRandomFile(t, src, "movie.bin", 2<<20+1)
	if err := os.MkdirAll(filepath.Join(src, "nothing"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, serr, rres, rerr := sendOnce(t, []string{top, file, filepath.Join(src, "nothing")}, dst, Options{})
	if serr != nil || rerr != nil {
		t.Fatalf("send %v, receive %v", serr, rerr)
	}
	sort.Strings(rres.Items)
	want := []string{filepath.Join(dst, "docs"), filepath.Join(dst, "movie.bin"), filepath.Join(dst, "nothing")}
	if strings.Join(rres.Items, "|") != strings.Join(want, "|") {
		t.Fatalf("items %v, want %v", rres.Items, want)
	}
	assertSameTree(t, top, filepath.Join(dst, "docs"))
	if hashPath(t, file) != hashPath(t, filepath.Join(dst, "movie.bin")) {
		t.Fatal("movie.bin differs")
	}
	if fi, err := os.Stat(filepath.Join(dst, "nothing")); err != nil || !fi.IsDir() {
		t.Fatal("empty folder not created")
	}
	assertNoStaging(t, dst)
}

func TestFolderNameCollision(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	top := makeTree(t, src, "photos", 5, 0)
	mkfile(t, filepath.Join(dst, "photos", "mine.txt"), 3)
	_, serr, rres, rerr := sendOnce(t, []string{top}, dst, Options{})
	if serr != nil || rerr != nil {
		t.Fatalf("send %v, receive %v", serr, rerr)
	}
	if rres.Items[0] != filepath.Join(dst, "photos (1)") {
		t.Fatalf("saved as %v", rres.Items)
	}
	if names := listDir(t, filepath.Join(dst, "photos")); len(names) != 1 || names[0] != "mine.txt" {
		t.Fatalf("existing folder touched: %v", names)
	}
}

// --- resume ----------------------------------------------------------------

func TestResumeAfterSenderCancel(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "big.bin", 64<<20)
	paths := []string{path}
	partialSend(t, paths, dst, 0.4)
	assertPartial(t, dst, "big.bin")

	sres, serr, rres, rerr := sendOnce(t, paths, dst, Options{})
	if serr != nil || rerr != nil {
		t.Fatalf("resume: send %v, receive %v", serr, rerr)
	}
	total := chunksFor(t, paths)
	t.Logf("resume sent %d, skipped %d of %d chunks", sres.ChunksSent, sres.ChunksSkipped, total)
	if sres.ChunksSkipped == 0 {
		t.Fatal("nothing was skipped: resume did not happen")
	}
	if sres.ChunksSent+sres.ChunksSkipped != total {
		t.Fatalf("sent %d + skipped %d != %d", sres.ChunksSent, sres.ChunksSkipped, total)
	}
	if sres.BytesSent != 64<<20-sres.ChunksSkipped*DefaultChunkSize || rres.BytesSent != sres.BytesSent {
		t.Fatalf("bytes sent: sender %d, receiver %d", sres.BytesSent, rres.BytesSent)
	}
	if rres.ChunksSkipped != sres.ChunksSkipped {
		t.Fatalf("receiver skipped %d, sender %d", rres.ChunksSkipped, sres.ChunksSkipped)
	}
	if hashPath(t, path) != hashPath(t, filepath.Join(dst, "big.bin")) {
		t.Fatal("resumed file differs")
	}
	assertNoStaging(t, dst)
}

func TestResumeAfterReceiverCancel(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "big.bin", 32<<20)
	sc, rc := newPair(t)
	rctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	recvCh := make(chan recvOut, 1)
	go func() {
		r, err := Receive(rctx, rc, dst, Options{Handshake: allowAll, OnProgress: func(done, total uint64) {
			if done > total/2 {
				cancel()
			}
		}})
		recvCh <- recvOut{r, err}
	}()
	_, serr := Send(testCtx(t), sc, []string{path}, Options{Streams: 1})
	if !errors.Is(serr, ErrCancelled) {
		t.Fatalf("sender: got %v, want ErrCancelled", serr)
	}
	if rr := waitRecv(t, recvCh); !errors.Is(rr.err, context.Canceled) {
		t.Fatalf("receiver: got %v, want context.Canceled", rr.err)
	}
	assertPartial(t, dst, "big.bin")

	sres, serr, _, rerr := sendOnce(t, []string{path}, dst, Options{})
	if serr != nil || rerr != nil || sres.ChunksSkipped == 0 {
		t.Fatalf("resume: send %v, receive %v, skipped %d", serr, rerr, sres.ChunksSkipped)
	}
	if hashPath(t, path) != hashPath(t, filepath.Join(dst, "big.bin")) {
		t.Fatal("resumed file differs")
	}
}

func TestResumeFolder(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	top := makeTree(t, src, "album", 200, 16<<20)
	paths := []string{top}
	partialSend(t, paths, dst, 0.5)
	assertPartial(t, dst, "album")

	sres, serr, _, rerr := sendOnce(t, paths, dst, Options{})
	if serr != nil || rerr != nil {
		t.Fatalf("resume: send %v, receive %v", serr, rerr)
	}
	if sres.ChunksSkipped == 0 || sres.ChunksSent+sres.ChunksSkipped != chunksFor(t, paths) {
		t.Fatalf("sent %d skipped %d", sres.ChunksSent, sres.ChunksSkipped)
	}
	assertSameTree(t, top, filepath.Join(dst, "album"))
	assertNoStaging(t, dst)
}

func TestResumeDiscardedWhenSourceChanged(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "big.bin", 32<<20)
	partialSend(t, []string{path}, dst, 0.4)

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("more")) // size and mtime change
	f.Close()

	sres, serr, _, rerr := sendOnce(t, []string{path}, dst, Options{})
	if serr != nil || rerr != nil {
		t.Fatalf("send %v, receive %v", serr, rerr)
	}
	if sres.ChunksSkipped != 0 {
		t.Fatalf("skipped %d chunks of a changed file", sres.ChunksSkipped)
	}
	if hashPath(t, path) != hashPath(t, filepath.Join(dst, "big.bin")) {
		t.Fatal("received file differs from the new source")
	}
	assertNoStaging(t, dst)
}

// Content changed but size and mtime look the same: resume trusts the old
// chunks, the final hash catches it, and the next attempt re-sends the file.
func TestResumeStaleChunkCaughtByHash(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "big.bin", 32<<20)
	partialSend(t, []string{path}, dst, 0.4)

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteAt([]byte("CHANGED"), 0) // chunk 0 was already received
	f.Close()
	if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}

	_, serr, _, rerr := sendOnce(t, []string{path}, dst, Options{})
	if !errors.Is(serr, ErrVerifyFailed) || !errors.Is(rerr, ErrVerifyFailed) {
		t.Fatalf("send %v, receive %v; want ErrVerifyFailed on both", serr, rerr)
	}
	assertPartial(t, dst, "big.bin")

	sres, serr, _, rerr := sendOnce(t, []string{path}, dst, Options{})
	if serr != nil || rerr != nil {
		t.Fatalf("third attempt: send %v, receive %v", serr, rerr)
	}
	if sres.ChunksSkipped != 0 {
		t.Fatalf("failed file was not fully re-sent (skipped %d)", sres.ChunksSkipped)
	}
	if hashPath(t, path) != hashPath(t, filepath.Join(dst, "big.bin")) {
		t.Fatal("received file differs")
	}
}

// A symlink planted inside the staging folder must not let a resumed
// transfer write anywhere else.
func TestResumeIgnoresPlantedSymlink(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	top := filepath.Join(src, "p")
	if err := os.Mkdir(top, 0o755); err != nil {
		t.Fatal(err)
	}
	writeRandomFile(t, top, "a.bin", 8<<20)
	writeRandomFile(t, top, "b.bin", 8<<20)
	partialSend(t, []string{top}, dst, 0.2) // a.bin partly received, b.bin not yet

	victim := filepath.Join(dst, "victim.txt")
	if err := os.WriteFile(victim, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dst, "p.part", "b.bin")
	os.Remove(staged)
	if err := os.Symlink(filepath.Join("..", "victim.txt"), staged); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("cannot create symlink on CI:", err)
		}
		t.Skip("symlinks not available:", err)
	}
	_, serr, _, rerr := sendOnce(t, []string{top}, dst, Options{})
	if serr == nil && rerr == nil {
		t.Fatal("transfer succeeded through a planted symlink")
	}
	t.Logf("refused as expected: receiver: %v", rerr)
	if b, _ := os.ReadFile(victim); string(b) != "precious" {
		t.Fatal("file outside the staging folder was modified")
	}
}

// --- fault injection -------------------------------------------------------

// listenPeer starts a receiver-side listener and returns its address, its
// fingerprint and a channel of accepted connections.
func listenPeer(t *testing.T) (net.Addr, *transport.Identity, <-chan *quic.Conn) {
	t.Helper()
	srv, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := transport.Listen("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan *quic.Conn, 1)
	go func() {
		if c, err := ln.Accept(context.Background()); err == nil {
			ch <- c
		}
	}()
	return ln.Addr(), srv, ch
}

// dialIdle dials addr with a short idle timeout (QUIC uses the smaller of
// both sides' values), so drop-outs are detected quickly in tests.
func dialIdle(t *testing.T, addr net.Addr, fp transport.Fingerprint, idle time.Duration) *quic.Conn {
	t.Helper()
	cli, err := transport.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udp}
	t.Cleanup(func() { tr.Close() })
	c, err := tr.Dial(testCtx(t), addr, transport.ClientTLSConfig(cli, fp),
		&quic.Config{MaxIdleTimeout: idle, MaxStreamReceiveWindow: transport.MaxStreamReceiveWindow,
			MaxConnectionReceiveWindow: transport.MaxConnectionReceiveWindow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseWithError(0, "") })
	return c
}

func TestTransferThroughLossyNetwork(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "data.bin", 16<<20)
	addr, srv, accepted := listenPeer(t)
	proxy := newFaultProxy(t, addr, 0.05, 2*time.Millisecond)
	sc := dialIdle(t, proxy.Addr(), srv.Fingerprint, 10*time.Second)
	rc := <-accepted
	recvCh := startReceive(t, rc, dst)

	sres, err := Send(testCtx(t), sc, []string{path}, Options{})
	if err != nil {
		t.Fatalf("send through 5%% loss: %v", err)
	}
	if rr := waitRecv(t, recvCh); rr.err != nil {
		t.Fatalf("receive: %v", rr.err)
	}
	t.Logf("proxy dropped %d of %d packets", proxy.dropped.Load(), proxy.dropped.Load()+proxy.forwarded.Load())
	if proxy.dropped.Load() == 0 {
		t.Fatal("proxy dropped nothing; the test proves nothing")
	}
	if !sres.Verified() || hashPath(t, path) != hashPath(t, filepath.Join(dst, "data.bin")) {
		t.Fatal("file differs after lossy transfer")
	}
}

func TestResumeAfterNetworkDropout(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	path := writeRandomFile(t, src, "data.bin", 32<<20)
	addr, srv, accepted := listenPeer(t)
	proxy := newFaultProxy(t, addr, 0, 0)
	sc := dialIdle(t, proxy.Addr(), srv.Fingerprint, time.Second)
	rc := <-accepted
	recvCh := startReceive(t, rc, dst)

	var once sync.Once
	o := Options{Streams: 2, OnProgress: func(done, total uint64) {
		if done > total*4/10 {
			once.Do(func() { proxy.blackhole.Store(true) }) // Wi-Fi drops out
		}
	}}
	_, serr := Send(testCtx(t), sc, []string{path}, o)
	rr := waitRecv(t, recvCh)
	if !errors.Is(serr, ErrConnLost) || !errors.Is(rr.err, ErrConnLost) {
		t.Fatalf("send %v, receive %v; want ErrConnLost on both", serr, rr.err)
	}
	assertPartial(t, dst, "data.bin")

	// The link comes back: a fresh connection resumes.
	sres, serr, _, rerr := sendOnce(t, []string{path}, dst, Options{})
	if serr != nil || rerr != nil {
		t.Fatalf("resume: send %v, receive %v", serr, rerr)
	}
	if sres.ChunksSkipped == 0 {
		t.Fatal("nothing skipped after drop-out")
	}
	if hashPath(t, path) != hashPath(t, filepath.Join(dst, "data.bin")) {
		t.Fatal("file differs after resume")
	}
	assertNoStaging(t, dst)
}
