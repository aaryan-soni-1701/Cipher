package transfer

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/zeebo/blake3"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// Receive handles one incoming transfer on conn and saves the file into dir.
// In stage 2 every valid offer is accepted automatically. It always closes
// conn before returning. If the transfer fails, a "<name>.part" file may be
// left in dir; the final name only ever holds a verified file.
func Receive(ctx context.Context, conn *quic.Conn, dir string, o Options) (Result, error) {
	start := time.Now()
	o, err := o.withDefaults()
	if err != nil {
		conn.CloseWithError(codeError, "bad options")
		return Result{}, err
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		conn.CloseWithError(codeError, "transfer failed")
		return Result{}, fmt.Errorf("transfer: download folder %q is not a directory", dir)
	}

	s := newSession(ctx, conn)
	defer s.stop()
	r := &receiver{s: s, o: o, dir: dir}
	res, err := r.run()
	res.Elapsed = time.Since(start)

	// Shut down: closing the connection unblocks every stream handler, then
	// wait for them before closing the file they write to.
	conn.CloseWithError(codeDone, "done")
	r.wg.Wait()
	if r.f != nil {
		r.f.Close()
	}
	return res, err
}

type receiver struct {
	s   *session
	o   Options
	dir string

	entry protocol.FileEntry
	chunk uint32
	n     uint64
	f     *os.File
	wg    sync.WaitGroup

	mu      sync.Mutex
	seen    []uint64 // bitmap: chunk claimed by a stream (stops duplicates)
	written uint64   // chunks fully written to disk
	bytes   uint64
	allDone chan struct{}
}

func (r *receiver) run() (Result, error) {
	s := r.s
	var err error
	if s.ctl, err = s.conn.AcceptStream(s.ctx); err != nil {
		return Result{}, s.fail(peerErr(err))
	}
	if _, err := s.exchangeHello(r.o.Name, true); err != nil {
		return Result{}, s.fail(err)
	}
	m, err := protocol.ReadMessage(s.ctl)
	if err != nil {
		return Result{}, s.fail(peerErr(err))
	}
	offer, ok := m.(protocol.Offer)
	if !ok {
		return Result{}, s.fail(fmt.Errorf("%w: expected OFFER, got %s", ErrProtocol, m.Type()))
	}
	if err := r.checkOffer(offer); err != nil {
		return Result{}, s.fail(err)
	}
	res := Result{Name: r.entry.Path, Size: r.entry.Size}

	// Accepted: only now do we touch the disk.
	partPath := filepath.Join(r.dir, r.entry.Path+".part")
	if r.f, err = createPartFile(partPath, r.entry.Size); err != nil {
		return res, s.fail(err)
	}
	if err := s.send(protocol.Accept{TransferID: offer.TransferID}); err != nil {
		return res, s.fail(peerErr(err))
	}

	r.allDone = make(chan struct{})
	r.seen = make([]uint64, (r.n+63)/64)
	if r.n == 0 {
		close(r.allDone)
	}
	r.wg.Go(r.acceptStreams)
	ctlMsgs := s.readControl()

	// Wait until every chunk is on disk and we know the expected hash.
	allDone := r.allDone
	var wantHash string
	for allDone != nil || wantHash == "" {
		select {
		case <-s.ctx.Done():
			return res, s.err
		case <-allDone:
			allDone = nil
		case m, ok := <-ctlMsgs:
			if !ok {
				ctlMsgs = nil // closed; if this was an error, s.ctx is done too
				if wantHash == "" {
					return res, s.fail(fmt.Errorf("%w: control stream closed before FILE_DONE", ErrProtocol))
				}
				continue
			}
			switch m := m.(type) {
			case protocol.FileDone:
				if m.FileID != r.entry.ID || wantHash != "" {
					return res, s.fail(fmt.Errorf("%w: unexpected FILE_DONE", ErrProtocol))
				}
				if b, err := hex.DecodeString(m.BLAKE3); err != nil || len(b) != 32 {
					return res, s.fail(fmt.Errorf("%w: bad hash in FILE_DONE", ErrProtocol))
				}
				wantHash = strings.ToLower(m.BLAKE3)
			case protocol.Done:
				// The sender may finish before its last chunks arrive; fine.
			case protocol.Cancel:
				return res, s.fail(fmt.Errorf("%w: %s", ErrCancelled, m.Reason))
			default:
				return res, s.fail(fmt.Errorf("%w: unexpected %s", ErrProtocol, m.Type()))
			}
		}
	}

	if err := r.f.Sync(); err != nil {
		return res, s.fail(fmt.Errorf("transfer: flushing to disk: %w", err))
	}
	got, err := hashFile(r.f, r.entry.Size)
	if err != nil {
		return res, s.fail(err)
	}
	res.Hash = got
	res.Verified = got == wantHash

	var final error
	if res.Verified {
		r.f.Close()
		r.f = nil
		dest, err := uniqueName(r.dir, r.entry.Path)
		if err == nil {
			err = os.Rename(partPath, dest)
		}
		if err != nil {
			res.Verified = false
			return res, s.fail(fmt.Errorf("transfer: saving file: %w", err))
		}
		res.Path = dest
	} else {
		final = ErrVerifyFailed
	}
	// Mark the session finished first: once the sender sees VERIFIED it
	// closes the connection, and the stream handlers' resulting errors must
	// not turn a finished transfer into a failure.
	s.finish(final)
	_ = s.send(protocol.Verified{FileID: r.entry.ID, OK: res.Verified})
	s.linger()
	return res, final
}

func (r *receiver) checkOffer(o protocol.Offer) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrBadOffer}, a...)...)
	}
	if o.TransferID == "" || len(o.TransferID) > 64 {
		return bad("bad transfer ID")
	}
	if o.ChunkSize == 0 || o.ChunkSize > MaxChunkSize {
		return bad("chunk size %d not in 1..%d", o.ChunkSize, MaxChunkSize)
	}
	if len(o.Files) != 1 {
		return bad("%d files (stage 2 receives exactly one)", len(o.Files))
	}
	e := o.Files[0]
	if err := CheckName(e.Path); err != nil {
		return err
	}
	if e.Size > math.MaxInt64 {
		return bad("file too large")
	}
	n := NumChunks(e.Size, o.ChunkSize)
	if n > MaxChunks {
		return bad("%d chunks (max %d)", n, MaxChunks)
	}
	r.entry, r.chunk, r.n = e, o.ChunkSize, n
	return nil
}

// acceptStreams accepts data streams until the session ends.
func (r *receiver) acceptStreams() {
	for {
		ds, err := r.s.conn.AcceptStream(r.s.ctx)
		if err != nil {
			if !r.s.failed() {
				r.s.fail(peerErr(err))
			}
			return
		}
		r.wg.Go(func() { r.handleStream(ds) })
	}
}

// handleStream reads chunk frames from one data stream and writes them to
// their place in the .part file. Every header field is checked first.
func (r *receiver) handleStream(ds *quic.Stream) {
	buf := make([]byte, r.chunk)
	for {
		h, data, err := protocol.ReadChunk(ds, r.chunk, buf)
		if errors.Is(err, io.EOF) {
			return // sender finished this stream
		}
		if err != nil {
			if errors.Is(err, protocol.ErrTooLarge) || errors.Is(err, protocol.ErrEmpty) {
				err = fmt.Errorf("%w: %v", ErrBadChunk, err)
			}
			r.s.fail(peerErr(err))
			return
		}
		if err := r.claim(h); err != nil {
			r.s.fail(err)
			return
		}
		if _, err := r.f.WriteAt(data, int64(h.Index)*int64(r.chunk)); err != nil {
			r.s.fail(fmt.Errorf("transfer: writing to disk: %w", err))
			return
		}
		r.markWritten(uint64(len(data)))
	}
}

// claim validates a chunk header and reserves its index, so a duplicate (even
// one arriving on another stream at the same moment) is rejected.
func (r *receiver) claim(h protocol.ChunkHeader) error {
	if h.FileID != r.entry.ID {
		return fmt.Errorf("%w: unknown file ID %d", ErrBadChunk, h.FileID)
	}
	want, err := ChunkLen(r.entry.Size, r.chunk, h.Index)
	if err != nil {
		return err
	}
	if h.Length != want {
		return fmt.Errorf("%w: chunk %d is %d bytes, expected %d", ErrBadChunk, h.Index, h.Length, want)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	word, bit := h.Index/64, uint64(1)<<(h.Index%64)
	if r.seen[word]&bit != 0 {
		return fmt.Errorf("%w: duplicate chunk %d", ErrBadChunk, h.Index)
	}
	r.seen[word] |= bit
	return nil
}

func (r *receiver) markWritten(nbytes uint64) {
	r.mu.Lock()
	r.written++
	r.bytes += nbytes
	done, total, b := r.written == r.n, r.entry.Size, r.bytes
	r.mu.Unlock()
	if r.o.OnProgress != nil {
		r.o.OnProgress(b, total)
	}
	if done {
		close(r.allDone)
	}
}

// createPartFile is createPart; tests swap it to simulate disk errors.
var createPartFile = createPart

// createPart creates the .part file at full size. It refuses to follow a
// symlink or touch anything that is not a plain file, so a planted link
// can't redirect writes outside the download folder.
func createPart(path string, size uint64) (*os.File, error) {
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %s exists and is not a regular file", ErrBadName, filepath.Base(path))
		}
		// A stale .part from an earlier attempt (stage 3 will resume it instead).
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("transfer: removing stale %s: %w", filepath.Base(path), err)
		}
	}
	// O_EXCL: fail if something appeared at path since the check above.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, fmt.Errorf("transfer: creating %s: %w", filepath.Base(path), err)
	}
	// Truncate sets the size without writing data (a sparse file on most
	// file systems). A full disk shows up later as a WriteAt error.
	if err := f.Truncate(int64(size)); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("transfer: allocating %s: %w", filepath.Base(path), err)
	}
	return f, nil
}

// uniqueName returns dir/name, or "name (1).ext", "name (2).ext", ... if it
// is taken. Existing files are never overwritten.
func uniqueName(dir, name string) (string, error) {
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" { // ".bashrc": treat the whole thing as the base
		base, ext = name, ""
	}
	for i := 0; i < 10000; i++ {
		cand := name
		if i > 0 {
			cand = fmt.Sprintf("%s (%d)%s", base, i, ext)
		}
		p := filepath.Join(dir, cand)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return p, nil
		}
	}
	return "", fmt.Errorf("transfer: no free name for %s", name)
}

func hashFile(f *os.File, size uint64) (string, error) {
	h := blake3.New()
	buf := make([]byte, 1<<20)
	if _, err := io.CopyBuffer(h, io.NewSectionReader(f, 0, int64(size)), buf); err != nil {
		return "", fmt.Errorf("transfer: hashing received file: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
