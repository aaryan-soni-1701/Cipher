package transfer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/zeebo/blake3"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// job is one chunk to send.
type job struct {
	file  int // index into the sender's file list
	index uint64
}

// sfile is the sender's state for one offered file.
type sfile struct {
	idx       int // position in the offer (OnFile's index)
	src       Source
	done      atomic.Uint64 // bytes written to streams, plus resumed bytes
	n         uint64
	toSend    atomic.Int64  // chunks still to write to a stream
	sent      chan struct{} // closed when toSend reaches 0
	hash      string
	hashed    chan struct{} // closed when hash is set
	skipped   uint64        // chunks the receiver already had
	skipBytes uint64
}

// Send offers the files and folders at paths over conn and streams them
// using o.Streams parallel data streams, skipping chunks the receiver
// already has (resume). It always closes conn before returning.
func Send(ctx context.Context, conn *quic.Conn, paths []string, o Options) (Result, error) {
	start := time.Now()
	closeWith := func(reason string, err error) (Result, error) {
		conn.CloseWithError(codeError, reason)
		return Result{}, err
	}
	o, err := o.withDefaults()
	if err != nil {
		return closeWith("bad options", err)
	}
	srcs, dirs, skipped, err := BuildOffer(paths)
	if err != nil {
		return closeWith("transfer failed", err)
	}
	if len(srcs) == 0 && len(dirs) == 0 {
		return closeWith("transfer failed", fmt.Errorf("transfer: nothing sendable in %v", paths))
	}

	files := make([]*sfile, len(srcs))
	byID := make(map[uint32]*sfile, len(srcs))
	offer := protocol.Offer{TransferID: rand.Text(), ChunkSize: o.ChunkSize, Dirs: dirs}
	res := Result{Skipped: skipped}
	for i, s := range srcs {
		f := &sfile{idx: i, src: s, n: NumChunks(s.Entry.Size, o.ChunkSize),
			sent: make(chan struct{}), hashed: make(chan struct{})}
		files[i], byID[s.Entry.ID] = f, f
		offer.Files = append(offer.Files, s.Entry)
		res.Size += s.Entry.Size
		res.Files = append(res.Files, FileResult{Path: s.Entry.Path, Size: s.Entry.Size})
	}

	s := newSession(ctx, conn)
	defer s.stop()
	// A WaitGroup counts running goroutines; Wait blocks until all finish.
	// Deferred so we never return while a goroutine still reads a file.
	var wg, workers sync.WaitGroup
	defer wg.Wait()
	defer workers.Wait()

	if s.ctl, err = conn.OpenStreamSync(s.ctx); err != nil {
		return res, s.fail(peerErr(err))
	}
	peer, err := s.exchangeHello(o.Name, o.Port, false)
	if err != nil {
		return res, s.fail(err)
	}
	if o.Handshake != nil {
		if err := o.Handshake(s.ctx, &Control{Conn: conn, Peer: peer, s: s}); err != nil {
			return res, s.fail(err)
		}
	}
	if err := s.send(offer); err != nil {
		if errors.Is(err, protocol.ErrTooLarge) {
			err = fmt.Errorf("transfer: too many files or names too long for one transfer "+
				"(%d files); send fewer at a time: %w", len(srcs), err)
		}
		return res, s.fail(peerErr(err))
	}
	reply, err := protocol.ReadMessage(s.ctl)
	if err != nil {
		return res, s.fail(peerErr(err))
	}
	var accept protocol.Accept
	switch r := reply.(type) {
	case protocol.Accept:
		accept = r
	case protocol.Reject:
		return res, s.fail(fmt.Errorf("%w: %s", ErrRejected, cleanPeerText(r.Reason)))
	case protocol.Cancel:
		return res, s.fail(fmt.Errorf("%w: %s", ErrCancelled, cleanPeerText(r.Reason)))
	default:
		return res, s.fail(fmt.Errorf("%w: expected ACCEPT, got %s", ErrProtocol, reply.Type()))
	}
	if accept.TransferID != offer.TransferID {
		return res, s.fail(fmt.Errorf("%w: ACCEPT for unknown transfer", ErrProtocol))
	}

	// Apply the receiver's resume bitmaps (untrusted: check every one).
	have := make(map[*sfile]bitmap, len(accept.Resume))
	for id, raw := range accept.Resume {
		f, ok := byID[id]
		if !ok || !validBitmap(raw, f.n) {
			return res, s.fail(fmt.Errorf("%w: bad resume bitmap for file %d", ErrProtocol, id))
		}
		have[f] = bitmap(raw)
	}
	var doneBytes atomic.Uint64
	var toSend uint64
	for _, f := range files {
		if bm, ok := have[f]; ok {
			for i := uint64(0); i < f.n; i++ {
				if bm.has(i) {
					l, _ := ChunkLen(f.src.Entry.Size, o.ChunkSize, i)
					f.skipped++
					f.skipBytes += uint64(l)
				}
			}
		}
		f.toSend.Store(int64(f.n - f.skipped))
		if f.n == f.skipped {
			close(f.sent)
		}
		toSend += f.n - f.skipped
		res.ChunksSkipped += f.skipped
		doneBytes.Add(f.skipBytes)
	}
	if o.OnProgress != nil {
		o.OnProgress(doneBytes.Load(), res.Size)
	}
	if o.OnFiles != nil {
		o.OnFiles(append([]FileResult(nil), res.Files...))
	}
	for _, f := range files {
		f.done.Store(f.skipBytes)
		if o.OnFile != nil && f.skipBytes > 0 {
			o.OnFile(f.idx, f.skipBytes, FileActive)
		}
	}
	ctlMsgs := s.readControl()

	// Hash every file in order, in parallel with the (out-of-order) sending.
	// Resumed chunks still count: the hash covers the whole file.
	wg.Go(func() {
		buf := make([]byte, 1<<20)
		for _, f := range files {
			h, err := hashLocal(s.ctx, f.src, buf)
			if err != nil {
				s.fail(err)
				return
			}
			f.hash = h
			close(f.hashed)
		}
	})

	// One queue of chunks across all files. Workers take the next chunk, so
	// small files share streams and fast streams do more of the work.
	jobs := make(chan job, o.Streams)
	wg.Go(func() {
		defer close(jobs)
		for fi, f := range files {
			bm := have[f]
			for i := uint64(0); i < f.n; i++ {
				if bm != nil && bm.has(i) {
					continue
				}
				select {
				case jobs <- job{fi, i}:
				case <-s.ctx.Done():
					return
				}
			}
		}
	})

	var sentChunks, sentBytes atomic.Uint64
	for range min(uint64(o.Streams), toSend) {
		workers.Go(func() {
			ds, err := conn.OpenStreamSync(s.ctx)
			if err != nil {
				s.fail(peerErr(err))
				return
			}
			buf := make([]byte, o.ChunkSize)
			var cur *os.File // each worker keeps at most one file open
			curIdx := -1
			defer func() {
				if cur != nil {
					cur.Close()
				}
			}()
			for j := range jobs {
				f := files[j.file]
				if j.file != curIdx {
					if cur != nil {
						cur.Close()
					}
					if cur, err = os.Open(f.src.LocalPath); err != nil {
						cur = nil
						s.fail(fmt.Errorf("transfer: opening %s: %w", f.src.Entry.Path, err))
						return
					}
					curIdx = j.file
				}
				l, _ := ChunkLen(f.src.Entry.Size, o.ChunkSize, j.index)
				if _, err := cur.ReadAt(buf[:l], int64(j.index)*int64(o.ChunkSize)); err != nil {
					s.fail(fmt.Errorf("transfer: reading %s (did it change?): %w", f.src.Entry.Path, err))
					return
				}
				if err := protocol.WriteChunk(ds, f.src.Entry.ID, j.index, buf[:l]); err != nil {
					s.fail(peerErr(err))
					return
				}
				sentChunks.Add(1)
				sentBytes.Add(uint64(l))
				if f.toSend.Add(-1) == 0 {
					close(f.sent)
				}
				d := doneBytes.Add(uint64(l))
				if o.OnProgress != nil {
					o.OnProgress(d, res.Size)
				}
				if fd := f.done.Add(uint64(l)); o.OnFile != nil {
					o.OnFile(f.idx, fd, FileActive)
				}
			}
			ds.Close()
		})
	}

	// Announce each file's hash once it is hashed and all its chunks are
	// written to a stream, then DONE.
	wg.Go(func() {
		for _, f := range files {
			for _, ch := range []chan struct{}{f.hashed, f.sent} {
				select {
				case <-ch:
				case <-s.ctx.Done():
					return
				}
			}
			if err := s.send(protocol.FileDone{FileID: f.src.Entry.ID, BLAKE3: f.hash}); err != nil {
				s.fail(peerErr(err))
				return
			}
		}
		if err := s.send(protocol.Done{}); err != nil {
			s.fail(peerErr(err))
		}
	})

	// Collect one VERIFIED per file.
	results := make(map[uint32]bool, len(files))
	for len(results) < len(files) {
		select {
		case <-s.ctx.Done():
			res.ChunksSent, res.BytesSent = sentChunks.Load(), sentBytes.Load()
			return res, s.err
		case m, ok := <-ctlMsgs:
			if !ok {
				return res, s.fail(fmt.Errorf("%w: control stream closed before every VERIFIED", ErrProtocol))
			}
			switch m := m.(type) {
			case protocol.Verified:
				if _, known := byID[m.FileID]; !known {
					return res, s.fail(fmt.Errorf("%w: VERIFIED for unknown file", ErrProtocol))
				}
				if _, dup := results[m.FileID]; dup {
					return res, s.fail(fmt.Errorf("%w: duplicate VERIFIED", ErrProtocol))
				}
				results[m.FileID] = m.OK
				if o.OnFile != nil {
					f := byID[m.FileID]
					if m.OK {
						o.OnFile(f.idx, f.src.Entry.Size, FileVerified)
					} else {
						o.OnFile(f.idx, 0, FileFailed)
					}
				}
			case protocol.Cancel:
				return res, s.fail(fmt.Errorf("%w: %s", ErrCancelled, cleanPeerText(m.Reason)))
			default:
				return res, s.fail(fmt.Errorf("%w: unexpected %s", ErrProtocol, m.Type()))
			}
		}
	}

	var final error
	for i, f := range files {
		res.Files[i].Hash = f.hash
		res.Files[i].Verified = results[f.src.Entry.ID]
		if !res.Files[i].Verified {
			final = ErrVerifyFailed
		}
	}
	res.ChunksSent, res.BytesSent = sentChunks.Load(), sentBytes.Load()
	res.Elapsed = time.Since(start)
	s.finish(final)
	conn.CloseWithError(codeDone, "done")
	return res, final
}

// hashLocal hashes a source file in order and checks it still has the size
// that was offered.
func hashLocal(ctx context.Context, src Source, buf []byte) (string, error) {
	f, err := os.Open(src.LocalPath)
	if err != nil {
		return "", fmt.Errorf("transfer: opening %s: %w", src.Entry.Path, err)
	}
	defer f.Close()
	h := blake3.New()
	n, err := io.CopyBuffer(h, ctxReader{ctx, f}, buf)
	if err == nil && uint64(n) != src.Entry.Size {
		err = fmt.Errorf("now %d bytes, was %d (did it change?)", n, src.Entry.Size)
	}
	if err != nil {
		return "", fmt.Errorf("transfer: hashing %s: %w", src.Entry.Path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ctxReader stops a long read (hashing a big file) when ctx is cancelled.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
