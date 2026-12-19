package transfer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/zeebo/blake3"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// Send offers the file at path over conn and streams it using o.Streams
// parallel data streams. It always closes conn before returning.
func Send(ctx context.Context, conn *quic.Conn, path string, o Options) (Result, error) {
	start := time.Now()
	o, err := o.withDefaults()
	if err != nil {
		conn.CloseWithError(codeError, "bad options")
		return Result{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		conn.CloseWithError(codeError, "transfer failed")
		return Result{}, err
	}
	defer f.Close() // defer runs when Send returns, whichever path it takes
	st, err := f.Stat()
	if err != nil {
		conn.CloseWithError(codeError, "transfer failed")
		return Result{}, err
	}
	if !st.Mode().IsRegular() {
		conn.CloseWithError(codeError, "transfer failed")
		return Result{}, fmt.Errorf("transfer: %s is not a regular file (folders arrive in stage 3)", path)
	}
	name := filepath.Base(path)
	if err := CheckName(name); err != nil {
		conn.CloseWithError(codeError, "unsafe file name")
		return Result{}, err
	}
	size := uint64(st.Size())
	res := Result{Name: name, Size: size}

	s := newSession(ctx, conn)
	defer s.stop()
	// A WaitGroup counts running goroutines; Wait blocks until all finish.
	// Deferred so we never return while a goroutine still touches f.
	var wg, workers sync.WaitGroup
	defer wg.Wait()
	defer workers.Wait()

	if s.ctl, err = conn.OpenStreamSync(s.ctx); err != nil {
		return res, s.fail(peerErr(err))
	}
	if _, err := s.exchangeHello(o.Name, false); err != nil {
		return res, s.fail(err)
	}

	transferID := rand.Text()
	const fileID = 0
	offer := protocol.Offer{TransferID: transferID, ChunkSize: o.ChunkSize,
		Files: []protocol.FileEntry{{ID: fileID, Path: name, Size: size}}}
	if err := s.send(offer); err != nil {
		return res, s.fail(peerErr(err))
	}
	reply, err := protocol.ReadMessage(s.ctl)
	if err != nil {
		return res, s.fail(peerErr(err))
	}
	switch r := reply.(type) {
	case protocol.Accept:
		if r.TransferID != transferID {
			return res, s.fail(fmt.Errorf("%w: ACCEPT for unknown transfer", ErrProtocol))
		}
	case protocol.Reject:
		return res, s.fail(fmt.Errorf("%w: %s", ErrRejected, r.Reason))
	case protocol.Cancel:
		return res, s.fail(fmt.Errorf("%w: %s", ErrCancelled, r.Reason))
	default:
		return res, s.fail(fmt.Errorf("%w: expected ACCEPT, got %s", ErrProtocol, reply.Type()))
	}
	ctlMsgs := s.readControl()

	// Hash the file in order, in parallel with the (out-of-order) sending.
	hashCh := make(chan string, 1)
	wg.Go(func() {
		h := blake3.New()
		buf := make([]byte, 1<<20)
		n, err := io.CopyBuffer(h, io.NewSectionReader(f, 0, int64(size)), buf)
		if err == nil && uint64(n) != size {
			err = fmt.Errorf("file is now %d bytes, was %d (did it change?)", n, size)
		}
		if err != nil {
			s.fail(fmt.Errorf("transfer: hashing %s: %w", name, err))
			return
		}
		hashCh <- hex.EncodeToString(h.Sum(nil))
	})

	// A channel is a typed, thread-safe queue. The producer feeds chunk
	// indices; each worker takes the next one, so fast streams do more work.
	n := NumChunks(size, o.ChunkSize)
	indices := make(chan uint64, o.Streams)
	wg.Go(func() {
		defer close(indices)
		for i := uint64(0); i < n; i++ {
			select {
			case indices <- i:
			case <-s.ctx.Done():
				return
			}
		}
	})

	var done atomic.Uint64
	streams := min(uint64(o.Streams), n)
	for range streams {
		workers.Go(func() {
			ds, err := conn.OpenStreamSync(s.ctx)
			if err != nil {
				s.fail(peerErr(err))
				return
			}
			buf := make([]byte, o.ChunkSize)
			for i := range indices {
				l, _ := ChunkLen(size, o.ChunkSize, i)
				if _, err := f.ReadAt(buf[:l], int64(i)*int64(o.ChunkSize)); err != nil {
					s.fail(fmt.Errorf("transfer: reading %s (did it change?): %w", name, err))
					return
				}
				if err := protocol.WriteChunk(ds, fileID, i, buf[:l]); err != nil {
					s.fail(peerErr(err))
					return
				}
				d := done.Add(uint64(l))
				if o.OnProgress != nil {
					o.OnProgress(d, size)
				}
			}
			ds.Close()
		})
	}

	var hash string
	select {
	case hash = <-hashCh:
	case <-s.ctx.Done():
		return res, s.err
	}
	res.Hash = hash
	// Every chunk must be written to its stream before we announce the hash.
	workers.Wait()
	if s.failed() {
		return res, s.err
	}
	if err := s.send(protocol.FileDone{FileID: fileID, BLAKE3: hash}); err != nil {
		return res, s.fail(peerErr(err))
	}
	if err := s.send(protocol.Done{}); err != nil {
		return res, s.fail(peerErr(err))
	}

	for {
		select {
		case <-s.ctx.Done():
			return res, s.err
		case m, ok := <-ctlMsgs:
			if !ok {
				return res, s.fail(fmt.Errorf("%w: control stream closed before VERIFIED", ErrProtocol))
			}
			switch m := m.(type) {
			case protocol.Verified:
				if m.FileID != fileID {
					return res, s.fail(fmt.Errorf("%w: VERIFIED for unknown file", ErrProtocol))
				}
				res.Verified = m.OK
				res.Elapsed = time.Since(start)
				var err error
				if !m.OK {
					err = ErrVerifyFailed
				}
				s.finish(err)
				conn.CloseWithError(codeDone, "done")
				return res, err
			case protocol.Cancel:
				return res, s.fail(fmt.Errorf("%w: %s", ErrCancelled, m.Reason))
			default:
				return res, s.fail(fmt.Errorf("%w: unexpected %s", ErrProtocol, m.Type()))
			}
		}
	}
}
