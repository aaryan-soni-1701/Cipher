package transfer

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/zeebo/blake3"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// Receive handles one incoming transfer on conn and saves it into dir.
// In stage 3 every valid offer is accepted automatically. It always closes
// conn before returning.
//
// Each top-level item (a file or a folder) is staged as "<name>.part" with
// its resume state in "<name>.cipher-resume", and appears under its real
// name, in one rename, only once every file in it is verified. If the
// transfer stops early, both stay so the next attempt can resume.
//
// All disk access goes through os.Root, which confines it to dir: offered
// paths and symlinks can't reach anything outside.
func Receive(ctx context.Context, conn *quic.Conn, dir string, o Options) (Result, error) {
	start := time.Now()
	o, err := o.withDefaults()
	if err == nil && o.Handshake == nil {
		err = errors.New("transfer: Receive needs a pairing Handshake")
	}
	if err != nil {
		conn.CloseWithError(codeError, "bad options")
		return Result{}, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		conn.CloseWithError(codeError, "transfer failed")
		return Result{}, fmt.Errorf("transfer: download folder: %w", err)
	}
	defer root.Close()

	s := newSession(ctx, conn)
	defer s.stop()
	r := &receiver{s: s, o: o, root: root, dir: dir, stopFlush: make(chan struct{})}
	res, err := r.run()
	res.Elapsed = time.Since(start)

	// Shut down: closing the connection unblocks every goroutine; wait for
	// them, then close files and save what we have for next time.
	conn.CloseWithError(codeDone, "done")
	r.closeFlusher()
	r.wg.Wait()
	r.closeFiles()
	if !r.finalized {
		r.saveAll()
	}
	return res, err
}

type receiver struct {
	s     *session
	o     Options
	root  *os.Root
	dir   string
	chunk uint32

	items []*ritem
	files []*rfile // in offer order
	byID  map[uint32]*rfile

	wg        sync.WaitGroup
	flushWG   sync.WaitGroup
	stopFlush chan struct{}
	flushOnce sync.Once
	ready     chan *rfile            // complete files waiting for verification
	last      chan protocol.Verified // the final VERIFIED, handed to run()

	mu            sync.Mutex // guards everything below and the rfile fields
	dirty         int        // chunks written since the last sidecar save
	bytes, total  uint64
	resolved      int
	received      uint64 // chunks received this session
	receivedBytes uint64
	chunksSkipped uint64 // chunks already on disk from an earlier attempt
	finalized     bool
}

// ritem is one top-level entry of the offer: a file or a folder.
type ritem struct {
	name     string // as offered
	isDir    bool
	stage    string   // "<name>.part"
	side     string   // "<name>.cipher-resume"
	fsys     *os.Root // where its files live: the download folder, or the staged folder
	files    []*rfile
	dirs     []string // folders inside the item (relative), so empty ones exist
	prepared bool
	final    string // set when moved into place
}

// rfile is the receiver's state for one offered file.
type rfile struct {
	idx      int // position in the offer (OnFile's index)
	e        protocol.FileEntry
	item     *ritem
	rpath    string // path inside item.fsys, OS separators
	n        uint64
	seen     bitmap // claimed by a stream (stops duplicates)
	done     bitmap // written to disk
	written  uint64
	want     string // expected hash from FILE_DONE
	hash     string // hash verified (this attempt or an earlier one)
	queued   bool
	resolved bool
	ok       bool

	hmu sync.Mutex // guards f
	f   *os.File   // open while chunks are arriving
}

// openStaged opens a staged file. Tests swap it to simulate disk errors.
var openStaged = func(fsys *os.Root, name string, flag int) (*os.File, error) {
	return fsys.OpenFile(name, flag, 0o644)
}

func (r *receiver) run() (Result, error) {
	s := r.s
	var res Result
	var err error
	// Until the offer arrives, every step from the sender has a time limit:
	// we take one connection at a time, so a silent one would block us.
	actx, cancel := context.WithTimeout(s.ctx, r.o.SetupTimeout)
	s.ctl, err = s.conn.AcceptStream(actx)
	cancel()
	if err != nil {
		if s.ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("%w: the other device took too long to answer", ErrConnLost)
		}
		return res, s.fail(peerErr(err))
	}
	setup := func() { _ = s.ctl.SetReadDeadline(time.Now().Add(r.o.SetupTimeout)) }
	setup()
	peer, err := s.exchangeHello(r.o.Name, r.o.Port, true)
	if err != nil {
		return res, s.fail(err)
	}
	// Pairing: nothing below runs for a sender that isn't authorised.
	setup()
	if err := r.o.Handshake(s.ctx, &Control{Conn: s.conn, Peer: peer, s: s}); err != nil {
		return res, s.fail(err)
	}
	setup() // the offer (or DONE) follows pairing at once
	m, err := protocol.ReadMessage(s.ctl)
	if err != nil {
		return res, s.fail(peerErr(err))
	}
	_ = s.ctl.SetReadDeadline(time.Time{}) // from here on, idle and silence checks apply
	if _, ok := m.(protocol.Done); ok {    // pairing only: nothing offered
		res.PairOnly = true
		s.finish(nil)
		s.linger() // closes our side of the stream; the sender then closes
		return res, nil
	}
	offer, ok := m.(protocol.Offer)
	if !ok {
		return res, s.fail(fmt.Errorf("%w: expected OFFER, got %s", ErrProtocol, m.Type()))
	}
	if err := ValidateOffer(offer); err != nil {
		return res, s.fail(err)
	}
	r.plan(offer)
	res.Size = r.total

	// Before asking the user: will it fit? Count only what is still missing
	// (resume), plus a small margin for file-system overhead.
	info := OfferInfo{Peer: peer.Name, Files: len(r.files), Size: r.total, Needed: r.total - r.resumable()}
	for _, it := range r.items {
		info.Items = append(info.Items, it.name)
	}
	if free, err := freeSpace(r.dir); err == nil && info.Needed+info.Needed/100+(1<<20) > free {
		_ = s.send(protocol.Reject{TransferID: offer.TransferID, Reason: "not enough space"})
		return res, s.fail(fmt.Errorf("%w: need %d bytes, %d free", ErrNoSpace, info.Needed, free))
	}
	if r.o.Decide != nil {
		if err := r.o.Decide(s.ctx, info); err != nil {
			_ = s.send(protocol.Reject{TransferID: offer.TransferID, Reason: "declined"})
			if !errors.Is(err, ErrDeclined) {
				err = fmt.Errorf("%w: %v", ErrDeclined, err)
			}
			return res, s.fail(err)
		}
	}

	// Accepted: only now do we touch the disk.
	for _, it := range r.items {
		if err := r.prepare(it); err != nil {
			return res, s.fail(err)
		}
	}
	// Every .part gets its sidecar at once: a .part without one is never
	// ours, so prepare can refuse to touch it.
	r.saveAll()
	if err := r.sendAccept(offer.TransferID); err != nil {
		return res, s.fail(peerErr(err))
	}
	if r.o.OnProgress != nil {
		r.o.OnProgress(r.bytes, r.total)
	}
	if r.o.OnFiles != nil {
		list := make([]FileResult, len(r.files))
		for i, f := range r.files {
			list[i] = FileResult{Path: f.e.Path, Size: f.e.Size}
		}
		r.o.OnFiles(list)
	}
	if r.o.OnFile != nil {
		r.mu.Lock()
		for _, f := range r.files {
			if f.written > 0 {
				r.o.OnFile(f.idx, r.fileDone(f), FileActive)
			}
		}
		r.mu.Unlock()
	}

	r.ready = make(chan *rfile, len(r.files))
	r.last = make(chan protocol.Verified, 1)
	r.wg.Go(r.acceptStreams)
	r.wg.Go(r.verifier)
	r.flushWG.Go(r.flusher)
	ctlMsgs := s.readControl()

	var final protocol.Verified
	gotFinal := len(r.files) == 0 // an offer of empty folders only
	for !gotFinal {
		select {
		case <-s.ctx.Done():
			return r.result(), s.err
		case final = <-r.last:
			gotFinal = true
		case m, ok := <-ctlMsgs:
			if !ok {
				ctlMsgs = nil // closed; if this was an error, s.ctx is done too
				if !r.allAnnounced() {
					return r.result(), s.fail(fmt.Errorf("%w: control stream closed before every FILE_DONE", ErrProtocol))
				}
				continue
			}
			if err := r.onControl(m); err != nil {
				return r.result(), s.fail(err)
			}
		}
	}

	// Every file is resolved: move complete items into place.
	r.closeFlusher()
	finalErr := r.finalize()
	res = r.result()
	// Mark the session finished first: once the sender has every VERIFIED it
	// closes the connection, and the stream handlers' resulting errors must
	// not turn a finished transfer into a failure.
	s.finish(finalErr)
	if len(r.files) > 0 {
		_ = s.send(final)
	}
	s.linger()
	return res, finalErr
}

// plan groups the offer into top-level items and builds per-file state.
func (r *receiver) plan(o protocol.Offer) {
	r.chunk = o.ChunkSize
	r.byID = make(map[uint32]*rfile, len(o.Files))
	byName := map[string]*ritem{}
	item := func(p string) (*ritem, string) {
		top, rest, _ := strings.Cut(p, "/")
		it := byName[top]
		if it == nil {
			it = &ritem{name: top}
			byName[top] = it
			r.items = append(r.items, it)
		}
		return it, rest
	}
	for _, d := range o.Dirs {
		it, rest := item(d)
		it.isDir = true
		if rest != "" {
			it.dirs = append(it.dirs, rest)
		}
	}
	for _, e := range o.Files {
		it, rest := item(e.Path)
		if rest != "" {
			it.isDir = true
		}
		f := &rfile{idx: len(r.files), e: e, item: it, rpath: filepath.FromSlash(rest), n: NumChunks(e.Size, o.ChunkSize)}
		it.files = append(it.files, f)
		r.files = append(r.files, f)
		r.byID[e.ID] = f
		r.total += e.Size
	}
}

// prepare sets up one item's staging area, reusing an earlier attempt's data
// if its sidecar matches this offer exactly, and discarding it otherwise.
// existing is what an earlier attempt left on disk for one item.
type existing struct {
	sc       *sidecar
	scExists bool        // a sidecar file is there (maybe unreadable)
	fi       fs.FileInfo // what is at the staging name, if anything
	matched  bool        // the sidecar describes exactly this offer: resume
	entries  []protocol.FileEntry
}

// look inspects an item's staging area without changing anything.
func (r *receiver) look(it *ritem) existing {
	it.stage, it.side = it.name+".part", it.name+".cipher-resume"
	var e existing
	e.entries = make([]protocol.FileEntry, len(it.files))
	for i, f := range it.files {
		e.entries[i] = f.e
		e.entries[i].Path = filepath.ToSlash(f.rpath)
		if !it.isDir {
			e.entries[i].Path = it.name
		}
	}
	e.sc, e.scExists = loadSidecar(r.root, it.side)
	fi, err := r.root.Lstat(it.stage)
	if err == nil {
		e.fi = fi
	}
	kindOK := e.fi != nil && ((it.isDir && fi.IsDir()) || (!it.isDir && fi.Mode().IsRegular()))
	e.matched = e.sc != nil && kindOK && e.sc.matches(e.entries, r.chunk)
	return e
}

// resumable counts the bytes earlier attempts already hold, read-only.
func (r *receiver) resumable() uint64 {
	var total uint64
	for _, it := range r.items {
		e := r.look(it)
		if !e.matched {
			continue
		}
		for _, sf := range e.sc.Files {
			bm := bitmap(sf.Done)
			for i := uint64(0); i < NumChunks(sf.Size, r.chunk); i++ {
				if bm.has(i) {
					l, _ := ChunkLen(sf.Size, r.chunk, i)
					total += uint64(l)
				}
			}
		}
	}
	return total
}

func (r *receiver) prepare(it *ritem) error {
	e := r.look(it)
	sc, scExists, fi, exists, matched, entries := e.sc, e.scExists, e.fi, e.fi != nil, e.matched, e.entries

	if !matched {
		if exists {
			var err error
			switch {
			case fi.Mode().IsRegular() && scExists: // our own old .part file
				err = r.root.Remove(it.stage)
			case fi.IsDir() && scExists: // our own staging folder (it has our sidecar)
				err = r.root.RemoveAll(it.stage)
			default: // a symlink, or a file or folder we didn't make: never touch it
				return fmt.Errorf("%w: %s exists and was not made by Cipher; move it away and retry",
					ErrBadName, it.stage)
			}
			if err != nil {
				return fmt.Errorf("transfer: removing stale %s: %w", it.stage, err)
			}
		}
		if scExists {
			r.root.Remove(it.side)
		}
		sc = nil
	}
	it.prepared = true

	if it.isDir {
		if !matched {
			if err := r.root.Mkdir(it.stage, 0o755); err != nil {
				return fmt.Errorf("transfer: creating %s: %w", it.stage, err)
			}
		}
		// A root of its own: symlinks inside the staging folder can't point
		// anywhere outside it, not even elsewhere in the download folder.
		sub, err := r.root.OpenRoot(it.stage)
		if err != nil {
			return fmt.Errorf("transfer: opening %s: %w", it.stage, err)
		}
		it.fsys = sub
		for _, d := range it.dirs {
			if err := sub.MkdirAll(filepath.FromSlash(d), 0o755); err != nil {
				return fmt.Errorf("transfer: creating folder %s: %w", d, err)
			}
		}
		for _, f := range it.files {
			if parent := path.Dir(filepath.ToSlash(f.rpath)); parent != "." {
				if err := sub.MkdirAll(filepath.FromSlash(parent), 0o755); err != nil {
					return fmt.Errorf("transfer: creating folder %s: %w", parent, err)
				}
			}
		}
	} else {
		it.fsys = r.root
		f := it.files[0]
		f.rpath = it.stage
		if !matched {
			// O_EXCL: create fresh, never follow something planted there.
			h, err := openStaged(r.root, it.stage, os.O_RDWR|os.O_CREATE|os.O_EXCL)
			if err == nil {
				// Truncate sets the size without writing data (a sparse file
				// on most file systems). A full disk shows up as a write error.
				err = h.Truncate(int64(f.e.Size))
				h.Close()
			}
			if err != nil {
				return fmt.Errorf("transfer: creating %s: %w", it.stage, err)
			}
		}
	}

	for i, f := range it.files {
		f.done = newBitmap(f.n)
		if sc != nil {
			if sf, ok := sc.find(entries[i].Path); ok {
				f.done = bitmap(sf.Done).clone()
				f.hash = sf.Hash
			}
		}
		f.seen = f.done.clone()
		f.written = f.done.count()
		r.chunksSkipped += f.written
		r.bytes += r.doneBytes(f)
	}
	return nil
}

func (r *receiver) doneBytes(f *rfile) uint64 {
	var b uint64
	for i := uint64(0); i < f.n; i++ {
		if f.done.has(i) {
			l, _ := ChunkLen(f.e.Size, r.chunk, i)
			b += uint64(l)
		}
	}
	return b
}

// sendAccept sends ACCEPT with the bitmaps of chunks we already hold. If
// they don't fit in one message, it starts every file from scratch instead.
func (r *receiver) sendAccept(transferID string) error {
	resume := map[uint32][]byte{}
	for _, f := range r.files {
		if f.written > 0 {
			resume[f.e.ID] = f.done.clone()
		}
	}
	err := r.s.send(protocol.Accept{TransferID: transferID, Resume: resume})
	if !errors.Is(err, protocol.ErrTooLarge) {
		return err
	}
	for _, f := range r.files {
		f.done, f.seen, f.written, f.hash = newBitmap(f.n), newBitmap(f.n), 0, ""
	}
	r.chunksSkipped, r.bytes = 0, 0
	return r.s.send(protocol.Accept{TransferID: transferID})
}

func (r *receiver) onControl(m protocol.Message) error {
	switch m := m.(type) {
	case protocol.FileDone:
		f, ok := r.byID[m.FileID]
		if !ok {
			return fmt.Errorf("%w: FILE_DONE for unknown file", ErrProtocol)
		}
		if b, err := hex.DecodeString(m.BLAKE3); err != nil || len(b) != 32 {
			return fmt.Errorf("%w: bad hash in FILE_DONE", ErrProtocol)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if f.want != "" {
			return fmt.Errorf("%w: duplicate FILE_DONE", ErrProtocol)
		}
		f.want = strings.ToLower(m.BLAKE3)
		r.maybeQueue(f)
	case protocol.Done:
		// The sender may finish before its last chunks arrive; fine.
	case protocol.Cancel:
		return fmt.Errorf("%w: %s", ErrCancelled, cleanPeerText(m.Reason))
	default:
		return fmt.Errorf("%w: unexpected %s", ErrProtocol, m.Type())
	}
	return nil
}

func (r *receiver) allAnnounced() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.files {
		if f.want == "" {
			return false
		}
	}
	return true
}

// maybeQueue hands f to the verifier once all its chunks are on disk and we
// know the expected hash. r.mu must be held.
func (r *receiver) maybeQueue(f *rfile) {
	if !f.queued && f.written == f.n && f.want != "" {
		f.queued = true
		r.ready <- f // buffered for every file, never blocks
	}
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
// their place in the staged file. Every header field is checked first.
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
		f, err := r.claim(h)
		if err != nil {
			r.s.fail(err)
			return
		}
		fh, err := f.handle()
		if err != nil {
			r.s.fail(fmt.Errorf("transfer: opening %s: %w", f.e.Path, err))
			return
		}
		if _, err := fh.WriteAt(data, int64(h.Index)*int64(r.chunk)); err != nil {
			r.s.fail(fmt.Errorf("transfer: writing to disk: %w", err))
			return
		}
		r.markWritten(f, h.Index, uint64(len(data)))
	}
}

// claim validates a chunk header and reserves its index, so a duplicate (even
// one arriving on another stream at the same moment) is rejected. A chunk we
// already had from an earlier attempt counts as a duplicate too.
func (r *receiver) claim(h protocol.ChunkHeader) (*rfile, error) {
	f, ok := r.byID[h.FileID]
	if !ok {
		return nil, fmt.Errorf("%w: unknown file ID %d", ErrBadChunk, h.FileID)
	}
	want, err := ChunkLen(f.e.Size, r.chunk, h.Index)
	if err != nil {
		return nil, err
	}
	if h.Length != want {
		return nil, fmt.Errorf("%w: chunk %d is %d bytes, expected %d", ErrBadChunk, h.Index, h.Length, want)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if f.seen.has(h.Index) {
		return nil, fmt.Errorf("%w: duplicate chunk %d of file %d", ErrBadChunk, h.Index, h.FileID)
	}
	f.seen.set(h.Index)
	r.received++
	return f, nil
}

// handle returns the open staged file, opening it on first use.
func (f *rfile) handle() (*os.File, error) {
	f.hmu.Lock()
	defer f.hmu.Unlock()
	if f.f != nil {
		return f.f, nil
	}
	h, err := openStaged(f.item.fsys, f.rpath, os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	if fi, err := h.Stat(); err != nil || uint64(fi.Size()) != f.e.Size {
		if err := h.Truncate(int64(f.e.Size)); err != nil {
			h.Close()
			return nil, err
		}
	}
	f.f = h
	return h, nil
}

func (f *rfile) closeHandle() {
	f.hmu.Lock()
	defer f.hmu.Unlock()
	if f.f != nil {
		f.f.Close()
		f.f = nil
	}
}

func (r *receiver) markWritten(f *rfile, idx, nbytes uint64) {
	r.mu.Lock()
	f.done.set(idx)
	f.written++
	r.dirty++
	r.bytes += nbytes
	r.receivedBytes += nbytes
	complete, b, total, fdone := f.written == f.n, r.bytes, r.total, r.fileDone(f)
	r.mu.Unlock()
	if r.o.OnProgress != nil {
		r.o.OnProgress(b, total)
	}
	if r.o.OnFile != nil {
		r.o.OnFile(f.idx, fdone, FileActive)
	}
	if complete {
		f.closeHandle() // all chunks written, so no other stream is using it
		r.mu.Lock()
		r.maybeQueue(f)
		r.mu.Unlock()
	}
}

// verifier checks each complete file against its expected hash and reports
// VERIFIED. A failed file's chunks are forgotten, so a later attempt re-sends
// it. The last result goes to run(), which finishes the transfer.
func (r *receiver) verifier() {
	for {
		var f *rfile
		select {
		case <-r.s.ctx.Done():
			return
		case f = <-r.ready:
		}
		ok, err := r.verify(f)
		if err != nil {
			r.s.fail(err)
			return
		}
		r.mu.Lock()
		f.resolved, f.ok = true, ok
		if !ok {
			f.done, f.seen, f.written, f.hash = newBitmap(f.n), newBitmap(f.n), 0, ""
		}
		r.resolved++
		r.dirty++
		last := r.resolved == len(r.files)
		r.mu.Unlock()
		if r.o.OnFile != nil {
			if ok {
				r.o.OnFile(f.idx, f.e.Size, FileVerified)
			} else {
				r.o.OnFile(f.idx, 0, FileFailed)
			}
		}

		v := protocol.Verified{FileID: f.e.ID, OK: ok}
		if last {
			r.last <- v
			return
		}
		if err := r.s.send(v); err != nil {
			r.s.fail(peerErr(err))
			return
		}
	}
}

// fileDone is how many of f's bytes are on disk. Callers hold r.mu.
func (r *receiver) fileDone(f *rfile) uint64 {
	d := f.written * uint64(r.chunk)
	if d > f.e.Size {
		d = f.e.Size
	}
	return d
}

func (r *receiver) verify(f *rfile) (bool, error) {
	if f.hash != "" { // verified in an earlier attempt; nothing was re-sent
		return f.hash == f.want, nil
	}
	if f.n == 0 { // empty file: no chunk ever created it
		h, err := openStaged(f.item.fsys, f.rpath, os.O_WRONLY|os.O_CREATE)
		if err != nil {
			return false, fmt.Errorf("transfer: creating %s: %w", f.e.Path, err)
		}
		h.Close()
	}
	h, err := f.item.fsys.Open(f.rpath)
	if err != nil {
		return false, fmt.Errorf("transfer: opening %s: %w", f.e.Path, err)
	}
	defer h.Close()
	hasher := blake3.New()
	buf := make([]byte, 1<<20)
	if _, err := io.CopyBuffer(hasher, ctxReader{r.s.ctx, io.NewSectionReader(h, 0, int64(f.e.Size))}, buf); err != nil {
		return false, fmt.Errorf("transfer: hashing %s: %w", f.e.Path, err)
	}
	got := hex.EncodeToString(hasher.Sum(nil))
	r.mu.Lock()
	if got == f.want {
		f.hash = got
	}
	r.mu.Unlock()
	return got == f.want, nil
}

// flusher saves resume state every flushEvery chunks (checked 4× a second),
// so a killed receiver loses at most that much work.
func (r *receiver) flusher() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-r.stopFlush:
			return
		case <-r.s.ctx.Done():
			return
		case <-t.C:
			r.mu.Lock()
			due := r.dirty >= flushEvery
			r.mu.Unlock()
			if due {
				r.saveAll()
			}
		}
	}
}

func (r *receiver) closeFlusher() {
	r.flushOnce.Do(func() { close(r.stopFlush) })
	r.flushWG.Wait()
}

// saveAll writes the sidecar of every prepared item not yet moved into place.
func (r *receiver) saveAll() {
	type pending struct {
		name string
		sc   *sidecar
	}
	var todo []pending
	r.mu.Lock()
	for _, it := range r.items {
		if !it.prepared || it.final != "" {
			continue
		}
		sc := &sidecar{Version: sidecarVersion, ChunkSize: r.chunk}
		for _, f := range it.files {
			p := filepath.ToSlash(f.rpath)
			if !it.isDir {
				p = it.name
			}
			sc.Files = append(sc.Files, sideFile{Path: p, Size: f.e.Size, MTime: f.e.MTime,
				Done: f.done.clone(), Hash: f.hash})
		}
		todo = append(todo, pending{it.side, sc})
	}
	r.dirty = 0
	r.mu.Unlock()
	for _, p := range todo {
		_ = saveSidecar(r.root, p.name, p.sc) // best effort: a lost save only costs re-sending
	}
}

// finalize moves every fully verified item into place under a free name and
// deletes its sidecar. Items with a failed file keep their staging data and
// an updated sidecar, so the next attempt re-sends only the failed files.
func (r *receiver) finalize() error {
	var final error
	for _, it := range r.items {
		allOK := true
		for _, f := range it.files {
			allOK = allOK && f.ok
		}
		if !allOK {
			final = ErrVerifyFailed
			continue
		}
		if it.isDir && it.fsys != nil {
			it.fsys.Close() // Windows can't rename a folder that is open
		}
		dest, err := uniqueName(r.root, it.name)
		if err == nil {
			err = r.root.Rename(it.stage, dest)
		}
		if err != nil {
			final = fmt.Errorf("transfer: saving %s: %w", it.name, err)
			continue
		}
		r.root.Remove(it.side)
		r.mu.Lock()
		it.final = filepath.Join(r.dir, dest)
		r.mu.Unlock()
	}
	r.saveAll() // items that did not finish
	r.finalized = true
	return final
}

func (r *receiver) closeFiles() {
	for _, f := range r.files {
		f.closeHandle()
	}
	for _, it := range r.items {
		if it.isDir && it.fsys != nil {
			it.fsys.Close()
		}
	}
}

func (r *receiver) result() Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	res := Result{Size: r.total, ChunksSent: r.received, BytesSent: r.receivedBytes, ChunksSkipped: r.chunksSkipped}
	for _, f := range r.files {
		res.Files = append(res.Files, FileResult{Path: f.e.Path, Size: f.e.Size, Hash: f.hash, Verified: f.ok})
	}
	for _, it := range r.items {
		if it.final != "" {
			res.Items = append(res.Items, it.final)
		}
	}
	return res
}

// uniqueName returns name, or "name (1).ext", "name (2).ext", ... if that is
// taken in root. Existing files and folders are never overwritten.
func uniqueName(root *os.Root, name string) (string, error) {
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
		if _, err := root.Lstat(cand); errors.Is(err, os.ErrNotExist) {
			return cand, nil
		}
	}
	return "", fmt.Errorf("transfer: no free name for %s", name)
}
