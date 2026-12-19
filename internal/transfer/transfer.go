// Package transfer sends and receives files over an established Cipher QUIC
// connection: chunking, parallel data streams, streaming to disk and BLAKE3
// integrity checks. Everything the peer sends is treated as untrusted.
package transfer

import (
	"errors"
	"fmt"
	"time"
)

// Limits the receiver enforces on what a sender may ask for.
const (
	DefaultChunkSize = 1 << 20
	MaxChunkSize     = 4 << 20
	DefaultStreams   = 4
	MaxStreams       = 16
	// MaxChunks caps the total chunks in one offer, so resume bitmaps fit in
	// one ACCEPT message (512 KiB of bits; 4 TiB at 1 MiB chunks).
	MaxChunks = 1 << 22
	// MaxFiles, MaxDepth and MaxPathLen bound what one offer may describe.
	// An OFFER must fit in protocol.MaxControlSize (1 MiB), which allows
	// roughly 10,000 files.
	MaxFiles   = 10000
	MaxDepth   = 64
	MaxPathLen = 4096
	// flushEvery is how many newly written chunks trigger a sidecar save.
	flushEvery = 64
)

// Version is the protocol version sent in HELLO.
const Version = "1"

var (
	ErrBadOffer     = errors.New("transfer: invalid offer")
	ErrBadChunk     = errors.New("transfer: invalid chunk")
	ErrBadName      = errors.New("transfer: unsafe file name")
	ErrVerifyFailed = errors.New("transfer: integrity check failed")
	ErrRejected     = errors.New("transfer: offer rejected")
	ErrCancelled    = errors.New("transfer: cancelled by peer")
	ErrProtocol     = errors.New("transfer: protocol violation")
	ErrConnLost     = errors.New("transfer: connection lost")
)

// Options configures one transfer. The zero value means defaults.
type Options struct {
	ChunkSize uint32 // sender: chunk size to use (receiver ignores)
	Streams   int    // sender: number of parallel data streams
	Name      string // display name sent in HELLO
	// OnProgress, if set, is called after each chunk with bytes done so far.
	// It is called from several goroutines at once, so it must be safe for
	// concurrent use.
	OnProgress func(done, total uint64)
}

func (o Options) withDefaults() (Options, error) {
	if o.ChunkSize == 0 {
		o.ChunkSize = DefaultChunkSize
	}
	if o.ChunkSize > MaxChunkSize {
		return o, fmt.Errorf("transfer: chunk size %d over max %d", o.ChunkSize, MaxChunkSize)
	}
	if o.Streams == 0 {
		o.Streams = DefaultStreams
	}
	if o.Streams < 1 || o.Streams > MaxStreams {
		return o, fmt.Errorf("transfer: streams must be 1..%d", MaxStreams)
	}
	if o.Name == "" {
		o.Name = "cipher"
	}
	return o, nil
}

// FileResult is the outcome for one file.
type FileResult struct {
	Path     string // relative path as offered ("photos/a.jpg")
	Size     uint64
	Hash     string // BLAKE3, hex (sender: computed; receiver: of the data on disk)
	Verified bool
}

// Skipped is an entry the sender left out of the offer, with the reason.
type Skipped struct {
	Path   string
	Reason string
}

// Result describes a transfer, complete or not.
type Result struct {
	Files         []FileResult
	Items         []string  // receiver: final paths of fully received top-level items
	Skipped       []Skipped // sender: entries not offered (symlinks, unsafe names...)
	Size          uint64    // total bytes offered
	ChunksSent    uint64    // chunks that crossed the network this time
	BytesSent     uint64    // payload bytes that crossed the network this time
	ChunksSkipped uint64    // chunks the receiver already had (resume)
	Elapsed       time.Duration
}

// Verified reports whether every file was verified.
func (r Result) Verified() bool {
	for _, f := range r.Files {
		if !f.Verified {
			return false
		}
	}
	return len(r.Files) > 0
}
