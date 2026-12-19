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
	// MaxChunks caps the resume bitmap at 2 MiB (16 TiB at 1 MiB chunks).
	MaxChunks = 1 << 24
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

// Result describes a finished transfer.
type Result struct {
	Name     string // file name as offered
	Path     string // receiver: final path on disk
	Size     uint64
	Hash     string // BLAKE3, hex
	Verified bool
	Elapsed  time.Duration
}
