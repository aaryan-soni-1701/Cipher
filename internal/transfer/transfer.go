// Package transfer sends and receives files over an established Cipher QUIC
// connection: chunking, parallel data streams, streaming to disk and BLAKE3
// integrity checks. Everything the peer sends is treated as untrusted.
package transfer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// Limits the receiver enforces on what a sender may ask for.
const (
	DefaultChunkSize = 1 << 20
	MaxChunkSize     = 4 << 20
	DefaultStreams   = 4
	// DefaultSetupTimeout: see Options.SetupTimeout.
	DefaultSetupTimeout = 20 * time.Second
	MaxStreams          = 16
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
	// ErrNotAuthorized: pairing failed (wrong code, numbers didn't match...).
	ErrNotAuthorized = errors.New("transfer: pairing failed")
	// ErrDeclined: the receiving user said no.
	ErrDeclined = errors.New("transfer: offer declined")
	// ErrNoSpace: the offer doesn't fit on the receiver's disk.
	ErrNoSpace = errors.New("transfer: not enough disk space")
	// ErrBusy: the receiver is in another transfer; try again when it finishes.
	ErrBusy = errors.New("transfer: the receiver is busy with another transfer")
)

// Options configures one transfer. The zero value means defaults.
type Options struct {
	ChunkSize uint32 // sender: chunk size to use (receiver ignores)
	Streams   int    // sender: number of parallel data streams
	Name      string // display name sent in HELLO
	Port      uint16 // our receiving port, sent in HELLO (0 = we don't receive)
	// OnProgress, if set, is called after each chunk with bytes done so far.
	// It is called from several goroutines at once, so it must be safe for
	// concurrent use.
	OnProgress func(done, total uint64)

	// Handshake runs on the control stream after HELLO and before the offer:
	// this is where pairing happens (see package pairing). Required on the
	// receiver, so nothing is ever accepted from an unauthenticated sender.
	Handshake func(ctx context.Context, c *Control) error

	// Decide, on the receiver, shows the offer to the user once it has been
	// validated and fits on disk. Return nil to accept; any error declines.
	// Nil accepts automatically.
	Decide func(ctx context.Context, o OfferInfo) error

	// OnFiles, if set, is called once, before any data moves, with the
	// transfer's files (path and size) in offer order. OnFile's index refers
	// to this list.
	OnFiles func(files []FileResult)
	// OnFile, if set, reports one file's progress: bytes done so far, then
	// FileVerified or FileFailed once known. Called from several goroutines
	// at once, like OnProgress.
	OnFile func(index int, done uint64, state FileState)
	// SetupTimeout limits how long the receiver waits for each step from
	// the sender before an offer: opening the connection's control stream,
	// HELLO, the pairing messages and the OFFER. A sender that goes quiet
	// would otherwise keep the receiver busy for good. 0 means
	// DefaultSetupTimeout.
	SetupTimeout time.Duration
}

// FileState is where one file of a transfer stands.
type FileState int

const (
	FileActive   FileState = iota // waiting or moving
	FileVerified                  // arrived and its BLAKE3 hash matched
	FileFailed                    // arrived but the hash didn't match
)

func (s FileState) String() string {
	switch s {
	case FileVerified:
		return "verified"
	case FileFailed:
		return "failed"
	}
	return "active"
}

// OfferInfo is what the receiving user sees before accepting.
type OfferInfo struct {
	Peer   string   // sender's display name (from HELLO)
	Items  []string // top-level files and folders
	Files  int
	Size   uint64 // total bytes offered
	Needed uint64 // bytes still to receive (less if resuming)
}

// Control gives a Handshake access to the control stream.
type Control struct {
	Conn *quic.Conn
	Peer protocol.Hello // the peer's HELLO
	s    *session
}

// Send writes one control message.
func (c *Control) Send(m protocol.Message) error { return peerErr(c.s.send(m)) }

// SetReadDeadline changes how long Recv waits. The receiver gives each step
// before an offer Options.SetupTimeout; a handshake that waits for a person
// (the number check) extends it, and clears it with the zero time.
func (c *Control) SetReadDeadline(t time.Time) error { return c.s.ctl.SetReadDeadline(t) }

// Recv reads one control message. A CANCEL from the peer becomes an error.
func (c *Control) Recv() (protocol.Message, error) {
	m, err := protocol.ReadMessage(c.s.ctl)
	if err != nil {
		return nil, peerErr(err)
	}
	if cm, ok := m.(protocol.Cancel); ok {
		return nil, fmt.Errorf("%w: %s", ErrCancelled, cleanPeerText(cm.Reason))
	}
	return m, nil
}

func (o Options) withDefaults() (Options, error) {
	if o.SetupTimeout <= 0 {
		o.SetupTimeout = DefaultSetupTimeout
	}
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
	PairOnly      bool // receiver: the sender only paired, offering nothing (see Pair)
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

// FreeSpace reports the bytes available to us on dir's file system.
func FreeSpace(dir string) (uint64, error) { return freeSpace(dir) }
