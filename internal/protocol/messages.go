// Package protocol defines Cipher's wire format: control messages sent as
// length-prefixed JSON on the control stream, and binary chunk frames sent on
// data streams. It is pure (no network, no disk) so it can be tested in
// isolation. Everything decoded here comes from an untrusted peer: this package
// enforces sizes and shape; higher layers check meaning (paths, ranges).
package protocol

// MsgType names a control message on the wire.
type MsgType string

// Control message types, as listed in SPEC.md "Protocol".
const (
	TypeHello      MsgType = "HELLO"
	TypePair       MsgType = "PAIR"
	TypePairOK     MsgType = "PAIR_OK"
	TypePairFail   MsgType = "PAIR_FAIL"
	TypeSASConfirm MsgType = "SAS_CONFIRM"
	TypeOffer      MsgType = "OFFER"
	TypeAccept     MsgType = "ACCEPT"
	TypeReject     MsgType = "REJECT"
	TypeFileDone   MsgType = "FILE_DONE"
	TypeVerified   MsgType = "VERIFIED"
	TypeCancel     MsgType = "CANCEL"
	TypeDone       MsgType = "DONE"
)

// Message is implemented by every control message. (A Go interface is
// satisfied implicitly: any type with a Type() MsgType method is a Message.)
type Message interface {
	Type() MsgType
}

// Hello identifies a peer and its protocol version. Sent by both sides.
type Hello struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Pair proves knowledge of the receiver's pairing code. Sender → receiver.
type Pair struct {
	Code string `json:"code"`
}

// PairOK tells the sender the pairing code was correct.
type PairOK struct{}

// PairFail tells the sender the code was wrong and how many tries remain.
type PairFail struct {
	AttemptsLeft int `json:"attemptsLeft"`
}

// SASConfirm reports whether the local user confirmed the emoji SAS matched.
type SASConfirm struct {
	OK bool `json:"ok"`
}

// FileEntry describes one file in an offer. Path is relative and uses "/" as
// the separator; it must be sanitised by the receiver before use. MTime (Unix
// nanoseconds) lets the receiver tell whether a partial file it holds is the
// same file, so it can resume.
type FileEntry struct {
	ID    uint32 `json:"id"`
	Path  string `json:"path"`
	Size  uint64 `json:"size"`
	MTime int64  `json:"mtime"`
}

// Offer lists what the sender wants to send. Sender → receiver.
type Offer struct {
	TransferID string      `json:"transferID"`
	ChunkSize  uint32      `json:"chunkSize"`
	Files      []FileEntry `json:"files"`
	Dirs       []string    `json:"dirs,omitempty"` // folders to create, so empty ones survive
}

// Accept accepts an offer. Resume maps fileID to a bitmap of chunks the
// receiver already holds ([]byte is encoded as base64 in JSON).
type Accept struct {
	TransferID string            `json:"transferID"`
	Resume     map[uint32][]byte `json:"resume,omitempty"`
}

// Reject declines an offer.
type Reject struct {
	TransferID string `json:"transferID"`
	Reason     string `json:"reason,omitempty"`
}

// FileDone tells the receiver a file has been fully sent, with its expected
// BLAKE3 hash (hex).
type FileDone struct {
	FileID uint32 `json:"fileID"`
	BLAKE3 string `json:"blake3"`
}

// Verified reports the receiver's integrity check result for one file.
type Verified struct {
	FileID uint32 `json:"fileID"`
	OK     bool   `json:"ok"`
}

// Cancel stops the transfer. Either side.
type Cancel struct {
	Reason string `json:"reason,omitempty"`
}

// Done tells the receiver every file has been sent.
type Done struct{}

func (Hello) Type() MsgType      { return TypeHello }
func (Pair) Type() MsgType       { return TypePair }
func (PairOK) Type() MsgType     { return TypePairOK }
func (PairFail) Type() MsgType   { return TypePairFail }
func (SASConfirm) Type() MsgType { return TypeSASConfirm }
func (Offer) Type() MsgType      { return TypeOffer }
func (Accept) Type() MsgType     { return TypeAccept }
func (Reject) Type() MsgType     { return TypeReject }
func (FileDone) Type() MsgType   { return TypeFileDone }
func (Verified) Type() MsgType   { return TypeVerified }
func (Cancel) Type() MsgType     { return TypeCancel }
func (Done) Type() MsgType       { return TypeDone }

// decoders maps each known type to a function that strictly decodes its body.
var decoders = map[MsgType]func([]byte) (Message, error){
	TypeHello:      decodeAs[Hello],
	TypePair:       decodeAs[Pair],
	TypePairOK:     decodeAs[PairOK],
	TypePairFail:   decodeAs[PairFail],
	TypeSASConfirm: decodeAs[SASConfirm],
	TypeOffer:      decodeAs[Offer],
	TypeAccept:     decodeAs[Accept],
	TypeReject:     decodeAs[Reject],
	TypeFileDone:   decodeAs[FileDone],
	TypeVerified:   decodeAs[Verified],
	TypeCancel:     decodeAs[Cancel],
	TypeDone:       decodeAs[Done],
}

// bodyless types may omit "body" entirely.
var bodyless = map[MsgType]bool{TypePairOK: true, TypeDone: true}
