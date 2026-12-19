package protocol

import "errors"

// Sentinel errors. Callers test for them with errors.Is, which also matches
// when they are wrapped with extra context via fmt.Errorf("...: %w", err).
var (
	ErrTooLarge    = errors.New("protocol: message too large")
	ErrEmpty       = errors.New("protocol: empty message")
	ErrMalformed   = errors.New("protocol: malformed message")
	ErrUnknownType = errors.New("protocol: unknown message type")
	ErrBufferSmall = errors.New("protocol: buffer smaller than max chunk size")
)
