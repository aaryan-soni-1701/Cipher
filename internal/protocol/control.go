package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxControlSize is the largest control message body (after the 4-byte
// length prefix) we will send or accept.
const MaxControlSize = 1 << 20

// envelope is the JSON shape of every control message:
// {"type":"OFFER","body":{...}}.
type envelope struct {
	Type MsgType         `json:"type"`
	Body json.RawMessage `json:"body,omitempty"`
}

// WriteMessage writes m as [u32 big-endian length][JSON envelope]. The frame
// is written with a single Write so concurrent writers can't interleave
// partial frames (callers should still serialise writes to a stream).
func WriteMessage(w io.Writer, m Message) error {
	body, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("protocol: encoding %s: %w", m.Type(), err)
	}
	env, err := json.Marshal(envelope{Type: m.Type(), Body: body})
	if err != nil {
		return fmt.Errorf("protocol: encoding envelope: %w", err)
	}
	if len(env) > MaxControlSize {
		return fmt.Errorf("%w: %s is %d bytes (max %d)", ErrTooLarge, m.Type(), len(env), MaxControlSize)
	}
	frame := make([]byte, 4+len(env))
	binary.BigEndian.PutUint32(frame, uint32(len(env)))
	copy(frame[4:], env)
	_, err = w.Write(frame)
	return err
}

// ReadMessage reads one length-prefixed control message. It returns io.EOF
// only if the stream ended cleanly before a new frame started. The length is
// checked before any buffer is allocated, so a hostile peer cannot make us
// allocate more than MaxControlSize.
func ReadMessage(r io.Reader) (Message, error) {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		if err == io.EOF {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("protocol: reading length: %w", err)
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 {
		return nil, ErrEmpty
	}
	if n > MaxControlSize {
		return nil, fmt.Errorf("%w: %d bytes (max %d)", ErrTooLarge, n, MaxControlSize)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		if err == io.EOF { // zero bytes of a non-empty body is still truncation
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("protocol: reading body: %w", err)
	}
	return decodeMessage(buf)
}

func decodeMessage(buf []byte) (Message, error) {
	var env envelope
	if err := strictUnmarshal(buf, &env); err != nil {
		return nil, err
	}
	decode, ok := decoders[env.Type]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownType, env.Type)
	}
	if len(env.Body) == 0 || bytes.Equal(env.Body, []byte("null")) {
		if !bodyless[env.Type] {
			return nil, fmt.Errorf("%w: %s has no body", ErrMalformed, env.Type)
		}
		env.Body = []byte("{}")
	}
	return decode(env.Body)
}

// decodeAs strictly decodes body into a T. T is a type parameter (generics):
// one function serves every message struct.
func decodeAs[T Message](body []byte) (Message, error) {
	var v T
	if err := strictUnmarshal(body, &v); err != nil {
		return nil, err
	}
	return v, nil
}

// strictUnmarshal is json.Unmarshal that also rejects unknown fields and
// trailing data. All failures wrap ErrMalformed.
func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	return nil
}
