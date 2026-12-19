package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func allMessages() []Message {
	return []Message{
		Hello{Name: "laptop-a", Version: "1"},
		Hello{Name: "laptop-b", Version: "1", Port: 52987},
		Pair{Method: PairCode, Code: "123456"},
		Pair{Method: PairSAS},
		SASCommit{Commit: make([]byte, 32)},
		SASNonce{Nonce: []byte{1, 2, 3}},
		PairOK{},
		PairFail{AttemptsLeft: 3},
		SASConfirm{OK: true},
		Offer{TransferID: "t1", ChunkSize: 1 << 20, Files: []FileEntry{
			{ID: 0, Path: "a.txt", Size: 10, MTime: 1700000000123456789},
			{ID: 1, Path: "dir/b.bin", Size: 1<<64 - 1, MTime: -1},
		}, Dirs: []string{"dir", "dir/empty"}},
		Accept{TransferID: "t1", Resume: map[uint32][]byte{1: {0xff, 0x01}}},
		Accept{TransferID: "t2"},
		Reject{TransferID: "t1", Reason: "no space"},
		FileDone{FileID: 7, BLAKE3: "abc123"},
		Verified{FileID: 7, OK: false},
		Cancel{Reason: "user"},
		Done{},
	}
}

func TestMessageRoundTrip(t *testing.T) {
	for _, m := range allMessages() {
		t.Run(string(m.Type()), func(t *testing.T) {
			var buf bytes.Buffer
			if err := WriteMessage(&buf, m); err != nil {
				t.Fatalf("write: %v", err)
			}
			got, err := ReadMessage(&buf)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if !reflect.DeepEqual(got, m) {
				t.Fatalf("round trip mismatch:\n got %#v\nwant %#v", got, m)
			}
			if buf.Len() != 0 {
				t.Fatalf("%d bytes left over", buf.Len())
			}
		})
	}
}

func TestReadSeveralMessagesInSequence(t *testing.T) {
	var buf bytes.Buffer
	msgs := allMessages()
	for _, m := range msgs {
		if err := WriteMessage(&buf, m); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range msgs {
		got, err := ReadMessage(&buf)
		if err != nil {
			t.Fatalf("msg %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("msg %d mismatch", i)
		}
	}
	if _, err := ReadMessage(&buf); err != io.EOF {
		t.Fatalf("after last message: got %v, want io.EOF", err)
	}
}

// frame builds a raw control frame with the given length prefix and body.
func frame(n uint32, body string) []byte {
	b := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(b, n)
	return append(b, body...)
}

func framed(body string) []byte { return frame(uint32(len(body)), body) }

func TestReadMessageRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"truncated length prefix", []byte{0, 0}, io.ErrUnexpectedEOF},
		{"truncated body", frame(100, `{"type":"DONE"}`), io.ErrUnexpectedEOF},
		{"zero length", frame(0, ""), ErrEmpty},
		{"length over max", frame(MaxControlSize+1, ""), ErrTooLarge},
		{"length max uint32", frame(0xffffffff, ""), ErrTooLarge},
		{"not json", framed(`hello`), ErrMalformed},
		{"json array", framed(`[1,2]`), ErrMalformed},
		{"unknown type", framed(`{"type":"EXPLODE","body":{}}`), ErrUnknownType},
		{"missing type", framed(`{"body":{}}`), ErrUnknownType},
		{"wrong field type", framed(`{"type":"PAIR_FAIL","body":{"attemptsLeft":"x"}}`), ErrMalformed},
		{"unknown field", framed(`{"type":"PAIR","body":{"code":"1","evil":1}}`), ErrMalformed},
		{"negative size", framed(`{"type":"OFFER","body":{"transferID":"t","files":[{"id":1,"path":"a","size":-5}]}}`), ErrMalformed},
		{"trailing garbage", framed(`{"type":"DONE"}xx`), ErrMalformed},
		{"missing body for HELLO", framed(`{"type":"HELLO"}`), ErrMalformed},
		{"port too big", framed(`{"type":"HELLO","body":{"name":"a","version":"1","port":65536}}`), ErrMalformed},
		{"negative port", framed(`{"type":"HELLO","body":{"name":"a","version":"1","port":-1}}`), ErrMalformed},
		{"null body for PAIR", framed(`{"type":"PAIR","body":null}`), ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ReadMessage(bytes.NewReader(c.in))
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestReadMessageEmptyBodyAllowedForBodylessTypes(t *testing.T) {
	for _, body := range []string{`{"type":"DONE"}`, `{"type":"PAIR_OK","body":{}}`} {
		m, err := ReadMessage(bytes.NewReader(framed(body)))
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if m == nil {
			t.Fatalf("%s: nil message", body)
		}
	}
}

// A hostile peer claims a huge length but sends nothing. ReadMessage must not
// allocate the claimed size; it must reject based on the prefix alone.
func TestReadMessageOversizeDoesNotAllocate(t *testing.T) {
	in := frame(0xffffffff, "")
	allocs := testing.AllocsPerRun(10, func() {
		_, _ = ReadMessage(bytes.NewReader(in))
	})
	if allocs > 10 {
		t.Fatalf("too many allocations for rejected frame: %v", allocs)
	}
}

func TestWriteMessageRejectsOversize(t *testing.T) {
	big := Reject{TransferID: "t", Reason: strings.Repeat("x", MaxControlSize)}
	var buf bytes.Buffer
	err := WriteMessage(&buf, big)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	if buf.Len() != 0 {
		t.Fatal("partial write on rejected message")
	}
}

// FuzzReadMessage feeds arbitrary bytes to the decoder. It must never panic,
// and anything it accepts must re-encode and decode to the same message.
// Seeds run on every `go test`; run `go test -fuzz=FuzzReadMessage` to explore.
func FuzzReadMessage(f *testing.F) {
	for _, m := range allMessages() {
		var buf bytes.Buffer
		_ = WriteMessage(&buf, m)
		f.Add(buf.Bytes())
	}
	f.Add(frame(0xffffffff, ""))
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := ReadMessage(bytes.NewReader(in))
		if err != nil {
			return
		}
		var buf bytes.Buffer
		if err := WriteMessage(&buf, m); err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		m2, err := ReadMessage(&buf)
		if err != nil || !reflect.DeepEqual(m, m2) {
			t.Fatalf("re-decode mismatch: %v", err)
		}
	})
}

func FuzzReadChunk(f *testing.F) {
	f.Add(append(header(1, 2, 3), 1, 2, 3))
	f.Add(header(0, 0, 0xffffffff))
	buf := make([]byte, 4096)
	f.Fuzz(func(t *testing.T, in []byte) {
		h, data, err := ReadChunk(bytes.NewReader(in), 4096, buf)
		if err == nil && (h.Length == 0 || int(h.Length) != len(data)) {
			t.Fatalf("accepted bad frame %+v len %d", h, len(data))
		}
	})
}
