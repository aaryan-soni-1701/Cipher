package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestChunkRoundTrip(t *testing.T) {
	cases := []struct {
		fileID uint32
		index  uint64
		size   int
	}{
		{0, 0, 1},
		{1, 42, 1000},
		{0xffffffff, 0xffffffffffffffff, DefaultChunkSize},
	}
	buf := make([]byte, DefaultChunkSize)
	for _, c := range cases {
		data := make([]byte, c.size)
		for i := range data {
			data[i] = byte(i * 7)
		}
		var w bytes.Buffer
		if err := WriteChunk(&w, c.fileID, c.index, data); err != nil {
			t.Fatalf("write: %v", err)
		}
		if w.Len() != ChunkHeaderSize+c.size {
			t.Fatalf("frame size %d, want %d", w.Len(), ChunkHeaderSize+c.size)
		}
		h, got, err := ReadChunk(&w, DefaultChunkSize, buf)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if h.FileID != c.fileID || h.Index != c.index || int(h.Length) != c.size {
			t.Fatalf("header mismatch: %+v", h)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("payload mismatch")
		}
	}
}

func TestChunkHeaderLayout(t *testing.T) {
	var w bytes.Buffer
	if err := WriteChunk(&w, 0x01020304, 0x05060708090a0b0c, []byte{0xaa, 0xbb}); err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0x01, 0x02, 0x03, 0x04,
		0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
		0x00, 0x00, 0x00, 0x02,
		0xaa, 0xbb,
	}
	if !bytes.Equal(w.Bytes(), want) {
		t.Fatalf("got % x\nwant % x", w.Bytes(), want)
	}
}

func header(fileID uint32, index uint64, length uint32) []byte {
	b := make([]byte, ChunkHeaderSize)
	binary.BigEndian.PutUint32(b[0:], fileID)
	binary.BigEndian.PutUint64(b[4:], index)
	binary.BigEndian.PutUint32(b[12:], length)
	return b
}

func TestReadChunkRejectsBadInput(t *testing.T) {
	const max = 1024
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"clean EOF", nil, io.EOF},
		{"truncated header", header(1, 2, 3)[:10], io.ErrUnexpectedEOF},
		{"zero length", header(1, 2, 0), ErrEmpty},
		{"length over max", header(1, 2, max+1), ErrTooLarge},
		{"length max uint32", header(1, 2, 0xffffffff), ErrTooLarge},
		{"short payload", append(header(1, 2, 10), 1, 2, 3), io.ErrUnexpectedEOF},
	}
	buf := make([]byte, max)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := ReadChunk(bytes.NewReader(c.in), max, buf)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestReadChunkBufferTooSmall(t *testing.T) {
	in := append(header(1, 0, 4), 1, 2, 3, 4)
	_, _, err := ReadChunk(bytes.NewReader(in), 1024, make([]byte, 10))
	if !errors.Is(err, ErrBufferSmall) {
		t.Fatalf("got %v, want ErrBufferSmall", err)
	}
}

func TestWriteChunkRejectsEmpty(t *testing.T) {
	var w bytes.Buffer
	if err := WriteChunk(&w, 1, 0, nil); !errors.Is(err, ErrEmpty) {
		t.Fatalf("got %v, want ErrEmpty", err)
	}
	if w.Len() != 0 {
		t.Fatal("wrote bytes for rejected chunk")
	}
}

func TestReadChunkHeaderOnlyReadsHeader(t *testing.T) {
	in := append(header(3, 9, 2), 0xaa, 0xbb)
	r := bytes.NewReader(in)
	h, err := ReadChunkHeader(r, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if h != (ChunkHeader{FileID: 3, Index: 9, Length: 2}) {
		t.Fatalf("got %+v", h)
	}
	if r.Len() != 2 {
		t.Fatalf("payload consumed: %d bytes left", r.Len())
	}
}
