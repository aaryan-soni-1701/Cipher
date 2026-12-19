package protocol

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

// ChunkHeaderSize is the size of a chunk frame header:
// fileID u32 | chunkIndex u64 | length u32, all big-endian.
const ChunkHeaderSize = 16

// DefaultChunkSize is the default chunk payload size (1 MiB).
const DefaultChunkSize = 1 << 20

// ChunkHeader is the fixed header in front of every chunk payload.
//
// The protocol layer only checks Length. Whether FileID names a file in the
// offer and Index is inside that file is checked by the transfer layer,
// which knows the offer.
type ChunkHeader struct {
	FileID uint32
	Index  uint64
	Length uint32
}

func putChunkHeader(b []byte, h ChunkHeader) {
	binary.BigEndian.PutUint32(b[0:4], h.FileID)
	binary.BigEndian.PutUint64(b[4:12], h.Index)
	binary.BigEndian.PutUint32(b[12:16], h.Length)
}

// WriteChunk writes one chunk frame (header + data). The header and data are
// written separately to avoid copying a large payload.
func WriteChunk(w io.Writer, fileID uint32, index uint64, data []byte) error {
	if len(data) == 0 {
		return ErrEmpty
	}
	if uint64(len(data)) > math.MaxUint32 {
		return fmt.Errorf("%w: chunk of %d bytes", ErrTooLarge, len(data))
	}
	var hdr [ChunkHeaderSize]byte
	putChunkHeader(hdr[:], ChunkHeader{FileID: fileID, Index: index, Length: uint32(len(data))})
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// ReadChunkHeader reads a chunk header and checks 0 < Length <= maxChunk.
// It returns io.EOF only if the stream ended cleanly between frames.
func ReadChunkHeader(r io.Reader, maxChunk uint32) (ChunkHeader, error) {
	var b [ChunkHeaderSize]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		if err == io.EOF {
			return ChunkHeader{}, io.EOF
		}
		return ChunkHeader{}, fmt.Errorf("protocol: reading chunk header: %w", err)
	}
	h := ChunkHeader{
		FileID: binary.BigEndian.Uint32(b[0:4]),
		Index:  binary.BigEndian.Uint64(b[4:12]),
		Length: binary.BigEndian.Uint32(b[12:16]),
	}
	if h.Length == 0 {
		return ChunkHeader{}, fmt.Errorf("%w: zero-length chunk", ErrEmpty)
	}
	if h.Length > maxChunk {
		return ChunkHeader{}, fmt.Errorf("%w: chunk of %d bytes (max %d)", ErrTooLarge, h.Length, maxChunk)
	}
	return h, nil
}

// ReadChunk reads a whole chunk frame into buf and returns the header and the
// payload (a slice of buf, valid until the next call that reuses buf). buf
// must hold at least maxChunk bytes, so one buffer can be reused per stream.
func ReadChunk(r io.Reader, maxChunk uint32, buf []byte) (ChunkHeader, []byte, error) {
	if uint64(len(buf)) < uint64(maxChunk) {
		return ChunkHeader{}, nil, ErrBufferSmall
	}
	h, err := ReadChunkHeader(r, maxChunk)
	if err != nil {
		return ChunkHeader{}, nil, err
	}
	data := buf[:h.Length]
	if _, err := io.ReadFull(r, data); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return ChunkHeader{}, nil, fmt.Errorf("protocol: reading chunk payload: %w", err)
	}
	return h, data, nil
}
