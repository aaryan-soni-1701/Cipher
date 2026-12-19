package transfer

import "fmt"

// NumChunks returns how many chunks a file of size bytes splits into.
// chunk must be > 0.
func NumChunks(size uint64, chunk uint32) uint64 {
	if size == 0 {
		return 0
	}
	return (size-1)/uint64(chunk) + 1 // written this way so it can't overflow
}

// ChunkLen returns the exact payload length of chunk idx (the last chunk may
// be shorter), or ErrBadChunk if idx is out of range.
func ChunkLen(size uint64, chunk uint32, idx uint64) (uint32, error) {
	n := NumChunks(size, chunk)
	if idx >= n {
		return 0, fmt.Errorf("%w: index %d out of range (file has %d chunks)", ErrBadChunk, idx, n)
	}
	if idx == n-1 {
		return uint32(size - idx*uint64(chunk)), nil
	}
	return chunk, nil
}
