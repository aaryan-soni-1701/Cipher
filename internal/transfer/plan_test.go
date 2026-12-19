package transfer

import (
	"errors"
	"strings"
	"testing"
)

func TestNumChunks(t *testing.T) {
	cases := []struct {
		size  uint64
		chunk uint32
		want  uint64
	}{
		{0, 1024, 0},
		{1, 1024, 1},
		{1024, 1024, 1},
		{1025, 1024, 2},
		{3 << 20, 1 << 20, 3},
		{1<<64 - 1, 1 << 20, 1 << 44},
	}
	for _, c := range cases {
		if got := NumChunks(c.size, c.chunk); got != c.want {
			t.Errorf("NumChunks(%d, %d) = %d, want %d", c.size, c.chunk, got, c.want)
		}
	}
}

func TestChunkLen(t *testing.T) {
	cases := []struct {
		size  uint64
		chunk uint32
		idx   uint64
		want  uint32
		err   bool
	}{
		{1025, 1024, 0, 1024, false},
		{1025, 1024, 1, 1, false},
		{1025, 1024, 2, 0, true},
		{1024, 1024, 0, 1024, false},
		{1024, 1024, 1, 0, true},
		{0, 1024, 0, 0, true},
		{10, 1024, 0, 10, false},
		{10, 1024, 1<<64 - 1, 0, true},
	}
	for _, c := range cases {
		got, err := ChunkLen(c.size, c.chunk, c.idx)
		if c.err {
			if !errors.Is(err, ErrBadChunk) {
				t.Errorf("ChunkLen(%d,%d,%d): err %v, want ErrBadChunk", c.size, c.chunk, c.idx, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("ChunkLen(%d,%d,%d) = %d, %v; want %d", c.size, c.chunk, c.idx, got, err, c.want)
		}
	}
}

func TestCheckName(t *testing.T) {
	good := []string{"a.txt", "photo 1.jpg", "über.pdf", "日本.txt", ".hidden", "a..b", "x.part"}
	bad := []string{
		"", ".", "..", "../x", "a/b", `a\b`, "/etc/passwd", `C:\x`, "C:x", "a:b",
		"nul\x00", "tab\tname", "line\nname", "CON", "con.txt", "Lpt1.log", "COM9",
		"trailing.", "trailing ", strings.Repeat("a", 256), "\xff\xfe",
	}
	for _, n := range good {
		if err := CheckName(n); err != nil {
			t.Errorf("CheckName(%q) = %v, want ok", n, err)
		}
	}
	for _, n := range bad {
		if err := CheckName(n); !errors.Is(err, ErrBadName) {
			t.Errorf("CheckName(%q) = %v, want ErrBadName", n, err)
		}
	}
}
