package transfer

import (
	"encoding/json"
	"math/bits"
	"os"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// bitmap has one bit per chunk: chunk i is byte i/8, bit i%8 (LSB first).
// The same layout is sent in ACCEPT and stored in the sidecar.
type bitmap []byte

func newBitmap(n uint64) bitmap    { return make(bitmap, (n+7)/8) }
func (b bitmap) has(i uint64) bool { return b[i/8]&(1<<(i%8)) != 0 }
func (b bitmap) set(i uint64)      { b[i/8] |= 1 << (i % 8) }
func (b bitmap) clone() bitmap     { return append(bitmap(nil), b...) }

func (b bitmap) count() uint64 {
	var n uint64
	for _, x := range b {
		n += uint64(bits.OnesCount8(x))
	}
	return n
}

// validBitmap reports whether b is a well-formed bitmap for n chunks: the
// right length, and no bits set past the end. Bitmaps come from the peer or
// from disk, so they are checked before use.
func validBitmap(b []byte, n uint64) bool {
	if uint64(len(b)) != (n+7)/8 {
		return false
	}
	if n%8 != 0 && b[len(b)-1]>>(n%8) != 0 {
		return false
	}
	return true
}

// sidecar is the on-disk resume state for one top-level item, stored as JSON
// in "<item>.cipher-resume" next to the staged data.
type sidecar struct {
	Version   int        `json:"version"`
	ChunkSize uint32     `json:"chunkSize"`
	Files     []sideFile `json:"files"`
}

type sideFile struct {
	Path  string `json:"path"`
	Size  uint64 `json:"size"`
	MTime int64  `json:"mtime"`
	Done  []byte `json:"done"`           // bitmap of chunks on disk
	Hash  string `json:"hash,omitempty"` // set once the file is verified
}

const sidecarVersion = 1

// matches reports whether the sidecar describes exactly these files (same
// paths, sizes and modification times, in any order) with this chunk size.
func (sc *sidecar) matches(files []protocol.FileEntry, chunk uint32) bool {
	if sc.ChunkSize != chunk || len(sc.Files) != len(files) {
		return false
	}
	have := make(map[string]sideFile, len(sc.Files))
	for _, f := range sc.Files {
		have[f.Path] = f
	}
	if len(have) != len(sc.Files) {
		return false
	}
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		h, ok := have[f.Path]
		if !ok || seen[f.Path] || h.Size != f.Size || h.MTime != f.MTime {
			return false
		}
		seen[f.Path] = true
	}
	return true
}

// find returns the sidecar entry for path.
func (sc *sidecar) find(path string) (sideFile, bool) {
	for _, f := range sc.Files {
		if f.Path == path {
			return f, true
		}
	}
	return sideFile{}, false
}

// loadSidecar reads name from root. exists reports whether a file was there,
// even if it was unreadable or invalid (sc is then nil). Everything read is
// checked, since the file could be corrupt or tampered with.
func loadSidecar(root *os.Root, name string) (sc *sidecar, exists bool) {
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, false
	}
	if !fi.Mode().IsRegular() || fi.Size() > 64<<20 {
		return nil, true
	}
	data, err := root.ReadFile(name)
	if err != nil {
		return nil, true
	}
	var s sidecar
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, true
	}
	if s.Version != sidecarVersion || s.ChunkSize == 0 || s.ChunkSize > MaxChunkSize {
		return nil, true
	}
	for _, f := range s.Files {
		if !validBitmap(f.Done, NumChunks(f.Size, s.ChunkSize)) {
			return nil, true
		}
	}
	return &s, true
}

// saveSidecar writes sc atomically: to a temp file, then renamed over the
// old one, so a crash never leaves a half-written sidecar.
func saveSidecar(root *os.Root, name string, sc *sidecar) error {
	data, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	tmp := name + ".tmp"
	if err := root.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		root.Remove(tmp)
		return err
	}
	return nil
}
