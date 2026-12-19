package transfer

import (
	"os"
	"testing"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

func TestBitmap(t *testing.T) {
	b := newBitmap(10)
	if len(b) != 2 {
		t.Fatalf("len %d, want 2", len(b))
	}
	for _, i := range []uint64{0, 3, 9} {
		b.set(i)
	}
	for i := uint64(0); i < 10; i++ {
		want := i == 0 || i == 3 || i == 9
		if b.has(i) != want {
			t.Fatalf("bit %d = %v", i, b.has(i))
		}
	}
	if b.count() != 3 {
		t.Fatalf("count %d", b.count())
	}
	c := b.clone()
	c.set(5)
	if b.has(5) {
		t.Fatal("clone shares memory")
	}
	if len(newBitmap(0)) != 0 || len(newBitmap(8)) != 1 || len(newBitmap(9)) != 2 {
		t.Fatal("bad lengths")
	}
}

func TestValidBitmap(t *testing.T) {
	cases := []struct {
		b    []byte
		n    uint64
		want bool
	}{
		{[]byte{0xff, 0x03}, 10, true},
		{[]byte{0xff, 0x07}, 10, false}, // bit 10 set, beyond the file
		{[]byte{0xff}, 10, false},       // too short
		{[]byte{0, 0, 0}, 10, false},    // too long
		{[]byte{}, 0, true},
		{nil, 0, true},
	}
	for _, c := range cases {
		if got := validBitmap(c.b, c.n); got != c.want {
			t.Errorf("validBitmap(%x, %d) = %v", c.b, c.n, got)
		}
	}
}

func TestSidecarRoundTripAndMatch(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files := []protocol.FileEntry{{ID: 7, Path: "p/a", Size: 3 << 20, MTime: 42}, {ID: 8, Path: "p/b", Size: 0, MTime: 43}}
	sc := &sidecar{Version: sidecarVersion, ChunkSize: 1 << 20, Files: []sideFile{
		{Path: "p/a", Size: 3 << 20, MTime: 42, Done: []byte{0x05}},
		{Path: "p/b", Size: 0, MTime: 43, Hash: "abc"},
	}}
	if err := saveSidecar(root, "p.cipher-resume", sc); err != nil {
		t.Fatal(err)
	}
	got, exists := loadSidecar(root, "p.cipher-resume")
	if !exists || got == nil {
		t.Fatal("sidecar not loaded")
	}
	if !got.matches(files, 1<<20) {
		t.Fatal("matching offer not recognised")
	}
	// Order of files in the offer doesn't matter; IDs are per offer.
	swapped := []protocol.FileEntry{{ID: 1, Path: "p/b", Size: 0, MTime: 43}, {ID: 2, Path: "p/a", Size: 3 << 20, MTime: 42}}
	if !got.matches(swapped, 1<<20) {
		t.Fatal("reordered offer not recognised")
	}
	changes := map[string][]protocol.FileEntry{
		"size":     {{Path: "p/a", Size: 3<<20 + 1, MTime: 42}, files[1]},
		"mtime":    {{Path: "p/a", Size: 3 << 20, MTime: 41}, files[1]},
		"path":     {{Path: "p/c", Size: 3 << 20, MTime: 42}, files[1]},
		"fewer":    {files[0]},
		"more":     {files[0], files[1], {Path: "p/c", Size: 1}},
		"dup path": {files[0], files[0]},
	}
	for name, fs := range changes {
		if got.matches(fs, 1<<20) {
			t.Errorf("%s: changed offer matched", name)
		}
	}
	if got.matches(files, 1<<19) {
		t.Error("different chunk size matched")
	}
	// No temp file left behind.
	if _, err := root.Lstat("p.cipher-resume.tmp"); err == nil {
		t.Error("temp file left behind")
	}
}

func TestSidecarRejectsBadContent(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files := []protocol.FileEntry{{Path: "a", Size: 3 << 20}}
	bad := map[string]string{
		"not json":      "{{{",
		"wrong version": `{"version":99,"chunkSize":1048576,"files":[{"path":"a","size":3145728,"done":"Bw=="}]}`,
		"bitmap long":   `{"version":1,"chunkSize":1048576,"files":[{"path":"a","size":3145728,"done":"BwAA"}]}`,
		"bit past end":  `{"version":1,"chunkSize":1048576,"files":[{"path":"a","size":3145728,"done":"Dw=="}]}`,
		"chunk zero":    `{"version":1,"chunkSize":0,"files":[{"path":"a","size":3145728,"done":"Bw=="}]}`,
	}
	for name, content := range bad {
		if err := root.WriteFile("x.cipher-resume", []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		sc, exists := loadSidecar(root, "x.cipher-resume")
		if !exists {
			t.Errorf("%s: existence not reported", name)
		}
		if sc != nil && sc.matches(files, 1<<20) {
			t.Errorf("%s: bad sidecar accepted", name)
		}
	}
	if sc, exists := loadSidecar(root, "missing.cipher-resume"); sc != nil || exists {
		t.Error("missing sidecar reported as present")
	}
}
