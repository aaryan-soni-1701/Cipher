package transfer

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

func mkfile(t *testing.T, path string, size int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBuildOfferFolder(t *testing.T) {
	root := t.TempDir()
	mkfile(t, filepath.Join(root, "photos", "a.jpg"), 10)
	mkfile(t, filepath.Join(root, "photos", "trip", "b.jpg"), 0)
	mkfile(t, filepath.Join(root, "photos", "trip", "deep", "c.txt"), 3)
	if err := os.MkdirAll(filepath.Join(root, "photos", "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	mkfile(t, filepath.Join(root, "notes.txt"), 5)

	srcs, dirs, skipped, err := BuildOffer([]string{filepath.Join(root, "photos"), filepath.Join(root, "notes.txt")})
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 {
		t.Fatalf("unexpected skips: %v", skipped)
	}
	var paths []string
	ids := map[uint32]bool{}
	for _, s := range srcs {
		paths = append(paths, s.Entry.Path)
		if ids[s.Entry.ID] {
			t.Fatalf("duplicate ID %d", s.Entry.ID)
		}
		ids[s.Entry.ID] = true
		fi, err := os.Stat(s.LocalPath)
		if err != nil || uint64(fi.Size()) != s.Entry.Size || fi.ModTime().UnixNano() != s.Entry.MTime {
			t.Fatalf("entry %+v does not match %s", s.Entry, s.LocalPath)
		}
	}
	sort.Strings(paths)
	want := []string{"notes.txt", "photos/a.jpg", "photos/trip/b.jpg", "photos/trip/deep/c.txt"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("files %v, want %v", paths, want)
	}
	sort.Strings(dirs)
	wantDirs := []string{"photos", "photos/empty", "photos/trip", "photos/trip/deep"}
	if strings.Join(dirs, ",") != strings.Join(wantDirs, ",") {
		t.Fatalf("dirs %v, want %v", dirs, wantDirs)
	}
	o := protocol.Offer{TransferID: "t", ChunkSize: DefaultChunkSize, Dirs: dirs}
	for _, s := range srcs {
		o.Files = append(o.Files, s.Entry)
	}
	if err := ValidateOffer(o); err != nil {
		t.Fatalf("own offer does not validate: %v", err)
	}
}

func TestBuildOfferSkipsSymlinksAndBadNames(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "d")
	mkfile(t, filepath.Join(dir, "ok.txt"), 1)
	outside := filepath.Join(root, "secret.txt")
	mkfile(t, outside, 1)
	if err := os.Symlink(outside, filepath.Join(dir, "link.txt")); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("cannot create symlink on CI:", err)
		}
		t.Skip("symlinks not available:", err)
	}
	wantSkips := 1
	if runtime.GOOS != "windows" { // these names can't even be created on Windows
		mkfile(t, filepath.Join(dir, "a:b.txt"), 1)
		mkfile(t, filepath.Join(dir, "CON.txt"), 1)
		wantSkips = 3
	}
	srcs, _, skipped, err := BuildOffer([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(srcs) != 1 || srcs[0].Entry.Path != "d/ok.txt" {
		t.Fatalf("files %+v, want only d/ok.txt", srcs)
	}
	if len(skipped) != wantSkips {
		t.Fatalf("skipped %v, want %d entries", skipped, wantSkips)
	}
}

func TestBuildOfferErrors(t *testing.T) {
	root := t.TempDir()
	mkfile(t, filepath.Join(root, "a", "x.txt"), 1)
	mkfile(t, filepath.Join(root, "b", "x.txt"), 1)
	cases := map[string][]string{
		"nothing":         {},
		"missing":         {filepath.Join(root, "nope")},
		"same name twice": {filepath.Join(root, "a", "x.txt"), filepath.Join(root, "b", "x.txt")},
		"same path twice": {filepath.Join(root, "a"), filepath.Join(root, "a")},
		"filesystem root": {string(filepath.Separator)},
	}
	for name, paths := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := BuildOffer(paths); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestValidateOffer(t *testing.T) {
	f := func(id uint32, p string, size uint64) protocol.FileEntry {
		return protocol.FileEntry{ID: id, Path: p, Size: size}
	}
	ok := protocol.Offer{TransferID: "t", ChunkSize: 1 << 20,
		Files: []protocol.FileEntry{f(0, "photos/a.jpg", 10), f(1, "photos/sub/b.jpg", 0), f(2, "x.txt", 1)},
		Dirs:  []string{"photos", "photos/empty"}}
	if err := ValidateOffer(ok); err != nil {
		t.Fatalf("valid offer rejected: %v", err)
	}
	onlyDir := protocol.Offer{TransferID: "t", ChunkSize: 1 << 20, Dirs: []string{"empty"}}
	if err := ValidateOffer(onlyDir); err != nil {
		t.Fatalf("offer of one empty folder rejected: %v", err)
	}

	deep := strings.Repeat("d/", MaxDepth) + "f"
	many := protocol.Offer{TransferID: "t", ChunkSize: 1 << 20}
	for i := 0; i <= MaxFiles; i++ {
		many.Files = append(many.Files, f(uint32(i), "f"+strconv.Itoa(i), 1))
	}
	bad := map[string]protocol.Offer{
		"empty":               {TransferID: "t", ChunkSize: 1 << 20},
		"no transfer id":      {ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a", 1)}},
		"chunk 0":             {TransferID: "t", Files: []protocol.FileEntry{f(0, "a", 1)}},
		"chunk too big":       {TransferID: "t", ChunkSize: MaxChunkSize + 1, Files: []protocol.FileEntry{f(0, "a", 1)}},
		"traversal":           {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a/../../etc/passwd", 1)}},
		"dot component":       {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a/./b", 1)}},
		"absolute":            {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "/etc/passwd", 1)}},
		"backslash":           {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, `a\..\b`, 1)}},
		"drive letter":        {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "C:/x", 1)}},
		"empty component":     {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a//b", 1)}},
		"trailing slash":      {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a/", 1)}},
		"bad dir":             {TransferID: "t", ChunkSize: 1 << 20, Dirs: []string{"../up"}},
		"too deep":            {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, deep, 1)}},
		"path too long":       {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, strings.Repeat(strings.Repeat("a", 200)+"/", 21)+"f", 1)}},
		"dup path":            {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a/b", 1), f(1, "a/b", 1)}},
		"dup path, case":      {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a/b.txt", 1), f(1, "A/B.TXT", 1)}},
		"dup id":              {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a", 1), f(0, "b", 1)}},
		"file is also dir":    {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a", 1), f(1, "a/b", 1)}},
		"file is listed dir":  {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "a", 1)}, Dirs: []string{"a"}},
		"dup dir":             {TransferID: "t", ChunkSize: 1 << 20, Dirs: []string{"a", "a"}},
		"tops differ in case": {TransferID: "t", ChunkSize: 1 << 20, Files: []protocol.FileEntry{f(0, "Photos/a", 1), f(1, "photos/b", 1)}},
		"too many chunks":     {TransferID: "t", ChunkSize: 1, Files: []protocol.FileEntry{f(0, "a", MaxChunks+1)}},
		"too many chunks sum": {TransferID: "t", ChunkSize: 1, Files: []protocol.FileEntry{f(0, "a", MaxChunks), f(1, "b", 1)}},
		"too many files":      many,
	}
	for name, o := range bad {
		t.Run(name, func(t *testing.T) {
			err := ValidateOffer(o)
			if !errors.Is(err, ErrBadOffer) && !errors.Is(err, ErrBadName) {
				t.Fatalf("got %v, want ErrBadOffer or ErrBadName", err)
			}
		})
	}
}
