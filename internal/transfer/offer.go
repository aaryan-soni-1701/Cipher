package transfer

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/aaryan-soni-1701/cipher/internal/protocol"
)

// Source is one file the sender will send: its offer entry and where it is
// on the local disk.
type Source struct {
	Entry     protocol.FileEntry
	LocalPath string
}

// BuildOffer walks paths (files or folders) and returns the files and folders
// to offer. Each path becomes a top-level item named after its last element.
// The paths themselves are followed if they are symlinks (the user chose
// them); inside folders, symlinks, special files and names the receiver
// would reject are skipped and listed rather than failing the whole send.
func BuildOffer(paths []string) ([]Source, []string, []Skipped, error) {
	if len(paths) == 0 {
		return nil, nil, nil, errors.New("transfer: nothing to send")
	}
	var (
		srcs    []Source
		dirs    []string
		skipped []Skipped
		tops    = map[string]bool{}
	)
	add := func(local, rel string, fi fs.FileInfo) error {
		if len(srcs) >= MaxFiles {
			return fmt.Errorf("transfer: more than %d files in one send (send fewer at a time)", MaxFiles)
		}
		srcs = append(srcs, Source{
			Entry: protocol.FileEntry{ID: uint32(len(srcs)), Path: rel,
				Size: uint64(fi.Size()), MTime: fi.ModTime().UnixNano()},
			LocalPath: local,
		})
		return nil
	}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, nil, nil, err
		}
		top := filepath.Base(abs)
		if err := CheckName(top); err != nil {
			return nil, nil, nil, fmt.Errorf("transfer: can't send %s: %w", p, err)
		}
		if tops[strings.ToLower(top)] {
			return nil, nil, nil, fmt.Errorf("transfer: two items are both named %q; rename one", top)
		}
		tops[strings.ToLower(top)] = true

		fi, err := os.Stat(abs)
		if err != nil {
			return nil, nil, nil, err
		}
		switch {
		case fi.Mode().IsRegular():
			if err := add(abs, top, fi); err != nil {
				return nil, nil, nil, err
			}
		case fi.IsDir():
			err := filepath.WalkDir(abs, func(local string, d fs.DirEntry, err error) error {
				relOS, _ := filepath.Rel(abs, local)
				rel := top
				if relOS != "." {
					rel = top + "/" + filepath.ToSlash(relOS)
				}
				if err != nil { // e.g. permission denied: skip that entry
					skipped = append(skipped, Skipped{rel, err.Error()})
					if d != nil && d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				if relOS != "." {
					if err := CheckName(d.Name()); err != nil {
						skipped = append(skipped, Skipped{rel, "name not allowed on every OS"})
						if d.IsDir() {
							return fs.SkipDir
						}
						return nil
					}
					if strings.Count(rel, "/")+1 > MaxDepth || len(rel) > MaxPathLen {
						skipped = append(skipped, Skipped{rel, "path too deep or too long"})
						if d.IsDir() {
							return fs.SkipDir
						}
						return nil
					}
				}
				switch t := d.Type(); {
				case t&fs.ModeSymlink != 0:
					skipped = append(skipped, Skipped{rel, "symbolic link"})
				case d.IsDir():
					dirs = append(dirs, rel)
				case t.IsRegular():
					info, err := d.Info()
					if err != nil {
						skipped = append(skipped, Skipped{rel, err.Error()})
						return nil
					}
					return add(local, rel, info)
				default:
					skipped = append(skipped, Skipped{rel, "not a regular file"})
				}
				return nil
			})
			if err != nil {
				return nil, nil, nil, err
			}
		default:
			return nil, nil, nil, fmt.Errorf("transfer: %s is not a file or folder", p)
		}
	}
	return srcs, dirs, skipped, nil
}

// checkRelPath checks one offered path: "/"-separated, every component a
// safe name, bounded depth and length. Rejects "..", ".", absolute paths,
// drive letters, backslashes and empty components.
func checkRelPath(p string) error {
	if p == "" || len(p) > MaxPathLen {
		return fmt.Errorf("%w: path empty or longer than %d bytes", ErrBadName, MaxPathLen)
	}
	parts := strings.Split(p, "/")
	if len(parts) > MaxDepth {
		return fmt.Errorf("%w: path deeper than %d", ErrBadName, MaxDepth)
	}
	for _, c := range parts {
		if err := CheckName(c); err != nil {
			return err
		}
	}
	return nil
}

// ValidateOffer checks everything a receiver must check about an offer
// before touching the disk: shape, limits, every path, and that no two
// entries would land on the same name (case-insensitively, as on macOS and
// Windows) or need to be both a file and a folder.
func ValidateOffer(o protocol.Offer) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrBadOffer}, a...)...)
	}
	if o.TransferID == "" || len(o.TransferID) > 64 {
		return bad("bad transfer ID")
	}
	if o.ChunkSize == 0 || o.ChunkSize > MaxChunkSize {
		return bad("chunk size %d not in 1..%d", o.ChunkSize, MaxChunkSize)
	}
	if len(o.Files)+len(o.Dirs) == 0 {
		return bad("nothing offered")
	}
	if len(o.Files) > MaxFiles || len(o.Dirs) > MaxFiles {
		return bad("more than %d entries", MaxFiles)
	}
	// Top-level names that differ only in case would share one staging
	// folder on macOS and Windows.
	tops := map[string]string{}
	sameTop := func(p string) error {
		top, _, _ := strings.Cut(p, "/")
		if prev, ok := tops[strings.ToLower(top)]; ok && prev != top {
			return bad("%q and %q differ only in case", prev, top)
		}
		tops[strings.ToLower(top)] = top
		return nil
	}
	dirs := map[string]bool{}
	for _, d := range o.Dirs {
		if err := checkRelPath(d); err != nil {
			return err
		}
		if err := sameTop(d); err != nil {
			return err
		}
		k := strings.ToLower(d)
		if dirs[k] {
			return bad("folder %q listed twice", d)
		}
		dirs[k] = true
	}
	for k := range dirs { // a listed folder's parents are folders too
		for i := strings.LastIndexByte(k, '/'); i > 0; i = strings.LastIndexByte(k[:i], '/') {
			dirs[k[:i]] = true
		}
	}
	files := map[string]bool{}
	ids := map[uint32]bool{}
	var chunks uint64
	for _, f := range o.Files {
		if err := checkRelPath(f.Path); err != nil {
			return err
		}
		if err := sameTop(f.Path); err != nil {
			return err
		}
		k := strings.ToLower(f.Path)
		if files[k] {
			return bad("file %q listed twice", f.Path)
		}
		files[k] = true
		if ids[f.ID] {
			return bad("file ID %d used twice", f.ID)
		}
		ids[f.ID] = true
		if f.Size > math.MaxInt64 {
			return bad("file too large")
		}
		chunks += NumChunks(f.Size, o.ChunkSize)
		if chunks > MaxChunks {
			return bad("more than %d chunks", MaxChunks)
		}
		for i := strings.LastIndexByte(k, '/'); i > 0; i = strings.LastIndexByte(k[:i], '/') {
			dirs[k[:i]] = true // parent folders exist implicitly
		}
	}
	for k := range files {
		if dirs[k] {
			return bad("%q would be both a file and a folder", k)
		}
	}
	return nil
}
