package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/aaryan-soni-1701/cipher/internal/transfer"
)

// Files dropped on the page reach us as bytes, not paths (browsers never
// reveal paths). The page uploads each one into a private temporary folder,
// with its path relative to what was dropped, and we send from there; the
// copy is deleted after a successful send, when unstaged, and at exit.

var batchRE = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// uploadHeadroom is disk space we leave free when staging a copy.
const uploadHeadroom = 64 << 20

// checkUploadPath checks a dropped file's relative path ("a/b/c.txt") with
// the same rules the receiver applies to an offer.
func checkUploadPath(p string) error {
	if p == "" || len(p) > transfer.MaxPathLen {
		return errors.New("bad file name")
	}
	parts := strings.Split(p, "/")
	if len(parts) > transfer.MaxDepth {
		return errors.New("folder too deep")
	}
	for _, c := range parts {
		if err := transfer.CheckName(c); err != nil {
			return fmt.Errorf("can't add %q: unsafe name", p)
		}
	}
	return nil
}

func (a *App) uploadTarget(batch, rel string) (string, error) {
	if !batchRE.MatchString(batch) {
		return "", errors.New("bad upload batch")
	}
	if err := checkUploadPath(rel); err != nil {
		return "", err
	}
	return filepath.FromSlash(path.Join(batch, rel)), nil
}

// Upload stores one dropped file (size bytes from body) in batch at rel.
func (a *App) Upload(batch, rel string, body io.Reader, size int64) error {
	name, err := a.uploadTarget(batch, rel)
	if err != nil {
		return err
	}
	if size < 0 {
		return errors.New("upload without a length")
	}
	if free, err := transfer.FreeSpace(a.staging); err == nil && uint64(size)+uploadHeadroom > free {
		return errors.New("not enough disk space to prepare this file; choose it with the Choose button instead (no copy needed)")
	}
	// os.Root keeps every path inside the staging folder.
	root, err := os.OpenRoot(a.staging)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return fmt.Errorf("preparing %s: %w", rel, err)
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("can't add %s twice", rel)
	}
	n, err := io.CopyBuffer(f, io.LimitReader(body, size), make([]byte, 1<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != size {
		err = errors.New("upload ended early")
	}
	if err != nil {
		root.Remove(name)
		return fmt.Errorf("adding %s: %w", rel, err)
	}
	return nil
}

// UploadDir creates a (possibly empty) dropped folder.
func (a *App) UploadDir(batch, rel string) error {
	name, err := a.uploadTarget(batch, rel)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(a.staging)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.MkdirAll(name, 0o700)
}

// FinishUpload puts a completed drop on the card.
func (a *App) FinishUpload(batch string) error {
	if !batchRE.MatchString(batch) {
		return errors.New("bad upload batch")
	}
	dir := filepath.Join(a.staging, batch)
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return errors.New("nothing was dropped")
	}
	var paths []string
	for _, e := range entries {
		paths = append(paths, filepath.Join(dir, e.Name()))
	}
	return a.stage(paths, true)
}

var pickMu sync.Mutex

// Pick shows the computer's own file (or folder) dialog and stages what the
// user chooses. Choosing nothing is not an error.
func (a *App) Pick(ctx context.Context, folder bool) error {
	p := findPicker()
	if p == nil {
		return errors.New("no file dialog on this computer: drag files onto the window instead")
	}
	if !pickMu.TryLock() {
		return errors.New("a file dialog is already open")
	}
	defer pickMu.Unlock()
	paths, err := p.pick(ctx, folder)
	if err != nil {
		return err
	}
	for _, q := range paths {
		if !filepath.IsAbs(q) {
			return errors.New("the file dialog returned something unexpected")
		}
	}
	if len(paths) == 0 {
		return nil
	}
	return a.StagePaths(paths)
}
