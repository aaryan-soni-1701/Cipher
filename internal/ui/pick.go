package ui

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
)

// The page can't learn real file paths, so "Choose files" and "Choose
// folder" open the computer's own dialog from here, using tools every
// system has (no extra Go dependencies): osascript on macOS, PowerShell on
// Windows, zenity or kdialog on Linux. Arguments are fixed strings: nothing
// from the page or the peer is ever passed to these commands.

type picker struct {
	files, folder []string // argv for each kind of dialog
}

const (
	pickFilesTitle  = "Choose files to send"
	pickFolderTitle = "Choose a folder to send"
)

var macPicker = &picker{
	files: []string{"osascript",
		"-e", "activate",
		"-e", `set fs to choose file with prompt "` + pickFilesTitle + `" with multiple selections allowed`,
		"-e", `set out to ""`,
		"-e", "repeat with f in fs",
		"-e", "set out to out & POSIX path of f & linefeed",
		"-e", "end repeat",
		"-e", "return out"},
	folder: []string{"osascript",
		"-e", "activate",
		"-e", `return POSIX path of (choose folder with prompt "` + pickFolderTitle + `")`},
}

const psPrelude = `Add-Type -AssemblyName System.Windows.Forms; ` +
	`[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ` +
	`$o = New-Object System.Windows.Forms.Form -Property @{TopMost=$true}; `

var winPicker = &picker{
	files: []string{"powershell", "-NoProfile", "-NonInteractive", "-STA", "-Command", psPrelude +
		`$d = New-Object System.Windows.Forms.OpenFileDialog; $d.Multiselect = $true; $d.Title = '` + pickFilesTitle + `'; ` +
		`if ($d.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK) { $d.FileNames -join "` + "`n" + `" }`},
	folder: []string{"powershell", "-NoProfile", "-NonInteractive", "-STA", "-Command", psPrelude +
		`$d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = '` + pickFolderTitle + `'; ` +
		`if ($d.ShowDialog($o) -eq [System.Windows.Forms.DialogResult]::OK) { $d.SelectedPath }`},
}

var zenityPicker = &picker{
	files:  []string{"zenity", "--file-selection", "--multiple", "--separator=\n", "--title=" + pickFilesTitle},
	folder: []string{"zenity", "--file-selection", "--directory", "--title=" + pickFolderTitle},
}

var kdialogPicker = &picker{
	files:  []string{"kdialog", "--title", pickFilesTitle, "--getopenfilename", "--multiple", "--separate-output", homeDir()},
	folder: []string{"kdialog", "--title", pickFolderTitle, "--getexistingdirectory", homeDir()},
}

func homeDir() string {
	h, _ := os.UserHomeDir()
	return h
}

// pickerFor chooses the dialog tool for an OS, given a way to find programs.
func pickerFor(goos string, look func(string) (string, error)) *picker {
	has := func(p string) bool { _, err := look(p); return err == nil }
	switch goos {
	case "darwin":
		if has("osascript") {
			return macPicker
		}
	case "windows":
		if has("powershell") {
			return winPicker
		}
	default:
		if has("zenity") {
			return zenityPicker
		}
		if has("kdialog") {
			return kdialogPicker
		}
	}
	return nil
}

// findPicker is computed once: the page asks on every update.
var findPicker = sync.OnceValue(func() *picker { return pickerFor(runtime.GOOS, exec.LookPath) })

func pickerAvailable() bool { return findPicker() != nil }

var runPicker = func(ctx context.Context, argv []string) ([]byte, error) {
	return exec.CommandContext(ctx, argv[0], argv[1:]...).Output()
}

// pick shows the dialog and returns the chosen paths (none if cancelled).
func (p *picker) pick(ctx context.Context, folder bool) ([]string, error) {
	argv := p.files
	if folder {
		argv = p.folder
	}
	out, err := runPicker(ctx, argv)
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return nil, nil // the user cancelled
	}
	if err != nil {
		return nil, errors.New("the file dialog failed to open")
	}
	return parsePicked(out), nil
}

// parsePicked splits a dialog's output into paths: one per line.
func parsePicked(out []byte) []string {
	var paths []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) != "" {
			paths = append(paths, line)
		}
	}
	return paths
}
