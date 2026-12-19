package transfer

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// CheckName reports whether name is safe to use as a single file name inside
// the download folder, on every OS we ship for. It returns ErrBadName if not.
//
// Stage 2 accepts single file names only; stage 3/4 extend this to relative
// folder paths, checking each component with this function.
func CheckName(name string) error {
	bad := func(why string) error { return fmt.Errorf("%w: %q: %s", ErrBadName, name, why) }
	switch {
	case name == "" || name == "." || name == "..":
		return bad("empty or dot name")
	case len(name) > 255:
		return bad("longer than 255 bytes")
	case !utf8.ValidString(name):
		return bad("not valid UTF-8")
	case strings.ContainsAny(name, `/\:`):
		// separators on any OS, and ':' (drive letters, NTFS alternate streams)
		return bad("contains a path separator or colon")
	case strings.HasSuffix(name, ".") || strings.HasSuffix(name, " "):
		return bad("Windows strips a trailing dot or space")
	}
	if hasControl(name) {
		// also C1 codes and text-direction overrides ("invoice\u202efdp.exe")
		return bad("contains a control or text-direction character")
	}
	if isWindowsReserved(name) {
		return bad("reserved device name on Windows")
	}
	return nil
}

// isWindowsReserved matches CON, PRN, AUX, NUL, COM1-9 and LPT1-9, with or
// without an extension, in any case.
func isWindowsReserved(name string) bool {
	base := strings.ToUpper(name)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) &&
		base[3] >= '1' && base[3] <= '9' {
		return true
	}
	return false
}
