//go:build !linux && !darwin && !windows

package transfer

import "errors"

// freeSpace is unknown on other systems; the check is skipped.
var freeSpace = func(string) (uint64, error) { return 0, errors.New("free space unknown") }
