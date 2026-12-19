//go:build windows

package transfer

import "golang.org/x/sys/windows"

// freeSpace reports the bytes available to this user on dir's volume.
// Tests swap it to simulate a full disk.
var freeSpace = func(dir string) (uint64, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return 0, err
	}
	return avail, nil
}
