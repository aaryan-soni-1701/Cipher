//go:build linux || darwin

package transfer

import "golang.org/x/sys/unix"

// freeSpace reports the bytes available to this user in dir's file system.
// Tests swap it to simulate a full disk.
var freeSpace = func(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
