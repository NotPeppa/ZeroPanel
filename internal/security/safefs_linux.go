//go:build linux

package security

import "golang.org/x/sys/unix"

func readTrustedDirLink(dirFD int, name string) (string, error) {
	// Read the same symlink whose ownership we checked, even if it is renamed.
	fd, err := unix.Openat(dirFD, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", err
	}
	return readOwnedDirLink(fd, "", &st)
}
