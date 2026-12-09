//go:build unix && !linux

package security

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func readTrustedDirLink(dirFD int, name string) (string, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", err
	}
	if toSafeStat(st).IsSymlink() && os.Geteuid() == 0 {
		var parent unix.Stat_t
		if err := unix.Fstat(dirFD, &parent); err != nil {
			return "", err
		}
		if parent.Uid != 0 || parent.Mode&0o022 != 0 {
			return "", errors.New("拒绝跟随位于非管理员可写目录中的符号链接")
		}
	}
	return readOwnedDirLink(dirFD, name, &st)
}
