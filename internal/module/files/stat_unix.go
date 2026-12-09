//go:build unix

package files

import (
	"errors"
	"os"
	osuser "os/user"
	"strconv"
	"syscall"

	"github.com/NotPeppa/ZeroPanel/internal/security"
	"golang.org/x/sys/unix"
)

func fileOwnerIDs(info os.FileInfo) (uid, gid int, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func resolveOwnerNames(uid, gid int) (owner, group string) {
	owner = strconv.Itoa(uid)
	group = strconv.Itoa(gid)
	if u, err := osuser.LookupId(owner); err == nil && u != nil && u.Username != "" {
		owner = u.Username
	}
	if g, err := osuser.LookupGroupId(group); err == nil && g != nil && g.Name != "" {
		group = g.Name
	}
	return owner, group
}

func unixFileMode(mode uint32) os.FileMode {
	result := os.FileMode(mode & 0o777)
	switch mode & unix.S_IFMT {
	case unix.S_IFDIR:
		result |= os.ModeDir
	case unix.S_IFLNK:
		result |= os.ModeSymlink
	case unix.S_IFIFO:
		result |= os.ModeNamedPipe
	case unix.S_IFSOCK:
		result |= os.ModeSocket
	case unix.S_IFCHR:
		result |= os.ModeDevice | os.ModeCharDevice
	case unix.S_IFBLK:
		result |= os.ModeDevice
	}
	if mode&unix.S_ISUID != 0 {
		result |= os.ModeSetuid
	}
	if mode&unix.S_ISGID != 0 {
		result |= os.ModeSetgid
	}
	if mode&unix.S_ISVTX != 0 {
		result |= os.ModeSticky
	}
	return result
}

func openAt(dir *os.File, name string, flags int, perm uint32) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func createTempAt(dir *os.File, prefix string) (*os.File, error) {
	for {
		token, err := security.RandomToken(16)
		if err != nil {
			return nil, err
		}
		file, err := openAt(dir, prefix+token, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o600)
		if !errors.Is(err, unix.EEXIST) {
			return file, err
		}
	}
}

func openDirOwnerIDs(dir *os.File) (int, int, bool) {
	if os.Geteuid() == 0 {
		if st, err := dir.Stat(); err == nil {
			if uid, gid, ok := fileOwnerIDs(st); ok && (uid != 0 || gid != 0) {
				return uid, gid, true
			}
		}
	}
	return -1, -1, false
}

func inheritDirOwnership(file, dir *os.File) {
	if uid, gid, ok := openDirOwnerIDs(dir); ok {
		_ = file.Chown(uid, gid)
	}
}

func removeAllAt(parent *os.File, name string) error {
	fd := int(parent.Fd())
	err := unix.Unlinkat(fd, name, 0)
	if err == nil || errors.Is(err, unix.ENOENT) {
		return nil
	}
	dir, openErr := openAt(parent, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if errors.Is(openErr, unix.ENOENT) {
		return nil
	}
	if openErr != nil {
		return err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, entry := range names {
		if err := removeAllAt(dir, entry); err != nil {
			return err
		}
	}
	err = unix.Unlinkat(fd, name, unix.AT_REMOVEDIR)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}
