//go:build unix

package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// SafeStat is a portable subset of unix.Stat_t across Linux and Darwin.
type SafeStat struct {
	Dev   uint64
	Ino   uint64
	Mode  uint32
	Nlink uint64
	Uid   uint32
	Gid   uint32
	Size  int64
}

func (s SafeStat) IsDir() bool     { return s.Mode&unix.S_IFMT == unix.S_IFDIR }
func (s SafeStat) IsRegular() bool { return s.Mode&unix.S_IFMT == unix.S_IFREG }
func (s SafeStat) IsSymlink() bool { return s.Mode&unix.S_IFMT == unix.S_IFLNK }
func (s SafeStat) Perm() os.FileMode {
	return os.FileMode(s.Mode) & 0o7777
}

func toSafeStat(st unix.Stat_t) SafeStat {
	return SafeStat{
		Dev:   uint64(st.Dev),
		Ino:   uint64(st.Ino),
		Mode:  uint32(st.Mode),
		Nlink: uint64(st.Nlink),
		Uid:   st.Uid,
		Gid:   st.Gid,
		Size:  st.Size,
	}
}

// ResolveTrustedRootDir checks every directory component, including the
// components introduced by administrator-owned symlinks.
func ResolveTrustedRootDir(rootPath string) (string, error) {
	fd, resolved, err := walkTrustedDir(rootPath, false, 0)
	if err != nil {
		return "", err
	}
	_ = unix.Close(fd)
	return resolved, nil
}

// ResolveTrustedParent preserves the final path component for operations on
// entries such as unlinking a symlink. Missing directories are left to callers.
func ResolveTrustedParent(path string) (string, error) {
	path = filepath.Clean(path)
	if path == "/" {
		return path, nil
	}
	fd, parent, err := walkTrustedDir(filepath.Dir(path), true, 0)
	if err != nil {
		return "", err
	}
	if fd >= 0 {
		_ = unix.Close(fd)
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

func OpenTrustedDir(path string) (*os.File, error) {
	fd, resolved, err := walkTrustedDir(path, false, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), resolved), nil
}

func OpenOrCreateTrustedDir(path string, perm os.FileMode) (*os.File, error) {
	fd, resolved, err := walkTrustedDir(path, false, uint32(perm.Perm()))
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), resolved), nil
}

func walkTrustedDir(path string, allowMissing bool, mkdirMode uint32) (int, string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return -1, "", err
	}
	const openFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	rootFD, err := unix.Open("/", openFlags, 0)
	if err != nil {
		return -1, "", err
	}
	dirs := []int{rootFD}
	defer func() {
		for _, fd := range dirs {
			_ = unix.Close(fd)
		}
	}()

	resolved := "/"
	parts := strings.Split(abs, "/")
	links := 0
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(dirs) > 1 {
				_ = unix.Close(dirs[len(dirs)-1])
				dirs = dirs[:len(dirs)-1]
				resolved = filepath.Dir(resolved)
			}
			continue
		}

		parent := dirs[len(dirs)-1]
		nextPath := filepath.Join(resolved, part)
		if links != 0 && isForbiddenSymlinkRootTarget(nextPath) {
			return -1, "", fmt.Errorf("拒绝跟随指向系统敏感目录的符号链接 (%s)", nextPath)
		}
		next, err := unix.Openat(parent, part, openFlags, 0)
		if errors.Is(err, unix.ENOENT) && mkdirMode != 0 {
			if err = unix.Mkdirat(parent, part, mkdirMode); err != nil && !errors.Is(err, unix.EEXIST) {
				return -1, "", err
			}
			next, err = unix.Openat(parent, part, openFlags, 0)
		}
		if err == nil {
			dirs = append(dirs, next)
			resolved = nextPath
			continue
		}
		if errors.Is(err, unix.ENOENT) && allowMissing {
			remaining := filepath.Join(resolved, part, strings.Join(parts, "/"))
			if links != 0 && isForbiddenSymlinkRootTarget(remaining) {
				return -1, "", fmt.Errorf("拒绝跟随指向系统敏感目录的符号链接 (%s)", remaining)
			}
			return -1, remaining, nil
		}
		if !errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR) {
			return -1, "", err
		}
		target, err := readTrustedDirLink(parent, part)
		if err != nil {
			return -1, "", err
		}
		links++
		if links > 40 {
			return -1, "", unix.ELOOP
		}
		targetPath := filepath.Join(resolved, target)
		if filepath.IsAbs(target) {
			targetPath = filepath.Clean(target)
			for _, fd := range dirs[1:] {
				_ = unix.Close(fd)
			}
			dirs = dirs[:1]
			resolved = "/"
		}
		if isForbiddenSymlinkRootTarget(targetPath) {
			return -1, "", fmt.Errorf("拒绝跟随指向系统敏感目录的符号链接 (%s)", targetPath)
		}
		parts = append(strings.Split(target, "/"), parts...)
	}
	if links != 0 && isForbiddenSymlinkRootTarget(resolved) {
		return -1, "", fmt.Errorf("拒绝跟随指向系统敏感目录的符号链接 (%s)", resolved)
	}
	fd := dirs[len(dirs)-1]
	dirs = dirs[:len(dirs)-1]
	return fd, resolved, nil
}

func readOwnedDirLink(dirFD int, name string, st *unix.Stat_t) (string, error) {
	info := toSafeStat(*st)
	if !info.IsSymlink() {
		return "", unix.ENOTDIR
	}
	if info.Uid != 0 && info.Uid != uint32(os.Geteuid()) {
		return "", errors.New("拒绝跟随非管理员创建的目录符号链接")
	}
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(dirFD, name, buf)
	if err != nil {
		return "", err
	}
	if n == len(buf) {
		return "", unix.ENAMETOOLONG
	}
	return string(buf[:n]), nil
}

func isForbiddenSymlinkRootTarget(cleaned string) bool {
	lower := strings.ToLower(filepath.ToSlash(cleaned))
	if lower == "/" {
		return true
	}
	blocked := []string{
		"/etc", "/private/etc", "/bin", "/sbin", "/usr", "/lib", "/lib64",
		"/proc", "/sys", "/dev", "/boot", "/root", "/run",
		"/var/lib/zeropanel", "/private/var/lib/zeropanel",
	}
	for _, b := range blocked {
		if lower == b || strings.HasPrefix(lower, b+"/") {
			return true
		}
	}
	return false
}

// WalkNoFollow traverses rootPath using openat(O_DIRECTORY|O_NOFOLLOW) so that
// an attacker with write access inside rootPath cannot race directory swaps to
// redirect root chmod/chown operations onto system files such as /etc/shadow.
// Admin-owned symlink root directories (e.g. /www/site -> /data/site) are resolved once at entry;
// symlinks inside the tree and cross-device mount points are never traversed.
// The callback receives the parent directory FD (or rootFD with name="." for root itself).
func WalkNoFollow(rootPath string, fn func(dirFD int, name, relPath string, st SafeStat) error) error {
	return walkPathNoFollow(rootPath, true, fn)
}

// WalkEntryNoFollow also skips a symlink supplied as the root entry.
func WalkEntryNoFollow(rootPath string, fn func(dirFD int, name, relPath string, st SafeStat) error) error {
	return walkPathNoFollow(rootPath, false, fn)
}

func walkPathNoFollow(rootPath string, followRootLink bool, fn func(dirFD int, name, relPath string, st SafeStat) error) error {
	cleanRoot := filepath.Clean(rootPath)
	var rootFD int
	var err error
	if followRootLink || cleanRoot == "/" {
		rootFD, err = openDirNoFollow(cleanRoot)
	} else {
		parent, parentErr := openDirNoFollow(filepath.Dir(cleanRoot))
		if parentErr != nil {
			return parentErr
		}
		rootFD, err = unix.Openat(parent, filepath.Base(cleanRoot), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(parent)
	}
	if (errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP)) && cleanRoot != "/" {
		parentFD, err := openDirNoFollow(filepath.Dir(cleanRoot))
		if err != nil {
			return err
		}
		defer unix.Close(parentFD)
		base := filepath.Base(cleanRoot)
		var st unix.Stat_t
		if err := unix.Fstatat(parentFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		ss := toSafeStat(st)
		if ss.IsSymlink() {
			if !followRootLink {
				return nil
			}
			return errors.New("refusing to operate on symlink")
		}
		err = fn(parentFD, base, ".", ss)
		if errors.Is(err, filepath.SkipDir) {
			return nil
		}
		return err
	}
	if err != nil {
		return err
	}
	defer unix.Close(rootFD)

	var st unix.Stat_t
	if err := unix.Fstat(rootFD, &st); err != nil {
		return err
	}
	ss := toSafeStat(st)
	if err := fn(rootFD, ".", ".", ss); err != nil {
		if errors.Is(err, filepath.SkipDir) {
			return nil
		}
		return err
	}
	rootDev := ss.Dev
	if !followRootLink {
		rootDev = 0 // Archive traversal includes mounted subdirectories.
	}
	return walkDirFD(rootFD, ".", rootDev, fn)
}

func walkDirFD(dirFD int, relPrefix string, rootDev uint64, fn func(dirFD int, name, relPath string, st SafeStat) error) error {
	dupFD, err := unix.Dup(dirFD)
	if err != nil {
		return err
	}
	unix.CloseOnExec(dupFD)
	dirFile := os.NewFile(uintptr(dupFD), relPrefix)
	names, readErr := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return readErr
	}
	sort.Strings(names)

	for _, name := range names {
		if name == "." || name == ".." {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		ss := toSafeStat(st)
		if ss.IsSymlink() || rootDev != 0 && ss.Dev != rootDev {
			continue
		}
		var relPath string
		if relPrefix == "." {
			relPath = name
		} else {
			relPath = filepath.Join(relPrefix, name)
		}
		if err := fn(dirFD, name, relPath, ss); err != nil {
			if errors.Is(err, filepath.SkipDir) {
				continue
			}
			return err
		}
		if ss.IsDir() {
			childFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				// Directory was swapped to a symlink or removed concurrently — safely skip.
				continue
			}
			var childSt unix.Stat_t
			if unix.Fstat(childFD, &childSt) == nil && uint64(childSt.Dev) == ss.Dev && uint64(childSt.Ino) == ss.Ino {
				walkErr := walkDirFD(childFD, relPath, rootDev, fn)
				_ = unix.Close(childFD)
				if walkErr != nil {
					return walkErr
				}
			} else {
				_ = unix.Close(childFD)
			}
		}
	}
	return nil
}

// OpenVerifiedEntry opens the inode observed by the walker without following links.
func OpenVerifiedEntry(dirFD int, name string, expected SafeStat) (*os.File, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var raw unix.Stat_t
	err = unix.Fstat(fd, &raw)
	actual := toSafeStat(raw)
	if err == nil && (actual.Dev != expected.Dev || actual.Ino != expected.Ino || actual.Mode&unix.S_IFMT != expected.Mode&unix.S_IFMT) {
		err = fmt.Errorf("entry changed while opening %q", name)
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// ChmodAtNoFollow changes permissions on regular files or directories relative to dirFD
// without following symlinks and without TOCTOU races.
func ChmodAtNoFollow(dirFD int, name string, mode os.FileMode) error {
	perm := uint32(mode & 0o7777)
	if name == "." {
		return unix.Fchmod(dirFD, perm)
	}
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	ss := toSafeStat(st)
	if !ss.IsRegular() && !ss.IsDir() {
		return errors.New("refusing to chmod special file")
	}
	return unix.Fchmod(fd, perm)
}

// ChmodPathNoFollow safely chmods a single path without following a trailing symlink.
func ChmodPathNoFollow(targetPath string, mode os.FileMode) error {
	clean := filepath.Clean(targetPath)
	dirFD, err := openDirNoFollow(filepath.Dir(clean))
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	name := filepath.Base(clean)
	if clean == "/" {
		name = "."
	}
	return ChmodAtNoFollow(dirFD, name, mode)
}

// OpenFileNoFollow opens a file relative to a verified parent directory.
func OpenFileNoFollow(path string) (*os.File, error) {
	parent, err := openDirNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func ChownPathNoFollow(path string, uid, gid int) error {
	file, err := OpenFileNoFollow(filepath.Clean(path))
	if err != nil {
		return err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return err
	}
	if !st.IsDir() && !st.Mode().IsRegular() {
		return errors.New("refusing to chown special file")
	}
	return file.Chown(uid, gid)
}

// MkdirAllUnderNoFollow creates nested relative directories under destDir using
// openat(O_DIRECTORY|O_NOFOLLOW), rejecting any existing symlink along the path.
// If uid >= 0 or gid >= 0 (and caller is root), newly created directories inherit ownership via Fchown.
func MkdirAllUnderNoFollow(destDir, relDir string, perm os.FileMode, uid, gid int) error {
	dir, err := OpenTrustedDir(destDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return MkdirAllAtNoFollow(dir, relDir, perm, uid, gid)
}

func MkdirAllAtNoFollow(dir *os.File, relDir string, perm os.FileMode, uid, gid int) error {
	curFD, err := unix.FcntlInt(dir.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(curFD) }()

	segs, err := splitSafeRelPath(relDir)
	if err != nil {
		return err
	}
	for _, seg := range segs {
		created := false
		if err := unix.Mkdirat(curFD, seg, uint32(perm&0o777)); err == nil {
			created = true
		} else if !errors.Is(err, syscall.EEXIST) {
			return err
		}
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("拒绝穿过符号链接或非目录路径 %q: %w", seg, err)
		}
		if created && os.Geteuid() == 0 && (uid >= 0 || gid >= 0) {
			_ = unix.Fchown(nextFD, uid, gid)
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}
	return nil
}

// CreateFileUnderNoFollow opens/creates a regular file at relPath beneath destDir
// without traversing or following any symlink along any directory component or the final filename.
func CreateFileUnderNoFollow(destDir, relPath string, perm os.FileMode, uid, gid int) (*os.File, error) {
	dir, err := OpenTrustedDir(destDir)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return CreateFileAtNoFollow(dir, relPath, perm, uid, gid)
}

func CreateFileAtNoFollow(dir *os.File, relPath string, perm os.FileMode, uid, gid int) (*os.File, error) {
	segs, err := splitSafeRelPath(relPath)
	if err != nil || len(segs) == 0 {
		return nil, fmt.Errorf("无效的目标文件路径 %q", relPath)
	}
	curFD, err := unix.FcntlInt(dir.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for _, seg := range segs[:len(segs)-1] {
		created := false
		if err := unix.Mkdirat(curFD, seg, 0o750); err == nil {
			created = true
		} else if !errors.Is(err, syscall.EEXIST) {
			return nil, err
		}
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, fmt.Errorf("拒绝穿过符号链接目录 %q: %w", seg, err)
		}
		if created && os.Geteuid() == 0 && (uid >= 0 || gid >= 0) {
			_ = unix.Fchown(nextFD, uid, gid)
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}

	leaf := segs[len(segs)-1]
	fileFD, err := unix.Openat(curFD, leaf, unix.O_CREAT|unix.O_WRONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm&0o777))
	if err != nil {
		return nil, fmt.Errorf("无法安全创建文件 %q（可能存在符号链接）: %w", relPath, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fileFD, &st); err != nil || !toSafeStat(st).IsRegular() || st.Nlink != 1 {
		_ = unix.Close(fileFD)
		return nil, fmt.Errorf("拒绝写入非普通文件 %q", relPath)
	}
	if err := unix.Ftruncate(fileFD, 0); err != nil {
		_ = unix.Close(fileFD)
		return nil, err
	}
	_ = unix.Fchmod(fileFD, uint32(perm&0o777))
	if os.Geteuid() == 0 && (uid >= 0 || gid >= 0) {
		_ = unix.Fchown(fileFD, uid, gid)
	}
	return os.NewFile(uintptr(fileFD), filepath.Join(dir.Name(), relPath)), nil
}

// CreateSymlinkUnderNoFollow safely creates a relative symlink inside destDir
// without traversing existing symlinks in its parent path.
func CreateSymlinkUnderNoFollow(destDir, relPath, linkTarget string) error {
	segs, err := splitSafeRelPath(relPath)
	if err != nil || len(segs) == 0 {
		return fmt.Errorf("无效的符号链接路径 %q", relPath)
	}
	curFD, err := openDirNoFollow(destDir)
	if err != nil {
		return err
	}
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for _, seg := range segs[:len(segs)-1] {
		if err := unix.Mkdirat(curFD, seg, 0o755); err != nil && !errors.Is(err, syscall.EEXIST) {
			return err
		}
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("拒绝穿过符号链接目录 %q: %w", seg, err)
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}

	leaf := segs[len(segs)-1]
	_ = unix.Unlinkat(curFD, leaf, 0)
	return unix.Symlinkat(linkTarget, curFD, leaf)
}

func openDirNoFollow(dirPath string) (int, error) {
	fd, _, err := walkTrustedDir(dirPath, false, 0)
	return fd, err
}

func splitSafeRelPath(rel string) ([]string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if cleaned == "." || cleaned == "" {
		return nil, nil
	}
	if filepath.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("非法相对路径 %q", rel)
	}
	parts := strings.Split(filepath.ToSlash(cleaned), "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return nil, fmt.Errorf("非法路径段 %q", rel)
		}
		out = append(out, p)
	}
	return out, nil
}
