//go:build unix

package files

import (
	"os"
	osuser "os/user"
	"strconv"
	"syscall"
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

// inheritParentOwnership preserves non-root site user ownership when Core runs as root (§9.3.1).
func inheritParentOwnership(targetPath, parentDir string) {
	if os.Geteuid() != 0 {
		return
	}
	st, err := os.Stat(parentDir)
	if err != nil {
		return
	}
	uid, gid, ok := fileOwnerIDs(st)
	if !ok || (uid == 0 && gid == 0) {
		return
	}
	_ = os.Lchown(targetPath, uid, gid)
}
