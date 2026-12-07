//go:build linux

package gateway

import "golang.org/x/sys/unix"

// applyProcessConstraints sets PR_SET_NO_NEW_PRIVS per §5.2 Rule 6.
func applyProcessConstraints() error {
	return unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
}
