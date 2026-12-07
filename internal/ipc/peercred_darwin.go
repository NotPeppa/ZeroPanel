//go:build darwin

package ipc

import "golang.org/x/sys/unix"

func readSocketPeerCred(fd uintptr) (PeerCred, error) {
	xucred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return PeerCred{}, err
	}
	var gid uint32
	if len(xucred.Groups) > 0 {
		gid = xucred.Groups[0]
	}
	return PeerCred{
		UID:   xucred.Uid,
		GID:   gid,
		Valid: true,
	}, nil
}
