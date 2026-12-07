//go:build linux

package ipc

import "golang.org/x/sys/unix"

func readSocketPeerCred(fd uintptr) (PeerCred, error) {
	ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return PeerCred{}, err
	}
	return PeerCred{
		UID:   ucred.Uid,
		GID:   ucred.Gid,
		PID:   ucred.Pid,
		Valid: true,
	}, nil
}
