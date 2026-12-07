//go:build !linux && !darwin

package ipc

import "errors"

func readSocketPeerCred(fd uintptr) (PeerCred, error) {
	return PeerCred{}, errors.New("peer credentials unsupported on this OS")
}
