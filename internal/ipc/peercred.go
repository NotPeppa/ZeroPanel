package ipc

import (
	"context"
	"errors"
	"net"
)

type PeerCred struct {
	UID   uint32
	GID   uint32
	PID   int32
	Valid bool
}

type peerCredCtxKey struct{}

func WithPeerCred(ctx context.Context, cred PeerCred) context.Context {
	return context.WithValue(ctx, peerCredCtxKey{}, cred)
}

func PeerCredFromContext(ctx context.Context) (PeerCred, bool) {
	v, ok := ctx.Value(peerCredCtxKey{}).(PeerCred)
	return v, ok && v.Valid
}

func ExtractPeerCred(conn net.Conn) (PeerCred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerCred{}, errors.New("connection is not a UnixConn")
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var cred PeerCred
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		cred, sockErr = readSocketPeerCred(fd)
	}); err != nil {
		return PeerCred{}, err
	}
	if sockErr != nil {
		return PeerCred{}, sockErr
	}
	return cred, nil
}
