//go:build !darwin && !linux

package client

import "net"

// peerUID: no peer check on this OS (Windows keeps the socket in a folder its access list limits).
func peerUID(*net.UnixConn) (int, bool, error) { return 0, false, nil }
