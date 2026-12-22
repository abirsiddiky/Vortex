//go:build !linux

package server

import (
	"context"
	"net"
)

func listenReusePortUDP(ctx context.Context, addr string) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, "udp", addr)
}

const supportsReusePort = false
