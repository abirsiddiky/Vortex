//go:build unix

package sysnotify

import (
	"net"
	"os"
)

// Notify sends a systemd sd_notify payload (e.g., "READY=1") to $NOTIFY_SOCKET.
// It is a clean no-op when NOTIFY_SOCKET is unset (OpenRC, FreeBSD rc.d, Docker, direct CLI).
func Notify(state string) (bool, error) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return false, nil
	}
	addr := &net.UnixAddr{Name: sock, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(state)); err != nil {
		return false, err
	}
	return true, nil
}

// NotifyReady signals systemd that Vortex has bound its listeners and is ready to answer queries.
func NotifyReady() (bool, error) {
	return Notify("READY=1")
}
