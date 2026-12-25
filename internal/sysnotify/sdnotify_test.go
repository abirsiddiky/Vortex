//go:build unix

package sysnotify

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestNotifyReadySendsDatagram(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	t.Setenv("NOTIFY_SOCKET", sockPath)
	sent, err := NotifyReady()
	if err != nil || !sent {
		t.Fatalf("expected NotifyReady to send datagram, sent=%v err=%v", sent, err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n]); got != "READY=1" {
		t.Fatalf("expected READY=1, got %q", got)
	}
}
