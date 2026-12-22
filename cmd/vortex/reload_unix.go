//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func watchReloadSignal(onReload func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		for range ch {
			onReload()
		}
	}()
}
