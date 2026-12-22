package security

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
)

// CertReloader loads a TLS certificate/key pair into an atomic pointer and automatically
// reloads it on filesystem changes (via fsnotify on the parent directories, supporting
// atomic renames and Let's Encrypt / Kubernetes symlink swaps). If a reload encounters a
// transiently invalid file, the last known valid certificate stays active.
type CertReloader struct {
	certFile string
	keyFile  string
	logger   *slog.Logger

	cert    atomic.Pointer[tls.Certificate]
	reloads atomic.Uint64

	mu      sync.Mutex
	watcher *fsnotify.Watcher
	closed  bool
}

// NewCertReloader loads the initial key pair and prepares an fsnotify watcher.
func NewCertReloader(certFile, keyFile string, logger *slog.Logger) (*CertReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	r := &CertReloader{
		certFile: certFile,
		keyFile:  keyFile,
		logger:   logger,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload reads certFile and keyFile from disk and atomically swaps the active certificate.
func (r *CertReloader) Reload() error {
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load TLS keypair (%s, %s): %w", r.certFile, r.keyFile, err)
	}
	r.cert.Store(&c)
	r.reloads.Add(1)
	return nil
}

// GetCertificate satisfies tls.Config.GetCertificate for zero-downtime certificate rotation.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := r.cert.Load()
	if c == nil {
		return nil, fmt.Errorf("no TLS certificate loaded")
	}
	return c, nil
}

// ReloadCount returns how many times the keypair has been successfully loaded (initial + hot reloads).
func (r *CertReloader) ReloadCount() uint64 {
	return r.reloads.Load()
}

// Watch starts watching the certificate and key parent directories with fsnotify until ctx is canceled.
func (r *CertReloader) Watch(ctx context.Context) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	certDir := filepath.Dir(r.certFile)
	keyDir := filepath.Dir(r.keyFile)
	if err := w.Add(certDir); err != nil {
		_ = w.Close()
		return err
	}
	if keyDir != certDir {
		if err := w.Add(keyDir); err != nil {
			_ = w.Close()
			return err
		}
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = w.Close()
		return nil
	}
	r.watcher = w
	r.mu.Unlock()

	certBase := filepath.Base(r.certFile)
	keyBase := filepath.Base(r.keyFile)

	go func() {
		defer w.Close()
		var debounce *time.Timer
		var debounceCh <-chan time.Time

		trigger := func() {
			if debounce != nil {
				debounce.Stop()
			}
			debounce = time.NewTimer(150 * time.Millisecond)
			debounceCh = debounce.C
		}

		for {
			select {
			case <-ctx.Done():
				if debounce != nil {
					debounce.Stop()
				}
				return
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				base := filepath.Base(ev.Name)
				if base == certBase || base == keyBase || ev.Has(fsnotify.Create) || ev.Has(fsnotify.Rename) {
					trigger()
				}
			case err, ok := <-w.Errors:
				if !ok {
					return
				}
				r.logger.Warn("TLS cert watcher error", "err", err)
			case <-debounceCh:
				debounceCh = nil
				if err := r.Reload(); err != nil {
					r.logger.Warn("TLS cert hot-reload failed; keeping previous valid certificate", "cert", r.certFile, "err", err)
				} else {
					r.logger.Info("TLS certificate hot-reloaded", "cert", r.certFile)
				}
			}
		}
	}()
	return nil
}

// Close stops any active fsnotify watcher.
func (r *CertReloader) Close() error {
	r.mu.Lock()
	r.closed = true
	w := r.watcher
	r.watcher = nil
	r.mu.Unlock()
	if w != nil {
		return w.Close()
	}
	return nil
}
