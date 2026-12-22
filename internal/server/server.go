package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/security"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// Server coordinates all DNS transport listeners (UDP with SO_REUSEPORT, TCP, DoT, DoH, DoQ)
// and manages graceful shutdown.
type Server struct {
	cfg      config.DNSConfig
	pipeline *Pipeline
	logger   *slog.Logger

	mu            sync.Mutex
	dnsServers    []*dns.Server
	dohServer     *http.Server
	doqServer     *doqListener
	certReloaders []*security.CertReloader
}

// New creates a DNS Server wired to the query Pipeline.
func New(cfg config.DNSConfig, pipeline *Pipeline, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		cfg:      cfg,
		pipeline: pipeline,
		logger:   logger,
	}
}

// Start brings up all configured DNS listeners (UDP, TCP, DoT, DoH, DoQ).
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	readTimeout := s.cfg.ReadTimeout.Duration
	if readTimeout <= 0 {
		readTimeout = 5 * time.Second
	}
	writeTimeout := s.cfg.WriteTimeout.Duration
	if writeTimeout <= 0 {
		writeTimeout = 5 * time.Second
	}

	var tsigProvider dns.TsigProvider
	if s.pipeline != nil && s.pipeline.Authority != nil {
		tsigProvider = s.pipeline.Authority.TSIGProvider()
	}

	// 1. UDP listener(s) — SO_REUSEPORT 1 per CPU core on Linux
	if s.cfg.ListenUDP != "" {
		count := 1
		if supportsReusePort {
			count = s.cfg.UDPListeners
			if count <= 0 {
				count = runtime.NumCPU()
			}
		}
		for i := 0; i < count; i++ {
			pc, err := listenReusePortUDP(ctx, s.cfg.ListenUDP)
			if err != nil {
				return fmt.Errorf("UDP listen %s (#%d): %w", s.cfg.ListenUDP, i, err)
			}
			srv := &dns.Server{
				PacketConn:   pc,
				Handler:      s.makeDNSHandler("udp"),
				TsigProvider: tsigProvider,
				ReadTimeout:  readTimeout,
				WriteTimeout: writeTimeout,
				UDPSize:      4096,
			}
			s.dnsServers = append(s.dnsServers, srv)
			go func(ds *dns.Server) {
				if err := ds.ActivateAndServe(); err != nil {
					s.logger.Debug("UDP listener stopped", "err", err)
				}
			}(srv)
		}
		s.logger.Info("DNS UDP listener started", "addr", s.cfg.ListenUDP, "sockets", count, "reuseport", supportsReusePort)
	}

	// 2. TCP listener (handles standard queries + AXFR/IXFR + NOTIFY)
	if s.cfg.ListenTCP != "" {
		srv := &dns.Server{
			Addr:         s.cfg.ListenTCP,
			Net:          "tcp",
			Handler:      s.makeDNSHandler("tcp"),
			TsigProvider: tsigProvider,
			ReadTimeout:  readTimeout,
			WriteTimeout: writeTimeout,
		}
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		errCh := make(chan error, 1)
		go func() {
			errCh <- srv.ListenAndServe()
		}()
		select {
		case <-ready:
			s.dnsServers = append(s.dnsServers, srv)
			s.logger.Info("DNS TCP listener started", "addr", s.cfg.ListenTCP)
		case err := <-errCh:
			return fmt.Errorf("TCP listen %s: %w", s.cfg.ListenTCP, err)
		case <-time.After(3 * time.Second):
			s.dnsServers = append(s.dnsServers, srv)
		}
	}

	// 3. DoT listener (DNS-over-TLS, RFC 7858) with fsnotify TLS certificate hot-reload
	if s.cfg.DoT.Enabled {
		reloader, err := security.NewCertReloader(s.cfg.DoT.CertFile, s.cfg.DoT.KeyFile, s.logger.With("listener", "dot"))
		if err != nil {
			return fmt.Errorf("load DoT cert: %w", err)
		}
		if err := reloader.Watch(ctx); err != nil {
			s.logger.Warn("DoT cert fsnotify watch unavailable", "err", err)
		}
		s.certReloaders = append(s.certReloaders, reloader)
		srv := &dns.Server{
			Addr: s.cfg.DoT.Listen,
			Net:  "tcp-tls",
			TLSConfig: &tls.Config{
				GetCertificate: reloader.GetCertificate,
				MinVersion:     tls.VersionTLS12,
			},
			Handler:      s.makeDNSHandler("dot"),
			TsigProvider: tsigProvider,
			ReadTimeout:  readTimeout,
			WriteTimeout: writeTimeout,
		}
		s.dnsServers = append(s.dnsServers, srv)
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				s.logger.Debug("DoT listener stopped", "err", err)
			}
		}()
		s.logger.Info("DNS-over-TLS (DoT) listener started", "addr", s.cfg.DoT.Listen)
	}

	// 4. DoH listener (DNS-over-HTTPS, RFC 8484; supports /dns-query and /dns-query/{ClientID})
	if s.cfg.DoH.Enabled {
		path := s.cfg.DoH.Path
		if path == "" {
			path = "/dns-query"
		}
		base := strings.TrimRight(path, "/")
		if base == "" {
			base = "/dns-query"
		}
		mux := http.NewServeMux()
		h := s.DoHHandler()
		mux.Handle(base, h)
		mux.Handle(base+"/", h)
		useTLS := s.cfg.DoH.CertFile != "" && s.cfg.DoH.KeyFile != ""
		var handler http.Handler = mux
		if !useTLS {
			// Support unencrypted HTTP/2 (h2c) for reverse proxies such as Caddy.
			handler = h2c.NewHandler(mux, &http2.Server{})
		}
		httpSrv := &http.Server{
			Addr:         s.cfg.DoH.Listen,
			Handler:      handler,
			ReadTimeout:  readTimeout,
			WriteTimeout: writeTimeout,
		}
		if useTLS {
			reloader, err := security.NewCertReloader(s.cfg.DoH.CertFile, s.cfg.DoH.KeyFile, s.logger.With("listener", "doh"))
			if err != nil {
				return fmt.Errorf("load DoH cert: %w", err)
			}
			if err := reloader.Watch(ctx); err != nil {
				s.logger.Warn("DoH cert fsnotify watch unavailable", "err", err)
			}
			s.certReloaders = append(s.certReloaders, reloader)
			httpSrv.TLSConfig = &tls.Config{
				GetCertificate: reloader.GetCertificate,
				MinVersion:     tls.VersionTLS12,
			}
		}
		s.dohServer = httpSrv
		go func() {
			var err error
			if useTLS {
				err = httpSrv.ListenAndServeTLS("", "")
			} else {
				err = httpSrv.ListenAndServe()
			}
			if err != nil && err != http.ErrServerClosed {
				s.logger.Error("DoH listener error", "err", err)
			}
		}()
		s.logger.Info("DNS-over-HTTPS (DoH) listener started", "addr", s.cfg.DoH.Listen, "path", path)
	}

	// 5. DoQ listener (DNS-over-QUIC, RFC 9250) with fsnotify TLS certificate hot-reload
	if s.cfg.DoQ.Enabled {
		reloader, err := security.NewCertReloader(s.cfg.DoQ.CertFile, s.cfg.DoQ.KeyFile, s.logger.With("listener", "doq"))
		if err != nil {
			return fmt.Errorf("load DoQ cert: %w", err)
		}
		if err := reloader.Watch(ctx); err != nil {
			s.logger.Warn("DoQ cert fsnotify watch unavailable", "err", err)
		}
		s.certReloaders = append(s.certReloaders, reloader)
		ln, err := s.startDoQ(ctx, s.cfg.DoQ.Listen, reloader.GetCertificate)
		if err != nil {
			return fmt.Errorf("DoQ listen %s: %w", s.cfg.DoQ.Listen, err)
		}
		s.doqServer = ln
		s.logger.Info("DNS-over-QUIC (DoQ) listener started", "addr", s.cfg.DoQ.Listen)
	}

	return nil
}

// ReloadTLS triggers an immediate reload of all active DoT/DoH/DoQ TLS certificate reloaders.
func (s *Server) ReloadTLS() {
	for _, r := range s.certReloaders {
		if err := r.Reload(); err != nil {
			s.logger.Warn("TLS certificate reload failed", "err", err)
		}
	}
}

func (s *Server) makeDNSHandler(proto string) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("recovered panic in DNS handler", "panic", rec, "proto", proto)
			}
		}()
		if r == nil {
			return
		}
		clientIP := remoteAddrToIP(w.RemoteAddr())
		clientID := ""
		if proto == "dot" && s.cfg.ServerName != "" {
			if cs, ok := w.(dns.ConnectionStater); ok {
				if state := cs.ConnectionState(); state != nil {
					clientID = ExtractSNIClientID(state.ServerName, s.cfg.ServerName)
				}
			}
		}

		// Route RFC 1996 NOTIFY and RFC 5936/1995 AXFR/IXFR directly to authoritative engine.
		if r.Opcode == dns.OpcodeNotify && s.pipeline.Authority != nil {
			s.pipeline.Authority.HandleNotify(context.Background(), w, r, clientIP)
			return
		}
		if len(r.Question) > 0 && (r.Question[0].Qtype == dns.TypeAXFR || r.Question[0].Qtype == dns.TypeIXFR) {
			if proto != "tcp" && proto != "dot" {
				refused := new(dns.Msg)
				refused.SetRcode(r, dns.RcodeRefused)
				_ = w.WriteMsg(refused)
				return
			}
			if s.pipeline.Authority != nil {
				s.pipeline.Authority.HandleTransfer(context.Background(), w, r, clientIP)
				return
			}
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		bufPtr := bufPool.Get().(*[]byte)
		defer bufPool.Put(bufPtr)

		packed, ok := s.pipeline.ProcessMsgToWireForClient(ctx, r, clientIP, clientID, proto, *bufPtr)
		if !ok {
			return // RRL drop or unpackable
		}
		_, _ = w.Write(packed)
	})
}

// Shutdown gracefully stops all active DNS listeners without dropping in-flight queries.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var firstErr error
	for _, ds := range s.dnsServers {
		if err := ds.ShutdownContext(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.dohServer != nil {
		if err := s.dohServer.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.doqServer != nil && s.doqServer.ln != nil {
		if err := s.doqServer.ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, r := range s.certReloaders {
		_ = r.Close()
	}
	s.certReloaders = nil
	return firstErr
}
