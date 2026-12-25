package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // Embed IANA timezone database for scratch/distroless containers & Windows

	"github.com/miekg/dns"
	"github.com/spf13/cobra"
	"github.com/vortex-dns/vortex/internal/api"
	"github.com/vortex-dns/vortex/internal/authority"
	"github.com/vortex-dns/vortex/internal/cache"
	"github.com/vortex-dns/vortex/internal/cluster"
	"github.com/vortex-dns/vortex/internal/config"
	"github.com/vortex-dns/vortex/internal/filter"
	"github.com/vortex-dns/vortex/internal/netutil"
	"github.com/vortex-dns/vortex/internal/resolver"
	"github.com/vortex-dns/vortex/internal/security"
	"github.com/vortex-dns/vortex/internal/server"
	"github.com/vortex-dns/vortex/internal/stats"
	"github.com/vortex-dns/vortex/internal/store"
	"github.com/vortex-dns/vortex/internal/sysnotify"
)

var (
	version   = "1.0.0"
	commit    = "dev"
	buildDate = "unknown"
)

type metricsAdapter struct {
	stats *stats.Collector
	auth  *authority.Engine
	flt   *filter.Engine
}

func (m metricsAdapter) CurrentQPS() float64 { return m.stats.CurrentQPS() }
func (m metricsAdapter) ZoneCount() int      { return m.auth.ZoneCount() }
func (m metricsAdapter) RuleCount() int      { return m.flt.RuleCount() }

func main() {
	var cfgPath string

	root := &cobra.Command{
		Use:   "vortex",
		Short: "Vortex — High-performance Authoritative, Recursive, Filtering, and Clustered DNS Server",
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", "/etc/vortex/vortex.yaml", "Path to vortex.yaml configuration file")

	root.AddCommand(
		newServeCmd(&cfgPath),
		newCheckConfigCmd(&cfgPath),
		newZoneCmd(&cfgPath),
		newUserCmd(&cfgPath),
		newVersionCmd(),
	)

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newServeCmd(cfgPath *string) *cobra.Command {
	var (
		flagUDP string
		flagTCP string
		flagAPI string
	)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the Vortex DNS server and embedded Web UI",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return fmt.Errorf("load config: %w", err)
			}
			if flagUDP != "" {
				cfg.DNS.ListenUDP = flagUDP
			}
			if flagTCP != "" {
				cfg.DNS.ListenTCP = flagTCP
			}
			if flagAPI != "" {
				cfg.API.Listen = flagAPI
			}
			if err := cfg.Validate(); err != nil {
				return fmt.Errorf("validate config: %w", err)
			}

			logger := buildLogger(cfg.Node)
			slog.SetDefault(logger)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			// 1. Storage backend
			st, err := store.OpenSQLite(cfg.Storage.DSN, cfg.Storage.MaxOpenConns)
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer st.Close()

			// Seed initial default blocklist entries if none exist yet.
			if existing, err := st.ListBlocklists(ctx); err == nil && len(existing) == 0 {
				for _, dl := range cfg.Filter.DefaultLists {
					_ = st.CreateBlocklist(ctx, &store.Blocklist{
						Name:    dl.Name,
						URL:     dl.URL,
						Format:  dl.Format,
						Enabled: dl.Enabled,
					})
				}
			}

			// 2. Core engines
			ipv6Mode, _ := netutil.ParseIPv6Mode(cfg.Network.IPv6)
			outboundDialer := netutil.NewOutboundDialer(ipv6Mode)

			guard := security.New(cfg.Security)
			guard.StartCleanupLoop(ctx)

			flt := filter.New(cfg.Filter, st, logger.With("component", "filter"))
			flt.SetOutboundDialer(outboundDialer)
			flt.SetVersion(version)
			if cfg.Storage.DSN != "" && cfg.Storage.DSN != ":memory:" {
				flt.SetCacheDir(filepath.Join(filepath.Dir(cfg.Storage.DSN), "lists"))
			}

			auth := authority.New(cfg.Authority, st, logger.With("component", "authority"))
			if err := auth.Reload(ctx); err != nil {
				logger.Warn("initial authority reload error", "err", err)
			}
			auth.StartSecondarySyncLoop(ctx)
			auth.StartDNSSECRefreshLoop(ctx)

			dnsCache := cache.New(cache.Options{
				MaxMemoryBytes:            int64(cfg.Cache.MaxMemoryMB) * 1024 * 1024,
				DisablePacketCache:        !cfg.Cache.PacketCacheEnabled,
				PacketCacheMaxMemoryBytes: int64(cfg.Cache.PacketCacheMaxMemoryMB) * 1024 * 1024,
				MinTTL:                    cfg.Cache.MinTTL,
				MaxTTL:                    cfg.Cache.MaxTTL,
				NegativeTTL:               cfg.Cache.NegativeTTL,
				FailureTTL:                cfg.Cache.FailureTTL,
				PrefetchThreshold:         cfg.Cache.PrefetchThreshold,
				PrefetchMinHits:           cfg.Cache.PrefetchMinHits,
				ServeStale:                cfg.Cache.ServeStale,
				StaleMaxAge:               cfg.Cache.StaleMaxAge,
			})

			api.LoadPersistedUpstreams(ctx, st, cfg)
			res, err := resolver.New(cfg.Resolver, logger.With("component", "resolver"))
			if err != nil {
				return fmt.Errorf("init resolver: %w", err)
			}
			res.SetOutboundDialer(outboundDialer)
			res.StartHealthChecks(ctx)

			// Wire external ANAME/ALIAS target resolution from authoritative zones to the resolver.
			auth.SetANAMEResolver(func(rctx context.Context, target string, qtype uint16, clientIP netip.Addr) ([]dns.RR, uint32, error) {
				req := new(dns.Msg)
				req.SetQuestion(dns.Fqdn(target), qtype)
				req.RecursionDesired = true
				out, err := res.Resolve(rctx, req, clientIP)
				if err != nil || out == nil || out.Msg == nil {
					return nil, 0, err
				}
				var rrs []dns.RR
				var minTTL uint32 = 300
				for _, rr := range out.Msg.Answer {
					if rr.Header().Rrtype == qtype {
						rrs = append(rrs, rr)
						if rr.Header().Ttl > 0 && rr.Header().Ttl < minTTL {
							minTTL = rr.Header().Ttl
						}
					}
				}
				return rrs, minTTL, nil
			})

			collector := stats.New(cfg.Stats.QueryLogSize, cfg.Stats.RetentionDays, st, cfg.Stats.PrometheusEnabled)
			if cfg.Stats.QueryLogDBPath != "" {
				qlStore, qerr := stats.OpenQueryLogStore(cfg.Stats.QueryLogDBPath)
				if qerr != nil {
					return fmt.Errorf("open querylog store: %w", qerr)
				}
				collector.SetQueryLogStore(qlStore, cfg.Stats.QueryLogRetentionDays)
			}
			defer collector.Close()
			collector.StartRollupLoop(ctx)

			// 3. Query pipeline & DNS listeners
			pipe := server.NewPipeline(guard, flt, auth, dnsCache, res, collector, cfg.Cache.Enabled, cfg.DNS.MaxInflight)
			pipe.SetLogger(logger.With("component", "pipeline"))
			pipe.SetOutboundDialer(outboundDialer)
			pipe.SetAAAAPolicy(cfg.DNS.AAAAPolicy)
			dnsSrv := server.New(cfg.DNS, pipe, logger.With("component", "dns"))
			if err := dnsSrv.Start(ctx); err != nil {
				return fmt.Errorf("start DNS listeners: %w", err)
			}

			// 4. Clustering / Replication
			clusterMgr := cluster.New(
				cfg.Node,
				cfg.Cluster,
				st,
				metricsAdapter{stats: collector, auth: auth, flt: flt},
				func(rctx context.Context) error {
					if err := auth.Reload(rctx); err != nil {
						return err
					}
					if err := flt.Reload(rctx); err != nil {
						return err
					}
					res.InvalidateClientUpstreams()
					dnsCache.Flush()
					return nil
				},
				version,
				logger.With("component", "cluster"),
			)
			clusterMgr.Start(ctx)

			// 5. REST API + WebSocket + Embedded Angular UI
			var apiSrv *api.Server
			if cfg.API.Enabled {
				apiSrv = api.New(api.Dependencies{
					Config:     cfg,
					Store:      st,
					Authority:  auth,
					Filter:     flt,
					Cache:      dnsCache,
					Resolver:   res,
					Guard:      guard,
					Stats:      collector,
					Cluster:            clusterMgr,
					DoHHandler:         dnsSrv.DoHHandler(),
					OnAAAAPolicyChange: pipe.SetAAAAPolicy,
					Version:            version,
					Logger:     logger.With("component", "api"),
				})
				if err := apiSrv.Start(ctx); err != nil {
					return fmt.Errorf("start API server: %w", err)
				}
			}

			// Notify systemd READY=1 immediately once DNS and API listeners are bound (no-op on OpenRC/rc.d/Windows).
			if sent, nerr := sysnotify.NotifyReady(); nerr != nil {
				logger.Warn("sd_notify READY=1 failed", "err", nerr)
			} else if sent {
				logger.Info("sd_notify READY=1 sent")
			}

			// Compile saved disk blocklists in the background while DNS is already serving fail-open.
			go func() {
				if err := flt.Reload(ctx); err != nil {
					logger.Warn("initial background filter reload error", "err", err)
					flt.SetLoading(false)
				}
				flt.StartAutoUpdater(ctx)
			}()

			// Hot-reload on SIGHUP (Unix) without dropping DNS queries.
			watchReloadSignal(func() {
				logger.Info("SIGHUP received: hot-reloading configuration, zones, and blocklists")
				reloaded, err := config.Load(*cfgPath)
				if err != nil {
					logger.Error("hot-reload config failed", "err", err)
					return
				}
				guard.UpdateConfig(reloaded.Security)
				_ = res.UpdateConfig(reloaded.Resolver)
				_ = flt.UpdateConfig(ctx, reloaded.Filter)
				_ = auth.UpdateConfig(ctx, reloaded.Authority)
				dnsSrv.ReloadTLS()
				dnsCache.Flush()
				logger.Info("hot-reload complete")
			})

			logger.Info("Vortex DNS Server ready",
				"version", version,
				"node_id", cfg.Node.ID,
				"udp", cfg.DNS.ListenUDP,
				"tcp", cfg.DNS.ListenTCP,
				"api", cfg.API.Listen,
				"zones", auth.ZoneCount(),
				"filter_rules", flt.RuleCount(),
			)

			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
			sig := <-sigCh
			logger.Info("shutdown signal received", "signal", sig.String())

			cancel()
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer shutdownCancel()

			if apiSrv != nil {
				_ = apiSrv.Shutdown(shutdownCtx)
			}
			_ = dnsSrv.Shutdown(shutdownCtx)
			logger.Info("Vortex DNS Server stopped cleanly")
			return nil
		},
	}

	cmd.Flags().StringVar(&flagUDP, "listen-udp", "", "Override UDP listen address (e.g. :53)")
	cmd.Flags().StringVar(&flagTCP, "listen-tcp", "", "Override TCP listen address (e.g. :53)")
	cmd.Flags().StringVar(&flagAPI, "api-listen", "", "Override REST API / Web UI listen address (e.g. :8080)")
	return cmd
}

func newCheckConfigCmd(cfgPath *string) *cobra.Command {
	return &cobra.Command{
		Use:   "check-config",
		Short: "Validate configuration file and environment overrides",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			fmt.Printf("Configuration OK (%s)\n", *cfgPath)
			fmt.Printf("  Node:     %s (%s)\n", cfg.Node.ID, cfg.Node.Name)
			fmt.Printf("  DNS:      UDP=%s TCP=%s DoT=%v DoH=%v DoQ=%v\n",
				cfg.DNS.ListenUDP, cfg.DNS.ListenTCP, cfg.DNS.DoT.Enabled, cfg.DNS.DoH.Enabled, cfg.DNS.DoQ.Enabled)
			fmt.Printf("  Resolver: mode=%s strategy=%s upstreams=%d\n",
				cfg.Resolver.Mode, cfg.Resolver.Strategy, len(cfg.Resolver.Upstreams))
			fmt.Printf("  Cache:    enabled=%v max_memory_mb=%d\n", cfg.Cache.Enabled, cfg.Cache.MaxMemoryMB)
			fmt.Printf("  API:      enabled=%v listen=%s\n", cfg.API.Enabled, cfg.API.Listen)
			return nil
		},
	}
}

func newZoneCmd(cfgPath *string) *cobra.Command {
	zoneCmd := &cobra.Command{
		Use:   "zone",
		Short: "Manage authoritative DNS zones (import / export BIND files)",
	}

	var origin, view string
	importCmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Import an RFC 1035 BIND zone file into Vortex storage",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if origin == "" {
				return fmt.Errorf("--origin is required (e.g. --origin example.com.)")
			}
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			st, err := store.OpenSQLite(cfg.Storage.DSN, 1)
			if err != nil {
				return err
			}
			defer st.Close()

			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()

			eng := authority.New(cfg.Authority, st, slog.Default())
			z, n, err := eng.ImportBIND(context.Background(), origin, view, f)
			if err != nil {
				return err
			}
			fmt.Printf("Imported zone %s (id=%d, serial=%d, records=%d)\n", z.Name, z.ID, z.Serial, n)
			return nil
		},
	}
	importCmd.Flags().StringVar(&origin, "origin", "", "Zone origin FQDN (e.g. example.com.)")
	importCmd.Flags().StringVar(&view, "view", "", "Optional split-horizon view name")

	var exportView string
	exportCmd := &cobra.Command{
		Use:   "export <zone-name>",
		Short: "Export a zone in standard BIND master file syntax to stdout",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			st, err := store.OpenSQLite(cfg.Storage.DSN, 1)
			if err != nil {
				return err
			}
			defer st.Close()

			name := strings.ToLower(args[0])
			if !strings.HasSuffix(name, ".") {
				name += "."
			}
			z, err := st.GetZoneByName(context.Background(), name, exportView)
			if err != nil {
				return err
			}
			eng := authority.New(cfg.Authority, st, slog.Default())
			out, err := eng.ExportBIND(context.Background(), z.ID)
			if err != nil {
				return err
			}
			fmt.Print(out)
			return nil
		},
	}
	exportCmd.Flags().StringVar(&exportView, "view", "", "Optional split-horizon view name")

	zoneCmd.AddCommand(importCmd, exportCmd)
	return zoneCmd
}

func newUserCmd(cfgPath *string) *cobra.Command {
	userCmd := &cobra.Command{
		Use:   "user",
		Short: "Manage Vortex API/UI users",
	}

	var username, password, role string
	var passwordStdin bool
	addCmd := &cobra.Command{
		Use:   "add [username]",
		Short: "Create a new admin or readonly user with bcrypt password hash",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if username == "" && len(args) == 1 {
				username = args[0]
			}
			username = strings.TrimSpace(username)
			if username == "" {
				return fmt.Errorf("--username (or positional username argument) is required")
			}
			if passwordStdin {
				raw, err := io.ReadAll(io.LimitReader(bufio.NewReader(os.Stdin), 4096))
				if err != nil {
					return fmt.Errorf("read password from stdin: %w", err)
				}
				password = strings.TrimRight(string(raw), "\r\n")
			}
			if len(password) < 8 {
				return fmt.Errorf("password must be at least 8 characters")
			}
			cfg, err := config.Load(*cfgPath)
			if err != nil {
				return err
			}
			st, err := store.OpenSQLite(cfg.Storage.DSN, 1)
			if err != nil {
				return err
			}
			defer st.Close()

			hash, err := api.HashPassword(password)
			if err != nil {
				return err
			}
			u := &store.User{
				Username:     username,
				PasswordHash: hash,
				Role:         role,
			}
			if err := st.CreateUser(context.Background(), u); err != nil {
				return err
			}
			fmt.Printf("Created user %q (id=%d, role=%s)\n", u.Username, u.ID, u.Role)
			return nil
		},
	}
	addCmd.Flags().StringVarP(&username, "username", "u", "", "Username to create")
	addCmd.Flags().StringVarP(&password, "password", "p", "", "User password (min 8 chars; prefer --password-stdin)")
	addCmd.Flags().BoolVar(&passwordStdin, "password-stdin", false, "Read password from stdin without echoing in argv")
	addCmd.Flags().StringVar(&role, "role", "admin", "Role: admin or readonly")

	userCmd.AddCommand(addCmd)
	return userCmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print Vortex version and build information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("vortex %s (commit=%s built=%s %s %s/%s)\n",
				version, commit, buildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		},
	}
}

func buildLogger(node config.NodeConfig) *slog.Logger {
	var level slog.Level
	switch strings.ToLower(node.LogLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	if strings.EqualFold(node.LogFormat, "text") {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}
