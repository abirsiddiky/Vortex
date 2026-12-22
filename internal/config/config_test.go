package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config should be valid: %v", err)
	}
}

func TestLoadYAMLAndEnvOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vortex.yaml")
	content := `
node:
  id: "test-node"
  log_level: "debug"
dns:
  listen_udp: "127.0.0.1:15353"
  listen_tcp: "127.0.0.1:15353"
cache:
  max_memory_mb: 64
resolver:
  mode: "recursive"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VORTEX_API_LISTEN", "127.0.0.1:18080")
	t.Setenv("VORTEX_FILTER_BLOCK_MODE", "nxdomain")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Node.ID != "test-node" {
		t.Fatalf("expected node id test-node, got %s", cfg.Node.ID)
	}
	if cfg.API.Listen != "127.0.0.1:18080" {
		t.Fatalf("expected env override for api listen, got %s", cfg.API.Listen)
	}
	if cfg.Filter.BlockMode != "nxdomain" {
		t.Fatalf("expected nxdomain, got %s", cfg.Filter.BlockMode)
	}
	if cfg.Resolver.Mode != "recursive" {
		t.Fatalf("expected recursive mode, got %s", cfg.Resolver.Mode)
	}
}

func TestValidateRejectsBadCIDR(t *testing.T) {
	cfg := Default()
	cfg.Security.DenyCIDRs = []string{"not-a-cidr"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}
