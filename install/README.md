# Vortex DNS — Production Installer & Uninstaller

Self-contained strict POSIX `sh` (`#!/bin/sh`) installer and uninstaller for Vortex DNS. Designed to work identically on **Alpine Linux 3.19** (OpenRC / busybox ash / musl), **Rocky Linux 9** (systemd / dnf / firewalld / SELinux enforcing), **Debian 13 (trixie)** / Ubuntu (systemd / apt), and **FreeBSD 15.0-RELEASE** (rc.d / pkg / base sh / pf / mac_portacl).

## One-Line Install

### Linux (Alpine, Rocky, Debian, Ubuntu, Arch)
```sh
curl -fsSL https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/install.sh | sh
```
*(On minimal Alpine without `curl`, use `wget -qO- https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/install.sh | sh`.)*

### FreeBSD 15.0+
```sh
fetch -o - https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/install.sh | sh
```

### Non-Interactive Example (With Hostname + Recursive DNSSEC)
```sh
curl -fsSL https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/install.sh | sh -s -- \
  --hostname=dns.example.com \
  --mode=recursive \
  --admin-user=admin \
  --yes
```

## CLI Flags (`install.sh`)

| Flag | Description |
| :--- | :--- |
| `--hostname=NAME` | Enable automatic Let's Encrypt HTTPS admin UI, DoH (`/dns-query`), and DoT (`:853`) via Caddy |
| `--no-hostname` | Skip Caddy/TLS; serve DNS on port 53 and admin UI over HTTP `:8080` |
| `--mode=recursive\|forwarding` | Choose root-hints iterative recursive mode (with DNSSEC validation) or encrypted upstream forwarding (default: `forwarding`) |
| `--admin-user=NAME` | Admin account username (3–32 chars, default: `admin`) |
| `--admin-pass-file=PATH` | Read admin password from a root-readable file (never exposed in `ps` or logs) |
| `--use-as-system-resolver` | Point this host's own DNS resolver to `127.0.0.1` after verifying Vortex answers locally |
| `--no-system-resolver` | Leave `/etc/resolv.conf` untouched (default) |
| `--version=TAG` | Install a specific GitHub Release tag (default: `latest`) |
| `--binary-path=PATH` | Install from a local pre-built `vortex` binary (skips download) |
| `--yes` | Run non-interactively using safe defaults |
| `--dry-run` | Print every action without changing the host |
| `--print-os-info` | Print detected OS, init system, package manager, firewall, paths, and port 53 owner |
| `--help` | Print usage |

## Ports Used

| Port | Protocol | Purpose | When Opened |
| :--- | :--- | :--- | :--- |
| `53` | UDP & TCP | Standard DNS server | Always |
| `80` | TCP | Caddy Let's Encrypt HTTP-01 challenge & HTTPS redirect | When `--hostname` is set |
| `443` | TCP | Caddy HTTPS Admin UI, REST API, WebSocket & DoH (`/dns-query`) | When `--hostname` is set |
| `853` | TCP | Vortex native DNS-over-TLS (Android Private DNS) using synced Caddy cert | When `--hostname` is set |
| `8080` | TCP | Vortex Admin UI & REST API (bound to `127.0.0.1:8080` when Caddy is enabled) | Only when `--no-hostname` |
| `8053` | TCP | Internal `127.0.0.1` h2c DoH listener behind Caddy (never exposed publicly) | Local loopback only |

## Uninstall

The installer places a copy of the uninstaller at `/usr/local/bin/vortex-uninstall`:

```sh
sudo vortex-uninstall
```

Or run directly from GitHub:

```sh
curl -fsSL https://raw.githubusercontent.com/abirsiddiky/Vortex/main/install/uninstall.sh | sh
```

You must type the exact case-sensitive word `Yes` to confirm removal (or pass `--yes-i-am-sure` for automation). Only artifacts recorded in the install manifest are removed, and pre-existing services, firewalls, and packages are left intact.
