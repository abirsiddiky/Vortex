# Vortex Installer — Cross-OS Testing Matrix

Use this matrix to validate `install/install.sh` and `install/uninstall.sh` on clean cloud VMs across all four primary targets.

## Matrix

| OS | (a) Fresh + Hostname + Recursive | (b) Fresh + No Hostname + Forwarding | (c) Re-run (Upgrade Path) | (d) Uninstall (`Yes`) | (e) Post-Uninstall Clean Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Alpine 3.19** (OpenRC, ash, musl) | `sh install.sh --hostname=dns.example.com --mode=recursive --yes` | `sh install.sh --no-hostname --mode=forwarding --yes` | Re-run `install.sh`, pick `u` (upgrade): verify `vortex.yaml.vortex-bak-*` and `vortex.db` preserved | `vortex-uninstall` → type `Yes` (verify `yes`/`y`/empty cancels with exit 1) | No `/etc/vortex`, `/var/lib/vortex`, `/etc/init.d/vortex`, `vortex` user, or cron tag; `dig example.com` resolves |
| **Rocky Linux 9.1+** (systemd, dnf, firewalld, SELinux) | `sh install.sh --hostname=dns.example.com --mode=recursive --yes` | `sh install.sh --no-hostname --mode=forwarding --yes` | Re-run `install.sh` → upgrade preserves `vortex.yaml`, restarts cleanly, zero AVC denials | `vortex-uninstall` → type `Yes` | No systemd units/timers, firewalld ports closed, SELinux boolean restored, `vortex` user gone, `dig example.com` resolves |
| **Debian 13 (trixie)** (systemd, apt, ufw/nft) | `sh install.sh --hostname=dns.example.com --mode=recursive --yes` | `sh install.sh --no-hostname --mode=forwarding --yes` | Re-run `install.sh` → upgrade preserves config/data, `systemd-resolved` drop-in intact | `vortex-uninstall` → type `Yes` | `systemd-resolved` drop-in removed and restarted, no `/etc/vortex`, no timer, `getent hosts example.com` resolves |
| **FreeBSD 15.0-RELEASE** (rc.d, pkg, base sh, pf) | `sh install.sh --hostname=dns.example.com --mode=recursive --yes` | `sh install.sh --no-hostname --mode=forwarding --yes` | Re-run `install.sh` → upgrade preserves `/usr/local/etc/vortex/vortex.yaml` and `/var/db/vortex` | `vortex-uninstall` → type `Yes` | `sysrc -n vortex_enable` unset, `/usr/local/etc/rc.d/vortex` gone, `mac_portacl` lines stripped, `pf` block stripped, `drill example.com` resolves |

---

## Verification Commands per OS

### 1. Installed Correctly

#### Alpine 3.19
```sh
rc-service vortex status
ss -tulnp | grep -E ':(53|80|443|853|8080)\b'
dig @127.0.0.1 example.com +short
curl -fsS http://127.0.0.1:8080/healthz
# If hostname configured:
rc-service caddy status
curl -fsS "https://<hostname>/dns-query?dns=AAABAAABAAAAAAAAA2V4YW1wbGUDY29tAAABAAE" | wc -c
openssl s_client -connect <hostname>:853 -servername <hostname> -brief </dev/null
```

#### Rocky Linux 9
```sh
systemctl status vortex --no-pager
ss -tulnp | grep -E ':(53|80|443|853|8080)\b'
dig @127.0.0.1 example.com +short
curl -fsS http://127.0.0.1:8080/healthz
firewall-cmd --list-ports
getenforce
ausearch -m avc -ts recent | grep -i vortex || echo "no AVC denials"
systemctl list-timers vortex-cert-sync.timer --no-pager
```

#### Debian 13 (trixie)
```sh
systemctl status vortex --no-pager
ss -tulnp | grep -E ':(53|80|443|853|8080)\b'
dig @127.0.0.1 example.com +short
curl -fsS http://127.0.0.1:8080/healthz
ufw status 2>/dev/null || true
```

#### FreeBSD 15.0
```sh
service vortex status
sockstat -4 -6 -l | grep -E ':(53|80|443|853|8080)\b'
drill @127.0.0.1 example.com
fetch -q -o - http://127.0.0.1:8080/healthz
sysctl security.mac.portacl.rules
pfctl -sr 2>/dev/null | grep -E 'port (= )?(53|80|443|853|8080)' || true
```

### 2. Completely Removed (Post-Uninstall)

#### Linux (Alpine / Rocky / Debian)
```sh
ls -la /usr/local/bin/vortex /usr/local/bin/vortex-uninstall /etc/vortex /var/lib/vortex /var/log/vortex /usr/local/lib/vortex 2>&1
getent passwd vortex || echo "user removed"
# Init & scheduler checks:
systemctl list-unit-files | grep vortex || true     # Rocky / Debian
ls /etc/init.d/vortex 2>&1 || true                  # Alpine
crontab -l 2>/dev/null | grep vortex-cert-sync || echo "cron clean"
# Firewall & SELinux checks:
firewall-cmd --list-ports 2>/dev/null || true
ufw status 2>/dev/null || true
# Host DNS still resolves:
getent hosts example.com || dig example.com +short
```

#### FreeBSD 15.0
```sh
ls -la /usr/local/bin/vortex /usr/local/bin/vortex-uninstall /usr/local/etc/vortex /var/db/vortex /var/log/vortex /usr/local/libexec/vortex /usr/local/etc/rc.d/vortex 2>&1
pw usershow vortex 2>&1 || echo "user removed"
sysrc -n vortex_enable 2>&1 || echo "rcvar removed"
grep vortex-managed /boot/loader.conf /etc/sysctl.conf 2>/dev/null || echo "tunables clean"
grep "BEGIN VORTEX DNS RULES" /etc/pf.conf 2>/dev/null || echo "pf clean"
crontab -l 2>/dev/null | grep vortex-cert-sync || echo "cron clean"
drill example.com
```
