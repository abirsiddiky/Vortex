#!/bin/sh
# Vortex DNS Server — Production POSIX Uninstaller
# Reads the install manifest, safely removes only Vortex-owned artifacts,
# restores pre-existing system configuration, and verifies host DNS still works.
# Strict POSIX sh: zero bashisms, safe for Alpine ash, dash, and FreeBSD /bin/sh.

set -eu

# ==============================================================================
# CONSTANTS & CLI OPTIONS
# ==============================================================================
INSTALL_LOG="/var/log/vortex-install.log"
CRON_MARKER="vortex-cert-sync"
PF_BEGIN_MARKER="# BEGIN VORTEX DNS RULES"
PF_END_MARKER="# END VORTEX DNS RULES"

OPT_YES_SURE=0
OPT_DRY_RUN=0
OPT_PRINT_OS_INFO=0

# Platform detection
OS_FAMILY=""
DISTRO=""
INIT=""
PKG=""
FIREWALL=""
ARCH=""

# OS-specific paths (exact mirror of install.sh; used to build the deletion allow-list)
BIN_PATH="/usr/local/bin/vortex"
UNINSTALL_BIN="/usr/local/bin/vortex-uninstall"
CONF_DIR="/etc/vortex"
DATA_DIR="/var/lib/vortex"
LOG_DIR="/var/log/vortex"
LIB_DIR="/usr/local/lib/vortex"
UNIT_PATH=""
MANIFEST_FILE=""
CADDY_DIR="/etc/caddy"

TEMP_FILES=""

C_RESET=""
C_BOLD=""
C_GREEN=""
C_YELLOW=""
C_RED=""
C_CYAN=""

setup_colors() {
	if [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ]; then
		C_RESET=$(printf '\033[0m')
		C_BOLD=$(printf '\033[1m')
		C_GREEN=$(printf '\033[32m')
		C_YELLOW=$(printf '\033[33m')
		C_RED=$(printf '\033[31m')
		C_CYAN=$(printf '\033[36m')
	fi
}

log_info() { printf '%s[INFO]%s %s\n' "$C_CYAN" "$C_RESET" "$1"; }
log_ok()   { printf '%s[ OK ]%s %s\n' "$C_GREEN" "$C_RESET" "$1"; }
log_warn() { printf '%s[WARN]%s %s\n' "$C_YELLOW" "$C_RESET" "$1" >&2; }
log_err()  { printf '%s[ERR ]%s %s\n' "$C_RED" "$C_RESET" "$1" >&2; }

have_cmd() { command -v "$1" >/dev/null 2>&1; }

make_temp_file() {
	_t=""
	if have_cmd mktemp; then
		_t=$(mktemp "${TMPDIR:-/tmp}/vortex-uninst.XXXXXX")
	else
		_t="${TMPDIR:-/tmp}/vortex-uninst.$$.$(date '+%s')"
		: >"$_t"
	fi
	chmod 0600 "$_t"
	TEMP_FILES="${TEMP_FILES} $_t"
	printf '%s' "$_t"
}

cleanup_temps() {
	for _tf in $TEMP_FILES; do
		if [ -n "$_tf" ] && [ -e "$_tf" ]; then
			rm -f "$_tf" 2>/dev/null || true
		fi
	done
}

trap cleanup_temps EXIT INT TERM

run_cmd() {
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] $*"
		return 0
	fi
	"$@"
}

# ==============================================================================
# OS ABSTRACTION LAYER
# ==============================================================================
detect_platform() {
	_un_s=$(uname -s)
	_un_m=$(uname -m)

	case "$_un_s" in
		Linux) OS_FAMILY="linux" ;;
		FreeBSD)
			OS_FAMILY="freebsd"
			DISTRO="freebsd"
			INIT="rcd"
			PKG="pkg"
			;;
		*)
			log_err "Unsupported OS: ${_un_s}"
			exit 1
			;;
	esac

	case "$_un_m" in
		x86_64|amd64) ARCH="amd64" ;;
		aarch64|arm64) ARCH="arm64" ;;
		armv7l|armv7|armhf) ARCH="armv7" ;;
		*) ARCH="$_un_m" ;;
	esac

	if [ "$OS_FAMILY" = "linux" ]; then
		_os_id=""
		if [ -f /etc/os-release ]; then
			_os_id=$(sed -n 's/^ID=//p' /etc/os-release | head -n 1 | tr -d '"')
		fi
		case "$_os_id" in
			alpine) DISTRO="alpine" ;;
			rocky|almalinux|rhel|centos|fedora|ol) DISTRO="rhel-family" ;;
			debian|ubuntu|raspbian|linuxmint) DISTRO="debian-family" ;;
			arch|manjaro) DISTRO="arch" ;;
			*) DISTRO="linux-unknown" ;;
		esac

		if [ -d /run/systemd/system ] && have_cmd systemctl; then
			INIT="systemd"
		elif have_cmd rc-service && have_cmd rc-update; then
			INIT="openrc"
		else
			INIT="unknown"
		fi

		if have_cmd apk; then PKG="apk"
		elif have_cmd dnf; then PKG="dnf"
		elif have_cmd apt-get; then PKG="apt"
		elif have_cmd pacman; then PKG="pacman"
		else PKG="none"
		fi
	fi

	FIREWALL="none"
	if [ "$OS_FAMILY" = "freebsd" ]; then
		if have_cmd pfctl && pfctl -s info 2>/dev/null | grep -i "Status: Enabled" >/dev/null 2>&1; then
			FIREWALL="pf"
		elif have_cmd ipfw && ipfw list >/dev/null 2>&1; then
			FIREWALL="ipfw"
		fi
	else
		if have_cmd firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
			FIREWALL="firewalld"
		elif have_cmd ufw && ufw status 2>/dev/null | grep -i "Status: active" >/dev/null 2>&1; then
			FIREWALL="ufw"
		fi
	fi

	if [ "$OS_FAMILY" = "freebsd" ]; then
		BIN_PATH="/usr/local/bin/vortex"
		UNINSTALL_BIN="/usr/local/bin/vortex-uninstall"
		CONF_DIR="/usr/local/etc/vortex"
		DATA_DIR="/var/db/vortex"
		LOG_DIR="/var/log/vortex"
		LIB_DIR="/usr/local/libexec/vortex"
		UNIT_PATH="/usr/local/etc/rc.d/vortex"
		CADDY_DIR="/usr/local/etc/caddy"
	else
		BIN_PATH="/usr/local/bin/vortex"
		UNINSTALL_BIN="/usr/local/bin/vortex-uninstall"
		CONF_DIR="/etc/vortex"
		DATA_DIR="/var/lib/vortex"
		LOG_DIR="/var/log/vortex"
		LIB_DIR="/usr/local/lib/vortex"
		if [ "$INIT" = "systemd" ]; then
			UNIT_PATH="/etc/systemd/system/vortex.service"
		else
			UNIT_PATH="/etc/init.d/vortex"
		fi
		CADDY_DIR="/etc/caddy"
	fi
	MANIFEST_FILE="${CONF_DIR}/install-manifest"
}

svc_stop() {
	_st_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_stop ${_st_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl stop "$_st_name" 2>/dev/null || true ;;
		openrc) rc-service "$_st_name" stop 2>/dev/null || true ;;
		rcd) service "$_st_name" stop 2>/dev/null || true ;;
	esac
}

svc_disable() {
	_sd_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_disable ${_sd_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl disable "$_sd_name" 2>/dev/null || true ;;
		openrc) rc-update del "$_sd_name" default 2>/dev/null || true ;;
		rcd) sysrc -x "${_sd_name}_enable" 2>/dev/null || true ;;
	esac
}

svc_restart() {
	_sr_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_restart ${_sr_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl restart "$_sr_name" 2>/dev/null || true ;;
		openrc) rc-service "$_sr_name" restart 2>/dev/null || true ;;
		rcd) service "$_sr_name" restart 2>/dev/null || true ;;
	esac
}

svc_reload() {
	_sl_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_reload ${_sl_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl reload "$_sl_name" 2>/dev/null || systemctl restart "$_sl_name" 2>/dev/null || true ;;
		openrc) rc-service "$_sl_name" reload 2>/dev/null || rc-service "$_sl_name" restart 2>/dev/null || true ;;
		rcd) service "$_sl_name" reload 2>/dev/null || service "$_sl_name" restart 2>/dev/null || true ;;
	esac
}

pkg_remove() {
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] pkg_remove (${PKG}): $*"
		return 0
	fi
	case "$PKG" in
		apk) apk del "$@" >/dev/null 2>&1 || true ;;
		dnf) dnf -y remove "$@" >/dev/null 2>&1 || true ;;
		apt) DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq "$@" >/dev/null 2>&1 || true ;;
		pacman) pacman -Rns --noconfirm "$@" >/dev/null 2>&1 || true ;;
		pkg) ASSUME_ALWAYS_YES=yes pkg delete -y -q "$@" >/dev/null 2>&1 || true ;;
	esac
}

user_delete() {
	_ud_user=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] delete user/group ${_ud_user}"
		return 0
	fi
	case "$DISTRO" in
		alpine)
			deluser "$_ud_user" 2>/dev/null || true
			delgroup "$_ud_user" 2>/dev/null || true
			;;
		freebsd)
			pw userdel "$_ud_user" 2>/dev/null || true
			pw groupdel "$_ud_user" 2>/dev/null || true
			;;
		*)
			userdel "$_ud_user" 2>/dev/null || true
			groupdel "$_ud_user" 2>/dev/null || true
			;;
	esac
}

dns_works() {
	if have_cmd dig; then
		dig +short +time=3 +tries=1 example.com A 2>/dev/null | grep -E '^[0-9]+\.' >/dev/null 2>&1 && return 0
	fi
	if have_cmd drill; then
		drill -Q example.com A 2>/dev/null | grep -E '^[0-9]+\.' >/dev/null 2>&1 && return 0
	fi
	if have_cmd getent; then
		getent hosts example.com >/dev/null 2>&1 && return 0
	fi
	if have_cmd host; then
		host -W 3 example.com >/dev/null 2>&1 && return 0
	fi
	return 1
}

# ==============================================================================
# STRICT PATH ALLOW-LIST SAFETY GUARD
# ==============================================================================
# Never rm -rf any path unless it is non-empty, absolute, never a root/system dir,
# AND explicitly matches one of the exact Vortex-owned paths or subpaths.
is_allowed_delete_path() {
	_p=$1
	if [ -z "$_p" ]; then
		return 1
	fi
	case "$_p" in
		/|/etc|/var|/var/lib|/var/db|/var/log|/usr|/usr/local|/usr/local/bin|/usr/local/lib|/usr/local/libexec|/usr/local/etc|/home|/boot|/root|/tmp)
			return 1
			;;
	esac
	case "$_p" in
		"$CONF_DIR"|"$CONF_DIR"/*|\
		"$DATA_DIR"|"$DATA_DIR"/*|\
		"$LOG_DIR"|"$LOG_DIR"/*|\
		"$LIB_DIR"|"$LIB_DIR"/*|\
		"$BIN_PATH"|"$UNINSTALL_BIN"|"$INSTALL_LOG"|\
		"$UNIT_PATH"|\
		/etc/systemd/system/vortex.service|\
		/etc/systemd/system/vortex-cert-sync.service|\
		/etc/systemd/system/vortex-cert-sync.timer|\
		/etc/init.d/vortex|\
		/usr/local/etc/rc.d/vortex|\
		"$CADDY_DIR"/vortex.d|"$CADDY_DIR"/vortex.d/*|\
		/etc/caddy/vortex.d|/etc/caddy/vortex.d/*|\
		/usr/local/etc/caddy/vortex.d|/usr/local/etc/caddy/vortex.d/*|\
		/etc/systemd/resolved.conf.d/vortex.conf|\
		/etc/systemd/resolved.conf.d/vortex-dns.conf|\
		/etc/NetworkManager/conf.d/99-vortex-dns.conf)
			return 0
			;;
	esac
	return 1
}

safe_rm_rf() {
	_target=${1:?safe_rm_rf requires non-empty path}
	if ! is_allowed_delete_path "$_target"; then
		log_err "SAFETY BLOCK: refused to delete non-allowlisted path '${_target}'"
		return 1
	fi
	if [ ! -e "$_target" ] && [ ! -L "$_target" ]; then
		return 0
	fi
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] rm -rf ${_target}"
		return 0
	fi
	rm -rf "$_target"
}

# ==============================================================================
# MANIFEST READ HELPERS
# ==============================================================================
manifest_get_first() {
	_mg_key=$1
	if [ -f "$MANIFEST_FILE" ]; then
		sed -n "s/^${_mg_key}=//p" "$MANIFEST_FILE" | head -n 1
	fi
}

manifest_has_key() {
	_mh_key=$1
	[ -f "$MANIFEST_FILE" ] && grep -E "^${_mh_key}=" "$MANIFEST_FILE" >/dev/null 2>&1
}

# ==============================================================================
# CLI PARSING
# ==============================================================================
usage() {
	cat <<'EOF'
Vortex DNS Server Uninstaller (POSIX sh)

Usage:
  uninstall.sh [OPTIONS]

Options:
  --yes-i-am-sure    Skip interactive "Yes" confirmation (automation)
  --dry-run          Print every removal action without modifying the system
  --print-os-info    Print detected OS/init/firewall/paths and exit
  --help             Show this help text
EOF
}

parse_args() {
	while [ $# -gt 0 ]; do
		case "$1" in
			--yes-i-am-sure) OPT_YES_SURE=1 ;;
			--dry-run) OPT_DRY_RUN=1 ;;
			--print-os-info) OPT_PRINT_OS_INFO=1 ;;
			--help|-h) usage; exit 0 ;;
			*)
				log_err "Unknown option: $1"
				usage >&2
				exit 1
				;;
		esac
		shift
	done
}

ensure_root() {
	if [ "$(id -u)" -eq 0 ] || [ "$OPT_PRINT_OS_INFO" -eq 1 ]; then
		return 0
	fi
	if [ -r "$0" ]; then
		if have_cmd sudo; then
			exec sudo sh "$0" "$@"
		elif have_cmd doas; then
			exec doas sh "$0" "$@"
		fi
	fi
	log_err "This uninstaller must be run as root."
	exit 1
}

# ==============================================================================
# REMOVAL STEPS
# ==============================================================================
remove_caddy_config_and_optionally_caddy() {
	_snip=$(manifest_get_first "CADDY_SNIPPET")
	_imp_file=$(manifest_get_first "CADDY_IMPORT_FILE")
	_imp_line=$(manifest_get_first "CADDY_IMPORT_LINE")
	_caddy_by_us=$(manifest_get_first "CADDY_INSTALLED_BY_US")

	if [ -n "$_snip" ]; then
		safe_rm_rf "$_snip"
		safe_rm_rf "$(dirname "$_snip")"
		log_ok "Removed Vortex Caddy snippet directory"
	else
		for _d in "${CADDY_DIR}/vortex.d" /etc/caddy/vortex.d /usr/local/etc/caddy/vortex.d; do
			if [ -d "$_d" ]; then
				safe_rm_rf "$_d"
			fi
		done
	fi

	if [ -n "$_imp_file" ] && [ -n "$_imp_line" ] && [ -f "$_imp_file" ]; then
		if [ "$OPT_DRY_RUN" -eq 0 ]; then
			_tmp=$(make_temp_file)
			grep -Fvx "$_imp_line" "$_imp_file" >"$_tmp" || true
			mv "$_tmp" "$_imp_file"
			if have_cmd caddy && caddy validate --config "$_imp_file" >/dev/null 2>&1; then
				svc_reload "caddy"
				log_ok "Removed Vortex import line from ${_imp_file} and reloaded Caddy"
			else
				log_warn "Caddy validation failed after removing import line; checking manifest backup..."
				_bak=$(sed -n "s#^BACKUP=\([^|]*\)|${_imp_file}\$#\1#p" "$MANIFEST_FILE" 2>/dev/null | head -n 1 || true)
				if [ -n "$_bak" ] && [ -f "$_bak" ]; then
					cp -p "$_bak" "$_imp_file"
					svc_reload "caddy"
					log_ok "Restored ${_imp_file} from backup"
				fi
			fi
		else
			log_info "[dry-run] remove '${_imp_line}' from ${_imp_file} and reload Caddy"
		fi
	fi

	if [ "$_caddy_by_us" = "pkg" ] || [ "$_caddy_by_us" = "binary" ]; then
		_rm_caddy="No"
		if [ "$OPT_YES_SURE" -eq 0 ] && [ -r /dev/tty ]; then
			printf 'Caddy was installed by the Vortex installer. Remove Caddy too? (Yes/No): ' >/dev/tty
			read -r _rm_caddy </dev/tty || _rm_caddy="No"
		fi
		if [ "$_rm_caddy" = "Yes" ]; then
			svc_stop "caddy"
			svc_disable "caddy"
			if [ "$_caddy_by_us" = "pkg" ]; then
				pkg_remove caddy
			else
				run_cmd rm -f /usr/local/bin/caddy
				_cunit=$(manifest_get_first "CADDY_UNIT")
				if [ -n "$_cunit" ] && [ -f "$_cunit" ]; then
					run_cmd rm -f "$_cunit"
				fi
			fi
			log_ok "Removed Caddy (installed by Vortex)"
		else
			log_info "Kept Caddy installed"
		fi
	fi
}

remove_firewall_rules() {
	if [ ! -f "$MANIFEST_FILE" ]; then
		return 0
	fi
	_fw_reloaded=0
	while IFS='=' read -r _k _v; do
		if [ "$_k" = "FW_RULE" ]; then
			_tool=${_v%%|*}
			_spec=${_v#*|}
			_port=${_spec%%/*}
			_proto=${_spec#*/}
			case "$_tool" in
				firewalld)
					if have_cmd firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
						run_cmd firewall-cmd --permanent --remove-port="${_port}/${_proto}" >/dev/null 2>&1 || true
						_fw_reloaded=1
					fi
					;;
				ufw)
					if have_cmd ufw; then
						run_cmd ufw delete allow "${_port}/${_proto}" >/dev/null 2>&1 || true
					fi
					;;
			esac
		elif [ "$_k" = "PF_BLOCK_FILE" ] && [ -f "$_v" ]; then
			if [ "$OPT_DRY_RUN" -eq 0 ]; then
				_pftmp=$(make_temp_file)
				awk -v b="$PF_BEGIN_MARKER" -v e="$PF_END_MARKER" '
					$0 == b { skip=1; next }
					$0 == e { skip=0; next }
					!skip { print }
				' "$_v" >"$_pftmp"
				if pfctl -nf "$_pftmp" >/dev/null 2>&1; then
					mv "$_pftmp" "$_v"
					pfctl -f "$_v" >/dev/null 2>&1 || true
					log_ok "Removed Vortex rules block from ${_v}"
				fi
			else
				log_info "[dry-run] strip Vortex pf block from ${_v}"
			fi
		fi
	done <"$MANIFEST_FILE"

	if [ "$_fw_reloaded" -eq 1 ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
		firewall-cmd --reload >/dev/null 2>&1 || true
		log_ok "Removed Vortex firewalld rules"
	fi
}

restore_selinux_and_freebsd_tunables() {
	if [ ! -f "$MANIFEST_FILE" ]; then
		return 0
	fi
	while IFS='=' read -r _k _v; do
		case "$_k" in
			SELINUX_BOOL)
				_bname=${_v%%|*}
				_bprev=${_v#*|}
				if have_cmd setsebool; then
					run_cmd setsebool -P "$_bname" "$_bprev" 2>/dev/null || true
					log_ok "Restored SELinux boolean ${_bname}=${_bprev}"
				fi
				;;
			SELINUX_FCONTEXT)
				if have_cmd semanage; then
					run_cmd semanage fcontext -d "$_v" 2>/dev/null || true
				fi
				;;
			SELINUX_PORT)
				_sp_proto=${_v%%|*}
				_sp_port=${_v#*|}
				if have_cmd semanage; then
					run_cmd semanage port -d -t http_port_t -p "$_sp_proto" "$_sp_port" 2>/dev/null || true
				fi
				;;
			MAC_PORTACL_LOADER)
				if [ -f /boot/loader.conf ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
					_ltmp=$(make_temp_file)
					grep -v '# vortex-managed$' /boot/loader.conf >"$_ltmp" || true
					mv "$_ltmp" /boot/loader.conf
					log_ok "Removed vortex-managed mac_portacl line from /boot/loader.conf"
				fi
				;;
			MAC_PORTACL_SYSCTL)
				if [ -f /etc/sysctl.conf ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
					_stmp=$(make_temp_file)
					grep -v '# vortex-managed$' /etc/sysctl.conf >"$_stmp" || true
					mv "$_stmp" /etc/sysctl.conf
					log_ok "Removed vortex-managed mac_portacl lines from /etc/sysctl.conf"
				fi
				;;
		esac
	done <"$MANIFEST_FILE"
}

restore_dns_and_resolv() {
	if [ ! -f "$MANIFEST_FILE" ]; then
		return 0
	fi
	_restart_resolved=0
	while IFS='=' read -r _k _v; do
		case "$_k" in
			RESOLVED_DROPIN)
				safe_rm_rf "$_v"
				_restart_resolved=1
				;;
			LOCAL_UNBOUND_DISABLED)
				if [ "$OS_FAMILY" = "freebsd" ]; then
					run_cmd sysrc local_unbound_enable=YES
					run_cmd service local_unbound start 2>/dev/null || true
					log_ok "Re-enabled FreeBSD local_unbound"
				fi
				;;
			UDHCPC_CONF)
				if [ -f "$_v" ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
					_utmp=$(make_temp_file)
					grep -v '# vortex-managed$' "$_v" >"$_utmp" || true
					mv "$_utmp" "$_v"
				fi
				;;
			FILE)
				if [ "$_v" = "/etc/NetworkManager/conf.d/99-vortex-dns.conf" ]; then
					safe_rm_rf "$_v"
					svc_reload "NetworkManager"
				fi
				;;
			BACKUP)
				_bpath=${_v%%|*}
				_opath=${_v#*|}
				if [ "$_opath" = "/etc/resolv.conf" ] || [ "$_opath" = "/etc/resolvconf.conf" ]; then
					if [ -f "$_bpath" ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
						mv -f "$_bpath" "$_opath"
						log_ok "Restored original ${_opath}"
					fi
				fi
				;;
		esac
	done <"$MANIFEST_FILE"

	if [ "$_restart_resolved" -eq 1 ]; then
		svc_restart "systemd-resolved"
		log_ok "Restored systemd-resolved stub listener"
	fi

	if [ "$OPT_DRY_RUN" -eq 0 ]; then
		if ! dns_works; then
			log_warn "Host DNS resolution check failed after uninstall; adding temporary fallback nameserver 1.1.1.1 to /etc/resolv.conf."
			printf 'nameserver 1.1.1.1\n' >/etc/resolv.conf
		else
			log_ok "Verified host DNS resolution still works"
		fi
	fi
}

# ==============================================================================
# MAIN
# ==============================================================================
main() {
	setup_colors
	parse_args "$@"
	detect_platform

	if [ "$OPT_PRINT_OS_INFO" -eq 1 ]; then
		printf 'OS_FAMILY=%s\nDISTRO=%s\nINIT=%s\nPKG=%s\nFIREWALL=%s\nARCH=%s\nMANIFEST=%s\n' \
			"$OS_FAMILY" "$DISTRO" "$INIT" "$PKG" "$FIREWALL" "$ARCH" "$MANIFEST_FILE"
		exit 0
	fi

	ensure_root "$@"

	printf '%sVortex DNS Uninstaller%s\n\n' "$C_BOLD" "$C_RESET"
	if [ -f "$MANIFEST_FILE" ]; then
		log_info "Using install manifest: ${MANIFEST_FILE}"
	else
		log_warn "Install manifest not found at ${MANIFEST_FILE}; falling back to standard OS paths."
	fi

	printf 'The following Vortex components will be removed:\n'
	printf '  - Service & unit:   %s\n' "$UNIT_PATH"
	printf '  - Binary:           %s and %s\n' "$BIN_PATH" "$UNINSTALL_BIN"
	printf '  - Config & TLS:     %s\n' "$CONF_DIR"
	printf '  - Data & databases: %s\n' "$DATA_DIR"
	printf '  - Logs:             %s and %s\n' "$LOG_DIR" "$INSTALL_LOG"
	printf '  - Helper scripts:   %s\n' "$LIB_DIR"
	printf '  - Cert-sync schedule, Caddy snippet, and Vortex-added firewall/SELinux/DNS changes\n\n'

	if [ "$OPT_YES_SURE" -eq 0 ]; then
		if [ ! -r /dev/tty ]; then
			log_err "No interactive terminal available. Pass --yes-i-am-sure for unattended uninstall."
			exit 1
		fi
		printf 'This will permanently remove Vortex and ALL its data (config, database, query logs, certificates). Do you want to continue? (Yes/No): ' >/dev/tty
		_confirm=""
		read -r _confirm </dev/tty || _confirm=""
		if [ "$_confirm" != "Yes" ]; then
			printf 'Cancelled. Nothing was changed.\n'
			exit 1
		fi
	fi

	# 1. Stop and disable Vortex service & cert-sync schedule
	svc_stop "vortex"
	svc_disable "vortex"
	if [ "$INIT" = "systemd" ]; then
		if [ "$OPT_DRY_RUN" -eq 0 ]; then
			systemctl disable --now vortex-cert-sync.timer >/dev/null 2>&1 || true
		fi
		safe_rm_rf "/etc/systemd/system/vortex-cert-sync.timer"
		safe_rm_rf "/etc/systemd/system/vortex-cert-sync.service"
	else
		if [ "$OPT_DRY_RUN" -eq 0 ] && have_cmd crontab; then
			_ctmp=$(make_temp_file)
			crontab -l 2>/dev/null | grep -v "# ${CRON_MARKER}$" >"$_ctmp" || true
			crontab "$_ctmp" 2>/dev/null || true
		fi
	fi
	safe_rm_rf "$UNIT_PATH"
	if [ "$INIT" = "systemd" ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
		systemctl daemon-reload 2>/dev/null || true
	fi
	log_ok "Stopped and removed Vortex service and cert-sync schedule"

	# 2. Caddy snippet & optional Caddy removal
	remove_caddy_config_and_optionally_caddy

	# 3. Firewall, SELinux, FreeBSD portacl, and resolver restoration (must run BEFORE deleting manifest!)
	remove_firewall_rules
	restore_selinux_and_freebsd_tunables
	restore_dns_and_resolv

	_delete_user=0
	if manifest_has_key "USER_CREATED"; then
		_delete_user=1
	fi

	# 4. Remove Vortex binaries, helpers, data, logs, and config (including manifest last)
	safe_rm_rf "$BIN_PATH"
	safe_rm_rf "$LIB_DIR"
	safe_rm_rf "$DATA_DIR"
	safe_rm_rf "$LOG_DIR"
	safe_rm_rf "$INSTALL_LOG"
	safe_rm_rf "$CONF_DIR"
	safe_rm_rf "$UNINSTALL_BIN"
	log_ok "Removed Vortex binary, config, data, helpers, and logs"

	# 5. Remove vortex system user/group only if created by us
	if [ "$_delete_user" -eq 1 ]; then
		user_delete "vortex"
		log_ok "Removed vortex system user and group"
	fi

	printf '\n%sVortex has been completely removed.%s\n' "$C_GREEN" "$C_RESET"
	printf 'Pre-existing system packages, firewalls, and other services were left untouched.\n'
}

main "$@"
