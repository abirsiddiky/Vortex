#!/bin/sh
# Vortex DNS Server — Production POSIX Installer
# Supports: Alpine Linux 3.19 (OpenRC), Rocky Linux 9 (systemd/SELinux/firewalld),
#           Debian 13+ / Ubuntu (systemd/apt), FreeBSD 15.0 (rc.d/pkg/pf/mac_portacl).
# Strict POSIX sh: zero bashisms, safe for `curl -fsSL URL | sh` and `fetch -o - URL | sh`.

set -eu

# ==============================================================================
# GLOBAL CONSTANTS & DEFAULTS
# ==============================================================================
VORTEX_REPO="abirsiddiky/Vortex"
VORTEX_RELEASE_BASE="https://github.com/${VORTEX_REPO}/releases"
INSTALL_LOG="/var/log/vortex-install.log"
CRON_MARKER="vortex-cert-sync"
PF_BEGIN_MARKER="# BEGIN VORTEX DNS RULES"
PF_END_MARKER="# END VORTEX DNS RULES"
ADMIN_PORT="8080"
DOH_LOCAL_PORT="8053"
DOT_PORT="853"
DNS_PORT="53"

# CLI option state
OPT_HOSTNAME=""
OPT_NO_HOSTNAME=0
OPT_MODE=""
OPT_ADMIN_USER=""
OPT_ADMIN_PASS_FILE=""
OPT_SYSTEM_RESOLVER=""
OPT_VERSION=""
OPT_BINARY_PATH=""
OPT_YES=0
OPT_DRY_RUN=0
OPT_PRINT_OS_INFO=0

# Detected platform state (set once by detect_platform)
OS_FAMILY=""
DISTRO=""
INIT=""
PKG=""
FIREWALL=""
ARCH=""
NOLOGIN_SHELL="/usr/sbin/nologin"

# OS-specific paths (defined once; mirrored in uninstall.sh)
BIN_PATH="/usr/local/bin/vortex"
UNINSTALL_BIN="/usr/local/bin/vortex-uninstall"
CONF_DIR="/etc/vortex"
DATA_DIR="/var/lib/vortex"
LOG_DIR="/var/log/vortex"
LIB_DIR="/usr/local/lib/vortex"
UNIT_PATH=""
MANIFEST_FILE=""
CADDYFILE=""
CADDY_DIR=""
CADDY_USER="caddy"

# Runtime state
CURRENT_STEP="init"
INSTALL_OK=0
TTY_ECHO_DISABLED=0
EXISTING_MODE="fresh"
USE_SYSTEM_RESOLVER=0
SELECTED_MODE="forward"
ADMIN_USER="admin"
ADMIN_PASS=""
SERVER_IPV4=""
SERVER_IPV6=""
TEMP_FILES=""

# Terminal colors (only when stdout is an interactive color terminal)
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

# ==============================================================================
# LOGGING, TRAPS & SAFE CLEANUP
# ==============================================================================
log_raw() {
	if [ "$OPT_DRY_RUN" -eq 0 ] && [ -w "$(dirname "$INSTALL_LOG")" ] 2>/dev/null; then
		printf '%s %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$1" >>"$INSTALL_LOG" 2>/dev/null || true
	fi
}

log_info() {
	printf '%s[INFO]%s %s\n' "$C_CYAN" "$C_RESET" "$1"
	log_raw "INFO: $1"
}

log_ok() {
	printf '%s[ OK ]%s %s\n' "$C_GREEN" "$C_RESET" "$1"
	log_raw "OK: $1"
}

log_warn() {
	printf '%s[WARN]%s %s\n' "$C_YELLOW" "$C_RESET" "$1" >&2
	log_raw "WARN: $1"
}

log_err() {
	printf '%s[ERR ]%s %s\n' "$C_RED" "$C_RESET" "$1" >&2
	log_raw "ERR: $1"
}

register_temp() {
	TEMP_FILES="${TEMP_FILES} $1"
}

restore_tty() {
	if [ "$TTY_ECHO_DISABLED" -eq 1 ]; then
		stty echo </dev/tty 2>/dev/null || true
		TTY_ECHO_DISABLED=0
	fi
}

cleanup_temps() {
	for _tf in $TEMP_FILES; do
		if [ -n "$_tf" ] && [ -e "$_tf" ]; then
			rm -f "$_tf" 2>/dev/null || true
		fi
	done
}

on_exit() {
	_exit_rc=$?
	restore_tty
	cleanup_temps
	if [ "$INSTALL_OK" -eq 0 ] && [ "$_exit_rc" -ne 0 ] && [ "$OPT_PRINT_OS_INFO" -eq 0 ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
		printf '\n' >&2
		log_err "Installation failed during step: ${CURRENT_STEP} (exit code ${_exit_rc})."
		if [ -n "$MANIFEST_FILE" ] && [ -f "$MANIFEST_FILE" ]; then
			log_warn "Partial changes were recorded in ${MANIFEST_FILE}."
			if [ "$OPT_YES" -eq 0 ] && [ -r /dev/tty ]; then
				printf 'Roll back changes made during this run? (y/N): ' >/dev/tty
				_rb=""
				read -r _rb </dev/tty || _rb=""
				case "$_rb" in
					y|Y|yes|YES)
						rollback_from_manifest
						;;
				esac
			fi
		fi
	fi
	exit "$_exit_rc"
}

trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ==============================================================================
# MANIFEST HELPERS
# ==============================================================================
manifest_init() {
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		return 0
	fi
	mkdir -p "$CONF_DIR"
	if [ ! -f "$MANIFEST_FILE" ]; then
		: >"$MANIFEST_FILE"
		chmod 0600 "$MANIFEST_FILE"
		chown 0:0 "$MANIFEST_FILE" 2>/dev/null || true
		manifest_add "MANIFEST_VERSION" "1"
		manifest_add "INSTALLED_AT" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
		manifest_add "OS_FAMILY" "$OS_FAMILY"
		manifest_add "DISTRO" "$DISTRO"
		manifest_add "INIT" "$INIT"
		manifest_add "PKG" "$PKG"
		manifest_add "CONF_DIR" "$CONF_DIR"
		manifest_add "DATA_DIR" "$DATA_DIR"
		manifest_add "LOG_DIR" "$LOG_DIR"
		manifest_add "LIB_DIR" "$LIB_DIR"
		manifest_add "BIN_PATH" "$BIN_PATH"
		manifest_add "UNINSTALL_BIN" "$UNINSTALL_BIN"
	fi
}

manifest_add() {
	_mk=$1
	_mv=$2
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] manifest: ${_mk}=${_mv}"
		return 0
	fi
	mkdir -p "$CONF_DIR"
	if [ -f "$MANIFEST_FILE" ] && grep -Fx "${_mk}=${_mv}" "$MANIFEST_FILE" >/dev/null 2>&1; then
		return 0
	fi
	printf '%s=%s\n' "$_mk" "$_mv" >>"$MANIFEST_FILE"
}

backup_file() {
	_src=$1
	if [ ! -f "$_src" ]; then
		return 0
	fi
	_ts=$(date '+%Y%m%d%H%M%S')
	_dst="${_src}.vortex-bak-${_ts}"
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] backup ${_src} -> ${_dst}"
		return 0
	fi
	cp -p "$_src" "$_dst"
	manifest_add "BACKUP" "${_dst}|${_src}"
	log_info "Backed up ${_src} -> ${_dst}"
}

rollback_from_manifest() {
	log_warn "Rolling back recorded changes from ${MANIFEST_FILE}..."
	svc_stop "vortex" 2>/dev/null || true
	if [ -f "$MANIFEST_FILE" ]; then
		while IFS='=' read -r _rk _rv; do
			case "$_rk" in
				BACKUP)
					_bpath=${_rv%%|*}
					_opath=${_rv#*|}
					if [ -f "$_bpath" ] && [ -n "$_opath" ]; then
						mv -f "$_bpath" "$_opath" 2>/dev/null || true
						log_info "Restored ${_opath}"
					fi
					;;
				RESOLVED_DROPIN)
					if [ -f "$_rv" ]; then
						rm -f "$_rv" 2>/dev/null || true
						svc_restart "systemd-resolved" 2>/dev/null || true
					fi
					;;
			esac
		done <"$MANIFEST_FILE"
	fi
	log_warn "Rollback complete. Review ${INSTALL_LOG} for details."
}

# ==============================================================================
# POSIX UTILITIES (NO GNU-ONLY FLAGS, NO BASHISMS)
# ==============================================================================
run_cmd() {
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] $*"
		return 0
	fi
	"$@"
}

have_cmd() {
	command -v "$1" >/dev/null 2>&1
}

to_lower() {
	printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

make_temp_file() {
	_t=""
	if have_cmd mktemp; then
		_t=$(mktemp "${TMPDIR:-/tmp}/vortex.XXXXXX")
	else
		_t="${TMPDIR:-/tmp}/vortex.$$.$(date '+%s')"
		: >"$_t"
	fi
	chmod 0600 "$_t"
	register_temp "$_t"
	printf '%s' "$_t"
}

gen_random_str() {
	_len=${1:-20}
	LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c "$_len" || true
}

wait_until() {
	_max_sec=$1
	shift
	_elapsed=0
	while [ "$_elapsed" -lt "$_max_sec" ]; do
		if "$@"; then
			return 0
		fi
		sleep 1
		_elapsed=$((_elapsed + 1))
	done
	return 1
}

prompt_tty() {
	_p_text=$1
	_p_def=$2
	if [ "$OPT_YES" -eq 1 ] || [ ! -r /dev/tty ]; then
		printf '%s' "$_p_def"
		return 0
	fi
	printf '%s' "$_p_text" >/dev/tty
	_p_ans=""
	read -r _p_ans </dev/tty || _p_ans=""
	if [ -z "$_p_ans" ]; then
		printf '%s' "$_p_def"
	else
		printf '%s' "$_p_ans"
	fi
}

prompt_secret_tty() {
	_ps_text=$1
	printf '%s' "$_ps_text" >/dev/tty
	TTY_ECHO_DISABLED=1
	stty -echo </dev/tty 2>/dev/null || true
	_ps_val=""
	read -r _ps_val </dev/tty || _ps_val=""
	restore_tty
	printf '\n' >/dev/tty
	printf '%s' "$_ps_val"
}

# ==============================================================================
# OS ABSTRACTION LAYER
# ==============================================================================
detect_platform() {
	_un_s=$(uname -s)
	_un_m=$(uname -m)

	case "$_un_s" in
		Linux)
			OS_FAMILY="linux"
			;;
		FreeBSD)
			OS_FAMILY="freebsd"
			DISTRO="freebsd"
			INIT="rcd"
			PKG="pkg"
			;;
		*)
			log_err "Unsupported operating system: ${_un_s}"
			exit 1
			;;
	esac

	case "$_un_m" in
		x86_64|amd64)
			ARCH="amd64"
			;;
		aarch64|arm64)
			ARCH="arm64"
			;;
		armv7l|armv7|armhf)
			if [ "$OS_FAMILY" = "freebsd" ]; then
				log_err "armv7 is only supported on Linux"
				exit 1
			fi
			ARCH="armv7"
			;;
		*)
			log_err "Unsupported CPU architecture: ${_un_m}"
			exit 1
			;;
	esac

	if [ "$OS_FAMILY" = "linux" ]; then
		_os_id=""
		_os_like=""
		if [ -f /etc/os-release ]; then
			_os_id=$(sed -n 's/^ID=//p' /etc/os-release | head -n 1 | tr -d '"')
			_os_like=$(sed -n 's/^ID_LIKE=//p' /etc/os-release | head -n 1 | tr -d '"')
		fi
		case "$_os_id" in
			alpine)
				DISTRO="alpine"
				;;
			rocky|almalinux|rhel|centos|fedora|ol)
				DISTRO="rhel-family"
				;;
			debian|ubuntu|raspbian|linuxmint)
				DISTRO="debian-family"
				;;
			arch|manjaro|endeavouros)
				DISTRO="arch"
				;;
			*)
				case "$_os_like" in
					*debian*|*ubuntu*) DISTRO="debian-family" ;;
					*rhel*|*fedora*|*centos*) DISTRO="rhel-family" ;;
					*arch*) DISTRO="arch" ;;
					*) DISTRO="linux-unknown" ;;
				esac
				;;
		esac

		if [ -d /run/systemd/system ] && have_cmd systemctl; then
			INIT="systemd"
		elif have_cmd rc-service && have_cmd rc-update; then
			INIT="openrc"
		else
			log_err "Unsupported Linux init system (need systemd or OpenRC)"
			exit 1
		fi

		if have_cmd apk; then
			PKG="apk"
		elif have_cmd dnf; then
			PKG="dnf"
		elif have_cmd apt-get; then
			PKG="apt"
		elif have_cmd pacman; then
			PKG="pacman"
		else
			PKG="none"
		fi
	fi

	# Firewall detection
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
		elif (have_cmd nft && nft list ruleset 2>/dev/null | grep -E "policy drop|policy reject" >/dev/null 2>&1) ||
		     (have_cmd iptables && iptables -S INPUT 2>/dev/null | grep -E "^-P INPUT (DROP|REJECT)" >/dev/null 2>&1); then
			FIREWALL="nft-or-iptables-raw"
		fi
	fi

	# Paths per OS (single source of truth)
	if [ "$OS_FAMILY" = "freebsd" ]; then
		BIN_PATH="/usr/local/bin/vortex"
		UNINSTALL_BIN="/usr/local/bin/vortex-uninstall"
		CONF_DIR="/usr/local/etc/vortex"
		DATA_DIR="/var/db/vortex"
		LOG_DIR="/var/log/vortex"
		LIB_DIR="/usr/local/libexec/vortex"
		UNIT_PATH="/usr/local/etc/rc.d/vortex"
		CADDY_DIR="/usr/local/etc/caddy"
		CADDYFILE="/usr/local/etc/caddy/Caddyfile"
		NOLOGIN_SHELL="/usr/sbin/nologin"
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
		CADDYFILE="/etc/caddy/Caddyfile"
		if [ -x /sbin/nologin ]; then
			NOLOGIN_SHELL="/sbin/nologin"
		elif [ -x /usr/sbin/nologin ]; then
			NOLOGIN_SHELL="/usr/sbin/nologin"
		else
			NOLOGIN_SHELL="/bin/false"
		fi
	fi
	MANIFEST_FILE="${CONF_DIR}/install-manifest"
}

print_os_info() {
	printf 'OS_FAMILY=%s\n' "$OS_FAMILY"
	printf 'DISTRO=%s\n' "$DISTRO"
	printf 'INIT=%s\n' "$INIT"
	printf 'PKG=%s\n' "$PKG"
	printf 'FIREWALL=%s\n' "$FIREWALL"
	printf 'ARCH=%s\n' "$ARCH"
	printf 'BIN_PATH=%s\n' "$BIN_PATH"
	printf 'CONF_DIR=%s\n' "$CONF_DIR"
	printf 'DATA_DIR=%s\n' "$DATA_DIR"
	printf 'LOG_DIR=%s\n' "$LOG_DIR"
	printf 'LIB_DIR=%s\n' "$LIB_DIR"
	printf 'UNIT_PATH=%s\n' "$UNIT_PATH"
	printf 'CADDYFILE=%s\n' "$CADDYFILE"
	printf 'SELINUX=%s\n' "$(get_selinux_mode)"
	printf 'PORT53_OWNER=%s\n' "$(port_owner 53)"
}

get_selinux_mode() {
	if have_cmd getenforce; then
		getenforce 2>/dev/null || printf 'unknown'
	else
		printf 'none'
	fi
}

# --- Package Manager Wrappers ---
pkg_update() {
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] pkg_update (${PKG})"
		return 0
	fi
	case "$PKG" in
		apk) apk update >/dev/null ;;
		dnf) dnf -y makecache >/dev/null ;;
		apt) DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null ;;
		pacman) pacman -Sy --noconfirm >/dev/null ;;
		pkg) ASSUME_ALWAYS_YES=yes pkg update -q >/dev/null ;;
		*) log_warn "No supported package manager detected; skipping pkg_update" ;;
	esac
}

pkg_is_installed() {
	_pi_name=$1
	case "$PKG" in
		apk) apk info -e "$_pi_name" >/dev/null 2>&1 ;;
		dnf) rpm -q "$_pi_name" >/dev/null 2>&1 ;;
		apt) dpkg-query -W -f='${Status}' "$_pi_name" 2>/dev/null | grep -F "install ok installed" >/dev/null 2>&1 ;;
		pacman) pacman -Qi "$_pi_name" >/dev/null 2>&1 ;;
		pkg) pkg info -e "$_pi_name" >/dev/null 2>&1 ;;
		*) return 1 ;;
	esac
}

pkg_install() {
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] pkg_install (${PKG}): $*"
		return 0
	fi
	case "$PKG" in
		apk) apk add --no-cache "$@" >/dev/null ;;
		dnf) dnf -y install "$@" >/dev/null ;;
		apt) DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y -qq "$@" >/dev/null ;;
		pacman) pacman -S --noconfirm --needed "$@" >/dev/null ;;
		pkg) ASSUME_ALWAYS_YES=yes pkg install -y -q "$@" >/dev/null ;;
		*) log_err "Cannot install packages ($*): unknown package manager"; return 1 ;;
	esac
}

pkg_remove() {
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] pkg_remove (${PKG}): $*"
		return 0
	fi
	case "$PKG" in
		apk) apk del "$@" >/dev/null ;;
		dnf) dnf -y remove "$@" >/dev/null ;;
		apt) DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq "$@" >/dev/null ;;
		pacman) pacman -Rns --noconfirm "$@" >/dev/null ;;
		pkg) ASSUME_ALWAYS_YES=yes pkg delete -y -q "$@" >/dev/null ;;
		*) return 1 ;;
	esac
}

# --- User & Group Wrappers ---
user_create() {
	_uc_user=$1
	if id "$_uc_user" >/dev/null 2>&1; then
		log_info "User ${_uc_user} already exists"
		return 0
	fi
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] create system user ${_uc_user}"
		return 0
	fi
	case "$DISTRO" in
		alpine)
			if ! grep -E "^${_uc_user}:" /etc/group >/dev/null 2>&1; then
				addgroup -S "$_uc_user"
				manifest_add "GROUP_CREATED" "$_uc_user"
			fi
			adduser -S -D -H -h "$DATA_DIR" -s "$NOLOGIN_SHELL" -G "$_uc_user" "$_uc_user"
			manifest_add "USER_CREATED" "$_uc_user"
			;;
		freebsd)
			if ! pw groupshow "$_uc_user" >/dev/null 2>&1; then
				pw groupadd "$_uc_user"
				manifest_add "GROUP_CREATED" "$_uc_user"
			fi
			pw useradd "$_uc_user" -g "$_uc_user" -d /nonexistent -s "$NOLOGIN_SHELL" -c "Vortex DNS"
			manifest_add "USER_CREATED" "$_uc_user"
			;;
		*)
			useradd --system --no-create-home --shell "$NOLOGIN_SHELL" --user-group "$_uc_user"
			manifest_add "USER_CREATED" "$_uc_user"
			manifest_add "GROUP_CREATED" "$_uc_user"
			;;
	esac
	log_ok "Created system user ${_uc_user}"
}

user_delete() {
	_ud_user=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] delete user ${_ud_user}"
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

# --- Service Wrappers ---
svc_enable() {
	_se_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_enable ${_se_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl daemon-reload; systemctl enable "$_se_name" >/dev/null 2>&1 ;;
		openrc) rc-update add "$_se_name" default >/dev/null 2>&1 ;;
		rcd) sysrc "${_se_name}_enable=YES" >/dev/null ;;
	esac
}

svc_disable() {
	_sd_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_disable ${_sd_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl disable "$_sd_name" >/dev/null 2>&1 || true ;;
		openrc) rc-update del "$_sd_name" default >/dev/null 2>&1 || true ;;
		rcd) sysrc -x "${_sd_name}_enable" >/dev/null 2>&1 || true ;;
	esac
}

svc_start() {
	_ss_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_start ${_ss_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl start "$_ss_name" ;;
		openrc) rc-service "$_ss_name" start ;;
		rcd) service "$_ss_name" start ;;
	esac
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

svc_restart() {
	_sr_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_restart ${_sr_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl restart "$_sr_name" ;;
		openrc) rc-service "$_sr_name" restart ;;
		rcd) service "$_sr_name" restart ;;
	esac
}

svc_reload() {
	_sl_name=$1
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] svc_reload ${_sl_name}"
		return 0
	fi
	case "$INIT" in
		systemd) systemctl reload "$_sl_name" 2>/dev/null || systemctl kill -s HUP "$_sl_name" ;;
		openrc) rc-service "$_sl_name" reload 2>/dev/null || rc-service "$_sl_name" restart ;;
		rcd) service "$_sl_name" reload 2>/dev/null || service "$_sl_name" restart ;;
	esac
}

svc_is_active() {
	_sa_name=$1
	case "$INIT" in
		systemd) systemctl is-active --quiet "$_sa_name" 2>/dev/null ;;
		openrc) rc-service "$_sa_name" status >/dev/null 2>&1 ;;
		rcd) service "$_sa_name" status >/dev/null 2>&1 ;;
	esac
}

svc_remove_unit() {
	_sru_path=$1
	if [ -f "$_sru_path" ]; then
		run_cmd rm -f "$_sru_path"
		if [ "$INIT" = "systemd" ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
			systemctl daemon-reload
		fi
	fi
}

# --- Network, Download, Checksum & DNS Wrappers ---
fetch_file() {
	_ff_url=$1
	_ff_out=$2
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] fetch ${_ff_url} -> ${_ff_out}"
		return 0
	fi
	if have_cmd curl; then
		curl -fsSL --connect-timeout 15 --max-time 180 -o "$_ff_out" "$_ff_url"
	elif have_cmd fetch; then
		fetch -q -T 30 -o "$_ff_out" "$_ff_url"
	elif have_cmd wget; then
		wget -q --timeout=30 -O "$_ff_out" "$_ff_url"
	else
		log_err "No download client available (need curl, fetch, or wget)"
		return 1
	fi
}

fetch_stdout() {
	_fs_url=$1
	if have_cmd curl; then
		curl -fsSL --connect-timeout 5 --max-time 10 "$_fs_url" 2>/dev/null
	elif have_cmd fetch; then
		fetch -q -T 8 -o - "$_fs_url" 2>/dev/null
	elif have_cmd wget; then
		wget -q --timeout=8 -O - "$_fs_url" 2>/dev/null
	else
		return 1
	fi
}

sha256_of() {
	_sh_file=$1
	if have_cmd sha256sum; then
		sha256sum "$_sh_file" | awk '{print $1}'
	elif have_cmd sha256; then
		sha256 -q "$_sh_file"
	elif have_cmd openssl; then
		openssl dgst -sha256 "$_sh_file" | awk '{print $NF}'
	else
		log_err "No SHA-256 tool available (need sha256sum, sha256, or openssl)"
		return 1
	fi
}

dns_lookup() {
	_dl_name=$1
	_dl_server=${2:-}
	_dl_type=${3:-A}
	if have_cmd dig; then
		if [ -n "$_dl_server" ]; then
			dig +short +time=3 +tries=1 "@${_dl_server}" "$_dl_name" "$_dl_type" 2>/dev/null
		else
			dig +short +time=3 +tries=1 "$_dl_name" "$_dl_type" 2>/dev/null
		fi
	elif have_cmd drill; then
		if [ -n "$_dl_server" ]; then
			drill -Q "@${_dl_server}" "$_dl_name" "$_dl_type" 2>/dev/null
		else
			drill -Q "$_dl_name" "$_dl_type" 2>/dev/null
		fi
	elif have_cmd host; then
		if [ -n "$_dl_server" ]; then
			host -W 3 -t "$_dl_type" "$_dl_name" "$_dl_server" 2>/dev/null | awk '/has address|has IPv6 address/{print $NF}'
		else
			host -W 3 -t "$_dl_type" "$_dl_name" 2>/dev/null | awk '/has address|has IPv6 address/{print $NF}'
		fi
	elif have_cmd getent; then
		getent hosts "$_dl_name" 2>/dev/null | awk '{print $1}'
	else
		return 1
	fi
}

port_in_use() {
	_pu_port=$1
	if have_cmd ss; then
		ss -H -tuln 2>/dev/null | awk '{print $5}' | grep -E "(:|\\.)${_pu_port}$" >/dev/null 2>&1
	elif have_cmd sockstat; then
		sockstat -4 -6 -l 2>/dev/null | awk '{print $6}' | grep -E ":${_pu_port}$" >/dev/null 2>&1
	elif have_cmd netstat; then
		netstat -tuln 2>/dev/null | awk '{print $4}' | grep -E "(:|\\.)${_pu_port}$" >/dev/null 2>&1
	else
		return 1
	fi
}

port_owner() {
	_po_port=$1
	if have_cmd ss; then
		_po_line=$(ss -H -tulnp 2>/dev/null | awk -v p=":${_po_port}" '$5 ~ (p "$") {print $7; exit}')
		if [ -n "$_po_line" ]; then
			printf '%s' "$_po_line" | sed -n 's/.*"\([^"]*\)".*/\1/p'
			return 0
		fi
	elif have_cmd sockstat; then
		_po_line=$(sockstat -4 -6 -l 2>/dev/null | awk -v p=":${_po_port}" '$6 ~ (p "$") {print $2; exit}')
		if [ -n "$_po_line" ]; then
			printf '%s' "$_po_line"
			return 0
		fi
	elif have_cmd netstat; then
		_po_line=$(netstat -tulnp 2>/dev/null | awk -v p=":${_po_port}" '$4 ~ (p "$") {print $7; exit}')
		if [ -n "$_po_line" ]; then
			printf '%s' "$_po_line" | sed 's|.*/||'
			return 0
		fi
	fi
	printf ''
}

# --- Firewall Wrappers ---
fw_is_active() {
	[ "$FIREWALL" != "none" ]
}

fw_open() {
	_fo_port=$1
	_fo_proto=$2
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] fw_open (${FIREWALL}): ${_fo_port}/${_fo_proto}"
		return 0
	fi
	case "$FIREWALL" in
		firewalld)
			firewall-cmd --permanent --add-port="${_fo_port}/${_fo_proto}" >/dev/null
			manifest_add "FW_RULE" "firewalld|${_fo_port}/${_fo_proto}"
			;;
		ufw)
			ufw allow "${_fo_port}/${_fo_proto}" comment "Vortex DNS" >/dev/null
			manifest_add "FW_RULE" "ufw|${_fo_port}/${_fo_proto}"
			;;
		pf)
			# Collected and appended cleanly in configure_firewall_pf
			manifest_add "FW_RULE" "pf|${_fo_port}/${_fo_proto}"
			;;
		ipfw|nft-or-iptables-raw)
			log_warn "Firewall '${FIREWALL}' detected; not modifying rules automatically."
			;;
		none)
			;;
	esac
}

fw_close() {
	_fc_port=$1
	_fc_proto=$2
	case "$FIREWALL" in
		firewalld)
			firewall-cmd --permanent --remove-port="${_fc_port}/${_fc_proto}" >/dev/null 2>&1 || true
			;;
		ufw)
			ufw delete allow "${_fc_port}/${_fc_proto}" >/dev/null 2>&1 || true
			;;
	esac
}

# --- Recurring Job Scheduler Wrappers ---
schedule_install() {
	_si_cmd=$1
	_si_tag=$2
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] schedule_install (${INIT}): ${_si_tag} -> ${_si_cmd}"
		return 0
	fi
	if [ "$INIT" = "systemd" ]; then
		cat >/etc/systemd/system/vortex-cert-sync.service <<EOF
[Unit]
Description=Vortex DNS TLS certificate sync from Caddy
After=network.target caddy.service

[Service]
Type=oneshot
ExecStart=${_si_cmd}
EOF
		cat >/etc/systemd/system/vortex-cert-sync.timer <<EOF
[Unit]
Description=Sync Vortex DoT certificate from Caddy every 12 hours

[Timer]
OnBootSec=5min
OnUnitActiveSec=12h
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
EOF
		systemctl daemon-reload
		systemctl enable --now vortex-cert-sync.timer >/dev/null 2>&1
		manifest_add "TIMER_UNIT" "/etc/systemd/system/vortex-cert-sync.timer"
		manifest_add "TIMER_SERVICE" "/etc/systemd/system/vortex-cert-sync.service"
	else
		if [ "$DISTRO" = "alpine" ]; then
			rc-update add crond default >/dev/null 2>&1 || true
			rc-service crond start >/dev/null 2>&1 || true
		fi
		_ctmp=$(make_temp_file)
		crontab -l 2>/dev/null | grep -v "# ${_si_tag}$" >"$_ctmp" || true
		printf '17 */12 * * * %s # %s\n' "$_si_cmd" "$_si_tag" >>"$_ctmp"
		crontab "$_ctmp"
		manifest_add "CRON_TAG" "$_si_tag"
	fi
}

schedule_remove() {
	_sr_tag=$1
	if [ "$INIT" = "systemd" ]; then
		systemctl disable --now vortex-cert-sync.timer >/dev/null 2>&1 || true
		rm -f /etc/systemd/system/vortex-cert-sync.timer /etc/systemd/system/vortex-cert-sync.service
		systemctl daemon-reload 2>/dev/null || true
	else
		_ctmp=$(make_temp_file)
		crontab -l 2>/dev/null | grep -v "# ${_sr_tag}$" >"$_ctmp" || true
		crontab "$_ctmp" 2>/dev/null || true
	fi
}

# ==============================================================================
# ARGUMENT PARSING & HELP
# ==============================================================================
usage() {
	cat <<'EOF'
Vortex DNS Server Installer (POSIX sh)

Usage:
  install.sh [OPTIONS]

Options:
  --hostname=NAME            Enable HTTPS admin UI, DoH, and DoT for FQDN via Caddy
  --no-hostname              Skip hostname/TLS setup (HTTP admin + port 53 DNS only)
  --mode=recursive|forwarding Resolver mode (default: forwarding)
  --admin-user=NAME          Admin username (default: admin)
  --admin-pass-file=PATH     Read admin password from file (mode 0600 recommended)
  --use-as-system-resolver   Configure this host to resolve DNS through 127.0.0.1
  --no-system-resolver       Do not modify this host's /etc/resolv.conf (default)
  --version=TAG              Install specific GitHub Release tag (default: latest)
  --binary-path=PATH         Use local pre-built vortex binary instead of downloading
  --yes                      Non-interactive mode (accept safe defaults)
  --dry-run                  Print every action without modifying the system
  --print-os-info            Print detected OS/init/firewall/paths and exit
  --help                     Show this help text
EOF
}

parse_args() {
	while [ $# -gt 0 ]; do
		case "$1" in
			--hostname=*) OPT_HOSTNAME=${1#--hostname=} ;;
			--no-hostname) OPT_NO_HOSTNAME=1 ;;
			--mode=*) OPT_MODE=${1#--mode=} ;;
			--admin-user=*) OPT_ADMIN_USER=${1#--admin-user=} ;;
			--admin-pass-file=*) OPT_ADMIN_PASS_FILE=${1#--admin-pass-file=} ;;
			--use-as-system-resolver) OPT_SYSTEM_RESOLVER="yes" ;;
			--no-system-resolver) OPT_SYSTEM_RESOLVER="no" ;;
			--version=*) OPT_VERSION=${1#--version=} ;;
			--binary-path=*) OPT_BINARY_PATH=${1#--binary-path=} ;;
			--yes) OPT_YES=1 ;;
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

# ==============================================================================
# STEP 0: PRE-FLIGHT CHECKS
# ==============================================================================
ensure_root() {
	if [ "$(id -u)" -eq 0 ]; then
		return 0
	fi
	if [ "$OPT_PRINT_OS_INFO" -eq 1 ]; then
		return 0
	fi
	if [ -r "$0" ]; then
		if have_cmd sudo; then
			log_info "Re-executing installer with sudo..."
			exec sudo sh "$0" "$@"
		elif have_cmd doas; then
			log_info "Re-executing installer with doas..."
			exec doas sh "$0" "$@"
		fi
	fi
	log_err "This installer must be run as root (re-run with sudo, doas, or as root)."
	exit 1
}

install_prereqs() {
	CURRENT_STEP="install-prerequisites"
	log_info "Checking prerequisite tools (${PKG})..."
	_need_update=0
	case "$DISTRO" in
		alpine)
			for _p in ca-certificates curl openssl bind-tools iproute2; do
				if ! pkg_is_installed "$_p"; then
					_need_update=1
				fi
			done
			if [ "$_need_update" -eq 1 ]; then
				pkg_update
				pkg_install ca-certificates curl openssl bind-tools iproute2
			fi
			;;
		rhel-family)
			for _p in ca-certificates curl openssl bind-utils iproute; do
				if ! pkg_is_installed "$_p"; then
					_need_update=1
				fi
			done
			if [ "$_need_update" -eq 1 ]; then
				pkg_install ca-certificates curl openssl bind-utils iproute
			fi
			;;
		debian-family)
			for _p in ca-certificates curl openssl dnsutils iproute2; do
				if ! pkg_is_installed "$_p"; then
					_need_update=1
				fi
			done
			if [ "$_need_update" -eq 1 ]; then
				pkg_update
				pkg_install ca-certificates curl openssl dnsutils iproute2
			fi
			;;
		arch)
			for _p in ca-certificates curl openssl bind iproute2; do
				if ! pkg_is_installed "$_p"; then
					_need_update=1
				fi
			done
			if [ "$_need_update" -eq 1 ]; then
				pkg_update
				pkg_install ca-certificates curl openssl bind iproute2
			fi
			;;
		freebsd)
			_fb_pkgs=""
			if [ ! -r /etc/ssl/cert.pem ] && ! pkg_is_installed ca_root_nss; then
				_fb_pkgs="${_fb_pkgs} ca_root_nss"
			fi
			if ! have_cmd fetch && ! have_cmd curl; then
				_fb_pkgs="${_fb_pkgs} curl"
			fi
			if ! have_cmd openssl; then
				_fb_pkgs="${_fb_pkgs} openssl"
			fi
			if [ -n "$_fb_pkgs" ]; then
				pkg_update
				# shellcheck disable=SC2086
				pkg_install $_fb_pkgs
			fi
			;;
	esac
	log_ok "Prerequisites verified"
}

check_existing_install() {
	CURRENT_STEP="existing-install-check"
	if [ -x "$BIN_PATH" ] || [ -f "${CONF_DIR}/vortex.yaml" ]; then
		log_warn "An existing Vortex installation was detected (${BIN_PATH} / ${CONF_DIR})."
		if [ "$OPT_YES" -eq 1 ]; then
			EXISTING_MODE="upgrade"
		else
			_ans=$(prompt_tty "Existing Vortex found. Choose [u]pgrade, [r]einstall, or [c]ancel (u/r/C): " "c")
			case "$_ans" in
				u|U|upgrade) EXISTING_MODE="upgrade" ;;
				r|R|reinstall) EXISTING_MODE="reinstall" ;;
				*)
					log_info "Cancelled. Nothing was changed."
					exit 0
					;;
			esac
		fi
		_ts=$(date '+%Y%m%d%H%M%S')
		if [ -f "${CONF_DIR}/vortex.yaml" ]; then
			backup_file "${CONF_DIR}/vortex.yaml"
		fi
		if [ -d "$DATA_DIR" ] && [ "$OPT_DRY_RUN" -eq 0 ]; then
			_databak="${DATA_DIR}.vortex-bak-${_ts}"
			cp -R "$DATA_DIR" "$_databak"
			manifest_add "DATA_BACKUP" "$_databak"
			log_info "Backed up data directory -> ${_databak}"
		fi
	fi
}

handle_port_53_conflict() {
	CURRENT_STEP="port-53-check"
	if ! port_in_use 53; then
		log_ok "Port 53 is free"
		return 0
	fi
	_owner=$(port_owner 53)
	[ -n "$_owner" ] || _owner="unknown"
	case "$_owner" in
		vortex)
			log_info "Port 53 is currently held by Vortex (will restart during setup)."
			return 0
			;;
		systemd-resolve|systemd-resolved)
			log_warn "Port 53 is in use by systemd-resolved stub listener."
			_ans="y"
			if [ "$OPT_YES" -eq 0 ]; then
				_ans=$(prompt_tty "Disable systemd-resolved stub listener via drop-in /etc/systemd/resolved.conf.d/vortex.conf? (Y/n): " "y")
			fi
			case "$_ans" in
				y|Y|yes|YES)
					if [ "$OPT_DRY_RUN" -eq 0 ]; then
						mkdir -p /etc/systemd/resolved.conf.d
						cat >/etc/systemd/resolved.conf.d/vortex.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF
						manifest_add "RESOLVED_DROPIN" "/etc/systemd/resolved.conf.d/vortex.conf"
						if [ -L /etc/resolv.conf ] && [ -f /run/systemd/resolve/resolv.conf ]; then
							backup_file /etc/resolv.conf
							rm -f /etc/resolv.conf
							ln -s /run/systemd/resolve/resolv.conf /etc/resolv.conf
							manifest_add "RESOLV_LINK_CHANGED" "/etc/resolv.conf"
						fi
						systemctl restart systemd-resolved
					else
						log_info "[dry-run] create /etc/systemd/resolved.conf.d/vortex.conf and restart systemd-resolved"
					fi
					log_ok "Disabled systemd-resolved stub listener on port 53"
					return 0
					;;
				*)
					log_err "Aborted: port 53 must be free for Vortex."
					exit 1
					;;
			esac
			;;
		local_unbound|unbound)
			if [ "$OS_FAMILY" = "freebsd" ]; then
				log_warn "Port 53 is in use by FreeBSD local_unbound."
				_ans="n"
				if [ "$OPT_YES" -eq 1 ]; then
					_ans="y"
				else
					_ans=$(prompt_tty "Disable and stop FreeBSD local_unbound so Vortex can bind port 53? (y/N): " "n")
				fi
				case "$_ans" in
					y|Y|yes|YES)
						run_cmd sysrc local_unbound_enable=NO
						run_cmd service local_unbound stop
						manifest_add "LOCAL_UNBOUND_DISABLED" "1"
						log_ok "Stopped and disabled FreeBSD local_unbound"
						return 0
						;;
					*)
						log_err "Aborted: local_unbound still holds port 53."
						exit 1
						;;
				esac
			fi
			;;
	esac

	log_warn "Port 53 is in use by process: ${_owner}."
	if [ "$OPT_YES" -eq 1 ]; then
		log_err "Refusing to stop unknown/existing DNS service '${_owner}' automatically in --yes mode. Stop it first and re-run."
		exit 1
	fi
	_ans=$(prompt_tty "Stop '${_owner}' or abort? Type 'continue' only if you have stopped it, or press Enter to abort: " "abort")
	if [ "$_ans" != "continue" ] || port_in_use 53; then
		log_err "Aborted: port 53 is still in use by ${_owner}."
		exit 1
	fi
}

check_other_ports() {
	CURRENT_STEP="port-check"
	for _cp in "$ADMIN_PORT" "$DOH_LOCAL_PORT" 80 443 "$DOT_PORT"; do
		if port_in_use "$_cp"; then
			_own=$(port_owner "$_cp")
			[ -n "$_own" ] || _own="unknown"
			if [ "$_own" = "vortex" ] || [ "$_own" = "caddy" ]; then
				log_info "Port ${_cp} is currently in use by ${_own}"
			else
				log_warn "Port ${_cp} is already in use by '${_own}'"
			fi
		fi
	done
}

ask_system_resolver_pref() {
	CURRENT_STEP="system-resolver-prompt"
	if [ "$OPT_SYSTEM_RESOLVER" = "yes" ]; then
		USE_SYSTEM_RESOLVER=1
		return 0
	elif [ "$OPT_SYSTEM_RESOLVER" = "no" ]; then
		USE_SYSTEM_RESOLVER=0
		return 0
	fi
	_ans=$(prompt_tty "Use Vortex as this machine's own DNS resolver too? (y/N): " "n")
	case "$_ans" in
		y|Y|yes|YES) USE_SYSTEM_RESOLVER=1 ;;
		*) USE_SYSTEM_RESOLVER=0 ;;
	esac
}

# ==============================================================================
# STEP 1: OPTIONAL HOSTNAME, CADDY & TLS / DOT CERT SYNC
# ==============================================================================
is_valid_fqdn() {
	_fq=$1
	case "$_fq" in
		*.* ) ;;
		*) return 1 ;;
	esac
	if [ "${#_fq}" -gt 253 ]; then
		return 1
	fi
	printf '%s' "$_fq" | grep -E '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$' >/dev/null 2>&1
}

detect_public_ips() {
	for _u in "https://api.ipify.org" "https://ifconfig.me/ip" "https://ipv4.icanhazip.com"; do
		_ip=$(fetch_stdout "$_u" | tr -d ' \r\n') || _ip=""
		if printf '%s' "$_ip" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' >/dev/null 2>&1; then
			SERVER_IPV4="$_ip"
			break
		fi
	done
	if [ -z "$SERVER_IPV4" ]; then
		if have_cmd ip; then
			SERVER_IPV4=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n 1)
		elif have_cmd route && have_cmd ifconfig; then
			_iface=$(route -n get 1.1.1.1 2>/dev/null | awk '/interface:/{print $2}')
			if [ -n "$_iface" ]; then
				SERVER_IPV4=$(ifconfig "$_iface" 2>/dev/null | awk '/inet /{print $2; exit}')
			fi
		fi
	fi
	for _u6 in "https://api6.ipify.org" "https://ipv6.icanhazip.com"; do
		_ip6=$(fetch_stdout "$_u6" | tr -d ' \r\n') || _ip6=""
		if printf '%s' "$_ip6" | grep -F ':' >/dev/null 2>&1; then
			SERVER_IPV6="$_ip6"
			break
		fi
	done
}

step_hostname() {
	CURRENT_STEP="hostname-prompt"
	if [ "$OPT_NO_HOSTNAME" -eq 1 ]; then
		OPT_HOSTNAME=""
		return 0
	fi
	if [ -z "$OPT_HOSTNAME" ] && [ "$OPT_YES" -eq 0 ]; then
		printf '\n'
		printf '%sOptional HTTPS / DoH / DoT setup%s\n' "$C_BOLD" "$C_RESET"
		printf 'Providing a domain name enables Android Private DNS (DoT on port 853),\n'
		printf 'browser Secure DNS (DoH at https://<domain>/dns-query), and HTTPS for the admin UI.\n'
		OPT_HOSTNAME=$(prompt_tty "Enter the domain name for this DNS server (example: dns.example.com), or press Enter to skip: " "")
	fi
	if [ -z "$OPT_HOSTNAME" ]; then
		log_info "No hostname provided: DNS on port 53 only; admin UI over HTTP (no TLS)."
		return 0
	fi

	OPT_HOSTNAME=$(to_lower "$OPT_HOSTNAME" | sed 's/\.$//')
	if ! is_valid_fqdn "$OPT_HOSTNAME"; then
		log_err "Invalid FQDN hostname: '${OPT_HOSTNAME}'"
		exit 1
	fi
	manifest_add "HOSTNAME" "$OPT_HOSTNAME"

	detect_public_ips
	_res4=$(dns_lookup "$OPT_HOSTNAME" "" "A" | head -n 1 || true)
	_res6=$(dns_lookup "$OPT_HOSTNAME" "" "AAAA" | head -n 1 || true)

	_match=0
	if [ -n "$SERVER_IPV4" ] && [ "$_res4" = "$SERVER_IPV4" ]; then
		_match=1
	fi
	if [ -n "$SERVER_IPV6" ] && [ "$_res6" = "$SERVER_IPV6" ]; then
		_match=1
	fi

	if [ "$_match" -eq 0 ]; then
		log_warn "DNS for ${OPT_HOSTNAME} does not currently point to this server."
		if [ -n "$SERVER_IPV4" ]; then
			printf '  Create A record:    %s -> %s\n' "$OPT_HOSTNAME" "$SERVER_IPV4"
		fi
		if [ -n "$SERVER_IPV6" ]; then
			printf '  Create AAAA record: %s -> %s\n' "$OPT_HOSTNAME" "$SERVER_IPV6"
		fi
		if [ "$OPT_YES" -eq 0 ]; then
			_ans=$(prompt_tty "Continue anyway? (y/N): " "n")
			case "$_ans" in
				y|Y|yes|YES) ;;
				*) log_info "Cancelled."; exit 0 ;;
			esac
		fi
	else
		log_ok "DNS for ${OPT_HOSTNAME} points to this server"
	fi
}

install_caddy_static_fallback() {
	log_warn "Falling back to official static Caddy binary..."
	_c_arch="$ARCH"
	[ "$_c_arch" = "armv7" ] && _c_arch="armv7"
	_c_url="https://caddyserver.com/api/download?os=${OS_FAMILY}&arch=${_c_arch}"
	_c_bin="/usr/local/bin/caddy"
	fetch_file "$_c_url" "$_c_bin"
	run_cmd chmod 0755 "$_c_bin"
	manifest_add "FILE" "$_c_bin"
	user_create "caddy"
	if [ "$OPT_DRY_RUN" -eq 0 ]; then
		mkdir -p "$CADDY_DIR" /var/lib/caddy
		chown -R caddy:caddy /var/lib/caddy
		if [ ! -f "$CADDYFILE" ]; then
			printf '# Managed Caddyfile\n' >"$CADDYFILE"
		fi
		if [ "$INIT" = "systemd" ]; then
			cat >/etc/systemd/system/caddy.service <<EOF
[Unit]
Description=Caddy Web Server
After=network-online.target
Wants=network-online.target

[Service]
User=caddy
Group=caddy
ExecStart=${_c_bin} run --environ --config ${CADDYFILE}
ExecReload=${_c_bin} reload --config ${CADDYFILE} --force
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
			manifest_add "CADDY_UNIT" "/etc/systemd/system/caddy.service"
		elif [ "$INIT" = "openrc" ]; then
			cat >/etc/init.d/caddy <<EOF
#!/sbin/openrc-run
name="caddy"
command="${_c_bin}"
command_args="run --environ --config ${CADDYFILE}"
command_user="caddy:caddy"
command_background="yes"
pidfile="/run/caddy.pid"
depend() {
	need net
}
EOF
			chmod 0755 /etc/init.d/caddy
			manifest_add "CADDY_UNIT" "/etc/init.d/caddy"
		elif [ "$INIT" = "rcd" ]; then
			cat >/usr/local/etc/rc.d/caddy <<EOF
#!/bin/sh
# PROVIDE: caddy
# REQUIRE: NETWORKING
. /etc/rc.subr
name="caddy"
rcvar="caddy_enable"
pidfile="/var/run/caddy.pid"
command="/usr/sbin/daemon"
command_args="-f -P \${pidfile} -r -u caddy ${_c_bin} run --environ --config ${CADDYFILE}"
load_rc_config \$name
run_rc_command "\$1"
EOF
			chmod 0755 /usr/local/etc/rc.d/caddy
			manifest_add "CADDY_UNIT" "/usr/local/etc/rc.d/caddy"
		fi
	fi
	manifest_add "CADDY_INSTALLED_BY_US" "binary"
	svc_enable "caddy"
}

ensure_caddy_installed() {
	CURRENT_STEP="install-caddy"
	if have_cmd caddy; then
		log_ok "Existing Caddy installation detected; will add isolated Vortex snippet only."
		manifest_add "CADDY_INSTALLED_BY_US" "none"
	else
		log_info "Installing Caddy for automatic Let's Encrypt TLS..."
		_ok=0
		case "$DISTRO" in
			alpine)
				if ! grep -E '^[^#].*community' /etc/apk/repositories >/dev/null 2>&1; then
					if grep -E '^#.*community' /etc/apk/repositories >/dev/null 2>&1; then
						backup_file /etc/apk/repositories
						if [ "$OPT_DRY_RUN" -eq 0 ]; then
							_rtmp=$(make_temp_file)
							sed 's/^#\([^#]*community\)/\1/' /etc/apk/repositories >"$_rtmp"
							mv "$_rtmp" /etc/apk/repositories
							manifest_add "ALPINE_COMMUNITY_ENABLED" "1"
						fi
					fi
				fi
				if pkg_update && pkg_install caddy; then
					_ok=1
				fi
				;;
			debian-family)
				if pkg_update && pkg_install caddy; then
					_ok=1
				fi
				;;
			rhel-family)
				if pkg_install dnf-plugins-core && run_cmd dnf -y copr enable @caddy/caddy >/dev/null 2>&1 && pkg_install caddy; then
					_ok=1
					manifest_add "CADDY_COPR_ENABLED" "@caddy/caddy"
				fi
				;;
			arch)
				if pkg_install caddy; then
					_ok=1
				fi
				;;
			freebsd)
				if pkg_update && pkg_install caddy; then
					_ok=1
				fi
				;;
		esac

		if [ "$_ok" -eq 1 ]; then
			manifest_add "CADDY_INSTALLED_BY_US" "pkg"
			svc_enable "caddy"
			log_ok "Installed Caddy from OS package"
		else
			install_caddy_static_fallback
		fi
	fi

	# Locate real Caddyfile dynamically
	if [ ! -f "$CADDYFILE" ]; then
		for _cf in /etc/caddy/Caddyfile /usr/local/etc/caddy/Caddyfile; do
			if [ -f "$_cf" ]; then
				CADDYFILE="$_cf"
				CADDY_DIR=$(dirname "$_cf")
				break
			fi
		done
	fi
	if id caddy >/dev/null 2>&1; then
		CADDY_USER="caddy"
	elif id www >/dev/null 2>&1 && [ "$OS_FAMILY" = "freebsd" ]; then
		CADDY_USER="www"
	else
		CADDY_USER="root"
	fi
}

configure_caddy_snippet() {
	CURRENT_STEP="configure-caddy"
	_snip_dir="${CADDY_DIR}/vortex.d"
	_snip_file="${_snip_dir}/vortex.caddy"
	_import_line="import ${_snip_dir}/*.caddy"

	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] write ${_snip_file} and ensure '${_import_line}' in ${CADDYFILE}"
		return 0
	fi

	mkdir -p "$_snip_dir"
	manifest_add "DIR" "$_snip_dir"

	cat >"$_snip_file" <<EOF
# Managed by Vortex DNS installer — do not edit manually
${OPT_HOSTNAME} {
	# DNS-over-HTTPS (RFC 8484): direct h2c proxy with zero buffering and no compression
	handle /dns-query* {
		reverse_proxy h2c://127.0.0.1:${DOH_LOCAL_PORT} {
			flush_interval -1
			header_up X-Forwarded-For {remote_host}
		}
	}

	# Admin UI, REST API, and WebSocket realtime stream
	handle {
		encode zstd gzip
		header {
			X-Content-Type-Options "nosniff"
			X-Frame-Options "SAMEORIGIN"
			Referrer-Policy "strict-origin-when-cross-origin"
			-Server
		}
		reverse_proxy 127.0.0.1:${ADMIN_PORT} {
			header_up X-Forwarded-For {remote_host}
		}
	}
}
EOF
	chmod 0644 "$_snip_file"
	manifest_add "CADDY_SNIPPET" "$_snip_file"

	if [ ! -f "$CADDYFILE" ]; then
		printf '%s\n' "$_import_line" >"$CADDYFILE"
		manifest_add "CADDY_IMPORT_FILE" "$CADDYFILE"
		manifest_add "CADDY_IMPORT_LINE" "$_import_line"
	elif ! grep -Fx "$_import_line" "$CADDYFILE" >/dev/null 2>&1; then
		backup_file "$CADDYFILE"
		_ctmp=$(make_temp_file)
		cp -p "$CADDYFILE" "$_ctmp"
		printf '\n%s\n' "$_import_line" >>"$_ctmp"
		mv "$_ctmp" "$CADDYFILE"
		manifest_add "CADDY_IMPORT_FILE" "$CADDYFILE"
		manifest_add "CADDY_IMPORT_LINE" "$_import_line"
	fi

	if ! caddy validate --config "$CADDYFILE" >/dev/null 2>&1; then
		log_err "caddy validate failed for ${CADDYFILE}; rolling back snippet."
		rm -f "$_snip_file"
		return 1
	fi

	if svc_is_active "caddy"; then
		svc_reload "caddy"
	else
		svc_start "caddy"
	fi
	log_ok "Configured and validated Caddy reverse proxy for https://${OPT_HOSTNAME}"
}

install_cert_sync_helper() {
	CURRENT_STEP="install-cert-sync"
	_helper="${LIB_DIR}/sync-cert.sh"
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] write ${_helper} and schedule every 12 hours"
		return 0
	fi
	mkdir -p "$LIB_DIR" "${CONF_DIR}/tls"
	chmod 0750 "${CONF_DIR}/tls"
	chown root:vortex "${CONF_DIR}/tls"
	manifest_add "DIR" "$LIB_DIR"
	manifest_add "DIR" "${CONF_DIR}/tls"

	cat >"$_helper" <<EOF
#!/bin/sh
# Sync Let's Encrypt certificate managed by Caddy to Vortex DoT listener.
set -eu

HOSTNAME="${OPT_HOSTNAME}"
VORTEX_CONF="${CONF_DIR}/vortex.yaml"
TLS_DIR="${CONF_DIR}/tls"
CADDY_USER="${CADDY_USER}"
INIT="${INIT}"

find_caddy_data_dir() {
	_env_out=""
	if command -v su >/dev/null 2>&1 && id "\$CADDY_USER" >/dev/null 2>&1; then
		_env_out=\$(su -s /bin/sh "\$CADDY_USER" -c "caddy environ" 2>/dev/null || true)
	fi
	if [ -z "\$_env_out" ]; then
		_env_out=\$(caddy environ 2>/dev/null || true)
	fi
	_xdg=\$(printf '%s\n' "\$_env_out" | sed -n 's/^caddy\.AppDataDir=//p' | head -n 1)
	if [ -n "\$_xdg" ] && [ -d "\$_xdg" ]; then
		printf '%s' "\$_xdg"
		return 0
	fi
	for _cand in \
		/var/lib/caddy/.local/share/caddy \
		/var/db/caddy/data/caddy \
		/var/lib/caddy \
		/root/.local/share/caddy; do
		if [ -d "\$_cand/certificates" ]; then
			printf '%s' "\$_cand"
			return 0
		fi
	done
	return 1
}

DATA_ROOT=\$(find_caddy_data_dir) || exit 1
CERT_SRC=\$(find "\$DATA_ROOT/certificates" -type f -name "\${HOSTNAME}.crt" 2>/dev/null | head -n 1)
KEY_SRC=\$(find "\$DATA_ROOT/certificates" -type f -name "\${HOSTNAME}.key" 2>/dev/null | head -n 1)

if [ -z "\$CERT_SRC" ] || [ -z "\$KEY_SRC" ] || [ ! -s "\$CERT_SRC" ] || [ ! -s "\$KEY_SRC" ]; then
	exit 2
fi

CERT_DST="\${TLS_DIR}/fullchain.pem"
KEY_DST="\${TLS_DIR}/privkey.pem"

changed=0
if [ ! -f "\$CERT_DST" ] || ! cmp -s "\$CERT_SRC" "\$CERT_DST"; then
	changed=1
fi
if [ ! -f "\$KEY_DST" ] || ! cmp -s "\$KEY_SRC" "\$KEY_DST"; then
	changed=1
fi

if [ "\$changed" -eq 0 ]; then
	exit 0
fi

mkdir -p "\$TLS_DIR"
cp "\$CERT_SRC" "\${CERT_DST}.tmp"
cp "\$KEY_SRC" "\${KEY_DST}.tmp"
chown vortex:vortex "\${CERT_DST}.tmp" "\${KEY_DST}.tmp"
chmod 0644 "\${CERT_DST}.tmp"
chmod 0600 "\${KEY_DST}.tmp"
mv -f "\${CERT_DST}.tmp" "\$CERT_DST"
mv -f "\${KEY_DST}.tmp" "\$KEY_DST"

# Enable DoT in vortex.yaml if this was the initial cert issuance
dot_flipped=0
if [ -f "\$VORTEX_CONF" ] && grep -E '^[[:space:]]*enabled:[[:space:]]*false[[:space:]]*# vortex-dot-toggle' "\$VORTEX_CONF" >/dev/null 2>&1; then
	_tmp="\${VORTEX_CONF}.tmp"
	sed 's/enabled: false # vortex-dot-toggle/enabled: true # vortex-dot-toggle/' "\$VORTEX_CONF" >"\$_tmp"
	chown root:vortex "\$_tmp"
	chmod 0640 "\$_tmp"
	mv -f "\$_tmp" "\$VORTEX_CONF"
	dot_flipped=1
fi

if [ "\$dot_flipped" -eq 1 ]; then
	case "\$INIT" in
		systemd) systemctl restart vortex ;;
		openrc) rc-service vortex restart ;;
		rcd) service vortex restart ;;
	esac
else
	case "\$INIT" in
		systemd) systemctl reload vortex 2>/dev/null || systemctl kill -s HUP vortex ;;
		openrc) rc-service vortex reload 2>/dev/null || rc-service vortex restart ;;
		rcd) service vortex reload 2>/dev/null || service vortex restart ;;
	esac
fi
EOF
	chmod 0750 "$_helper"
	chown root:0 "$_helper" 2>/dev/null || true
	manifest_add "FILE" "$_helper"
	schedule_install "$_helper" "$CRON_MARKER"
	log_ok "Installed DoT certificate sync helper and 12h recurring schedule"
}

# ==============================================================================
# STEP 2: SERVER MODE
# ==============================================================================
step_server_mode() {
	CURRENT_STEP="server-mode"
	if [ -n "$OPT_MODE" ]; then
		case "$(to_lower "$OPT_MODE")" in
			recursive) SELECTED_MODE="recursive" ;;
			forwarding|forward) SELECTED_MODE="forward" ;;
			*)
				log_err "Invalid --mode '${OPT_MODE}' (want recursive or forwarding)"
				exit 1
				;;
		esac
		return 0
	fi
	if [ "$OPT_YES" -eq 1 ]; then
		SELECTED_MODE="forward"
		return 0
	fi
	printf '\n%sSelect DNS resolver mode:%s\n' "$C_BOLD" "$C_RESET"
	printf '  1) Recursive: Vortex resolves directly from DNS root servers (more private, root hints + DNSSEC validation).\n'
	printf '  2) Forwarding (normal): Vortex forwards to encrypted upstream resolvers (Cloudflare, Google, Quad9) and caches.\n'
	_m=$(prompt_tty "Choose mode [1-2] (default 2): " "2")
	case "$_m" in
		1|recursive) SELECTED_MODE="recursive" ;;
		*) SELECTED_MODE="forward" ;;
	esac
	log_ok "Selected resolver mode: ${SELECTED_MODE}"
}

# ==============================================================================
# STEP 3: ADMIN ACCOUNT (COLLECTED BEFORE MAIN SETUP, NEVER LOGGED)
# ==============================================================================
is_valid_username() {
	_u=$1
	if [ "${#_u}" -lt 3 ] || [ "${#_u}" -gt 32 ]; then
		return 1
	fi
	printf '%s' "$_u" | grep -E '^[a-zA-Z0-9._-]+$' >/dev/null 2>&1
}

is_weak_password() {
	_pw_l=$(to_lower "$1")
	case "$_pw_l" in
		password|password123|1234567890|qwerty1234|admin12345|vortex1234|vortex-change-me|letmein123|changeme123)
			return 0
			;;
	esac
	return 1
}

step_admin_account() {
	CURRENT_STEP="admin-account"
	if [ -n "$OPT_ADMIN_USER" ]; then
		ADMIN_USER="$OPT_ADMIN_USER"
	elif [ "$OPT_YES" -eq 0 ]; then
		printf '\n%sAdmin account setup%s\n' "$C_BOLD" "$C_RESET"
		ADMIN_USER=$(prompt_tty "Admin username [admin]: " "admin")
	else
		ADMIN_USER="admin"
	fi
	if ! is_valid_username "$ADMIN_USER"; then
		log_err "Invalid admin username '${ADMIN_USER}' (3-32 chars: letters, digits, dot, dash, underscore)."
		exit 1
	fi

	if [ -n "$OPT_ADMIN_PASS_FILE" ]; then
		if [ ! -r "$OPT_ADMIN_PASS_FILE" ]; then
			log_err "Cannot read --admin-pass-file: ${OPT_ADMIN_PASS_FILE}"
			exit 1
		fi
		ADMIN_PASS=$(tr -d '\r\n' <"$OPT_ADMIN_PASS_FILE")
		if [ "${#ADMIN_PASS}" -lt 10 ]; then
			log_err "Password in ${OPT_ADMIN_PASS_FILE} must be at least 10 characters."
			exit 1
		fi
		return 0
	fi

	if [ "$OPT_YES" -eq 1 ]; then
		ADMIN_PASS=$(gen_random_str 20)
		return 0
	fi

	_tries=0
	while [ "$_tries" -lt 3 ]; do
		_p1=$(prompt_secret_tty "Admin password (min 10 chars, press Enter to generate strong password): ")
		if [ -z "$_p1" ]; then
			ADMIN_PASS=$(gen_random_str 20)
			log_ok "Generated strong random admin password (will be shown once in final summary)"
			return 0
		fi
		if [ "${#_p1}" -lt 10 ]; then
			log_warn "Password must be at least 10 characters."
			_tries=$((_tries + 1))
			continue
		fi
		if is_weak_password "$_p1"; then
			log_warn "Password is too common; choose a stronger password."
			_tries=$((_tries + 1))
			continue
		fi
		_p2=$(prompt_secret_tty "Confirm admin password: ")
		if [ "$_p1" != "$_p2" ]; then
			log_warn "Passwords did not match."
			_tries=$((_tries + 1))
			continue
		fi
		ADMIN_PASS="$_p1"
		return 0
	done
	log_err "Too many invalid password attempts."
	exit 1
}

# ==============================================================================
# STEP 4: MAIN INSTALLATION
# ==============================================================================
install_binary() {
	CURRENT_STEP="install-binary"
	if [ -n "$OPT_BINARY_PATH" ]; then
		if [ ! -f "$OPT_BINARY_PATH" ]; then
			log_err "Local binary not found: ${OPT_BINARY_PATH}"
			exit 1
		fi
		log_info "Installing local Vortex binary from ${OPT_BINARY_PATH}..."
		run_cmd mkdir -p "$(dirname "$BIN_PATH")"
		if [ "$OPT_DRY_RUN" -eq 0 ]; then
			cp "$OPT_BINARY_PATH" "${BIN_PATH}.new"
			chmod 0755 "${BIN_PATH}.new"
			chown root:0 "${BIN_PATH}.new" 2>/dev/null || true
			mv -f "${BIN_PATH}.new" "$BIN_PATH"
		else
			log_info "[dry-run] atomic install ${OPT_BINARY_PATH} -> ${BIN_PATH}"
		fi
		manifest_add "FILE" "$BIN_PATH"
		log_ok "Installed Vortex binary to ${BIN_PATH}"
		return 0
	fi

	_asset="vortex_${OS_FAMILY}_${ARCH}"
	if [ -n "$OPT_VERSION" ]; then
		_base_url="${VORTEX_RELEASE_BASE}/download/${OPT_VERSION}"
	else
		_base_url="${VORTEX_RELEASE_BASE}/latest/download"
	fi
	_bin_url="${_base_url}/${_asset}"
	_sha_url="${_base_url}/${_asset}.sha256"

	log_info "Downloading ${_asset} from GitHub Releases..."
	_tmp_bin=$(make_temp_file)
	_tmp_sha=$(make_temp_file)

	fetch_file "$_bin_url" "$_tmp_bin"
	fetch_file "$_sha_url" "$_tmp_sha"

	if [ "$OPT_DRY_RUN" -eq 0 ]; then
		_expected=$(awk '{print $1}' "$_tmp_sha" | head -n 1 | tr -d '\r\n')
		_actual=$(sha256_of "$_tmp_bin")
		if [ -z "$_expected" ] || [ "$_expected" != "$_actual" ]; then
			log_err "SHA-256 mismatch for ${_asset}! expected=${_expected} actual=${_actual}"
			exit 1
		fi
		log_ok "SHA-256 checksum verified (${_actual})"
		mkdir -p "$(dirname "$BIN_PATH")"
		cp "$_tmp_bin" "${BIN_PATH}.new"
		chmod 0755 "${BIN_PATH}.new"
		chown root:0 "${BIN_PATH}.new" 2>/dev/null || true
		mv -f "${BIN_PATH}.new" "$BIN_PATH"
	fi
	manifest_add "FILE" "$BIN_PATH"
	log_ok "Installed ${BIN_PATH}"
}

install_uninstaller_copy() {
	_self_dir=""
	if [ -f "$0" ]; then
		_self_dir=$(dirname "$0")
	fi
	if [ -n "$_self_dir" ] && [ -f "${_self_dir}/uninstall.sh" ]; then
		if [ "$OPT_DRY_RUN" -eq 0 ]; then
			cp "${_self_dir}/uninstall.sh" "${UNINSTALL_BIN}.new"
			chmod 0755 "${UNINSTALL_BIN}.new"
			mv -f "${UNINSTALL_BIN}.new" "$UNINSTALL_BIN"
		else
			log_info "[dry-run] install ${UNINSTALL_BIN}"
		fi
		manifest_add "FILE" "$UNINSTALL_BIN"
	else
		_u_url="https://raw.githubusercontent.com/${VORTEX_REPO}/main/install/uninstall.sh"
		if [ "$OPT_DRY_RUN" -eq 0 ]; then
			if fetch_file "$_u_url" "${UNINSTALL_BIN}.new" 2>/dev/null; then
				chmod 0755 "${UNINSTALL_BIN}.new"
				mv -f "${UNINSTALL_BIN}.new" "$UNINSTALL_BIN"
				manifest_add "FILE" "$UNINSTALL_BIN"
			fi
		else
			log_info "[dry-run] fetch ${_u_url} -> ${UNINSTALL_BIN}"
		fi
	fi
}

write_vortex_config() {
	CURRENT_STEP="generate-config"
	_cfg_file="${CONF_DIR}/vortex.yaml"
	if [ "$EXISTING_MODE" = "upgrade" ] && [ -f "$_cfg_file" ]; then
		log_info "Upgrade mode: preserving existing ${_cfg_file}"
		return 0
	fi
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] write ${_cfg_file}"
		return 0
	fi

	_api_listen=":${ADMIN_PORT}"
	_doh_enabled="false"
	_server_name=""
	if [ -n "$OPT_HOSTNAME" ]; then
		_api_listen="127.0.0.1:${ADMIN_PORT}"
		_doh_enabled="true"
		_server_name="$OPT_HOSTNAME"
	fi

	_dnssec_val="false"
	if [ "$SELECTED_MODE" = "recursive" ]; then
		_dnssec_val="true"
		fetch_file "https://www.internic.net/domain/named.root" "${DATA_DIR}/root.hints" || log_warn "Could not download IANA root hints; using built-in root hints."
		if [ -f "${DATA_DIR}/root.hints" ]; then
			chown vortex:vortex "${DATA_DIR}/root.hints"
			manifest_add "FILE" "${DATA_DIR}/root.hints"
		fi
	fi

	_jwt_secret=$(gen_random_str 48)
	_node_id=$(hostname 2>/dev/null | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9-]/-/g')
	[ -n "$_node_id" ] || _node_id="vortex-node"

	cat >"$_cfg_file" <<EOF
# Generated by Vortex installer — $(date -u '+%Y-%m-%dT%H:%M:%SZ')
node:
  id: "${_node_id}"
  name: "Vortex DNS"
  log_level: "info"
  log_format: "json"

dns:
  listen_udp: ":${DNS_PORT}"
  listen_tcp: ":${DNS_PORT}"
  udp_listeners: 0
  workers: 0
  max_inflight: 65536
  read_timeout: "5s"
  write_timeout: "5s"
  server_name: "${_server_name}"
  dot:
    enabled: false # vortex-dot-toggle
    listen: ":${DOT_PORT}"
    cert_file: "${CONF_DIR}/tls/fullchain.pem"
    key_file: "${CONF_DIR}/tls/privkey.pem"
  doh:
    enabled: ${_doh_enabled}
    listen: "127.0.0.1:${DOH_LOCAL_PORT}"
    path: "/dns-query"
    cert_file: ""
    key_file: ""
  doq:
    enabled: false
    listen: ":${DOT_PORT}"
    cert_file: "${CONF_DIR}/tls/fullchain.pem"
    key_file: "${CONF_DIR}/tls/privkey.pem"

storage:
  driver: "sqlite"
  dsn: "${DATA_DIR}/vortex.db"
  max_open_conns: 4

cache:
  enabled: true
  max_memory_mb: 128
  packet_cache_enabled: true
  packet_cache_max_memory_mb: 64
  min_ttl: 30
  max_ttl: 86400
  negative_ttl: 60
  failure_ttl: 30
  prefetch_threshold: 0.1
  prefetch_min_hits: 3
  serve_stale: true
  stale_max_age: 86400

resolver:
  mode: "${SELECTED_MODE}"
  strategy: "fastest"
  upstreams:
    - address: "https://1.1.1.1/dns-query"
      name: "Cloudflare DoH"
      bootstrap_ip: "1.1.1.1"
    - address: "tls://1.0.0.1:853"
      name: "Cloudflare DoT"
      bootstrap_ip: "1.0.0.1"
    - address: "https://8.8.8.8/dns-query"
      name: "Google DoH"
      bootstrap_ip: "8.8.8.8"
    - address: "tls://9.9.9.9:853"
      name: "Quad9 DoT"
      bootstrap_ip: "9.9.9.9"
  bootstrap_dns:
    - "1.1.1.1:53"
    - "8.8.8.8:53"
    - "9.9.9.9:53"
  timeout: "3s"
  health_check_interval: "30s"
  edns0_udp_size: 1232
  dnssec_validate: ${_dnssec_val}
  use_0x20: true
  qname_minimization: true
  max_depth: 16
  ns_cache_max_entries: 16384
  server_down_max_fails: 5

authority:
  enabled: true
  local_zones_enabled: true
  default_allow_transfer:
    - "127.0.0.1/32"
    - "::1/128"
  allow_notify_from:
    - "127.0.0.1/32"
    - "::1/128"
  dnssec_enabled: true
  dnssec_sig_validity: "720h"
  dnssec_proof_mode: "nsec"
  dnssec_nsec3_iterations: 0
  dnssec_nsec3_salt: ""

filter:
  enabled: true
  block_mode: "zero_ip"
  block_ttl: 60
  cname_cloaking: true
  update_interval: "24h"
  safe_search: false
  parental_categories: []

security:
  allow_cidrs: []
  deny_cidrs: []
  rate_limit_qps: 100
  rate_limit_burst: 250
  rrl_enabled: true
  rrl_responses_per_sec: 20
  rrl_slip: 2
  dns_rebinding_protection: true
  rebinding_allow_domains: ["local", "lan", "home.arpa"]
  refuse_any_udp: true

stats:
  query_log_size: 50000
  query_log_db_path: "${DATA_DIR}/querylog.db"
  query_log_retention_days: 7
  retention_days: 30
  prometheus_enabled: true

api:
  enabled: true
  listen: "${_api_listen}"
  jwt_secret: "${_jwt_secret}"
  jwt_ttl: "24h"
  default_admin_user: "${ADMIN_USER}"
  default_admin_password: ""
  cors_origins: []

cluster:
  enabled: false
  role: "primary"
EOF

	chown root:vortex "$_cfg_file"
	chmod 0640 "$_cfg_file"
	manifest_add "FILE" "$_cfg_file"

	if ! "$BIN_PATH" check-config -c "$_cfg_file" >/dev/null; then
		log_err "Generated configuration failed vortex check-config!"
		exit 1
	fi
	log_ok "Generated and validated ${_cfg_file}"
}

create_admin_user_in_db() {
	CURRENT_STEP="create-admin-user"
	if [ "$EXISTING_MODE" = "upgrade" ] && [ -f "${DATA_DIR}/vortex.db" ]; then
		log_info "Upgrade mode: preserving existing admin account in ${DATA_DIR}/vortex.db"
		return 0
	fi
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] create admin user ${ADMIN_USER} via --password-stdin"
		return 0
	fi
	if svc_is_active "vortex"; then
		svc_stop "vortex"
	fi
	printf '%s\n' "$ADMIN_PASS" | "$BIN_PATH" user add -c "${CONF_DIR}/vortex.yaml" --username "$ADMIN_USER" --role admin --password-stdin >/dev/null
	chown -R vortex:vortex "$DATA_DIR"
	log_ok "Created admin account '${ADMIN_USER}'"
}

# --- SELinux (Rocky 9 / RHEL family) ---
configure_selinux() {
	if [ "$(get_selinux_mode)" != "Enforcing" ]; then
		return 0
	fi
	CURRENT_STEP="configure-selinux"
	log_info "SELinux is Enforcing: applying labels and booleans..."
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] configure SELinux contexts and httpd_can_network_connect"
		return 0
	fi
	if have_cmd semanage; then
		semanage fcontext -a -t bin_t "${BIN_PATH}" 2>/dev/null || true
		semanage fcontext -a -t etc_t "${CONF_DIR}(/.*)?" 2>/dev/null || true
		semanage fcontext -a -t var_lib_t "${DATA_DIR}(/.*)?" 2>/dev/null || true
		semanage fcontext -a -t var_log_t "${LOG_DIR}(/.*)?" 2>/dev/null || true
		manifest_add "SELINUX_FCONTEXT" "${BIN_PATH}"
		manifest_add "SELINUX_FCONTEXT" "${CONF_DIR}(/.*)?"
		manifest_add "SELINUX_FCONTEXT" "${DATA_DIR}(/.*)?"
		manifest_add "SELINUX_FCONTEXT" "${LOG_DIR}(/.*)?"
	fi
	if have_cmd restorecon; then
		restorecon -RF "$BIN_PATH" "$CONF_DIR" "$DATA_DIR" "$LOG_DIR" 2>/dev/null || true
	fi
	if [ -n "$OPT_HOSTNAME" ] && have_cmd getsebool && have_cmd setsebool; then
		_prev_bool=$(getsebool httpd_can_network_connect 2>/dev/null | awk '{print $NF}')
		if [ "$_prev_bool" = "off" ]; then
			setsebool -P httpd_can_network_connect 1
			manifest_add "SELINUX_BOOL" "httpd_can_network_connect|0"
			log_ok "Enabled SELinux boolean httpd_can_network_connect (recorded previous=0)"
		fi
		if have_cmd semanage; then
			semanage port -a -t http_port_t -p tcp "$DOH_LOCAL_PORT" 2>/dev/null || semanage port -m -t http_port_t -p tcp "$DOH_LOCAL_PORT" 2>/dev/null || true
			manifest_add "SELINUX_PORT" "tcp|${DOH_LOCAL_PORT}"
		fi
	fi
}

# --- FreeBSD mac_portacl for non-root binding of privileged ports ---
FREEBSD_RUN_USER="vortex"
configure_freebsd_portacl() {
	if [ "$OS_FAMILY" != "freebsd" ]; then
		return 0
	fi
	CURRENT_STEP="freebsd-mac-portacl"
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] configure FreeBSD mac_portacl for uid vortex"
		return 0
	fi
	_res_high=$(sysctl -n net.inet.ip.portrange.reservedhigh 2>/dev/null || printf '1023')
	if [ "$_res_high" != "0" ]; then
		log_warn "FreeBSD net.inet.ip.portrange.reservedhigh=${_res_high} blocks non-root binds to port 53 even with mac_portacl; leaving reservedhigh untouched and falling back to running Vortex as root."
		FREEBSD_RUN_USER="root"
		return 0
	fi

	_vuid=$(id -u vortex)
	_loaded=0
	if kldstat -n mac_portacl >/dev/null 2>&1; then
		_loaded=1
	elif kldload mac_portacl >/dev/null 2>&1; then
		_loaded=1
		if ! grep -E '^mac_portacl_load=' /boot/loader.conf 2>/dev/null >/dev/null; then
			backup_file /boot/loader.conf
			printf 'mac_portacl_load="YES" # vortex-managed\n' >>/boot/loader.conf
			manifest_add "MAC_PORTACL_LOADER" 'mac_portacl_load="YES" # vortex-managed'
		fi
	fi

	if [ "$_loaded" -eq 0 ]; then
		log_warn "FreeBSD mac_portacl unavailable in this kernel/jail; falling back to running Vortex as root."
		FREEBSD_RUN_USER="root"
		return 0
	fi

	_rule="uid:${_vuid}:tcp:53,uid:${_vuid}:udp:53,uid:${_vuid}:tcp:853,uid:${_vuid}:udp:853"
	_cur_rules=$(sysctl -n security.mac.portacl.rules 2>/dev/null || true)
	case ",${_cur_rules}," in
		*",uid:${_vuid}:udp:53,"*) _new_rules="$_cur_rules" ;;
		",,") _new_rules="$_rule" ;;
		*) _new_rules="${_cur_rules},${_rule}" ;;
	esac
	sysctl security.mac.portacl.enabled=1 >/dev/null 2>&1 || true
	sysctl "security.mac.portacl.rules=${_new_rules}" >/dev/null 2>&1 || {
		log_warn "Could not set security.mac.portacl.rules; falling back to root."
		FREEBSD_RUN_USER="root"
		return 0
	}
	backup_file /etc/sysctl.conf
	_stmp=$(make_temp_file)
	if [ -f /etc/sysctl.conf ]; then
		grep -v '# vortex-managed$' /etc/sysctl.conf >"$_stmp" || true
	fi
	printf 'security.mac.portacl.enabled=1 # vortex-managed\n' >>"$_stmp"
	printf 'security.mac.portacl.rules=%s # vortex-managed\n' "$_new_rules" >>"$_stmp"
	mv "$_stmp" /etc/sysctl.conf
	manifest_add "MAC_PORTACL_SYSCTL" "vortex-managed"
	log_ok "Configured FreeBSD mac_portacl for non-root user vortex (uid ${_vuid})"
}

# --- Init-Specific Service Unit Installation ---
svc_install_unit() {
	CURRENT_STEP="install-service-unit"
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] install service unit at ${UNIT_PATH} (${INIT})"
		return 0
	fi
	case "$INIT" in
		systemd)
			cat >"$UNIT_PATH" <<EOF
[Unit]
Description=Vortex DNS Server
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
TimeoutStartSec=120s
User=vortex
Group=vortex
ExecStart=${BIN_PATH} serve -c ${CONF_DIR}/vortex.yaml
ExecReload=/bin/kill -HUP \$MAINPID
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${DATA_DIR} ${LOG_DIR}
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
			chmod 0644 "$UNIT_PATH"
			manifest_add "SERVICE_UNIT" "$UNIT_PATH"
			;;
		openrc)
			# Alpine 3.19 OpenRC supports capabilities="^cap_net_bind_service" via supervise-daemon.
			_cap_line='capabilities="^cap_net_bind_service"'
			if ! grep -F 'capabilities' /lib/rc/sh/supervise-daemon.sh 2>/dev/null >/dev/null; then
				# Fallback comment if running an older OpenRC lacking supervise-daemon capabilities
				_cap_line='# capabilities not supported in this OpenRC; setcap applied if available'
				if have_cmd setcap; then
					setcap cap_net_bind_service=+ep "$BIN_PATH" 2>/dev/null || true
				fi
			fi
			cat >"$UNIT_PATH" <<EOF
#!/sbin/openrc-run

name="vortex"
description="Vortex DNS Server"
supervisor="supervise-daemon"
command="${BIN_PATH}"
command_args="serve -c ${CONF_DIR}/vortex.yaml"
command_user="vortex:vortex"
${_cap_line}
output_log="${LOG_DIR}/vortex.log"
error_log="${LOG_DIR}/vortex.err"
extra_started_commands="reload"

depend() {
	need net
	use logger
	before dns
}

reload() {
	ebegin "Reloading Vortex DNS configuration"
	supervise-daemon "\${RC_SVCNAME}" --signal HUP
	eend \$?
}
EOF
			chmod 0755 "$UNIT_PATH"
			manifest_add "SERVICE_UNIT" "$UNIT_PATH"
			;;
		rcd)
			cat >"$UNIT_PATH" <<EOF
#!/bin/sh
# PROVIDE: vortex
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="vortex"
rcvar="vortex_enable"
pidfile="/var/run/vortex.pid"
child_pidfile="/var/run/vortex-child.pid"
command="/usr/sbin/daemon"
command_args="-f -P \${pidfile} -p \${child_pidfile} -r -u ${FREEBSD_RUN_USER} -o ${LOG_DIR}/vortex.log ${BIN_PATH} serve -c ${CONF_DIR}/vortex.yaml"
extra_commands="reload"
reload_cmd="vortex_reload"

vortex_reload() {
	if [ -f "\${child_pidfile}" ]; then
		kill -HUP "\$(cat "\${child_pidfile}")"
	fi
}

load_rc_config \$name
: \${vortex_enable:=NO}
run_rc_command "\$1"
EOF
			chmod 0755 "$UNIT_PATH"
			manifest_add "SERVICE_UNIT" "$UNIT_PATH"
			;;
	esac
	log_ok "Installed ${INIT} service unit at ${UNIT_PATH}"
}

configure_firewall() {
	CURRENT_STEP="configure-firewall"
	if ! fw_is_active; then
		log_info "No active host firewall detected; skipping firewall changes."
		return 0
	fi
	if [ "$FIREWALL" = "ipfw" ] || [ "$FIREWALL" = "nft-or-iptables-raw" ]; then
		log_warn "Detected '${FIREWALL}' firewall. Not modifying rules automatically. Open these ports manually:"
		printf '  - UDP/TCP %s (DNS)\n' "$DNS_PORT"
		if [ -n "$OPT_HOSTNAME" ]; then
			printf '  - TCP 80, TCP 443 (Caddy ACME / DoH / HTTPS UI)\n'
			printf '  - TCP %s (DoT)\n' "$DOT_PORT"
		else
			printf '  - TCP %s (Admin Web UI / REST API)\n' "$ADMIN_PORT"
		fi
		return 0
	fi

	fw_open "$DNS_PORT" udp
	fw_open "$DNS_PORT" tcp
	if [ -n "$OPT_HOSTNAME" ]; then
		fw_open 80 tcp
		fw_open 443 tcp
		fw_open "$DOT_PORT" tcp
	else
		fw_open "$ADMIN_PORT" tcp
	fi

	if [ "$OPT_DRY_RUN" -eq 0 ]; then
		case "$FIREWALL" in
			firewalld)
				firewall-cmd --reload >/dev/null
				log_ok "Opened ports in firewalld"
				;;
			ufw)
				log_ok "Opened ports in ufw"
				;;
			pf)
				backup_file /etc/pf.conf
				_pftmp=$(make_temp_file)
				awk -v b="$PF_BEGIN_MARKER" -v e="$PF_END_MARKER" '
					$0 == b { skip=1; next }
					$0 == e { skip=0; next }
					!skip { print }
				' /etc/pf.conf >"$_pftmp"
				{
					printf '\n%s\n' "$PF_BEGIN_MARKER"
					printf 'pass in quick proto { tcp udp } to port %s\n' "$DNS_PORT"
					if [ -n "$OPT_HOSTNAME" ]; then
						printf 'pass in quick proto tcp to port { 80 443 %s }\n' "$DOT_PORT"
					else
						printf 'pass in quick proto tcp to port %s\n' "$ADMIN_PORT"
					fi
					printf '%s\n' "$PF_END_MARKER"
				} >>"$_pftmp"
				if pfctl -nf "$_pftmp" >/dev/null 2>&1; then
					mv "$_pftmp" /etc/pf.conf
					pfctl -f /etc/pf.conf >/dev/null 2>&1
					manifest_add "PF_BLOCK_FILE" "/etc/pf.conf"
					log_ok "Validated and loaded pf rules"
				else
					log_warn "pfctl validation failed; left /etc/pf.conf untouched."
				fi
				;;
		esac
	fi
}

configure_system_resolver() {
	if [ "$USE_SYSTEM_RESOLVER" -eq 0 ]; then
		return 0
	fi
	CURRENT_STEP="system-resolver"
	if [ "$OPT_DRY_RUN" -eq 1 ]; then
		log_info "[dry-run] configure host resolver to 127.0.0.1"
		return 0
	fi
	if ! dns_lookup "example.com" "127.0.0.1" "A" | grep -E '^[0-9]+\.' >/dev/null 2>&1; then
		log_warn "Vortex did not answer for example.com on 127.0.0.1; refusing to modify /etc/resolv.conf."
		return 0
	fi

	if [ "$OS_FAMILY" = "freebsd" ]; then
		backup_file /etc/resolv.conf
		if [ -f /etc/resolvconf.conf ] || have_cmd resolvconf; then
			backup_file /etc/resolvconf.conf
			printf 'name_servers="127.0.0.1" # vortex-managed\n' >>/etc/resolvconf.conf
			resolvconf -u 2>/dev/null || true
			manifest_add "RESOLV_MODIFIED" "freebsd-resolvconf"
		else
			printf 'nameserver 127.0.0.1\n' >/etc/resolv.conf
			manifest_add "RESOLV_MODIFIED" "direct"
		fi
		log_ok "Configured FreeBSD host resolver to 127.0.0.1"
		return 0
	fi

	if [ -d /run/systemd/system ] && systemctl is-active --quiet systemd-resolved 2>/dev/null; then
		cat >/etc/systemd/resolved.conf.d/vortex-dns.conf <<'EOF'
[Resolve]
DNS=127.0.0.1
EOF
		manifest_add "RESOLVED_DROPIN" "/etc/systemd/resolved.conf.d/vortex-dns.conf"
		systemctl restart systemd-resolved
		log_ok "Configured systemd-resolved to forward host queries to 127.0.0.1"
	elif have_cmd nmcli && systemctl is-active --quiet NetworkManager 2>/dev/null; then
		mkdir -p /etc/NetworkManager/conf.d
		cat >/etc/NetworkManager/conf.d/99-vortex-dns.conf <<'EOF'
[main]
dns=none
EOF
		manifest_add "FILE" "/etc/NetworkManager/conf.d/99-vortex-dns.conf"
		backup_file /etc/resolv.conf
		printf 'nameserver 127.0.0.1\n' >/etc/resolv.conf
		manifest_add "RESOLV_MODIFIED" "networkmanager"
		systemctl reload NetworkManager 2>/dev/null || true
		log_ok "Configured NetworkManager + /etc/resolv.conf to use 127.0.0.1"
	elif [ "$DISTRO" = "alpine" ]; then
		mkdir -p /etc/udhcpc
		backup_file /etc/udhcpc/udhcpc.conf
		printf 'RESOLV_CONF="no" # vortex-managed\n' >>/etc/udhcpc/udhcpc.conf
		manifest_add "UDHCPC_CONF" "/etc/udhcpc/udhcpc.conf"
		backup_file /etc/resolv.conf
		printf 'nameserver 127.0.0.1\n' >/etc/resolv.conf
		manifest_add "RESOLV_MODIFIED" "alpine-udhcpc"
		log_ok "Configured Alpine udhcpc + /etc/resolv.conf to use 127.0.0.1"
	else
		backup_file /etc/resolv.conf
		printf 'nameserver 127.0.0.1\n' >/etc/resolv.conf
		manifest_add "RESOLV_MODIFIED" "direct"
		log_ok "Updated /etc/resolv.conf to use 127.0.0.1"
	fi
}

check_healthz() {
	_h_url="http://127.0.0.1:${ADMIN_PORT}/healthz"
	fetch_stdout "$_h_url" | grep -F "ok" >/dev/null 2>&1
}

show_recent_logs() {
	log_warn "Last 20 lines of Vortex logs:"
	case "$INIT" in
		systemd) journalctl -u vortex --no-pager -n 20 2>/dev/null || true ;;
		openrc) tail -n 20 "${LOG_DIR}/vortex.err" "${LOG_DIR}/vortex.log" 2>/dev/null || true ;;
		rcd) tail -n 20 "${LOG_DIR}/vortex.log" 2>/dev/null || true ;;
	esac
}

verify_tls_and_dot() {
	if [ -z "$OPT_HOSTNAME" ] || [ "$OPT_DRY_RUN" -eq 1 ]; then
		return 0
	fi
	CURRENT_STEP="verify-tls-dot"
	log_info "Waiting up to 120s for Caddy to issue Let's Encrypt certificate for ${OPT_HOSTNAME}..."
	_cert_ok=0
	if wait_until 120 "${LIB_DIR}/sync-cert.sh"; then
		_cert_ok=1
		log_ok "Certificate synced and Vortex DoT enabled on ${OPT_HOSTNAME}:${DOT_PORT}"
	else
		log_warn "Certificate still pending; DoT will activate automatically once Caddy finishes issuance (checked every 12h)."
	fi

	printf '\n%sTLS / DoH / DoT Verification:%s\n' "$C_BOLD" "$C_RESET"
	if svc_is_active "caddy"; then
		printf '  [PASS] Caddy reverse proxy is running\n'
	else
		printf '  [FAIL] Caddy is not running\n'
	fi

	if [ "$_cert_ok" -eq 1 ]; then
		printf '  [PASS] TLS certificate present at %s/tls/fullchain.pem\n' "$CONF_DIR"
	else
		printf '  [WARN] TLS certificate pending issuance\n'
	fi

	# Real RFC 8484 DoH GET query for example.com (wire DNS query in base64url)
	_doh_out=$(fetch_stdout "https://${OPT_HOSTNAME}/dns-query?dns=AAABAAABAAAAAAAAA2V4YW1wbGUDY29tAAABAAE" | wc -c | tr -d ' ' || printf '0')
	if [ "${_doh_out:-0}" -ge 12 ]; then
		printf '  [PASS] DoH endpoint https://%s/dns-query answered (%s bytes)\n' "$OPT_HOSTNAME" "$_doh_out"
	else
		printf '  [WARN] DoH check failed or cert still pending for https://%s/dns-query\n' "$OPT_HOSTNAME"
	fi

	if have_cmd openssl; then
		if printf '' | openssl s_client -connect "${OPT_HOSTNAME}:${DOT_PORT}" -servername "$OPT_HOSTNAME" -brief 2>&1 | grep -i "CONNECTION ESTABLISHED" >/dev/null 2>&1; then
			printf '  [PASS] DoT TLS handshake succeeded on %s:%s\n' "$OPT_HOSTNAME" "$DOT_PORT"
		else
			printf '  [WARN] DoT handshake pending on %s:%s\n' "$OPT_HOSTNAME" "$DOT_PORT"
		fi
	fi
}

print_summary() {
	detect_public_ips
	_disp_ip="${SERVER_IPV4:-127.0.0.1}"

	printf '\n%s============================================================%s\n' "$C_BOLD" "$C_RESET"
	printf '%sVortex DNS Server is installed and running%s\n' "$C_GREEN" "$C_RESET"
	printf '%s============================================================%s\n' "$C_BOLD" "$C_RESET"

	if [ -n "$OPT_HOSTNAME" ]; then
		printf '  Admin panel:     https://%s/\n' "$OPT_HOSTNAME"
	else
		printf '  Admin panel:     http://%s:%s/  %s(HTTP only — no TLS)%s\n' "$_disp_ip" "$ADMIN_PORT" "$C_YELLOW" "$C_RESET"
	fi
	printf '  Admin username:  %s\n' "$ADMIN_USER"
	if [ -n "$ADMIN_PASS" ]; then
		printf '  Admin password:  %s%s%s  (shown ONCE — store it safely)\n' "$C_BOLD" "$ADMIN_PASS" "$C_RESET"
	fi
	printf '  DNS server:      %s (UDP & TCP port %s)\n' "$_disp_ip" "$DNS_PORT"
	if [ -n "$OPT_HOSTNAME" ]; then
		printf '  Android DoT:     %s (port %s)\n' "$OPT_HOSTNAME" "$DOT_PORT"
		printf '  Browser DoH:     https://%s/dns-query\n' "$OPT_HOSTNAME"
	fi
	printf '\n  Useful commands:\n'
	case "$INIT" in
		systemd)
			printf '    Status:        systemctl status vortex\n'
			printf '    Logs:          journalctl -u vortex -f\n'
			printf '    Restart:       systemctl restart vortex\n'
			;;
		openrc)
			printf '    Status:        rc-service vortex status\n'
			printf '    Logs:          tail -f %s/vortex.log\n' "$LOG_DIR"
			printf '    Restart:       rc-service vortex restart\n'
			;;
		rcd)
			printf '    Status:        service vortex status\n'
			printf '    Logs:          tail -f %s/vortex.log\n' "$LOG_DIR"
			printf '    Restart:       service vortex restart\n'
			;;
	esac
	printf '    Check config:  %s check-config -c %s/vortex.yaml\n' "$BIN_PATH" "$CONF_DIR"
	printf '    Uninstall:     %s\n' "$UNINSTALL_BIN"
	printf '\n  Install log:     %s\n' "$INSTALL_LOG"
	printf '  Manifest:        %s\n' "$MANIFEST_FILE"
	printf '\n%sCloud firewall reminder:%s Ensure your provider security group allows\n' "$C_YELLOW" "$C_RESET"
	if [ -n "$OPT_HOSTNAME" ]; then
		printf '  UDP/TCP 53 (DNS), TCP 80 & 443 (HTTPS/DoH), and TCP 853 (DoT).\n'
	else
		printf '  UDP/TCP 53 (DNS) and TCP %s (Admin Web UI).\n' "$ADMIN_PORT"
	fi
	printf '%s============================================================%s\n' "$C_BOLD" "$C_RESET"
}

# ==============================================================================
# MAIN
# ==============================================================================
main() {
	setup_colors
	parse_args "$@"
	detect_platform

	if [ "$OPT_PRINT_OS_INFO" -eq 1 ]; then
		print_os_info
		exit 0
	fi

	ensure_root "$@"

	printf '%sVortex DNS Installer%s (%s / %s / %s / %s)\n\n' \
		"$C_BOLD" "$C_RESET" "$DISTRO" "$INIT" "$PKG" "$ARCH"

	manifest_init
	install_prereqs
	check_existing_install
	handle_port_53_conflict
	check_other_ports
	ask_system_resolver_pref

	# STEP 1: Optional Hostname
	step_hostname

	# STEP 2: Server Mode
	step_server_mode

	# STEP 3: Admin Account
	step_admin_account

	# STEP 4: Main Setup
	CURRENT_STEP="main-setup"
	user_create "vortex"
	if [ "$OPT_DRY_RUN" -eq 0 ]; then
		mkdir -p "$CONF_DIR" "$DATA_DIR" "$LOG_DIR" "$LIB_DIR"
		chmod 0750 "$CONF_DIR" "$DATA_DIR" "$LOG_DIR"
		chown root:vortex "$CONF_DIR"
		chown vortex:vortex "$DATA_DIR" "$LOG_DIR"
	fi
	manifest_add "DIR" "$CONF_DIR"
	manifest_add "DIR" "$DATA_DIR"
	manifest_add "DIR" "$LOG_DIR"
	manifest_add "DIR" "$LIB_DIR"

	install_binary
	install_uninstaller_copy
	write_vortex_config
	create_admin_user_in_db
	configure_selinux
	configure_freebsd_portacl
	svc_install_unit
	svc_enable "vortex"
	svc_restart "vortex"

	if [ "$OPT_DRY_RUN" -eq 0 ]; then
		CURRENT_STEP="healthz-wait"
		log_info "Waiting for Vortex /healthz on 127.0.0.1:${ADMIN_PORT}..."
		if ! wait_until 30 check_healthz; then
			show_recent_logs
			log_err "Vortex did not become healthy within 30 seconds."
			exit 1
		fi
		log_ok "Vortex /healthz responded OK"

		_dns_test=$(dns_lookup "example.com" "127.0.0.1" "A" | head -n 1 || true)
		if [ -n "$_dns_test" ]; then
			log_ok "Live DNS test @127.0.0.1 example.com -> ${_dns_test}"
		else
			log_warn "Live DNS test @127.0.0.1 example.com returned empty (check upstream network)"
		fi

		if [ "$(get_selinux_mode)" = "Enforcing" ] && have_cmd ausearch; then
			_avc=$(ausearch -m avc -ts recent 2>/dev/null | grep -i vortex || true)
			if [ -n "$_avc" ]; then
				log_warn "SELinux AVC denials detected for Vortex:"
				printf '%s\n' "$_avc" >&2
			else
				log_ok "No SELinux AVC denials for Vortex"
			fi
		fi
	fi

	configure_system_resolver
	configure_firewall

	if [ -n "$OPT_HOSTNAME" ]; then
		ensure_caddy_installed
		configure_caddy_snippet
		install_cert_sync_helper
		verify_tls_and_dot
	fi

	INSTALL_OK=1
	print_summary
}

main "$@"
