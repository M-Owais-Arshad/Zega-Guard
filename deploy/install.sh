#!/usr/bin/env bash
set -euo pipefail
umask 022

# Zega Guard — Production VPS Auto-Verifier & Installer
# Supports Debian 11/12 and Ubuntu 20.04/22.04/24.04 LTS.

SOURCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
TARGET_DIR="/opt/zega-guard"
ENV_DIR="/etc/zega-guard"
ENV_FILE="$ENV_DIR/zega-guard.env"
ZEGA_HOST="${ZEGA_HOST:-0.0.0.0}"
ZEGA_PORT="${ZEGA_PORT:-2098}"
ZEGA_OPEN_UFW="${ZEGA_OPEN_UFW:-1}"
ZEGA_ENFORCE="${ZEGA_ENFORCE:-1}"
ZEGA_ADMIN_USERNAME="${ZEGA_ADMIN_USERNAME:-admin}"
ZEGA_ADMIN_PASSWORD="${ZEGA_ADMIN_PASSWORD:-}"

log()  { printf '[zega-guard] %s\n' "$*"; }
warn() { printf '[zega-guard][WARN] %s\n' "$*" >&2; }
die()  { printf '[zega-guard][ERROR] %s\n' "$*" >&2; exit 1; }

validate_inputs() {
  python3 - "$ZEGA_HOST" "$ZEGA_PORT" <<'PY' || die "Invalid ZEGA_HOST or ZEGA_PORT value."
import ipaddress, sys
host, port_str = sys.argv[1], sys.argv[2]
if any(ch in host for ch in ("\n", "\r", " ", "\t")):
    raise SystemExit(1)
ipaddress.ip_address(host)
port = int(port_str)
if not (1 <= port <= 65535):
    raise SystemExit(1)
PY
  if [[ "$ZEGA_OPEN_UFW" != "0" && "$ZEGA_OPEN_UFW" != "1" ]]; then
    die "ZEGA_OPEN_UFW must be 0 or 1."
  fi
  if [[ "$ZEGA_ENFORCE" != "0" && "$ZEGA_ENFORCE" != "1" ]]; then
    die "ZEGA_ENFORCE must be 0 or 1."
  fi
}

preflight_checks() {
  if [[ "$(id -u)" -ne 0 ]]; then
    die "Run this installer as root (e.g., sudo bash install.sh)."
  fi

  if [[ ! -r /etc/os-release ]]; then
    die "Unsupported OS: /etc/os-release not found."
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${ID:-}" in
    ubuntu|debian) ;;
    *) warn "Detected OS '${ID:-unknown}'. Proceeding with Debian/Ubuntu apt layout." ;;
  esac

  command -v apt-get >/dev/null 2>&1 || die "apt-get is required on this VPS."
  command -v systemctl >/dev/null 2>&1 || die "systemd is required on this VPS."

  local arch mem_mb disk_mb
  arch=$(uname -m)
  mem_mb=$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
  disk_mb=$(df -Pm /opt 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)
  log "System check: ${PRETTY_NAME:-Linux} | arch=${arch} | RAM=${mem_mb}MB | Free(/opt)=${disk_mb}MB"
  if [[ "$mem_mb" -gt 0 && "$mem_mb" -lt 256 ]]; then
    warn "Low memory detected (${mem_mb}MB). Zega Guard stays <45MB idle, capped at 128M."
  fi
  if [[ "$disk_mb" -gt 0 && "$disk_mb" -lt 200 ]]; then
    die "Insufficient disk space in /opt (${disk_mb}MB free; need at least 200MB)."
  fi

  for p in "$TARGET_DIR" "$TARGET_DIR/backend" "$TARGET_DIR/brain" "$TARGET_DIR/frontend" \
           "$TARGET_DIR/frontend/assets" "$TARGET_DIR/frontend/assets/css" \
           "$TARGET_DIR/frontend/assets/img" "$TARGET_DIR/frontend/assets/js" \
           "$TARGET_DIR/bin" "$TARGET_DIR/.venv" \
           "$TARGET_DIR/data" "$ENV_DIR"; do
    if [[ -L "$p" ]]; then
      die "Unexpected symlink at $p; aborting for safety."
    fi
  done

  if command -v ss >/dev/null 2>&1; then
    local holder
    holder=$(ss -tlnp 2>/dev/null | awk -v port=":${ZEGA_PORT}" '$4 ~ port"$" {print $0}' || true)
    if [[ -n "$holder" && "$holder" != *"python"* ]]; then
      warn "Port ${ZEGA_PORT} appears in use: $holder"
    fi
  fi
}

install_dependencies() {
  local missing=()
  local need_python_pkg=0

  if ! command -v python3 >/dev/null 2>&1; then
    need_python_pkg=1
  elif ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    die "Python 3.10+ is required. Found: $(python3 --version 2>&1)"
  fi

  if [[ "$need_python_pkg" -eq 1 ]] || ! python3 -m venv --help >/dev/null 2>&1 || ! python3 -c 'import ensurepip' 2>/dev/null; then
    missing+=(python3 python3-venv python3-pip)
  fi
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  command -v iptables >/dev/null 2>&1 || missing+=(iptables)
  if [[ ! -e /etc/ssl/certs/ca-certificates.crt ]]; then
    missing+=(ca-certificates)
  fi
  if [[ ! -e /var/log/auth.log && ! -e /usr/sbin/rsyslogd ]]; then
    missing+=(rsyslog)
  fi

  if [[ "${#missing[@]}" -gt 0 ]]; then
    log "Installing missing system packages: ${missing[*]}"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq "${missing[@]}"
    if systemctl list-unit-files rsyslog.service >/dev/null 2>&1; then
      systemctl enable --now rsyslog >/dev/null 2>&1 || true
    fi
  else
    log "All required system packages are already installed."
  fi

  python3 -c 'import sys, venv; sys.exit(sys.version_info < (3, 10))' \
    || die "Python 3.10+ with venv module is required after package installation."
  validate_inputs
}

deploy_files_and_venv() {
  if ! id zega-guard >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$TARGET_DIR" --shell /usr/sbin/nologin zega-guard
  fi
  usermod -aG adm zega-guard 2>/dev/null || true

  install -d -m 0755 "$TARGET_DIR" "$TARGET_DIR/backend" "$TARGET_DIR/brain" \
    "$TARGET_DIR/frontend/assets/css" "$TARGET_DIR/frontend/assets/img" \
    "$TARGET_DIR/frontend/assets/js" "$TARGET_DIR/bin" "$TARGET_DIR/sample_logs"
  install -d -o zega-guard -g zega-guard -m 0700 "$TARGET_DIR/data"
  install -d -o root -g zega-guard -m 0750 "$ENV_DIR"

  install -m 0644 "$SOURCE_DIR"/backend/*.py "$TARGET_DIR/backend/"
  install -m 0644 "$SOURCE_DIR/brain/db_schema.sql" "$TARGET_DIR/brain/"
  install -m 0644 "$SOURCE_DIR/frontend/index.html" "$TARGET_DIR/frontend/"
  install -m 0644 "$SOURCE_DIR"/frontend/assets/css/*.css "$TARGET_DIR/frontend/assets/css/"
  install -m 0644 "$SOURCE_DIR"/frontend/assets/img/* "$TARGET_DIR/frontend/assets/img/"
  install -m 0644 "$SOURCE_DIR"/frontend/assets/js/*.js "$TARGET_DIR/frontend/assets/js/"
  install -m 0644 "$SOURCE_DIR"/sample_logs/* "$TARGET_DIR/sample_logs/"
  install -m 0644 "$SOURCE_DIR/run.py" "$SOURCE_DIR/requirements.txt" "$TARGET_DIR/"
  install -m 0755 "$SOURCE_DIR/bin/zega-cli" "$TARGET_DIR/bin/"

  if [[ ! -x "$TARGET_DIR/.venv/bin/python" ]] || ! "$TARGET_DIR/.venv/bin/python" -m pip --version >/dev/null 2>&1; then
    log "Creating isolated Python virtualenv at $TARGET_DIR/.venv..."
    rm -rf "$TARGET_DIR/.venv"
    python3 -m venv "$TARGET_DIR/.venv"
  fi
  log "Installing Python requirements into isolated .venv..."
  "$TARGET_DIR/.venv/bin/python" -m pip install --quiet -r "$TARGET_DIR/requirements.txt"

  (cd "$TARGET_DIR" && PYTHONPATH="$TARGET_DIR" "$TARGET_DIR/.venv/bin/python" -c "import fastapi, uvicorn, backend.main") \
    || die "Backend import verification failed inside $TARGET_DIR/.venv."

  ln -sf "$TARGET_DIR/bin/zega-cli" /usr/local/bin/zega-cli
}

configure_env_and_systemd() {
  local discovered_logs="/var/log/auth.log"
  for candidate in /var/log/ufw.log /var/log/kern.log /var/log/fail2ban.log /var/log/nginx/access.log /var/log/apache2/access.log; do
    if [[ -f "$candidate" ]]; then
      discovered_logs="${discovered_logs}:${candidate}"
    fi
  done
  if [[ ! -e "$ENV_FILE" ]]; then
    install -o root -g zega-guard -m 0640 /dev/null "$ENV_FILE"
    cat > "$ENV_FILE" <<ENV
ZEGA_GUARD_HOST=${ZEGA_HOST}
ZEGA_GUARD_PORT=${ZEGA_PORT}
ZEGA_GUARD_ENFORCE=${ZEGA_ENFORCE}
ZEGA_GUARD_PORTS=${ZEGA_PORT}
ZEGA_GUARD_FIREWALL_SOCKET=/run/zega-guard-firewall.sock
ZEGA_GUARD_LOG_PATHS=${discovered_logs}
ENV
  else
    grep -q '^ZEGA_GUARD_HOST=' "$ENV_FILE" || printf '\nZEGA_GUARD_HOST=%s\n' "$ZEGA_HOST" >> "$ENV_FILE"
    grep -q '^ZEGA_GUARD_PORT=' "$ENV_FILE" || printf 'ZEGA_GUARD_PORT=%s\n' "$ZEGA_PORT" >> "$ENV_FILE"
    grep -q '^ZEGA_GUARD_LOG_PATHS=' "$ENV_FILE" || printf 'ZEGA_GUARD_LOG_PATHS=%s\n' "$discovered_logs" >> "$ENV_FILE"
  fi

  install -m 0644 "$SOURCE_DIR/deploy/zega-guard.service" /etc/systemd/system/zega-guard.service
  install -m 0644 "$SOURCE_DIR/deploy/zega-guard-firewall.socket" /etc/systemd/system/zega-guard-firewall.socket
  install -m 0644 "$SOURCE_DIR/deploy/zega-guard-firewall@.service" /etc/systemd/system/zega-guard-firewall@.service

  if [[ "$ZEGA_OPEN_UFW" == "1" ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "${ZEGA_PORT}/tcp" >/dev/null 2>&1 || true
    log "Allowed TCP port ${ZEGA_PORT} in active UFW (ZEGA_OPEN_UFW=1)."
  fi

  systemctl daemon-reload
  systemctl enable --now zega-guard-firewall.socket >/dev/null 2>&1 || true
  systemctl enable zega-guard.service >/dev/null 2>&1 || true
  systemctl restart zega-guard.service
}

bootstrap_admin_if_needed() {
  local admin_count
  admin_count=$(su -s /bin/sh zega-guard -c "cd '$TARGET_DIR' && PYTHONPATH='$TARGET_DIR' ZEGA_GUARD_DB='$TARGET_DIR/data/zega-guard.db' '$TARGET_DIR/.venv/bin/python' -c 'from backend.database import Database; db=Database(); db.initialize();
with db.connect() as conn:
    print(conn.execute(\"SELECT COUNT(*) FROM users\").fetchone()[0])'")

  CREATED_PASSWORD=""
  if [[ "$admin_count" == "0" ]]; then
    if [[ -z "$ZEGA_ADMIN_PASSWORD" ]]; then
      ZEGA_ADMIN_PASSWORD=$("$TARGET_DIR/.venv/bin/python" -c "import secrets; print(secrets.token_urlsafe(14))")
    fi
    (
      export ZEGA_U="$ZEGA_ADMIN_USERNAME"
      export ZEGA_P="$ZEGA_ADMIN_PASSWORD"
      python3 -c 'import json, os; print(json.dumps({"u": os.environ["ZEGA_U"], "p": os.environ["ZEGA_P"]}))'
    ) | su -s /bin/sh zega-guard -c "cd '$TARGET_DIR' && PYTHONPATH='$TARGET_DIR' ZEGA_GUARD_DB='$TARGET_DIR/data/zega-guard.db' '$TARGET_DIR/.venv/bin/python' -c 'import json, sys; from backend.database import Database; from backend.auth import Auth; data=json.load(sys.stdin); db=Database(); db.initialize(); assert Auth(db).bootstrap(data[\"u\"], data[\"p\"])'"
    CREATED_PASSWORD="$ZEGA_ADMIN_PASSWORD"
    log "Bootstrapped initial administrator '${ZEGA_ADMIN_USERNAME}'."
  else
    log "Existing administrator preserved (${admin_count} user(s) in DB)."
  fi
}

verify_and_print_summary() {
  local active_host="$ZEGA_HOST"
  local active_port="$ZEGA_PORT"
  if [[ -r "$ENV_FILE" ]]; then
    local env_host env_port
    env_host=$(awk -F= '/^ZEGA_GUARD_HOST=/{print $2; exit}' "$ENV_FILE" | tr -d ' \r')
    env_port=$(awk -F= '/^ZEGA_GUARD_PORT=/{print $2; exit}' "$ENV_FILE" | tr -d ' \r')
    [[ -n "$env_host" ]] && active_host="$env_host"
    [[ -n "$env_port" ]] && active_port="$env_port"
  fi
  local check_host="127.0.0.1"
  if [[ "$active_host" != "0.0.0.0" && "$active_host" != "::" ]]; then
    check_host="$active_host"
  fi
  local check_url_host="$check_host"
  if [[ "$check_url_host" == *:* ]]; then
    check_url_host="[${check_url_host}]"
  fi
  local healthy=0
  for _ in $(seq 1 15); do
    if curl -fsS --max-time 2 "http://${check_url_host}:${active_port}/api/system/health" >/dev/null 2>&1; then
      healthy=1
      break
    fi
    sleep 1
  done

  if [[ "$healthy" -ne 1 ]]; then
    journalctl -u zega-guard.service -n 30 --no-pager >&2 || true
    die "Zega Guard health check failed on ${check_url_host}:${active_port}."
  fi

  local display_host="$active_host"
  if [[ "$active_host" == "0.0.0.0" || "$active_host" == "::" ]]; then
    display_host=$(curl -fsS --max-time 4 https://api.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo "YOUR_VPS_IP")
  fi
  local display_url_host="$display_host"
  if [[ "$display_url_host" == *:* ]]; then
    display_url_host="[${display_url_host}]"
  fi

  printf '\n============================================================\n'
  printf '  Zega Guard Enterprise SOC - Installation Complete!\n'
  printf '============================================================\n'
  printf '  Portal URL : http://%s:%s/\n' "$display_url_host" "$active_port"
  if [[ "$active_host" == "127.0.0.1" || "$active_host" == "::1" ]]; then
    printf '  Note       : Bound to loopback. Put behind HTTPS reverse proxy\n'
    printf '               or SSH tunnel (or pass ZEGA_HOST=0.0.0.0).\n'
  elif [[ "$active_host" == "0.0.0.0" || "$active_host" == "::" ]]; then
    printf '  Note       : Exposed on all interfaces (use HTTPS reverse proxy\n'
    printf '               with ZEGA_HOST=127.0.0.1 ZEGA_OPEN_UFW=0 for TLS).\n'
  fi
  if [[ -n "$CREATED_PASSWORD" ]]; then
    printf '  Username   : %s\n' "$ZEGA_ADMIN_USERNAME"
    printf '  Password   : %s\n' "$CREATED_PASSWORD"
    printf '  (Save this password now - it is PBKDF2-hashed in SQLite)\n'
  else
    printf '  Admin Auth : Existing administrator account active\n'
  fi
  printf '  Service    : systemctl status zega-guard\n'
  printf '  CLI Tools  : sudo -u zega-guard zega-cli status | unlock | allow <IP>\n'
  printf '============================================================\n\n'
}

main() {
  log "Starting Zega Guard VPS installation..."
  preflight_checks
  install_dependencies
  deploy_files_and_venv
  configure_env_and_systemd
  bootstrap_admin_if_needed
  verify_and_print_summary
}

main "$@"
