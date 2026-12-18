#!/usr/bin/env bash
set -euo pipefail
umask 022

if [[ "$(id -u)" != 0 ]]; then
  printf '%s\n' 'Run this installer as root on Debian or Ubuntu.' >&2
  exit 1
fi

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
target=/opt/cyberguard
for path in "$target" "$target/backend" "$target/brain" "$target/frontend" "$target/frontend/assets" \
  "$target/frontend/assets/css" "$target/frontend/assets/js" "$target/bin" "$target/.venv" "$target/data" /etc/cyberguard; do
  if [[ -L "$path" ]]; then
    printf 'Unexpected symlink at %s\n' "$path" >&2
    exit 1
  fi
done

if ! command -v python3 >/dev/null || ! python3 -c 'import sys, venv; sys.exit(sys.version_info < (3, 10))'; then
  printf '%s\n' 'Install Python 3.10+ and python3-venv before running this installer.' >&2
  exit 1
fi

if ! id cyberguard >/dev/null 2>&1; then
  useradd --system --user-group --home-dir "$target" --shell /usr/sbin/nologin cyberguard
fi
usermod -aG adm cyberguard 2>/dev/null || true
install -d -m 0755 "$target" "$target/backend" "$target/brain" "$target/frontend/assets/css" \
  "$target/frontend/assets/js" "$target/bin"
install -d -o cyberguard -g cyberguard -m 0700 "$target/data"
install -d -o root -g cyberguard -m 0750 /etc/cyberguard
install -m 0644 "$source_dir"/backend/*.py "$target/backend/"
install -m 0644 "$source_dir/brain/db_schema.sql" "$target/brain/"
install -m 0644 "$source_dir/frontend/index.html" "$target/frontend/"
install -m 0644 "$source_dir"/frontend/assets/css/*.css "$target/frontend/assets/css/"
install -m 0644 "$source_dir"/frontend/assets/js/*.js "$target/frontend/assets/js/"
install -m 0644 "$source_dir/run.py" "$source_dir/requirements.txt" "$target/"
install -m 0755 "$source_dir/bin/cyberguard-cli" "$target/bin/"
install -m 0644 "$source_dir/deploy/cyberguard.service" /etc/systemd/system/cyberguard.service
install -m 0644 "$source_dir/deploy/cyberguard-firewall.socket" \
  "$source_dir/deploy/cyberguard-firewall@.service" /etc/systemd/system/

if [[ ! -e /etc/cyberguard/cyberguard.env ]]; then
  install -o root -g cyberguard -m 0640 /dev/null /etc/cyberguard/cyberguard.env
  cat > /etc/cyberguard/cyberguard.env <<'ENV'
CYBERGUARD_HOST=0.0.0.0
CYBERGUARD_PORT=2098
CYBERGUARD_ENFORCE=0
CYBERGUARD_PORTS=2098
CYBERGUARD_FIREWALL_SOCKET=/run/cyberguard-firewall.sock
CYBERGUARD_LOG_PATHS=/var/log/auth.log:/var/log/nginx/access.log:/var/log/apache2/access.log
ENV
elif ! grep -q '^CYBERGUARD_HOST=' /etc/cyberguard/cyberguard.env; then
  printf '\nCYBERGUARD_HOST=0.0.0.0\nCYBERGUARD_PORT=2098\n' >> /etc/cyberguard/cyberguard.env
fi

if [[ ! -x "$target/.venv/bin/python" ]]; then
  python3 -m venv "$target/.venv"
fi
"$target/.venv/bin/python" -m pip install -r "$target/requirements.txt"
if [[ ! -e /usr/local/bin/cyberguard-cli && ! -L /usr/local/bin/cyberguard-cli ]]; then
  ln -s "$target/bin/cyberguard-cli" /usr/local/bin/cyberguard-cli
fi
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 2098/tcp >/dev/null 2>&1 || true
fi
systemctl daemon-reload
systemctl enable --now cyberguard.service
systemctl restart cyberguard.service
vps_ip=$(hostname -I 2>/dev/null | awk '{print $1}')
printf 'Zega Guard portal is live at http://%s:2098/\n' "${vps_ip:-YOUR_VPS_IP}"
printf '%s\n' 'Create the first administrator with: sudo -u cyberguard /opt/cyberguard/.venv/bin/python /opt/cyberguard/run.py --bootstrap-admin admin'
