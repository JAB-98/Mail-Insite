#!/usr/bin/env bash
# Mail Insite: native install for Debian 12/13 or Ubuntu 22.04+ (Proxmox LXC, VM or bare metal).
# No Docker: PostgreSQL, a Python virtualenv and two systemd services.
#
#   bash install.sh                      install the latest code from main
#   bash install.sh --version v1.3.0     install a release tag
#   bash install.sh --update             update an existing install and restart
#   bash install.sh --cloudflare-token T also install Cloudflare Tunnel (cloudflared)
#   bash install.sh --uninstall          remove services, code, database and settings
#                                        (add --purge to also delete /var/lib/mail-insite)
#
# On a Proxmox VE host this creates an LXC container (deploy/proxmox/create-lxc.sh)
# and installs inside it. Container options such as --id, --ip, --gw, --storage,
# --bridge, --vlan, --cores, --memory, --disk, --os, --password, --docker and --yes are
# passed through. In a terminal it shows the setup menu (default or advanced settings).
#   curl -fsSL .../install.sh | bash -s -- --ip 192.0.2.20/24 --gw 192.0.2.1
#
# Layout
#   /opt/mail-insite            code and virtualenv
#   /etc/mail-insite/mail-insite.env   settings (database URL, ports)
#   /var/lib/mail-insite        certificates, Let's Encrypt state, logo
#   mail-insite-web.service     dashboard on :8080 (+ :80 for Let's Encrypt)
#   mail-insite-smtp.service    SMTP on :25 (STARTTLS) and :465 (TLS)
set -euo pipefail
# The host's locale (often en_US.UTF-8) may not exist in a fresh container; C.UTF-8 always does.
export LANG=C.UTF-8 LC_ALL=C.UTF-8 LANGUAGE='' APT_LISTCHANGES_FRONTEND=none

REPO="${MAIL_INSITE_REPO:-https://github.com/JAB-98/Mail-Insite.git}"
VERSION="main"
UPDATE=0
CF_TOKEN=""
KEEP_MTA=0
NO_SYSTEMD=0   # for testing in plain containers
UNINSTALL=0
PURGE=0
ALLOW_PVE_HOST=0
PVE_ARGS=()    # passed through to create-lxc.sh on a Proxmox host

APP_DIR=/opt/mail-insite
ETC_DIR=/etc/mail-insite
ENV_FILE=$ETC_DIR/mail-insite.env
DATA_DIR=/var/lib/mail-insite
SVC_USER=mail-insite

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --update) UPDATE=1; shift ;;
    --cloudflare-token) CF_TOKEN="$2"; shift 2 ;;
    --keep-mta) KEEP_MTA=1; shift ;;
    --no-systemd) NO_SYSTEMD=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    --allow-proxmox-host) ALLOW_PVE_HOST=1; shift ;;
    --id|--hostname|--storage|--template-storage|--disk|--cores|--memory|--bridge|--vlan|--ip|--gw|--ip6|--os|--password)
      PVE_ARGS+=("$1" "$2"); shift 2 ;;
    --docker|--yes|-y) PVE_ARGS+=("$1"); shift ;;
    -h|--help) usage ;;
    *) echo "Unknown option: $1" >&2; usage 1 ;;
  esac
done

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run as root."
command -v apt-get >/dev/null || die "This installer supports Debian and Ubuntu."
export DEBIAN_FRONTEND=noninteractive

# ------------------------------------------------------------------ uninstall
if [ "$UNINSTALL" -eq 1 ]; then
  say "Removing Mail Insite"
  systemctl disable --now mail-insite-web mail-insite-smtp >/dev/null 2>&1 || true
  systemctl disable --now mail-insite-update.path >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/mail-insite-web.service /etc/systemd/system/mail-insite-smtp.service \
    /etc/systemd/system/mail-insite-update.service /etc/systemd/system/mail-insite-update.path
  systemctl daemon-reload 2>/dev/null || true
  if command -v psql >/dev/null && su - postgres -c "true" 2>/dev/null; then
    su - postgres -c "dropdb --if-exists mail_insite" 2>/dev/null || true
    su - postgres -c "psql -qc 'DROP ROLE IF EXISTS mail_insite'" 2>/dev/null || true
  fi
  rm -rf "$APP_DIR" "$ETC_DIR"
  [ "$PURGE" -eq 1 ] && rm -rf "$DATA_DIR"
  id "$SVC_USER" >/dev/null 2>&1 && userdel "$SVC_USER" 2>/dev/null || true
  if [ "$PURGE" -eq 1 ]; then say "Removed."; else say "Removed. Certificates are kept in $DATA_DIR (add --purge to delete them)."; fi
  echo "    PostgreSQL itself is still installed; remove it with: apt-get purge postgresql postgresql-*"
  echo "    If this installer stopped Postfix, turn it back on with: systemctl enable --now postfix"
  exit 0
fi

# ------------------------------------------------------------------ Proxmox host: build a container instead
if [ "$ALLOW_PVE_HOST" -eq 0 ] && { [ -d /etc/pve ] || command -v pveversion >/dev/null 2>&1; }; then
  say "This is a Proxmox VE host: creating a Mail Insite container instead of installing on the host."
  RAW_BASE="${MAIL_INSITE_RAW:-https://raw.githubusercontent.com/JAB-98/Mail-Insite}"
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
  if [ -n "$HERE" ] && [ -f "$HERE/../proxmox/create-lxc.sh" ]; then
    CREATE="$HERE/../proxmox/create-lxc.sh"
  else
    CREATE=$(mktemp)
    curl -fsSL "$RAW_BASE/$VERSION/deploy/proxmox/create-lxc.sh" -o "$CREATE"
  fi
  ARGS=(--version "$VERSION")
  [ -n "$CF_TOKEN" ] && ARGS+=(--cloudflare-token "$CF_TOKEN")
  exec bash "$CREATE" "${ARGS[@]}" "${PVE_ARGS[@]}"
fi

# ------------------------------------------------------------------ packages
say "Installing packages"
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  ca-certificates curl git python3 python3-venv python3-dev postgresql openssl >/dev/null
PY_OK=$(python3 -c 'import sys; print(int(sys.version_info >= (3, 11)))')
[ "$PY_OK" = 1 ] || die "Python 3.11 or newer is needed (Debian 12+ or Ubuntu 23.04+)."

# Port 25 must be free. Proxmox Debian templates ship Postfix for local mail.
if [ "$KEEP_MTA" -eq 0 ]; then
  for mta in postfix exim4; do
    if systemctl list-unit-files "$mta.service" >/dev/null 2>&1 && systemctl is-enabled "$mta" >/dev/null 2>&1; then
      warn "Stopping and disabling $mta so Mail Insite can receive reports on port 25 (use --keep-mta to skip)."
      systemctl disable --now "$mta" >/dev/null 2>&1 || true
    fi
  done
fi

# ------------------------------------------------------------------ user and folders
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SVC_USER"
install -d -o "$SVC_USER" -g "$SVC_USER" -m 0750 "$DATA_DIR"
install -d -o root -g "$SVC_USER" -m 0750 "$ETC_DIR"

# ------------------------------------------------------------------ code
say "Fetching Mail Insite ($VERSION)"
if [ -d "$APP_DIR/src/.git" ]; then
  git -C "$APP_DIR/src" fetch -q --depth 1 origin "$VERSION"
  git -C "$APP_DIR/src" checkout -q -f FETCH_HEAD
elif [ "$UPDATE" -eq 1 ]; then
  die "No existing install in $APP_DIR."
else
  install -d "$APP_DIR"
  git clone -q --depth 1 --branch "$VERSION" "$REPO" "$APP_DIR/src"
fi
COMMIT=$(git -C "$APP_DIR/src" rev-parse HEAD)
APP_VERSION=$(cat "$APP_DIR/src/VERSION")

say "Installing Python packages"
[ -x "$APP_DIR/venv/bin/python" ] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q --upgrade pip
if ! "$APP_DIR/venv/bin/pip" install -q -r "$APP_DIR/src/requirements.txt"; then
  warn "Some packages need compiling here; installing build tools and retrying."
  apt-get install -y -qq --no-install-recommends build-essential pkg-config \
    libxml2-dev libxmlsec1-dev libxmlsec1-openssl >/dev/null
  "$APP_DIR/venv/bin/pip" install -q --no-binary xmlsec,lxml -r "$APP_DIR/src/requirements.txt"
fi

# ------------------------------------------------------------------ database
if [ "$NO_SYSTEMD" -eq 1 ]; then
  pg_ctlcluster "$(ls /etc/postgresql | sort -V | tail -1)" main start 2>/dev/null || true
else
  systemctl enable --now postgresql >/dev/null
fi
for _ in $(seq 1 30); do su - postgres -c "pg_isready -q" && break; sleep 1; done

if [ ! -f "$ENV_FILE" ]; then
  say "Creating database"
  DB_PASS=$(openssl rand -hex 24)
  su - postgres -c "psql -q -v ON_ERROR_STOP=1" <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mail_insite') THEN
    CREATE ROLE mail_insite LOGIN PASSWORD '$DB_PASS';
  ELSE
    ALTER ROLE mail_insite PASSWORD '$DB_PASS';
  END IF;
END \$\$;
SQL
  su - postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='mail_insite'\"" | grep -q 1 \
    || su - postgres -c "createdb -O mail_insite -E UTF8 -T template0 --locale=C.UTF-8 mail_insite"

  umask 027
  cat > "$ENV_FILE" <<ENV
# Mail Insite settings. Restart both services after a change:
#   systemctl restart mail-insite-web mail-insite-smtp
DATABASE_URL=postgresql+psycopg://mail_insite:$DB_PASS@127.0.0.1:5432/mail_insite
DATA_DIR=$DATA_DIR
# Web dashboard. ACME_HTTP_PORT answers Let's Encrypt HTTP-01 checks; 0 turns it off.
WEB_HOST=0.0.0.0
WEB_PORT=8080
ACME_HTTP_PORT=80
# SMTP receiver: 25 = SMTP with STARTTLS, 465 = implicit TLS (0 turns it off).
SMTP_PORT=25
SMTPS_PORT=465
SMTP_PUBLIC_PORT=25
SMTPS_PUBLIC_PORT=465
STORE_RAW_MESSAGES=true
# DNS servers for the record checkers, e.g. 1.1.1.1,8.8.8.8 (default: system resolver)
DNS_RESOLVERS=
ENV
  chgrp "$SVC_USER" "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
fi

# 1.2.0 and earlier could create the database as SQL_ASCII when the container had no
# working locale. Recreate it as UTF-8 while it is still empty.
ENC=$(su - postgres -c "psql -tAc \"SELECT pg_encoding_to_char(encoding) FROM pg_database WHERE datname='mail_insite'\"" 2>/dev/null || true)
if [ "$ENC" = SQL_ASCII ]; then
  TABLES=$(su - postgres -c "psql -d mail_insite -tAc \"SELECT count(*) FROM pg_tables WHERE schemaname='public'\"" 2>/dev/null || echo 1)
  USERS=$(su - postgres -c "psql -d mail_insite -tAc 'SELECT count(*) FROM users'" 2>/dev/null || echo 0)
  if [ "$TABLES" = 0 ] || [ "$USERS" = 0 ]; then
    say "Recreating the empty database with UTF-8 encoding"
    systemctl stop mail-insite-web mail-insite-smtp >/dev/null 2>&1 || true
    su - postgres -c "dropdb mail_insite && createdb -O mail_insite -E UTF8 -T template0 --locale=C.UTF-8 mail_insite"
  else
    warn "The database uses SQL_ASCII encoding. It works, but non-English text is stored as raw bytes."
  fi
fi

# Build info shown in the footer and About page
sed -i '/^APP_VERSION=\|^BUILD_COMMIT=\|^BUILD_DATE=\|^SOURCE_URL=\|^INSTALL_METHOD=/d' "$ENV_FILE"
cat >> "$ENV_FILE" <<ENV
INSTALL_METHOD=lxc
APP_VERSION=$APP_VERSION
BUILD_COMMIT=$COMMIT
BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
SOURCE_URL=${REPO%.git}
ENV

# ------------------------------------------------------------------ services
if [ "$NO_SYSTEMD" -eq 0 ]; then
  say "Installing services"
  for svc in web smtp; do
    if [ "$svc" = web ]; then
      desc="Mail Insite web dashboard"; cmd="$APP_DIR/venv/bin/python -m app.serve"
    else
      desc="Mail Insite SMTP receiver (DMARC and TLS-RPT reports)"; cmd="$APP_DIR/venv/bin/python -m app.smtp_server"
    fi
    cat > "/etc/systemd/system/mail-insite-$svc.service" <<UNIT
[Unit]
Description=$desc
After=network-online.target postgresql.service
Wants=network-online.target
Requires=postgresql.service

[Service]
User=$SVC_USER
Group=$SVC_USER
WorkingDirectory=$APP_DIR/src
EnvironmentFile=$ENV_FILE
Environment=PYTHONUNBUFFERED=1
Environment=PATH=$APP_DIR/venv/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=$cmd
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectHome=yes
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
UNIT
  done
  # Updates started from the web app: it creates $DATA_DIR/update-request, this runs as root.
  cat > /etc/systemd/system/mail-insite-update.service <<UNIT
[Unit]
Description=Mail Insite update (requested from the web app)

[Service]
Type=oneshot
ExecStart=/bin/bash $APP_DIR/src/deploy/lxc/update-runner.sh
UNIT
  cat > /etc/systemd/system/mail-insite-update.path <<UNIT
[Unit]
Description=Watch for Mail Insite update requests

[Path]
PathExists=$DATA_DIR/update-request
Unit=mail-insite-update.service

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable -q mail-insite-web mail-insite-smtp
  systemctl enable -q --now mail-insite-update.path
  systemctl restart mail-insite-web mail-insite-smtp
fi

# ------------------------------------------------------------------ Cloudflare Tunnel
# cloudflared is always installed so the tunnel can be set up from the web UI
# (setup wizard or Settings). --cloudflare-token also runs it as its own service.
if ! command -v cloudflared >/dev/null 2>&1; then
  say "Installing cloudflared"
  CF_DEB=$(mktemp --suffix=.deb)
  if curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$(dpkg --print-architecture).deb" -o "$CF_DEB" \
     && apt-get install -y -qq "$CF_DEB" >/dev/null 2>&1; then
    :
  else
    warn "Couldn't install cloudflared from GitHub. The tunnel option in the web UI won't work until it is installed."
  fi
  rm -f "$CF_DEB"
fi
if [ -n "$CF_TOKEN" ]; then
  say "Installing the Cloudflare Tunnel service"
  cloudflared service uninstall >/dev/null 2>&1 || true
  cloudflared service install "$CF_TOKEN"
  say "Tunnel installed. In Cloudflare, point the tunnel's public hostname at http://localhost:8080"
fi

# ------------------------------------------------------------------ done
[ "$NO_SYSTEMD" -eq 1 ] && { say "Installed (no systemd). Start: cd $APP_DIR/src && set -a && . $ENV_FILE && $APP_DIR/venv/bin/python -m app.serve"; exit 0; }

for _ in $(seq 1 90); do curl -fs "http://127.0.0.1:8080/healthz" >/dev/null 2>&1 && break; sleep 1; done
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
if [ "$UPDATE" -eq 1 ]; then
  say "Updated to $APP_VERSION ($(echo "$COMMIT" | cut -c1-7))."
else
  CODE=""
  for _ in $(seq 1 30); do
    CODE=$(cat "$DATA_DIR/setup-code" 2>/dev/null || true)
    [ -n "$CODE" ] || CODE=$(journalctl -u mail-insite-web --no-pager -o cat 2>/dev/null | grep -o 'setup code: [A-Z0-9-]*' | tail -1 | cut -d' ' -f3 || true)
    [ -n "$CODE" ] && break
    sleep 1
  done
  say "Mail Insite $APP_VERSION is running."
  echo "    Open:        http://${IP:-<this host>}:8080"
  [ -n "$CODE" ] && echo "    Setup code:  $CODE"
  echo "    Setup code later:  cat $DATA_DIR/setup-code"
  echo "    Update later:      bash $APP_DIR/src/deploy/lxc/install.sh --update"
fi
