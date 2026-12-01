#!/usr/bin/env bash
# Create a Mail Insite LXC container on a Proxmox VE host and install the app in it.
# Run on the Proxmox host as root:
#
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/JAB-98/Mail-Insite/main/deploy/proxmox/create-lxc.sh)"
#
# In a terminal it shows a menu: "Default settings" creates the container straight
# away, "Advanced settings" asks for each value (ID, host name, password, disk,
# CPU, RAM, storage, network, OS, install type, tunnel token). Options given on the
# command line become the menu's defaults. Without a terminal, or with --yes, there
# is no menu:
#   bash create-lxc.sh --yes --id 120 --ip 192.0.2.20/24 --gw 192.0.2.1 --storage local-lvm
#
# Options (defaults in brackets)
#   --id N                container ID [next free]
#   --hostname NAME       [mail-insite]
#   --storage NAME        disk storage [local-lvm]
#   --template-storage    where templates live [local]
#   --disk GB             [8]      --cores N [2]      --memory MB [2048]
#   --bridge NAME         [vmbr0]  --vlan TAG []
#   --ip CIDR|dhcp        [dhcp]   --gw IP []        --ip6 CIDR|auto|dhcp []
#   --os debian-12|debian-13      [debian-12]
#   --version REF         git branch or tag to install [main]
#   --docker              install Docker and run the published image instead of the native install
#   --cloudflare-token T  also install Cloudflare Tunnel inside the container
#   --password PW         root password for the container [none: the Proxmox console logs in
#                         as root automatically, and SSH password login stays off]
#   --yes                 no menu: use the defaults and the options given
set -euo pipefail
# The host's locale (often en_US.UTF-8) may not exist in a fresh container; C.UTF-8 always does.
export LANG=C.UTF-8 LC_ALL=C.UTF-8 LANGUAGE='' APT_LISTCHANGES_FRONTEND=none

RAW="${MAIL_INSITE_RAW:-https://raw.githubusercontent.com/JAB-98/Mail-Insite}"
CTID="" HOSTNAME_="mail-insite" STORAGE="local-lvm" TSTORAGE="local" DISK=8 CORES=2 MEMORY=2048
BRIDGE="vmbr0" VLAN="" IP="dhcp" GW="" IP6="" OS="debian-12" VERSION="main" DOCKER=0 CF_TOKEN="" PASSWORD=""
YES=0 STORAGE_SET=0

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --id) CTID="$2"; shift 2 ;;
    --hostname) HOSTNAME_="$2"; shift 2 ;;
    --storage) STORAGE="$2"; STORAGE_SET=1; shift 2 ;;
    --template-storage) TSTORAGE="$2"; shift 2 ;;
    --disk) DISK="$2"; shift 2 ;;
    --cores) CORES="$2"; shift 2 ;;
    --memory) MEMORY="$2"; shift 2 ;;
    --bridge) BRIDGE="$2"; shift 2 ;;
    --vlan) VLAN="$2"; shift 2 ;;
    --ip) IP="$2"; shift 2 ;;
    --gw) GW="$2"; shift 2 ;;
    --ip6) IP6="$2"; shift 2 ;;
    --os) OS="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --docker) DOCKER=1; shift ;;
    --cloudflare-token) CF_TOKEN="$2"; shift 2 ;;
    --password) PASSWORD="$2"; shift 2 ;;
    -y|--yes) YES=1; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown option: $1" >&2; usage 1 ;;
  esac
done

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run as root on the Proxmox host."
command -v pct >/dev/null || die "pct not found. Run this on a Proxmox VE host."
[ -n "$CTID" ] || CTID=$(pvesh get /cluster/nextid)

# Pick a storage that holds container disks when the default isn't there.
ROOT_STORES=$(pvesm status -content rootdir 2>/dev/null | awk 'NR>1 && $3=="active" {print $1}')
if [ "$STORAGE_SET" -eq 0 ] && [ -n "$ROOT_STORES" ] && ! printf '%s\n' "$ROOT_STORES" | grep -qx "$STORAGE"; then
  STORAGE=$(printf '%s\n' "$ROOT_STORES" | head -1)
fi

# ------------------------------------------------------------------ menu
BACKTITLE="Mail Insite: Proxmox VE container"
wt() { whiptail --backtitle "$BACKTITLE" "$@" 3>&1 1>&2 2>&3 </dev/tty; }
cancelled() { clear >&2 2>/dev/null || true; echo "Cancelled. Nothing was created." >&2; exit 1; }
ask() { # title, prompt, default
  local v; v=$(wt --title "$1" --inputbox "$2" 10 70 "$3") || cancelled; printf '%s' "$v"; }
msg() { wt --title "$1" --msgbox "$2" 10 70 || true; }
valid_ip() { [ "$1" = dhcp ] || [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; }

advanced() {
  while :; do
    CTID=$(ask "Container ID" "Container ID" "$CTID")
    if [[ ! "$CTID" =~ ^[0-9]+$ ]] || [ "$CTID" -lt 100 ]; then msg "Container ID" "Use a number of 100 or more."; continue; fi
    pct status "$CTID" >/dev/null 2>&1 && { msg "Container ID" "Container $CTID already exists."; continue; }
    break
  done
  HOSTNAME_=$(ask "Host name" "Container host name" "$HOSTNAME_")
  while :; do
    local p1 p2
    p1=$(wt --title "Root password" --passwordbox "Root password for the container.\n\nLeave blank for none: the Proxmox console then logs in as root automatically, and SSH password login stays off." 13 70) || cancelled
    [ -z "$p1" ] && { PASSWORD=""; break; }
    if [ "${#p1}" -lt 5 ]; then msg "Root password" "Use at least 5 characters, or leave it blank."; continue; fi
    p2=$(wt --title "Root password" --passwordbox "Type the password again" 10 70) || cancelled
    [ "$p1" = "$p2" ] && { PASSWORD="$p1"; break; }
    msg "Root password" "The passwords don't match."
  done
  local n
  n=$(printf '%s\n' "$ROOT_STORES" | grep -c . || true)
  if [ "$n" -gt 1 ]; then
    local items=() s
    for s in $ROOT_STORES; do
      items+=("$s" "$(pvesm status -storage "$s" 2>/dev/null | awk 'NR==2 {printf "%s, %.0f GB free", $2, $6/1048576}')")
    done
    STORAGE=$(wt --title "Storage" --default-item "$STORAGE" --menu "Storage for the container disk" 16 70 6 "${items[@]}") || cancelled
  fi
  while :; do DISK=$(ask "Disk size" "Disk size in GB" "$DISK"); [[ "$DISK" =~ ^[0-9]+$ ]] && [ "$DISK" -ge 4 ] && break; msg "Disk size" "Use a whole number of 4 or more."; done
  while :; do CORES=$(ask "CPU cores" "Number of CPU cores" "$CORES"); [[ "$CORES" =~ ^[0-9]+$ ]] && [ "$CORES" -ge 1 ] && break; msg "CPU cores" "Use a whole number."; done
  while :; do MEMORY=$(ask "Memory" "RAM in MB" "$MEMORY"); [[ "$MEMORY" =~ ^[0-9]+$ ]] && [ "$MEMORY" -ge 512 ] && break; msg "Memory" "Use a whole number of 512 or more."; done
  BRIDGE=$(ask "Network bridge" "Bridge" "$BRIDGE")
  while :; do
    IP=$(ask "IPv4 address" "IPv4 address with prefix, for example 192.0.2.20/24, or dhcp" "$IP")
    valid_ip "$IP" && break
    msg "IPv4 address" "Use dhcp or an address with a prefix, like 192.0.2.20/24."
  done
  if [ "$IP" != dhcp ]; then
    GW=$(ask "Gateway" "IPv4 gateway" "${GW:-${IP%.*}.1}")
  else
    GW=""
  fi
  VLAN=$(ask "VLAN" "VLAN tag (leave blank for none)" "$VLAN")
  OS=$(wt --title "Operating system" --radiolist "Container operating system (space to select)" 12 70 2 \
    debian-12 "Debian 12 (bookworm)" "$([ "$OS" = debian-12 ] && echo ON || echo OFF)" \
    debian-13 "Debian 13 (trixie)" "$([ "$OS" = debian-13 ] && echo ON || echo OFF)") || cancelled
  local how
  how=$(wt --title "Install type" --radiolist "How to run Mail Insite in the container (space to select)" 12 74 2 \
    native "Native: PostgreSQL and systemd services (recommended)" "$([ "$DOCKER" -eq 0 ] && echo ON || echo OFF)" \
    docker "Docker: the published image with Docker Compose" "$([ "$DOCKER" -eq 1 ] && echo ON || echo OFF)") || cancelled
  [ "$how" = docker ] && DOCKER=1 || DOCKER=0
  CF_TOKEN=$(ask "Cloudflare Tunnel" "Tunnel token, to publish the web app through Cloudflare.\nLeave blank to skip; you can also set it later in the web app." "$CF_TOKEN")
}

summary() {
  printf 'Container ID:   %s\nHost name:      %s\nRoot password:  %s\nDisk:           %s GB on %s\nCPU / RAM:      %s cores, %s MB\nNetwork:        %s, IPv4 %s%s%s\nOS:             %s\nInstall type:   %s\nTunnel:         %s\nCode version:   %s' \
    "$CTID" "$HOSTNAME_" "$([ -n "$PASSWORD" ] && echo set || echo "none (automatic console login)")" \
    "$DISK" "$STORAGE" "$CORES" "$MEMORY" "$BRIDGE" "$IP" "${GW:+, gateway $GW}" "${VLAN:+, VLAN $VLAN}" \
    "$OS" "$([ "$DOCKER" -eq 1 ] && echo Docker || echo Native)" "$([ -n "$CF_TOKEN" ] && echo "token set" || echo "not set")" "$VERSION"
}

if [ "$YES" -eq 0 ] && command -v whiptail >/dev/null 2>&1 && { : </dev/tty; } 2>/dev/null && [ -t 2 ]; then
  wt --title "Mail Insite" --yesno "This creates a new Mail Insite container (DMARC and TLS-RPT report monitor) on this Proxmox host.\n\nContinue?" 11 70 || cancelled
  while :; do
    CHOICE=$(wt --title "Settings" --menu "Choose how to set up the container" 13 70 3 \
      1 "Default settings" \
      2 "Advanced settings" \
      3 "Cancel") || cancelled
    case "$CHOICE" in
      1) ;;
      2) advanced ;;
      *) cancelled ;;
    esac
    wt --title "Ready to create" --yesno "$(summary)\n\nCreate the container?" 20 74 && break
  done
  clear 2>/dev/null || true
fi

pct status "$CTID" >/dev/null 2>&1 && die "Container $CTID already exists."
case "$OS" in debian-12|debian-13) ;; *) die "--os must be debian-12 or debian-13" ;; esac

say "Finding the latest $OS template"
pveam update >/dev/null
TEMPLATE=$(pveam available --section system | awk '{print $2}' | grep "^${OS}-standard_" | sort -V | tail -1)
[ -n "$TEMPLATE" ] || die "No $OS template available from pveam."
if ! pveam list "$TSTORAGE" | awk '{print $1}' | grep -q "/${TEMPLATE}$"; then
  say "Downloading $TEMPLATE"
  pveam download "$TSTORAGE" "$TEMPLATE" >/dev/null
fi

NET="name=eth0,bridge=$BRIDGE,ip=$IP"
[ -n "$GW" ] && NET="$NET,gw=$GW"
[ -n "$IP6" ] && NET="$NET,ip6=$IP6"
[ -n "$VLAN" ] && NET="$NET,tag=$VLAN"
FEATURES="nesting=1"
[ "$DOCKER" -eq 1 ] && FEATURES="nesting=1,keyctl=1"

say "Creating container $CTID ($HOSTNAME_)"
pct create "$CTID" "$TSTORAGE:vztmpl/$TEMPLATE" \
  --hostname "$HOSTNAME_" --description "Mail Insite: DMARC and TLS-RPT report monitor" \
  --cores "$CORES" --memory "$MEMORY" --swap 512 \
  --rootfs "$STORAGE:$DISK" --net0 "$NET" \
  --unprivileged 1 --features "$FEATURES" --onboot 1 --ostype debian \
  ${PASSWORD:+--password "$PASSWORD"} --tags mail-insite >/dev/null
pct start "$CTID"

say "Waiting for the network"
for _ in $(seq 1 60); do
  pct exec "$CTID" -- bash -c "getent hosts github.com >/dev/null 2>&1" && break
  sleep 2
done
pct exec "$CTID" -- bash -c "getent hosts github.com >/dev/null" || die "Container $CTID has no working DNS/network. Check --ip/--gw."

say "Setting the container locale"
pct exec "$CTID" -- bash -c "if [ -f /etc/locale.gen ]; then sed -i 's/^# *en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen; locale-gen >/dev/null 2>&1 || true; fi
  update-locale LANG=en_US.UTF-8 >/dev/null 2>&1 || true" || true

if [ -z "$PASSWORD" ]; then
  say "Setting up automatic root login on the console"
  pct exec "$CTID" -- bash -c 'set -e
    mkdir -p /etc/systemd/system/container-getty@1.service.d
    cat > /etc/systemd/system/container-getty@1.service.d/override.conf <<EOF
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin root --noclear --keep-baud tty%I 115200,38400,9600 \$TERM
EOF
    passwd -d root >/dev/null
    systemctl daemon-reload
    systemctl restart container-getty@1.service || true'
fi

pct exec "$CTID" -- bash -c "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates >/dev/null"

if [ "$DOCKER" -eq 1 ]; then
  say "Installing Docker and the published image"
  pct exec "$CTID" -- bash -c "set -e
    curl -fsSL https://get.docker.com | sh >/dev/null
    systemctl disable --now postfix >/dev/null 2>&1 || true
    mkdir -p /opt/mail-insite && cd /opt/mail-insite
    curl -fsSLO $RAW/$VERSION/deploy/docker-compose.yml
    curl -fsSL $RAW/$VERSION/deploy/.env.example -o .env
    sed -i \"s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=\$(openssl rand -hex 24)/\" .env
    ${CF_TOKEN:+sed -i \"s/^TUNNEL_TOKEN=.*/TUNNEL_TOKEN=$CF_TOKEN/\" .env}
    docker compose ${CF_TOKEN:+--profile cloudflare} up -d"
  sleep 10
  CODE=$(pct exec "$CTID" -- bash -c "cd /opt/mail-insite && docker compose logs web 2>/dev/null | grep -o 'setup code: [A-Z0-9-]*' | tail -1 | cut -d' ' -f3" || true)
else
  say "Installing Mail Insite"
  pct exec "$CTID" -- bash -c "curl -fsSL $RAW/$VERSION/deploy/lxc/install.sh -o /root/mail-insite-install.sh && \
    bash /root/mail-insite-install.sh --version $VERSION ${CF_TOKEN:+--cloudflare-token $CF_TOKEN}"
  CODE=$(pct exec "$CTID" -- bash -c "journalctl -u mail-insite-web --no-pager -o cat | grep -o 'setup code: [A-Z0-9-]*' | tail -1 | cut -d' ' -f3" || true)
fi

CTIP=$(pct exec "$CTID" -- bash -c "hostname -I | awk '{print \$1}'")
echo
say "Mail Insite is running in container $CTID."
echo "    Dashboard:     http://$CTIP:8080"
[ -n "$CODE" ] && echo "    Setup code:    $CODE"
if [ -n "$PASSWORD" ]; then
  echo "    Console:       root with the password you chose (pct enter $CTID)"
else
  echo "    Console:       logs in as root automatically (Proxmox Console or pct enter $CTID)."
  echo "                   Set a password any time with: pct exec $CTID -- passwd"
fi
echo
echo "    Forward TCP 25 and 465 (and 80 for Let's Encrypt) from the internet to $CTIP."
echo "    Point the MX host's A record at your public IP, grey-cloud (DNS only) if it is on Cloudflare."
