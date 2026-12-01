#!/usr/bin/env bash
# Create a Mail Insite LXC container on a Proxmox VE host and install the app in it.
# Run on the Proxmox host as root:
#
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/JAB-98/Mail-Insite/main/deploy/proxmox/create-lxc.sh)"
#
# or with options:
#   bash create-lxc.sh --id 120 --ip 192.0.2.20/24 --gw 192.0.2.1 --storage local-lvm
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
#   --password PW         root password for the container console [random, printed at the end]
set -euo pipefail

RAW="${MAIL_INSITE_RAW:-https://raw.githubusercontent.com/JAB-98/Mail-Insite}"
CTID="" HOSTNAME_="mail-insite" STORAGE="local-lvm" TSTORAGE="local" DISK=8 CORES=2 MEMORY=2048
BRIDGE="vmbr0" VLAN="" IP="dhcp" GW="" IP6="" OS="debian-12" VERSION="main" DOCKER=0 CF_TOKEN="" PASSWORD=""

usage() { sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --id) CTID="$2"; shift 2 ;;
    --hostname) HOSTNAME_="$2"; shift 2 ;;
    --storage) STORAGE="$2"; shift 2 ;;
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
    -h|--help) usage ;;
    *) echo "Unknown option: $1" >&2; usage 1 ;;
  esac
done

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run as root on the Proxmox host."
command -v pct >/dev/null || die "pct not found. Run this on a Proxmox VE host."
case "$OS" in debian-12|debian-13) ;; *) die "--os must be debian-12 or debian-13" ;; esac

[ -n "$CTID" ] || CTID=$(pvesh get /cluster/nextid)
pct status "$CTID" >/dev/null 2>&1 && die "Container $CTID already exists."
[ -n "$PASSWORD" ] || PASSWORD=$(openssl rand -base64 18)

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
  --password "$PASSWORD" --tags mail-insite >/dev/null
pct start "$CTID"

say "Waiting for the network"
for _ in $(seq 1 60); do
  pct exec "$CTID" -- bash -c "getent hosts github.com >/dev/null 2>&1" && break
  sleep 2
done
pct exec "$CTID" -- bash -c "getent hosts github.com >/dev/null" || die "Container $CTID has no working DNS/network. Check --ip/--gw."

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
echo "    Root password: $PASSWORD   (console: pct enter $CTID)"
echo
echo "    Forward TCP 25 and 465 (and 80 for Let's Encrypt) from the internet to $CTIP."
echo "    Point the MX host's A record at your public IP, grey-cloud (DNS only) if it is on Cloudflare."
