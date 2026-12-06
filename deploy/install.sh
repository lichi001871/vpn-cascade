#!/usr/bin/env bash
# Cascade VPN installer. Non-interactive, idempotent (re-run = update), exit code != 0 on failure.
#
#   Entry node (panel + AmneziaWG 3.1 for clients):
#     install.sh entry [--public-host HOST] [--awg-port 51820] [--panel-port 8443] [--base-path /p-xxxx]
#                      [--release-url URL | --from-dir DIR] [--admin-password-stdin] [--json]
#   Exit node (token from the panel: «Выходные узлы» → «Добавить выход»):
#     install.sh exit --join TOKEN [--json]
#
# Supported: Ubuntu 22.04 / 24.04, Debian 12 (KVM VPS; OpenVZ/LXC cannot load the AmneziaWG module).
set -euo pipefail

ROLE="${1:-}"; shift || true
PUBLIC_HOST=""; AWG_PORT=51820; PANEL_PORT=8443; BASE_PATH=""; RELEASE_URL="${CASCADE_RELEASE_URL:-https://github.com/lichi001871/vpn-cascade/releases/latest/download/cascade.tar.gz}"
FROM_DIR=""; JOIN=""; JSON=0; PW_STDIN=0
usage() {
  cat >&2 <<'EOF'
usage: install.sh entry [--public-host HOST] [--awg-port 51820] [--panel-port 8443] [--base-path /p-xxxx]
                        [--release-url URL | --from-dir DIR] [--admin-password-stdin] [--json]
       install.sh exit --join TOKEN [--json]
EOF
}
while [ $# -gt 0 ]; do
  case "$1" in
    --public-host) PUBLIC_HOST="$2"; shift 2 ;;
    --awg-port) AWG_PORT="$2"; shift 2 ;;
    --panel-port) PANEL_PORT="$2"; shift 2 ;;
    --base-path) BASE_PATH="$2"; shift 2 ;;
    --release-url) RELEASE_URL="$2"; shift 2 ;;
    --from-dir) FROM_DIR="$2"; shift 2 ;;
    --join) JOIN="$2"; shift 2 ;;
    --admin-password-stdin) PW_STDIN=1; shift ;;
    --json) JSON=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 64 ;;
  esac
done

APP=/opt/cascade
DATA=/var/lib/cascade
ETC=/etc/cascade
export DEBIAN_FRONTEND=noninteractive

log() { echo "[cascade] $*" >&2; }
die() { log "ERROR: $*"; if [ "$JSON" = 1 ]; then printf '{"ok":false,"error":"%s"}\n' "$*"; fi; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
. /etc/os-release
# entry needs dnsmasq >= 2.87 (nftset), i.e. Ubuntu 24.04 / Debian 12; exit also runs on Ubuntu 22.04
case "$ROLE:$ID:$VERSION_ID" in
  entry:ubuntu:24.04|entry:debian:12|entry:debian:13|exit:ubuntu:22.04|exit:ubuntu:24.04|exit:debian:12|exit:debian:13) ;;
  entry:*|exit:*) die "unsupported OS $ID $VERSION_ID for $ROLE (entry: Ubuntu 24.04 / Debian 12; exit: also Ubuntu 22.04)" ;;
  *) usage; exit 64 ;;
esac

apt_install() { apt-get install -y -q --no-install-recommends "$@" >/dev/null; }

base_packages() {
  log "packages"
  apt-get update -q >/dev/null
  apt_install ca-certificates curl gnupg jq nftables iproute2 openssl
}

sysctl_tune() {
  cat >/etc/sysctl.d/90-cascade.conf <<'EOF'
net.ipv4.ip_forward = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.ipv4.tcp_mtu_probing = 1
EOF
  sysctl --system >/dev/null
}

install_singbox() {
  if command -v sing-box >/dev/null; then log "sing-box $(sing-box version | head -1 | awk '{print $3}') present"; return; fi
  log "sing-box"
  mkdir -p /etc/apt/keyrings
  if curl -fsSL --max-time 20 https://sing-box.app/gpg.key -o /etc/apt/keyrings/sagernet.asc; then
    chmod a+r /etc/apt/keyrings/sagernet.asc
    printf 'Types: deb\nURIs: https://deb.sagernet.org/\nSuites: *\nComponents: *\nEnabled: yes\nSigned-By: /etc/apt/keyrings/sagernet.asc\n' \
      >/etc/apt/sources.list.d/sagernet.sources
    apt-get update -q >/dev/null && apt_install sing-box && return
  fi
  # fallback: GitHub release
  log "apt repo unreachable, trying GitHub release"
  local arch ver
  arch=$(dpkg --print-architecture)
  ver=$(curl -fsSL --max-time 20 https://api.github.com/repos/SagerNet/sing-box/releases/latest | jq -r .tag_name | sed 's/^v//')
  [ -n "$ver" ] && [ "$ver" != null ] || die "cannot download sing-box"
  curl -fsSL -o /tmp/sing-box.deb "https://github.com/SagerNet/sing-box/releases/download/v${ver}/sing-box_${ver}_linux_${arch}.deb"
  apt_install /tmp/sing-box.deb
}

ufw_allow() {  # ufw_allow <rule...>   (only if ufw is active)
  if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then ufw "$@" >/dev/null; fi
}

# ======================================================================== exit
install_exit() {
  [ -n "$JOIN" ] || die "--join TOKEN is required"
  base_packages
  local tok url t pin
  tok=$(printf '%s' "$JOIN" | tr '_-' '/+'); while [ $(( ${#tok} % 4 )) -ne 0 ]; do tok="$tok="; done
  tok=$(printf '%s' "$tok" | base64 -d) || die "bad token"
  url=$(jq -r .u <<<"$tok"); t=$(jq -r .t <<<"$tok"); pin=$(jq -r '.p // ""' <<<"$tok")
  local want; want=$(jq -r '.x // ""' <<<"$tok")
  local curl_tls=()
  if [ -n "$pin" ]; then curl_tls=(-k --pinnedpubkey "sha256//$pin"); fi

  # everything that can fail goes before the join: the token is one-time
  sysctl_tune
  if [ "$want" = amneziawg ]; then install_amneziawg; else install_singbox; fi

  log "joining $url"
  local resp
  resp=$(curl -fsS --max-time 30 "${curl_tls[@]}" -H 'Content-Type: application/json' \
         -d "$(jq -nc --arg t "$t" '{token:$t}')" "$url/api/join") || die "join failed (token used or entry unreachable)"
  mkdir -p /etc/cascade-exit
  jq -c --arg u "$url" --arg p "$pin" '{url:$u, pin:$p, id:.id, secret:.agent_secret}' <<<"$resp" >/etc/cascade-exit/agent.json
  chmod 600 /etc/cascade-exit/agent.json

  local port transport
  port=$(jq -r .port <<<"$resp"); transport=$(jq -r .transport <<<"$resp")
  if [ "$transport" = amneziawg ]; then
    [ "$want" = amneziawg ] || install_amneziawg
    local wan link_net; wan=$(detect_wan); link_net=$(jq -r .link_net <<<"$resp")
    mkdir -p /etc/amnezia/amneziawg
    cat >/etc/cascade-exit/nat.nft <<EOF
table ip cascade_exit
delete table ip cascade_exit
table ip cascade_exit {
	chain post {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr $link_net oifname "$wan" masquerade
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		tcp flags syn tcp option maxseg size set rt mtu
	}
}
EOF
    nft -c -f /etc/cascade-exit/nat.nft || die "nat rules check failed"
    jq -r '.awg_conf' <<<"$resp" >/etc/amnezia/amneziawg/awg0.conf
    chmod 600 /etc/amnezia/amneziawg/awg0.conf
    if systemctl is-active -q sing-box 2>/dev/null; then systemctl disable --now sing-box >/dev/null 2>&1 || true; fi
    systemctl enable awg-quick@awg0 >/dev/null 2>&1
    systemctl restart awg-quick@awg0 || die "awg-quick@awg0 failed: journalctl -u awg-quick@awg0"
    ufw_allow allow "$port/udp"
    ufw_allow route allow in on awg0 out on "$wan"
  else
    [ "$want" = amneziawg ] && install_singbox
    mkdir -p /etc/sing-box
    jq '.singbox' <<<"$resp" >/etc/sing-box/config.json
    chmod 600 /etc/sing-box/config.json
    sing-box check -c /etc/sing-box/config.json || die "sing-box config check failed"
    if systemctl is-active -q awg-quick@awg0 2>/dev/null; then systemctl disable --now awg-quick@awg0 >/dev/null 2>&1 || true; fi
    if [ "$transport" = hysteria2 ]; then ufw_allow allow "$port/udp"; else ufw_allow allow "$port/tcp"; fi
  fi

  # heartbeat agent
  cat >/usr/local/bin/cascade-exit-heartbeat <<'EOF'
#!/usr/bin/env bash
set -eu
c=/etc/cascade-exit/agent.json
url=$(jq -r .url $c); pin=$(jq -r .pin $c)
opt=(); [ -n "$pin" ] && opt=(-k --pinnedpubkey "sha256//$pin")
curl -fsS --max-time 15 "${opt[@]}" -H 'Content-Type: application/json' \
  -d "$(jq -c '{id:.id, secret:.secret}' $c)" "$url/api/exit/heartbeat" >/dev/null
EOF
  chmod 755 /usr/local/bin/cascade-exit-heartbeat
  cat >/etc/systemd/system/cascade-exit-heartbeat.service <<'EOF'
[Unit]
Description=Cascade exit heartbeat
[Service]
Type=oneshot
ExecStart=/usr/local/bin/cascade-exit-heartbeat
EOF
  cat >/etc/systemd/system/cascade-exit-heartbeat.timer <<'EOF'
[Unit]
Description=Cascade exit heartbeat every minute
[Timer]
OnBootSec=30
OnUnitActiveSec=60
[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  if [ "$transport" != amneziawg ]; then
    systemctl enable sing-box >/dev/null 2>&1
    systemctl restart sing-box
  fi
  systemctl enable --now cascade-exit-heartbeat.timer >/dev/null 2>&1
  /usr/local/bin/cascade-exit-heartbeat || log "heartbeat failed (will retry every minute)"

  log "exit node ready: $(jq -r .name <<<"$resp"), $transport on port $port"
  if [ "$JSON" = 1 ]; then jq -c '{ok:true, id:.id, name:.name, transport:.transport, port:.port}' <<<"$resp"; fi
}

# ======================================================================== entry
detect_wan() { ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'; }

detect_public_ip() {
  local src
  src=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
  case "$src" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|"")
      curl -4 -fsS --max-time 10 https://ifconfig.me || curl -4 -fsS --max-time 10 https://api.ipify.org ;;
    *) echo "$src" ;;
  esac
}

install_amneziawg() {
  if modinfo amneziawg >/dev/null 2>&1 && command -v awg >/dev/null; then
    log "amneziawg $(modinfo -F version amneziawg) present"
  else
    log "amneziawg (kernel module via DKMS, may take a few minutes)"
    apt_install "linux-headers-$(uname -r)" || apt_install linux-headers-generic || true
    if [ "$ID" = ubuntu ]; then
      apt_install software-properties-common
      add-apt-repository -y ppa:amnezia/ppa >/dev/null
    else
      mkdir -p /etc/apt/keyrings
      local gh; gh=$(mktemp -d)
      GNUPGHOME=$gh gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 57290828 >/dev/null 2>&1 \
        || die "cannot fetch Amnezia PPA key"
      GNUPGHOME=$gh gpg --export 57290828 >/etc/apt/keyrings/amnezia.gpg
      rm -rf "$gh"
      echo "deb [signed-by=/etc/apt/keyrings/amnezia.gpg] https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu focal main" \
        >/etc/apt/sources.list.d/amnezia.list
    fi
    apt-get update -q >/dev/null
    apt_install amneziawg
  fi
  modprobe amneziawg || die "amneziawg kernel module did not load (KVM required; check dkms status)"
  local v; v=$(modinfo -F version amneziawg || echo 0)
  case "$v" in 3.1*|3.[2-9]*|[4-9]*) ;; *) log "WARNING: amneziawg module $v may not support protocol 3.1" ;; esac
}

fetch_app() {
  mkdir -p "$APP"
  if [ -n "$FROM_DIR" ]; then
    log "app from $FROM_DIR"
    cp -a "$FROM_DIR/backend" "$FROM_DIR/deploy" "$APP/"
    mkdir -p "$APP/frontend"; cp -a "$FROM_DIR/frontend/dist" "$APP/frontend/"
  elif [ -n "$RELEASE_URL" ]; then
    log "app from $RELEASE_URL"
    curl -fsSL "$RELEASE_URL" -o /tmp/cascade.tar.gz || die "cannot download release"
    tar -xzf /tmp/cascade.tar.gz -C "$APP" --strip-components=1
  elif [ ! -d "$APP/backend" ]; then
    die "no source: pass --from-dir DIR or --release-url URL (or set CASCADE_RELEASE_URL)"
  fi
  [ -f "$APP/frontend/dist/index.html" ] || die "frontend/dist missing in the package (build it with deploy/build-release.sh)"
  python3 -m venv "$APP/.venv"
  "$APP/.venv/bin/pip" install -q --upgrade pip >/dev/null
  "$APP/.venv/bin/pip" install -q -r "$APP/backend/requirements.txt" >/dev/null || die "pip install failed"
}

make_tls() {
  mkdir -p "$DATA/tls"; chmod 700 "$DATA"
  [ -f "$DATA/tls/cert.pem" ] && return
  log "self-signed TLS certificate for the panel"
  local san="DNS:cascade.local"
  if [[ "$PUBLIC_HOST" =~ ^[0-9.]+$ ]]; then san="IP:$PUBLIC_HOST"; else san="DNS:$PUBLIC_HOST"; fi
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -keyout "$DATA/tls/key.pem" -out "$DATA/tls/cert.pem" -subj "/CN=$PUBLIC_HOST" -addext "subjectAltName=$san" 2>/dev/null
  chmod 600 "$DATA/tls/key.pem"
}

install_entry() {
  base_packages
  apt_install python3 python3-venv dnsmasq
  # dnsmasq from the package listens everywhere by default; ours is limited to the awg0 address
  sed -i 's/^#\?conf-dir=\/etc\/dnsmasq.d\/,\*.conf/conf-dir=\/etc\/dnsmasq.d\/,*.conf/' /etc/dnsmasq.conf || true
  grep -q '^conf-dir=/etc/dnsmasq.d' /etc/dnsmasq.conf || echo 'conf-dir=/etc/dnsmasq.d/,*.conf' >>/etc/dnsmasq.conf
  sysctl_tune
  install_amneziawg
  install_singbox
  fetch_app

  [ -n "$PUBLIC_HOST" ] || PUBLIC_HOST=$(detect_public_ip) || die "cannot detect public IP, pass --public-host"
  local wan; wan=$(detect_wan)
  make_tls
  [ -z "$BASE_PATH" ] && [ -f "$ETC/cascade.env" ] && BASE_PATH=$(sed -n 's/^CASCADE_BASE_PATH=//p' "$ETC/cascade.env")
  [ -n "$BASE_PATH" ] || BASE_PATH="/p-$(openssl rand -hex 6)"

  mkdir -p "$ETC" /etc/amnezia/amneziawg /etc/sing-box
  cat >"$ETC/cascade.env" <<EOF
CASCADE_DATA_DIR=$DATA
CASCADE_PORT=$PANEL_PORT
CASCADE_BASE_PATH=$BASE_PATH
CASCADE_FRONTEND_DIR=$APP/frontend/dist
EOF
  chmod 600 "$ETC/cascade.env"

  # AmneziaWG links to exits (cxN interfaces, own routing table per exit), applied from links.json
  install -m 755 "$APP/deploy/cascade-links.sh" /usr/local/sbin/cascade-links
  # policy routing for TPROXY (marked packets are delivered locally to sing-box)
  cat >/usr/local/sbin/cascade-routing <<'EOF'
#!/bin/sh
ip rule show | grep -q 'fwmark 0x1 lookup 100' || ip rule add fwmark 0x1 lookup 100 priority 100
ip route replace local 0.0.0.0/0 dev lo table 100
/usr/local/sbin/cascade-links /etc/cascade/links.json || echo "cascade-links failed" >&2
[ -f /etc/cascade/cascade.nft ] && nft -f /etc/cascade/cascade.nft
exit 0
EOF
  chmod 755 /usr/local/sbin/cascade-routing
  cat >/etc/systemd/system/cascade-routing.service <<'EOF'
[Unit]
Description=Cascade policy routing and nftables
After=network-online.target nftables.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/cascade-routing
[Install]
WantedBy=multi-user.target
EOF
  cat >/etc/systemd/system/cascade.service <<EOF
[Unit]
Description=Cascade VPN panel
After=network-online.target cascade-routing.service
Wants=network-online.target
[Service]
EnvironmentFile=$ETC/cascade.env
WorkingDirectory=$APP/backend
ExecStart=$APP/.venv/bin/python -m cascade.cli serve
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now cascade-routing >/dev/null 2>&1

  # initial state + first apply (renders awg0.conf, nftables, dnsmasq, sing-box)
  set -a; . "$ETC/cascade.env"; set +a
  local init_out pw_args=()
  [ "$PW_STDIN" = 1 ] && pw_args=(--password-stdin)
  init_out=$(cd "$APP/backend" && "$APP/.venv/bin/python" -m cascade.cli --json init --public-host "$PUBLIC_HOST" \
             --wan-iface "$wan" --awg-port "$AWG_PORT" "${pw_args[@]}") || die "init failed: $init_out"
  (cd "$APP/backend" && "$APP/.venv/bin/python" -m cascade.cli --json apply >/dev/null) || log "first apply reported errors, see panel → Журнал"

  systemctl enable --now awg-quick@awg0 >/dev/null 2>&1 || die "awg-quick@awg0 failed: journalctl -u awg-quick@awg0"
  systemctl enable sing-box dnsmasq >/dev/null 2>&1
  systemctl restart sing-box dnsmasq || log "sing-box/dnsmasq restart reported an error"
  systemctl enable --now cascade >/dev/null 2>&1
  systemctl restart cascade

  ufw_allow allow "$AWG_PORT/udp"
  ufw_allow allow "$PANEL_PORT/tcp"
  ufw_allow allow in on awg0
  ufw_allow route allow in on awg0

  local url="https://$PUBLIC_HOST:$PANEL_PORT$BASE_PATH/"
  log "entry node ready: $url"
  if [ "$JSON" = 1 ]; then
    jq -c --arg url "$url" '{ok:true, url:$url, login:.login, password:.password, api_token:.api_token}' <<<"$init_out"
  else
    echo
    echo "  Панель:  $url   (самоподписанный сертификат — браузер предупредит)"
    jq -r 'if .password then "  Логин:   \(.login)\n  Пароль:  \(.password)" else "  Логин и пароль прежние" end' <<<"$init_out"
    echo
  fi
}

case "$ROLE" in
  entry) install_entry ;;
  exit) install_exit ;;
  *) usage; exit 64 ;;
esac
