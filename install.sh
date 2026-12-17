#!/usr/bin/env bash
# shellcheck disable=SC2034  # checksum variables are looked up indirectly by name
# 2B2T Relay installer for Debian / Ubuntu servers with systemd.
#
#   sudo ./install.sh                         # asks everything interactively
#   sudo ./install.sh --domain relay.example.com --mode direct --email you@example.com
#   sudo RELAY_TUNNEL_TOKEN=... ./install.sh --domain relay.example.com --mode tunnel
#
# Modes:
#   direct  Caddy terminates HTTPS with a free Let's Encrypt certificate. Needs ports 80 and
#           443 open and the domain's A/AAAA record pointing at this server (DNS only, no proxy).
#   tunnel  Cloudflare Tunnel: no open ports, server IP hidden behind Cloudflare (DDoS protection).
#           Needs a tunnel token from the Cloudflare Zero Trust dashboard.
#
# Re-running the script upgrades the binary and keeps your config (use --reconfigure to rewrite it).
set -euo pipefail

# ---- pinned third-party versions (sha256 of the release .deb files) --------------------------
# The *_SHA256_<arch> variables are read indirectly by name (see the shellcheck directive at the top).
CADDY_VERSION="2.11.9"
CADDY_SHA256_amd64="bbea4aeaadc86b233c168cc33bad9daa1cbce756dc08949b783b45398f8e65cb"
CADDY_SHA256_arm64="a226cafaddf2db7f392d232cecccc8b3bfaf8b2919f65d80e5e6aed15a97fe66"
CLOUDFLARED_VERSION="2026.12.0"
CLOUDFLARED_SHA256_amd64="463f9762f77350d19cccfa2e8a518f7d69465af9532ef68427c6d1f740c5417d"
CLOUDFLARED_SHA256_arm64="d31aef9629b7cd0157baba418cb56f62ef1100e4fca4509cbb6c84ff392f7efe"

RELAY_REPO="${RELAY_REPO:-musheck/2b2t-relay}"
RELAY_VERSION="${RELAY_VERSION:-latest}"

SERVICE_USER="relay2b2t"
BIN="/usr/local/bin/2b2t-relay"
CONF_DIR="/etc/2b2t-relay"
CONF="$CONF_DIR/config.toml"
DATA_DIR="/var/lib/2b2t-relay"
UNIT="/etc/systemd/system/2b2t-relay.service"
PORT=8080
LISTEN=""
CADDY_MARKER="# managed by 2b2t-relay install.sh"

DOMAIN="" MODE="" EMAIL="" BINARY="" FROM_SOURCE=0 FIREWALL="" ASSUME_YES=0 RECONFIGURE=0 PORT_SET=0

# ---- helpers -----------------------------------------------------------------------------------
c_bold=$'\e[1m' c_red=$'\e[31m' c_green=$'\e[32m' c_yellow=$'\e[33m' c_off=$'\e[0m'
[[ -t 1 ]] || { c_bold="" c_red="" c_green="" c_yellow="" c_off=""; }
info() { printf '%s==>%s %s\n' "$c_green" "$c_off" "$*"; }
warn() { printf '%s!!%s  %s\n' "$c_yellow" "$c_off" "$*" >&2; }
die() { printf '%sxx%s  %s\n' "$c_red" "$c_off" "$*" >&2; exit 1; }

interactive() { [[ $ASSUME_YES -eq 0 && -t 0 ]]; }

ask() { # ask VAR "question" [default]
  local __var=$1 __q=$2 __def=${3:-} __ans
  if ! interactive; then printf -v "$__var" '%s' "$__def"; return; fi
  read -r -p "$__q${__def:+ [$__def]}: " __ans
  printf -v "$__var" '%s' "${__ans:-$__def}"
}

confirm() { # confirm "question" default(y|n)
  local q=$1 def=${2:-n} ans
  if ! interactive; then [[ $def == y ]]; return; fi
  read -r -p "$q [$([[ $def == y ]] && echo Y/n || echo y/N)] " ans
  ans=${ans:-$def}
  [[ $ans =~ ^[Yy] ]]
}

usage() {
  sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'
  cat <<'EOF'

Options:
  --domain NAME        public hostname, e.g. relay.example.com
  --mode direct|tunnel how the relay is reached (see above)
  --email ADDRESS      Let's Encrypt contact address (direct mode, optional)
  --binary PATH        install this 2b2t-relay binary instead of downloading a release
  --from-source        build the binary from this checkout (installs Rust if needed)
  --port N             local port the relay listens on (default 8080, loopback only)
  --firewall yes|no    configure ufw (default: ask)
  --reconfigure        rewrite the config even if one exists
  --yes                no questions; use defaults
  -h, --help
Environment: RELAY_TUNNEL_TOKEN (tunnel mode), RELAY_VERSION, RELAY_REPO
EOF
}

port_in_use() {
  [[ -n $(ss -Hltn "sport = :$1" 2>/dev/null) ]]
}

valid_domain() {
  [[ ${#1} -le 253 && $1 =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]
}

deb_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) die "unsupported CPU architecture $(uname -m) (supported: x86_64, aarch64)" ;;
  esac
}

# Downloads URL to FILE and checks its sha256.
fetch_verified() {
  local url=$1 file=$2 sha=$3
  curl -fsSL --proto '=https' --tlsv1.2 -o "$file" "$url" || die "download failed: $url"
  echo "$sha  $file" | sha256sum -c --quiet - || die "checksum mismatch for $url"
}

# ---- steps -------------------------------------------------------------------------------------
parse_args() {
  while [[ $# -gt 0 ]]; do
    case $1 in
      --domain) DOMAIN=${2:-}; shift 2 ;;
      --mode) MODE=${2:-}; shift 2 ;;
      --email) EMAIL=${2:-}; shift 2 ;;
      --binary) BINARY=${2:-}; shift 2 ;;
      --from-source) FROM_SOURCE=1; shift ;;
      --firewall) FIREWALL=${2:-}; shift 2 ;;
      --port) PORT=${2:-}; PORT_SET=1; shift 2 ;;
      --reconfigure) RECONFIGURE=1; shift ;;
      --yes|-y) ASSUME_YES=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option $1 (see --help)" ;;
    esac
  done
}

preflight() {
  [[ $EUID -eq 0 ]] || die "run as root (sudo $0)"
  command -v systemctl >/dev/null || die "systemd is required"
  command -v apt-get >/dev/null || die "only Debian/Ubuntu (apt) are supported by this script"
  deb_arch >/dev/null
  local missing=()
  for t in curl sha256sum getent ip; do command -v "$t" >/dev/null || missing+=("$t"); done
  if [[ ${#missing[@]} -gt 0 ]]; then
    info "installing ${missing[*]}"
    apt-get update -qq && apt-get install -y -qq curl coreutils libc-bin iproute2 >/dev/null
  fi
}

gather() {
  if [[ -f $CONF && $RECONFIGURE -eq 0 ]]; then
    DOMAIN=$(sed -n 's/^public_host *= *"\(.*\)"/\1/p' "$CONF")
    local hdr; hdr=$(sed -n 's/^client_ip_header *= *"\(.*\)"/\1/p' "$CONF")
    [[ $hdr == cf-connecting-ip ]] && MODE=tunnel || MODE=direct
    LISTEN=$(sed -n 's/^listen *= *"\(.*\)"/\1/p' "$CONF")
    [[ -n $LISTEN ]] || LISTEN="127.0.0.1:$PORT"
    info "existing install for $DOMAIN ($MODE mode) found; upgrading (use --reconfigure to change settings)"
    return
  fi
  [[ -n $DOMAIN ]] || ask DOMAIN "Domain for the relay (e.g. relay.example.com)"
  DOMAIN=${DOMAIN,,}
  valid_domain "$DOMAIN" || die "'$DOMAIN' is not a valid domain name"
  if [[ -z $MODE ]]; then
    echo "How will clients reach this server?"
    echo "  direct  - this server gets an HTTPS certificate itself (ports 80+443 open)"
    echo "  tunnel  - through a Cloudflare Tunnel (no open ports, IP hidden, DDoS protection)"
    ask MODE "Mode" "direct"
  fi
  [[ $MODE == direct || $MODE == tunnel ]] || die "--mode must be direct or tunnel"
  if [[ $MODE == direct && -z $EMAIL ]]; then
    ask EMAIL "Email for Let's Encrypt expiry notices (optional)" ""
  fi
  [[ $PORT =~ ^[0-9]+$ && $PORT -ge 1024 && $PORT -le 65535 ]] || die "--port must be between 1024 and 65535"
  LISTEN="127.0.0.1:$PORT"
  if port_in_use "$PORT" && ! systemctl is-active --quiet 2b2t-relay; then
    die "port $PORT is already used by another program$( [[ $PORT_SET -eq 0 ]] && echo '; pick a free one with --port' )"
  fi
  if [[ -n $EMAIL && ! $EMAIL =~ ^[^[:space:]@\"]+@[^[:space:]@\"]+\.[^[:space:]@\"]+$ ]]; then
    die "'$EMAIL' does not look like an email address"
  fi
}

check_dns() {
  [[ $MODE == direct ]] || return 0
  local resolved local_ips match=0
  resolved=$(getent ahosts "$DOMAIN" | awk '{print $1}' | sort -u || true)
  local_ips=$(ip -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | sort -u)
  if [[ -z $resolved ]]; then
    warn "$DOMAIN does not resolve yet. Create an A (and/or AAAA) record pointing to this server."
  else
    for r in $resolved; do grep -qxF "$r" <<<"$local_ips" && match=1; done
    if [[ $match -eq 0 ]]; then
      warn "$DOMAIN resolves to: $(tr '\n' ' ' <<<"$resolved")"
      warn "but this server's addresses are: $(tr '\n' ' ' <<<"$local_ips")"
      warn "If the domain is proxied by Cloudflare (orange cloud), switch it to DNS only, or use --mode tunnel."
    fi
  fi
  if [[ -z $resolved || $match -eq 0 ]]; then
    confirm "Continue anyway? (the certificate will be issued once DNS points here)" n || die "fix DNS and run again"
  fi
}

install_binary() {
  local arch tmp
  arch=$(uname -m)
  tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" RETURN
  if [[ -n $BINARY ]]; then
    [[ -f $BINARY ]] || die "$BINARY not found"
    cp "$BINARY" "$tmp/2b2t-relay"
  elif [[ $FROM_SOURCE -eq 1 ]]; then
    build_from_source "$tmp/2b2t-relay"
  else
    local base="https://github.com/$RELAY_REPO/releases"
    local path
    if [[ $RELAY_VERSION == latest ]]; then path="latest/download"; else path="download/$RELAY_VERSION"; fi
    info "downloading 2b2t-relay ($RELAY_VERSION) for $arch"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/2b2t-relay" "$base/$path/2b2t-relay-$arch-linux" \
      || die "no release download available; use --from-source or --binary"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/SHA256SUMS" "$base/$path/SHA256SUMS" || die "could not download SHA256SUMS"
    (cd "$tmp" && grep " 2b2t-relay-$arch-linux\$" SHA256SUMS | sed "s/2b2t-relay-$arch-linux/2b2t-relay/" | sha256sum -c --quiet -) \
      || die "checksum mismatch for the downloaded binary"
  fi
  chmod 0755 "$tmp/2b2t-relay"
  "$tmp/2b2t-relay" --version >/dev/null || die "the binary does not run on this system"
  install -m 0755 -o root -g root "$tmp/2b2t-relay" "$BIN"
  info "installed $("$BIN" --version)"
}

build_from_source() {
  local out=$1 src
  src=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  [[ -f $src/Cargo.toml ]] || die "--from-source must be run from a checkout of the repository"
  local cargo=cargo
  if ! command -v cargo >/dev/null; then
    info "installing a Rust toolchain into /opt/2b2t-relay-rust (only used for building)"
    apt-get install -y -qq build-essential >/dev/null
    export RUSTUP_HOME=/opt/2b2t-relay-rust/rustup CARGO_HOME=/opt/2b2t-relay-rust/cargo
    curl -fsSL --proto '=https' --tlsv1.2 https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path >/dev/null
    cargo=$CARGO_HOME/bin/cargo
  fi
  info "building (this takes a few minutes and about 1.5 GB of memory)"
  (cd "$src" && "$cargo" build --release --locked -p relay-server) || die "build failed"
  cp "$src/target/release/2b2t-relay" "$out"
}

setup_user_and_dirs() {
  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  fi
  install -d -m 0750 -o root -g "$SERVICE_USER" "$CONF_DIR"
  install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
}

write_config() {
  if [[ -f $CONF && $RECONFIGURE -eq 0 ]]; then return; fi
  local header
  [[ $MODE == tunnel ]] && header="cf-connecting-ip" || header="x-forwarded-for"
  local tmp; tmp=$(mktemp)
  cat >"$tmp" <<EOF
# 2B2T Relay configuration. After editing: sudo systemctl restart 2b2t-relay
# All options: https://github.com/$RELAY_REPO#configuration

# Hostname clients connect to. Every login is bound to it, so changing it logs everyone out.
public_host = "$DOMAIN"

# Only reachable through the local reverse proxy / tunnel.
listen = "$LISTEN"
data_dir = "$DATA_DIR"

# Where the real client IP comes from: "x-forwarded-for" (Caddy), "cf-connecting-ip" (Cloudflare Tunnel).
client_ip_header = "$header"

[limits]
connections_per_ip = 16
logins_per_ip_per_minute = 10
devices_per_account = 8
queue_per_device = 1000
message_ttl_days = 7
EOF
  install -m 0640 -o root -g "$SERVICE_USER" "$tmp" "$CONF"
  rm -f "$tmp"
  "$BIN" check-config --config "$CONF" >/dev/null || die "generated config is invalid"
}

unit_file() {
  cat <<EOF
[Unit]
Description=2B2T Relay (end-to-end encrypted Minecraft direct messages)
Documentation=https://github.com/$RELAY_REPO
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=$BIN serve --config $CONF
Restart=on-failure
RestartSec=3
Environment=RUST_LOG=info
LimitNOFILE=65536

# Sandboxing: the relay only needs its data directory and the network.
ReadWritePaths=$DATA_DIR
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
CapabilityBoundingSet=
AmbientCapabilities=
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
}

install_service() {
  unit_file >"$UNIT"
  systemctl daemon-reload
  systemctl enable 2b2t-relay >/dev/null 2>&1
  systemctl restart 2b2t-relay
  for _ in $(seq 1 20); do
    curl -fsS "http://$LISTEN/health" >/dev/null 2>&1 && { info "relay is running"; return; }
    sleep 0.5
  done
  journalctl -u 2b2t-relay -n 30 --no-pager >&2 || true
  die "the relay did not start (logs above)"
}

caddyfile() {
  echo "$CADDY_MARKER"
  if [[ -n $EMAIL ]]; then printf '{\n\temail %s\n}\n\n' "$EMAIL"; fi
  cat <<EOF
$DOMAIN {
	reverse_proxy $LISTEN
}
EOF
}

setup_caddy() {
  local arch; arch=$(deb_arch)
  if ! command -v caddy >/dev/null; then
    info "installing Caddy $CADDY_VERSION"
    local tmp; tmp=$(mktemp -d)
    local sha_var="CADDY_SHA256_$arch"
    fetch_verified "https://github.com/caddyserver/caddy/releases/download/v$CADDY_VERSION/caddy_${CADDY_VERSION}_linux_$arch.deb" "$tmp/caddy.deb" "${!sha_var}"
    apt-get install -y -qq "$tmp/caddy.deb" >/dev/null
    rm -rf "$tmp"
  fi
  local cf=/etc/caddy/Caddyfile
  if [[ -f $cf ]] && ! grep -qF "$CADDY_MARKER" <<<"$(head -n1 "$cf")"; then
    if grep -qE '^[^#]*[a-z0-9]' "$cf" && ! grep -qE '^:80 *\{' "$cf"; then
      warn "$cf already exists and was not written by this installer; leaving it alone."
      warn "Add this site block to it yourself, then run: systemctl reload caddy"
      caddyfile | sed 's/^/    /' >&2
      return
    fi
    cp "$cf" "$cf.bak.$(date +%s)"
  fi
  caddyfile >"$cf"
  caddy fmt --overwrite "$cf" >/dev/null 2>&1 || true
  caddy validate --config "$cf" --adapter caddyfile >/dev/null 2>&1 || die "Caddy rejected the generated $cf"
  systemctl enable caddy >/dev/null 2>&1
  systemctl reload-or-restart caddy
  info "Caddy is serving https://$DOMAIN (certificate is requested on first start)"
}

# Prints the config file of an existing locally-managed cloudflared service, or nothing if the
# service is managed from the Cloudflare dashboard (token-based).
cloudflared_local_config() {
  local exec cfg
  exec=$(systemctl cat cloudflared 2>/dev/null | sed -n 's/^ExecStart=//p' | tail -n1)
  [[ $exec == *--token* ]] && return 0
  cfg=$(sed -n 's/.*--config[ =]\([^ ]*\).*/\1/p' <<<"$exec")
  [[ -n $cfg ]] || cfg=/etc/cloudflared/config.yml
  [[ -f $cfg ]] && grep -q '^ingress:' "$cfg" && echo "$cfg"
  return 0
}

# Adds the relay to a locally-managed tunnel: ingress rule, DNS record, restart.
route_local_tunnel() {
  local cfg=$1 tunnel cert home
  tunnel=$(sed -n 's/^tunnel: *\([^ #]*\).*/\1/p' "$cfg")
  [[ -n $tunnel ]] || die "$cfg has no 'tunnel:' line"
  if awk -v h="$DOMAIN" '$1 == "-" && $2 == "hostname:" && $3 == h { f = 1 } END { exit !f }' "$cfg"; then
    info "$cfg already routes $DOMAIN; leaving it as it is"
  else
    echo
    echo "cloudflared on this server uses a local config ($cfg, tunnel $tunnel)."
    confirm "Add $DOMAIN -> http://$LISTEN to it and restart cloudflared (other hostnames on this tunnel blip for a second)?" y \
      || { tunnel_manual_steps "$cfg" "$tunnel"; return; }
    local backup; backup="$cfg.bak.$(date +%s)"
    cp "$cfg" "$backup"
    awk -v host="$DOMAIN" -v svc="http://$LISTEN" '
      !done && match($0, /^[[:space:]]*-[[:space:]]*service:[[:space:]]*http_status:/) {
        indent = substr($0, 1, index($0, "-") - 1)
        print indent "- hostname: " host
        print indent "  service: " svc
        done = 1
      }
      { print }
      END { if (!done) exit 3 }' "$backup" >"$cfg" \
      || { cp "$backup" "$cfg"; die "could not find the catch-all rule (- service: http_status:...) in $cfg"; }
    if ! cloudflared tunnel --config "$cfg" ingress validate >/dev/null 2>&1; then
      cp "$backup" "$cfg"
      die "cloudflared rejected the new $cfg; restored the backup"
    fi
    info "added $DOMAIN to $cfg (backup: $backup)"
  fi
  # The DNS record needs the account certificate from `cloudflared tunnel login`.
  home=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)
  for c in "$home/.cloudflared/cert.pem" /root/.cloudflared/cert.pem /etc/cloudflared/cert.pem; do
    [[ -f $c ]] && { cert=$c; break; }
  done
  if [[ -n ${cert:-} ]]; then
    if cloudflared tunnel --origincert "$cert" route dns "$tunnel" "$DOMAIN" >/dev/null 2>&1; then
      info "DNS: $DOMAIN -> tunnel $tunnel"
    else
      warn "could not create the DNS record (it may already exist). If $DOMAIN does not resolve, add a proxied"
      warn "CNAME $DOMAIN -> $tunnel.cfargotunnel.com in the Cloudflare dashboard."
    fi
  else
    warn "no cloudflared account certificate found; create the DNS record yourself:"
    warn "  cloudflared tunnel route dns $tunnel $DOMAIN"
    warn "  (or a proxied CNAME $DOMAIN -> $tunnel.cfargotunnel.com in the Cloudflare dashboard)"
  fi
  systemctl restart cloudflared
}

tunnel_manual_steps() {
  local cfg=$1 tunnel=$2
  cat <<EOF

${c_bold}To finish, add the relay to your tunnel yourself:${c_off}
  1. In $cfg, above the final "- service: http_status:..." line:
       - hostname: $DOMAIN
         service: http://$LISTEN
  2. cloudflared tunnel route dns $tunnel $DOMAIN
  3. sudo systemctl restart cloudflared

EOF
}

setup_tunnel() {
  local arch; arch=$(deb_arch)
  if ! command -v cloudflared >/dev/null; then
    info "installing cloudflared $CLOUDFLARED_VERSION"
    local tmp; tmp=$(mktemp -d)
    local sha_var="CLOUDFLARED_SHA256_$arch"
    fetch_verified "https://github.com/cloudflare/cloudflared/releases/download/$CLOUDFLARED_VERSION/cloudflared-linux-$arch.deb" "$tmp/cloudflared.deb" "${!sha_var}"
    apt-get install -y -qq "$tmp/cloudflared.deb" >/dev/null
    rm -rf "$tmp"
  fi
  if systemctl is-enabled cloudflared >/dev/null 2>&1; then
    local cfg; cfg=$(cloudflared_local_config)
    if [[ -n $cfg ]]; then
      route_local_tunnel "$cfg"
      return
    fi
    info "cloudflared already runs a dashboard-managed tunnel; adding the hostname is up to you (below)"
  else
    local token=${RELAY_TUNNEL_TOKEN:-}
    if [[ -z $token ]] && interactive; then
      echo
      echo "Create a tunnel: Cloudflare dashboard -> Zero Trust -> Networks -> Tunnels -> Create a tunnel"
      echo "(type Cloudflared), then copy the token from the install command it shows (the long string after --token)."
      read -r -s -p "Tunnel token (input hidden): " token
      echo
    fi
    [[ -n $token ]] || die "tunnel mode needs a token (set RELAY_TUNNEL_TOKEN)"
    [[ $token =~ ^[A-Za-z0-9_=+/.-]+$ ]] || die "that does not look like a tunnel token"
    cloudflared service install "$token" >/dev/null 2>&1 || die "cloudflared service install failed"
  fi
  cat <<EOF

${c_bold}One step in the Cloudflare dashboard:${c_off}
  Zero Trust -> Networks -> Tunnels -> your tunnel -> Public Hostname -> Add a public hostname
    Subdomain/Domain: $DOMAIN
    Service:          HTTP   $LISTEN
  (WebSockets are on by default; leave them on.)

EOF
}

setup_firewall() {
  local choice=$FIREWALL ssh_ports exposed def=y
  ssh_ports=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u)
  [[ -n $ssh_ports ]] || ssh_ports=22
  # Services reachable from outside right now (not loopback), other than SSH and our own ports.
  exposed=$(ss -Hltnp 2>/dev/null | awk '$4 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/ {
      n = split($4, a, ":"); port = a[n]; proc = $6; sub(/^users:\(\("/, "", proc); sub(/".*/, "", proc)
      print port " (" proc ")" }' | sort -un)
  for p in $ssh_ports $([[ $MODE == direct ]] && echo "80 443"); do
    exposed=$(grep -v "^$p " <<<"$exposed" || true)
  done
  if [[ -z $choice ]]; then
    if [[ -n $exposed ]]; then
      warn "these services are reachable from outside and would be BLOCKED by the firewall:"
      while IFS= read -r line; do printf '      port %s\n' "$line" >&2; done <<<"$exposed"
      def=n
    fi
    if confirm "Configure the ufw firewall (allow SSH$([[ $MODE == direct ]] && echo ', HTTP and HTTPS'), block everything else incoming)?" "$def"; then choice=yes; else choice=no; fi
  fi
  [[ $choice == yes ]] || { info "skipping firewall"; return; }
  command -v ufw >/dev/null || apt-get install -y -qq ufw >/dev/null
  local ports=$ssh_ports
  for p in $ports; do ufw allow "$p/tcp" comment "ssh" >/dev/null; done
  if [[ $MODE == direct ]]; then
    ufw allow 80/tcp comment "2b2t-relay acme" >/dev/null
    ufw allow 443/tcp comment "2b2t-relay https" >/dev/null
    ufw allow 443/udp comment "2b2t-relay http3" >/dev/null
  fi
  if ! grep -q "Status: active" <<<"$(ufw status)"; then
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw --force enable >/dev/null
  fi
  info "firewall active (SSH on port(s) $(tr '\n' ' ' <<<"$ports")kept open)"
}

final_check() {
  local url="https://$DOMAIN/.well-known/2b2t-relay"
  info "checking $url"
  local body
  for _ in $(seq 1 30); do
    # A lookup made before the DNS record existed is cached as "not found"; drop it each time.
    resolvectl flush-caches >/dev/null 2>&1 || true
    body=$(curl -fsS --max-time 5 "$url" 2>/dev/null || true)
    if grep -q '"proto"' <<<"$body"; then
      cat <<EOF

${c_green}${c_bold}2B2T Relay is live.${c_off}
  Clients connect to:  wss://$DOMAIN/ws
  Config:              $CONF
  Data:                $DATA_DIR
  Logs:                journalctl -u 2b2t-relay -f
EOF
      return
    fi
    sleep 3
  done
  warn "the relay runs locally but $url is not reachable yet."
  [[ $MODE == direct ]] && warn "Check DNS and that ports 80/443 are open; Caddy logs: journalctl -u caddy -n 50"
  [[ $MODE == tunnel ]] && warn "Check the tunnel's hostname route and DNS record (see above), then try: curl $url"
}

main() {
  parse_args "$@"
  preflight
  gather
  check_dns
  install_binary
  setup_user_and_dirs
  write_config
  install_service
  if [[ $MODE == direct ]]; then setup_caddy; else setup_tunnel; fi
  setup_firewall
  final_check
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
