#!/usr/bin/env bash
# 2B2T Relay installer for Debian / Ubuntu servers with systemd.
#
#   sudo ./install.sh                         # asks everything interactively
#   sudo ./install.sh --domain relay.example.com --mode direct --email you@example.com
#   sudo ./install.sh --domain relay.example.com --mode tunnel --tunnel-token-file token.txt
#
# Modes:
#   direct  Caddy terminates HTTPS with a free Let's Encrypt certificate. Needs ports 80 and
#           443 open and the domain's A/AAAA record pointing at this server (DNS only, no proxy).
#   tunnel  Cloudflare Tunnel: no open ports, server IP hidden behind Cloudflare (DDoS protection).
#           Needs a tunnel token from the Cloudflare Zero Trust dashboard.
#
# Re-running the script keeps your config (use --reconfigure to rewrite it) and installs the relay
# version this copy of the script belongs to. To upgrade: git pull, then run it again.
set -euo pipefail

# ---- third-party apt repositories ------------------------------------------------------------
# Caddy and cloudflared are installed from their vendors' apt repositories, so `apt upgrade` keeps
# them up to date. A repository is only added if its signing key has the fingerprint pinned here.
CADDY_KEY_URL="https://dl.cloudsmith.io/public/caddy/stable/gpg.key"
CADDY_KEY_FPR="65760C51EDEA2017CEA2CA15155B6D79CA56EA34"
CADDY_REPO="https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main"
CLOUDFLARED_KEY_URL="https://pkg.cloudflare.com/cloudflare-main.gpg"
CLOUDFLARED_KEY_FPR="CC94B39C77AE7342A68B89628A682D308D4E5E73"
CLOUDFLARED_REPO="https://pkg.cloudflare.com/cloudflared any main"

RELAY_REPO="${RELAY_REPO:-musheck/2b2t-relay}"
# The release this script installs. CI checks that it matches the version in Cargo.toml.
RELAY_VERSION="${RELAY_VERSION:-v0.2.1}"

SERVICE_USER="relay2b2t"
BIN="/usr/local/bin/2b2t-relay"
CONF_DIR="/etc/2b2t-relay"
CONF="$CONF_DIR/config.toml"
DATA_DIR="/var/lib/2b2t-relay"
UNIT="/etc/systemd/system/2b2t-relay.service"
PORT=8080
LISTEN=""
CADDY_MARKER="# managed by 2b2t-relay install.sh"
CADDYFILE="/etc/caddy/Caddyfile"
TUNNEL_ENV="/etc/cloudflared/2b2t-relay-tunnel.env"
CLOUDFLARED_UNIT="/etc/systemd/system/cloudflared.service"

DOMAIN="" MODE="" EMAIL="" BINARY="" FROM_SOURCE=0 FIREWALL="" ASSUME_YES=0 RECONFIGURE=0 PORT_SET=0
TOKEN_FILE="" BUILDER="" BUILD_ENV=()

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
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "${BASH_SOURCE[0]}"
  cat <<'EOF'

Options:
  --domain NAME        public hostname, e.g. relay.example.com
  --mode direct|tunnel how the relay is reached (see above)
  --email ADDRESS      Let's Encrypt contact address (direct mode, optional)
  --binary PATH        install this 2b2t-relay binary instead of downloading a release
  --from-source        build the binary from this checkout, as an unprivileged user
                       (downloads a Rust toolchain for the build if none is usable)
  --port N             local port the relay listens on (default 8080, loopback only)
  --tunnel-token-file PATH
                       file holding the Cloudflare Tunnel token (tunnel mode)
  --firewall yes|no|force
                       yes:   turn on ufw (SSH, and 80/443 in direct mode, stay open), unless
                              that would block another service that is reachable right now
                       force: turn it on even then
                       no:    do not touch the firewall
                       default: ask; without a terminal or with --yes, do not touch it
  --reconfigure        rewrite the config even if one exists
  --yes                no questions; use defaults
  -h, --help
Environment: RELAY_TUNNEL_TOKEN (tunnel mode; the file option keeps the token out of your shell
history), RELAY_VERSION (release tag to install, or "latest"), RELAY_REPO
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

fetch() { # fetch URL FILE
  curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
}

apt_install() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" >/dev/null
}

# Fingerprints of the primary keys in an OpenPGP key file, one per line.
key_fingerprints() {
  local home; home=$(mktemp -d)
  gpg --homedir "$home" --show-keys --with-colons "$1" 2>/dev/null \
    | awk -F: '$1 == "pub" { p = 1 } p && $1 == "fpr" { print $10; p = 0 }'
  rm -rf "$home"
}

# Installs PKG from its vendor's apt repository, or updates it if it is already installed.
ensure_from_apt() { # ensure_from_apt PKG KEY_URL KEY_FINGERPRINT "REPO_URL SUITE COMPONENT" KEYRING LIST
  local pkg=$1 key_url=$2 fpr=$3 repo=$4 keyring=$5 list=$6 before="" after
  if grep -q "install ok installed" <<<"$(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null)"; then
    before=$(dpkg-query -W -f='${Version}' "$pkg")
  elif command -v "$pkg" >/dev/null; then
    warn "$pkg on this server was not installed with apt; leaving it as it is. Keep it up to date yourself."
    return
  fi
  if grep -rqsF "${repo%% *}" /etc/apt/sources.list /etc/apt/sources.list.d; then
    apt-get update -qq >/dev/null 2>&1 || warn "apt-get update reported problems"
  else
    info "adding the $pkg apt repository (apt upgrade will keep $pkg up to date)"
    command -v gpg >/dev/null || apt_install gnupg || die "could not install gnupg"
    local tmp got; tmp=$(mktemp -d)
    fetch "$key_url" "$tmp/key" || die "download failed: $key_url"
    got=$(key_fingerprints "$tmp/key")
    if [[ $got != "$fpr" ]]; then
      rm -rf "$tmp"
      die "the $pkg repository is signed with an unexpected key (${got:-none}, expected $fpr). Not installing it; get a newer install.sh or install $pkg yourself."
    fi
    if grep -q "BEGIN PGP PUBLIC KEY BLOCK" "$tmp/key"; then
      gpg --homedir "$tmp" --dearmor <"$tmp/key" >"$tmp/keyring" 2>/dev/null || die "could not read the $pkg signing key"
    else
      cp "$tmp/key" "$tmp/keyring"
    fi
    install -D -m 0644 -o root -g root "$tmp/keyring" "$keyring"
    rm -rf "$tmp"
    echo "deb [signed-by=$keyring] $repo" >"$list"
    chmod 0644 "$list"
    apt-get update -qq -o Dir::Etc::sourcelist="$list" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 >/dev/null \
      || die "apt could not read the $pkg repository"
  fi
  if [[ -z $before ]]; then
    info "installing $pkg"
    apt_install "$pkg" || die "could not install $pkg"
    return
  fi
  apt_install --only-upgrade "$pkg" || warn "could not update $pkg"
  after=$(dpkg-query -W -f='${Version}' "$pkg")
  if [[ $after != "$before" ]]; then
    info "updated $pkg $before -> $after"
    systemctl try-restart "$pkg" >/dev/null 2>&1 || true
  fi
}

# TCP ports SSH is reachable on: ports and ListenAddress entries from the sshd config, sockets
# sshd (or systemd, with socket activation) is listening on, and every SSH session open right now.
ssh_ports() {
  {
    sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }
      $1 == "listenaddress" { n = split($2, a, ":"); print a[n] }'
    ss -Hltnp 2>/dev/null | awk '/users:\(\("sshd/ { n = split($4, a, ":"); print a[n] }'
    ss -Htnp state established 2>/dev/null | awk '/users:\(\("sshd/ { n = split($3, a, ":"); print a[n] }'
    systemctl show ssh.socket sshd.socket -p Listen --value 2>/dev/null | awk '{ n = split($1, a, ":"); print a[n] }'
    awk '{ print $4 }' <<<"${SSH_CONNECTION:-}"
  } | grep -E '^[0-9]+$' | sort -un || true
}

# Listening TCP and UDP sockets that other machines can reach, as "port/proto (program)" lines.
# Left out: what ufw's built-in rules keep working anyway (DHCP and DHCPv6 clients, mDNS).
exposed_services() {
  ss -Hlntup 2>/dev/null | awk '
    $5 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/ {
      n = split($5, a, ":"); port = a[n]; proc = "kernel or unknown program"
      if (match($0, /users:\(\("[^"]*"/)) proc = substr($0, RSTART + 9, RLENGTH - 10)
      if ($1 == "udp" && (port == 68 || port == 546 || port == 5353)) next
      print port "/" $1 " (" proc ")" }' | sort -u || true
}

ufw_active() {
  command -v ufw >/dev/null && grep -q "Status: active" <<<"$(ufw status 2>/dev/null)"
}

# Runs a command as the build user with a clean environment.
as_builder() {
  runuser -u "$BUILDER" -- env -i "${BUILD_ENV[@]}" "$@"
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
      --tunnel-token-file) TOKEN_FILE=${2:-}; shift 2 ;;
      --port) PORT=${2:-}; PORT_SET=1; shift 2 ;;
      --reconfigure) RECONFIGURE=1; shift ;;
      --yes|-y) ASSUME_YES=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option $1 (see --help)" ;;
    esac
  done
  [[ -z $FIREWALL || $FIREWALL == yes || $FIREWALL == no || $FIREWALL == force ]] || die "--firewall must be yes, no or force"
  [[ -z $TOKEN_FILE || -r $TOKEN_FILE ]] || die "cannot read $TOKEN_FILE"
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
    [[ $RELAY_VERSION != latest ]] || warn "installing whatever release is newest right now, not the one this script was written for"
    info "downloading 2b2t-relay ($RELAY_VERSION) for $arch"
    fetch "$base/$path/2b2t-relay-$arch-linux" "$tmp/2b2t-relay" \
      || die "release $RELAY_VERSION has no download for $arch; use --from-source or --binary"
    fetch "$base/$path/SHA256SUMS" "$tmp/SHA256SUMS" || die "could not download SHA256SUMS"
    # This catches a damaged download. It does not prove who built the file: for that, see
    # "Checking a release" in the README (gh attestation verify).
    (cd "$tmp" && grep " 2b2t-relay-$arch-linux\$" SHA256SUMS | sed "s/2b2t-relay-$arch-linux/2b2t-relay/" | sha256sum -c --quiet -) \
      || die "checksum mismatch for the downloaded binary"
  fi
  chmod 0755 "$tmp/2b2t-relay"
  "$tmp/2b2t-relay" --version >/dev/null || die "the binary does not run on this system"
  install -m 0755 -o root -g root "$tmp/2b2t-relay" "$BIN"
  info "installed $("$BIN" --version)"
  info "sha256: $(sha256sum "$BIN" | cut -d' ' -f1)"
}

# Builds the relay as an unprivileged user, in a temporary copy of the checkout, so that neither
# the Rust installer nor anything run during the build has root rights. The copy and the build
# output are deleted afterwards.
build_from_source() {
  local out=$1 src work home cargo="" need have c
  src=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  [[ -f $src/Cargo.toml ]] || die "--from-source must be run from a checkout of the repository"
  command -v cc >/dev/null || { info "installing build-essential"; apt_install build-essential || die "could not install build-essential"; }

  BUILDER=${SUDO_USER:-}
  if [[ -z $BUILDER || $BUILDER == root ]] || ! id "$BUILDER" >/dev/null 2>&1; then BUILDER=nobody; fi
  work=$(mktemp -d /var/tmp/2b2t-relay-build.XXXXXX)
  # shellcheck disable=SC2064
  trap "rm -rf '$work'" EXIT
  mkdir "$work/src" "$work/home"
  tar -C "$src" --exclude=./target --exclude=./.git -cf - . | tar -C "$work/src" -xf -
  chown -R "$BUILDER" "$work"
  chmod 0755 "$work"

  # Use the build user's own Rust if it is new enough, otherwise a temporary toolchain.
  home=$(getent passwd "$BUILDER" | cut -d: -f6)
  [[ $BUILDER != nobody && -d $home ]] || home="$work/home"
  BUILD_ENV=("HOME=$home" "PATH=$home/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    "CARGO_TARGET_DIR=$work/target")
  need=$(sed -n 's/^rust-version *= *"\(.*\)"/\1/p' "$src/Cargo.toml" | head -n1)
  c=$(as_builder sh -c 'command -v cargo' 2>/dev/null || true)
  if [[ -n $c ]]; then
    have=$(as_builder "$c" --version 2>/dev/null | awk '{ print $2 }')
    if [[ -n $have && $(printf '%s\n' "${need:-0}" "$have" | sort -V | head -n1) == "${need:-0}" ]]; then cargo=$c; fi
  fi
  if [[ -z $cargo ]]; then
    info "downloading a Rust toolchain for the build (removed again afterwards)"
    BUILD_ENV+=("RUSTUP_HOME=$work/rustup" "CARGO_HOME=$work/cargo")
    fetch https://sh.rustup.rs "$work/rustup-init.sh" || die "could not download the Rust installer"
    as_builder sh "$work/rustup-init.sh" -y --profile minimal --no-modify-path >/dev/null 2>&1 || die "could not install Rust"
    cargo="$work/cargo/bin/cargo"
  fi
  info "building as user $BUILDER (this takes a few minutes and about 1.5 GB of memory)"
  as_builder "$cargo" build --release --locked -p relay-server --manifest-path "$work/src/Cargo.toml" || die "build failed"
  cp "$work/target/release/2b2t-relay" "$out"
  rm -rf "$work"
  trap - EXIT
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
queue_per_sender = 10
message_ttl_minutes = 15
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

caddyfile_is_ours() {
  [[ -f $CADDYFILE ]] && grep -qF "$CADDY_MARKER" <<<"$(head -n1 "$CADDYFILE")"
}

caddyfile_serves_domain() {
  grep -qE "^${DOMAIN//./\\.}[[:space:]]*\{" "$CADDYFILE"
}

setup_caddy() {
  ensure_from_apt caddy "$CADDY_KEY_URL" "$CADDY_KEY_FPR" "$CADDY_REPO" \
    /usr/share/keyrings/caddy-stable-archive-keyring.gpg /etc/apt/sources.list.d/caddy-stable.list
  command -v caddy >/dev/null || die "Caddy is not installed"
  local cf=$CADDYFILE backup=""
  if [[ -f $cf ]] && ! caddyfile_is_ours; then
    if grep -qE '^[^#]*[a-z0-9]' "$cf" && ! grep -qE '^:80 *\{' "$cf"; then
      warn "$cf already exists and was not written by this installer; leaving it alone."
      warn "Add this site block to it yourself, then run: systemctl reload caddy"
      caddyfile | sed 's/^/    /' >&2
      return
    fi
  fi
  if caddyfile_is_ours && [[ $RECONFIGURE -eq 0 ]] && caddyfile_serves_domain && grep -qF "reverse_proxy $LISTEN" "$cf"; then
    info "$cf already serves $DOMAIN; leaving it as it is"
  else
    if [[ -f $cf ]]; then
      backup="$cf.bak.$(date +%s)"
      cp -p "$cf" "$backup"
      info "saved the previous $cf as $backup (anything you added to it is in there)"
    fi
    install -d -m 0755 /etc/caddy
    caddyfile >"$cf"
    caddy fmt --overwrite "$cf" >/dev/null 2>&1 || true
    if ! caddy validate --config "$cf" --adapter caddyfile >/dev/null 2>&1; then
      [[ -z $backup ]] || cp -p "$backup" "$cf"
      die "Caddy rejected the generated $cf"
    fi
  fi
  systemctl enable caddy >/dev/null 2>&1
  systemctl reload-or-restart caddy
  info "Caddy is serving https://$DOMAIN (certificate is requested on first start)"
}

# After a switch from direct to tunnel mode, Caddy would keep answering on ports 80 and 443, and
# anyone who knows this server's address could reach the relay around Cloudflare.
retire_caddy() {
  caddyfile_is_ours && caddyfile_serves_domain || return 0
  local sites backup
  sites=$(grep -cE '^[^[:space:]#{}][^{]*\{[[:space:]]*$' "$CADDYFILE" || true)
  if [[ $sites -gt 1 ]]; then
    warn "$CADDYFILE still serves $DOMAIN directly, next to other sites."
    warn "Remove the $DOMAIN block from it and run: systemctl reload caddy"
    warn "Until then the relay can be reached around Cloudflare by anyone who knows this server's address."
    return
  fi
  backup="$CADDYFILE.bak.$(date +%s)"
  mv "$CADDYFILE" "$backup"
  systemctl disable --now caddy >/dev/null 2>&1 || true
  info "tunnel mode: stopped Caddy, which served $DOMAIN directly (its config is saved as $backup)"
  if ufw_active; then
    for rule in 80/tcp 443/tcp 443/udp; do ufw --force delete allow "$rule" >/dev/null 2>&1 || true; done
    info "closed ports 80 and 443 in ufw"
  fi
}

# Prints the config file of an existing locally-managed cloudflared service, or nothing if the
# service is managed from the Cloudflare dashboard (token-based).
cloudflared_local_config() {
  local exec cfg
  exec=$(systemctl cat cloudflared 2>/dev/null | sed -n 's/^ExecStart=//p' | tail -n1)
  [[ $exec == *--token* ]] && return 0
  grep -qF "EnvironmentFile=$TUNNEL_ENV" <<<"$(systemctl cat cloudflared 2>/dev/null)" && return 0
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

cloudflared_unit() {
  cat <<EOF
# written by 2b2t-relay install.sh
[Unit]
Description=cloudflared
After=network-online.target
Wants=network-online.target

[Service]
TimeoutStartSec=0
Type=notify
# The tunnel token is in this root-only file, not on the command line.
EnvironmentFile=$TUNNEL_ENV
ExecStart=$(command -v cloudflared) --no-autoupdate tunnel run
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
}

setup_tunnel() {
  ensure_from_apt cloudflared "$CLOUDFLARED_KEY_URL" "$CLOUDFLARED_KEY_FPR" "$CLOUDFLARED_REPO" \
    /usr/share/keyrings/cloudflare-main.gpg /etc/apt/sources.list.d/cloudflared.list
  command -v cloudflared >/dev/null || die "cloudflared is not installed"
  retire_caddy
  if systemctl is-enabled cloudflared >/dev/null 2>&1; then
    local cfg; cfg=$(cloudflared_local_config)
    if [[ -n $cfg ]]; then
      route_local_tunnel "$cfg"
      return
    fi
    info "cloudflared already runs a dashboard-managed tunnel; adding the hostname is up to you (below)"
  else
    local token=${RELAY_TUNNEL_TOKEN:-}
    if [[ -n $TOKEN_FILE ]]; then token=$(tr -d '[:space:]' <"$TOKEN_FILE"); fi
    if [[ -z $token ]] && interactive; then
      echo
      echo "Create a tunnel: Cloudflare dashboard -> Zero Trust -> Networks -> Tunnels -> Create a tunnel"
      echo "(type Cloudflared), then copy the token from the install command it shows (the long string after --token)."
      read -r -s -p "Tunnel token (input hidden): " token
      echo
    fi
    [[ -n $token ]] || die "tunnel mode needs a token (--tunnel-token-file, or RELAY_TUNNEL_TOKEN)"
    [[ $token =~ ^[A-Za-z0-9_=+/.-]+$ ]] || die "that does not look like a tunnel token"
    [[ ! -e $CLOUDFLARED_UNIT ]] || die "$CLOUDFLARED_UNIT exists but the service is not enabled; enable it or remove it, then run this again"
    # printf is a shell builtin, so the token never appears in the process list.
    install -d -m 0755 /etc/cloudflared
    (umask 077 && printf 'TUNNEL_TOKEN=%s\n' "$token" >"$TUNNEL_ENV")
    cloudflared_unit >"$CLOUDFLARED_UNIT"
    systemctl daemon-reload
    systemctl enable cloudflared >/dev/null 2>&1
    if ! timeout 60 systemctl start cloudflared; then
      journalctl -u cloudflared -n 15 --no-pager >&2 || true
      die "cloudflared did not connect (logs above). Is the token right? It is stored in $TUNNEL_ENV"
    fi
    info "cloudflared is connected"
  fi
  cat <<EOF

${c_bold}One step in the Cloudflare dashboard:${c_off}
  Zero Trust -> Networks -> Tunnels -> your tunnel -> Public Hostname -> Add a public hostname
    Subdomain/Domain: $DOMAIN
    Service:          HTTP   $LISTEN
  (WebSockets are on by default; leave them on.)

EOF
}

allow_web_ports() {
  ufw allow 80/tcp comment "2b2t-relay acme" >/dev/null
  ufw allow 443/tcp comment "2b2t-relay https" >/dev/null
  ufw allow 443/udp comment "2b2t-relay http3" >/dev/null
}

setup_firewall() {
  local choice=$FIREWALL ports exposed what
  if [[ $choice == no ]]; then info "leaving the firewall alone"; return; fi
  if ufw_active; then
    # Nothing new gets blocked here: only add what the relay needs.
    if [[ $MODE == direct ]]; then
      allow_web_ports
      info "ufw is already active; allowed ports 80 and 443"
    fi
    return
  fi
  if [[ -z $choice ]] && ! interactive; then
    info "leaving the firewall alone (--firewall yes sets up ufw)"
    [[ $MODE != direct ]] || info "make sure ports 80 and 443 are reachable"
    return
  fi

  # Turning ufw on blocks every incoming connection that has no allow rule.
  ports=$(ssh_ports)
  if [[ -z $ports ]]; then
    warn "could not work out which port SSH uses; assuming 22"
    ports=22
  fi
  exposed=$(exposed_services)
  for p in $ports; do exposed=$(grep -v "^$p/tcp " <<<"$exposed" || true); done
  if [[ $MODE == direct ]]; then exposed=$(grep -vE '^(80/tcp|443/tcp|443/udp) ' <<<"$exposed" || true); fi
  what="SSH on port(s) $(tr '\n' ' ' <<<"$ports" | sed 's/ $//')$([[ $MODE == direct ]] && echo ', HTTP and HTTPS')"

  if [[ -n $exposed && $choice != force ]]; then
    warn "these services are reachable from outside now and would be BLOCKED by the firewall:"
    while IFS= read -r line; do printf '      %s\n' "$line" >&2; done <<<"$exposed"
    if ! interactive; then
      warn "not turning on the firewall. Allow the ones you need (ufw allow PORT/PROTO), then run: ufw enable"
      warn "(or use --firewall force to block them)"
      return
    fi
    confirm "Turn on the ufw firewall anyway (stays open: $what; everything else incoming is blocked)?" n \
      || { info "leaving the firewall alone"; return; }
  elif [[ -z $choice ]]; then
    confirm "Turn on the ufw firewall (stays open: $what; everything else incoming is blocked)?" y \
      || { info "leaving the firewall alone"; return; }
  fi

  command -v ufw >/dev/null || apt_install ufw || die "could not install ufw"
  for p in $ports; do ufw allow "$p/tcp" comment "ssh" >/dev/null; done
  [[ $MODE != direct ]] || allow_web_ports
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw --force enable >/dev/null
  info "firewall active (stays open: $what)"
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
