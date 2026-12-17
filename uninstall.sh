#!/usr/bin/env bash
# Removes 2B2T Relay. Keeps the data directory (accounts, queued messages) unless --purge.
# Caddy and cloudflared stay installed; the Caddyfile written by install.sh is removed.
set -euo pipefail

PURGE=0
[[ ${1:-} == --purge ]] && PURGE=1
[[ $EUID -eq 0 ]] || { echo "run as root (sudo $0)" >&2; exit 1; }

systemctl disable --now 2b2t-relay 2>/dev/null || true
rm -f /etc/systemd/system/2b2t-relay.service /usr/local/bin/2b2t-relay
systemctl daemon-reload

if [[ -f /etc/caddy/Caddyfile ]] && grep -qF "# managed by 2b2t-relay install.sh" <<<"$(head -n1 /etc/caddy/Caddyfile)"; then
  rm -f /etc/caddy/Caddyfile
  systemctl stop caddy 2>/dev/null || true
  echo "removed /etc/caddy/Caddyfile and stopped Caddy (apt remove caddy to uninstall it)"
fi
if systemctl is-enabled cloudflared >/dev/null 2>&1; then
  echo "cloudflared is still running; remove it with: cloudflared service uninstall"
fi

rm -rf /etc/2b2t-relay
if [[ $PURGE -eq 1 ]]; then
  rm -rf /var/lib/2b2t-relay
  userdel relay2b2t 2>/dev/null || true
  echo "removed all relay data"
else
  echo "kept /var/lib/2b2t-relay (use --purge to delete it)"
fi
echo "2B2T Relay uninstalled"
