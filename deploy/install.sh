#!/usr/bin/env bash
# Runs on the VPS as root.
# Reads the 64-hex control secret from stdin; expects /tmp/nexo-edge binary.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRET="$(cat)"
if [ "${#SECRET}" -ne 64 ]; then
  echo "invalid control secret on stdin" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard-tools nftables ca-certificates openssl >/dev/null

id nexo >/dev/null 2>&1 || useradd --system --home-dir /var/lib/nexo --no-create-home --shell /usr/sbin/nologin nexo
install -d -m 750 -o root -g nexo /etc/nexo
install -m 755 /tmp/nexo-edge /usr/local/bin/nexo-edge

umask 077
if [ ! -f /etc/nexo/edge.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=nexo-edge" -keyout /etc/nexo/edge.key -out /etc/nexo/edge.crt >/dev/null 2>&1
fi
chown root:nexo /etc/nexo/edge.key /etc/nexo/edge.crt
chmod 640 /etc/nexo/edge.key /etc/nexo/edge.crt

PUBLIC_IP="${NEXO_PUBLIC_IP:-$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)}"
if [ -z "${PUBLIC_IP}" ]; then
  echo "could not detect public IP; set NEXO_PUBLIC_IP" >&2
  exit 1
fi

cat > /etc/nexo/edge.toml <<EOF2
listen_https = "0.0.0.0:443"
listen_http = "0.0.0.0:80"
listen_control = "10.200.0.1:7444"
public_agent_addr = "${PUBLIC_IP}:443"
cert_path = "/etc/nexo/edge.crt"
key_path = "/etc/nexo/edge.key"
control_secret = "${SECRET}"
max_public_conns_per_tunnel = 128
max_public_conns_per_ip = 32
max_pending_conns = 256
max_pending_per_ip = 32
idle_timeout_secs = 600
handshake_timeout_secs = 10
auth_fail_limit = 5
auth_fail_window_secs = 60
EOF2
chown root:nexo /etc/nexo/edge.toml
chmod 640 /etc/nexo/edge.toml

install -m 644 "$SCRIPT_DIR/nexo-edge.service" /etc/systemd/system/nexo-edge.service
install -m 644 "$SCRIPT_DIR/nftables.conf" /etc/nftables.conf
systemctl daemon-reload
systemctl enable --now nexo-edge
systemctl restart nexo-edge
systemctl enable nftables >/dev/null 2>&1 || true
nft -f /etc/nftables.conf
echo "nexo-edge: $(systemctl is-active nexo-edge)"
