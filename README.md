# nexo-edge

Public edge for [Nexo](../README.md). Runs on the VPS and exposes tunneled
services to the internet:

- `:443` — HTTPS passthrough by TLS SNI and agent ingress (ALPN `nexo-agent/1`)
- `:80` — HTTP routing by `Host`
- `public_port` per tunnel — raw TCP and UDP listeners
- each source address may hold at most `max_public_conns_per_ip` (default 32)
  of a tunnel's `max_public_conns_per_tunnel` public connections
- one agent per tunnel: a second one with the same token takes over only if the
  connected one stops answering
- internal control API bound to the WireGuard IP (`10.200.0.1:7444`)

## Deployment

Files in `deploy/`:

- `edge.toml.example` — configuration template
- `nexo-edge.service` — hardened systemd unit
- `nftables.conf` — default-deny OS firewall with explicit public allowlist
- `install.sh` — installs binary, config, certificate, service and firewall

Requirements: a VPS with a public IP, WireGuard link to the control plane, a
certificate/key for agent ingress and the desired public ports allowed by the
provider firewall. Copy the `nexo-edge` binary to `/tmp/nexo-edge` and run `deploy/install.sh`
from the repository checkout as root, passing the 64-hex control secret on
stdin.

The container image `ghcr.io/nexo-tunnel/edge` is also published; mount
`/etc/nexo` with `edge.toml`, certificate and key. The container runs as
non-root, so publish ports with `--cap-add NET_BIND_SERVICE` or
`--sysctl net.ipv4.ip_unprivileged_port_start=0`.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
docker build -t nexo-edge:latest .
```
