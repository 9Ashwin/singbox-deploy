# singbox-deploy

English | [简体中文](README.md)

A zero-dependency Go CLI for deploying a dual-protocol `sing-box` v1.14+ server (**Hysteria2 UDP** + **VLESS-REALITY-Vision TCP**) alongside existing web services (`nginx` / `Caddy`), complete with Linux kernel tuning, UDP port hopping, and a ready-to-import **Clash Verge (Mihomo)** client profile.

## Architecture

- **Primary (UDP/QUIC): `Hysteria2`**
  - Listens on `443/udp` by default (coexists cleanly with an existing `nginx` on `443/tcp`).
  - Supports **UDP port hopping** (`20000-40000/udp -> 443/udp`) via host `nftables`/`iptables` REDIRECT without Docker port-range proxy overhead.
  - Optional **Salamander** obfuscation (`--obfs`) and explicit client-perspective bandwidth variables (`HY2_CLIENT_UP_MBPS` / `HY2_CLIENT_DOWN_MBPS`).
- **Fallback (TCP): `VLESS + REALITY (xtls-rprx-vision)`**
  - Listens on `8443/tcp` by default; steals TLS 1.3 handshake without occupying TCP `80/443`.
  - Uses Go's standard library `crypto/ecdh` to generate RFC 7748 clamped X25519 keypairs.
- **Client Profile (Clash Verge / Mihomo)**
  - Renders both nodes plus `Auto-Fallback` (prefers Hysteria2, fails over to VLESS-REALITY) and `Auto-Fastest` groups.

## Quick Start

```bash
# Build & test
make check
make build-linux

# Initialize secrets (.env, mode 0600)
./bin/singbox-deploy init --domain proxy.example.com --iface eth0 --obfs

# Render server & client artifacts into generated/
./bin/singbox-deploy render
./bin/singbox-deploy verify
```

On your Linux host (ensure cloud security group allows `443/udp`, `8443/tcp`, and `20000-40000/udp`):

```bash
sudo cp generated/sysctl-tuning.conf /etc/sysctl.d/99-singbox-deploy.conf
sudo sysctl --system
sudo ./generated/port-hopping.sh apply
docker compose -f generated/docker-compose.yml up -d
```

Import `generated/clash-profile.yaml` into Clash Verge (Mihomo core).

## Security & Disclaimer

- `.env` and `generated/` are gitignored; secret outputs are written with mode `0600`.
- Server route rules reject private/loopback destinations (`ip_is_private -> reject`) to prevent SSRF against localhost services.
- This project is intended strictly for networking research, protocol benchmarking, and authorized testing. Users are solely responsible for compliance with applicable laws and provider terms.

## License

[MIT License](LICENSE)
