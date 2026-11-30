# AGENTS.md

## Overview

`singbox-deploy` is a zero-dependency Go CLI that initializes secrets, renders a dual-protocol `sing-box` v1.14+ server deployment (`Hysteria2` UDP + `VLESS-REALITY-Vision` TCP), generates host tuning/port-hopping helpers, and renders a Clash Verge (Mihomo) client profile.

## Layout

- `cmd/singbox-deploy/` — Thin CLI entrypoint (`init`, `render`, `verify`, `version`)
- `internal/crypto/` — RFC 4122 UUIDv4, RFC 7748 clamped X25519 REALITY keypairs, hex short IDs, random secrets
- `internal/config/` — `.env` parser/serializer, defaults, and strict validation
- `internal/render/` — Pure renderers for `sing-box.json`, `clash-profile.yaml`, `docker-compose.yml`, `sysctl-tuning.conf`, and `port-hopping.sh`

## Engineering Rules

- Keep external Go module dependencies at zero unless strongly justified.
- Maintain `sing-box` 1.13+ schema compatibility (use route rule actions `sniff` / `reject`, never legacy `block` or `dns` outbounds).
- Never commit `.env`, `generated/`, real domains, real IPs, certificates, or credentials.
- Run `make check` (`gofmt`, `go vet`, `go test -race`) and `make build-linux` before committing.
