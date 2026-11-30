# singbox-deploy

[English](README_EN.md) | 简体中文

基于 Go 标准库（零外部依赖）的 `sing-box` 双协议部署与配置生成工具，面向**高丢包跨网链路**与**已有 Web 服务共存**的 Linux 服务器，一站式生成服务端配置、内核调优、UDP 端口跳跃脚本与 **Clash Verge（Mihomo）** 客户端 Profile。

## 为什么选择双协议架构

单一 TCP 协议在晚高峰跨网高丢包时容易因拥塞退避掉速；单一 UDP 协议在部分运营商强 QoS 限速时可能断流。`singbox-deploy` 用单个 `sing-box` 容器同时提供：

1. **主力抗丢包通道：`Hysteria2`（UDP / QUIC）**
   - 默认监听 `443/udp`（与宿主机现有 `nginx` / `Caddy` 的 `443/tcp` 互不冲突）
   - 支持 **UDP 端口跳跃**（默认 `20000-40000/udp -> 443/udp`，通过宿主机 `nftables` / `iptables` REDIRECT 实现，避免 Docker 映射大段端口的内存开销）
   - 可选 **Salamander 混淆**（`--obfs`），按客户端真实带宽区分 `HY2_CLIENT_UP_MBPS` / `HY2_CLIENT_DOWN_MBPS`
2. **保底防 QoS 通道：`VLESS + REALITY (xtls-rprx-vision)`（TCP）**
   - 默认监听 `8443/tcp`，无需单独申请域名证书，不抢占宿主机 `80/443`
   - 内置标准库 `crypto/ecdh` 生成 RFC 7748 X25519 密钥对与 `short_id`
3. **客户端自动容灾（Clash Verge / Mihomo）**
   - 自动生成 `Auto-Fallback`（优先 `Hysteria2`，UDP 受限时自动切 `VLESS-REALITY`）与 `Auto-Fastest` 策略组

## 核心特性

- **零外部 Go 依赖**：仅用 Go 标准库，可直接静态交叉编译为 Linux `amd64`/`arm64` 单二进制，VPS 上无需安装 Go 或 Node 运行时。
- **现代 `sing-box v1.14+` Schema**：默认固定 `ghcr.io/sagernet/sing-box:v1.14.6`，使用 `action: sniff` 与 `ip_is_private -> action: reject`（防止代理被滥用访问宿主机回环/内网服务）。
- **宿主机网络调优**：自动生成 `BBR + fq + 16MB UDP/TCP 缓冲区` 的 `sysctl` 配置，解决 Linux 默认 `rmem_max=212992` 拖慢 QUIC 吞吐的问题。
- **安全边界清晰**：`.env` 与 `generated/` 默认列入 `.gitignore`，敏感产物自动设置 `0600` 权限。

## 快速开始

### 1. 构建二进制

本机或服务器构建（本机交叉编译 Linux 二进制推荐 `make build-linux`）：

```bash
make check
make build        # 本机产物：bin/singbox-deploy
make build-linux  # Linux 产物：dist/singbox-deploy-linux-{amd64,arm64}
```

### 2. 初始化 `.env`

```bash
./bin/singbox-deploy init \
  --domain proxy.example.com \
  --iface eth0 \
  --hy2-port 443 \
  --reality-port 8443 \
  --obfs
```

检查生成的 `.env`（重点核对 `TLS_CERT_DIR`、`TLS_CERT_PATH`、`TLS_KEY_PATH`、`HY2_CLIENT_UP_MBPS`、`HY2_CLIENT_DOWN_MBPS`）。

> 若不需要端口跳跃，将 `.env` 中 `HY2_HOP_START=0` 和 `HY2_HOP_END=0` 即可。

### 3. 渲染配置并校验

```bash
./bin/singbox-deploy render
./bin/singbox-deploy verify
```

将在 `generated/` 下生成 5 个文件：

| 文件 | 用途 |
| :--- | :--- |
| `generated/sing-box.json` | `sing-box` 双协议服务端配置（权限 `0600`） |
| `generated/clash-profile.yaml` | Clash Verge（Mihomo）完整客户端配置（权限 `0600`） |
| `generated/docker-compose.yml` | `network_mode: host` 容器编排（固定 `v1.14.6`） |
| `generated/sysctl-tuning.conf` | Linux `BBR + fq + 16MB` UDP/TCP 缓冲区调优 |
| `generated/port-hopping.sh` | `nftables`（优先）/ `iptables` UDP 端口跳跃脚本 |

### 4. 在 Linux 服务器上部署

前提：云服务器安全组已放行 `443/udp`、`8443/tcp` 以及端口跳跃范围（如 `20000-40000/udp`）。

```bash
# 1) 应用内核网络调优
sudo cp generated/sysctl-tuning.conf /etc/sysctl.d/99-singbox-deploy.conf
sudo sysctl --system

# 2) 应用 UDP 端口跳跃规则（如需开机持久，可配合 systemd oneshot 服务）
sudo ./generated/port-hopping.sh apply
sudo ./generated/port-hopping.sh status

# 3) 启动 sing-box 容器
docker compose -f generated/docker-compose.yml up -d
docker compose -f generated/docker-compose.yml ps
```

### 5. 导入 Clash Verge

将 `generated/clash-profile.yaml` 复制到本机并导入 Clash Verge（Mihomo 内核）。

- 默认代理组 `PROXY` 已包含 `Auto-Fallback`（优先 Hy2，自动切 REALITY）、`Auto-Fastest` 以及两个独立节点。
- 请保持 `skip-cert-verify: false`。

## 常用运维命令

```bash
# 查看容器日志
docker compose -f generated/docker-compose.yml logs --tail=100

# 清理 UDP 端口跳跃规则
sudo ./generated/port-hopping.sh clear

# 停止并移除容器
docker compose -f generated/docker-compose.yml down
```

## 安全边界

- `.env` 与 `generated/` 均被 Git 忽略，严禁强制提交。
- 路由规则默认拒绝访问私有/回环 IP（`ip_is_private -> reject`），不会将宿主机本地监听端口通过代理暴露出去。
- 若需复用 Let's Encrypt 证书（私钥通常为 `600 root:root`），官方 `sing-box` 容器默认以 root 只读挂载即可自动跟随 `certbot` 续期。

## 免责声明

本项目仅用于网络协议学习、传输性能研究与合法授权环境测试，不提供任何商业代理服务，也不保证适用于任何特定用途。使用者须自行遵守所在地法律法规、网络服务条款与云厂商规范；因部署、修改或使用本项目产生的一切风险与法律责任均由使用者自行承担。

## 许可证

[MIT License](LICENSE)
