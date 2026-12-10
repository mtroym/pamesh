# Hub 接入方式与网络拓扑指南 / Hub Access & Topology Guide

[中文](#中文) | [English](#english)

---

## 中文

### 1. 五种接入方式总览

`pamesh` 客户端（成员与 CLI）严格遵守凭证保护约束：访问令牌仅允许走 **`wss://`** 或**字面量回环 IP（`127.0.0.0/8`、`[::1]`）的明文 `ws://`**，其余任何明文 `ws://` 一律拒绝建立带凭证连接。

| 场景 | Hub 侧配置（`[hub_role]` / `hub-worker`） | 成员侧配置（`[[hub]]` / `--hub`） | 证书钉与 STUN |
|---|---|---|---|
| **1. 公网域名 + CA/ACME TLS** | `listen = "127.0.0.1:18800"`<br>`direct_listen = "[::]:8443"`<br>`acme_host = "hub.example.com"`（或配 CA `tls_cert_file` / `tls_key_file`） | `url = "wss://hub.example.com:8443/hub"`（可选 `connect_ip = "203.0.113.10"` 固定边缘 IP） | 不配 `pins`（走内置 WebPKI 根证书，来自 `webpki-roots`）；可选开 `--stun-listen` |
| **2. 无域名公网 IP + 自签证书钉** | 用 `pamesh cert gen` 生成含 `--san <公网IP>` 的证书<br>`direct_listen = "[::]:8443"`<br>`tls_cert_file` / `tls_key_file` | `url = "wss://203.0.113.10:8443/hub"`<br>`pins = ["<64位 hex SPKI SHA-256>"]` | 必须配 `pins`；不配 `pins` 时拒绝自签证书 |
| **3. 本机同机回环** | 仅需回环 `listen = "127.0.0.1:18800"` | `url = "ws://127.0.0.1:18800/hub"` | 不需要 `pins`；名册 `HubRecord.addrs` 自动记 `wss://home.invalid/hub` 占位 |
| **4. 用户手动 `ssh -N -L` 隧道** | Hub 仅开回环（或同时开 `--direct-listen`）；成员侧自己维护 SSH 转发进程 | 先在成员机运行 `ssh -N -L 18800:127.0.0.1:18800 user@203.0.113.10`，配置 `url = "ws://127.0.0.1:18800/hub"` + `disable_stun = true` | 建议设 `disable_stun = true`；若多节点直连还要控流量，可在 `[link]` 写 `stun = ["none"]` |
| **5. Overlay 内网 + 自签证书钉** | `direct_listen = "<overlay IP>:8443"` + `pamesh cert gen --san <overlay IP>` | `url = "wss://<overlay IP>:8443/hub"`<br>`pins = ["<64位 hex SPKI SHA-256>"]` | 推荐设 `disable_stun = true`（若成员均在 overlay 内可加 `[link].stun` 指定内网 STUN 或 `"none"`） |

---

### 2. 无域名自签证书与证书钉（SPKI Pin）生成

在仅有公网 IP、私网 IP 或 overlay 地址（无域名、无法跑 Let's Encrypt HTTP-01）的主机上，直接用 `pamesh cert` 生成证书并提取 64 位小写 hex `SubjectPublicKeyInfo` SHA-256 指纹：

```bash
pamesh cert gen \
  --out-cert ~/.local/share/pamesh/tls/hub.crt.pem \
  --out-key  ~/.local/share/pamesh/tls/hub.key.pem \
  --san 203.0.113.10 --san 2001:db8::10 --days 365
```

若已有证书，随时提取证书钉：

```bash
pamesh cert pin --cert ~/.local/share/pamesh/tls/hub.crt.pem
```

支持在 `[[hub]].pins` 与 `pamesh init --spki-pin`（或简写 `--pin`）中同时填写多个证书钉（例如轮换证书期间填入新旧两个指纹）。客户端验钉时采用常数时间比对叶证书的 SPKI SHA-256，不再校验域名。

---

### 3. SSH 隧道（`ssh -N -L`）与 `.invalid` 占位域名

v0.0.1 由用户在需要经过 SSH 转发的设备上手动启动 SSH 端口转发，守护进程不代管 SSH 子进程：

```bash
ssh -N -o ExitOnForwardFailure=yes -L 18800:127.0.0.1:18800 user@hub-host.example.com
```

- **多用户主机注意事项**：在同一台多租户机器上把 `127.0.0.1:18800` 端口暴露给本地回环时，同机其他本地用户也能连到该回环明文口（尽管需要令牌）。在多用户环境更建议把 SSH 本地端口转发到 Hub 的 **`--direct-listen` TLS 口**（如 `-L 18443:127.0.0.1:8443`）并在成员侧配置 `wss://127.0.0.1:18443/hub` 加 **SPKI 证书钉**，同时避免本地多用户间窃听或伪造回环服务。
- **PAR2 名册占位域名**：名册格式要求 `HubRecord.addrs` 全部为 `wss://`。当创世或 `pamesh hubs` 仅传入 `ws://127.0.0.1:...` 时，`pamesh` 会自动将名册内宣言 URL 规范化为 RFC 2606 保留域 **`wss://<hub_id>.invalid/hub`**，并把真实回环 `ws://` 地址保留在本机 `cli-meta.json` 与 TOML 配置 `[[hub.route]]` 中。其它设备加入时通过 `--hub ws://127.0.0.1:<本地隧道端口>/hub` 显式接入即可。

---

### 4. 本机反向代理与 Cloudflare Tunnel

若主机上已有 Nginx / Caddy 等反向代理或 `cloudflared`（Cloudflare Tunnel）：

1. Hub 仅开启回环明文监听 `[hub_role].listen = "127.0.0.1:18800"`（不要暴露到公网）。
2. 将反向代理或 Cloudflare Tunnel 的后端指向 `http://127.0.0.1:18800`，确保对外透传 WebSocket Upgrade 头部及 `X-Forwarded-Proto: https`（或 `Cf-Ray`）。
3. 成员侧配置域名 `wss://hub.example.com/hub`，按「场景 1：域名 + TLS」接入即可。
4. 若通过反代向外部浏览器提供页面接入，需在 `[hub_role].origins` 中显式列出允许的页面来源（如 `origins = ["https://app.example.com"]`）；留空时默认仅放行无 `Origin` 头和同源请求。

---

## English

### 1. Five Hub Access Topologies

`pamesh` clients enforce strict credential transport rules: tokens are only sent over **`wss://`** or **literal loopback IP (`127.0.0.0/8`, `[::1]`) plaintext `ws://`**. All other `ws://` URLs are rejected.

| Mode | Hub Side (`[hub_role]` / `hub-worker`) | Member Side (`[[hub]]` / `--hub`) | TLS Pins & STUN |
|---|---|---|---|
| **1. Public domain + CA/ACME TLS** | `listen = "127.0.0.1:18800"`<br>`direct_listen = "[::]:8443"`<br>`acme_host = "hub.example.com"` (or CA `tls_cert_file` / `tls_key_file`) | `url = "wss://hub.example.com:8443/hub"` (optional `connect_ip = "203.0.113.10"`) | No `pins` needed (uses webpki roots); optionally enable `--stun-listen` |
| **2. Domainless IP + self-signed pin** | Generate cert with `pamesh cert gen --san <IP>`<br>`direct_listen = "[::]:8443"`<br>`tls_cert_file` / `tls_key_file` | `url = "wss://203.0.113.10:8443/hub"`<br>`pins = ["<64-hex SPKI SHA-256>"]` | `pins` required; self-signed certs are rejected without a matching pin |
| **3. Local loopback** | `listen = "127.0.0.1:18800"` | `url = "ws://127.0.0.1:18800/hub"` | No `pins`; roster `HubRecord.addrs` records `wss://home.invalid/hub` |
| **4. Manual `ssh -N -L` tunnel** | Hub on loopback (or `--direct-listen`); user runs SSH forwarding manually | Run `ssh -N -L 18800:127.0.0.1:18800 user@203.0.113.10`, then `url = "ws://127.0.0.1:18800/hub"` + `disable_stun = true` | Set `disable_stun = true` (and `[link].stun = ["none"]` if avoiding public STUN) |
| **5. Overlay network + SPKI pin** | `direct_listen = "<overlay IP>:8443"` + `pamesh cert gen --san <overlay IP>` | `url = "wss://<overlay IP>:8443/hub"`<br>`pins = ["<64-hex SPKI SHA-256>"]` | Set `disable_stun = true` so roster STUN is skipped |

---

### 2. Self-Signed Certificates & SPKI Pins

On hosts without a domain name (public IP only, LAN, or overlay), generate a self-signed certificate and extract its 64-character hex `SubjectPublicKeyInfo` SHA-256 fingerprint:

```bash
pamesh cert gen \
  --out-cert ~/.local/share/pamesh/tls/hub.crt.pem \
  --out-key  ~/.local/share/pamesh/tls/hub.key.pem \
  --san 203.0.113.10 --san 2001:db8::10 --days 365
```

To inspect the pin of an existing certificate:

```bash
pamesh cert pin --cert ~/.local/share/pamesh/tls/hub.crt.pem
```

Multiple pins can be listed in `[[hub]].pins` (or `--spki-pin`, useful during certificate rotation). When pins are present, `pa-client` performs constant-time SPKI SHA-256 matching on the leaf certificate without checking DNS/SAN hostnames.

---

### 3. Manual SSH Tunnels (`ssh -N -L`) & `.invalid` Roster Placeholders

In v0.0.1, `pamesh daemon` does not spawn or manage SSH processes. Start your tunnel manually when needed:

```bash
ssh -N -o ExitOnForwardFailure=yes -L 18800:127.0.0.1:18800 user@hub-host.example.com
```

- **Multi-user hosts**: Forwarding a plaintext `ws://` socket on `127.0.0.1` allows other local users on a shared machine to connect to that loopback port. On multi-user hosts, forward instead to the Hub's TLS **`--direct-listen`** port (e.g. `-L 18443:127.0.0.1:8443`) and configure `wss://127.0.0.1:18443/hub` with **`pins`**.
- **`.invalid` placeholder URLs**: PAR2 roster entries (`HubRecord.addrs`) require `wss://` URLs. When a Hub is initialized solely on loopback `ws://`, `pamesh` records the RFC 2606 placeholder `wss://<hub_id>.invalid/hub` in the signed roster while keeping the real loopback URL in local `cli-meta.json` and `config.toml`. New devices joining over an SSH tunnel pass `--hub ws://127.0.0.1:<local_port>/hub` explicitly.

---

### 4. Reverse Proxies & Cloudflare Tunnel

When running behind Nginx/Caddy or `cloudflared`:

1. Keep `[hub_role].listen = "127.0.0.1:18800"` bound strictly to loopback.
2. Proxy WebSocket upgrades to `http://127.0.0.1:18800` and preserve `X-Forwarded-Proto: https` (or `Cf-Ray` for Cloudflare).
3. Connect members via `wss://hub.example.com/hub` (Topology 1 above).
4. Set `[hub_role].origins` only when serving cross-origin browser clients; empty `origins` permits same-origin and non-browser requests only.
