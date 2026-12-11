<div align="center">

# nat4punch

**面向对称型 NAT (NAT4) 的激进 P2P 穿透 & 全链路端到端加密多人虚拟局域网 (Mesh VPN)**

[![Release](https://img.shields.io/github/v/release/QwQPoP1234567/nat4punch?include_prereleases&style=flat-square&color=0d6efd)](https://github.com/QwQPoP1234567/nat4punch/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/QwQPoP1234567/nat4punch/release.yml?style=flat-square&label=CI%20Build)](https://github.com/QwQPoP1234567/nat4punch/actions)
[![Rust](https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Encryption](https://img.shields.io/badge/E2EE-ChaCha20--Poly1305-15803d?style=flat-square)](src/crypto.rs)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Synology%20%7C%20Android-6366f1?style=flat-square)](#多平台安装与使用)

*零公网服务器 · Cloudflare Workers 免费信令 · 开箱即用虚拟网卡 · 内置可视化 Web 控制台*

</div>

---

## 核心特性

| 特性 | 说明 |
| :--- | :--- |
| **激进 NAT4 穿透引擎** | 6 层渐进式穿透：同局域网直连 → IPv6 直连 → UPnP/NAT-PMP → 顺序 NAT4 端口预测矩阵 → 运营商 CGNAT 端口块 (PBA) 三圈扩扫 → 全域 `1024..65535` 28,000 端口超级生日攻击 |
| **端到端加密 (E2EE)** | 所有虚拟网卡 IP 流量与端口转发均使用 **ChaCha20-Poly1305 AEAD (`N4E1`)** 加密，密钥由 `房间号 + 密码` 本地派生，路径上任何路由器、运营商或信令节点均无法解密 |
| **默认纯直连 (零中继)** | 全模式默认关闭中继，确保点对点低延迟与满带宽直连（仅在显式勾选时启用 Worker 加密中继兜底） |
| **多人 Mesh 虚拟局域网** | 单房间支持最多 64 台设备自动分配 `10.66.0.1 ~ 10.66.0.254` 虚拟 IP，5 秒实时 Ping RTT / 丢包率监控，5 秒严格心跳 + 15 秒僵尸节点自动清理 |
| **双向端口转发 + 房间共享** | 支持 **本地局域网设备 ↔ 虚拟局域网** 双向 TCP/UDP 转发；房间内所有成员的转发服务实时同步到面板，支持 **一键点击链接访问** 与 **一键复制 IP:端口** |
| **全平台一体化体验** | 参考 Tailscale 各平台形态：Windows 双击一体化启动、Linux `up` / systemd 服务、群晖 DSM 7 原生 `.spk` 套件、Android 原生 `VpnService` APK |

---

## 工作原理架构

```mermaid
flowchart LR
    subgraph PeerA["节点 A (Windows / Linux / 群晖 / Android)"]
        TUNA["虚拟网卡 10.66.0.1/24"] --> E2EEA["ChaCha20-Poly1305 E2EE"]
        E2EEA --> PUNCHA["激进 NAT4 打洞引擎"]
    end

    subgraph CF["Cloudflare Workers (Durable Object)"]
        SIG["房间+密码 SHA-256 隔离信令\n5s 心跳 / 15s 僵尸清理 / 转发列表广播"]
    end

    subgraph PeerB["节点 B (NAT4 / CGNAT / 移动 4G/5G)"]
        PUNCHB["激进 NAT4 打洞引擎"] --> E2EEB["ChaCha20-Poly1305 E2EE"]
        E2EEB --> TUNB["虚拟网卡 10.66.0.2/24"]
    end

    PUNCHA <-->|"WSS 交换 NAT 画像 & 端口转发"| SIG
    SIG <-->|"WSS 交换 NAT 画像 & 端口转发"| PUNCHB
    PUNCHA <==>|"P2P 直连 UDP (N4E1 全程加密)"| PUNCHB
```

---

## 多平台安装与使用

前往 **[GitHub Releases](https://github.com/QwQPoP1234567/nat4punch/releases)** 下载对应平台的安装包：

### 1. Windows (x86_64) — 开箱即用一体化
1. 下载 `nat4punch-windows-x86_64.zip` 并解压（内嵌官方 WireGuard `wintun.dll`，单文件零依赖）。
2. 右键 `nat4punch.exe` → **以管理员身份运行**。
3. 程序自动拉起本地后台服务并打开可视化控制台 `http://127.0.0.1:17080`。
4. 填入 **房间号** 与 **房间密码**，点击 **启动虚拟局域网 (Mesh VPN)** 即可自动组网，配置与端口转发规则会自动持久化到 `nat4punch_config.json`。

### 2. Linux (x86_64 / ARM64) — CLI & systemd 守护
```bash
# 下载并解压对应架构压缩包
tar -xzf nat4punch-linux-x86_64.tar.gz

# 方式 A：一键安装为 systemd 后台服务（开机自启 + 监听 0.0.0.0:17080 控制台）
sudo ./install.sh

# 方式 B：类似 Tailscale CLI 一键命令行加入虚拟局域网
sudo nat4punch up --room mynet --password your_secret
```

### 3. 群晖 Synology DSM 7 (x86_64 / ARMv8) — 原生 SPK 套件
1. 下载对应架构的 `nat4punch-synology-x86_64.spk`（Intel/AMD 机型）或 `nat4punch-synology-armv8.spk`（ARM64 机型）。
2. 打开群晖 **套件中心** → **手动安装** → 上传 `.spk` 文件并完成安装（符合 DSM 7 `package` 权限规范）。
3. **开启虚拟网卡 TUN 权限（与 Tailscale 群晖官方步骤一致）**：
   - 打开 **控制面板** → **任务计划** → **新增** → **触发的任务** → **用户定义的脚本**
   - 用户选择 `root`，事件选择 `开机`，脚本填入：
     ```sh
     /var/packages/nat4punch/target/bin/configure-host
     ```
   - 保存后右键该任务点击 **运行** 一次即可生效。
4. 在 DSM 桌面直接点击 **nat4punch 控制台** 图标（或浏览器访问 `http://<群晖IP>:17080`），配置房间与端口转发即可！

### 4. Android (ARM64 / ARMv7) — 原生 VpnService 免 Root
1. 下载 `nat4punch-android.apk` 并安装到手机。
2. 打开 App，点击顶部 **授权并启动 VPN 服务** 并允许系统 VPN 权限。
3. 在内置的一体化控制台中填入与电脑/群晖相同的 **房间号 + 密码**，点击 **启动虚拟局域网**，即可在 4G/5G 移动网络下直接打洞互联！

---

## NAT4 激进打洞策略矩阵

| 阶段 | 策略名称 | 适用场景 | 核心机制 |
| :--- | :--- | :--- | :--- |
| **Stage 1** | 同局域网直连 | 同一内网 | 400ms 优先探测局域网直连地址 |
| **Stage 2** | IPv6 直连 | 双端均有公网 IPv6 | 直接穿透公网 IPv6 端口，绕过 IPv4 CGNAT |
| **Stage 3** | UPnP / NAT-PMP | 路由器开启映射 | 并行 SSDP + NAT-PMP 自动开洞，将 NAT4 降维为 NAT1 |
| **Stage 3.5** | 源端口保持确定性直连 | 支持 Port Preservation 的 NAT4 | 基于会话 ID 确定性绑定 48 个相同高端口双向直连，双端对称 NAT 亦可 1 秒内命中 |
| **Stage 4** | 锥形 / 双 NAT4 端口预测矩阵 | Cone 或顺序递增/递减 NAT4 | 8 路 STUN 采样识别步长 + 低 TTL(4) 预打洞保护 + 并发预测矩阵 |
| **Stage 5** | NAT4 端口块 (PBA) 定向扫射 | 运营商 CGNAT 端口块 (≤8192) | 三圈渐进扩扫 (`±512` → `±2048` → `±4096`)，未命中无缝转入全端口扫射 |
| **Stage 6** | 超级生日攻击 (全端口 52,000 扫射) | 移动/联通全随机对称 NAT4 | 24s 稳态多套接字池 + 52,000 全范围唯一端口连续扫射 + 失败自动退避重试 |
| **Stage 6** | NAT4 超级生日攻击扫射 | 全范围随机 NAT4 (移动 4G/5G) | 全域 `1024..65535` 无偏置洗牌，Cone 端 12 秒不重复扫射 28,000 端口 + 稳态 Socket 池 |

---

## 自建 Cloudflare Workers 信令服务（免费）

本项目信令服务完全运行在 Cloudflare Workers 免费额度上（使用 Durable Object SQLite 存储，零服务器成本）：

```bash
cd worker
npm install
npx wrangler deploy
```

部署完成后，在客户端 Web 控制台将「信令 WebSocket 地址」改为 `wss://<你的Worker域名>/ws` 即可使用独立私有信令。

---

## 从源码编译与测试

```bash
# 运行全部 6 项集成测试（NAT4 分类、ChaCha20-Poly1305 E2EE、双端端口预测、双端 PBA 扫射、TCP-over-UDP 隧道）
cargo test

# 编译 Release 版本
cargo build --release
```

---

## License

MIT License
