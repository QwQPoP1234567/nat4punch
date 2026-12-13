<div align="center">

# nat4punch

**面向对称型 NAT (NAT4 / CGNAT) 的 28 维激进穿透引擎 & 全链路 E2EE 多人 Mesh 虚拟局域网**

[![Release](https://img.shields.io/github/v/release/QwQPoP1234567/nat4punch?include_prereleases&style=flat-square&color=0d6efd)](https://github.com/QwQPoP1234567/nat4punch/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/QwQPoP1234567/nat4punch/release.yml?style=flat-square&label=CI%20Build)](https://github.com/QwQPoP1234567/nat4punch/actions)
[![Rust](https://img.shields.io/badge/Rust-2021-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Encryption](https://img.shields.io/badge/E2EE-ChaCha20--Poly1305-15803d?style=flat-square)](src/crypto.rs)
[![Methods](https://img.shields.io/badge/NAT4%20Traversal-28%20Methods-7c3aed?style=flat-square)](#28-种穿透方法尝试顺序表)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20Synology%20%7C%20Android-6366f1?style=flat-square)](#多平台安装与使用)

*零公网服务器 · Cloudflare Workers 免费信令 · 开箱即用虚拟网卡 · N4X 自创变形协议 · 内置桌面/手机自适应 Web 控制台*

</div>

---

## 核心特性

| 特性 | 说明 |
| :--- | :--- |
| **28 种渐进式 NAT4 穿透引擎** | 融合学术论文、IETF RFC 与自创 **N4X 协议变形伪装**：涵盖多网卡内网直连、防路由风暴保护、多 IPv6 并发、UPnP/NAT-PMP/多跳 PCP (RFC 6887)、端口速度联合预测、PBA $2^n$ 对齐三环扩扫、反 LRU 稳态池、超级生日攻击、QUIC 路径验证、**N4X QUIC/DNS 伪装**、**全平台 ICE-TCP 8 端口矩阵**，以及 Linux/群晖 **Raw Fake-TCP / ESP(50) / GRE(47) / ICMP(1) / UDP-Lite(136)** |
| **信令自动能力协商** | 各端自动上报运行平台与底层权限；只要任意一端为 **Android / Windows**（不支持 Raw Socket），信令自动协商跳过 Raw 通道，绝不浪费打洞时间 |
| **5 跳 P2P 成员接力转发** | 基于 Dijkstra 综合 **RTT + 丢包率 + 带宽负载** 自动选路（最多 5 跳）；若目标节点已被转发覆盖（含同局域网转发）则自动暂停重复打洞保护路由表；支持单节点开关或全房间下发「禁止从我这里 P2P 转发」；对转发节点支持随时点击 **「手动打洞」** |
| **端到端加密 (E2EE) & 零中继默认** | 所有虚拟网卡 IP 流量与端口转发均采用 **ChaCha20-Poly1305 AEAD (`N4E1`)** 全程加密，密钥由 `房间号 + 密码` 本地派生；默认关闭 Worker 中继，确保低延迟满带宽纯直连 |
| **实时可视化控制台 (PC + 手机专属 UI)** | 内置 **实时拓扑图**（默认折叠，直连实线 + 转发路径紫色虚线经由中转节点）、**按需上下行测速**、**房间内自由/远程设备改名**、**5 秒 Ping RTT/丢包率**、**房间共享端口转发一键访问与复制**、**内置更新提示与一键更新**；手机端采用底部 4 分区切换栏（监控 / 连接 / 转发 / 日志） |
| **固定设备 ID/IP & 严格下线清理** | 每台设备绑定持久固定 Device ID 与虚拟 IP，上线不再乱窜；Cloudflare Worker DO 6 秒定时巡检 + 12 秒静默剔除，全房间 5 秒同步在线列表 |
| **全平台一体化体验** | 参考 Tailscale 各平台形态：Windows 双击一体化启动、Linux `up` / systemd 服务、群晖 DSM 7 原生 `.spk` 套件、Android 原生 `VpnService` 免 Root APK；单文件 5 MiB 循环覆盖日志 (`nat4punch.log`) |

---

## 工作原理架构

```mermaid
flowchart LR
    subgraph PeerA["节点 A (Windows / Linux / 群晖 / Android)"]
        TUNA["虚拟网卡 10.66.0.1/24"] --> E2EEA["ChaCha20-Poly1305 E2EE"]
        E2EEA --> PUNCHA["28 维 NAT4 穿透 & N4X 引擎"]
    end

    subgraph CF["Cloudflare Workers (Durable Object)"]
        SIG["房间+密码隔离信令\n能力协商 / 优先级排队 / 6s 巡检清理\n设备改名 / 转发列表 & 房间配置同步"]
    end

    subgraph PeerB["节点 B (NAT4 / CGNAT / 移动 4G/5G)"]
        PUNCHB["28 维 NAT4 穿透 & N4X 引擎"] --> E2EEB["ChaCha20-Poly1305 E2EE"]
        E2EEB --> TUNB["虚拟网卡 10.66.0.2/24"]
    end

    PUNCHA <-->|"WSS 加速域名 + 自动回退源域名"| SIG
    SIG <-->|"WSS 交换 NAT 画像与平台能力"| PUNCHB
    PUNCHA <==>|"P2P 直连 (UDP / N4X / ICE-TCP / Raw) 或最多 5 跳 P2P 接力"| PUNCHB
```

---

## 28 种穿透方法尝试顺序表

### 一、起跑前准备（探测、协商、跳过判定）

| 顺序 | 阶段 / 机制 | 说明 |
| :-: | :--- | :--- |
| **前置 1** | **Mesh 转发覆盖检查** | 若目标节点已在 5 跳 P2P 转发范围内（含同局域网转发），自动暂停打洞保护路由表（支持手动点击「手动打洞」强制尝试） |
| **前置 2** | **并行探测与端口映射** | 并发执行：多网卡内网 IPv4 枚举（过滤 Fake-IP/TUN） + 12 次 IPv4 STUN（含**时间-端口速度 $V$ 测量**与 **PBA $2^n$ 块对齐**） + 多全局 IPv6 枚举 + **UPnP IGD / NAT-PMP / 多跳 PCP v2 (RFC 6887)** + **TCP STUN 公网映射探测** |
| **前置 3** | **起跑前 3 次刷新 + 跨轮次累积画像** | 消除冷启动偏移，多轮累积收敛步长与端口块边界 |
| **前置 4** | **信令优先级排队 + DCUtR RTT 同步** | 按网络易通优先级（双 IPv6 > Cone > 顺序 > PBA > 双随机）依次打洞；快端延迟 `RTT/2` 对齐起跑时刻 |
| **前置 5** | **信令能力协商 + 时间轴对齐** | 双方交换平台权限（`Android/Windows` 自动跳过 Raw 通道）与打洞档位，自动按 `max(本端, 对端)` 统一锁定 Stage 6 窗口时长与波数，防止双方阶段错位 |

### 二、正式打洞尝试顺序（按代码严格执行顺序）

| 顺序 | Stage | 策略标识 | 耗时 | 触发条件 & 核心机制 |
| :-: | :--- | :--- | :-: | :--- |
| **1** | **Stage 0** | `LAN-Direct` | `1.5s` | 同公网 IPv4 或同内网子网最先执行，单 Socket 零公网损耗直连 |
| **2** | **同公网熔断保护** | `LAN/Hairpin-Gentle-Direct` + `IPv6-Direct` | `1.8s` | **仅同公网 IPv4 触发**：单 Socket 温和回环/IPv6 探测，**硬拦截后续多端口风暴保护家用路由器** |
| **3** | **FastRace A** | `LAN/UPnP-Direct` / `UPnP/PCP-Direct` | `1.8s` | *(A/B/C 并行)* 内网地址 + UPnP / NAT-PMP / 多跳 PCP（含真实默认网关与 `100.64.0.1` 上游 CGNAT） |
| **4** | **FastRace B** | `IPv6-Direct` *(多 IPv6 并发)* | `1.8s` | *(A/B/C 并行)* 主 IPv6 + 全部全局隐私临时/EUI-64 IPv6 地址并发穿透 |
| **5** | **FastRace C** | `PortPreservation-Strike` | `1.8s` | *(A/B/C 并行)* RFC 4787 源端口保持 + 知名端口（443/53/123 等）96 端口突袭 |
| **6** | **Stage 4** | `Cone/Predict-Direct` / `Dual-NAT4-PortPrediction-Matrix` | `4s` | Cone 或顺序 NAT4：结合**步长 + 端口速度 $V$** + 低 TTL(`4`) 预打洞矩阵锁定 |
| **7** | **Stage 5** | `Cone-vs-NAT4-PBA-ExpandingSweep` / `NAT4-PBA-BlockStrike` | `~9s` | 运营商 CGNAT 端口块 (PBA)：`±32 → ±128 → ±512` 三环渐进扩扫 |
| **8** | **Stage 6A** | `NAT4-PBA-vs-Cone-Punch` / `NAT4-SuperBirthday-MultiSocket` | `16/20/24s` | 本端随机/PBA vs 对端 Cone/顺序：双端时长统一对齐，先 384 反 LRU 稳态池再扩容 |
| **9** | **Stage 6B** | `NAT4-SuperBirthday-PortSpray` | `16/20/24s` | 本端 Cone/顺序 vs 对端随机/PBA：与 Stage 6A 严格同秒结束，无重复扫射 28k~64.5k 端口 |
| **10** | **Stage 6C** | `Dual-Random-NAT4-AggressiveMatrix` | `2/4/5波×5s` | 双全随机 NAT4：双端波数统一对齐，多波次 `sockets × fanout` 生日悖论矩阵碰撞 |

### 三、UDP 未命中时的进阶协议「4.5s 全并发竞速」（Stage 6D ~ 6I）

> 所有协商通过的进阶通道在同一个 **4.5 秒共享窗口**内**同时并发开火**（消除双端时差错位，谁先握手成功立刻胜出并取消其余任务）：

| 通道 | Stage | 策略标识 | 窗口 | 适用平台 & 作用 |
| :-: | :--- | :--- | :-: | :--- |
| **11** | **Stage 6D-0** | `QUIC-PathChallenge-Direct` | `4.5s 并发` | 全平台：对历史样本 + 邻近偏移端口并发验证，捕捉 CGNAT 端口漂移 |
| **12** | **Stage 6D-1** | `N4X-QUIC-Mimic-Direct` | `4.5s 并发` | **全平台（N4X 自创协议）**：独立 Socket 套合法 QUIC v1 Short Header 绕过 DPI 限速 |
| **13** | **Stage 6D-2** | `N4X-DNS-Mimic-Direct` | `4.5s 并发` | **全平台（N4X 自创协议）**：独立 Socket 套合法 DNS Query Header 绕过严格 UDP 拦截 |
| **14** | **Stage 6D** | `TCP-P2P-Direct` | `4.5s 并发` | **全平台（ICE-TCP 8 端口矩阵）**：RFC 5382/6544 真 TCP 同时打开承载加密流量，免疫 UDP NAT4 与限速 |
| **15** | **Stage 6E** | `Fake-TCP-Raw` | `4.5s 并发` | **仅 Linux / 群晖** *(Android/Win 自动跳过)*：Raw Socket 伪 TCP 状态机 + 自动 `iptables` 拦 RST |
| **16** | **Stage 6F** | `ESP-Proto50-Direct` | `4.5s 并发` | **仅 Linux / 群晖** *(Android/Win 自动跳过)*：IPsec ESP (50) 走网关 VPN Pass-through 白名单 |
| **17** | **Stage 6G** | `GRE-Proto47-Direct` | `4.5s 并发` | **仅 Linux / 群晖** *(Android/Win 自动跳过)*：GRE (47) 带 Key 无端口隧道透传 |
| **18** | **Stage 6H** | `ICMP-Echo-Tunnel` | `4.5s 并发` | **仅 Linux / 群晖** *(Android/Win 自动跳过)*：ICMP (1) Echo 隧道穿透严格防火墙 |
| **19** | **Stage 6I** | `UDPLite-Proto136-Direct` | `4.5s 并发` | **仅 Linux / 群晖** *(Android/Win 自动跳过)*：UDP-Lite (136) 绕开只盯 Protocol 17 的老旧 DPI |

> **运行期保护**：支持 WireGuard 风格验签端口漂移无感跟随 + 打洞期间已连通链路 2 秒高频保活护航。

---

## 多平台安装与使用

前往 **[GitHub Releases](https://github.com/QwQPoP1234567/nat4punch/releases)** 下载对应平台的最新版安装包（文件名含版本号）：

### 1. Windows (x86_64) — 开箱即用一体化
1. 下载 `nat4punch-v*-windows-x86_64.zip` 并解压（内嵌官方 WireGuard `wintun.dll`，单文件零依赖）。
2. 右键 `nat4punch.exe` → **以管理员身份运行**。
3. 自动拉起后台服务并打开本地控制台 `http://127.0.0.1:17080`。
4. 填入 **房间号** 与 **房间密码**，点击 **启动虚拟局域网 (Mesh VPN)** 即可组网（打洞档位支持运行时立刻生效）。

### 2. Linux (x86_64 / ARM64) — CLI & systemd 守护
```bash
# 下载并解压对应架构压缩包
tar -xzf nat4punch-v*-linux-x86_64.tar.gz

# 方式 A：一键安装为 systemd 后台服务（开机自启 + 监听 0.0.0.0:17080 控制台）
sudo ./install.sh

# 方式 B：类似 Tailscale CLI 一键命令行加入虚拟局域网
sudo nat4punch up --room mynet --password your_secret
```

### 3. 群晖 Synology DSM 7 (x86_64 / ARMv8) — 原生 SPK 套件
1. 下载对应架构的 `nat4punch-v*-synology-x86_64.spk`（Intel/AMD）或 `nat4punch-v*-synology-armv8.spk`（ARM64）。
2. 打开群晖 **套件中心** → **手动安装** → 上传 `.spk` 文件完成安装。
3. **开启虚拟网卡 TUN 权限（与 Tailscale 群晖官方步骤一致）**：
   - 打开 **控制面板** → **任务计划** → **新增** → **触发的任务** → **用户定义的脚本**
   - 用户选择 `root`，事件选择 `开机`，脚本填入：
     ```sh
     /var/packages/nat4punch/target/bin/configure-host
     ```
   - 保存后右键该任务点击 **运行** 一次即可生效。
4. 在 DSM 桌面直接点击 **nat4punch 控制台**（或浏览器访问 `http://<群晖IP>:17080`）。

### 4. Android (ARM64 / ARMv7) — 原生 VpnService 免 Root
1. 下载 `nat4punch-v*-android.apk` 并安装到手机。
2. 打开 App，授权并启动系统 VPN 服务。
3. 使用底部分区导航栏（**监控 / 连接 / 转发 / 日志**）配置房间号与密码即可在 4G/5G 移动网络下直接打洞互联。

---

## 自建 Cloudflare Workers 信令服务（免费）

本项目信令服务完全运行在 Cloudflare Workers 免费额度上（使用 Durable Object 存储，零服务器成本）：

```bash
cd worker
npm install
npx wrangler deploy
```

部署完成后，在客户端 Web 控制台将「信令 WebSocket 地址」改为 `wss://<你的Worker域名>/ws` 即可使用独立私有信令。默认加速域名连接失败时会自动回退直连源域名。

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
