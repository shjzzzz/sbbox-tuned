# sbbox-tuned

> 基于 **sing-box 1.14 单内核** 的全协议抗封锁与安全加固代理套件。
> 涵盖 **Hysteria2 / NaiveProxy / TUIC v5 / AnyTLS / Nowhere / VLESS-Reality**，配备 SPKI/SHA-256 证书指纹锁定、内核级 BBRv3 流控与全客户端自动订阅。

**语言：** **简体中文** · [English](./README.en.md)

---

## 🌟 最新更新亮点 (v2.8.00 / 2026-11-12)

- **Snell v6 原生协议矩阵集成**：基于 sing-box 1.14 原生支持 Surge Snell v6 协议入站，采用 PSK-derived 强加密与流量整形（`mode: default`），免申请域名与 TLS 证书，开箱即用。
- **全客户端配置联动生成**：同步输出 `snell://` 协议链接、Surge 专属配置块、sing-box 客户端 outbound 与 Mihomo (Clash Meta) 代理节点，纳入全客户端动态订阅。
- **自动化管理与端到端自检**：集成 `sbbox proto snell on|off`、`sbbox port` 端口重分配、`sbbox doctor` 状态监控与 `sbbox selftest` 本机真实回环握手断言。

---

## 🌟 历史更新亮点 (v2.7.79 / 2026-11-07)

- **跨境 PMTU 黑洞与流媒体 Bufferbloat 综合治理**：全链路开启 RFC 4821 PLPMTUD (`net.ipv4.tcp_mtu_probing = 1`)，遇非对称 MTU 或 ICMP 丢弃主动协商 MSS，根除大包死锁；将套接字未发送缓冲区 `net.ipv4.tcp_notsent_lowat` 收敛至 **128KB**，平滑 BBRv3 Pacing 并抑制视频缓冲抖动。
- **AnyTLS 协议指纹加固**：服务端与客户端 TLS 协商移除 `http/1.1` 仅保留 `h2`，杜绝 HTTP/1.1 明文字面量特征暴露。
- **与 xh 调优参数硬对齐**：全套件底层网络参数、BBR 调优与 MSS 保护策略保持完全一致。

---

## 🌟 历史更新亮点 (v2.7.78 / 2026-10-31)

- **模仿 xh 统一重构管理终端与数据驱动菜单**：采用数据驱动分层架构（`menu_loop` / `menu_choose` / `menu_onoff` / `menu_ask`），主菜单划分为 7 大功能模块（节点与协议、链路测速自检、系统网络流控、证书安全、生命周期自愈、高级隧道、卸载）与 6 个快捷直达数字；杜绝手敲参数，彻底消除 EOF / 管道关闭时的死循环刷屏。
- **自适应 VPS 机器配置与流控优化全量对齐**：按 CPU 核心数、物理内存、体系结构、内核页大小（适配 ARM 64KB 页）与出口网卡带宽智能分档（`large` / `medium` / `entry` / `small`），动态自适应 `tcp_mem` / `udp_mem`、BDP 缓冲区、`netdev_budget` 与队列长度；DefaultLimitNOFILE 与 `fs.nr_open` 硬对齐防 205/LIMITS；新增 `sbbox conflict`（内核参数冲突检测）、`sbbox portconflict`（UDP 端口段劫持排查）与 `sbbox ecn`（TCP ECN 拥塞通知）。
- **CLI 帮助体系与命令自省**：新增 `sbbox help [<命令>]` 与 `sbbox <命令> --help`，未知命令友好提示。

---

## 🌟 历史更新亮点 (v2.7.77 / 2026-10-30)

- **跨套件全代理端口互斥锁定**：在 `ip_local_reserved_ports` 中全量纳入并锁定同机运行的 Xray 与 sbbox 端口（16387, 18048, 25742, 29879 等），杜绝系统出站短连接随机占用代理监听引发的冲突。
- **内存行为与脏页刷盘统一**：注入 `vm.dirty_background_ratio = 5` 与 `vm.dirty_ratio = 10`，平滑高并发大流量下的磁盘 I/O。
- **TCP Brutal 协同调优**：确立主干流量统一走原生自适应 BBRv3，Brutal 温备通道规则对齐 500 Mbps 黄金速率，杜绝客户端下行恶性丢包。

---

## 🌟 历史更新亮点 (v2.7.76 / 2026-10-30)

- **网络栈与流控全量对齐加固**：规范化全客户端订阅中 Naiveproxy 双节点（`Naive-H3` 与 `Naive-H2`）的 QUIC 拥塞控制与 128MB 极限接收窗口（`quic_session_receive_window`）；完善 OCI 等云厂商 9000 巨帧 PMTU 黑洞抑制与路由 MTU 自愈。
- **Mihomo 后量子混合握手适配 (`support-x25519mlkem768`)**：在生成的 Mihomo 客户端配置中为 `reality-opts` 补充 `support-x25519mlkem768: true`，适配新版 REALITY 对后量子密钥交换份额的严格校验。

---

## 🌟 历史更新亮点 (v2.7.75 / 2026-10-29)

- **Mihomo 后量子混合握手适配**：基础引入 Mihomo reality-opts 新增 `support-x25519mlkem768` 兼容新版 Xray。

---

## ⚡ 快速一键部署

### 1. 默认推荐部署（当前实机 4 协议 5 节点：`SB-Hysteria2-BBR` / `Naive-H3` + `Naive-H2` / `TUIC` / `VLESS-Reality`）
```bash
bash <(curl -Ls https://raw.githubusercontent.com/shjzzzz/sbbox-tuned/main/sbbox.sh) alns=1 ym=你的域名
```

### 2. 无域名免证书部署（3 节点：`SB-Hysteria2-BBR` / `TUIC` / `VLESS-Reality`，自动自签 + SHA-256 指纹固定）
```bash
bash <(curl -Ls https://raw.githubusercontent.com/shjzzzz/sbbox-tuned/main/sbbox.sh) hyp=1 tup=1 reap=1
```
> 全程免域名、免 ACME 证书、不经过 Cloudflare 与 Cloudflare DNS（默认 Quad9 DoH + Google DoH）；`Naive-H3`/`Naive-H2` 强制要求正规 CA 证书，无域名时自动跳过，后续补域名可执行 `sbbox proto naive on` 开启。如需同时启用 `Snell v6`，追加 `snellp=1`；仅需极简纯 TCP 备用机可只传 `reap=1`。

### 3. 扩展部署（有域名，按需额外开启 AnyTLS 或 Snell v6）
```bash
bash <(curl -Ls https://raw.githubusercontent.com/shjzzzz/sbbox-tuned/main/sbbox.sh) hyp=1 nvp=1 tup=1 reap=1 anyp=1 snellp=1 alns=1 ym=你的域名
```

---

## 📡 协议矩阵与梯队

| 梯队 | 协议方案 | 传输方式 | 伪装与安全特性 | 适用场景 |
| :---: | :--- | :--- | :--- | :--- |
| 🥇 | **Hysteria2** | UDP / QUIC (H3) | Salamander 密码混淆 + 端口跳跃 | 弱网恶劣丢包极速回血、跑满千兆带宽 |
| 🥈 | **NaiveProxy** | H3 (QUIC) & H2 (TCP) | Chromium 原生网络栈内核反探测伪装 | 高危封锁期与敏感业务防指纹识别 |
| 🥉 | **TUIC v5** | UDP / QUIC (H3) | 标准 QUIC 0-RTT + Congestion Control | 跨洋低延迟交互、UDP 流量平滑转发 |
| 💣 | **AnyTLS** | TCP + TLS 1.3 | 消除 TLS-in-TLS 特征 + 自适应 8 级填充 | 纯 TCP 环境全平台高隐匿穿透 |
| 🚀 | **Snell v6** | TCP | PSK-derived 强加密 + 流量整形 (免证书) | Surge / Mihomo / Shadowrocket 原生支持，极轻量低延迟 |
| ⚡ | **Nowhere** | TLS/QUIC 混合中继 | 上下行独立传输分流（上行 TCP / 下行 UDP） | 规避运营商 UDP 恶性丢包并保持下行极速 |
| 🛡️ | **VLESS-Reality** | TCP (xtls-rprx-vision) | 借用官方 SNI 借壳偷渡（免真实证书） | 全平台客户端即开即用备用通道 |

---

## 🛠️ 管理工具 `sbbox`

安装完成后直接输入 `sbbox` 即可呼出交互式管理看板：

```bash
sbbox                 # 进入交互式全功能分层导航终端
sbbox help [<命令>]   # 显示全部命令或指定命令用法 (也可 sbbox <命令> --help)
sbbox status          # 查看服务运行状态、监听端口与流控指标
sbbox list            # 查看全部协议参数、连接链接与订阅地址 (别名: sbbox info)
sbbox sub             # 获取各平台专用订阅链接与终端二维码
sbbox res             # 平滑重启 sing-box 及关联外置进程 (别名: sbbox restart)
sbbox log [行数]      # 查看实时运行日志 (默认 20 行)
sbbox tune [show|on|off] # 系统级流控调优 (BBRv3+FQ+自适应缓冲区) 与回滚
sbbox ecn [show|on|off]  # TCP ECN 显式拥塞通知开关
sbbox conflict        # sysctl 内核参数冲突与覆盖检测
sbbox portconflict    # UDP 端口段劫持与冲突检测
sbbox selftest        # 节点本机真实握手自测 (经 127.0.0.1 验证各协议连通性)
sbbox doctor          # 节点全栈健康诊断与异常自愈 (服务/端口/证书/DNS)
sbbox cert [status|renew|sync|hook] # SSL 证书全生命周期管理
sbbox up [stable|pre] # 更新 sing-box 内核版本 (支持 stable 稳定版 / pre 测试版)
sbbox warp [status|on|off|rotate] # WARP 出站状态与 WireGuard 凭据轮换更新
sbbox argo [status|update|on|off] # Cloudflare Argo 隧道状态与一键内核更新
```

---

## 🔒 Cloudflare 证书申请与协同复用 (SSL/TLS)

套件提供与真实域名深度适配的证书方案，并支持与宿主机已有的 XHTTP / Nginx 证书无缝复用：

### 方案 A：复用宿主机权威证书（推荐协同）
若 VPS 已部署 XHTTP / Nginx 方案并申请过证书（或使用 Cloudflare Origin CA 15 年证书），`sbbox` 安装程序会自动检测 `/etc/nginx/certs`，**直接软链接复用并提取 SPKI 指纹**，无需重复签发或占用 80 端口。

### 方案 B：Cloudflare DNS-01 API Token 自动续期
若使用独立域名且 80 端口受限，推荐结合 `acme.sh` 与 Cloudflare API Token：
1. 在 [Cloudflare 控制台](https://dash.cloudflare.com/) 创建具有「编辑区域 DNS (Zone.DNS:Edit)」权限的 API Token；
2. 运行 `CF_Token="你的Token" ~/.acme.sh/acme.sh --issue --dns dns_cf -d 你的域名`；
3. 执行 `sbbox cert sync`，脚本将自动加载新证书并平滑热重载 SPKI 指纹与各协议客户端订阅。

---

## 🔐 订阅服务（HTTPS）

`sbbox sub` 启动的订阅服务在证书域名（`ym`）有效且已安装 `python3` 时**自动启用 HTTPS**，订阅地址形如：

```text
https://<证书域名>:<订阅端口>/<token>            # v2rayN / 通用 Base64
https://<证书域名>:<订阅端口>/<token>?clash=1    # Clash / Mihomo
https://<证书域名>:<订阅端口>/<token>?singbox=1  # sing-box
https://<证书域名>:<订阅端口>/<token>/qr         # 订阅二维码 PNG（需 token）
```

* **使用证书域名**：订阅地址的主机必须是证书域名，用服务器 IP 访问会因证书不匹配而失败。
* **证书续期自动生效**：证书文件更新后，订阅服务按修改时间自动重载，无需重启。
* **自动回退**：无有效证书域名（或仅有 `busybox`）时回退为 HTTP，并在终端提示地址。
* **安全加固**：二维码仅在携带有效 token 时可取；服务为多线程并带连接超时，空闲连接不会占死服务；HEAD 请求不返回响应体。
* **升级**：已安装的机器重新运行安装脚本（会重写订阅服务单元并重启）即可切换为 HTTPS；切换后需要把客户端里的旧 `http://IP:端口/...` 订阅地址改成新的 HTTPS 域名地址。

---

## ☁️ Cloudflare WARP 与 Argo 隧道

* **Cloudflare Argo 隧道 (`cloudflared`)**：
  - `sbbox argo status`：查看本地 `cloudflared` 内核版本与运行状态；
  - `sbbox argo update`：一键自动从 Cloudflare 官方检测并下载更新最新内核（已集成官方最新稳定版 **`2026.10.3`**）；
  - `sbbox argo on <token>`：输入 Cloudflare Zero Trust Tunnel Token，一键配置并注册为 systemd 开机自启服务；
  - `sbbox argo off`：平滑停止并卸载 Argo 隧道。
* **Cloudflare WARP 原生出站与流媒体解锁**：
  - `sbbox warp status`：查看 WARP 凭据状态与 Cloudflare 分配的出站 IPv6；
  - `sbbox warp update`：调用官方多 API 接口动态刷新专属 WireGuard 凭据，自动解锁 OpenAI/ChatGPT/Claude/Netflix 等流媒体与 AI 服务。

---

## 🚀 性能与安全加固亮点

1. **单内核统一承载**：由官方最新稳定版 sing-box 单进程直接驱动四大协议，拒绝多进程套娃，内存占用降低 70%。
2. **中间人劫持防护（Pinning）**：提取证书 SHA-256 指纹（`pinSHA256`）与 SPKI 公钥 Hash 写入客户端配置，杜绝证书替换或中间人嗅探。
3. **Nowhere 上下行分流 Sidecar**：上行使用 TLS/TCP 彻底避开国内运营商对 UDP 上行的 QoS 丢包；下行使用 QUIC/UDP 享受无队头阻塞极速传输。
4. **内核级流控对齐**：系统级自动加载 BBRv3 + FQ，优化 TCP/UDP 套接字缓冲区，保障高并发大吞吐稳定不掉线。
5. **Debian / Ubuntu 自适应（v2.7.70）**：按 `/etc/os-release` 的 `ID` / `ID_LIKE` 归并系统族（含 Mint、Kali、Raspberry Pi OS、Armbian 等衍生版），依赖补齐 `tar gzip procps util-linux kmod`（最小化镜像常缺），`iptables-persistent` 单独安装、失败不拖垮整批依赖；已落盘的内核通道在重装时不再被默认值覆盖。
6. **安全审计加固（v2.7.70）**：
   - 原生 API 服务加 `secret`（原先回环端口本机无认证）；DNS 默认改 DoH（原先明文 UDP 53 会被机房网络看到每条域名查询）；
   - TUIC 使用独立 uuid，不再复用 Reality 的 VLESS uuid（已装机器沿用旧值保证不掉线，`sbbox rotate` 后拆开）；
   - Naive 入站 TLS 最低版本 1.3；AnyTLS 使用自定义 `padding_scheme`（官方默认方案是公开流量指纹）；AnyTLS 为全端兼容仍保留 TLS 1.2；
   - systemd 单元加沙箱项（`PrivateTmp`、`ProtectKernel*`、`ProtectControlGroups`、`RestrictSUIDSGID`、`LockPersonality`、`OOMScoreAdjust=-500`），容器环境自动跳过需要命名空间的几项。
7. **稳定性（v2.7.70）**：网卡调优把 DHCP 下发的路由 MTU 9000 钉回 1500（链路 MTU 已是 1500 时路由上的 9000 会让 QUIC 按超大包估算而被公网静默丢弃），并让 dhcpcd 不再接受下发的 MTU。
8. **两条 Naive 默认都走 QUIC**：节点链接与 sing-box 客户端配置都带 `quic=1`；订阅按小火箭 UA 转换时，`naive+https://` 也转成 `http3://`（原先转成 `http2://` 会让第二条退回 TCP）。
