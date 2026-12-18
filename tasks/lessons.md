# 经验教训与规则库 (Lessons Learned & Rules)

## 2. 安装参数与管理子命令解耦规范 (2026-10-31)
- **错误现象**：用户执行官方推荐的默认安装命令 `bash <(curl -Ls ...) alns=1 ym=xxx` 时，脚本报错 `未知命令: alns=1` 并异常中断退出。
- **根本原因**：多功能单脚本（同时作为安装脚本与管理 CLI）在参数提取时，直接将 `$1` 视为子命令 `$cmd` 传入 `case "$cmd"`，导致安装类 `key=value` 参数（如 `alns=1`、`ym=...`、`hyp=1`）被误当成未知管理子命令而触发通配拦截报错。
- **治理与防范规则**：
  1. **智能参数分流**：遍历参数时，若参数包含 `*=*` 或为 `install/reinstall`，必须置位 `has_install_args=1`；仅当参数纯为已知子命令名时才提取为 `$cmd`；
  2. **安装模式豁免**：存在安装类参数（`has_install_args=1`）时，坚决跳过管理分发器的通配报错，直接安全进入核心安装流程；
  3. **放开默认协议集适配范围**：移除协议判定中多余的 `[ ! -x "$SB_BIN" ]` 条件，确保存量机器重跑安装命令时也能正确注入默认协议集。

## 3. TCP 与 UDP 传输参数对齐与协议分立规范 (2026-11-06)
- **背景与根因**：
  1. TUIC 原客户端配置及链接中残留 `cubic` 拥塞控制，在跨网存在偶发抖动与轻微丢包时触发窗口剧烈回退；参考 argosbx 最新实践，TUIC 全端统一为 `bbr` 与原生 UDP 数据报转发（`udp_relay_mode=native`，`reduce-rtt: true`），消除带宽吞吐塌缩与首包延迟。
  2. 原 Naive-H2 客户端配置中误配 `"quic": true`，导致 Naive-H2 与 Naive-H3 均走向 QUIC/UDP，在 UDP 遭运营商劣化或封锁的网络环境下两节点全灭。
  3. sing-box 原生 inbound/outbound 对字段有强类型校验（如 `udp_relay_mode` 仅属 outbound、`anytls` 不支持 `tcp_fast_open`、`hysteria2` 出站不支持 `fast_open` 字段），不可盲目堆叠字段。
- **治理与防范规则**：
  1. **双 Naive 严格分立**：Naive-H3 锁定纯 QUIC+BBR 数据报；Naive-H2 锁定纯 TCP（`quic: false` + UoT v2），形成互补备份。
  2. **Mihomo 针对性加速**：在 Mihomo `clmi.yaml` 中，Hysteria2 节点启用 `fast-open: true` 与 `128M/64M` 接收窗口；TUIC 节点启用 `reduce-rtt: true` 与 `congestion-controller: bbr`。
  3. **严格语法校验**：配置变更后必须执行 `sing-box check` 与 Python YAML 解析校验，再通过 `sbbox selftest` 实测验证握手状态。

## 4. 跨境网络 PMTU 黑洞与流媒体 Bufferbloat 综合治理 (2026-11-07)
- **背景与根因**：
  1. 跨境高延迟链路（140~180ms RTT）下，若中间网元对 ICMP Fragmentation Needed 报文静默丢弃，遇非对称 MTU（如 PPPoE 1492 / 移动蜂窝 1420）易发生 PMTU 黑洞死锁，导致 TLS 证书握手与大包静默超时；
  2. 套接字未发送缓冲区 `tcp_notsent_lowat` 原设为 512KB，在高突发视频流下载时造成发送队列积压与 Bufferbloat，放大 RTT 抖动并影响 BBRv3 Pacing 精度。
- **治理与防范规则**：
  1. **PLPMTUD 主动探测**：全量开启 `net.ipv4.tcp_mtu_probing = 1`（RFC 4821），遇到黑洞连续重传时内核主动向下试探 MSS，防止大包死锁；
  2. **发送缓冲收敛**：`tcp_notsent_lowat` 收敛至 **128KB (131072)**，既满足千兆 BDP 管道吞吐，又杜绝发送端缓冲膨胀，平滑流媒体 Pacing；
  3. **AnyTLS ALPN 收敛**：AnyTLS 移除 `http/1.1` 仅保留 `h2`，杜绝 HTTP/1.1 明文字面量特征暴露。

## 与 xray-tuned 分工：Hysteria2 不重复 (2026-12-03)
- sbbox 负责带 salamander 混淆的 Hysteria2（`hy2-in`，同一台机上实测为 UDP 14504）；xray-tuned 默认只保留不混淆的 `Hysteria2-H3-Direct`，混淆节点默认关闭（见 xray-tuned lessons #11）。
- 同机两套脚本时，不要在 Xray 侧再开 `hy2 obfs`，避免重复暴露 UDP 端口。

## 5. 订阅协议转换与单节点客户端参数对齐红线 (2026-12-06)
- **Shadowrocket 双 Naive 映射**：`sub_server.py` 与 `sbbox.sh` 内联订阅服务必须将 `naive+quic://` 映射为 `http3://`、`naive+https://` 映射为 `http2://`，**严禁**将 `naive+https://` 误转为 `http3://`，否则 UDP 被封/限速场景下 `Naive-H2` 兜底失效。
- **双 Naive 默认分立输出**：`nodes.txt` 与 `sbox_client.json` 默认同时输出 `Naive-H3`（QUIC+BBR）与 `Naive-H2`（纯 TCP H2 + `tcp_fast_open: false` + UoT v2），形成互补容灾。
- **服务端按内存分档窗口 & 客户端细节**：`hy2-in` 在 `>=4GB` 机型默认使用 `64MB/128MB` 接收窗口（小内存保持 `32MB/64MB` 防 OOM）；`clmi.yaml` 中 Hysteria2 与 TUIC 启用 `fast-open: true`、Hysteria2 对齐 `64MB/128MB`、`AUTO` 组启用 `tolerance: 50` + `lazy: true`、`log-level: warning`；`sbox_client.json` 中 `VLESS-Reality` 补齐 `tcp_keep_alive` / `bind_address_no_port` / `udp_fragment`，全局 `sniff` 超时 `150ms`、`dns.timeout` `3s`。

## 6. sbbox 全链路去 Cloudflare 与去 Cloudflare DNS 规范 (2026-12-17)
- **服务端 DNS 禁走 `local` 间接回落 `1.1.1.1`**：宿主机 `/etc/resolv.conf` 可能配置 Cloudflare DNS（`1.1.1.1`/`1.0.0.1`），`sb.json` 必须显式配置非 Cloudflare 解析器（Quad9 DoH `149.112.112.10` + Google DoH `8.8.8.8` + Quad9 UDP `149.112.112.10`）。
- **客户端直连 VPS IP + 保留 SNI**：`nodes.txt`、`sbox_client.json`、`clmi.yaml` 默认直连 `server_ip` 并保留 `sni=$ym` 校验证书，避免客户端建连前查询 Cloudflare 权威 DNS 并省去 1 次冷启动 DNS RTT。
