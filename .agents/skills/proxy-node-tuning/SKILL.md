---
name: proxy-node-tuning
description: >-
  Audit, optimize, validate, and upstream-sync Xray, sbbox sing-box, Nginx, and
  Linux BBRv3 network tuning on proxy VPS hosts (and sync changes to
  shjzzzz/xray-tuned and shjzzzz/sbbox-tuned). Use when the user asks to
  optimize proxy stability, throughput, handshake latency, diagnose proxy/DNS
  errors, or sync tuning changes to GitHub.
---

# Proxy Node Tuning & Upstream Sync Runbook

## 1. Live Diagnostics First
Before changing any parameter, collect runtime evidence:
1. Services & ports/sockets: `systemctl is-active xray sbbox sbbox-sub nginx unified-nic`, `ss -tulnp`, and `ss -xlp | grep xray`.
2. Error logs:
   - `journalctl -u xray -u sbbox -u sbbox-sub -u nginx --no-pager -n 40`
   - `tail -n 30 /root/sbbox/sb.log /usr/local/nginx/logs/error.log`
3. Kernel & NIC counters: `ip route show default`, `tc -s qdisc show`, `ip -s link`, `netstat -s` (check TCP receive-queue prunes, UDP receive buffer errors, SYN retransmits, and `nf_conntrack_udp_timeout*`).
4. Uncached DNS latency from host: test `1.1.1.1`, `1.0.0.1`, `9.9.9.10` with random subdomains via `dig +tries=1 +time=2`.

## 2. Verified Parameter Constraints (Do Not Regress)

### Kernel, NIC, Systemd & System DNS
- **Keep `net.ipv4.tcp_notsent_lowat = 131072`**: Higher values cause bufferbloat and degrade BBRv3 pacing (`sbbox-tuned/tasks/lessons.md`).
- **UDP conntrack**: `nf_conntrack_udp_timeout = 60`, `nf_conntrack_udp_timeout_stream = 300` (matches QUIC/Hy2/TUIC `udp_timeout: 300s`).
- **Buffers**:
  - `large` tier (`>=16GB` RAM): `rmem_default`/`wmem_default = 4194304`, `tcp_rmem`/`tcp_wmem = 4096 524288 67108864`, `udp_rmem_min`/`udp_wmem_min = 131072`, `optmem_max = 524288`.
  - `medium` tier (`>=4GB` RAM): `rmem_default`/`wmem_default = 2097152`, `udp_rmem_min`/`udp_wmem_min = 131072`, `optmem_max = 262144`.
- **Handshake & route**: `tcp_syn_retries = 4`, `tcp_synack_retries = 3`, `tcp_mtu_probing = 1`, `tcp_fastopen = 3`; default route `initcwnd 20 initrwnd 32`, MTU `1500` + `TCPMSS --clamp-mss-to-pmtu`.
- **systemd drop-ins**: Per-process `GOMEMLIMIT = min(30% RAM, 4096MiB)`, `OOMScoreAdjust=-500`, `GODEBUG=netdns=go,madvdontneed=1` on `xray`/`sbbox`, `ExecStartPre=-/bin/rm -f /run/xray/xhttp.sock /run/xray/xhttp-sr.sock` on `xray`. Never inject Go env vars into `nginx.service.d`.
- **`/etc/resolv.conf`**: `1.1.1.1`, `1.0.0.1`, `9.9.9.10` with `options edns0 timeout:1 attempts:2`. Check `lsattr` before editing and restore `chattr +i` if present.

### Xray & Nginx
- **Single-core Xray + UDS XHTTP**: `xray.service` runs single-core `xray` at the latest stable (floor `XRAY_MIN_VER=26.12.22`; no `xray-legacy` split). Local XHTTP inbounds listen on UDS (`/run/xray/xhttp.sock,0660`, `/run/xray/xhttp-sr.sock,0660`, `port: 0`), and `443` REALITY fallback points to `/run/xray/xhttp.sock`.
- **No backward compatibility (since 2026-12-25, xray-tuned 1.1.15)**: the installer and `xh` target only the latest Xray. `XRAY_MIN_VER` (`src/03-xray-install.sh`, mirrored in `src/manage/00-header.sh`) is a hard floor: an older binary is upgraded automatically and the install aborts if it still cannot reach the floor — never silently disable nodes or add an old-core fallback. Removed on purpose: the `xray-legacy`/`xray-reality` split, `minClientVer` / `xh minversion` / `REALITY_MIN_CLIENT_VER` (REALITY is always strict), `FEATURE_NOISE_LINKS` (client links carry noise whenever server noise is on), per-feature version gates (`XRAY_MIN_VER_UDP`), and `migrate_legacy_udp_components` / `KEEP_LEGACY_UDP`. Do not reintroduce any of them; templates may only use schema valid at the floor version (`freedom.settings.firewall`, flat VLESS `settings`; no `vnext`/`finalRules`/`blackhole`). See lessons #13.
- **DNS**: Never include OCI VPC DNS `169.254.169.254` in Xray DNS. Use 3 orthogonal resolvers (`https+local://1.1.1.1/dns-query`, `https+local://9.9.9.10/dns-query`, `1.0.0.1`) to avoid 5× NXDOMAIN cascade latency, with `queryStrategy: "UseIPv4"` and `serveStale: true`.
- **Hysteria2 split, BBR alignment & masquerade**: Xray runs un-obfuscated `Hysteria2-H3-Direct` (masquerade `http://127.0.0.1:8004`, avoiding `ssl_reject_handshake on` on `:8003` and double-TLS); clients default to pure BBR matching server `congestion: "bbr"` (never default to `1000 Mbps` Brutal which floods domestic uplinks and triggers ISP UDP QoS throttling) with Mihomo `fast-open: true`; `sbbox` runs Salamander-obfuscated Hysteria2.
- **Nginx hot path & hardening**:
  - `upstream xray_xhttp` / `xray_xhttp_sr` point to `unix:/run/xray/xhttp*.sock` with `keepalive 32; keepalive_timeout 240s; keepalive_time 10m;`.
  - XHTTP locations use `location ^~` prefix priority (zero regex traversal per packet).
  - Strict `CF-Ray` check (`$is_cdn_host` + `^[0-9a-f]{16}-[A-Z]{3}$`) prevents direct-443 `CF-Connecting-IP` spoofing.
  - Set security headers explicitly in HTTPS locations (avoid `http {}` `add_header` that gets wiped by child blocks or leaks HSTS onto `:8004`).
- **IPv4-only sniffing & XHTTP client rules**: Keep `sniffing.routeOnly: false` on all proxy inbounds; keep `freedom` (`domainStrategy: "UseIPv4"`, `tcpFastOpen: true`, `tcpNoDelay: true`, keepalive `60/10`); never mix `maxConnections` and `maxConcurrency` in `xmux` (`VLESS-TLS+PQ+XHTTP+CDN` uses `mode: stream-up` + `maxConnections: 16` + `scMinPostsIntervalMs: 10`); `VLESS-XHTTP-Direct-H3` clients must set `quicParams` `congestion: "bbr"` + `keepAlivePeriod: 10`, `packet-encoding: xudp`, and Mihomo `reuse-settings` aligned to server `300-600`.

### sbbox sing-box (Server + Subscriptions)
- **BT blocking**: Keep `{ "action": "sniff", "timeout": "150ms" }` as rule #1 in `route.rules` before `protocol: ["bittorrent"]` reject.
- **DNS & client latency**: Server uses `local (prefer_go: true)`, `optimistic: true`, `timeout: "3s"`, `cache_capacity: 8192`; `sbox_client.json` tightens `sniff` to `150ms` and `dns.timeout` to `3s`; `clmi.yaml` sets `log-level: warning` and `AUTO` `tolerance: 50` + `lazy: true`.
- **TUIC, Hysteria2 & Dual-Naive**:
  - TUIC: `zero_rtt_handshake: true` (`reduce-rtt: true` / `reduce_rtt=1`), Mihomo `fast-open: true`.
  - Hy2: `bbr_profile: "aggressive"`, server windows `64MB/128MB` on `>=4GB` RAM (`32MB/64MB` on small RAM), Mihomo `fast-open: true` + `64MB/128MB` max windows.
  - Dual-Naive separation: always emit both `Naive-H3` (`quic: true`, BBR) and `Naive-H2` (`quic: false`, TCP keepalive `30s/5s`, `tcp_fast_open: false`, UoT v2); `sub_server.py` MUST map `naive+quic:// -> http3://` and `naive+https:// -> http2://` (never `http3://`) for Shadowrocket.
- **TFO & REALITY boundaries**: `direct` outbound & `vless-reality-in` (`tfo=1` in URI, optional `max_time_difference: "1m"`, client `tcp_keep_alive`/`bind_address_no_port`/`udp_fragment`) enable TFO; `naive-in` keeps `tcp_fast_open: false`; never add `tcp_fast_open` to `anytls` sing-box client outbound (`FATAL`).
- **`sub_server.py`**: Maintain thread-safe `mtime + 1s TTL` response cache, locked atomic TLS reload, `BoundedSemaphore(64)`, O(1) monotonic rate limiter, `parse_qs`, and fragment-safe URI helper.
- **Validation**: Always run `sing-box check` on BOTH `sb.json` and `sbox_client.json`, `python3 -m py_compile /root/sbbox/sub_server.py`, and regenerate base64 `websub/$(cat /root/sbbox/subtoken)` with `base64 -w0`.

## 3. Upstream GitHub Sync Checklist
1. Pull latest `origin/main` in `shjzzzz/xray-tuned` and `shjzzzz/sbbox-tuned` and read `tasks/lessons.md` in both repos before editing.
2. Keep `lib/unified-tuning.sh` and `.agents/skills/proxy-node-tuning/SKILL.md` byte-for-byte identical across both repos (`diff -q`).
3. Validate before committing:
   - `xray-tuned`: run all `.github/scripts/build-*.sh`, run `bash -n` on `lib/*.sh`, `src/**/*.sh`, `extensions/**/*.sh`, `dist/*.sh`, then delete untracked `dist/`.
   - `sbbox-tuned`: run `bash -n sbbox.sh lib/unified-tuning.sh` and `python3 -m py_compile sub_server.py`.
4. Confirm with the user before running `git push origin main` or pushing release tags.
