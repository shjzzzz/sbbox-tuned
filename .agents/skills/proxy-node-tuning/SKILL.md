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
1. Services & ports: `systemctl is-active xray sbbox sbbox-sub nginx unified-nic` and `ss -tulnp`.
2. Error logs:
   - `journalctl -u xray -u sbbox -u nginx --no-pager -n 40`
   - `tail -n 30 /root/sbbox/sb.log /usr/local/nginx/logs/error.log`
3. Kernel & NIC counters: `ip route show default`, `tc -s qdisc show`, `ip -s link`, `netstat -s` (check TCP receive-queue prunes, UDP receive buffer errors, SYN retransmits, and `nf_conntrack_udp_timeout*`).
4. Uncached DNS latency from host: test `1.1.1.1`, `1.0.0.1`, `9.9.9.10` with random subdomains via `dig +tries=1 +time=2`.

## 2. Verified Parameter Constraints (Do Not Regress)

### Kernel, NIC & System DNS
- **Keep `net.ipv4.tcp_notsent_lowat = 131072`**: Higher values cause bufferbloat and degrade BBRv3 pacing (see `sbbox-tuned/tasks/lessons.md`).
- **UDP conntrack**: `nf_conntrack_udp_timeout = 60`, `nf_conntrack_udp_timeout_stream = 300` (matches QUIC/Hy2/TUIC `udp_timeout: 300s` to prevent premature `INVALID DROP`).
- **Buffers**:
  - `large` tier (`>=16GB` RAM): `rmem_default`/`wmem_default = 4194304`, `tcp_rmem`/`tcp_wmem = 4096 524288 67108864`, `udp_rmem_min`/`udp_wmem_min = 131072`, `optmem_max = 524288`.
  - `medium` tier (`>=4GB` RAM): `rmem_default`/`wmem_default = 2097152`, `udp_rmem_min`/`udp_wmem_min = 131072`, `optmem_max = 262144`.
- **Handshake & route**: `tcp_syn_retries = 4`, `tcp_synack_retries = 3`, `tcp_mtu_probing = 1`, `tcp_fastopen = 3`; default route `initcwnd 20 initrwnd 32`, MTU `1500` + `TCPMSS --clamp-mss-to-pmtu`.
- **Service drop-ins (`10-unified-tuning.conf`)**: `Wants=/After=network-online.target` on all proxy units. `GOMEMLIMIT` is per process, not a shared budget: proxy cores get `min(30% RAM, 4096MiB)` (35% under 2 GB), aux `sb` gets `min(15%, 2048MiB)`, nginx gets none. Never go back to 75% per core (two cores on a 24 GB host summed to ~35 GB, i.e. no limit at all).
- **SSH**: password login is intentionally kept on these hosts; do not switch to key-only. Brute-force protection comes from `/etc/fail2ban/jail.d/99-unified-tuning.local` (sshd `maxretry 3`, `findtime 1h`, `bantime 24h`, increment ×2 up to `4w`), written only when fail2ban is installed and removed by `tuning off`.
- **Default Hysteria2 set**: a default `xray-tuned` install keeps exactly one Xray Hysteria2 — `Hysteria2-H3-Direct` (`FEATURE_HY2=true`, `FEATURE_HY2_H3=true`, UDP 443 redirect). `Hysteria2-Salamander-Direct` is opt-in (`FEATURE_HY2_OBFS=false`; `xh hy2 obfs on`) because sbbox already ships a salamander Hysteria2. Never make "all Xray Hysteria2 off" the default. The default is defined in `src/01-env.sh`, the node.env writer in `src/09-server-config.sh`, AND the profile in `.github/scripts/build-install.sh` — change all three.
- **Hysteria2 UDP redirects**: `UDP 443 → HY2_H3_PORT` and `UDP 8446 → HY2_PORT` exist only while `FEATURE_HY2`+`FEATURE_HY2_H3` / `FEATURE_HY2_OBFS` are `true`. The rule lives in TWO NIC-script generators — `lib/unified-tuning.sh` (`unified_write_nic_script`) and `src/06-tuning-lib.sh` (`write_nic_tune_script`); change both. After `xh hy2 off` + `xh tuning on`, verify with `iptables-save -t nat | grep REDIRECT`.
- **`/etc/resolv.conf`**: `1.1.1.1`, `1.0.0.1`, `9.9.9.10` with `options edns0 timeout:1 attempts:2`. Check `lsattr` before editing and restore `chattr +i` if present.

### Xray & Nginx
- **DNS**: Never include OCI VPC DNS `169.254.169.254` in Xray DNS (triggers `segment prefix is reserved` parse failures and cascading 8s `features/dns: empty response` stalls). Use `https+local://1.1.1.1/dns-query`, `https+local://1.0.0.1/dns-query`, `https+local://9.9.9.10/dns-query` + UDP `1.1.1.1` / `1.0.0.1` fallback, `queryStrategy: "UseIPv4"`, `serveStale: true`.
- **Hysteria2 masquerade**: Point to dedicated loopback HTTP `http://127.0.0.1:8004` served by Nginx (avoids `tls: unrecognized name` against `127.0.0.1:8003` `ssl_reject_handshake on` and removes local double-TLS overhead).
- **Nginx ↔ Xray XHTTP keepalive**: Keep `upstream xray_xhttp` / `xray_xhttp_sr` at `keepalive_timeout 240s; keepalive_time 10m;` (shorter than Xray `scStreamUpServerSecs: 300-600` to prevent HTTP/2 `error 5`).
- **IPv4-only sniffing**: Keep `sniffing.routeOnly: false` on all proxy inbounds so `freedom` (`domainStrategy: "UseIPv4"`, `tcpFastOpen: true`, `tcpNoDelay: true`, keepalive `60/10`) resolves reachable IPv4 addresses.
- **Single Xray core (since 2026-12-02)**: REALITY runs on the latest `xray` with strict defaults (no `minClientVer`, no `xray-legacy` / `xray-reality.service` split; `FEATURE_REALITY_LEGACY` defaults to `false`). All live clients verified connecting. Validate with `xray run -test -config /usr/local/etc/xray/config.json` before restarting. Keep `GOMEMLIMIT=4096MiB` and `GODEBUG=netdns=go,madvdontneed=1` on `xray.service`. Re-enable the split only if a legacy client population reappears (`FEATURE_REALITY_LEGACY=true`).

### sbbox sing-box (Server + Subscriptions)
- **DNS**: Keep `local (prefer_go: true)` (inherits `/etc/resolv.conf` multi-resolver failover), `optimistic: true`, `timeout: "3s"`, `cache_capacity: 8192`.
- **TUIC**: Enable `zero_rtt_handshake: true` (server & `sbox_client.json`), `reduce-rtt: true` (`clmi.yaml`), and `reduce_rtt=1` (`nodes.txt`).
- **Hysteria2**: `stream_receive_window: "32MB"`, `connection_receive_window: "64MB"` (`8MB/32MB` & `16MB/64MB` in Mihomo), default `bbr_profile: "aggressive"`.
- **TFO boundaries**:
  - `direct` outbound: `tcp_fast_open: true`, `tcp_keep_alive: "30s"`, `tcp_keep_alive_interval: "5s"`.
  - `naive-in`: keep `tcp_fast_open: false` (Chromium removed TFO; avoids `tcp_fastopen_blackhole` penalty and fingerprint mismatch).
  - `anytls` sing-box client outbound: never add `tcp_fast_open` (`sing-box check` rejects it as `FATAL`).
- **Validation & subscriptions**: Always run `sing-box check` on BOTH `sb.json` and `sbox_client.json`. After editing `nodes.txt`, regenerate the base64 file under `/root/sbbox/websub/$(cat /root/sbbox/subtoken)` with `base64 -w0` (zero newlines).

## 3. Upstream GitHub Sync Checklist
1. Clone `shjzzzz/xray-tuned` and `shjzzzz/sbbox-tuned` into a scratch directory.
2. Read `tasks/lessons.md` in both repos before editing.
3. Keep `lib/unified-tuning.sh` and `.agents/skills/proxy-node-tuning/SKILL.md` byte-for-byte identical across both repos (`diff -q`).
4. Validate before committing:
   - `xray-tuned`: run all `.github/scripts/build-*.sh`, run `bash -n` on `lib/*.sh`, `src/**/*.sh`, `extensions/**/*.sh`, `dist/*.sh` (and `shellcheck -S error` if available), then delete untracked `dist/`.
   - `sbbox-tuned`: run `bash -n sbbox.sh lib/unified-tuning.sh` (and `shellcheck -S error` if available).
5. Confirm with the user before running `git push origin main`.
