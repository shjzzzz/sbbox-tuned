#!/usr/bin/env bash
# ============================================================================
# Unified Host & Network Tuning Library (shared by `xh tuning` and `sbbox tune`)
# 单一真相来源：xh tuning 与 sbbox tune/tuning 完全共享同一套配置与回滚机制，
# 消除多套脚本互相覆盖与参数冲突。
# ============================================================================

UNIFIED_SYSCTL_CONF="/etc/sysctl.d/99-unified-tuning.conf"
UNIFIED_LIMITS_CONF="/etc/security/limits.d/99-unified-tuning.conf"
UNIFIED_NIC_BIN="/usr/local/sbin/unified-nic-tune"
UNIFIED_NIC_UNIT="unified-nic.service"
UNIFIED_NIC_OPENRC="/etc/local.d/unified-nic.start"
UNIFIED_ZRAM_BIN="/usr/local/sbin/zram-swap-ctl"
UNIFIED_ZRAM_UNIT="zram-swap.service"
UNIFIED_SYSTEMD_GLOBAL="/etc/systemd/system.conf.d/10-unified-tuning.conf"
UNIFIED_JOURNALD_CONF="/etc/systemd/journald.conf.d/99-unified-tuning.conf"
UNIFIED_SSHD_CONF="/etc/ssh/sshd_config.d/99-unified-tuning.conf"
UNIFIED_CONNTRACK_MOD="/etc/modules-load.d/unified-conntrack.conf"
UNIFIED_F2B_CONF="/etc/fail2ban/jail.d/99-unified-tuning.local"

# 同步覆盖调用方变量，确保 xh 与 sbbox 的状态/诊断/冲突检测统一指向同一文件
SYSCTL_CONF="$UNIFIED_SYSCTL_CONF"
LIMITS_CONF="$UNIFIED_LIMITS_CONF"
NIC_TUNE_BIN="$UNIFIED_NIC_BIN"
NIC_TUNE_UNIT="$UNIFIED_NIC_UNIT"
NIC_TUNE_OPENRC="$UNIFIED_NIC_OPENRC"

: "${CYAN:=\033[0;36m}"
: "${GREEN:=\033[0;32m}"
: "${YELLOW:=\033[1;33m}"
: "${RED:=\033[0;31m}"
: "${NC:=\033[0m}"

declare -F info >/dev/null 2>&1 || info() { echo -e "${GREEN}[+]${NC} $*"; }
declare -F warn >/dev/null 2>&1 || warn() { echo -e "${YELLOW}[!]${NC} $*"; }
declare -F sysctl_get >/dev/null 2>&1 || sysctl_get() { sysctl -n "$1" 2>/dev/null || true; }

unified_service_type() {
  if [[ -n "${SERVICE_TYPE:-}" ]]; then
    echo "$SERVICE_TYPE"
  elif command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    echo "systemd"
  else
    echo "other"
  fi
}

unified_default_nic() {
  ip -4 route show default 2>/dev/null | awk '/default/{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
}

unified_detect_bbr_version() {
  if declare -F detect_bbr_version >/dev/null 2>&1; then
    detect_bbr_version
    return 0
  fi
  local krel
  krel=$(uname -r 2>/dev/null || echo "")
  if [[ "$krel" == *bbrv3* ]] || modinfo tcp_bbr 2>/dev/null | grep -qiE 'version:.*3'; then
    echo "v3"
  elif sysctl_get net.ipv4.tcp_available_congestion_control | grep -qw bbr; then
    echo "v1/builtin"
  else
    echo "unavailable"
  fi
}

unified_merge_port_lists() {
  printf '%s\n' "$@" | tr -c '0-9-' '\n' | awk -F- '
    /^[0-9]+(-[0-9]+)?$/ {
      a = $1 + 0; b = (NF > 1 ? $2 + 0 : a); if (a > b) { t = a; a = b; b = t }
      if (a < 1) a = 1; if (b > 65535) b = 65535
      for (p = a; p <= b; p++) print p
    }' | sort -nu | awk '
    NR == 1 { s = e = $1; next }
    $1 == e + 1 { e = $1; next }
    { printf "%s%s", sep, (s == e ? s : s "-" e); sep = ","; s = e = $1 }
    END { if (NR) printf "%s%s\n", sep, (s == e ? s : s "-" e) }'
}

unified_collect_listening_ports() {
  ss -H -tuln 2>/dev/null | awk '{print $5}' | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | \
    awk '$1 >= 1024 && $1 <= 65535' | sort -nu | paste -sd, -
}

unified_cleanup_legacy() {
  local svc_type; svc_type=$(unified_service_type)
  local legacy_sysctl=(
    /etc/sysctl.d/99-joeyblog.conf
    /etc/sysctl.d/99-sysctl.conf
    /etc/sysctl.d/99-network-optimize.conf
    /etc/sysctl.d/99-sbbox.conf
    /etc/sysctl.d/99-xray-xhttp.conf
    /etc/sysctl.d/99-zz-mtu-probing.conf
    /etc/sysctl.d/99-zzz-host-optimize.conf
  )
  local f
  for f in "${legacy_sysctl[@]}"; do
    if [[ -f "$f" ]]; then
      rm -f "$f"
      info "已整合清理旧 sysctl 配置: $f"
    fi
  done

  rm -f /etc/security/limits.d/99-sbbox.conf /etc/security/limits.d/99-xray-xhttp.conf 2>/dev/null || true
  rm -f /etc/modules-load.d/sbbox-conntrack.conf /etc/modules-load.d/xray-xhttp-conntrack.conf 2>/dev/null || true

  local legacy_units=(sbbox-nic.service xray-xhttp-nic.service host-net-optimize.service)
  local u
  for u in "${legacy_units[@]}"; do
    if [[ -f "/etc/systemd/system/${u}" ]]; then
      [[ "$svc_type" == "systemd" ]] && systemctl disable "$u" >/dev/null 2>&1 || true
      rm -f "/etc/systemd/system/${u}"
      info "已整合清理旧网卡调优服务: $u"
    fi
  done
  rm -f /usr/local/sbin/sbbox-nic-tune /usr/local/sbin/xray-xhttp-nic-tune /usr/local/sbin/host-net-optimize \
        /etc/local.d/sbbox-nic.start /etc/local.d/xray-xhttp-nic.start 2>/dev/null || true

  rm -f /etc/systemd/system.conf.d/10-sbbox-nofile.conf \
        /etc/systemd/system.conf.d/10-xray-xhttp-nofile.conf \
        /etc/systemd/system.conf.d/99-optimize.conf \
        /etc/systemd/journald.conf.d/99-optimize.conf \
        /etc/ssh/sshd_config.d/99-optimize.conf 2>/dev/null || true

  local d
  for d in /etc/systemd/system/xray.service.d \
           /etc/systemd/system/nginx.service.d \
           /etc/systemd/system/hysteria-server.service.d \
           /etc/systemd/system/sing-box.service.d \
           /etc/systemd/system/sbbox.service.d \
           /etc/systemd/system/sb.service.d; do
    rm -f "${d}/10-sbbox.conf" "${d}/10-xray-xhttp.conf" "${d}/10-optimize.conf" 2>/dev/null || true
  done
}

unified_align_default_nofile() {
  local svc_type; svc_type=$(unified_service_type)
  local nr_open
  nr_open=$(sysctl_get fs.nr_open)
  [[ "$nr_open" =~ ^[0-9]+$ ]] || nr_open=1048576

  # 1. 清理 /etc/profile 与 /etc/profile.d/ 中第三方遗留 ulimit -n
  if [[ -f /etc/profile ]] && grep -qE "ulimit[[:space:]]+-[A-Za-z]*n[[:space:]]+[0-9]+" /etc/profile 2>/dev/null; then
    sed -i -E "/ulimit[[:space:]]+-[A-Za-z]*n[[:space:]]+[0-9]+/d" /etc/profile 2>/dev/null || true
  fi
  local pf
  for pf in /etc/profile.d/*.sh; do
    [[ -f "$pf" ]] || continue
    if grep -qE "ulimit[[:space:]]+-[A-Za-z]*n[[:space:]]+[0-9]+" "$pf" 2>/dev/null; then
      sed -i -E "/ulimit[[:space:]]+-[A-Za-z]*n[[:space:]]+[0-9]+/d" "$pf" 2>/dev/null || true
    fi
  done

  # 2. 对齐 /etc/security/limits.conf 避免大于 fs.nr_open
  if [[ -f /etc/security/limits.conf ]]; then
    sed -i -E "s/nofile[[:space:]]+[0-9]+/nofile ${nr_open}/g" /etc/security/limits.conf 2>/dev/null || true
  fi

  # 3. 写入全局 systemd 默认限额与快速停止超时
  [[ "$svc_type" == "systemd" ]] || return 0
  install -d -m 755 /etc/systemd/system.conf.d 2>/dev/null || return 0
  cat > "$UNIFIED_SYSTEMD_GLOBAL" <<EOF
# 由统一调优 (xh tuning on / sbbox tune on) 生成，回滚时自动移除
# 与 fs.nr_open 对齐防止 205/LIMITS，同时缩短服务关闭等待超时
[Manager]
DefaultLimitNOFILE=${nr_open}
DefaultTimeoutStopSec=15s
EOF
  systemctl daemon-reexec >/dev/null 2>&1 || true
  info "已配置 systemd 全局默认限额 → ${UNIFIED_SYSTEMD_GLOBAL} (DefaultLimitNOFILE=${nr_open})"
}

unified_write_nic_script() {
  install -d -m 755 "$(dirname "$UNIFIED_NIC_BIN")" 2>/dev/null || true
  cat > "$UNIFIED_NIC_BIN" <<'NICTUNEEOF' || return 1
#!/usr/bin/env bash
# 由统一调优 (xh tuning on / sbbox tune on) 生成，开机由 unified-nic.service 执行。
# 重设 sysctl 管不到、重启即丢的网卡运行时参数；全部 best-effort，幂等可重复执行。
set -u

def_route=$(ip -4 route show default 2>/dev/null | head -1)
def_dev=$(awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' <<< "$def_route")

# 1. 默认路由初始窗口 initcwnd 20 / initrwnd 32（1 RTT 完成 PQ TLS 握手并加快跨国下行起速）
if [[ -n "$def_route" ]]; then
  clean_route=$(sed 's/ initcwnd [0-9]*//g; s/ initrwnd [0-9]*//g' <<< "$def_route")
  ip route change $clean_route initcwnd 20 initrwnd 32 2>/dev/null || true
fi

# 2. 出口网卡 MTU 锁定 1500、DHCP 续约保护、TCP MSS 钳制、UDP 旁路与硬件卸载
if [[ -n "$def_dev" ]]; then
  ip link set dev "$def_dev" txqueuelen 4096 2>/dev/null || true
  cur_mtu=$(cat "/sys/class/net/$def_dev/mtu" 2>/dev/null || echo 1500)
  if [[ "$cur_mtu" =~ ^[0-9]+$ && "$cur_mtu" -ne 1500 && "$cur_mtu" -gt 0 ]]; then
    if ip link set dev "$def_dev" mtu 1500 2>/dev/null; then
      echo "网卡 $def_dev MTU ${cur_mtu} → 1500（避免公网 PMTU 黑洞）"
    fi
  fi

  # 路由层 MTU：防止 OCI 等云厂商 DHCP 下发 9000 巨帧导致 QUIC/TCP 大包被静默丢弃
  while read -r _r; do
    [[ -n "$_r" ]] || continue
    ip route change $(sed 's/ mtu [0-9]*//' <<< "$_r") dev "$def_dev" mtu 1500 2>/dev/null || true
  done < <(ip -4 route show dev "$def_dev" 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="mtu" && $(i+1)>1500){print; break}}')

  if [[ -f /etc/dhcpcd.conf ]] && grep -q '^option interface_mtu' /etc/dhcpcd.conf; then
    sed -i 's/^option interface_mtu$/nooption interface_mtu/' /etc/dhcpcd.conf 2>/dev/null || true
  fi
  if command -v dhcpcd >/dev/null 2>&1; then
    cat > /etc/dhcpcd.exit-hook <<'MTUHOOK'
# 由统一调优维护：DHCP 续约后锁定路由 MTU=1500 并恢复 initcwnd 20 / initrwnd 32
case "$reason" in BOUND|RENEW|REBIND|REBOOT|STATIC)
  ip -4 route show dev "$interface" 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="mtu" && $(i+1)>1500){print; break}}' | sed 's/ mtu [0-9]*//' | while read -r r; do
    ip route change $r dev "$interface" mtu 1500 2>/dev/null || true
  done
  def_route=$(ip -4 route show default dev "$interface" 2>/dev/null | head -1)
  if [ -n "$def_route" ]; then
    clean_route=$(sed 's/ initcwnd [0-9]*//g; s/ initrwnd [0-9]*//g' <<< "$def_route")
    ip route change $clean_route initcwnd 20 initrwnd 32 2>/dev/null || true
  fi
  ;;
esac
MTUHOOK
  fi

  # TCP MSS 钳制兜底（防 PPPoE 1492 / 移动蜂窝 GTP 1420 PMTU 黑洞）
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    "$ipt" -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
      "$ipt" -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
    "$ipt" -t mangle -C POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
      "$ipt" -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
    "$ipt" -t mangle -C OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
      "$ipt" -t mangle -A OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
  done

  # XHTTP 节点高端口 UDP QoS 旁路（仅当存在 /etc/xhttp-cdn/node.env 时生效）
  if [[ -f "/etc/xhttp-cdn/node.env" ]] && command -v iptables >/dev/null 2>&1; then
    _hy2_h3=$(grep -E '^HY2_H3_PORT=' /etc/xhttp-cdn/node.env 2>/dev/null | cut -d= -f2 | tr -d "'\"")
    _hy2_obfs=$(grep -E '^HY2_PORT=' /etc/xhttp-cdn/node.env 2>/dev/null | cut -d= -f2 | tr -d "'\"")
    # 端口号在 xh hy2 off 后仍留在 node.env 里，只有节点真的开着才做重定向；
    # 否则每次开机都会把 UDP 443/8446 重新导向已经没人监听的端口（黑洞）。
    _hy2_flag() { grep -qE "^$1=[\"']?true" /etc/xhttp-cdn/node.env 2>/dev/null; }
    _hy2_h3_on=0; _hy2_obfs_on=0
    _hy2_flag FEATURE_HY2 && _hy2_flag FEATURE_HY2_H3 && _hy2_h3_on=1
    _hy2_flag FEATURE_HY2_OBFS && _hy2_obfs_on=1
    if [[ -n "$_hy2_h3" && "$_hy2_h3" != "443" ]]; then
      iptables-save -t nat 2>/dev/null | grep -E '^-[AI] PREROUTING.*--dport 443.*REDIRECT' | while read -r _r; do
        _ra="${_r#-A PREROUTING }"; _ra="${_ra#-I PREROUTING }"
        iptables -t nat -D PREROUTING $_ra 2>/dev/null || true
      done
      [[ "$_hy2_h3_on" -eq 1 ]] && { iptables -t nat -A PREROUTING -p udp --dport 443 -j REDIRECT --to-ports "$_hy2_h3" 2>/dev/null || true; }
    fi
    iptables-save -t nat 2>/dev/null | grep -E '^-[AI] PREROUTING.*--dport 8443.*REDIRECT' | while read -r _r; do
      _ra="${_r#-A PREROUTING }"; _ra="${_ra#-I PREROUTING }"
      iptables -t nat -D PREROUTING $_ra 2>/dev/null || true
    done
    if [[ -n "$_hy2_obfs" && "$_hy2_obfs" != "8446" ]]; then
      iptables-save -t nat 2>/dev/null | grep -E '^-[AI] PREROUTING.*--dport 8446.*REDIRECT' | while read -r _r; do
        _ra="${_r#-A PREROUTING }"; _ra="${_ra#-I PREROUTING }"
        iptables -t nat -D PREROUTING $_ra 2>/dev/null || true
      done
      [[ "$_hy2_obfs_on" -eq 1 ]] && { iptables -t nat -A PREROUTING -p udp --dport 8446 -j REDIRECT --to-ports "$_hy2_obfs" 2>/dev/null || true; }
    fi
  fi
  command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true

  # 收发环形队列拉满与分片卸载（GRO/GSO/TSO）
  if command -v ethtool >/dev/null 2>&1; then
    rx_max=$(ethtool -g "$def_dev" 2>/dev/null | awk '/^RX:/{print $2; exit}')
    tx_max=$(ethtool -g "$def_dev" 2>/dev/null | awk '/^TX:/{print $2; exit}')
    if [[ "$rx_max" =~ ^[0-9]+$ && "$tx_max" =~ ^[0-9]+$ ]]; then
      ethtool -G "$def_dev" rx "$rx_max" tx "$tx_max" >/dev/null 2>&1 && \
        echo "网卡 $def_dev 收发队列已拉满：rx=${rx_max} tx=${tx_max}"
    fi
    ok=""
    ethtool -K "$def_dev" gro on >/dev/null 2>&1 && ok="gro"
    ethtool -K "$def_dev" gso on >/dev/null 2>&1 && ok="${ok:+$ok }gso"
    ethtool -K "$def_dev" tso on >/dev/null 2>&1 && ok="${ok:+$ok }tso"
    [[ -n "$ok" ]] && echo "网卡 $def_dev 已开启分片卸载：${ok}"
  fi
fi

# 3. RPS/RFS 多核均衡 + 按真实 MTU 校准 fq 队列（MTU 1500 -> quantum 3028 / initial_quantum 15140）
cores=$(nproc 2>/dev/null || echo 1)
[[ "$cores" -lt 1 ]] && cores=1
if [[ "$cores" -le 64 ]]; then
  rps_mask=$(printf '%x' $(( (1 << cores) - 1 )))
else
  rps_mask=$(python3 -c "print(hex((1 << $cores) - 1)[2:])" 2>/dev/null || printf '%x' -1)
fi
flow_entries=$((8192 * cores))
want_fq=0
[[ "$(sysctl -n net.core.default_qdisc 2>/dev/null)" == "fq" ]] && command -v tc >/dev/null 2>&1 && want_fq=1

for d in /sys/class/net/*; do
  [[ -e "$d" ]] || continue
  dev=$(basename "$d")
  case "$dev" in
    lo|docker*|veth*|br-*|virbr*|zt*|tailscale*|wg*|tun*|tap*) continue ;;
  esac
  [[ -d "/sys/class/net/$dev/queues" ]] || continue
  num_rx=$(find "/sys/class/net/$dev/queues/" -maxdepth 1 -name 'rx-*' 2>/dev/null | wc -l)
  [[ "$num_rx" -le 0 ]] && num_rx=1
  if [[ "$cores" -gt 1 ]]; then
    for rxq in /sys/class/net/"$dev"/queues/rx-*/rps_cpus; do
      [[ -f "$rxq" ]] && echo "$rps_mask" > "$rxq" 2>/dev/null || true
    done
    for rxq_cnt in /sys/class/net/"$dev"/queues/rx-*/rps_flow_cnt; do
      [[ -f "$rxq_cnt" ]] && echo "$((flow_entries / num_rx))" > "$rxq_cnt" 2>/dev/null || true
    done
  fi
  if [[ "$want_fq" -eq 1 ]]; then
    dev_mtu=$(cat "/sys/class/net/$dev/mtu" 2>/dev/null || echo 1500)
    [[ "$dev_mtu" =~ ^[0-9]+$ ]] || dev_mtu=1500
    fq_q=$(( (dev_mtu + 14) * 2 ))
    fq_iq=$(( (dev_mtu + 14) * 10 ))
    fq_opts="limit 20480 flow_limit 4096 quantum ${fq_q} initial_quantum ${fq_iq} orphan_mask 1023"
    num_tx=$(find "/sys/class/net/$dev/queues/" -maxdepth 1 -name 'tx-*' 2>/dev/null | wc -l)
    if [[ "$num_tx" -gt 1 ]]; then
      tc qdisc replace dev "$dev" root handle 1: mq 2>/dev/null || true
      for i in $(seq 1 "$num_tx"); do
        tc qdisc replace dev "$dev" parent 1:$i fq $fq_opts 2>/dev/null || true
      done
    else
      tc qdisc replace dev "$dev" root fq $fq_opts 2>/dev/null || true
    fi
  fi
done
exit 0
NICTUNEEOF
  chmod 755 "$UNIFIED_NIC_BIN"
}

unified_install_nic_tune() {
  local svc_type; svc_type=$(unified_service_type)
  local nic; nic=$(unified_default_nic)
  [[ -n "$nic" && -d "${SB_HOME:-/root/sbbox}" ]] && echo "$nic" > "${SB_HOME:-/root/sbbox}/nic" 2>/dev/null || true

  unified_write_nic_script || { warn "写入 ${UNIFIED_NIC_BIN} 失败，跳过网卡层调优"; return 0; }
  local line
  "$UNIFIED_NIC_BIN" 2>/dev/null | while IFS= read -r line; do [[ -n "$line" ]] && info "$line"; done

  if [[ "$svc_type" == "systemd" ]]; then
    cat > "/etc/systemd/system/${UNIFIED_NIC_UNIT}" <<NICUNITEOF
# 由统一调优 (xh tuning on / sbbox tune on) 生成，回滚时自动移除
[Unit]
Description=Unified NIC Runtime Tuning (fq qdisc, initcwnd, MTU 1500, offload, RPS)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${UNIFIED_NIC_BIN}

[Install]
WantedBy=multi-user.target
NICUNITEOF
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now "$UNIFIED_NIC_UNIT" >/dev/null 2>&1 \
      && info "网卡层调优已挂开机自启并激活（${UNIFIED_NIC_UNIT}：MTU1500 / fq / initcwnd 20 initrwnd 32 / RPS）" \
      || warn "启用 ${UNIFIED_NIC_UNIT} 失败"
  elif [[ -d /etc/local.d ]]; then
    ln -sf "$UNIFIED_NIC_BIN" "$UNIFIED_NIC_OPENRC" 2>/dev/null || true
  fi
  [[ -d "${SB_HOME:-/root/sbbox}" ]] && date +%s > "${SB_HOME:-/root/sbbox}/nic_tuned" 2>/dev/null || true
}

unified_install_zram() {
  local zram_size="${1:-4G}"
  local svc_type; svc_type=$(unified_service_type)
  command -v zramctl >/dev/null 2>&1 || return 0
  modinfo zram >/dev/null 2>&1 || return 0

  install -d -m 755 "$(dirname "$UNIFIED_ZRAM_BIN")" 2>/dev/null || true
  cat > "$UNIFIED_ZRAM_BIN" <<ZRAMEOF
#!/usr/bin/env bash
# 由统一调优 (xh tuning on / sbbox tune on) 生成：ZRAM 压缩内存 Swap（优先于磁盘 swap）
set -euo pipefail

ZRAM_SIZE="\${ZRAM_SIZE:-${zram_size}}"
ZRAM_ALGO="\${ZRAM_ALGO:-zstd}"
ZRAM_PRIO="\${ZRAM_PRIO:-100}"

case "\${1:-start}" in
  start)
    modprobe zram
    if swapon --show=NAME --noheadings | grep -q '^/dev/zram'; then
      exit 0
    fi
    if [ ! -b /dev/zram0 ] && [ -r /sys/class/zram-control/hot_add ]; then
      cat /sys/class/zram-control/hot_add >/dev/null 2>&1 || true
      udevadm settle --timeout=5 2>/dev/null || sleep 1
    fi
    dev=""
    for algo in "\$ZRAM_ALGO" lz4 lzo-rle; do
      if dev=\$(zramctl --find --algorithm "\$algo" --size "\$ZRAM_SIZE" 2>/dev/null); then
        break
      fi
    done
    if [ -z "\$dev" ]; then
      dev=\$(zramctl --find --size "\$ZRAM_SIZE")
    fi
    mkswap -L zram0 "\$dev" >/dev/null
    swapon -p "\$ZRAM_PRIO" "\$dev"
    ;;
  stop)
    for dev in \$(swapon --show=NAME --noheadings | grep '^/dev/zram' || true); do
      swapoff "\$dev" 2>/dev/null || true
      zramctl --reset "\$dev" 2>/dev/null || true
    done
    ;;
  *)
    echo "Usage: \$0 {start|stop}" >&2
    exit 1
    ;;
esac
ZRAMEOF
  chmod 755 "$UNIFIED_ZRAM_BIN"

  if [[ "$svc_type" == "systemd" ]]; then
    cat > "/etc/systemd/system/${UNIFIED_ZRAM_UNIT}" <<UNITEOF
# 由统一调优 (xh tuning on / sbbox tune on) 生成
[Unit]
Description=Compressed ZRAM Swap (${zram_size} zstd, high priority)
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${UNIFIED_ZRAM_BIN} start
ExecStop=${UNIFIED_ZRAM_BIN} stop

[Install]
WantedBy=swap.target
UNITEOF
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now "$UNIFIED_ZRAM_UNIT" >/dev/null 2>&1 \
      && info "ZRAM 压缩交换已启用（${zram_size} zstd，优先级 100 → ${UNIFIED_ZRAM_UNIT}）" \
      || warn "启用 ZRAM 失败（容器或内核不支持时可忽略）"
  else
    "$UNIFIED_ZRAM_BIN" start >/dev/null 2>&1 || true
  fi
}

unified_tune_host_extras() {
  local svc_type; svc_type=$(unified_service_type)

  # 1. 根分区 ext4 noatime（减少读文件触发的元数据写入）
  if [[ -f /etc/fstab ]] && mount | grep -q ' on / type ext4 '; then
    if ! awk '$1 !~ /^#/ && $2 == "/" && $3 == "ext4" {print $4}' /etc/fstab | grep -qw noatime; then
      awk '
        $1 !~ /^#/ && $2 == "/" && $3 == "ext4" {
          if ($4 == "defaults") $4 = "noatime";
          else $4 = "noatime," $4;
        }
        { print }
      ' /etc/fstab > /etc/fstab.unified.tmp && mv /etc/fstab.unified.tmp /etc/fstab
    fi
    mount -o remount,noatime / >/dev/null 2>&1 && info "根分区 / 已启用 noatime 挂载选项" || true
  fi

  # 2. journald 日志容量与刷盘频率优化
  if [[ "$svc_type" == "systemd" ]]; then
    install -d -m 755 /etc/systemd/journald.conf.d 2>/dev/null || true
    cat > "$UNIFIED_JOURNALD_CONF" <<'EOF'
# 由统一调优 (xh tuning on / sbbox tune on) 生成
[Journal]
SystemMaxUse=200M
RuntimeMaxUse=64M
MaxRetentionSec=14day
Compress=yes
SyncIntervalSec=30s
RateLimitIntervalSec=30s
RateLimitBurst=5000
EOF
    systemctl restart systemd-journald >/dev/null 2>&1 || true
    info "已优化 journald 日志策略 → ${UNIFIED_JOURNALD_CONF} (上限 200M / 14天)"
  fi

  # 3. DNS 快速故障切换（保留现有 nameserver 与 +i 保护）
  if [[ -f /etc/resolv.conf ]] && ! grep -qE '^[[:space:]]*options[[:space:]]+' /etc/resolv.conf; then
    local was_immutable=0
    if command -v lsattr >/dev/null 2>&1 && lsattr /etc/resolv.conf 2>/dev/null | awk '{print $1}' | grep -q 'i'; then
      was_immutable=1
      chattr -i /etc/resolv.conf 2>/dev/null || true
    fi
    echo "options edns0 timeout:1 attempts:2" >> /etc/resolv.conf 2>/dev/null || true
    [[ "$was_immutable" -eq 1 ]] && chattr +i /etc/resolv.conf 2>/dev/null || true
    info "已为 /etc/resolv.conf 追加快速故障切换选项 (edns0 timeout:1 attempts:2)"
  fi

  # 4. SSH 响应与保活优化（UseDNS no）
  if [[ -d /etc/ssh/sshd_config.d ]] && command -v sshd >/dev/null 2>&1; then
    cat > "$UNIFIED_SSHD_CONF" <<'EOF'
# 由统一调优 (xh tuning on / sbbox tune on) 生成
UseDNS no
TCPKeepAlive yes
EOF
    if sshd -t >/dev/null 2>&1; then
      [[ "$svc_type" == "systemd" ]] && (systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || true)
      info "已应用 SSH 优化 → ${UNIFIED_SSHD_CONF} (UseDNS no)"
    else
      rm -f "$UNIFIED_SSHD_CONF"
      warn "sshd -t 校验未通过，已跳过 SSH drop-in"
    fi
  fi

  # 5. SSH 防爆破（仅在已安装 fail2ban 时；不改认证方式，密码登录照常可用）
  #    默认 5 次/10 分钟、封 1 小时的门槛对持续字典爆破太松：3 次/1 小时即封 24 小时，
  #    再犯按 2 倍递增，上限 4 周。误封自己可执行 fail2ban-client unban <IP>。
  if command -v fail2ban-client >/dev/null 2>&1 && [[ -d /etc/fail2ban/jail.d ]]; then
    cat > "$UNIFIED_F2B_CONF" <<'EOF'
# 由统一调优 (xh tuning on / sbbox tune on) 生成，回滚时自动移除
[sshd]
maxretry = 3
findtime = 1h
bantime  = 24h
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 4w
EOF
    if fail2ban-client -t >/dev/null 2>&1; then
      fail2ban-client reload >/dev/null 2>&1 || true
      info "已收紧 fail2ban sshd 规则 → ${UNIFIED_F2B_CONF} (3 次/1h 封 24h，递增上限 4 周)"
    else
      rm -f "$UNIFIED_F2B_CONF"
      warn "fail2ban 配置校验未通过，已跳过 sshd 收紧"
    fi
  fi
}

unified_install_service_dropins() {
  local cpu_cores="$1" mem_mb="$2"
  local svc_type; svc_type=$(unified_service_type)
  [[ "$svc_type" == "systemd" ]] || return 0

  local dropin="10-unified-tuning.conf"
  # GOMEMLIMIT 是每个进程各自的软上限，不是全机共享额度：xray、sbbox、hysteria-server 往往同时在跑，
  # 旧算法给每个都写 75% 内存，合计远超物理内存，等于没设（24G 机器上两个核心各 17984MiB）。
  # 改为每个代理核心 30%（小内存机 35%）并封顶 4096MiB，辅助进程 15% 封顶 2048MiB；
  # 正常运行时每个核心只占几十 MB，这个值只在连接泄漏等异常膨胀时让 GC 提早介入、避开 OOM。
  local gomem_proxy="" gomem_aux="" _gp _ga
  if [[ "$mem_mb" -gt 0 ]]; then
    if [[ "$mem_mb" -lt 2048 ]]; then
      _gp=$((mem_mb * 35 / 100)); _ga=$((mem_mb * 20 / 100))
    else
      _gp=$((mem_mb * 30 / 100)); _ga=$((mem_mb * 15 / 100))
    fi
    [[ "$_gp" -gt 4096 ]] && _gp=4096
    [[ "$_ga" -gt 2048 ]] && _ga=2048
    gomem_proxy="Environment=\"GOMEMLIMIT=${_gp}MiB\""
    gomem_aux="Environment=\"GOMEMLIMIT=${_ga}MiB\""
  fi

  local units=(xray nginx hysteria-server sing-box sbbox sb)
  local unit dir extra_env gomem_line applied_units=()
  for unit in "${units[@]}"; do
    dir="/etc/systemd/system/${unit}.service.d"
    if systemctl list-unit-files "${unit}.service" 2>/dev/null | grep -q "^${unit}\.service" || [[ -f "/etc/systemd/system/${unit}.service" ]]; then
      install -d -m 755 "$dir" 2>/dev/null || continue
      extra_env='Environment="GODEBUG=madvdontneed=1"'
      gomem_line="$gomem_proxy"
      local go_block="" pre_block=""
      if [[ "$unit" == "xray" || "$unit" == "sbbox" ]]; then
        extra_env='Environment="GODEBUG=netdns=go,madvdontneed=1"'
      elif [[ "$unit" == "sb" ]]; then
        gomem_line="$gomem_aux"
      fi
      if [[ "$unit" == "xray" ]]; then
        pre_block=$'ExecStartPre=-/bin/rm -f /run/xray/xhttp.sock /run/xray/xhttp-sr.sock\n'
      fi
      # nginx 不是 Go 程序，GOMEMLIMIT / GOGC / GOMAXPROCS / GODEBUG 对它无意义，不写
      if [[ "$unit" != "nginx" ]]; then
        go_block=$(printf 'Environment="GOGC=200"\nEnvironment="GOMAXPROCS=%s"\n%s\n%s' "$cpu_cores" "$extra_env" "$gomem_line")
      fi
      cat > "${dir}/${dropin}" <<DROPINEOF || warn "写入 ${unit} drop-in 失败"
# 由统一调优 (xh tuning on / sbbox tune on) 生成，回滚时自动移除。
# 不触碰用户自定义的 override.conf。
[Unit]
StartLimitIntervalSec=0
# 等网络真正就绪再启动：只等 network.target 时开机地址常未配好，出站 DNS / ACME 会瞬间失败
Wants=network-online.target
After=network-online.target

[Service]
${pre_block}Restart=always
RestartSec=2
LimitNOFILE=1048576
LimitNPROC=infinity
LimitMEMLOCK=infinity
OOMScoreAdjust=-500
Nice=-10
${go_block}
DROPINEOF
      applied_units+=("$unit")
    fi
  done
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [[ "${#applied_units[@]}" -gt 0 ]]; then
    info "已为服务写入统一 systemd drop-in (${applied_units[*]} → ${dropin})"
  fi
}

unified_tuning_on() {
  local caller="${1:-unified}"
  local SYSCTL_APPLIED=() SYSCTL_SKIPPED=() TUNING_BBR_OK=false
  local MEM_MB CPU_CORES ARCH PAGE_SIZE MEM_PAGES
  local TUNE_TIER SOCK_MEM_MAX TCP_MEM_MAX SOCK_MEM_DEF UDP_MEM_MIN
  local TCP_RMEM_DEF TCP_WMEM_DEF NETDEV_BACKLOG CONNTRACK_MAX NETDEV_BUDGET NETDEV_BUDGET_USECS OPTMEM_MAX
  local MIN_FREE_KB DIRTY_BG_BYTES DIRTY_BYTES ZRAM_SIZE
  local TCP_MEM_VAL UDP_MEM_VAL
  local BEFORE_QDISC BEFORE_CC BEFORE_RMEM BEFORE_NOFILE AVAILABLE_CC

  _u_try_sysctl() {
    if sysctl -w "${1}=${2}" >/dev/null 2>&1; then
      SYSCTL_APPLIED+=("${1} = ${2}")
    else
      SYSCTL_SKIPPED+=("$1")
    fi
  }

  # 先清理历史/冲突文件（保证单一真相来源）
  unified_cleanup_legacy

  # ---------- 机型探测 ----------
  MEM_MB=$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
  CPU_CORES=$(nproc 2>/dev/null || echo 1)
  ARCH=$(uname -m 2>/dev/null || echo unknown)
  PAGE_SIZE=$(getconf PAGESIZE 2>/dev/null || echo 4096)
  MEM_PAGES=$(awk -v ps="$PAGE_SIZE" '/^MemTotal:/{printf "%d", $2*1024/ps}' /proc/meminfo 2>/dev/null || echo 262144)

  if [[ "$MEM_MB" -ge 16384 ]]; then
    TUNE_TIER="large"
    SOCK_MEM_MAX=67108864; TCP_MEM_MAX=67108864
    SOCK_MEM_DEF=4194304;  UDP_MEM_MIN=131072
    TCP_RMEM_DEF=524288;   TCP_WMEM_DEF=524288
    NETDEV_BACKLOG=32768;  CONNTRACK_MAX=1048576
    NETDEV_BUDGET=1200;    NETDEV_BUDGET_USECS=4000; OPTMEM_MAX=524288
    MIN_FREE_KB=131072;    DIRTY_BG_BYTES=67108864;  DIRTY_BYTES=268435456; ZRAM_SIZE="4G"
    TCP_MEM_VAL="$(( MEM_PAGES * 12 / 100 )) $(( MEM_PAGES * 20 / 100 )) $(( MEM_PAGES * 33 / 100 ))"
    UDP_MEM_VAL="$(( MEM_PAGES * 4 / 100 )) $(( MEM_PAGES * 8 / 100 )) $(( MEM_PAGES * 16 / 100 ))"
  elif [[ "$MEM_MB" -ge 4096 ]]; then
    TUNE_TIER="medium"
    SOCK_MEM_MAX=67108864; TCP_MEM_MAX=67108864
    SOCK_MEM_DEF=2097152;  UDP_MEM_MIN=131072
    TCP_RMEM_DEF=262144;   TCP_WMEM_DEF=262144
    NETDEV_BACKLOG=32768;  CONNTRACK_MAX=262144
    NETDEV_BUDGET=1200;    NETDEV_BUDGET_USECS=4000; OPTMEM_MAX=262144
    MIN_FREE_KB=65536;     DIRTY_BG_BYTES=33554432;  DIRTY_BYTES=134217728; ZRAM_SIZE="2G"
    TCP_MEM_VAL="$(( MEM_PAGES * 10 / 100 )) $(( MEM_PAGES * 18 / 100 )) $(( MEM_PAGES * 28 / 100 ))"
    UDP_MEM_VAL="$(( MEM_PAGES * 4 / 100 )) $(( MEM_PAGES * 7 / 100 )) $(( MEM_PAGES * 12 / 100 ))"
  elif [[ "$MEM_MB" -ge 1536 ]]; then
    TUNE_TIER="entry"
    SOCK_MEM_MAX=33554432; TCP_MEM_MAX=16777216
    SOCK_MEM_DEF=262144;   UDP_MEM_MIN=32768
    TCP_RMEM_DEF=131072;   TCP_WMEM_DEF=131072
    NETDEV_BACKLOG=16384;  CONNTRACK_MAX=65536
    NETDEV_BUDGET="";      NETDEV_BUDGET_USECS="";   OPTMEM_MAX=65536
    MIN_FREE_KB=32768;     DIRTY_BG_BYTES=16777216;  DIRTY_BYTES=67108864;  ZRAM_SIZE="1G"
    TCP_MEM_VAL="$(( MEM_PAGES * 6 / 100 )) $(( MEM_PAGES * 10 / 100 )) $(( MEM_PAGES * 16 / 100 ))"
    UDP_MEM_VAL="$(( MEM_PAGES * 3 / 100 )) $(( MEM_PAGES * 5 / 100 )) $(( MEM_PAGES * 8 / 100 ))"
  else
    TUNE_TIER="small"
    SOCK_MEM_MAX=8388608;  TCP_MEM_MAX=4194304
    SOCK_MEM_DEF=131072;   UDP_MEM_MIN=16384
    TCP_RMEM_DEF=87380;    TCP_WMEM_DEF=65536
    NETDEV_BACKLOG=4096;   CONNTRACK_MAX=0
    NETDEV_BUDGET="";      NETDEV_BUDGET_USECS="";   OPTMEM_MAX=65536
    MIN_FREE_KB="";        DIRTY_BG_BYTES=8388608;   DIRTY_BYTES=33554432;  ZRAM_SIZE="512M"
    TCP_MEM_VAL="$(( MEM_PAGES * 4 / 100 )) $(( MEM_PAGES * 6 / 100 )) $(( MEM_PAGES * 8 / 100 ))"
    UDP_MEM_VAL="$(( MEM_PAGES * 1 / 100 )) $(( MEM_PAGES * 2 / 100 )) $(( MEM_PAGES * 3 / 100 ))"
  fi

  info "统一调优引擎 (${caller}) | 机型: ${CPU_CORES} 核 / ${MEM_MB} MB / ${ARCH} → 档位 ${TUNE_TIER}"

  BEFORE_QDISC=$(sysctl_get net.core.default_qdisc)
  BEFORE_CC=$(sysctl_get net.ipv4.tcp_congestion_control)
  BEFORE_RMEM=$(sysctl_get net.core.rmem_max)
  BEFORE_NOFILE=$(ulimit -n 2>/dev/null || echo unknown)

  if [[ -n "${STATE_DIR:-}" ]]; then
    install -d -m 700 "$STATE_DIR" 2>/dev/null || true
    sysctl -a > "${STATE_DIR}/sysctl-before.txt" 2>/dev/null || true
  fi

  # ---------- 1. 拥塞控制与低延迟发包 (BBR + FQ) ----------
  AVAILABLE_CC=$(sysctl_get net.ipv4.tcp_available_congestion_control)
  if ! echo "$AVAILABLE_CC" | grep -qw bbr; then
    modprobe tcp_bbr >/dev/null 2>&1 || true
    AVAILABLE_CC=$(sysctl_get net.ipv4.tcp_available_congestion_control)
  fi
  if echo "$AVAILABLE_CC" | grep -qw bbr; then
    TUNING_BBR_OK=true
    _u_try_sysctl net.core.default_qdisc fq
    _u_try_sysctl net.ipv4.tcp_congestion_control bbr
  else
    warn "当前内核不提供 BBR（可用算法: ${AVAILABLE_CC:-未知}），保持默认拥塞控制"
  fi

  _u_try_sysctl net.ipv4.tcp_notsent_lowat 131072
  _u_try_sysctl net.ipv4.tcp_limit_output_bytes 1048576
  _u_try_sysctl net.ipv4.tcp_slow_start_after_idle 0
  _u_try_sysctl net.ipv4.tcp_no_metrics_save 1
  _u_try_sysctl net.ipv4.tcp_autocorking 0
  _u_try_sysctl net.ipv4.tcp_mtu_probing 1
  _u_try_sysctl net.ipv4.tcp_fastopen 3
  _u_try_sysctl net.ipv4.tcp_sack 1
  _u_try_sysctl net.ipv4.tcp_dsack 1
  _u_try_sysctl net.ipv4.tcp_timestamps 1
  _u_try_sysctl net.ipv4.tcp_window_scaling 1
  _u_try_sysctl net.ipv4.tcp_adv_win_scale 1
  _u_try_sysctl net.ipv4.tcp_frto 2
  _u_try_sysctl net.ipv4.tcp_early_retrans 3
  _u_try_sysctl net.ipv4.tcp_ecn 0
  _u_try_sysctl net.ipv4.tcp_ecn_fallback 1
  _u_try_sysctl net.ipv4.tcp_comp_sack_nr 44
  _u_try_sysctl net.ipv4.tcp_comp_sack_delay_ns 1000000

  # ---------- 2. Socket 缓冲与全局内存水位 ----------
  _u_try_sysctl net.core.rmem_max "$SOCK_MEM_MAX"
  _u_try_sysctl net.core.wmem_max "$SOCK_MEM_MAX"
  _u_try_sysctl net.core.rmem_default "$SOCK_MEM_DEF"
  _u_try_sysctl net.core.wmem_default "$SOCK_MEM_DEF"
  _u_try_sysctl net.core.optmem_max "$OPTMEM_MAX"
  _u_try_sysctl net.ipv4.tcp_rmem "4096 ${TCP_RMEM_DEF} ${TCP_MEM_MAX}"
  _u_try_sysctl net.ipv4.tcp_wmem "4096 ${TCP_WMEM_DEF} ${TCP_MEM_MAX}"
  _u_try_sysctl net.ipv4.udp_rmem_min "$UDP_MEM_MIN"
  _u_try_sysctl net.ipv4.udp_wmem_min "$UDP_MEM_MIN"
  _u_try_sysctl net.ipv4.tcp_mem "$TCP_MEM_VAL"
  _u_try_sysctl net.ipv4.udp_mem "$UDP_MEM_VAL"

  # ---------- 3. 软中断与连接队列 ----------
  _u_try_sysctl net.core.netdev_max_backlog "$NETDEV_BACKLOG"
  if [[ -n "$NETDEV_BUDGET" ]]; then
    _u_try_sysctl net.core.netdev_budget "$NETDEV_BUDGET"
    _u_try_sysctl net.core.netdev_budget_usecs "$NETDEV_BUDGET_USECS"
  fi
  _u_try_sysctl net.core.somaxconn 65535
  _u_try_sysctl net.ipv4.tcp_max_syn_backlog "$NETDEV_BACKLOG"
  _u_try_sysctl net.ipv4.tcp_max_tw_buckets 131072
  _u_try_sysctl net.ipv4.tcp_max_orphans 65536
  [[ "$CPU_CORES" -gt 1 ]] && _u_try_sysctl net.core.rps_sock_flow_entries "$((8192 * CPU_CORES))"

  # ---------- 4. 连接回收、保活与超时 ----------
  _u_try_sysctl net.ipv4.tcp_syncookies 1
  _u_try_sysctl net.ipv4.tcp_tw_reuse 1
  _u_try_sysctl net.ipv4.tcp_rfc1337 1
  _u_try_sysctl net.ipv4.tcp_fin_timeout 15
  _u_try_sysctl net.ipv4.tcp_keepalive_time 60
  _u_try_sysctl net.ipv4.tcp_keepalive_intvl 10
  _u_try_sysctl net.ipv4.tcp_keepalive_probes 6
  _u_try_sysctl net.ipv4.tcp_retries2 12
  _u_try_sysctl net.ipv4.tcp_syn_retries 4
  _u_try_sysctl net.ipv4.tcp_synack_retries 3

  # ---------- 5. 临时端口段与全量服务监听端口保护 ----------
  _u_try_sysctl net.ipv4.ip_local_port_range "10000 65000"
  local _base_ports="8001-8004,8443,8445-8447,10489,10723,10800-10809,11801-11806,13547,16387,17781,18048,18448,18793,19142,23106,25742,27295,27668,27802,28443,29390,29879,38969,62808"
  local _sb_ports="" _pf
  for _pf in "${SB_HOME:-/root/sbbox}"/port_* "${SB_HOME:-/root/sbbox}"/subport "${SB_HOME:-/root/sbbox}"/api_port; do
    [[ -f "$_pf" ]] && _sb_ports="${_sb_ports},$(tr -dc '0-9' < "$_pf")"
  done
  local _live_ports; _live_ports=$(unified_collect_listening_ports)
  local _cur_ports; _cur_ports=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)
  local _merged_ports; _merged_ports=$(unified_merge_port_lists "$_base_ports" "$_sb_ports" "$_live_ports" "$_cur_ports")
  [[ -n "$_merged_ports" ]] && _u_try_sysctl net.ipv4.ip_local_reserved_ports "$_merged_ports"

  # ---------- 6. 安全与连接跟踪 ----------
  _u_try_sysctl fs.suid_dumpable 0
  _u_try_sysctl kernel.core_pattern core
  _u_try_sysctl net.ipv4.icmp_echo_ignore_broadcasts 1
  _u_try_sysctl net.ipv4.icmp_ignore_bogus_error_responses 1
  _u_try_sysctl net.ipv4.conf.all.accept_redirects 0
  _u_try_sysctl net.ipv4.conf.default.accept_redirects 0
  _u_try_sysctl net.ipv6.conf.all.accept_redirects 0
  _u_try_sysctl net.ipv6.conf.default.accept_redirects 0
  _u_try_sysctl net.ipv4.conf.all.send_redirects 0
  _u_try_sysctl net.ipv4.conf.default.send_redirects 0
  local _rd_if; _rd_if=$(unified_default_nic)
  [[ -n "$_rd_if" ]] && _u_try_sysctl "net.ipv4.conf.${_rd_if//./\/}.send_redirects" 0

  if [[ "$CONNTRACK_MAX" -gt 0 ]] && modprobe nf_conntrack 2>/dev/null; then
    echo "nf_conntrack" > "$UNIFIED_CONNTRACK_MOD" 2>/dev/null || true
  fi
  if [[ "$CONNTRACK_MAX" -gt 0 && -r /proc/sys/net/netfilter/nf_conntrack_max ]]; then
    _u_try_sysctl net.netfilter.nf_conntrack_max "$CONNTRACK_MAX"
    _u_try_sysctl net.netfilter.nf_conntrack_tcp_timeout_established 3600
    _u_try_sysctl net.netfilter.nf_conntrack_tcp_timeout_time_wait 30
    _u_try_sysctl net.netfilter.nf_conntrack_tcp_timeout_close_wait 15
    _u_try_sysctl net.netfilter.nf_conntrack_tcp_timeout_fin_wait 15
    _u_try_sysctl net.netfilter.nf_conntrack_udp_timeout 60
    _u_try_sysctl net.netfilter.nf_conntrack_udp_timeout_stream 300
  fi

  # ---------- 7. 虚拟内存、磁盘回写与内核自愈 ----------
  _u_try_sysctl vm.overcommit_memory 0
  if [[ "$MEM_MB" -ge 4096 ]]; then _u_try_sysctl vm.swappiness 10; else _u_try_sysctl vm.swappiness 30; fi
  _u_try_sysctl vm.vfs_cache_pressure 50
  _u_try_sysctl vm.dirty_background_bytes "$DIRTY_BG_BYTES"
  _u_try_sysctl vm.dirty_bytes "$DIRTY_BYTES"
  [[ -n "$MIN_FREE_KB" ]] && _u_try_sysctl vm.min_free_kbytes "$MIN_FREE_KB"
  _u_try_sysctl kernel.sched_autogroup_enabled 0
  _u_try_sysctl kernel.panic 10
  _u_try_sysctl kernel.panic_on_oops 0

  # ---------- 8. 文件句柄 ----------
  _u_try_sysctl fs.file-max 1048576
  _u_try_sysctl fs.nr_open 1048576

  # ---------- 落盘 sysctl ----------
  if [[ "${#SYSCTL_APPLIED[@]}" -gt 0 ]]; then
    {
      echo "# 统一本机与网络流控调优（由 xh tuning on / sbbox tune on 共同维护）"
      echo "# 生成来源: ${caller} | 档位: ${TUNE_TIER} (${CPU_CORES}C / ${MEM_MB}MB / ${ARCH})"
      echo "# 回滚命令: xh tuning off 或 sbbox tune off"
      printf '%s\n' "${SYSCTL_APPLIED[@]}"
    } > "$UNIFIED_SYSCTL_CONF" 2>/dev/null || warn "写入 ${UNIFIED_SYSCTL_CONF} 失败"
    sysctl --system >/dev/null 2>&1 || sysctl -p "$UNIFIED_SYSCTL_CONF" >/dev/null 2>&1 || \
      warn "sysctl 重载失败，参数已在运行时生效"
    info "已应用 ${#SYSCTL_APPLIED[@]} 项内核参数 → ${UNIFIED_SYSCTL_CONF}"
  else
    warn "当前环境不允许修改 sysctl（可能为受限容器）"
  fi
  [[ "${#SYSCTL_SKIPPED[@]}" -gt 0 ]] && warn "以下内核参数不支持或只读，已跳过: ${SYSCTL_SKIPPED[*]}"

  # ---------- limits.d + systemd 全局限额 ----------
  if [[ "${OS_ID:-}" != "alpine" && -d /etc/security/limits.d ]]; then
    cat > "$UNIFIED_LIMITS_CONF" <<'LIMITSEOF' 2>/dev/null || warn "写入 ${UNIFIED_LIMITS_CONF} 失败"
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
LIMITSEOF
    info "已写入句柄上限 → ${UNIFIED_LIMITS_CONF}"
  fi
  unified_align_default_nofile

  # ---------- 网卡运行时调优 + ZRAM + 磁盘/日志/DNS/SSH + 服务 drop-in ----------
  unified_install_nic_tune
  unified_install_zram "$ZRAM_SIZE"
  unified_tune_host_extras
  unified_install_service_dropins "$CPU_CORES" "$MEM_MB"

  # ---------- Before / After ----------
  local _buf_mb=$(( SOCK_MEM_MAX / 1048576 ))
  echo ""
  echo -e "${CYAN}[+] 统一流控与本机调优 Before / After${NC}"
  echo -e "  推荐缓冲区上限：          ${GREEN}${_buf_mb}MB${NC}"
  echo -e "  队列算法：                ${GREEN}$(sysctl_get net.core.default_qdisc)${NC}"
  echo -e "  拥塞控制：                ${GREEN}$(sysctl_get net.ipv4.tcp_congestion_control) (BBR $(unified_detect_bbr_version))${NC}"
  echo -e "  tcp_rmem:                 ${GREEN}$(sysctl_get net.ipv4.tcp_rmem)${NC}"
  echo -e "  tcp_wmem:                 ${GREEN}$(sysctl_get net.ipv4.tcp_wmem)${NC}"
  echo -e "  tcp_notsent_lowat:        ${GREEN}$(sysctl_get net.ipv4.tcp_notsent_lowat)${NC}"
  echo -e "  tcp_limit_output_bytes:   ${GREEN}$(sysctl_get net.ipv4.tcp_limit_output_bytes)${NC}"
  echo -e "  vm.overcommit_memory:     ${GREEN}$(sysctl_get vm.overcommit_memory)${NC}"
  echo -e "  ZRAM Swap:                ${GREEN}$(swapon --show=NAME,SIZE,PRIO --noheadings 2>/dev/null | grep zram || echo 未启用)${NC}"
  printf '  %-28s %-18s -> %s\n' "net.core.default_qdisc"          "${BEFORE_QDISC:-n/a}" "$(sysctl_get net.core.default_qdisc)"
  printf '  %-28s %-18s -> %s\n' "net.ipv4.tcp_congestion_control" "${BEFORE_CC:-n/a}"    "$(sysctl_get net.ipv4.tcp_congestion_control)"
  printf '  %-28s %-18s -> %s\n' "net.core.rmem_max"               "${BEFORE_RMEM:-n/a}"  "$(sysctl_get net.core.rmem_max)"
  printf '  %-28s %-18s -> %s\n' "ulimit -n (当前 shell)"          "${BEFORE_NOFILE}"     "重新登录后生效: 1048576"
  echo ""
  info "BBR: ${TUNING_BBR_OK}；配置文件: ${UNIFIED_SYSCTL_CONF}；回滚: xh tuning off 或 sbbox tune off"
}

unified_tuning_off() {
  local svc_type; svc_type=$(unified_service_type)
  info "正在回滚统一调优配置 (xh tuning & sbbox tune)……"

  local nic; nic=$(unified_default_nic)
  if [[ -n "$nic" ]] && command -v tc >/dev/null 2>&1; then
    tc qdisc del dev "$nic" root >/dev/null 2>&1 && info "网卡 ${nic} 队列规则已交还系统默认" || true
  fi

  # 移除网卡调优服务与脚本
  if [[ -f "/etc/systemd/system/${UNIFIED_NIC_UNIT}" ]]; then
    [[ "$svc_type" == "systemd" ]] && systemctl disable "$UNIFIED_NIC_UNIT" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${UNIFIED_NIC_UNIT}"
  fi
  rm -f "$UNIFIED_NIC_BIN" "$UNIFIED_NIC_OPENRC"

  # 停止并移除 ZRAM 服务
  if [[ -f "/etc/systemd/system/${UNIFIED_ZRAM_UNIT}" ]]; then
    [[ "$svc_type" == "systemd" ]] && systemctl disable --now "$UNIFIED_ZRAM_UNIT" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${UNIFIED_ZRAM_UNIT}"
  fi
  [[ -x "$UNIFIED_ZRAM_BIN" ]] && "$UNIFIED_ZRAM_BIN" stop >/dev/null 2>&1 || true
  rm -f "$UNIFIED_ZRAM_BIN"

  # 移除统一配置与旧遗留文件
  rm -f "$UNIFIED_SYSCTL_CONF" "$UNIFIED_LIMITS_CONF" "$UNIFIED_CONNTRACK_MOD" \
        "$UNIFIED_SYSTEMD_GLOBAL" "$UNIFIED_JOURNALD_CONF" "$UNIFIED_SSHD_CONF" 2>/dev/null || true
  if [[ -f "$UNIFIED_F2B_CONF" ]]; then
    rm -f "$UNIFIED_F2B_CONF"
    command -v fail2ban-client >/dev/null 2>&1 && fail2ban-client reload >/dev/null 2>&1 || true
  fi
  rmdir /etc/systemd/system.conf.d /etc/systemd/journald.conf.d 2>/dev/null || true
  rm -f "${SB_HOME:-/root/sbbox}/nic" "${SB_HOME:-/root/sbbox}/nic_tuned" 2>/dev/null || true

  local d
  for d in /etc/systemd/system/xray.service.d \
           /etc/systemd/system/nginx.service.d \
           /etc/systemd/system/hysteria-server.service.d \
           /etc/systemd/system/sing-box.service.d \
           /etc/systemd/system/sbbox.service.d \
           /etc/systemd/system/sb.service.d; do
    rm -f "${d}/10-unified-tuning.conf" 2>/dev/null || true
    rmdir "$d" 2>/dev/null || true
  done

  unified_cleanup_legacy

  if [[ "$svc_type" == "systemd" ]]; then
    systemctl daemon-reexec >/dev/null 2>&1 || true
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl restart systemd-journald >/dev/null 2>&1 || true
    (sshd -t >/dev/null 2>&1 && (systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1)) || true
  fi
  sysctl --system >/dev/null 2>&1 || true
  info "已移除全部统一调优配置（运行时内核参数需重启系统彻底恢复默认值）"
}

unified_tuning_show() {
  local MEM_MB CPU_CORES ARCH TUNE_TIER buf_mb
  MEM_MB=$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)
  CPU_CORES=$(nproc 2>/dev/null || echo 1)
  ARCH=$(uname -m 2>/dev/null || echo unknown)
  if [[ "$MEM_MB" -ge 16384 ]]; then TUNE_TIER="large"; buf_mb=64;
  elif [[ "$MEM_MB" -ge 4096 ]]; then TUNE_TIER="medium"; buf_mb=64;
  elif [[ "$MEM_MB" -ge 1536 ]]; then TUNE_TIER="entry"; buf_mb=32;
  else TUNE_TIER="small"; buf_mb=8; fi

  echo -e "${CYAN}[+] 统一流控与本机调优状态 (xh tuning / sbbox tune)${NC}"
  echo -e "  推荐缓冲区上限：          ${GREEN}${buf_mb}MB${NC}"
  echo -e "  队列算法：                ${GREEN}$(sysctl_get net.core.default_qdisc)${NC}"
  echo -e "  拥塞控制：                ${GREEN}$(sysctl_get net.ipv4.tcp_congestion_control)${NC}"
  printf '  %-32s %s\n' "  └─ BBR 版本" "$(unified_detect_bbr_version)"
  echo -e "  tcp_rmem:                 ${GREEN}$(sysctl_get net.ipv4.tcp_rmem)${NC}"
  echo -e "  tcp_wmem:                 ${GREEN}$(sysctl_get net.ipv4.tcp_wmem)${NC}"
  echo -e "  tcp_notsent_lowat:        ${GREEN}$(sysctl_get net.ipv4.tcp_notsent_lowat)${NC}"
  echo -e "  tcp_limit_output_bytes:   ${GREEN}$(sysctl_get net.ipv4.tcp_limit_output_bytes)${NC}"
  echo -e "  tcp_mtu_probing:          ${GREEN}$(sysctl_get net.ipv4.tcp_mtu_probing)${NC}"
  echo -e "  tcp_slow_start_after_idle: ${GREEN}$(sysctl_get net.ipv4.tcp_slow_start_after_idle)${NC}"
  printf '  %-32s %s\n' "net.core.rmem_max"         "$(sysctl_get net.core.rmem_max)"
  printf '  %-32s %s\n' "net.ipv4.tcp_fastopen"     "$(sysctl_get net.ipv4.tcp_fastopen)"
  printf '  %-32s %s\n' "vm.overcommit_memory"      "$(sysctl_get vm.overcommit_memory)"
  printf '  %-32s %s\n' "vm.dirty_bg / dirty_bytes" "$(sysctl_get vm.dirty_background_bytes) / $(sysctl_get vm.dirty_bytes)"
  printf '  %-32s %s\n' "机型 / 调优档位"           "${CPU_CORES} 核 / ${MEM_MB} MB / ${ARCH} → ${TUNE_TIER}"

  local _nic; _nic=$(unified_default_nic)
  if [[ -n "$_nic" ]]; then
    local _route_win; _route_win=$(ip -4 route show default dev "$_nic" 2>/dev/null | grep -oE 'initcwnd [0-9]+ initrwnd [0-9]+' || echo "default")
    local _fq_info; _fq_info=$(tc qdisc show dev "$_nic" 2>/dev/null | awk '/qdisc fq/{for(i=1;i<=NF;i++) if($i=="quantum"||$i=="initial_quantum") printf "%s=%s ",$i,$(i+1); exit}')
    printf '  %-32s %s\n' "网卡 $_nic 队列规则"       "$(tc qdisc show dev "$_nic" 2>/dev/null | head -1 | awk '{print $2}') (${_fq_info:-default})"
    printf '  %-32s %s\n' "默认路由初始窗口"          "${_route_win}"
    if command -v ethtool >/dev/null 2>&1; then
      printf '  %-32s %s\n' "网卡 $_nic 卸载(GRO/GSO)" \
        "$(ethtool -k "$_nic" 2>/dev/null | awk -F': ' '/^(generic-receive-offload|generic-segmentation-offload)/{printf "%s=%s ",substr($1,9,3),$2}' || echo n/a)"
    fi
  fi

  printf '  %-32s %s\n' "ZRAM Swap"          "$(swapon --show=NAME,SIZE,PRIO --noheadings 2>/dev/null | grep zram || echo 未启用)"
  printf '  %-32s %s\n' "根分区挂载选项"     "$(mount | awk '$3=="/"{print $6}')"
  printf '  %-32s %s\n' "Journald 调优"      "$([[ -f "$UNIFIED_JOURNALD_CONF" ]] && echo "已启用 ($UNIFIED_JOURNALD_CONF)" || echo 未启用)"
  printf '  %-32s %s\n' "SSH 调优"           "$([[ -f "$UNIFIED_SSHD_CONF" ]] && echo "已启用 (UseDNS no)" || echo 未启用)"
  printf '  %-32s %s\n' "SSH 防爆破 (fail2ban)" "$([[ -f "$UNIFIED_F2B_CONF" ]] && echo "已启用 (3 次/1h → 封 24h，递增上限 4 周)" || echo 未启用)"
  printf '  %-32s %s\n' "DNS 选项"           "$(grep -E '^[[:space:]]*options' /etc/resolv.conf 2>/dev/null || echo 默认)"

  if [[ -f "$UNIFIED_SYSCTL_CONF" ]]; then
    printf '  %-32s %s\n' "统一调优配置文件" "${UNIFIED_SYSCTL_CONF}（已启用）"
    echo ""
    echo -e "${CYAN}[+] ${UNIFIED_SYSCTL_CONF}${NC}"
    cat "$UNIFIED_SYSCTL_CONF"
  else
    printf '  %-32s %s\n' "统一调优配置文件" "未启用（可执行 xh tuning on 或 sbbox tune on 开启）"
  fi
  [[ -f "$UNIFIED_LIMITS_CONF" ]] && { echo ""; echo -e "${CYAN}[+] ${UNIFIED_LIMITS_CONF}${NC}"; cat "$UNIFIED_LIMITS_CONF"; }
}

unified_conflict_check() {
  local ours="99-unified-tuning.conf" d=/etc/sysctl.d
  echo -e "${CYAN}[+] sysctl 配置冲突检测（统一配置: ${ours}）${NC}"
  [[ -f "$UNIFIED_SYSCTL_CONF" ]] || { info "统一调优未启用（${UNIFIED_SYSCTL_CONF} 不存在），无冲突可言"; echo ""; return 0; }

  local ourkeys conflict=0 f base dup
  ourkeys=$(sed 's/#.*//; s/=.*//; s/[[:space:]]//g' "$UNIFIED_SYSCTL_CONF" | grep -E '^[a-z]' | sort -u)

  for f in "$d"/*.conf; do
    [[ -f "$f" ]] || continue
    base=$(basename "$f")
    [[ "$base" == "$ours" ]] && continue
    dup=$(sed 's/#.*//; s/=.*//; s/[[:space:]]//g' "$f" | grep -E '^[a-z]' | sort -u |
          comm -12 - <(echo "$ourkeys") 2>/dev/null)
    [[ -z "$dup" ]] && continue
    conflict=1
    if [[ "$base" > "$ours" ]]; then
      echo -e "  ${RED}[!!]${NC} $base 排在 ${ours} 之后，会**覆盖**以下参数："
    else
      echo -e "  ${YELLOW}[--]${NC} $base 与 ${ours} 重叠，但排序在前，已被覆盖："
    fi
    echo "$dup" | sed 's/^/         /'
  done
  [[ "$conflict" -eq 0 ]] && echo -e "  ${GREEN}[OK]${NC}   未发现与其它 sysctl 文件的参数重叠"

  local junk; junk=$(ls "$d" 2>/dev/null | grep -vE '\.conf$|^README' || true)
  if [[ -n "$junk" ]]; then
    echo ""
    echo -e "  ${YELLOW}[--]${NC} 以下非 .conf 文件不会被加载："
    echo "$junk" | sed 's/^/         /'
  fi

  echo ""
  echo -e "  ${CYAN}实际生效值（以内核为准）${NC}"
  for k in net.core.somaxconn net.core.netdev_max_backlog net.ipv4.tcp_max_syn_backlog \
           net.core.rmem_max net.ipv4.tcp_congestion_control net.core.default_qdisc; do
    printf '    %-36s %s\n' "$k" "$(sysctl -n "$k" 2>/dev/null || echo n/a)"
  done
  echo ""
}

unified_ecn_cmd() {
  local action="${1:-show}"
  local cmd_name="${2:-xh}"
  case "$action" in
    show|status)
      echo ""
      echo -e "${CYAN}=== TCP ECN (Explicit Congestion Notification) 状态 ===${NC}"
      local cur_ecn cur_fallback
      cur_ecn=$(sysctl -n net.ipv4.tcp_ecn 2>/dev/null || echo "n/a")
      cur_fallback=$(sysctl -n net.ipv4.tcp_ecn_fallback 2>/dev/null || echo "n/a")
      if [[ "$cur_ecn" == "1" ]]; then
        echo -e "  当前状态:       ${GREEN}已开启 (1 - 主动双向协商)${NC}"
      elif [[ "$cur_ecn" == "2" ]]; then
        echo -e "  当前状态:       ${YELLOW}被动协商 (2 - 仅响应对端 ECN 请求)${NC}"
      else
        echo -e "  当前状态:       ${RED}已关闭 (0)${NC}"
      fi
      echo -e "  自动回退黑洞:   ${cur_fallback} (1=开启，遇到不支持 ECN 的坏中间盒自动回退)"
      local ce_stat
      ce_stat=$(nstat -az 2>/dev/null | grep -iE 'DeliveredCE|InCEPkts' | awk '{printf "%s: %s  ", $1, $2}')
      echo -e "  路径 CE 标记:   ${ce_stat:-无记录或0}"
      echo ""
      echo -e "  快捷命令: ${cmd_name} ecn on | ${cmd_name} ecn off"
      echo ""
      ;;
    on)
      info "正在开启 TCP ECN..."
      sysctl -w net.ipv4.tcp_ecn=1 >/dev/null 2>&1 || true
      sysctl -w net.ipv4.tcp_ecn_fallback=1 >/dev/null 2>&1 || true
      if [[ -f "$UNIFIED_SYSCTL_CONF" ]]; then
        sed -i -E 's/^#?net\.ipv4\.tcp_ecn[[:space:]]*=.*/net.ipv4.tcp_ecn = 1/' "$UNIFIED_SYSCTL_CONF" 2>/dev/null || true
        sed -i -E 's/^#?net\.ipv4\.tcp_ecn_fallback[[:space:]]*=.*/net.ipv4.tcp_ecn_fallback = 1/' "$UNIFIED_SYSCTL_CONF" 2>/dev/null || true
      fi
      info "TCP ECN 已开启 (net.ipv4.tcp_ecn=1, tcp_ecn_fallback=1)"
      ;;
    off)
      info "正在关闭 TCP ECN..."
      sysctl -w net.ipv4.tcp_ecn=0 >/dev/null 2>&1 || true
      if [[ -f "$UNIFIED_SYSCTL_CONF" ]]; then
        sed -i -E 's/^#?net\.ipv4\.tcp_ecn[[:space:]]*=.*/net.ipv4.tcp_ecn = 0/' "$UNIFIED_SYSCTL_CONF" 2>/dev/null || true
      fi
      info "TCP ECN 已关闭 (net.ipv4.tcp_ecn=0)"
      ;;
    *)
      echo "用法: ${cmd_name} ecn [show|on|off]"
      ;;
  esac
}
