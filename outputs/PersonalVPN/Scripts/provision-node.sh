#!/usr/bin/env bash
set -euo pipefail

# YG VPN 节点与多设备纯本地离线运维脚本
# - server-init: 生成可直接审核并粘贴到新 Ubuntu 24.04 VPS 执行的幂等初始化脚本
# - issue-device: 纯本地签发单台 Mac 的 WireGuard .conf 与 .ygnode 节点包（权限 0600）
# 严禁在本脚本内自动 SSH 登录或修改远端服务器；严禁硬编码真实私钥/密码/凭证。

usage() {
  cat <<'EOF'
用法: provision-node.sh <子命令> [选项]

纯本地离线节点与设备签发脚本（绝不自动 SSH 连接或修改线上服务器）。

子命令:
  server-init    生成新 Ubuntu 24.04 VPS 幂等初始化脚本（含 BBR/fq、16MB 缓冲、
                 双向 TCP MSS Clamping systemd 服务、wg0 框架与 sing-box 模板）
  issue-device   为单台 Mac 生成独立密钥对、0600 权限的 <device>.conf 与 <device>.ygnode，
                 并打印服务端 Peer 登记与撤销命令
  -h, --help     显示此帮助信息

查看子命令详细参数:
  provision-node.sh server-init --help
  provision-node.sh issue-device --help
EOF
}

usage_server_init() {
  cat <<'EOF'
用法: provision-node.sh server-init [选项]

纯本地生成一份可直接审核并粘贴到新 Ubuntu 24.04 VPS（root）执行的幂等初始化脚本。

必填选项:
  --region <code, 如 sg/us/jp>  节点地区代号（字母/数字/-/_）
  --ipv4 <ip>                   服务器公网 IPv4 地址

可选选项:
  --ipv6 <ip6>                  服务器公网 IPv6 地址（推荐启用 IPv6 UDP 直连）
  --wg-port <port>              WireGuard UDP 监听端口（默认: 51820）
  --mtu <mtu>                   WireGuard 接口 MTU（默认: 1360，范围 1280..1500）
  --wan-if <iface>              默认公网网卡名（默认: eth0，运行期若不存在将自动探测默认路由网卡）
  --wg-cidr <cidr>              WireGuard 网关地址（默认: 10.66.66.1/24）
  --hy2-port <port>             sing-box Hysteria2 模板端口（默认: 8443）
  --reality-port <port>         sing-box VLESS-Reality 模板端口（默认: 443）
  --out <file>                  将生成的脚本写入文件（默认输出到 stdout 便于审核）
  -h, --help                    显示此帮助信息
EOF
}

usage_issue_device() {
  cat <<'EOF'
用法: provision-node.sh issue-device [选项]

纯本地为新 Mac 签发独立客户端密钥对、0600 权限的 <device>.conf 与标准 <device>.ygnode，
并打印服务端 wg0 登记与撤销命令（绝不在终端回显私钥）。

必填选项:
  --node-id <id>                稳定节点 ID（如 sg-001，不含 / 或 ..）
  --name "<显示名>"             客户端节点显示名称（如 "Singapore 01"）
  --region <JP|SG|US...>        地区代码（自动规范为大写，UK -> GB）
  --device <mac-name>           设备标识，用作输出文件名前缀（仅允许字母/数字/._-）
  --server-endpoint "<h:p>"     服务端 WireGuard 端点（如 [2600:...]:51820 或 1.2.3.4:51820）
  --server-pubkey "<b64>"       服务端 WireGuard 公钥（44 字符标准 Base64）
  --client-ip "<cidr>"          为该设备分配的唯一隧道地址（如 10.66.66.3/32）

可选选项:
  --out-dir <dir>               输出目录（默认: ./yg-issued-<node-id>-<device>）
  --extra-proxies <yaml>        可选附加协议 YAML（文件路径或内联多行字符串，
                                须符合 YGNodePackage 规范：每条非注释行以两个空格缩进且首行为 "  - name:"）
  --mtu <mtu>                   客户端 WireGuard MTU（默认: 1360）
  --dns "<servers>"             隧道 DNS（默认: "1.1.1.1, 8.8.8.8"）
  --allowed-ips "<cidrs>"       WireGuard AllowedIPs（默认: "0.0.0.0/0"）
  --keepalive <sec>             PersistentKeepalive 秒数（默认: 25）
  --listen-port <port>          可选固定源端口（默认不固定；Mihomo 原生 WG 实测无需固定）
  --force                       允许覆盖输出目录中已存在的同名 .conf / .ygnode
  -h, --help                    显示此帮助信息
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

validate_port() {
  local label="$1" value="$2"
  [[ "${value}" =~ ^[0-9]+$ ]] || die "${label} 必须为整数: ${value}"
  if (( value < 1 || value > 65535 )); then
    die "${label} 超出有效范围 (1..65535): ${value}"
  fi
}

validate_mtu() {
  local value="$1"
  [[ "${value}" =~ ^[0-9]+$ ]] || die "--mtu 必须为整数: ${value}"
  if (( value < 1280 || value > 1500 )); then
    die "--mtu 超出有效范围 (1280..1500): ${value}"
  fi
}

validate_ipv4() {
  local ip="$1"
  [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "无效 IPv4 地址: ${ip}"
  local IFS='.' octet
  for octet in ${ip}; do
    if (( 10#${octet} > 255 )); then
      die "无效 IPv4 地址段: ${ip}"
    fi
  done
}

validate_ipv6() {
  local ip6="$1"
  ip6="${ip6#[}"
  ip6="${ip6%]}"
  [[ "${ip6}" == *:* && "${ip6}" =~ ^[0-9a-fA-F:.]+$ ]] || die "无效 IPv6 地址: $1"
}

validate_wg_pubkey() {
  local key="$1"
  [[ "${#key}" -eq 44 && "${key}" =~ ^[A-Za-z0-9+/]{43}=$ ]] \
    || die "--server-pubkey 格式无效：必须为 44 字符标准 WireGuard Base64 公钥。"
}

validate_endpoint() {
  local ep="$1"
  [[ -n "${ep}" ]] || die "--server-endpoint 不能为空"
  if [[ "${ep}" =~ [[:space:]\'\"\\] ]]; then
    die "--server-endpoint 不能包含空白或引号字符: ${ep}"
  fi
  if [[ "${ep}" =~ ^\[([0-9a-fA-F:.]+)\]:([0-9]+)$ ]]; then
    validate_port "--server-endpoint 端口" "${BASH_REMATCH[2]}"
    return 0
  fi
  if [[ "${ep}" =~ ^([A-Za-z0-9._-]+):([0-9]+)$ ]]; then
    validate_port "--server-endpoint 端口" "${BASH_REMATCH[2]}"
    return 0
  fi
  die "--server-endpoint 格式无效（应为 host:port 或 [ipv6]:port）: ${ep}"
}

validate_client_cidr() {
  local cidr="$1"
  if [[ "${cidr}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]{1,2})$ ]]; then
    validate_ipv4 "${cidr%/*}"
    local prefix="${cidr#*/}"
    (( prefix >= 1 && prefix <= 32 )) || die "--client-ip 前缀无效: ${cidr}"
    return 0
  fi
  if [[ "${cidr}" =~ ^[0-9a-fA-F:]+/([0-9]{1,3})$ ]]; then
    validate_ipv6 "${cidr%/*}"
    local prefix="${cidr#*/}"
    (( prefix >= 1 && prefix <= 128 )) || die "--client-ip 前缀无效: ${cidr}"
    return 0
  fi
  die "--client-ip 必须为合法 CIDR（例如 10.66.66.3/32）: ${cidr}"
}

# 生成 WireGuard X25519 密钥对，输出结果写入全局 WG_PRIVKEY / WG_PUBKEY / WG_KEYGEN_BACKEND。
# 优先级:
#   1) wg genkey / wg pubkey
#   2) 支持 X25519 的 openssl (OpenSSL 1.1.1+ / 3.x)
#   3) python3（优先 cryptography，缺失时自动回退内置纯 Python RFC 7748 X25519）
generate_wg_keypair() {
  WG_PRIVKEY=""
  WG_PUBKEY=""
  WG_KEYGEN_BACKEND=""

  if command -v wg >/dev/null 2>&1; then
    WG_PRIVKEY="$(wg genkey)"
    WG_PUBKEY="$(printf '%s\n' "${WG_PRIVKEY}" | wg pubkey)"
    WG_KEYGEN_BACKEND="wg-tools"
    return 0
  fi

  if command -v openssl >/dev/null 2>&1 && openssl genpkey -algorithm X25519 >/dev/null 2>&1; then
    if command -v python3 >/dev/null 2>&1; then
      local pem_out kv
      pem_out="$(openssl genpkey -algorithm X25519 2>/dev/null)"
      kv="$(printf '%s\n' "${pem_out}" | openssl pkey -text -noout 2>/dev/null | python3 -c '
import base64, re, sys
text = sys.stdin.read()
def extract(section):
    m = re.search(section + r":\s*\n((?:\s+[0-9a-fA-F:]+\n)+)", text)
    if not m:
        return None
    raw = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", m.group(1)))
    return raw if len(raw) == 32 else None
priv = extract("priv")
pub = extract("pub")
if not priv or not pub:
    sys.exit(1)
k = bytearray(priv)
k[0] &= 248
k[31] &= 127
k[31] |= 64
print(base64.b64encode(bytes(k)).decode("ascii"))
print(base64.b64encode(pub).decode("ascii"))
' 2>/dev/null || true)"
      if [[ -n "${kv}" ]]; then
        WG_PRIVKEY="$(printf '%s\n' "${kv}" | sed -n '1p')"
        WG_PUBKEY="$(printf '%s\n' "${kv}" | sed -n '2p')"
        if [[ "${#WG_PRIVKEY}" -eq 44 && "${#WG_PUBKEY}" -eq 44 ]]; then
          WG_KEYGEN_BACKEND="openssl-x25519"
          return 0
        fi
      fi
    fi
  fi

  if command -v python3 >/dev/null 2>&1; then
    local py_out
    py_out="$(python3 - <<'PY'
import base64
import os

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    priv_obj = X25519PrivateKey.generate()
    priv_raw = bytearray(priv_obj.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    priv_raw[0] &= 248
    priv_raw[31] &= 127
    priv_raw[31] |= 64
    priv_clamped = X25519PrivateKey.from_private_bytes(bytes(priv_raw))
    pub_raw = priv_clamped.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    print("python3-cryptography")
    print(base64.b64encode(bytes(priv_raw)).decode("ascii"))
    print(base64.b64encode(pub_raw).decode("ascii"))
except Exception:
    # RFC 7748 Section 5 Curve25519 scalar multiplication (pure Python fallback, zero external deps)
    P = (1 << 255) - 19
    A24 = 121665

    def clamp(k_bytes: bytes) -> bytes:
        k = bytearray(k_bytes)
        k[0] &= 248
        k[31] &= 127
        k[31] |= 64
        return bytes(k)

    def x25519(k_bytes: bytes, u_bytes: bytes) -> bytes:
        k = int.from_bytes(clamp(k_bytes), "little")
        u_arr = bytearray(u_bytes)
        u_arr[31] &= 127
        u = int.from_bytes(u_arr, "little") % P

        x_1 = u
        x_2, z_2 = 1, 0
        x_3, z_3 = u, 1
        swap = 0
        for t in range(254, -1, -1):
            k_t = (k >> t) & 1
            swap ^= k_t
            if swap:
                x_2, x_3 = x_3, x_2
                z_2, z_3 = z_3, z_2
            swap = k_t
            A = (x_2 + z_2) % P
            AA = (A * A) % P
            B = (x_2 - z_2) % P
            BB = (B * B) % P
            E = (AA - BB) % P
            C = (x_3 + z_3) % P
            D = (x_3 - z_3) % P
            DA = (D * A) % P
            CB = (C * B) % P
            x_3 = pow((DA + CB) % P, 2, P)
            z_3 = (x_1 * pow((DA - CB) % P, 2, P)) % P
            x_2 = (AA * BB) % P
            z_2 = (E * (AA + A24 * E)) % P
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        res = (x_2 * pow(z_2, P - 2, P)) % P
        return res.to_bytes(32, "little")

    priv_raw = clamp(os.urandom(32))
    basepoint = (9).to_bytes(32, "little")
    pub_raw = x25519(priv_raw, basepoint)
    print("python3-rfc7748")
    print(base64.b64encode(priv_raw).decode("ascii"))
    print(base64.b64encode(pub_raw).decode("ascii"))
PY
)"
    WG_KEYGEN_BACKEND="$(printf '%s\n' "${py_out}" | sed -n '1p')"
    WG_PRIVKEY="$(printf '%s\n' "${py_out}" | sed -n '2p')"
    WG_PUBKEY="$(printf '%s\n' "${py_out}" | sed -n '3p')"
    if [[ "${#WG_PRIVKEY}" -eq 44 && "${#WG_PUBKEY}" -eq 44 ]]; then
      return 0
    fi
  fi

  cat >&2 <<'EOF'
error: 当前机器缺少可用的 X25519 密钥生成工具（未找到 wg、支持 X25519 的 openssl 或 python3）。
请任选以下一种方式安装后重试：
  1) macOS (Homebrew): brew install wireguard-tools
  2) 安装 OpenSSL 3.x:  brew install openssl@3
  3) 或安装 Python 3:   brew install python
说明: 本脚本拒绝在缺少密码学工具时静默生成无效占位密钥。
EOF
  exit 1
}

cmd_server_init() {
  local region="" ipv4="" ipv6="" wg_port="51820" mtu="1360"
  local wan_if="eth0" wg_cidr="10.66.66.1/24" hy2_port="8443" reality_port="443"
  local out_file=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --region)
        [[ $# -ge 2 ]] || die "--region 缺少参数"
        region="$2"
        shift 2
        ;;
      --region=*)
        region="${1#*=}"
        shift
        ;;
      --ipv4)
        [[ $# -ge 2 ]] || die "--ipv4 缺少参数"
        ipv4="$2"
        shift 2
        ;;
      --ipv4=*)
        ipv4="${1#*=}"
        shift
        ;;
      --ipv6)
        [[ $# -ge 2 ]] || die "--ipv6 缺少参数"
        ipv6="$2"
        shift 2
        ;;
      --ipv6=*)
        ipv6="${1#*=}"
        shift
        ;;
      --wg-port)
        [[ $# -ge 2 ]] || die "--wg-port 缺少参数"
        wg_port="$2"
        shift 2
        ;;
      --wg-port=*)
        wg_port="${1#*=}"
        shift
        ;;
      --mtu)
        [[ $# -ge 2 ]] || die "--mtu 缺少参数"
        mtu="$2"
        shift 2
        ;;
      --mtu=*)
        mtu="${1#*=}"
        shift
        ;;
      --wan-if)
        [[ $# -ge 2 ]] || die "--wan-if 缺少参数"
        wan_if="$2"
        shift 2
        ;;
      --wan-if=*)
        wan_if="${1#*=}"
        shift
        ;;
      --wg-cidr)
        [[ $# -ge 2 ]] || die "--wg-cidr 缺少参数"
        wg_cidr="$2"
        shift 2
        ;;
      --wg-cidr=*)
        wg_cidr="${1#*=}"
        shift
        ;;
      --hy2-port)
        [[ $# -ge 2 ]] || die "--hy2-port 缺少参数"
        hy2_port="$2"
        shift 2
        ;;
      --hy2-port=*)
        hy2_port="${1#*=}"
        shift
        ;;
      --reality-port)
        [[ $# -ge 2 ]] || die "--reality-port 缺少参数"
        reality_port="$2"
        shift 2
        ;;
      --reality-port=*)
        reality_port="${1#*=}"
        shift
        ;;
      --out)
        [[ $# -ge 2 ]] || die "--out 缺少参数"
        out_file="$2"
        shift 2
        ;;
      --out=*)
        out_file="${1#*=}"
        shift
        ;;
      -h|--help)
        usage_server_init
        exit 0
        ;;
      *)
        die "server-init 未知参数: $1（使用 --help 查看用法）"
        ;;
    esac
  done

  [[ -n "${region}" ]] || die "server-init 缺少必填参数 --region"
  [[ "${region}" =~ ^[a-zA-Z0-9_-]+$ ]] || die "--region 仅允许字母/数字/-/_: ${region}"
  [[ -n "${ipv4}" ]] || die "server-init 缺少必填参数 --ipv4"
  validate_ipv4 "${ipv4}"
  if [[ -n "${ipv6}" ]]; then
    validate_ipv6 "${ipv6}"
    ipv6="${ipv6#[}"
    ipv6="${ipv6%]}"
  fi
  validate_port "--wg-port" "${wg_port}"
  validate_port "--hy2-port" "${hy2_port}"
  validate_port "--reality-port" "${reality_port}"
  validate_mtu "${mtu}"
  [[ "${wan_if}" =~ ^[a-zA-Z0-9._-]+$ ]] || die "--wan-if 网卡名无效: ${wan_if}"
  validate_client_cidr "${wg_cidr}"

  local region_upper region_lower generated_at
  region_upper="$(printf '%s' "${region}" | tr '[:lower:]' '[:upper:]')"
  region_lower="$(printf '%s' "${region}" | tr '[:upper:]' '[:lower:]')"
  generated_at="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  render_server_init_script() {
    cat <<EOF
#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# YG VPN 新节点幂等初始化脚本（Ubuntu 24.04 LTS）
# 由 provision-node.sh 纯本地离线生成 — 请先审阅后再粘贴至目标 VPS 以 root 执行。
#
# 目标节点参数:
#   Region:        ${region_upper} (${region_lower})
#   Public IPv4:   ${ipv4}
#   Public IPv6:   ${ipv6:-未提供（仅 IPv4）}
#   WireGuard:     UDP ${wg_port}, Gateway ${wg_cidr}, MTU ${mtu}
#   sing-box 模板: prefer_ipv4 + Hysteria2 (UDP ${hy2_port}) + VLESS-Reality (TCP ${reality_port})
#   生成时间(UTC): ${generated_at}
# ==============================================================================

REGION_CODE="${region_upper}"
PUBLIC_IPV4="${ipv4}"
PUBLIC_IPV6="${ipv6}"
WG_PORT="${wg_port}"
WG_MTU="${mtu}"
WG_CIDR="${wg_cidr}"
HY2_PORT="${hy2_port}"
REALITY_PORT="${reality_port}"
DEFAULT_WAN_IF="${wan_if}"
EOF

    cat <<'EOF'
if [[ "${EUID}" -ne 0 ]]; then
  echo "error: 请使用 root 身份执行本脚本（sudo bash ...）。" >&2
  exit 1
fi

WAN_IF="${WAN_IF:-${DEFAULT_WAN_IF}}"
if ! ip link show dev "${WAN_IF}" >/dev/null 2>&1; then
  detected_if="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
  if [[ -n "${detected_if}" ]]; then
    echo "info: 默认网卡 ${WAN_IF} 不存在，自动切换为默认路由网卡: ${detected_if}"
    WAN_IF="${detected_if}"
  else
    echo "error: 未找到公网网卡 ${WAN_IF}，请通过 WAN_IF=<iface> 显式指定。" >&2
    exit 1
  fi
fi

echo "==> [1/6] 校验依赖包与首次原始 sysctl 基线备份"
MISSING_PKGS=()
command -v wg >/dev/null 2>&1 || MISSING_PKGS+=(wireguard-tools)
command -v iptables >/dev/null 2>&1 || MISSING_PKGS+=(iptables)
command -v tc >/dev/null 2>&1 || MISSING_PKGS+=(iproute2)
command -v openssl >/dev/null 2>&1 || MISSING_PKGS+=(openssl)
command -v curl >/dev/null 2>&1 || MISSING_PKGS+=(curl)
if [[ "${#MISSING_PKGS[@]}" -gt 0 ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y --no-install-recommends "${MISSING_PKGS[@]}"
fi

BACKUP_FILE="/root/yg-vpn-sysctl-backup-orig.conf"
if [[ ! -f "${BACKUP_FILE}" ]]; then
  umask 077
  {
    echo "# YG VPN sysctl 调优前原值备份（生成于 $(date -u '+%Y-%m-%dT%H:%M:%SZ')）"
    for key in \
      net.ipv4.ip_forward \
      net.core.default_qdisc \
      net.ipv4.tcp_congestion_control \
      net.core.rmem_max \
      net.core.wmem_max \
      net.core.rmem_default \
      net.core.wmem_default \
      net.ipv4.tcp_rmem \
      net.ipv4.tcp_wmem \
      net.ipv4.tcp_mtu_probing \
      net.ipv4.tcp_fastopen \
      net.core.netdev_max_backlog; do
      val="$(sysctl -n "${key}" 2>/dev/null || true)"
      [[ -n "${val}" ]] && printf '%s = %s\n' "${key}" "${val}"
    done
  } > "${BACKUP_FILE}"
  chmod 0600 "${BACKUP_FILE}"
  echo "已保存原始 sysctl 备份: ${BACKUP_FILE}"
else
  echo "保留已有原始 sysctl 备份（幂等不覆盖）: ${BACKUP_FILE}"
fi

echo "==> [2/6] 加载并持久化 tcp_bbr、16MB 缓冲区、MTU 探测、TFO 与网卡 fq 队列"
cat > /etc/modules-load.d/99-yg-vpn-bbr.conf <<'MODEOF'
tcp_bbr
MODEOF
modprobe tcp_bbr || echo "warn: modprobe tcp_bbr 失败，请核对内核版本是否支持 BBR。" >&2

cat > /etc/sysctl.d/99-yg-vpn-perf.conf <<'SYSCTLEOF'
# YG VPN 实测最优服务端网络栈参数（2026-12-04 基准验证）
net.ipv4.ip_forward = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3
net.core.netdev_max_backlog = 4096
SYSCTLEOF
sysctl --system >/dev/null

# 公网网卡（默认 eth0）实时切换 fq：多队列网卡通过 mq 挂接 default_qdisc=fq，单队列直接挂 fq
if ! tc qdisc replace dev "${WAN_IF}" root mq 2>/dev/null; then
  tc qdisc replace dev "${WAN_IF}" root fq
fi

echo "==> [3/6] 安装持久化双向 wg0 <-> ${WAN_IF} TCP MSS Clamping systemd 服务"
cat > /usr/local/sbin/yg-vpn-mss-clamp.sh <<'MSSEOF'
#!/usr/bin/env bash
set -euo pipefail
WAN_IF="${1:-eth0}"
ACTION="${2:-start}"

case "${ACTION}" in
  start)
    iptables -t mangle -C FORWARD -i wg0 -o "${WAN_IF}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null \
      || iptables -t mangle -A FORWARD -i wg0 -o "${WAN_IF}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    iptables -t mangle -C FORWARD -i "${WAN_IF}" -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null \
      || iptables -t mangle -A FORWARD -i "${WAN_IF}" -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    ;;
  stop)
    while iptables -t mangle -D FORWARD -i wg0 -o "${WAN_IF}" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
    while iptables -t mangle -D FORWARD -i "${WAN_IF}" -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
    ;;
  *)
    echo "usage: $0 <wan-if> {start|stop}" >&2
    exit 2
    ;;
esac
MSSEOF
chmod 0755 /usr/local/sbin/yg-vpn-mss-clamp.sh

cat > /etc/systemd/system/yg-vpn-mss-clamp.service <<UNITEOF
[Unit]
Description=YG VPN Bidirectional TCP MSS Clamping (wg0 <-> ${WAN_IF})
After=network-online.target wg-quick@wg0.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/yg-vpn-mss-clamp.sh ${WAN_IF} start
ExecStop=/usr/local/sbin/yg-vpn-mss-clamp.sh ${WAN_IF} stop

[Install]
WantedBy=multi-user.target
UNITEOF
systemctl daemon-reload
systemctl enable --now yg-vpn-mss-clamp.service

echo "==> [4/6] 初始化 WireGuard wg0 配置框架（幂等，绝不覆盖现有密钥与 Peer）"
install -d -m 0700 /etc/wireguard
if [[ ! -f /etc/wireguard/server.key ]]; then
  (
    umask 077
    wg genkey | tee /etc/wireguard/server.key | wg pubkey > /etc/wireguard/server.pub
  )
  chmod 0600 /etc/wireguard/server.key
  chmod 0644 /etc/wireguard/server.pub
  echo "已生成新服务端 WireGuard 密钥对（公钥见 /etc/wireguard/server.pub）。"
else
  echo "保留已有服务端密钥 /etc/wireguard/server.key。"
fi

if [[ ! -f /etc/wireguard/wg0.conf ]]; then
  SERVER_PRIVKEY="$(cat /etc/wireguard/server.key)"
  umask 077
  cat > /etc/wireguard/wg0.conf <<WGEOF
# YG VPN Server WireGuard Interface (Region: ${REGION_CODE})
[Interface]
Address = ${WG_CIDR}
ListenPort = ${WG_PORT}
MTU = ${WG_MTU}
PrivateKey = ${SERVER_PRIVKEY}
SaveConfig = false
PostUp = iptables -C FORWARD -i wg0 -j ACCEPT 2>/dev/null || iptables -A FORWARD -i wg0 -j ACCEPT; iptables -C FORWARD -o wg0 -j ACCEPT 2>/dev/null || iptables -A FORWARD -o wg0 -j ACCEPT; iptables -t nat -C POSTROUTING -o ${WAN_IF} -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o ${WAN_IF} -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT 2>/dev/null || true; iptables -D FORWARD -o wg0 -j ACCEPT 2>/dev/null || true; iptables -t nat -D POSTROUTING -o ${WAN_IF} -j MASQUERADE 2>/dev/null || true

# 使用本地 provision-node.sh issue-device 签发各台 Mac 后，在下方追加 [Peer] 段。
WGEOF
  chmod 0600 /etc/wireguard/wg0.conf
  unset SERVER_PRIVKEY
  echo "已创建 /etc/wireguard/wg0.conf（0600）。启用命令: systemctl enable --now wg-quick@wg0"
else
  echo "保留已有 /etc/wireguard/wg0.conf（幂等不覆盖已有 Peer）。"
fi

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  echo "info: 检测到 UFW 已启用，请按需放行 WireGuard/Hysteria2/Reality 端口（不改动现有 SSH 规则）："
  echo "  ufw allow ${WG_PORT}/udp comment 'YG VPN WireGuard'"
  echo "  ufw allow ${HY2_PORT}/udp comment 'YG VPN Hysteria2'"
  echo "  ufw allow ${REALITY_PORT}/tcp comment 'YG VPN VLESS-Reality'"
fi

echo "==> [5/6] 生成 sing-box 模板（prefer_ipv4 + Hysteria2 + VLESS-Reality）"
install -d -m 0755 /etc/sing-box /etc/sing-box/certs
SINGBOX_TEMPLATE="/etc/sing-box/config.yg-template.json"
umask 077
cat > "${SINGBOX_TEMPLATE}" <<SBEOF
{
  "log": {
    "level": "warn",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "tag": "cf-dns",
        "address": "1.1.1.1",
        "detour": "direct"
      },
      {
        "tag": "google-dns",
        "address": "8.8.8.8",
        "detour": "direct"
      }
    ],
    "strategy": "prefer_ipv4"
  },
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2-in",
      "listen": "::",
      "listen_port": ${HY2_PORT},
      "users": [
        {
          "name": "mac-primary",
          "password": "<REPLACE_WITH_OPENSSL_RAND_BASE64_24>"
        }
      ],
      "ignore_client_bandwidth": false,
      "tls": {
        "enabled": true,
        "alpn": ["h3"],
        "certificate_path": "/etc/sing-box/certs/fullchain.pem",
        "key_path": "/etc/sing-box/certs/privkey.pem"
      }
    },
    {
      "type": "vless",
      "tag": "vless-reality-in",
      "listen": "::",
      "listen_port": ${REALITY_PORT},
      "users": [
        {
          "name": "mac-primary",
          "uuid": "<REPLACE_WITH_SING_BOX_GENERATE_UUID>",
          "flow": "xtls-rprx-vision"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "www.apple.com",
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "www.apple.com",
            "server_port": 443
          },
          "private_key": "<REPLACE_WITH_SING_BOX_GENERATE_REALITY_PRIVATE_KEY>",
          "short_id": [
            "<REPLACE_WITH_OPENSSL_RAND_HEX_8>"
          ]
        }
      }
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct",
      "domain_strategy": "prefer_ipv4"
    }
  ],
  "route": {
    "final": "direct"
  }
}
SBEOF
chmod 0600 "${SINGBOX_TEMPLATE}"
echo "已写出 sing-box 模板（未覆盖线上 config.json）: ${SINGBOX_TEMPLATE}"

echo "==> [6/6] 生效校验与原值回滚指令"
echo "--- 当前内核参数核验 ---"
sysctl \
  net.ipv4.ip_forward \
  net.core.default_qdisc \
  net.ipv4.tcp_congestion_control \
  net.core.rmem_max \
  net.core.wmem_max \
  net.ipv4.tcp_mtu_probing \
  net.ipv4.tcp_fastopen
tc qdisc show dev "${WAN_IF}"
iptables -t mangle -L FORWARD -n -v | grep -E 'TCPMSS|Chain' || true
echo "服务端 WireGuard 公钥: $(cat /etc/wireguard/server.pub)"

cat <<'GUIDE'

--- sing-box 凭证生成参考（替换模板占位符后复制到 /etc/sing-box/config.json）---
  openssl rand -base64 24                         # Hysteria2 password
  sing-box generate uuid                          # VLESS UUID
  sing-box generate reality-keypair               # Reality PrivateKey / PublicKey
  openssl rand -hex 8                             # Reality short_id
  sing-box check -c /etc/sing-box/config.json     # 上线前校验配置
  systemctl enable --now sing-box                 # 启用服务

--- 一键原值回滚指令（仅回滚网络栈调优与 MSS Clamping，不删 WireGuard 密钥）---
  systemctl disable --now yg-vpn-mss-clamp.service
  rm -f /etc/systemd/system/yg-vpn-mss-clamp.service /usr/local/sbin/yg-vpn-mss-clamp.sh \
        /etc/sysctl.d/99-yg-vpn-perf.conf /etc/modules-load.d/99-yg-vpn-bbr.conf
  systemctl daemon-reload
  sysctl -p /root/yg-vpn-sysctl-backup-orig.conf
  sysctl --system
  tc qdisc replace dev "${WAN_IF:-eth0}" root mq 2>/dev/null || tc qdisc replace dev "${WAN_IF:-eth0}" root fq_codel
GUIDE
EOF
  }

  if [[ -n "${out_file}" ]]; then
    local out_parent
    out_parent="$(dirname -- "${out_file}")"
    mkdir -p "${out_parent}"
    render_server_init_script > "${out_file}"
    chmod 0755 "${out_file}"
    printf '已生成 Ubuntu 24.04 节点初始化脚本: %s\n' "${out_file}"
  else
    render_server_init_script
  fi
}

cmd_issue_device() {
  local node_id="" node_name="" region="" device=""
  local server_endpoint="" server_pubkey="" client_ip=""
  local out_dir="" extra_proxies_arg=""
  local mtu="1360" dns="1.1.1.1, 8.8.8.8" allowed_ips="0.0.0.0/0"
  local keepalive="25" listen_port="" force=false

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --node-id)
        [[ $# -ge 2 ]] || die "--node-id 缺少参数"
        node_id="$2"
        shift 2
        ;;
      --node-id=*)
        node_id="${1#*=}"
        shift
        ;;
      --name)
        [[ $# -ge 2 ]] || die "--name 缺少参数"
        node_name="$2"
        shift 2
        ;;
      --name=*)
        node_name="${1#*=}"
        shift
        ;;
      --region)
        [[ $# -ge 2 ]] || die "--region 缺少参数"
        region="$2"
        shift 2
        ;;
      --region=*)
        region="${1#*=}"
        shift
        ;;
      --device)
        [[ $# -ge 2 ]] || die "--device 缺少参数"
        device="$2"
        shift 2
        ;;
      --device=*)
        device="${1#*=}"
        shift
        ;;
      --server-endpoint)
        [[ $# -ge 2 ]] || die "--server-endpoint 缺少参数"
        server_endpoint="$2"
        shift 2
        ;;
      --server-endpoint=*)
        server_endpoint="${1#*=}"
        shift
        ;;
      --server-pubkey)
        [[ $# -ge 2 ]] || die "--server-pubkey 缺少参数"
        server_pubkey="$2"
        shift 2
        ;;
      --server-pubkey=*)
        server_pubkey="${1#*=}"
        shift
        ;;
      --client-ip)
        [[ $# -ge 2 ]] || die "--client-ip 缺少参数"
        client_ip="$2"
        shift 2
        ;;
      --client-ip=*)
        client_ip="${1#*=}"
        shift
        ;;
      --out-dir)
        [[ $# -ge 2 ]] || die "--out-dir 缺少参数"
        out_dir="$2"
        shift 2
        ;;
      --out-dir=*)
        out_dir="${1#*=}"
        shift
        ;;
      --extra-proxies)
        [[ $# -ge 2 ]] || die "--extra-proxies 缺少参数"
        extra_proxies_arg="$2"
        shift 2
        ;;
      --extra-proxies=*)
        extra_proxies_arg="${1#*=}"
        shift
        ;;
      --mtu)
        [[ $# -ge 2 ]] || die "--mtu 缺少参数"
        mtu="$2"
        shift 2
        ;;
      --mtu=*)
        mtu="${1#*=}"
        shift
        ;;
      --dns)
        [[ $# -ge 2 ]] || die "--dns 缺少参数"
        dns="$2"
        shift 2
        ;;
      --dns=*)
        dns="${1#*=}"
        shift
        ;;
      --allowed-ips)
        [[ $# -ge 2 ]] || die "--allowed-ips 缺少参数"
        allowed_ips="$2"
        shift 2
        ;;
      --allowed-ips=*)
        allowed_ips="${1#*=}"
        shift
        ;;
      --keepalive)
        [[ $# -ge 2 ]] || die "--keepalive 缺少参数"
        keepalive="$2"
        shift 2
        ;;
      --keepalive=*)
        keepalive="${1#*=}"
        shift
        ;;
      --listen-port)
        [[ $# -ge 2 ]] || die "--listen-port 缺少参数"
        listen_port="$2"
        shift 2
        ;;
      --listen-port=*)
        listen_port="${1#*=}"
        shift
        ;;
      --force)
        force=true
        shift
        ;;
      -h|--help)
        usage_issue_device
        exit 0
        ;;
      *)
        die "issue-device 未知参数: $1（使用 --help 查看用法）"
        ;;
    esac
  done

  [[ -n "${node_id}" ]] || die "issue-device 缺少必填参数 --node-id"
  [[ "${node_id}" =~ ^[a-zA-Z0-9._-]+$ && "${node_id}" != *".."* ]] \
    || die "--node-id 仅允许字母/数字/._- 且不能包含 '..': ${node_id}"
  [[ -n "${node_name}" ]] || die "issue-device 缺少必填参数 --name"
  [[ -n "${region}" ]] || die "issue-device 缺少必填参数 --region"
  [[ -n "${device}" ]] || die "issue-device 缺少必填参数 --device"
  [[ "${device}" =~ ^[a-zA-Z0-9._-]+$ && "${device}" != *".."* ]] \
    || die "--device 仅允许字母/数字/._- 且不能包含 '..': ${device}"
  [[ -n "${server_endpoint}" ]] || die "issue-device 缺少必填参数 --server-endpoint"
  [[ -n "${server_pubkey}" ]] || die "issue-device 缺少必填参数 --server-pubkey"
  [[ -n "${client_ip}" ]] || die "issue-device 缺少必填参数 --client-ip"

  validate_endpoint "${server_endpoint}"
  validate_wg_pubkey "${server_pubkey}"
  validate_client_cidr "${client_ip}"
  validate_mtu "${mtu}"
  [[ "${keepalive}" =~ ^[0-9]+$ ]] || die "--keepalive 必须为非负整数: ${keepalive}"
  if [[ -n "${listen_port}" ]]; then
    validate_port "--listen-port" "${listen_port}"
  fi

  local region_norm
  region_norm="$(printf '%s' "${region}" | tr '[:lower:]' '[:upper:]')"
  [[ "${region_norm}" == "UK" ]] && region_norm="GB"
  [[ "${region_norm}" =~ ^[A-Z]{2,8}$ ]] || die "--region 地区码无效（示例: JP/SG/US/GB/OTHER）: ${region}"

  if [[ -z "${out_dir}" ]]; then
    out_dir="./yg-issued-${node_id}-${device}"
  fi

  local extra_proxies_yaml=""
  if [[ -n "${extra_proxies_arg}" ]]; then
    if [[ -f "${extra_proxies_arg}" ]]; then
      extra_proxies_yaml="$(cat -- "${extra_proxies_arg}")"
    elif [[ "${extra_proxies_arg}" == *$'\n'* || "${extra_proxies_arg}" == "  - name:"* ]]; then
      extra_proxies_yaml="${extra_proxies_arg}"
    else
      die "--extra-proxies 指定的文件不存在（若是内联 YAML 请以两个空格 '  - name:' 开头）: ${extra_proxies_arg}"
    fi

    # 与 YGNodePackage.validateExtraProxiesYAML 保持严格一致：防顶层 YAML 注入
    local line trimmed first_valid="" valid_count=0
    while IFS= read -r line || [[ -n "${line}" ]]; do
      line="${line%$'\r'}"
      trimmed="${line#"${line%%[![:space:]]*}"}"
      [[ -z "${trimmed}" || "${trimmed}" == \#* ]] && continue
      valid_count=$((valid_count + 1))
      if [[ -z "${first_valid}" ]]; then
        first_valid="${line}"
        if [[ "${first_valid}" != "  - name:"* ]]; then
          die "--extra-proxies 格式无效：首条有效行必须以两个空格 '  - name:' 开头。"
        fi
      fi
      if [[ "${line}" != "  "* ]]; then
        die "--extra-proxies 格式无效：所有有效行必须以两个空格缩进（拒绝顶层 YAML 键注入）。"
      fi
    done <<< "${extra_proxies_yaml}"
    if [[ "${valid_count}" -eq 0 ]]; then
      die "--extra-proxies 不包含任何有效代理条目。"
    fi
  fi

  local conf_path="${out_dir}/${device}.conf"
  local ygnode_path="${out_dir}/${device}.ygnode"

  if [[ "${force}" != true ]]; then
    if [[ -e "${conf_path}" || -e "${ygnode_path}" ]]; then
      die "目标文件已存在（${conf_path} 或 ${ygnode_path}）；为防止覆盖已签发设备私钥已中止，如需覆盖请显式加 --force。"
    fi
  fi

  command -v python3 >/dev/null 2>&1 || command -v jq >/dev/null 2>&1 \
    || die "需要 python3 或 jq 以生成标准 .ygnode JSON 文件。"

  generate_wg_keypair

  local created_dir=false
  if [[ ! -d "${out_dir}" ]]; then
    mkdir -p "${out_dir}"
    chmod 0700 "${out_dir}"
    created_dir=true
  fi

  local wg_conf
  wg_conf="# YG VPN WireGuard Client Config
# Node: ${node_name} (${node_id}, ${region_norm})
# Device: ${device}
[Interface]
PrivateKey = ${WG_PRIVKEY}
Address = ${client_ip}
DNS = ${dns}
MTU = ${mtu}"
  if [[ -n "${listen_port}" ]]; then
    wg_conf+="
ListenPort = ${listen_port}"
  fi
  wg_conf+="

[Peer]
PublicKey = ${server_pubkey}
Endpoint = ${server_endpoint}
AllowedIPs = ${allowed_ips}
PersistentKeepalive = ${keepalive}
"

  # 在严格 umask 077 下原子落盘 .conf 与 .ygnode，不通过命令行参数传递私钥
  local tmp_conf tmp_ygnode
  tmp_conf="${out_dir}/.${device}.conf.tmp.$$"
  tmp_ygnode="${out_dir}/.${device}.ygnode.tmp.$$"

  (
    umask 077
    printf '%s' "${wg_conf}" > "${tmp_conf}"
    chmod 0600 "${tmp_conf}"

    if command -v python3 >/dev/null 2>&1; then
      if [[ -n "${extra_proxies_yaml}" ]]; then
        printf '%s' "${extra_proxies_yaml}" > "${out_dir}/.${device}.extra.tmp.$$"
        chmod 0600 "${out_dir}/.${device}.extra.tmp.$$"
      fi
      python3 - "${tmp_conf}" "${tmp_ygnode}" "${node_id}" "${node_name}" "${region_norm}" "${out_dir}/.${device}.extra.tmp.$$" <<'PY'
import json, os, sys

conf_path, out_path, node_id, name, region_code, extra_path = sys.argv[1:7]
with open(conf_path, "r", encoding="utf-8") as f:
    wg_text = f.read()

pkg = {
    "version": 1,
    "nodeID": node_id,
    "name": name,
    "regionCode": region_code,
    "wireGuardConfig": wg_text,
}

if os.path.exists(extra_path):
    with open(extra_path, "r", encoding="utf-8") as f:
        extra_text = f.read()
    os.unlink(extra_path)
    if extra_text.strip():
        pkg["extraProxiesYAML"] = extra_text

fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(pkg, f, ensure_ascii=False, indent=2, sort_keys=True)
    f.write("\n")
PY
    else
      if [[ -n "${extra_proxies_yaml}" ]]; then
        jq -n -S \
          --argjson version 1 \
          --arg nodeID "${node_id}" \
          --arg name "${node_name}" \
          --arg regionCode "${region_norm}" \
          --rawfile wireGuardConfig "${tmp_conf}" \
          --arg extraProxiesYAML "${extra_proxies_yaml}" \
          '{version: $version, nodeID: $nodeID, name: $name, regionCode: $regionCode, wireGuardConfig: $wireGuardConfig, extraProxiesYAML: $extraProxiesYAML}' \
          > "${tmp_ygnode}"
      else
        jq -n -S \
          --argjson version 1 \
          --arg nodeID "${node_id}" \
          --arg name "${node_name}" \
          --arg regionCode "${region_norm}" \
          --rawfile wireGuardConfig "${tmp_conf}" \
          '{version: $version, nodeID: $nodeID, name: $name, regionCode: $regionCode, wireGuardConfig: $wireGuardConfig}' \
          > "${tmp_ygnode}"
      fi
      chmod 0600 "${tmp_ygnode}"
    fi

    mv -f "${tmp_conf}" "${conf_path}"
    mv -f "${tmp_ygnode}" "${ygnode_path}"
    chmod 0600 "${conf_path}" "${ygnode_path}"
  )

  # 清理内存中的私钥变量，确保后续输出绝不泄露私钥
  WG_PRIVKEY=""
  wg_conf=""

  cat <<EOF
已为设备签发独立 WireGuard 配置与 YG VPN 节点包（私钥仅存于 0600 文件，未在终端回显）:
  节点 ID:      ${node_id}
  节点名称:     ${node_name}
  地区代码:     ${region_norm}
  设备标识:     ${device}
  密钥生成后端: ${WG_KEYGEN_BACKEND}
  WireGuard:    ${conf_path} (chmod 0600)
  YG 节点包:    ${ygnode_path} (chmod 0600)
  客户端公钥:   ${WG_PUBKEY}
$(if [[ "${created_dir}" == true ]]; then printf '  输出目录权限: %s (chmod 0700)\n' "${out_dir}"; fi)

--- [服务端登记命令（即时生效）] ---
wg set wg0 peer '${WG_PUBKEY}' allowed-ips '${client_ip}'

--- [服务端持久化配置（追加到 /etc/wireguard/wg0.conf）] ---
# ${device} (${node_id} / ${node_name})
[Peer]
PublicKey = ${WG_PUBKEY}
AllowedIPs = ${client_ip}

--- [服务端撤销命令] ---
wg set wg0 peer '${WG_PUBKEY}' remove
# 撤销后请同步移除 /etc/wireguard/wg0.conf 中对应 [Peer] 段。
EOF
}

main() {
  if [[ $# -eq 0 ]]; then
    usage
    exit 1
  fi

  local subcmd="$1"
  shift
  case "${subcmd}" in
    server-init)
      cmd_server_init "$@"
      ;;
    issue-device)
      cmd_issue_device "$@"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "未知子命令: ${subcmd}（仅支持 server-init / issue-device，使用 --help 查看用法）"
      ;;
  esac
}

main "$@"
