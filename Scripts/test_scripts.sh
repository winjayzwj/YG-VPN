#!/usr/bin/env bash
set -euo pipefail

# YG VPN 发布与运维脚本离线自测套件
# - 仅做语法、dry-run 与临时目录离线校验
# - 绝不执行 xcodebuild，绝不连接线上服务器，绝不触碰 Clash Party 或 /Applications/YG VPN.app

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
RELEASE_SCRIPT="${SCRIPT_DIR}/release-macos.sh"
FETCH_DEPS_SCRIPT="${SCRIPT_DIR}/fetch-deps.sh"
PROVISION_SCRIPT="${SCRIPT_DIR}/provision-node.sh"
BUILD_MACOS_SCRIPT="${REPO_ROOT}/ProxyEngine/build-macos.sh"
SELF_SCRIPT="${SCRIPT_DIR}/test_scripts.sh"

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/yg-vpn-scripts-test.XXXXXX")"
cleanup() {
  rm -rf "${TMP_ROOT}"
}
trap cleanup EXIT

PASS_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '[PASS] %s\n' "$1"
}

fail() {
  printf '[FAIL] %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  local haystack="$1" needle="$2" desc="$3"
  if ! printf '%s' "${haystack}" | grep -Fq -- "${needle}"; then
    fail "${desc}（未找到预期片段: ${needle}）"
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" desc="$3"
  if printf '%s' "${haystack}" | grep -Fq -- "${needle}"; then
    fail "${desc}（不应出现片段: ${needle}）"
  fi
}

file_mode() {
  local target="$1"
  if /usr/bin/stat -f '%Lp' "${target}" >/dev/null 2>&1; then
    /usr/bin/stat -f '%Lp' "${target}"
  else
    stat -c '%a' "${target}"
  fi
}

printf '=== YG VPN Scripts 离线测试开始 ===\n'

# 1. bash -n 语法与可执行权限校验
for script in "${RELEASE_SCRIPT}" "${FETCH_DEPS_SCRIPT}" "${PROVISION_SCRIPT}" "${BUILD_MACOS_SCRIPT}" "${SELF_SCRIPT}"; do
  [[ -f "${script}" ]] || fail "缺少脚本文件: ${script}"
  [[ -x "${script}" ]] || fail "脚本缺少可执行权限 (+x): ${script}"
  bash -n "${script}" || fail "bash -n 语法检查失败: ${script}"
done
pass "bash -n 语法与可执行权限检查（release-macos.sh / fetch-deps.sh / provision-node.sh / build-macos.sh / test_scripts.sh）"

# 1.5 fetch-deps.sh --help 非项目目录动态路径自定位校验
fetch_help_out="$(cd /tmp && bash "${FETCH_DEPS_SCRIPT}" --help)"
assert_contains "${fetch_help_out}" "${REPO_ROOT}/Vendor/Mihomo/yg-mihomo" "fetch-deps.sh --help 应指向仓库根目录 Vendor/Mihomo/yg-mihomo"
assert_not_contains "${fetch_help_out}" "/outputs/" "fetch-deps.sh 不得残留旧 outputs 嵌套路径"
if bash "${FETCH_DEPS_SCRIPT}" --unknown-option >/dev/null 2>&1; then
  fail "fetch-deps.sh 面对未知参数应当返回非 0"
fi
pass "fetch-deps.sh --help 扁平路径自定位与非法参数拦截"

# 2. release-macos.sh --help & --dry-run（从非项目目录运行，验证路径自定位）
help_out="$(cd /tmp && bash "${RELEASE_SCRIPT}" --help)"
assert_contains "${help_out}" "--sign-identity" "release-macos.sh --help 应包含 --sign-identity"
assert_contains "${help_out}" "--notarize-profile" "release-macos.sh --help 应包含 --notarize-profile"
assert_contains "${help_out}" "--install" "release-macos.sh --help 应包含 --install"
assert_contains "${help_out}" "${REPO_ROOT}/dist/YG VPN.app" "release-macos.sh --help 应显示 dist/YG VPN.app 输出路径"
assert_contains "${help_out}" "${REPO_ROOT}/dist/YG-VPN-macOS-arm64.dmg" "release-macos.sh --help 应显示 dist/YG-VPN-macOS-arm64.dmg 输出路径"

dry_out="$(cd /tmp && bash "${RELEASE_SCRIPT}" --dry-run)"
escaped_output_app="$(printf '%q' "${REPO_ROOT}/dist/YG VPN.app")"
escaped_output_dmg="$(printf '%q' "${REPO_ROOT}/dist/YG-VPN-macOS-arm64.dmg")"
assert_contains "${dry_out}" "仓库根目录: ${REPO_ROOT}" "dry-run 应准确解析扁平仓库根目录"
assert_contains "${dry_out}" "产物目录:   ${REPO_ROOT}/dist" "dry-run 应打印 dist 产物目录"
assert_contains "${dry_out}" "${escaped_output_app}" "dry-run 应将 App 输出至 dist/YG VPN.app"
assert_contains "${dry_out}" "${escaped_output_dmg}" "dry-run 应将 DMG 输出至 dist/YG-VPN-macOS-arm64.dmg"
assert_not_contains "${dry_out}" "/outputs/" "dry-run 不得再引用旧 outputs 路径"
assert_contains "${dry_out}" "GOWORK=off go test -mod=readonly ./..." "dry-run 应打印 Go 单元测试命令"
assert_contains "${dry_out}" "xcodebuild -project PersonalVPN.xcodeproj -scheme PersonalVPN -configuration Release" "dry-run 应打印 Release xcodebuild 命令"
assert_contains "${dry_out}" "CODE_SIGNING_ALLOWED=NO -jobs 2 build" "dry-run 应使用串行 -jobs 2 与 CODE_SIGNING_ALLOWED=NO"
assert_contains "${dry_out}" "Contents/Library/SystemExtensions" "dry-run 应移除 SystemExtensions"
assert_contains "${dry_out}" "--timestamp=none" "默认签名应使用 --timestamp=none"
assert_contains "${dry_out}" "yg-tunnel" "dry-run 应签 yg-tunnel"
assert_contains "${dry_out}" "yg-mihomo" "dry-run 应签 yg-mihomo"
assert_contains "${dry_out}" "codesign --verify --deep --strict" "dry-run 应执行严格验签"
assert_contains "${dry_out}" "hdiutil create" "dry-run 应包含 DMG 打包步骤"
assert_contains "${dry_out}" "hdiutil attach" "dry-run 应包含 DMG 挂载验签步骤"
assert_contains "${dry_out}" "跳过公证" "默认 dry-run 应跳过公证"
assert_contains "${dry_out}" "跳过安装" "默认 dry-run 应跳过安装"
pass "release-macos.sh --dry-run（非项目目录定位与默认 7 步流程验证）"

dry_full_out="$(bash "${RELEASE_SCRIPT}" \
  --dry-run \
  --skip-go-test \
  --sign-identity "Developer ID Application: Example Corp (TEST123456)" \
  --notarize-profile "yg-notary-profile" \
  --install)"
assert_contains "${dry_full_out}" "跳过 Go 测试" "--skip-go-test 应跳过 Go 测试"
assert_contains "${dry_full_out}" "时间戳策略: --timestamp" "启用公证应切换为 --timestamp"
assert_not_contains "${dry_full_out}" "--timestamp=none" "启用公证不应使用 --timestamp=none"
assert_contains "${dry_full_out}" "notarytool submit" "启用公证应调用 notarytool submit"
assert_contains "${dry_full_out}" "stapler staple" "启用公证应调用 stapler staple"
assert_contains "${dry_full_out}" "osascript" "启用 --install 应优雅退出 YG VPN"
assert_contains "${dry_full_out}" "/Applications/YG VPN.app" "启用 --install 应安装至 /Applications/YG VPN.app"
assert_contains "${dry_full_out}" "绝不触碰 Clash Party" "启用 --install 应声明不触碰 Clash Party"

if bash "${RELEASE_SCRIPT}" --unknown-option >/dev/null 2>&1; then
  fail "release-macos.sh 面对未知参数应当返回非 0"
fi
pass "release-macos.sh 可选参数分支（--skip-go-test / --notarize-profile / --install / 非法参数拦截）"

# 3. provision-node.sh server-init 验证
server_init_file="${TMP_ROOT}/init-sg.sh"
bash "${PROVISION_SCRIPT}" server-init \
  --region sg \
  --ipv4 203.0.113.10 \
  --ipv6 2001:db8::10 \
  --wg-port 51820 \
  --mtu 1360 \
  --out "${server_init_file}" >/dev/null

bash -n "${server_init_file}" || fail "server-init 生成的脚本语法检查失败"
server_init_content="$(cat "${server_init_file}")"
assert_contains "${server_init_content}" "tcp_bbr" "server-init 应包含 tcp_bbr"
assert_contains "${server_init_content}" "net.core.default_qdisc = fq" "server-init 应包含 default_qdisc = fq"
assert_contains "${server_init_content}" "eth0" "server-init 应默认包含 eth0"
assert_contains "${server_init_content}" "net.core.rmem_max = 16777216" "server-init 应包含 16MB 缓冲区"
assert_contains "${server_init_content}" "net.ipv4.tcp_mtu_probing = 1" "server-init 应包含 tcp_mtu_probing = 1"
assert_contains "${server_init_content}" "net.ipv4.tcp_fastopen = 3" "server-init 应包含 tcp_fastopen = 3"
assert_contains "${server_init_content}" "yg-vpn-mss-clamp.service" "server-init 应包含 MSS Clamping systemd 服务"
assert_contains "${server_init_content}" "<<'MSSEOF'" "server-init 的 MSS 辅助脚本应使用单引号 heredoc 防止变量提前展开"
assert_contains "${server_init_content}" 'WAN_IF="${1:-eth0}"' "server-init 的 MSS 辅助脚本应原样保留参数变量"
assert_contains "${server_init_content}" 'ACTION="${2:-start}"' "server-init 的 MSS 辅助脚本应原样保留 ACTION 变量"
assert_contains "${server_init_content}" "--clamp-mss-to-pmtu" "server-init 应包含 TCPMSS --clamp-mss-to-pmtu"
assert_contains "${server_init_content}" "wg0.conf" "server-init 应包含 WireGuard wg0 配置框架"
assert_contains "${server_init_content}" "WG_MTU=\"1360\"" "server-init 应写入指定 MTU 1360"
assert_contains "${server_init_content}" "\"prefer_ipv4\"" "server-init sing-box 模板应包含 prefer_ipv4"
assert_contains "${server_init_content}" "\"hysteria2\"" "server-init sing-box 模板应包含 Hysteria2"
assert_contains "${server_init_content}" "\"vless\"" "server-init sing-box 模板应包含 VLESS"
assert_contains "${server_init_content}" "\"reality\"" "server-init sing-box 模板应包含 Reality"
assert_contains "${server_init_content}" "yg-vpn-sysctl-backup-orig.conf" "server-init 应包含原值备份与回滚指令"
assert_not_contains "${server_init_content}" "172.237.6.124" "server-init 不得硬编码现有线上服务器 IP"

# 验证内嵌的 sing-box JSON 模板本身为合法 JSON
python3 - "${server_init_file}" <<'PY'
import json, re, sys

text = open(sys.argv[1], "r", encoding="utf-8").read()
m = re.search(r"cat > \"\$\{SINGBOX_TEMPLATE\}\" <<SBEOF\n(.*?)\nSBEOF", text, re.S)
assert m, "未在 server-init 中提取到 sing-box JSON 模板块"
rendered = m.group(1).replace("${HY2_PORT}", "8443").replace("${REALITY_PORT}", "443")
cfg = json.loads(rendered)
assert cfg["dns"]["strategy"] == "prefer_ipv4"
assert cfg["outbounds"][0]["domain_strategy"] == "prefer_ipv4"
types = {ib["type"] for ib in cfg["inbounds"]}
assert {"hysteria2", "vless"} <= types
PY
pass "provision-node.sh server-init（语法/调优参数/MSS Clamping/wg0/sing-box JSON 模板/回滚指令）"

# 4. provision-node.sh issue-device 基础签发验证（使用 RFC 7748 公开测试公钥，非真实密钥）
TEST_SERVER_PUBKEY="hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
OUT_BASIC="${TMP_ROOT}/issued-basic"

issue_out="$(bash "${PROVISION_SCRIPT}" issue-device \
  --node-id sg-001 \
  --name "Singapore 01" \
  --region sg \
  --device macbook-air \
  --server-endpoint "[2001:db8::10]:51820" \
  --server-pubkey "${TEST_SERVER_PUBKEY}" \
  --client-ip "10.66.66.3/32" \
  --out-dir "${OUT_BASIC}")"

CONF_FILE="${OUT_BASIC}/macbook-air.conf"
YGNODE_FILE="${OUT_BASIC}/macbook-air.ygnode"

[[ -f "${CONF_FILE}" ]] || fail "未产出 WireGuard .conf 文件: ${CONF_FILE}"
[[ -f "${YGNODE_FILE}" ]] || fail "未产出 .ygnode 文件: ${YGNODE_FILE}"

conf_perm="$(file_mode "${CONF_FILE}")"
ygnode_perm="$(file_mode "${YGNODE_FILE}")"
[[ "${conf_perm}" == "600" ]] || fail ".conf 权限应为 600，实际为 ${conf_perm}"
[[ "${ygnode_perm}" == "600" ]] || fail ".ygnode 权限应为 600，实际为 ${ygnode_perm}"

assert_contains "${issue_out}" "wg set wg0 peer '" "issue-device 应打印服务端登记命令"
assert_contains "${issue_out}" "allowed-ips '10.66.66.3/32'" "issue-device 登记命令应含客户端 IP"
assert_contains "${issue_out}" "remove" "issue-device 应打印服务端撤销命令"

python3 - "${CONF_FILE}" "${YGNODE_FILE}" "${TEST_SERVER_PUBKEY}" <<'PY' "${issue_out}"
import base64, json, re, sys

conf_path, ygnode_path, expected_srv_pub, stdout_text = sys.argv[1:5]
conf_text = open(conf_path, "r", encoding="utf-8").read()
pkg = json.loads(open(ygnode_path, "r", encoding="utf-8").read())

# 严格对齐 YGNodePackage schema
assert pkg["version"] == 1, f"unexpected version: {pkg.get('version')}"
assert pkg["nodeID"] == "sg-001"
assert pkg["name"] == "Singapore 01"
assert pkg["regionCode"] == "SG"
assert pkg["wireGuardConfig"] == conf_text
assert "extraProxiesYAML" not in pkg

# 校验 PrivateKey 与 stdout 公钥满足 RFC 7748 对应关系，且 stdout 绝不泄露私钥
m_priv = re.search(r"^PrivateKey\s*=\s*(\S+)$", conf_text, re.M)
assert m_priv, "conf 缺少 PrivateKey"
priv_b64 = m_priv.group(1)
assert priv_b64 not in stdout_text, "严重安全错误: 私钥泄露到 stdout!"

priv_bytes = base64.b64decode(priv_b64)
assert len(priv_bytes) == 32, f"私钥解码长度应为 32，实际 {len(priv_bytes)}"

# 校验端点与服务端公钥写入
assert f"PublicKey = {expected_srv_pub}" in conf_text
assert "Endpoint = [2001:db8::10]:51820" in conf_text
assert "Address = 10.66.66.3/32" in conf_text
assert "MTU = 1360" in conf_text

# 独立验证 X25519 公钥推导（含 RFC 7748 Section 6.1 向量自检）
P = (1 << 255) - 19
A24 = 121665
def x25519_pub(k_bytes: bytes) -> bytes:
    k_arr = bytearray(k_bytes)
    k_arr[0] &= 248
    k_arr[31] &= 127
    k_arr[31] |= 64
    k = int.from_bytes(k_arr, "little")
    x_1 = 9
    x_2, z_2 = 1, 0
    x_3, z_3 = 9, 1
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
    return ((x_2 * pow(z_2, P - 2, P)) % P).to_bytes(32, "little")

# RFC 7748 Section 6.1 vector check
vec_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
vec_pub = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
assert x25519_pub(vec_priv) == vec_pub

derived_pub_b64 = base64.b64encode(x25519_pub(priv_bytes)).decode("ascii")
assert f"wg set wg0 peer '{derived_pub_b64}'" in stdout_text, "stdout 公钥与 PrivateKey 推导结果不一致"
PY
pass "provision-node.sh issue-device 基础签发（0600 权限 / .ygnode schema / X25519 数学验算 / 私钥零回显）"

# 5. 防止意外覆盖已有设备密钥
if bash "${PROVISION_SCRIPT}" issue-device \
  --node-id sg-001 \
  --name "Singapore 01" \
  --region sg \
  --device macbook-air \
  --server-endpoint "[2001:db8::10]:51820" \
  --server-pubkey "${TEST_SERVER_PUBKEY}" \
  --client-ip "10.66.66.3/32" \
  --out-dir "${OUT_BASIC}" >/dev/null 2>&1; then
  fail "重复签发同名设备未传 --force 时应当拒绝覆盖"
fi
pass "provision-node.sh issue-device 默认拒绝覆盖已有设备私钥"

# 6. 带合法 --extra-proxies 文件签发验证
EXTRA_YAML="${TMP_ROOT}/extra-proxies.yaml"
cat > "${EXTRA_YAML}" <<'EOF'
# 多协议顺序回退条目（2 空格缩进）
  - name: "SG-01-Hy2-v6"
    type: hysteria2
    server: "2001:db8::10"
    port: 8443
    password: "test-placeholder-only"
  - name: "SG-01-Reality-v6"
    type: vless
    server: "2001:db8::10"
    port: 443
    uuid: "00000000-0000-4000-8000-000000000001"
EOF

OUT_EXTRA="${TMP_ROOT}/issued-extra"
bash "${PROVISION_SCRIPT}" issue-device \
  --node-id sg-001 \
  --name "Singapore 01" \
  --region uk \
  --device mac-studio \
  --server-endpoint "203.0.113.10:51820" \
  --server-pubkey "${TEST_SERVER_PUBKEY}" \
  --client-ip "10.66.66.4/32" \
  --extra-proxies "${EXTRA_YAML}" \
  --out-dir "${OUT_EXTRA}" >/dev/null

[[ "$(file_mode "${OUT_EXTRA}/mac-studio.conf")" == "600" ]] || fail "extra 场景 .conf 权限应为 600"
[[ "$(file_mode "${OUT_EXTRA}/mac-studio.ygnode")" == "600" ]] || fail "extra 场景 .ygnode 权限应为 600"

python3 - "${OUT_EXTRA}/mac-studio.ygnode" <<'PY'
import json, sys
pkg = json.loads(open(sys.argv[1], "r", encoding="utf-8").read())
assert pkg["version"] == 1
assert pkg["regionCode"] == "GB", "UK 应规范为 GB"
extra = pkg["extraProxiesYAML"]
assert extra.index("SG-01-Hy2-v6") < extra.index("SG-01-Reality-v6")
PY
pass "provision-node.sh issue-device 带 --extra-proxies 与地区码 UK->GB 规范化"

# 7. 恶意顶层 YAML 注入拦截验证
BAD_YAML="${TMP_ROOT}/bad-proxies.yaml"
cat > "${BAD_YAML}" <<'EOF'
  - name: "OK-Line"
    type: hysteria2
rules:
  - MATCH,DIRECT
EOF

OUT_BAD="${TMP_ROOT}/issued-bad"
if bash "${PROVISION_SCRIPT}" issue-device \
  --node-id sg-001 \
  --name "Singapore 01" \
  --region SG \
  --device mac-bad \
  --server-endpoint "203.0.113.10:51820" \
  --server-pubkey "${TEST_SERVER_PUBKEY}" \
  --client-ip "10.66.66.5/32" \
  --extra-proxies "${BAD_YAML}" \
  --out-dir "${OUT_BAD}" >/dev/null 2>&1; then
  fail "带顶层 YAML 注入的 --extra-proxies 应被拦截"
fi
[[ ! -e "${OUT_BAD}/mac-bad.ygnode" ]] || fail "拦截失败场景不应生成半成品 .ygnode"
pass "provision-node.sh issue-device 顶层 YAML 注入拦截"

# 8. Policy/yaml_import.rb 语法校验
/usr/bin/ruby --disable-gems -c "${REPO_ROOT}/Policy/yaml_import.rb" >/dev/null || fail "Policy/yaml_import.rb Ruby 语法校验失败"
pass "Policy/yaml_import.rb Ruby 语法校验"

# 9. macOS 订阅/解析器/引擎离线单元测试（零 xcodebuild，临时目录编译轻量 WireGuardKit shim）
if command -v swiftc >/dev/null 2>&1; then
  WG_SHIM_DIR="${TMP_ROOT}/wg-shim"
  mkdir -p "${WG_SHIM_DIR}"
  cat > "${WG_SHIM_DIR}/WireGuardKit.swift" <<'SWIFT'
import Foundation
import Network

public class BaseKey: Hashable, @unchecked Sendable {
    public let rawValue: Data
    public var base64Key: String { rawValue.base64EncodedString() }

    public init?(base64Key: String) {
        guard let data = Data(base64Encoded: base64Key), data.count == 32 else { return nil }
        self.rawValue = data
    }

    public init?(rawValue: Data) {
        guard rawValue.count == 32 else { return nil }
        self.rawValue = rawValue
    }

    public static func == (lhs: BaseKey, rhs: BaseKey) -> Bool { lhs.rawValue == rhs.rawValue }
    public func hash(into hasher: inout Hasher) { hasher.combine(rawValue) }
}

public final class PrivateKey: BaseKey, @unchecked Sendable {}
public final class PublicKey: BaseKey, @unchecked Sendable {}
public final class PreSharedKey: BaseKey, @unchecked Sendable {}

public struct IPAddressRange: Equatable, Sendable {
    public let address: IPAddress
    public let networkPrefixLength: UInt8
    public var stringRepresentation: String { "\(address)/\(networkPrefixLength)" }

    public init?(from string: String) {
        let parts = string.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let prefix = UInt8(parts[1]) else { return nil }
        let host = String(parts[0])
        if let v4 = IPv4Address(host), prefix <= 32 {
            self.address = v4
            self.networkPrefixLength = prefix
        } else if let v6 = IPv6Address(host), prefix <= 128 {
            self.address = v6
            self.networkPrefixLength = prefix
        } else {
            return nil
        }
    }

    public static func == (lhs: IPAddressRange, rhs: IPAddressRange) -> Bool {
        lhs.stringRepresentation == rhs.stringRepresentation
    }
}

public struct DNSServer: Equatable, Sendable {
    public let address: IPAddress
    public var stringRepresentation: String { "\(address)" }

    public init?(from string: String) {
        if let v4 = IPv4Address(string) {
            self.address = v4
        } else if let v6 = IPv6Address(string) {
            self.address = v6
        } else {
            return nil
        }
    }

    public static func == (lhs: DNSServer, rhs: DNSServer) -> Bool {
        lhs.stringRepresentation == rhs.stringRepresentation
    }
}

public struct Endpoint: Equatable, Sendable {
    public let host: NWEndpoint.Host
    public let port: NWEndpoint.Port
    public var stringRepresentation: String {
        switch host {
        case .ipv6: return "[\(host)]:\(port.rawValue)"
        default: return "\(host):\(port.rawValue)"
        }
    }

    public init?(from string: String) {
        let s = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        let hostPart: String
        let portPart: String
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return nil }
            let after = s.index(after: close)
            guard after < s.endIndex, s[after] == ":" else { return nil }
            hostPart = String(s[s.index(after: s.startIndex)..<close])
            portPart = String(s[s.index(after: after)...])
        } else {
            guard let colon = s.lastIndex(of: ":") else { return nil }
            hostPart = String(s[..<colon])
            portPart = String(s[s.index(after: colon)...])
        }
        guard !hostPart.isEmpty, let portNum = UInt16(portPart), portNum > 0,
              let nwPort = NWEndpoint.Port(rawValue: portNum) else { return nil }
        if let v4 = IPv4Address(hostPart) {
            self.host = .ipv4(v4)
        } else if let v6 = IPv6Address(hostPart) {
            self.host = .ipv6(v6)
        } else {
            self.host = .name(hostPart, nil)
        }
        self.port = nwPort
    }

    public func hasHostAsIPAddress() -> Bool {
        switch host {
        case .ipv4, .ipv6: return true
        default: return false
        }
    }

    public func hostname() -> String? {
        if case .name(let name, _) = host { return name }
        return nil
    }
}

public struct InterfaceConfiguration: Sendable {
    public var privateKey: PrivateKey
    public var addresses: [IPAddressRange] = []
    public var listenPort: UInt16?
    public var mtu: UInt16?
    public var dns: [DNSServer] = []
    public var dnsSearch: [String] = []

    public init(privateKey: PrivateKey) {
        self.privateKey = privateKey
    }
}

public struct PeerConfiguration: Sendable {
    public var publicKey: PublicKey
    public var preSharedKey: PreSharedKey?
    public var allowedIPs: [IPAddressRange] = []
    public var endpoint: Endpoint?
    public var persistentKeepAlive: UInt16?

    public init(publicKey: PublicKey) {
        self.publicKey = publicKey
    }
}

public final class TunnelConfiguration: @unchecked Sendable {
    public var name: String?
    public var interface: InterfaceConfiguration
    public var peers: [PeerConfiguration]

    public init(name: String?, interface: InterfaceConfiguration, peers: [PeerConfiguration]) {
        self.name = name
        self.interface = interface
        self.peers = peers
    }
}
SWIFT

  swiftc -swift-version 5 -emit-module -emit-library \
    -module-name WireGuardKit \
    -emit-module-path "${WG_SHIM_DIR}/WireGuardKit.swiftmodule" \
    -o "${WG_SHIM_DIR}/libWireGuardKit.dylib" \
    "${WG_SHIM_DIR}/WireGuardKit.swift" \
    || fail "离线测试 WireGuardKit shim 编译失败"

  SWIFT_COMMON_SOURCES=(
    "${REPO_ROOT}/App/ClashPolicy.swift"
    "${REPO_ROOT}/App/YGRuleEngine.swift"
    "${REPO_ROOT}/App/YGTunnel.swift"
    "${REPO_ROOT}/App/ClashControl.swift"
    "${REPO_ROOT}/App/YGTunHelper.swift"
    "${REPO_ROOT}/Shared/String+ArrayConversion.swift"
    "${REPO_ROOT}/Shared/YGNodeBundle.swift"
    "${REPO_ROOT}/Shared/VPNProfile.swift"
    "${REPO_ROOT}/Shared/TunnelConfiguration+WgQuickConfig.swift"
    "${REPO_ROOT}/App/YGYAMLImporter.swift"
    "${REPO_ROOT}/App/YGAuthClient.swift"
    "${REPO_ROOT}/App/YGSubscriptions.swift"
    "${REPO_ROOT}/App/VPNNodes.swift"
    "${REPO_ROOT}/App/YGMihomoEngine.swift"
    "${REPO_ROOT}/App/YGConnectionStateMachine.swift"
  )

  SUB_TEST_BIN="${TMP_ROOT}/test_subscriptions"
  swiftc -swift-version 5 -parse-as-library \
    -I "${WG_SHIM_DIR}" -L "${WG_SHIM_DIR}" -lWireGuardKit \
    -Xlinker -rpath -Xlinker "${WG_SHIM_DIR}" \
    -o "${SUB_TEST_BIN}" \
    "${SWIFT_COMMON_SOURCES[@]}" \
    "${SCRIPT_DIR}/test_subscriptions.swift" \
    || fail "Scripts/test_subscriptions.swift 编译失败"

  (cd "${REPO_ROOT}" && "${SUB_TEST_BIN}") || fail "Scripts/test_subscriptions.swift 运行失败"
  pass "Scripts/test_subscriptions.swift（解析器/订阅存储/云同步/选点保护/引擎配置离线测试）"

  PROP_TEST_BIN="${TMP_ROOT}/test_properties"
  swiftc -swift-version 5 -parse-as-library \
    -I "${WG_SHIM_DIR}" -L "${WG_SHIM_DIR}" -lWireGuardKit \
    -Xlinker -rpath -Xlinker "${WG_SHIM_DIR}" \
    -o "${PROP_TEST_BIN}" \
    "${SWIFT_COMMON_SOURCES[@]}" \
    "${SCRIPT_DIR}/test_properties.swift" \
    || fail "Scripts/test_properties.swift 编译失败"

  (cd "${REPO_ROOT}" && "${PROP_TEST_BIN}") || fail "Scripts/test_properties.swift 运行失败"
  pass "Scripts/test_properties.swift（规则/节点包/单飞刷新/快照缓存/连接状态机属性测试）"
else
  fail "未找到 swiftc，无法运行离线 Swift 测试"
fi

printf '\n=== 全部 %d 项离线测试 PASS ===\n' "${PASS_COUNT}"
