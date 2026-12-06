#!/usr/bin/env bash
set -euo pipefail

# 拉取 YG VPN 构建所需的独立开源 mihomo 核心（macOS arm64，去 setuid，权限 0755）
MIHOMO_VERSION="${MIHOMO_VERSION:-v1.19.34}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${REPO_ROOT}/Vendor/Mihomo"
TARGET_BIN="${TARGET_DIR}/yg-mihomo"
DOWNLOAD_URL="https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/mihomo-darwin-arm64-${MIHOMO_VERSION}.gz"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  cat <<EOF
用法: $(basename "$0") [--force]

拉取 MetaCubeX/mihomo (${MIHOMO_VERSION}, darwin-arm64) 至:
  ${TARGET_BIN}

环境变量:
  MIHOMO_VERSION   指定版本号（默认: ${MIHOMO_VERSION}）
  HTTPS_PROXY      可选代理地址（如 http://127.0.0.1:7890）
EOF
  exit 0
fi

FORCE=false
if [[ $# -gt 1 ]]; then
  echo "error: 参数过多（使用 --help 查看用法）" >&2
  exit 1
elif [[ "${1:-}" == "--force" ]]; then
  FORCE=true
elif [[ -n "${1:-}" ]]; then
  echo "error: 未知参数: $1（使用 --help 查看用法）" >&2
  exit 1
fi

if [[ -x "${TARGET_BIN}" && "${FORCE}" != true ]]; then
  echo "已存在内置核心: ${TARGET_BIN}"
  "${TARGET_BIN}" -v || true
  echo "如需重新下载，请传入 --force。"
  exit 0
fi

mkdir -p "${TARGET_DIR}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/yg-fetch-mihomo.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "正在下载 mihomo ${MIHOMO_VERSION} (darwin-arm64)..."
curl -fL --retry 3 --connect-timeout 15 --max-time 180 \
  -o "${TMP_DIR}/mihomo.gz" "${DOWNLOAD_URL}"

gzip -dc "${TMP_DIR}/mihomo.gz" > "${TMP_DIR}/yg-mihomo"
chmod 0755 "${TMP_DIR}/yg-mihomo"
/usr/bin/xattr -c "${TMP_DIR}/yg-mihomo" 2>/dev/null || true

# 验证可执行且无 setuid/setgid 位
"${TMP_DIR}/yg-mihomo" -v
mv -f "${TMP_DIR}/yg-mihomo" "${TARGET_BIN}"
chmod 0755 "${TARGET_BIN}"
echo "已就绪: ${TARGET_BIN}"
