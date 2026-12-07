#!/usr/bin/env bash
set -euo pipefail

# YG VPN macOS Release Pipeline
# 串行构建、签名、打包 DMG、挂载验签、可选公证与安全安装。
# 绝不触碰 Clash Party 或其系统代理配置。

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

DEFAULT_SIGN_IDENTITY="Apple Development: 2726200261@qq.com (JL37YMMN97)"
SIGN_IDENTITY="${DEFAULT_SIGN_IDENTITY}"
APP_VERSION=""
APP_BUILD=""
DO_INSTALL=false
NOTARIZE_PROFILE=""
SKIP_GO_TEST=false
DRY_RUN=false

PROXY_ENGINE_DIR="${REPO_ROOT}/ProxyEngine"
XCODE_PROJECT="${REPO_ROOT}/PersonalVPN.xcodeproj"
MIHOMO_BIN="${REPO_ROOT}/Vendor/Mihomo/yg-mihomo"
DERIVED_DATA_DIR="${REPO_ROOT}/Build"
BUILT_APP="${DERIVED_DATA_DIR}/Build/Products/Release/YG VPN.app"
DIST_DIR="${REPO_ROOT}/dist"
OUTPUT_APP="${DIST_DIR}/YG VPN.app"
OUTPUT_DMG="${DIST_DIR}/YG-VPN-macOS-arm64.dmg"
INSTALLED_APP="/Applications/YG VPN.app"

STAGING_DIR=""
MOUNT_DIR=""
TMP_DMG=""
INSTALL_STAGING=""

usage() {
  cat <<EOF
用法: $(basename "$0") [选项]

YG VPN macOS 本地发布脚本（构建 -> 签名 -> DMG 打包验签 -> 可选公证 -> 可选安装）。

选项:
  --sign-identity <ID>          指定 codesign 证书身份
                                默认: "${DEFAULT_SIGN_IDENTITY}"
                                分发示例: "Developer ID Application: Your Name (TEAMID)"
  --version <x.y.z>             覆写本次构建的 MARKETING_VERSION（例如 1.0.3）
  --build <N>                   覆写本次构建的 CURRENT_PROJECT_VERSION（例如 3）
  --install                     优雅退出 YG VPN 后覆盖安装至 /Applications/YG VPN.app 并验签
                                （绝不触碰 Clash Party 或其代理设置）
  --notarize-profile <profile>  启用 Apple 公证（xcrun notarytool submit --wait + stapler staple）
                                启用公证时自动为 codesign 开启 --timestamp
  --skip-go-test                跳过 ProxyEngine Go 单元测试
  --dry-run                     仅校验路径与参数并打印各步骤命令，不执行构建/签名/安装
  -h, --help                    显示此帮助信息

路径定位（与当前工作目录无关）:
  仓库根目录: ${REPO_ROOT}
  Xcode 工程: ${XCODE_PROJECT}
  App 输出:   ${OUTPUT_APP}
  DMG 输出:   ${OUTPUT_DMG}
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

warn() {
  printf 'warn: %s\n' "$*" >&2
}

step() {
  printf '\n==> [%s] %s\n' "$1" "$2"
}

format_cmd() {
  local out="" arg
  for arg in "$@"; do
    out+="$(printf '%q ' "$arg")"
  done
  printf '%s' "${out% }"
}

run_cmd() {
  if [[ "${DRY_RUN}" == true ]]; then
    printf '[dry-run] %s\n' "$(format_cmd "$@")"
    return 0
  fi
  printf '+ %s\n' "$(format_cmd "$@")"
  "$@"
}

cleanup() {
  if [[ -n "${MOUNT_DIR}" && -d "${MOUNT_DIR}" ]]; then
    if mount | grep -Fq " on ${MOUNT_DIR} "; then
      /usr/bin/hdiutil detach "${MOUNT_DIR}" -quiet >/dev/null 2>&1 \
        || /usr/bin/hdiutil detach "${MOUNT_DIR}" -force -quiet >/dev/null 2>&1 \
        || true
    fi
    rmdir "${MOUNT_DIR}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${STAGING_DIR}" && -d "${STAGING_DIR}" ]]; then
    rm -rf "${STAGING_DIR}"
  fi
  if [[ -n "${TMP_DMG}" && -f "${TMP_DMG}" ]]; then
    rm -f "${TMP_DMG}"
  fi
  if [[ -n "${INSTALL_STAGING}" && -d "${INSTALL_STAGING}" ]]; then
    rm -rf "${INSTALL_STAGING}"
  fi
}
trap cleanup EXIT

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --sign-identity)
        [[ $# -ge 2 ]] || die "--sign-identity 需要一个证书身份参数"
        SIGN_IDENTITY="$2"
        shift 2
        ;;
      --sign-identity=*)
        SIGN_IDENTITY="${1#*=}"
        shift
        ;;
      --install)
        DO_INSTALL=true
        shift
        ;;
      --version)
        [[ $# -ge 2 ]] || die "--version 需要一个语义化版本号（如 1.0.3）"
        APP_VERSION="${2#v}"
        APP_VERSION="${APP_VERSION#V}"
        shift 2
        ;;
      --version=*)
        APP_VERSION="${1#*=}"
        APP_VERSION="${APP_VERSION#v}"
        APP_VERSION="${APP_VERSION#V}"
        shift
        ;;
      --build)
        [[ $# -ge 2 ]] || die "--build 需要一个正整数 Build 号"
        APP_BUILD="$2"
        shift 2
        ;;
      --build=*)
        APP_BUILD="${1#*=}"
        shift
        ;;
      --notarize-profile)
        [[ $# -ge 2 ]] || die "--notarize-profile 需要一个 keychain profile 名称"
        NOTARIZE_PROFILE="$2"
        shift 2
        ;;
      --notarize-profile=*)
        NOTARIZE_PROFILE="${1#*=}"
        shift
        ;;
      --skip-go-test)
        SKIP_GO_TEST=true
        shift
        ;;
      --dry-run)
        DRY_RUN=true
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "未知参数: $1（使用 --help 查看用法）"
        ;;
    esac
  done

  [[ -n "${SIGN_IDENTITY}" ]] || die "--sign-identity 不能为空"
  if [[ -n "${APP_VERSION}" && ! "${APP_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    die "--version 格式无效: ${APP_VERSION}（应为三段语义化版本，如 1.0.3）"
  fi
  if [[ -n "${APP_BUILD}" && ! "${APP_BUILD}" =~ ^[1-9][0-9]*$ ]]; then
    die "--build 必须为正整数: ${APP_BUILD}"
  fi
}

validate_workspace() {
  [[ -d "${XCODE_PROJECT}" ]] || die "未找到 Xcode 工程: ${XCODE_PROJECT}"
  [[ -f "${PROXY_ENGINE_DIR}/go.mod" ]] || die "未找到 ProxyEngine/go.mod: ${PROXY_ENGINE_DIR}/go.mod"
  if [[ "${DRY_RUN}" != true && ! -x "${MIHOMO_BIN}" ]]; then
    die "未找到内置核心: ${MIHOMO_BIN}（请先运行 bash Scripts/fetch-deps.sh）"
  fi
}

main() {
  parse_args "$@"
  validate_workspace

  export PATH="${PATH}:/opt/homebrew/bin:/usr/local/bin"

  local timestamp_flag="--timestamp=none"
  if [[ -n "${NOTARIZE_PROFILE}" ]]; then
    timestamp_flag="--timestamp"
    if [[ "${SIGN_IDENTITY}" != "Developer ID Application:"* ]]; then
      warn "已指定 --notarize-profile (${NOTARIZE_PROFILE})，但签名身份不是 'Developer ID Application:'；Apple 公证通常要求 Developer ID Application 证书。"
    fi
  fi

  printf 'YG VPN macOS 发布配置:\n'
  printf '  仓库根目录: %s\n' "${REPO_ROOT}"
  printf '  产物目录:   %s\n' "${DIST_DIR}"
  printf '  签名身份:   %s\n' "${SIGN_IDENTITY}"
  printf '  时间戳策略: %s\n' "${timestamp_flag}"
  printf '  Go 测试:    %s\n' "$([[ "${SKIP_GO_TEST}" == true ]] && echo "跳过" || echo "执行")"
  printf '  Apple 公证: %s\n' "${NOTARIZE_PROFILE:-未启用}"
  printf '  本地安装:   %s\n' "$([[ "${DO_INSTALL}" == true ]] && echo "启用（${INSTALLED_APP}，绝不触碰 Clash Party）" || echo "未启用")"
  printf '  运行模式:   %s\n' "$([[ "${DRY_RUN}" == true ]] && echo "dry-run（仅校验与打印）" || echo "正式执行")"

  # Step 1: 并发 xcodebuild 冲突保护
  step "1/7" "检查无并发 xcodebuild 运行"
  if [[ "${DRY_RUN}" == true ]]; then
    printf '[dry-run] pgrep -x xcodebuild && exit 1 || true\n'
  else
    local running_pids
    if running_pids="$(pgrep -x xcodebuild 2>/dev/null)"; then
      die "检测到已有 xcodebuild 进程正在运行 (PID: ${running_pids//$'\n'/, })，请等待其完成后再串行构建。"
    fi
    printf '确认当前无并发 xcodebuild 进程。\n'
  fi

  # Step 2: Go 单元测试
  step "2/7" "ProxyEngine Go 单元测试"
  if [[ "${SKIP_GO_TEST}" == true ]]; then
    printf '已按 --skip-go-test 跳过 Go 测试。\n'
  else
    if [[ "${DRY_RUN}" == true ]]; then
      printf '[dry-run] (cd %q && GOWORK=off go test -mod=readonly ./...)\n' "${PROXY_ENGINE_DIR}"
    else
      command -v go >/dev/null 2>&1 || die "未找到 go 命令，请确认已安装 Go 或在 PATH 中可用。"
      (
        cd "${PROXY_ENGINE_DIR}"
        printf '+ GOWORK=off go test -mod=readonly ./...\n'
        GOWORK=off go test -mod=readonly ./...
      )
    fi
  fi

  # Step 3: 串行 Release xcodebuild
  step "3/7" "串行构建 Release (macOS arm64)"
  local -a version_overrides=()
  if [[ -n "${APP_VERSION}" ]]; then
    version_overrides+=("MARKETING_VERSION=${APP_VERSION}")
  fi
  if [[ -n "${APP_BUILD}" ]]; then
    version_overrides+=("CURRENT_PROJECT_VERSION=${APP_BUILD}")
  fi

  if [[ "${DRY_RUN}" == true ]]; then
    printf '[dry-run] (cd %q && xcodebuild -project PersonalVPN.xcodeproj -scheme PersonalVPN -configuration Release -destination %q -derivedDataPath ./Build ARCHS=arm64 ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO -jobs 2 %sbuild)\n' \
      "${REPO_ROOT}" "platform=macOS,arch=arm64" "${version_overrides[*]:+${version_overrides[*]} }"
  else
    (
      cd "${REPO_ROOT}"
      run_cmd xcodebuild \
        -project PersonalVPN.xcodeproj \
        -scheme PersonalVPN \
        -configuration Release \
        -destination 'platform=macOS,arch=arm64' \
        -derivedDataPath ./Build \
        ARCHS=arm64 \
        ONLY_ACTIVE_ARCH=YES \
        CODE_SIGNING_ALLOWED=NO \
        -jobs 2 \
        ${version_overrides[@]+"${version_overrides[@]}"} \
        build
    )
    [[ -d "${BUILT_APP}" ]] || die "xcodebuild 未产出预期的 App 包: ${BUILT_APP}"
  fi

  # Step 4: 同步至 dist/YG VPN.app、移除系统扩展、权限与分层签名、严格验签
  step "4/7" "同步 App 包、清理系统扩展并分层签名"
  local yg_tunnel="${OUTPUT_APP}/Contents/MacOS/yg-tunnel"
  local yg_mihomo="${OUTPUT_APP}/Contents/MacOS/yg-mihomo"

  run_cmd mkdir -p "${DIST_DIR}"
  run_cmd rm -rf "${OUTPUT_APP}"
  run_cmd /usr/bin/ditto "${BUILT_APP}" "${OUTPUT_APP}"
  run_cmd rm -rf "${OUTPUT_APP}/Contents/Library/SystemExtensions"
  if [[ "${DRY_RUN}" != true ]]; then
    [[ -f "${yg_tunnel}" ]] || die "缺少隧道辅助程序: ${yg_tunnel}"
    [[ -f "${yg_mihomo}" ]] || die "缺少内置核心程序: ${yg_mihomo}"
  fi
  run_cmd /bin/chmod 0755 "${yg_tunnel}" "${yg_mihomo}"
  run_cmd /usr/bin/xattr -cr "${OUTPUT_APP}"

  run_cmd /usr/bin/codesign --force --options runtime "${timestamp_flag}" --sign "${SIGN_IDENTITY}" "${yg_tunnel}"
  run_cmd /usr/bin/codesign --force --options runtime "${timestamp_flag}" --sign "${SIGN_IDENTITY}" "${yg_mihomo}"
  run_cmd /usr/bin/codesign --force --options runtime "${timestamp_flag}" --sign "${SIGN_IDENTITY}" "${OUTPUT_APP}"
  run_cmd /usr/bin/codesign --verify --deep --strict --verbose=2 "${OUTPUT_APP}"

  # Step 5: 打包 DMG、只读挂载验证包内严格签名、输出体积与 SHA-256
  step "5/7" "打包 DMG 并挂载验证签名"
  if [[ "${DRY_RUN}" == true ]]; then
    printf '[dry-run] mktemp -d (DMG staging & mount point)\n'
    printf '[dry-run] /usr/bin/ditto %q "<STAGING_DIR>/YG VPN.app"\n' "${OUTPUT_APP}"
    printf '[dry-run] /bin/ln -s /Applications "<STAGING_DIR>/Applications"\n'
    printf '[dry-run] /usr/bin/hdiutil create -volname "YG VPN" -srcfolder "<STAGING_DIR>" -ov -format UDZO -imagekey zlib-level=9 %q\n' "${OUTPUT_DMG}"
    if [[ -n "${NOTARIZE_PROFILE}" ]]; then
      printf '[dry-run] /usr/bin/codesign --force --timestamp --sign %q %q\n' "${SIGN_IDENTITY}" "${OUTPUT_DMG}"
    fi
    printf '[dry-run] /usr/bin/hdiutil attach %q -nobrowse -readonly -mountpoint "<MOUNT_DIR>"\n' "${OUTPUT_DMG}"
    printf '[dry-run] /usr/bin/codesign --verify --deep --strict --verbose=2 "<MOUNT_DIR>/YG VPN.app"\n'
    printf '[dry-run] /usr/bin/hdiutil detach "<MOUNT_DIR>" -quiet\n'
    printf '[dry-run] /usr/bin/du -sh %q && /usr/bin/shasum -a 256 %q\n' "${OUTPUT_DMG}" "${OUTPUT_DMG}"
  else
    STAGING_DIR="$(mktemp -d "${TMPDIR:-/tmp}/yg-vpn-dmg-stage.XXXXXX")"
    MOUNT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/yg-vpn-dmg-mount.XXXXXX")"
    TMP_DMG="${DIST_DIR}/.YG-VPN-macOS-arm64.tmp.$$.dmg"

    run_cmd /usr/bin/ditto "${OUTPUT_APP}" "${STAGING_DIR}/YG VPN.app"
    run_cmd /bin/ln -s /Applications "${STAGING_DIR}/Applications"
    run_cmd /usr/bin/hdiutil create \
      -volname "YG VPN" \
      -srcfolder "${STAGING_DIR}" \
      -ov \
      -format UDZO \
      -imagekey zlib-level=9 \
      "${TMP_DMG}"
    run_cmd /bin/mv -f "${TMP_DMG}" "${OUTPUT_DMG}"
    TMP_DMG=""

    if [[ -n "${NOTARIZE_PROFILE}" ]]; then
      run_cmd /usr/bin/codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${OUTPUT_DMG}"
    fi

    run_cmd /usr/bin/hdiutil attach "${OUTPUT_DMG}" -nobrowse -readonly -mountpoint "${MOUNT_DIR}"
    run_cmd /usr/bin/codesign --verify --deep --strict --verbose=2 "${MOUNT_DIR}/YG VPN.app"
    run_cmd /usr/bin/hdiutil detach "${MOUNT_DIR}" -quiet
    rmdir "${MOUNT_DIR}" 2>/dev/null || true
    MOUNT_DIR=""

    local dmg_human dmg_bytes dmg_sha256 built_ver built_num
    dmg_human="$(/usr/bin/du -sh "${OUTPUT_DMG}" | awk '{print $1}')"
    dmg_bytes="$(/usr/bin/stat -f '%z' "${OUTPUT_DMG}")"
    dmg_sha256="$(/usr/bin/shasum -a 256 "${OUTPUT_DMG}" | awk '{print $1}')"
    built_ver="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "${OUTPUT_APP}/Contents/Info.plist" 2>/dev/null || echo "${APP_VERSION:-unknown}")"
    built_num="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "${OUTPUT_APP}/Contents/Info.plist" 2>/dev/null || echo "${APP_BUILD:-1}")"
    printf 'DMG 校验完成:\n'
    printf '  版本:    v%s (Build %s)\n' "${built_ver}" "${built_num}"
    printf '  文件:    %s\n' "${OUTPUT_DMG}"
    printf '  体积:    %s (%s bytes)\n' "${dmg_human}" "${dmg_bytes}"
    printf '  SHA-256: %s\n' "${dmg_sha256}"
    printf '  推送提示: 上传 DMG 后，在管理后台「版本推送」填写版本 %s / Build %s / 下载链接与上述 SHA-256 即可向客户端推送。\n' "${built_ver}" "${built_num}"
  fi

  # Step 6: 可选公证与装订
  step "6/7" "Apple 公证与 Staple（可选）"
  if [[ -n "${NOTARIZE_PROFILE}" ]]; then
    run_cmd /usr/bin/xcrun notarytool submit "${OUTPUT_DMG}" --keychain-profile "${NOTARIZE_PROFILE}" --wait
    run_cmd /usr/bin/xcrun stapler staple "${OUTPUT_DMG}"
    run_cmd /usr/bin/xcrun stapler validate "${OUTPUT_DMG}"
  else
    printf '未传 --notarize-profile，跳过公证（预留 xcrun notarytool submit --wait + xcrun stapler staple 钩子）。\n'
  fi

  # Step 7: 可选安全覆盖安装（仅针对 YG VPN，绝不触碰 Clash Party）
  step "7/7" "覆盖安装至 /Applications/YG VPN.app（可选）"
  if [[ "${DO_INSTALL}" == true ]]; then
    if [[ "${DRY_RUN}" == true ]]; then
      printf '[dry-run] 仅检查并优雅退出 YG VPN（绝不触碰 Clash Party）\n'
      printf '[dry-run] /usr/bin/osascript -e %q\n' 'tell application "YG VPN" to quit'
      printf '[dry-run] /usr/bin/ditto %q %q (通过同目录临时 staging 原子替换)\n' "${OUTPUT_APP}" "${INSTALLED_APP}"
      printf '[dry-run] /usr/bin/codesign --verify --deep --strict --verbose=2 %q\n' "${INSTALLED_APP}"
    else
      if pgrep -x "YG VPN" >/dev/null 2>&1; then
        printf '正在通过 AppleScript 优雅退出运行中的 YG VPN（绝不触碰 Clash Party）...\n'
        /usr/bin/osascript -e 'tell application "YG VPN" to quit' >/dev/null 2>&1 || true
        local wait_i=0
        while pgrep -x "YG VPN" >/dev/null 2>&1; do
          wait_i=$((wait_i + 1))
          if [[ "${wait_i}" -ge 20 ]]; then
            die "YG VPN 在 10 秒内未能退出，请手动退出 YG VPN 后重试（未执行强杀，也未触碰 Clash Party）。"
          fi
          sleep 0.5
        done
      fi

      INSTALL_STAGING="/Applications/.YG VPN.app.staging.$$"
      run_cmd rm -rf "${INSTALL_STAGING}"
      run_cmd /usr/bin/ditto "${OUTPUT_APP}" "${INSTALL_STAGING}"
      run_cmd rm -rf "${INSTALLED_APP}"
      run_cmd /bin/mv "${INSTALL_STAGING}" "${INSTALLED_APP}"
      INSTALL_STAGING=""
      run_cmd /usr/bin/codesign --verify --deep --strict --verbose=2 "${INSTALLED_APP}"
      printf '已完成覆盖安装并通过严格验签: %s\n' "${INSTALLED_APP}"
    fi
  else
    printf '未传 --install，跳过安装至 /Applications/YG VPN.app。\n'
  fi

  printf '\n[完成] YG VPN macOS 发布流程%s成功。\n' "$([[ "${DRY_RUN}" == true ]] && echo " dry-run 预检" || echo "")"
}

main "$@"
