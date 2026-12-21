#!/usr/bin/env bash
# Build an isolated, signed local preview. Never install, bootstrap a daemon
# or replace the Swift client's app, settings, or distribution artifacts.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
cd "$here"
[[ "$(uname -sm)" = "Darwin arm64" ]] || { echo "需要 Apple Silicon Mac" >&2; exit 1; }
case "${1:-}" in
    --app-only) out="$root/Build/GPUI-preview" ;;
    "") out="$root/dist/GPUI" ;;
    *) echo "用法 bash Mac/package.sh [--app-only]" >&2; exit 2 ;;
esac
core="$root/Vendor/Mihomo/yg-mihomo"
[[ -x "$core" && ! -u "$core" && ! -g "$core" ]] || { echo "请先执行 bash Scripts/fetch-deps.sh" >&2; exit 1; }
"$core" -v | grep -F "v1.19.34 darwin arm64" >/dev/null || { echo "请核对核心版本与许可" >&2; exit 1; }
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/target}"
cargo build --locked --release --bins
identity="${YG_SIGN_IDENTITY:-}"
if [[ -z "$identity" ]]; then
    identity="$(security find-identity -v -p codesigning | awk '/"Apple Development:/ && !found {print $2; found=1}')"
fi
[[ -n "$identity" && "$identity" != "-" ]] || { echo "需要 Apple Development 或 Developer ID 签名以使用 TUN 服务" >&2; exit 1; }
mkdir -p "$root/Build"
stage="$(mktemp -d "$root/Build/GPUI.XXXXXXXX")"
app="$stage/YG VPN.app"
bin="$app/Contents/MacOS"
res="$app/Contents/Resources"
mkdir -p "$bin" "$res"
install -m 644 Info.plist "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist" helper.plist
install -m 755 "$CARGO_TARGET_DIR/release/yg-vpn" "$bin/YG VPN"
install -m 755 "$CARGO_TARGET_DIR/release/yg-guard" "$bin/yg-guard"
install -m 755 "$core" "$bin/yg-mihomo"
(cd "$root/ProxyEngine" && CGO_ENABLED=1 GOMAXPROCS=2 GOWORK=off go build -mod=readonly -p 2 -trimpath -ldflags="-s -w" -o "$bin/yg-tunnel" .)
install -m 644 "$root/Assets/YGVPN.icns" "$root/Assets/ThirdPartyNotices.txt" "$root/Assets/Fonts/UFL.txt" "$here/LICENSE-LUCIDE" "$res/"
cargo metadata --locked --offline --format-version 1 --filter-platform aarch64-apple-darwin | python3 "$here/notices.py" > "$res/RustLicenses.txt"
for tool in yg-guard yg-mihomo yg-tunnel; do
    codesign --force --options runtime --timestamp=none --sign "$identity" "$bin/$tool"
done
codesign --force --options runtime --timestamp=none --sign "$identity" "$app"
codesign --verify --strict --deep "$app"
codesign -dv "$bin/YG VPN" 2>&1 | grep -Fx 'Identifier=com.winjay.personalvpn' >/dev/null
if [[ -e "$out" ]]; then
    [[ -d "$out" && ! -L "$out" && -f "$out/YG VPN.app/Contents/MacOS/yg-guard" ]] || { echo "输出目录含有未知内容，保留本次构建于 $stage"; exit 1; }
    mv "$out" "$root/Build/GPUI-previous-$(basename "$stage")"
fi
mkdir -p "$out"
mv "$app" "$out/"
if [[ "${1:-}" = "--app-only" ]]; then echo "$out/YG VPN.app"; exit 0; fi
ditto "$out/YG VPN.app" "$stage/YG VPN.app"
ln -s /Applications "$stage/Applications"
cd "$out"
image="YG-VPN-GPUI-arm64.dmg"
hdiutil create -quiet -volname "意构加速 · GPUI" -srcfolder "$stage" -format UDZO "$image"
hdiutil verify -quiet "$image"
# The build directory can live on a volume that disallows nested mounts.
mountpoint="$(mktemp -d /private/tmp/yg-vpn-verify.XXXXXXXX)"
mounted=false
cleanup_mount() {
    if [[ "$mounted" == true ]]; then hdiutil detach -quiet "$mountpoint" || return 1; fi
    rmdir "$mountpoint"
}
trap cleanup_mount EXIT
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$mountpoint" "$image"
mounted=true
codesign --verify --strict --deep "$mountpoint/YG VPN.app"
cmp "$mountpoint/YG VPN.app/Contents/MacOS/YG VPN" "$out/YG VPN.app/Contents/MacOS/YG VPN"
shasum -a 256 "$image" > SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt
echo "$out/$image"
