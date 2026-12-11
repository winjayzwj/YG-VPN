#!/bin/bash
set -euo pipefail
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${SRCROOT:-$(cd -- "${SCRIPT_DIR}/.." && pwd)}"
export GOCACHE="$PROJECT_TEMP_DIR/yg-proxy-go-build"
cd "$REPO_ROOT/ProxyEngine"
mkdir -p "$TARGET_TEMP_DIR/yg-proxy" "$TARGET_BUILD_DIR/$EXECUTABLE_FOLDER_PATH" "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/GeoData"
parts=()
for arch in $ARCHS; do
    case "$arch" in arm64) goarch=arm64;; x86_64) goarch=amd64;; *) exit 2;; esac
    part="$TARGET_TEMP_DIR/yg-proxy/$arch"
    GOWORK=off CGO_ENABLED=1 GOOS=darwin GOARCH="$goarch" CC="clang -arch $arch" CGO_CFLAGS="-arch $arch" CGO_LDFLAGS="-arch $arch" go build -mod=readonly -p 2 -trimpath -ldflags="-s -w" -o "$part" .
    parts+=("$part")
done
binary="$TARGET_BUILD_DIR/$EXECUTABLE_FOLDER_PATH/yg-tunnel"
/usr/bin/lipo -create "${parts[@]}" -output "$binary"
chmod 0755 "$binary"

mihomo_src="$REPO_ROOT/Vendor/Mihomo/yg-mihomo"
if [[ ! -x "$mihomo_src" ]]; then
    echo "error: missing $mihomo_src; run 'bash Scripts/fetch-deps.sh' first" >&2
    exit 1
fi
mihomo_dst="$TARGET_BUILD_DIR/$EXECUTABLE_FOLDER_PATH/yg-mihomo"
/usr/bin/install -m 755 "$mihomo_src" "$mihomo_dst"
chmod 0755 "$mihomo_dst"
/usr/bin/xattr -c "$mihomo_dst" 2>/dev/null || true

for asset in YGMenu.png YGVPN.icns ThirdPartyNotices.txt; do
    /usr/bin/install -m 644 "$REPO_ROOT/Assets/$asset" "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/$asset"
done
fonts_dst="$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/Fonts"
mkdir -p "$fonts_dst"
for asset in Ubuntu-{Light,Regular,Medium,Bold}.ttf UbuntuMono-{Regular,Bold}.ttf UFL.txt; do
    /usr/bin/install -m 644 "$REPO_ROOT/Assets/Fonts/$asset" "$fonts_dst/$asset"
done
/usr/bin/install -m 644 "$REPO_ROOT/Policy/clash_policy.rb" "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/clash_policy.rb"
/usr/bin/install -m 644 "$REPO_ROOT/Policy/yaml_import.rb" "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/yaml_import.rb"
/usr/bin/install -m 644 "$REPO_ROOT/ProxyEngine/ai-policy.json" "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/ai-policy.json"

geo_count=0
for geo in "$REPO_ROOT/Assets/GeoData"/*; do
    [[ -f "$geo" ]] || continue
    /usr/bin/install -m 644 "$geo" "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/GeoData/$(basename "$geo")"
    geo_count=$((geo_count + 1))
done
if [[ "$geo_count" -eq 0 ]]; then
    echo "error: no GeoData assets found under $REPO_ROOT/Assets/GeoData" >&2
    exit 1
fi

avatars_dst="$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/Avatars"
mkdir -p "$avatars_dst"
avatar_count=0
for avatar in "$REPO_ROOT/Assets/AvatarsRuntime"/*.jpg; do
    [[ -f "$avatar" ]] || continue
    /usr/bin/install -m 644 "$avatar" "$avatars_dst/$(basename "$avatar")"
    avatar_count=$((avatar_count + 1))
done
if [[ "$avatar_count" -eq 0 ]]; then
    echo "error: no Avatar assets found under $REPO_ROOT/Assets/AvatarsRuntime" >&2
    exit 1
fi

if [[ -d "$REPO_ROOT/Assets/DefaultNodes" ]]; then
    default_nodes_dst="$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/DefaultNodes"
    mkdir -p "$default_nodes_dst"
    for node_pkg in "$REPO_ROOT/Assets/DefaultNodes"/*.ygnode; do
        [[ -f "$node_pkg" ]] || continue
        /usr/bin/install -m 644 "$node_pkg" "$default_nodes_dst/$(basename "$node_pkg")"
    done
fi

if [[ "${CODE_SIGNING_ALLOWED:-YES}" != NO && -n "${EXPANDED_CODE_SIGN_IDENTITY:-}" ]]; then
    /usr/bin/codesign --force --options runtime --sign "$EXPANDED_CODE_SIGN_IDENTITY" "$binary"
    /usr/bin/codesign --force --options runtime --sign "$EXPANDED_CODE_SIGN_IDENTITY" "$mihomo_dst"
fi
