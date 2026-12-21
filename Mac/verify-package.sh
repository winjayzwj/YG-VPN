#!/usr/bin/env bash
# Exercise the exact signed core and watchdog, never TUN or a production endpoint.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
app="${1:-$root/dist/GPUI/YG VPN.app}"
bin="$app/Contents/MacOS"
codesign --verify --deep --strict "$app"
for name in 'YG VPN' yg-guard yg-mihomo yg-tunnel; do
    [[ -x "$bin/$name" && ! -u "$bin/$name" && ! -g "$bin/$name" ]]
    codesign --verify --strict "$bin/$name"
done
if find "$app" -type f \( -name '*.conf' -o -name '*.ygnode' -o -name 'proxies.yaml' -o -name 'relay.json' -o -name '*.log' -o -name '*.key' -o -name '.env*' \) | grep .; then
    echo "应用包不应包含私有材料" >&2
    exit 1
fi
cd "$here"
mkdir -p "$root/Build"
work="$(mktemp -d "$root/Build/GPUI-loopback.XXXXXXXX")"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
test_exe="$(cargo test --no-run --locked --offline --all-features --test network --message-format=json |
    python3 -c 'import sys,json
tests=[obj["executable"] for obj in map(json.loads,sys.stdin) if obj.get("executable") and obj.get("target",{}).get("name")=="network"]
assert len(tests)==1
print(tests[0])')"
cp "$test_exe" "$work/accept"
cp "$bin/yg-guard" "$bin/yg-mihomo" "$work/"
cmp "$bin/yg-mihomo" "$work/yg-mihomo"
cmp "$bin/yg-guard" "$work/yg-guard"
"$work/accept" --test-threads=1
python3 tests/orphan.py "$bin/yg-guard" "$bin/yg-mihomo"
python3 -I tests/signed_helper.py "$bin/yg-tunnel"
