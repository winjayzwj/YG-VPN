#!/usr/bin/env bash
# Full native Go coverage. No source overlay, build tags, test filter or network fetch.
set -euo pipefail
cd "$(dirname "$0")/../../ProxyEngine"
[[ "$(uname -sm)" == "Darwin arm64" ]] || { echo '需要 Apple Silicon Mac' >&2; exit 1; }
export GOWORK=off GOMAXPROCS=2 GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=1 GOFLAGS=
mkdir -p ../Build
out="$(mktemp -d "$PWD/../Build/go-coverage.XXXXXXXX")"
echo "$out"
shasum -a 256 *.go go.mod go.sum > "$out/sources.sha256"
go list -mod=readonly -f '{{ $pkg := .ImportPath }}{{range .GoFiles}}{{ $pkg }}/{{.}}{{"\n"}}{{end}}{{range .CgoFiles}}{{ $pkg }}/{{.}}{{"\n"}}{{end}}' ./... > "$out/files"
go test -mod=readonly -p 1 -race -count=1 -shuffle="${1:-off}" -covermode=atomic \
  -coverprofile="$out/full.cover" -v ./... | tee "$out/full.test"
shasum -a 256 *.go go.mod go.sum | cmp - "$out/sources.sha256"
go tool cover -func="$out/full.cover" > "$out/functions.txt"
if grep -q -- '--- SKIP:' "$out/full.test"; then
  echo '存在跳过的测试' >&2
  exit 1
fi
# Check raw counters; a rounded percentage can hide missed statements.
awk '
  NR==FNR { if(NF) files[$1]=1; next }
  /^mode:/ { next }
  { split($1,p,":"); delete files[p[1]]; total+=$2 }
  $3==0 && $2>0 { missed+=$2; print "未覆盖", $1 }
  END {
    for (f in files) { print "缺失", f; missing++ }
    print total-missed "/" total, "条 Go 语句已执行"
    exit (total==0 || missed || missing)
  }
' "$out/files" "$out/full.cover"
