#!/usr/bin/env bash
# 构建静态单文件二进制（无 CGO、无运行时依赖）
set -euo pipefail
cd "$(dirname "$0")"

GO="${GO:-go}"
OUT="$(pwd)/../dist"
mkdir -p "$OUT"
export CGO_ENABLED=0
export GOFLAGS="${GOFLAGS:--mod=vendor}"
LDFLAGS="-s -w"

build() {
  local goos="$1" goarch="$2" name="$3"
  echo "==> ${goos}/${goarch} -> ${name}"
  GOOS="$goos" GOARCH="$goarch" "$GO" build -trimpath -ldflags "$LDFLAGS" \
    -o "$OUT/$name" .
}

build windows amd64 subenum-windows-amd64.exe
build linux   amd64 subenum-linux-amd64
build linux   arm64 subenum-linux-arm64
build darwin  arm64 subenum-darwin-arm64
build darwin  amd64 subenum-darwin-amd64

echo "==> 完成，输出目录: $OUT"
ls -lh "$OUT"
