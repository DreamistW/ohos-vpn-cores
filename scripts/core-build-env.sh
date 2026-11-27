#!/usr/bin/env bash
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
# 共享构建环境只接受明确工具链与 CLT，不回退到历史目录。
set -euo pipefail
PROJECT_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CLT_ROOT=${DEVECO_CLI_CLT_PATH:?set DEVECO_CLI_CLT_PATH to the verified CLT root}
OHOS_GO_ROOT=${OHOS_GO_ROOT:?set OHOS_GO_ROOT to the isolated Go 1.27.3 root}
NDK_ROOT="$CLT_ROOT/sdk/default/openharmony/native"
LLVM_BIN="$NDK_ROOT/llvm/bin"
SYSROOT="$NDK_ROOT/sysroot"
test -x "$OHOS_GO_ROOT/bin/go"
test -x "$LLVM_BIN/clang-15"
test -d "$SYSROOT"
python3 "$PROJECT_ROOT/scripts/core_profile.py" verify-toolchain "$OHOS_GO_ROOT"
CORE_PROFILE_SHA=$(sha256sum "$PROJECT_ROOT/patches/core-go1273.json" | awk '{print $1}')
CORE_BUILD_ID=$(python3 "$PROJECT_ROOT/scripts/core_profile.py" build-id "$PROJECT_ROOT")
CORE_CACHE="$PROJECT_ROOT/.cache/core-$CORE_PROFILE_SHA"
HOST_OVERLAY="$CORE_CACHE/llvm-host"
mkdir -p "$HOST_OVERLAY" "$CORE_CACHE/build" "$CORE_CACHE/modules"
ln -sfn "$NDK_ROOT/llvm/lib/libxml2.so.2.14.0" "$HOST_OVERLAY/libxml2.so.16"
ln -sfn "$LLVM_BIN/lld" "$HOST_OVERLAY/ld.lld"
export GOROOT="$OHOS_GO_ROOT" GOTOOLCHAIN=local GOENV=off GOOS=openharmony GOARCH=arm64 CGO_ENABLED=1
export CC="$LLVM_BIN/clang-15" CXX="$LLVM_BIN/clang-15" AR="$LLVM_BIN/llvm-ar"
export GOCACHE="$CORE_CACHE/build" GOMODCACHE="$CORE_CACHE/modules"
export GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOSUMDB=sum.golang.org
export LD_LIBRARY_PATH="$HOST_OVERLAY${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export CGO_CPPFLAGS="--target=aarch64-linux-ohos --sysroot=$SYSROOT -D__MUSL__"
export CGO_CFLAGS="$CGO_CPPFLAGS" CGO_CXXFLAGS="$CGO_CPPFLAGS"
unset GOCACHEPROG GOFLAGS
CORE_LDFLAGS="-X main.vpnCoreBuildID=$CORE_BUILD_ID"
CORE_LDFLAGS+=" -X tailscale.com/version.longStamp=1.104.5 -X tailscale.com/version.shortStamp=1.104.5"
