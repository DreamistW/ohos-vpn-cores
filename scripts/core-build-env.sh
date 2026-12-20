#!/usr/bin/env bash
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
# 共享构建环境只接受明确工具链与 CLT，不回退到历史目录。
set -euo pipefail
PROJECT_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OHOS_GO_ROOT=${OHOS_GO_ROOT:?set OHOS_GO_ROOT to the isolated Go root}
OHOS_SDK_NATIVE=${OHOS_SDK_NATIVE:-${DEVECO_CLI_CLT_PATH:?set CLT root or OHOS_SDK_NATIVE}/sdk/default/openharmony/native}
source "$PROJECT_ROOT/scripts/ohos-env.sh"
NDK_ROOT=$OHOS_SDK_NATIVE
LLVM_BIN="$NDK_ROOT/llvm/bin"
SYSROOT="$NDK_ROOT/sysroot"
test -x "$OHOS_GO_ROOT/bin/go"
test -x "$LLVM_BIN/clang++"
test -d "$SYSROOT"
python3 "$PROJECT_ROOT/scripts/core_profile.py" verify-toolchain "$OHOS_GO_ROOT"
CORE_PROFILE_SHA=$(sha256sum "$PROJECT_ROOT/libtailscale/upstream.lock" | awk '{print $1}')
CORE_BUILD_ID=$(python3 "$PROJECT_ROOT/scripts/core_profile.py" build-id "$PROJECT_ROOT")
CORE_CACHE="$PROJECT_ROOT/.cache/core-$CORE_PROFILE_SHA"
HOST_OVERLAY="$CORE_CACHE/llvm-host"
mkdir -p "$HOST_OVERLAY" "$CORE_CACHE/build" "$CORE_CACHE/modules"
linker="$LLVM_BIN/ld.lld"
[[ -x "$linker" ]] || linker="$LLVM_BIN/lld"
ln -sfn "$linker" "$HOST_OVERLAY/ld.lld"
export GOROOT="$OHOS_GO_ROOT" GOTOOLCHAIN=local GOENV=off GOOS=openharmony GOARCH=arm64 CGO_ENABLED=1
export CC="$LLVM_BIN/clang" CXX="$LLVM_BIN/clang++" AR="$LLVM_BIN/llvm-ar"
export GOCACHE="$CORE_CACHE/build" GOMODCACHE="$CORE_CACHE/modules"
export GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOSUMDB=sum.golang.org
export LD_LIBRARY_PATH="$HOST_OVERLAY${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export CGO_CPPFLAGS="--target=aarch64-linux-ohos --sysroot=$SYSROOT -D__MUSL__"
# 显式设置会覆盖 Go 默认的 "-O2 -g"，因此 release 构建需自带优化与 NDEBUG。
export CGO_CFLAGS="$CGO_CPPFLAGS -O2 -DNDEBUG"
export CGO_CXXFLAGS="$CGO_CFLAGS"
unset GOCACHEPROG GOFLAGS
export GOWORK=off
protocols=$(python3 "$PROJECT_ROOT/scripts/core_profile.py" protocols "$PROJECT_ROOT")
read -r TS_VERSION WG_MODULE WG_VERSION WG_SUM <<< "$protocols"
# release 构建剥离符号表与 DWARF，保留版本标记。
CORE_LDFLAGS="-s -w -X main.vpnCoreBuildID=$CORE_BUILD_ID"
CORE_LDFLAGS+=" -X tailscale.com/version.longStamp=${TS_VERSION#v} -X tailscale.com/version.shortStamp=${TS_VERSION#v}"
CORE_LDFLAGS+=" -X main.vpnCoreWireGuardVersion=$WG_VERSION"
