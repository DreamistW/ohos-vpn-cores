#!/usr/bin/env bash
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
# 独立缓存构建新版双核心，未知源码状态直接拒绝。
set -euo pipefail
[[ $# -eq 1 ]] || { echo "usage: $0 <locked-libtailscale-source-dir>" >&2; exit 2; }
SOURCE=$(cd "$1" && pwd)
source "$(dirname "${BASH_SOURCE[0]}")/core-build-env.sh"
python3 - "$SOURCE" "$PROJECT_ROOT/patches/core-go1274.json" <<'PY'
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1]); profile=json.loads(Path(sys.argv[2]).read_bytes())
expected=profile['libtailscale_go_files']
actual={p.name for p in root.glob('*.go') if not p.name.startswith('vpncore_')} - {'exports_ohos.go'}
if actual != set(expected): raise SystemExit('unexpected libtailscale root Go files')
for name,digest in expected.items():
    if hashlib.sha256((root/name).read_bytes()).hexdigest()!=digest:
        raise SystemExit('unknown libtailscale source: '+name)
PY
python3 "$PROJECT_ROOT/scripts/core_profile.py" apply "$SOURCE" --component dependencies
cd "$SOURCE"
test "$("$GOROOT/bin/go" list -m -f '{{if not .Replace}}{{.Version}}{{end}}' tailscale.com)" = "$TS_VERSION"
test "$("$GOROOT/bin/go" list -m -f '{{if not .Replace}}{{.Version}}{{end}}' "$WG_MODULE")" = "$WG_VERSION"
"$GOROOT/bin/go" mod download tailscale.com "$WG_MODULE"
test "$("$GOROOT/bin/go" list -m -f '{{.Sum}}' "$WG_MODULE")" = "$WG_SUM"
TAILSCALE_SOURCE=$("$GOROOT/bin/go" list -m -f '{{.Dir}}' tailscale.com)
WIREGUARD_SOURCE=$("$GOROOT/bin/go" list -m -f '{{.Dir}}' "$WG_MODULE")
python3 "$PROJECT_ROOT/scripts/core_profile.py" apply "$TAILSCALE_SOURCE" --component tailscale
python3 "$PROJECT_ROOT/scripts/core_profile.py" apply "$WIREGUARD_SOURCE" --component wireguard
# 同一个 main package 汇合两协议与诊断 ABI，只链接一次 Go runtime。
python3 "$PROJECT_ROOT/scripts/assemble-core.py" "$SOURCE"
OUTPUT_DIR="$PROJECT_ROOT/dist/$CORE_TARGET_ABI"
mkdir -p "$OUTPUT_DIR"
export CGO_LDFLAGS="$CGO_CPPFLAGS -fuse-ld=$HOST_OVERLAY/ld.lld -Wl,-soname,libvpncore.so"
"$GOROOT/bin/go" build -mod=readonly -trimpath -ldflags "$CORE_LDFLAGS" -buildmode=c-shared -o "$OUTPUT_DIR/libvpncore.so" .
python3 "$PROJECT_ROOT/scripts/core_profile.py" verify "$SOURCE" --component dependencies
cd "$OUTPUT_DIR"
readelf -hW libvpncore.so | grep -E "Machine:.*$CORE_READELF_MACHINE"
readelf -hW libvpncore.so | grep -E 'Type:.*DYN'
readelf -dW libvpncore.so | grep -F '(SONAME)' | grep -F '[libvpncore.so]'
"$CC" --target="$CORE_CC_TARGET" --sysroot="$SYSROOT" -fuse-ld="$HOST_OVERLAY/ld.lld" \
  -fPIC -shared -Werror -Wl,--no-undefined -I. -x c - -L. -lvpncore -o "$CORE_CACHE/consumer-$CORE_TARGET_ABI.so" <<'C'
#include "libvpncore.h"
int check_abi(int fd) {
    return TsnetSetTunFD(TsnetNewServer(), fd, 1280) + TsnetWireGuardStop();
}
C
readelf -dW "$CORE_CACHE/consumer-$CORE_TARGET_ABI.so" | grep -F '(NEEDED)' | grep -F '[libvpncore.so]'
python3 "$PROJECT_ROOT/scripts/collect-third-party.py" --binary "$OUTPUT_DIR/libvpncore.so" \
  --go-binary "$GOROOT/bin/go" --module-cache "$GOMODCACHE" --go-source "$GOROOT" \
  --libtailscale-source "$SOURCE" --output "$OUTPUT_DIR/third_party_licenses"
