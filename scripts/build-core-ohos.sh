#!/usr/bin/env bash
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
[[ $# -eq 1 ]] || { echo 'usage: build-core-ohos.sh <locked-libtailscale-source>' >&2; exit 2; }
for abi in arm64-v8a x86_64; do
  CORE_TARGET_ABI="$abi" bash "$ROOT/scripts/build-libtailscale-ohos.sh" "$1"
  output="$ROOT/dist/$abi"
  mkdir -p "$output"
  python3 "$ROOT/scripts/core_profile.py" build-id "$ROOT" > "$output/core-build-id.txt"
  python3 - "$output" <<'PY'
import hashlib,json,sys
from pathlib import Path
root=Path(sys.argv[1])
names=['libvpncore.so','libvpncore.h']
(root/'SHA256SUMS.json').write_text(json.dumps({n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in names},sort_keys=True,indent=2)+'\n')
PY
done
echo 'VPN_CORES_BUILD PASS'
