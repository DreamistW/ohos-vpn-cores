# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""将协议与诊断 ABI 装配为单个 c-shared main package。"""
from pathlib import Path
import re
import sys

core = Path(__file__).resolve().parents[1]
target = Path(sys.argv[1]).resolve(strict=True)
outputs = {}
for path in target.glob('vpncore_*'):
    if (path.is_symlink() or not path.is_file() or
            not re.fullmatch(r'vpncore_(?:wireguard|(?:bridge|wireguard|tailnet)_\w+)\.go', path.name)):
        raise ValueError('unexpected assembly input: ' + path.name)
if (target / 'exports_ohos.go').is_symlink():
    raise ValueError('unsafe overlay destination')
# 上游仅有一个 main；辅助 ABI 复制时去掉入口并避免内部变量重名。
for source in (core / 'go').glob('*.go'):
    if source.name.endswith('_test.go'):
        continue
    text = source.read_text(encoding='utf-8')
    text = re.sub(r'func main\(\)\s*\{\}', '', text)
    text = text.replace('vpnCoreBuildID', 'vpncoreBridgeBuildID')
    # 所有身份 ABI 都使用同一份构建器注入值。
    text = text.replace('var vpncoreBridgeBuildID = "unlocked"', '')
    text = text.replace('vpncoreBridgeBuildID', 'vpnCoreBuildID')
    outputs['vpncore_bridge_' + source.name] = text.encode()
text = (core / 'libwireguard/wireguard_ohos.go').read_text(encoding='utf-8')
text = text.replace('var vpnCoreBuildID = "unlocked"', '')
outputs['vpncore_wireguard.go'] = text.encode()
# 多隧道纯逻辑与平台适配仍装配进同一个 main package，不引入第二个 Go runtime。
# 专用输出前缀归装配器所有，切换源码后不能让已删除的旧实现残留参与构建。
for source in sorted((core / 'libwireguard').glob('wireguard_*.go')):
    if source.name == 'wireguard_ohos.go' or source.name.endswith('_test.go'):
        continue
    outputs['vpncore_' + source.name] = source.read_bytes()
# 多 tailnet 转发逻辑同样进入同一个 main package，但不持有系统 TUN。
for source in sorted((core / 'libtailnetmux').glob('*.go')):
    if source.name.endswith('_test.go'):
        continue
    outputs['vpncore_' + source.name] = source.read_bytes()
outputs['exports_ohos.go'] = (core / 'libtailscale/exports_ohos.go').read_bytes()
for path in target.glob('vpncore_*'):
    if path.name not in outputs:
        path.unlink()
for name, data in outputs.items():
    path = target / name
    path.unlink(missing_ok=True)
    path.write_bytes(data)
actual = {p.name: p.read_bytes() for p in target.iterdir()
          if p.name.startswith('vpncore_') or p.name == 'exports_ohos.go'}
if actual != outputs:
    raise ValueError('assembled overlay inventory mismatch')
