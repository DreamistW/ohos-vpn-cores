# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""将协议与诊断 ABI 装配为单个 c-shared main package。"""
from pathlib import Path
import re
import sys

core = Path(__file__).resolve().parents[1]
target = Path(sys.argv[1]).resolve(strict=True)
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
    (target / ('vpncore_bridge_' + source.name)).write_text(text, encoding='utf-8', newline='\n')
text = (core / 'libwireguard/wireguard_ohos.go').read_text(encoding='utf-8')
text = text.replace('var vpnCoreBuildID = "unlocked"', '')
(target / 'vpncore_wireguard.go').write_text(text, encoding='utf-8', newline='\n')
# 多隧道纯逻辑与平台适配仍装配进同一个 main package，不引入第二个 Go runtime。
# 专用输出前缀归装配器所有，切换源码后不能让已删除的旧实现残留参与构建。
for stale in target.glob('vpncore_wireguard_*.go'):
    stale.unlink()
for source in sorted((core / 'libwireguard').glob('wireguard_*.go')):
    if source.name == 'wireguard_ohos.go' or source.name.endswith('_test.go'):
        continue
    (target / ('vpncore_' + source.name)).write_bytes(source.read_bytes())
# 多 tailnet 转发逻辑同样进入同一个 main package，但不持有系统 TUN。
for stale in target.glob('vpncore_tailnet_*.go'):
    stale.unlink()
for source in sorted((core / 'libtailnetmux').glob('*.go')):
    if source.name.endswith('_test.go'):
        continue
    (target / ('vpncore_' + source.name)).write_bytes(source.read_bytes())
(target / 'exports_ohos.go').write_bytes((core / 'libtailscale/exports_ohos.go').read_bytes())
