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
(target / 'exports_ohos.go').write_bytes((core / 'libtailscale/exports_ohos.go').read_bytes())
