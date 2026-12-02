#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""验证多 tailnet 转发纯逻辑。通过不代表 HarmonyOS TUN 或真实网络验收。"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', required=True, type=Path)
    args = parser.parse_args()
    if not args.go.is_file():
        parser.error('host Go executable is required')
    source = Path(__file__).resolve().parents[1] / 'libtailnetmux'
    # 纯逻辑主机测试只能包含标准库文件；持有 wgtun/tsnet 依赖的绑定与
    # 平台文件属于锁定源码工作根的专项（tailnetbind），在 GO111MODULE=off 下不可编译。
    files = []
    for path in sorted(source.glob('tailnet_*.go')):
        text = path.read_text(encoding='utf-8')
        if 'github.com/tailscale' in text or 'tailscale.com' in text:
            continue
        files.append(path)
    if not files:
        raise SystemExit('no pure-logic tailnet mux files found')
    env = os.environ.copy()
    for key in ('GOOS', 'GOARCH', 'GOFLAGS', 'GOROOT', 'GOTOOLCHAIN', 'CC', 'CXX',
                'CGO_CFLAGS', 'CGO_CPPFLAGS', 'CGO_CXXFLAGS', 'CGO_LDFLAGS'):
        env.pop(key, None)
    env.update(GO111MODULE='off', CGO_ENABLED='0', GOTOOLCHAIN='local')
    formatted = subprocess.run([str(args.go.with_name('gofmt')), '-l', *map(str, files)],
                               check=True, capture_output=True, text=True, env=env)
    if formatted.stdout.strip():
        raise SystemExit('gofmt required: ' + formatted.stdout.strip())
    with tempfile.TemporaryDirectory(prefix='vpncore-tailnet-mux-') as temporary:
        env['GOCACHE'] = str(Path(temporary) / 'cache')
        env['GOTMPDIR'] = str(Path(temporary) / 'work')
        Path(env['GOTMPDIR']).mkdir()
        subprocess.run([str(args.go), 'test', '-count=1', '-v', *map(str, files)], check=True, env=env)
    print('TAILNET_MUX_HOST PASS scope=leases,profile-churn,route-choice,exit-drop,ipv6 device=not-tested')


if __name__ == '__main__':
    main()
