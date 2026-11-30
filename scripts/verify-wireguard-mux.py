#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""使用显式指定的原生 host Go 验证实际路由/队列源码，不冒充设备数据面验收。"""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', required=True, type=Path)
    parser.add_argument('--fuzz-seconds', type=int, default=3)
    args = parser.parse_args()
    if not args.go.is_file() or not 1 <= args.fuzz_seconds <= 60:
        parser.error('host Go executable and fuzz duration are required')
    source = Path(__file__).resolve().parents[1] / 'libwireguard'
    files = [source / name for name in ('wireguard_mux.go', 'wireguard_mux_test.go',
                                      'wireguard_nat.go', 'wireguard_nat_test.go')]
    env = os.environ.copy()
    # 明确执行原生纯逻辑测试，不继承 OHOS 交叉编译环境。
    for key in ('GOOS', 'GOARCH', 'GOFLAGS', 'GOROOT', 'GOTOOLCHAIN', 'CC', 'CXX',
                'CGO_CFLAGS', 'CGO_CPPFLAGS', 'CGO_CXXFLAGS', 'CGO_LDFLAGS'):
        env.pop(key, None)
    env.update(GO111MODULE='off', CGO_ENABLED='1', GOTOOLCHAIN='local')
    formatted = subprocess.run([str(args.go.with_name('gofmt')), '-l', *map(str, files)],
                               check=True, capture_output=True, text=True, env=env)
    if formatted.stdout.strip():
        raise SystemExit('gofmt required: ' + formatted.stdout.strip())
    # 测试缓存全部属于本轮临时目录，不挤占或清理构建机现有的用户缓存。
    with tempfile.TemporaryDirectory(prefix='vpncore-mux-') as temporary:
        env['GOCACHE'] = str(Path(temporary) / 'cache')
        env['GOTMPDIR'] = str(Path(temporary) / 'work')
        Path(env['GOTMPDIR']).mkdir()
        subprocess.run([str(args.go), 'test', '-race', '-count=1', '-v', *map(str, files)], check=True, env=env)
        for target in ('FuzzMuxAddresses', 'FuzzNATLayout'):
            subprocess.run([str(args.go), 'test', '-run=^$', f'-fuzz={target}',
                            f'-fuzztime={args.fuzz_seconds}s', '-parallel=2', *map(str, files)], check=True, env=env)
    print('WIREGUARD_MUX_HOST PASS scope=routes,queues,nat,source-check,race,fuzz device=not-tested')


if __name__ == '__main__':
    main()
