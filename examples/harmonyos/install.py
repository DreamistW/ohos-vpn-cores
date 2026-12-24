#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""将已校验的核心和最小接入示例安装到 devecocli 创建的独立工程。"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys


def read_json5(path):
    return json.loads(re.sub(r',(?=\s*[}\]])', '', path.read_text(encoding='utf-8')))


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--distribution', type=Path, required=True)
    parser.add_argument('--abi', choices=('arm64-v8a', 'x86_64'), default='arm64-v8a')
    args = parser.parse_args()
    example = Path(__file__).resolve().parent
    core = example.parents[1]
    sys.path.insert(0, str(core / 'scripts'))
    from core_profile import compute_build_id
    project = args.project.resolve(strict=True)
    distribution = args.distribution.resolve(strict=True)
    if not (distribution / 'libvpncore.so').is_file():
        distribution = (distribution / args.abi).resolve(strict=True)
    identity = (distribution / 'core-build-id.txt').read_text().strip()
    if identity != compute_build_id(core):
        raise ValueError('distribution differs from this component checkout')
    checksums = json.loads((distribution / 'SHA256SUMS.json').read_bytes())
    for name in ('libvpncore.so', 'libvpncore.h'):
        data = (distribution / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != checksums[name]:
            raise ValueError('distribution checksum mismatch')
        if name.endswith('.so') and (data[:6] != b'\x7fELF\x02\x01' or identity.encode() not in data):
            raise ValueError('invalid core ELF or source identity')
    native = project / 'entry/src/main/cpp'
    (native / 'include').mkdir(parents=True, exist_ok=True)
    (project / 'entry/libs' / args.abi).mkdir(parents=True, exist_ok=True)
    shutil.copyfile(distribution / 'libvpncore.so', project / 'entry/libs' / args.abi / 'libvpncore.so')
    shutil.copyfile(distribution / 'libvpncore.h', native / 'include/libvpncore.h')
    for name in ('CMakeLists.txt', 'consumer.cpp'):
        shutil.copyfile(example / name, native / name)
    types = native / 'types/libconsumer'
    types.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(example / 'index.d.ts', types / 'index.d.ts')
    save(types / 'oh-package.json5', {'name': 'libconsumer.so', 'version': '0.1.0', 'types': './index.d.ts'})
    for name, folder in (('EntryAbility.ets', 'entryability'), ('ConsumerVpnExtension.ets', 'vpnextension'), ('Index.ets', 'pages')):
        destination = project / 'entry/src/main/ets' / folder / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(example / name, destination)
    profile = read_json5(project / 'entry/build-profile.json5')
    profile.setdefault('buildOption', {})['externalNativeOptions'] = {
        'path': './src/main/cpp/CMakeLists.txt', 'arguments': '', 'cppFlags': '', 'abiFilters': [args.abi]}
    save(project / 'entry/build-profile.json5', profile)
    package = read_json5(project / 'entry/oh-package.json5')
    package.setdefault('dependencies', {})['libconsumer.so'] = 'file:./src/main/cpp/types/libconsumer'
    save(project / 'entry/oh-package.json5', package)
    lint = read_json5(project / 'code-linter.json5')
    lint.setdefault('rules', {})['eqeqeq'] = 'error'
    save(project / 'code-linter.json5', lint)
    module = read_json5(project / 'entry/src/main/module.json5')
    module['module']['extensionAbilities'] = [{'name': 'ConsumerVpnExtension',
        'srcEntry': './ets/vpnextension/ConsumerVpnExtension.ets', 'type': 'vpn', 'exported': False}]
    module['module']['requestPermissions'] = [{'name': 'ohos.permission.INTERNET'}]
    save(project / 'entry/src/main/module.json5', module)
    save(project / 'core-dependency.json', {'repository': 'https://github.com/DreamistW/ohos-vpn-cores',
                                          'build_id': identity, 'abi': args.abi, 'sha256': checksums})
    print('CONSUMER_INSTALL PASS build_id=' + identity)


if __name__ == '__main__':
    main()
