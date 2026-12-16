#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""从真实 ELF 模块元数据和锁定源码收集原始许可，不下载或猜测许可。"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import shutil
import tempfile
from core_profile import load_profile, protocol_modules


def collect(destination, identity, source):
    files = []
    for path in sorted(source.iterdir()):
        if path.is_file() and path.suffix not in ('.go', '.c', '.h', '.py') and path.name.upper().startswith(('LICENSE', 'COPYING', 'NOTICE', 'AUTHORS', 'PATENTS')):
            data = path.read_bytes()
            target = destination / identity / path.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            files.append({'file': target.relative_to(destination).as_posix(),
                          'sha256': hashlib.sha256(data).hexdigest()})
    if not any(Path(item['file']).name.upper().startswith(('LICENSE', 'COPYING')) for item in files):
        raise ValueError('missing original license: ' + identity)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ('binary', 'go-binary', 'module-cache', 'go-source', 'libtailscale-source'):
        parser.add_argument('--' + argument, type=Path, required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    core = Path(__file__).resolve().parents[1]
    profile = load_profile()
    destination = args.output or core / 'third_party_licenses'
    if destination.is_symlink() or destination.name != 'third_party_licenses':
        raise ValueError('unsafe notice destination')
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        output = Path(tmp) / 'notices'
        generate(args, profile, output)
        if destination.exists():
            destination.rename(Path(tmp) / 'previous')
        output.rename(destination)


def generate(args, profile, output):
    modules = []
    metadata = subprocess.check_output([str(args.go_binary), 'version', '-m', str(args.binary)], text=True)
    required = protocol_modules(profile)
    for line in metadata.splitlines():
        fields = line.split()
        if fields and fields[0] == '=>':
            raise ValueError('unexpected module replacement')
        if len(fields) >= 3 and fields[0] == 'dep':
            name, version = fields[1:3]
            required.pop(name, None)
            expected = profile['modules'].get(name)
            if expected != version:
                raise ValueError('unlocked dependency: ' + name)
            # Go escapes upper-case letters in both module paths and versions.
            escaped = ''.join('!' + value.lower() if value.isupper() else value for value in name + '@' + version)
            source = args.module_cache / escaped
            identity = name.replace('/', '__')
            modules.append({'module': name, 'version': version,
                            'notices': collect(output, identity, source)})
    if required:
        raise ValueError('missing linked protocols: ' + ', '.join(required))
    for name, version, source in (
            ('golang/go', profile['go_version'], args.go_source),
            ('tailscale/libtailscale', profile['libtailscale_commit'], args.libtailscale_source)):
        modules.append({'module': name, 'version': version,
                        'notices': collect(output, name.replace('/', '__'), source)})
    (output / 'index.json').write_text(json.dumps({'schema': 1, 'modules': modules}, indent=2) + '\n')
    print('THIRD_PARTY_LICENSES PASS modules=' + str(len(modules)))


if __name__ == '__main__':
    main()
