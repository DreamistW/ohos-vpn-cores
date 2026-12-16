#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""校验公开源码、原始许可和锁定补丁，拒绝私人环境信息与构建产物。"""
import ipaddress
import hashlib
import json
from pathlib import Path
import re
from core_profile import load_profile, read_lock, toolchain_identity


def main():
    core = Path(__file__).resolve().parents[1]
    profile = load_profile()
    lock = read_lock()
    toolchain_identity()
    for key in ('libtailscale_commit', 'libtailscale_source_sha256', 'tailscale_module',
                'wireguard_module', 'wireguard_version', 'wireguard_sum'):
        assert profile[key] == lock[key], key
    for name in ('go.mod', 'go.sum'):
        assert profile['components']['dependencies']['files'][name]['after'] == lock[name.replace('.', '_') + '_sha256']
    for component in profile['components'].values():
        data = (core / 'patches' / component['patch']).read_bytes()
        assert hashlib.sha256(data).hexdigest() == component['patch_sha256']
    index = json.loads((core / 'third_party_licenses/index.json').read_bytes())
    for module in index['modules']:
        assert module['notices'], 'missing license notices'
        for notice in module['notices']:
            data = (core / 'third_party_licenses' / notice['file']).read_bytes()
            assert hashlib.sha256(data).hexdigest() == notice['sha256']
    assert 'DreamistW <yume.w@outlook.com>' in (core / 'LICENSE').read_text()
    excluded = {'.git', '.cache', 'dist', '__pycache__'}
    forbidden = re.compile(r'(?:[A-Z]:[/\\]Users[/\\]|/ho[m]e/user/|tail[a-z0-9]{6,}\.ts\.net|'
                           r'tskey-auth-[a-zA-Z0-9]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|'
                           r'(?:UID|uid)\s*[:=]\s*\d{3,})')
    count = 0
    for path in core.rglob('*'):
        if not path.is_file() or excluded.intersection(path.relative_to(core).parts):
            continue
        assert path.suffix not in ('.so', '.hap', '.p12', '.p7b', '.cer', '.dpapi'), 'generated or signing artifact in source'
        # Legal attribution is preserved verbatim; it is not private environment data.
        if 'third_party_licenses' not in path.parts:
            text = path.read_text(encoding='utf-8')
            assert not forbidden.search(text), 'private environment data: ' + str(path.relative_to(core))
            for line_number, line in enumerate(text.splitlines(), start=1):
                # Upstream patch context is retained verbatim for zero-fuzz application.
                if path.suffix == '.patch' and line.startswith((' ', '-')):
                    continue
                for value in re.findall(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])', line):
                    address = ipaddress.ip_address(value)
                    private_ranges = (ipaddress.IPv4Network((10 << 24, 8)),
                        ipaddress.IPv4Network(((172 << 24) + (16 << 16), 12)),
                        ipaddress.IPv4Network(((192 << 24) + (168 << 16), 16)))
                    assert not any(address in prefix for prefix in private_ranges), (
                        f'private network constant in source: {path.relative_to(core)}:{line_number}'
                    )
        count += 1
    print(f'PUBLIC_SOURCE_AUDIT PASS files={count} licensed_modules={len(index["modules"])}')


if __name__ == '__main__':
    main()
