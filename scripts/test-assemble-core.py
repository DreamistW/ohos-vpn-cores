#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""验证源码切换不会保留已移除的 WireGuard 装配输出或删除上游输入。"""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class AssemblyBoundaryTest(unittest.TestCase):
    def test_stale_overlay_removed_without_changing_upstream(self):
        core = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix='vpncore-assemble-') as temporary:
            target = Path(temporary)
            upstream = target / 'upstream.go'
            upstream.write_text('package main\n// preserve upstream input\n')
            retired = target / 'vpncore_wireguard_retired.go'
            retired.write_text('package main\n// must not be compiled\n')
            bridge = target / 'vpncore_bridge_retired.go'
            bridge.touch()
            for name in ('vpncore_unknown.go', 'vpncore_bridge_extra.c'):
                extra = target / name
                extra.touch()
                result = subprocess.run([sys.executable, str(core / 'scripts/assemble-core.py'), str(target)],
                                        capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'unexpected assembly input', result.stderr)
                extra.unlink()
            subprocess.run([sys.executable, str(core / 'scripts/assemble-core.py'), str(target)], check=True)
            self.assertFalse(retired.exists())
            self.assertFalse(bridge.exists())
            self.assertEqual(upstream.read_text(), 'package main\n// preserve upstream input\n')
            self.assertTrue((target / 'vpncore_wireguard_multi_ohos.go').exists())
            self.assertTrue((target / 'vpncore_wireguard_nat.go').exists())
            self.assertFalse(list(target.glob('*_test.go')))
            first = {p.name: p.read_bytes() for p in target.glob('*.go')}
            expected = {'upstream.go', 'exports_ohos.go', 'vpncore_wireguard.go'}
            for folder, prefix, pattern in [('go', 'vpncore_bridge_', '*.go'),
                                            ('libwireguard', 'vpncore_', 'wireguard_*.go'),
                                            ('libtailnetmux', 'vpncore_', '*.go')]:
                expected.update(prefix + p.name for p in (core / folder).glob(pattern)
                                if p.name != 'wireguard_ohos.go' and not p.name.endswith('_test.go'))
            self.assertEqual(set(first), expected)
            subprocess.run([sys.executable, str(core / 'scripts/assemble-core.py'), str(target)], check=True)
            self.assertEqual(first, {p.name: p.read_bytes() for p in target.glob('*.go')})


if __name__ == '__main__':
    unittest.main()
