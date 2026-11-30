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
            subprocess.run([sys.executable, str(core / 'scripts/assemble-core.py'), str(target)], check=True)
            self.assertFalse(retired.exists())
            self.assertEqual(upstream.read_text(), 'package main\n// preserve upstream input\n')
            self.assertTrue((target / 'vpncore_wireguard_multi_ohos.go').exists())
            self.assertTrue((target / 'vpncore_wireguard_nat.go').exists())
            self.assertFalse(list(target.glob('*_test.go')))
            first = {p.name: p.read_bytes() for p in target.glob('*.go')}
            subprocess.run([sys.executable, str(core / 'scripts/assemble-core.py'), str(target)], check=True)
            self.assertEqual(first, {p.name: p.read_bytes() for p in target.glob('*.go')})


if __name__ == '__main__':
    unittest.main()
