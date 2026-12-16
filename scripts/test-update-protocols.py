#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from protocol_patch import replay

spec = importlib.util.spec_from_file_location('update', Path(__file__).with_name('update-protocols.py'))
update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update)

OLD = 'v0.0.0-20260101000000-aaaaaaaaaaaa'
NEW = 'v0.0.0-20260201000000-bbbbbbbbbbbb'


def wire(version):
    return json.dumps({'Path': update.WG, 'Version': version})


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.lock = dict(tailscale_module='v1.8.4', wireguard_version=OLD)

    def test_tailscale_recommendation_and_independent_pin(self):
        for current, recommended in ((OLD, NEW), (NEW, OLD)):
            self.lock['wireguard_version'] = current
            go = Mock(side_effect=[json.dumps(dict(Path=update.TS, Version='v1.10.0', GoMod='ts.mod')),
                                   json.dumps(dict(Require=[dict(Path=update.WG, Version=recommended)])),
                                   wire(recommended)])
            self.assertEqual(update.discover(go, self.lock, 'tailscale', 'v1.10.0'), ('v1.10.0', NEW))

    def test_latest_excludes_development_trains(self):
        versions = ['v1.8.9', 'v1.10.1', 'v1.11.2', 'v1.12.0-rc1']
        go = Mock(return_value=json.dumps(dict(Path=update.TS, Versions=versions)))
        self.assertEqual(update.latest_stable(go), 'v1.10.1')

    def test_reject_unstable_or_older(self):
        for version in ('v1.6.10', 'v1.9.0', 'v1.10.0-rc1'):
            go = Mock(return_value=json.dumps(dict(Path=update.TS, Version=version)))
            with self.assertRaises(ValueError):
                update.discover(go, self.lock, 'tailscale', version)

    def test_head_must_match_go_revision(self):
        with patch.object(update.subprocess, 'check_output', return_value='b'*40+'\tHEAD\n'):
            self.assertEqual(update.resolve_wire(Mock(return_value=wire(NEW)), None), NEW)
            with self.assertRaises(ValueError):
                update.resolve_wire(Mock(return_value=wire(OLD)), None)

    def test_reject_downgrade_and_timestamp_collision(self):
        self.lock['wireguard_version'] = NEW
        for value in (OLD, NEW.replace('bbbb', 'cccc')):
            with self.assertRaises(ValueError):
                update.discover(Mock(return_value=wire(value)), self.lock, 'wireguard', value)

    def test_unique_exact_context(self):
        diff = b'--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n'
        self.assertEqual(replay(diff, {'x': b'z\na\nb\n'}), {'x': b'z\na\nc\n'})
        for text in (b'a \nb\n', b'a\nb\na\nb\n', b'a\nc\n'):
            with self.assertRaises(ValueError):
                replay(diff, {'x': text})

    def test_new_file_collision(self):
        diff = b'--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+new\n'
        self.assertEqual(replay(diff, {'x': None}), {'x': b'new\n'})
        with self.assertRaises(ValueError):
            replay(diff, {'x': b''})

    def test_publish_rollback(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(update, 'load_profile', side_effect=ValueError):
            current, new = Path(tmp)/'current', Path(tmp)/'new'
            current.write_bytes(b'old')
            with self.assertRaises(ValueError):
                update.publish({current: None, new: b'candidate'})
            self.assertEqual(current.read_bytes(), b'old')
            self.assertFalse(new.exists())


if __name__ == '__main__':
    unittest.main()
