#!/usr/bin/env python3
"""Exercise release boundaries without downloading or running a toolchain."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import core_profile as core


class PublicationTest(unittest.TestCase):
    def setUp(self):
        self.publish = runpy.run_path(str(core.PROJECT / '.github/publish.py'))

    def test_port_order_and_publish_gate(self):
        validate = self.publish['validate_dependencies']
        old = dict(core.read_lock(), go_version='1.27.5', upstream_go_tag='go1.27.5', go_toolchain_release='v0.2.0')
        module = (core.PROJECT / 'go/go.mod').read_bytes()
        with patch.object(core, 'read_lock', return_value=old), patch.object(subprocess, 'check_output') as show:
            def check(tag, go='1.27.5'):
                new = dict(old, go_toolchain_release=tag, go_version=go, upstream_go_tag='go'+go)
                show.side_effect = ['\n'.join(f'{k}={v}' for k, v in new.items()),
                                    module.replace(b'go 1.27.5', b'go '+go.encode())]
                validate('candidate')
            check('go1.27.5-ohos.1')
            old['go_toolchain_release'] = 'go1.27.5-ohos.9'
            check('go1.27.5-ohos.10')
            check('go1.27.6-ohos.1', '1.27.6')
            for tag, go in [('v0.2.0', '1.27.5'), ('go1.27.5-ohos.8', '1.27.5'),
                            ('go1.27.4-ohos.99', '1.27.4'), ('go1.27.6-ohos.1', '1.27.5'),
                            ('go1.27.5-ohos.010', '1.27.5')]:
                with self.subTest(tag=tag), self.assertRaises(ValueError):
                    check(tag, go)

    def test_historical_notes_preserve_body_and_skip_repeat(self):
        backfill = self.publish['backfill']
        records = [dict(id=i, tag_name=f'v0.1.{i}', name='old', body='original\r\nnotes', draft=False)
                   for i in range(3)]
        writes = []
        def api(path, *args):
            if path == 'releases?per_page=100':
                return json.dumps(records)
            item = records[int(path[-1])]
            if args:
                self.assertEqual(args[:2], ('-X', 'PATCH'))
                fields = dict(value.split('=', 1) for value in args[3::2])
                self.assertEqual(set(fields), {'name'})
                item.update(fields)
                writes.append(path)
            return json.dumps(item)
        with patch.dict(backfill.__globals__, api=api):
            backfill()
            backfill()
        self.assertEqual(writes, ['releases/0', 'releases/1', 'releases/2'])
        for record in records:
            self.assertEqual(record['name'], record['tag_name'])
            self.assertEqual(record['body'], 'original\r\nnotes')
        lock = core.read_lock()
        with patch.dict(backfill.__globals__, git=lambda *args: '\n'.join(f'{k}={v}' for k,v in lock.items())):
            title, body = self.publish['release_text']('v0.1.2', 'HEAD')
        self.assertEqual(title, 'v0.1.2')
        for key in ('tailscale_module', 'wireguard_version', 'go_version', 'go_toolchain_release'):
            self.assertIn(lock[key], body)


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'fixture'
        self.work = self.root / 'work'
        self.work.mkdir(parents=True)
        self.scripts = core.PROJECT / 'scripts'
        for key, source in [('MANIFEST', core.MANIFEST), ('LOCK', core.LOCK),
                            ('VERSION', core.PROJECT / 'VERSION'), ('MODULE', core.PROJECT / 'go/go.mod')]:
            dest = self.root / source.relative_to(core.PROJECT)
            dest.parent.mkdir(exist_ok=True)
            dest.write_bytes(source.read_bytes())
            if key in ('MANIFEST', 'LOCK'):
                self.enterContext(patch.object(core, key, dest))
        self.enterContext(patch.object(core, 'PROJECT', self.root))
        self.target = self.work / 'target'
        for name in (*core.TOOLS, 'src/runtime/example.go'):
            path = self.target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        archive = self.work / core.read_lock()['go_toolchain_asset']
        with tarfile.open(archive, 'w:gz') as out:
            out.add(self.target, arcname='go')
        self.digest = core.sha256(archive.read_bytes())
        lock = core.read_lock()
        lock['go_toolchain_sha256'] = self.digest
        core.LOCK.write_bytes(''.join(f'{k}={v}\n' for k, v in lock.items()).encode())
        (self.work / '.homoxnet-isolated-toolchain').write_text(core.toolchain_identity())

    def prepare(self, work, *flags):
        with patch('sys.argv', ['prepare', '--work-root', str(work), *flags]):
            runpy.run_path(str(self.scripts / 'prepare-ohos-go-toolchain.py'))['main']()

    def test_read_only(self):
        absent = self.work / 'absent'
        with self.assertRaises(ValueError):
            self.prepare(absent, '--verify-only')
        self.assertFalse(absent.exists())
        def snapshot():
            return {p: p.stat().st_mtime_ns for p in self.work.rglob('*')}
        before = snapshot()
        with patch('subprocess.check_output', side_effect=[core.read_lock()['upstream_go_tag'], 'openharmony/arm64\nopenharmony/amd64']):
            self.prepare(self.work, '--verify-only')
        self.assertEqual(before, snapshot())

    def test_reuse_fails_before_execution(self):
        with patch('subprocess.check_output') as execute:
            for name in ('bin/go', 'src/runtime/example.go', 'src/injected.go'):
                file = self.target / name
                file.write_bytes(b'changed')
                with self.assertRaises(ValueError):
                    self.prepare(self.work)
                file.unlink()
                if name != 'src/injected.go':
                    file.write_bytes(name.encode())
            (self.work / core.read_lock()['go_toolchain_asset']).write_bytes(b'changed')
            with self.assertRaises(ValueError):
                self.prepare(self.work)
            execute.assert_not_called()

    def test_toolchain_api_auth(self):
        api_request = runpy.run_path(str(self.scripts / 'update-toolchain.py'))['api_request']
        api = 'https://api.github.com/repos/DreamistW/go-ohos-port/releases/latest'
        asset = 'https://api.github.com/repos/DreamistW/go-ohos-port/releases/assets/1'
        with patch.dict(os.environ, {'GH_TOKEN': 'test-token'}, clear=True):
            for url, accept in ((api, 'application/vnd.github+json'), (asset, 'application/octet-stream')):
                request = api_request(url, accept)
                headers = {k.lower(): v for k, v in request.header_items()}
                self.assertEqual(headers.get('user-agent'), 'vpn-cores-update-toolchain')
                self.assertEqual(headers.get('accept'), accept)
                self.assertEqual(headers.get('authorization'), 'Bearer test-token')
                self.assertNotIn('Authorization', request.headers)
        with patch.dict(os.environ, {}, clear=True):
            headers = {k.lower(): v for k, v in api_request(api).header_items()}
            self.assertNotIn('authorization', headers)

    def test_upgrade(self):
        update = runpy.run_path(str(self.scripts / 'update-toolchain.py'))['update']
        tag = 'go1.99.1-ohos.1'
        manifest = dict(schema=2, version=tag, goVersion='go1.99.1', goCommit='b'*40, sourceCommit='c'*40,
                        asset=core.read_lock()['go_toolchain_asset'],
                        targets=['openharmony/arm64', 'openharmony/amd64'], sha256=self.digest)
        old = core.toolchain_identity()
        with self.assertRaises(ValueError):
            update(manifest, tag, 'a'*64, True)
        for bad in (dict(targets=['openharmony/arm64']),
                    dict(targets=['openharmony/amd64', 'openharmony/arm64']),
                    dict(schema=1, target='openharmony/amd64')):
            with self.assertRaises(ValueError):
                update(dict(manifest, **bad), tag, self.digest, True)
        update(manifest, tag, self.digest, True)
        self.assertNotEqual(old, core.toolchain_identity())
        self.assertEqual(core.load_profile()['go_version'], 'go1.99.1')
        version = (self.root / 'VERSION').read_bytes()
        update(manifest, tag, self.digest, True)
        for older, go in [('go1.98.9-ohos.99', 'go1.98.9'), ('v0.2.0', 'go1.27.5'),
                          ('go1.99.1-ohos.2', 'go1.99.0')]:
            with self.assertRaises(ValueError):
                update(dict(manifest, version=older, goVersion=go), older, self.digest, True)
        self.assertEqual(version, (self.root / 'VERSION').read_bytes())
        self.assertNotIn(b'\r', core.MANIFEST.read_bytes() + core.LOCK.read_bytes())
        with self.assertRaises(ValueError):
            update(dict(manifest, goCommit='d'*40), tag, self.digest, True)

    def test_protocol_upgrade(self):
        identity = core.toolchain_identity()
        profile, lock = core.load_profile(), core.read_lock()
        profile.update(tailscale_module='v1.999.1', wireguard_version='v0.0.0-20260101000000-abcdef012345')
        def save():
            core.MANIFEST.write_bytes(json.dumps(profile).encode())
            lock['core_profile_sha256'] = core.sha256(core.MANIFEST.read_bytes())
            core.LOCK.write_bytes(''.join(f'{k}={v}\n' for k, v in lock.items()).encode())
        save()
        with self.assertRaisesRegex(ValueError, 'profile/lock mismatch'):
            core.load_profile()
        lock.update(tailscale_module=profile['tailscale_module'], wireguard_version=profile['wireguard_version'])
        save()
        with self.assertRaisesRegex(ValueError, 'invalid protocol version'):
            core.load_profile()
        profile['modules'].update(core.protocol_modules(profile))
        save()
        self.assertEqual(identity, core.toolchain_identity())
        with patch('sys.argv', ['core_profile.py', 'protocols', str(self.root)]), patch('builtins.print') as emit:
            core.main()
            emit.assert_called_once_with(lock['tailscale_module'], lock['wireguard_module'], lock['wireguard_version'], lock['wireguard_sum'])

    def test_clean_notice_generation(self):
        output = self.root / 'dist/third_party_licenses'
        output.mkdir(parents=True)
        (output / 'stale').touch()
        (self.target / 'LICENSE').write_bytes(b'notice')
        script = self.scripts / 'collect-third-party.py'
        argv = [str(script), '--binary', 'fixture', '--go-binary', 'go', '--module-cache', str(self.work),
                '--go-source', str(self.target), '--libtailscale-source', str(self.target), '--output', str(output)]
        deps = core.protocol_modules(core.load_profile())
        metadata = ''.join(f'dep\t{k}\t{v}\n' for k, v in deps.items())
        for name, version in deps.items():
            directory = self.work / (name + '@' + version)
            directory.mkdir(parents=True)
            (directory / 'LICENSE').write_bytes(b'notice')
        with patch('sys.argv', argv), patch('subprocess.check_output', return_value=''), self.assertRaisesRegex(ValueError, 'missing linked'):
            runpy.run_path(str(script))['main']()
        self.assertTrue((output / 'stale').exists())
        with patch('sys.argv', argv), patch('subprocess.check_output', return_value=metadata):
            runpy.run_path(str(script))['main']()
        self.assertEqual({p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file()},
                         {'index.json', 'golang__go/LICENSE', 'tailscale__libtailscale/LICENSE'} |
                         {name.replace('/', '__') + '/LICENSE' for name in deps})

    def test_package(self):
        dist_root = self.root / 'dist'
        header = (self.scripts / 'abi-v1.txt').read_bytes()
        identity = core.compute_build_id(self.root)
        profile = core.load_profile()
        deps = {'tailscale.com': profile['tailscale_module'], profile['wireguard_module']: profile['wireguard_version']}
        catalog = dict(schema=1, provenance='upstream-release', references={},
                       coreManifestSha256=core.read_lock()['core_profile_sha256'], groups=[
                           dict(id=key, name=key, version=value, cves=[], advisories=[]) for key, value in (
                               ('tailscale', profile['tailscale_module']), ('libtailscale', profile['libtailscale_commit'][:7]),
                               ('go-standard', profile['go_version']), ('go-toolchain', profile['go_version']))])
        clang = 'clang' if os.name != 'nt' else str(Path(os.environ['DEVECO_CLI_CLT_PATH']) /
            'sdk/default/openharmony/native/llvm/bin/clang.exe')
        functions = re.findall(rb'^extern .*? (\w+)\(', header, re.M)

        def build_binary(abi, goarch=None):
            spec = core.TARGETS[abi]
            target = spec['triple'] if os.name == 'nt' else ('aarch64-linux-gnu' if abi == 'arm64-v8a' else 'x86_64-linux-gnu')
            metadata = ('tok'.ljust(16) + ''.join(f'dep\t{k}\t{v}\th1:test\n' for k, v in deps.items()) +
                        f'build\tGOOS=openharmony\nbuild\tGOARCH={goarch or spec["goarch"]}\nbuild\t-buildmode=c-shared\n' +
                        'end'.ljust(16)).encode()
            version = profile['go_version'].encode()
            info = (b'\xff Go buildinf:\x08\x02'.ljust(32, b'\0') + bytes([len(version)]) + version +
                    bytes([128 | (len(metadata) & 127), len(metadata) >> 7]) + metadata + identity.encode())
            source = ''.join('void ' + name.decode() + '(void) {}\n' for name in functions)
            source += 'const unsigned char metadata[] = {' + ','.join(map(str, info)) + '};'
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / 'libvpncore.so'
                subprocess.run([clang, '--target=' + target, '-nostdlib', '-shared', '-fuse-ld=lld',
                                '-x', 'c', '-', '-o', str(out)], input=source.encode(), check=True)
                return out.read_bytes()

        binaries = {abi: build_binary(abi) for abi in core.TARGETS}

        def reset(abi):
            dist = dist_root / abi
            if dist.exists():
                shutil.rmtree(dist)
            dist.mkdir(parents=True)
            (dist / 'libvpncore.so').write_bytes(binaries[abi])
            (dist / 'libvpncore.h').write_bytes(header)
            (dist / 'core-build-id.txt').write_text(identity)
            sums = {'libvpncore.h': core.sha256(header), 'libvpncore.so': core.sha256(binaries[abi])}
            (dist / 'SHA256SUMS.json').write_text(json.dumps(sums))
            licenses = dist / 'third_party_licenses'
            licenses.mkdir()
            modules = []
            for module, version in {**deps, 'golang/go': profile['go_version'],
                                    'tailscale/libtailscale': profile['libtailscale_commit']}.items():
                name = module.replace('/', '__') + '/LICENSE'
                path = licenses / name
                path.parent.mkdir()
                path.write_bytes((self.root / 'LICENSE').read_bytes())
                modules.append(dict(module=module, version=version,
                                    notices=[dict(file=name, sha256=core.sha256(path.read_bytes()))]))
            (licenses / 'index.json').write_text(json.dumps(dict(schema=1, modules=modules)))
            (dist / 'security-patch-catalog.json').write_bytes(json.dumps(catalog).encode())

        def artifacts(abi, header_bytes, binary_bytes):
            dist = dist_root / abi
            (dist / 'libvpncore.h').write_bytes(header_bytes)
            (dist / 'libvpncore.so').write_bytes(binary_bytes)
            sums = {'libvpncore.h': core.sha256(header_bytes), 'libvpncore.so': core.sha256(binary_bytes)}
            (dist / 'SHA256SUMS.json').write_text(json.dumps(sums))

        for name in ('LICENSE', 'THIRD_PARTY_NOTICES.md', 'AUTHORS'):
            (self.root / name).write_bytes((self.scripts.parent / name).read_bytes())
        for abi in core.TARGETS:
            reset(abi)
        package = runpy.run_path(str(self.scripts / 'package-core.py'))
        bad_catalog = dict(catalog, coreManifestSha256='0'*64)
        for abi in core.TARGETS:
            (dist_root / abi / 'security-patch-catalog.json').write_bytes(json.dumps(bad_catalog).encode())
        with self.assertRaisesRegex(ValueError, 'security catalog identity'):
            package['main']()
        for abi in core.TARGETS:
            reset(abi)
        with patch('subprocess.check_output', return_value='d'*40):
            package['main']()
        for abi, spec in core.TARGETS.items():
            archive_path = dist_root / spec['asset']
            with tarfile.open(archive_path) as archive:
                manifest = json.load(archive.extractfile('core-manifest.json'))
                self.assertEqual(manifest['target'], spec['target'])
                self.assertEqual(manifest['buildId'], identity)
                self.assertEqual(json.load(archive.extractfile('security-patch-catalog.json')), catalog)
                self.assertEqual(archive.extractfile('core-profile.json').read(), core.MANIFEST.read_bytes())
                self.assertEqual(archive.extractfile('upstream.lock').read(), core.LOCK.read_bytes())
                self.assertTrue({'libvpncore.h', 'libvpncore.so', 'third_party_licenses/index.json'} <= set(archive.getnames()))
            self.assertEqual((dist_root / spec['manifest']).read_bytes(),
                             archive_path.parent.joinpath(abi).joinpath('core-manifest.json').read_bytes())
        sums = (dist_root / 'SHA256SUMS.txt').read_text().splitlines()
        self.assertEqual(len(sums), 2)
        for line, spec in zip(sums, core.TARGETS.values()):
            self.assertEqual(line, f'{core.sha256((dist_root / spec["asset"]).read_bytes())}  {spec["asset"]}')

        def fails(regex, mutate):
            for abi in core.TARGETS:
                reset(abi)
            mutate()
            with patch('subprocess.check_output', return_value='d'*40), self.assertRaisesRegex(ValueError, regex):
                package['main']()

        fails('ABI v1 header', lambda: artifacts('arm64-v8a', header.replace(b'int TsnetAccept', b'void TsnetAccept'),
                                                 binaries['arm64-v8a']))
        fails('missing ABI exports', lambda: artifacts('arm64-v8a', header,
                                                       binaries['arm64-v8a'].replace(b'TsnetAccept\0', b'TsnetReject\0')))
        fails('expected X86-64 shared ELF', lambda: artifacts('x86_64', header, binaries['arm64-v8a']))
        fails('wrong Go target', lambda: artifacts('x86_64', header,
                                                   binaries['x86_64'].replace(b'GOARCH=amd64', b'GOARCH=arm64')))

        def stale_license():
            stale = dist_root / 'x86_64/third_party_licenses/old/LICENSE'
            stale.parent.mkdir()
            stale.write_bytes(b'old')
        fails('unlisted license', stale_license)

        def tamper_license():
            path = next((dist_root / 'x86_64/third_party_licenses').rglob('LICENSE'))
            path.write_bytes(b'tampered')
        fails('license digest', tamper_license)

        def drop_module():
            index = dist_root / 'arm64-v8a/third_party_licenses/index.json'
            data = json.loads(index.read_text())
            data['modules'] = data['modules'][:-1]
            index.write_text(json.dumps(data))
        fails('license inventory', drop_module)


if __name__ == '__main__':
    unittest.main()
