#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Generate a locked candidate; the release workflow cross-compiles it before review."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile

sys.dont_write_bytecode = True

from core_profile import LOCK, MANIFEST, PROJECT, load_profile, read_lock, sha256, target_path
from protocol_patch import generate, replay

TS = 'tailscale.com'
WG = 'github.com/tailscale/wireguard-go'
PSEUDO = r'v0\.0\.0-([0-9]{14})-([a-f0-9]{12})'
VERSION = PROJECT / 'VERSION'


def semver(value):
    if not re.fullmatch(r'v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}', value):
        raise ValueError('expected stable semantic version')
    return tuple(map(int, value[1:].split('.')))


def wire_version(value):
    match = re.fullmatch(PSEUDO, value)
    if not match:
        raise ValueError('expected WireGuard pseudo-version')
    return match.groups()


def resolve_wire(go, query):
    if not query:
        head = subprocess.check_output(['git', 'ls-remote', '--exit-code', 'https://' + WG + '.git', 'HEAD'],
                                       text=True, timeout=60).strip()
        if not re.fullmatch('[a-f0-9]{40}\tHEAD', head):
            raise ValueError('invalid default branch HEAD')
        query = head.split()[0]
    commit = bool(re.fullmatch('[a-f0-9]{12,40}', query))
    if not commit:
        wire_version(query)
    result = json.loads(go('list', '-m', '-json', WG + '@' + query))
    version = result['Version']
    _, rev = wire_version(version)
    origin = result.get('Origin', {}).get('Hash')
    if (result['Path'] != WG or (commit and not query.startswith(rev)) or
            (not commit and version != query) or (origin and not origin.startswith(query if commit else rev))):
        raise ValueError('WireGuard revision mismatch')
    return version


def requirements(go, path):
    mod = json.loads(go('mod', 'edit', '-json', str(path)))
    return {item['Path']: item['Version'] for item in mod['Require']}


def latest_stable(go):
    # Odd minor numbers are development trains, even if tagged without a suffix.
    listing = json.loads(go('list', '-m', '-versions', '-json', TS+'@latest'))
    if listing['Path'] != TS:
        raise ValueError('unexpected Tailscale module')
    stable = [v for v in listing['Versions'] if re.fullmatch(r'v1\.[0-9]+\.[0-9]+', v)
              and semver(v)[1] % 2 == 0]
    return max(stable, key=semver)


def discover(go, lock, protocol, version):
    ts, wg = lock['tailscale_module'], lock['wireguard_version']
    if protocol == 'tailscale':
        version = version or latest_stable(go)
        semver(version)
        info = json.loads(go('list', '-m', '-json', TS + '@' + version))
        candidate = info['Version']
        if (info['Path'] != TS or version != candidate or
                semver(candidate) < semver(ts) or semver(candidate)[1] % 2):
            raise ValueError('unstable, mismatched or older Tailscale release')
        if candidate != ts:
            ts = candidate
            recommended = resolve_wire(go, requirements(go, info['GoMod'])[WG])
            # An independent fork upgrade can already be ahead of the minimum.
            if wire_version(recommended)[0] >= wire_version(wg)[0]:
                wg = recommended
    else:
        wg = resolve_wire(go, version)
    current = lock['wireguard_version']
    if wg != current and wire_version(wg)[0] <= wire_version(current)[0]:
        raise ValueError('refusing WireGuard downgrade or ambiguous timestamp')
    return ts, wg


def download(go, module, version):
    info = json.loads(go('mod', 'download', '-json', module + '@' + version))
    if info['Path'] != module or info['Version'] != version or not info.get('Sum'):
        raise ValueError('module identity mismatch')
    return info


def sources(info, spec):
    prefix = info['Path'] + '@' + info['Version'] + '/'
    with zipfile.ZipFile(info['Zip']) as upstream:
        names = set(upstream.namelist())
        return {k: upstream.read(prefix+k) if prefix+k in names else None for k in spec['files']}


def platform(go, work, component, spec, module, old, candidate):
    payload = target_path(MANIFEST.parent, spec['patch']).read_bytes()
    if sha256(payload) != spec['patch_sha256']:
        raise ValueError('platform patch digest mismatch')
    original = sources(download(go, module, old), spec)
    patched = replay(payload, original)
    for name, data in original.items():
        if spec['files'][name] != {'before': None if data is None else sha256(data), 'after': sha256(patched[name])}:
            raise ValueError('locked platform source mismatch: ' + name)
    before = sources(candidate, spec)
    if before == original:
        return dict(spec), payload
    return generate(work/component, spec['patch'], before, replay(payload, before))


def prepare(work, go, profile, lock, ts, wg):
    root = work / 'upstream'
    subprocess.run([sys.executable, str(PROJECT/'scripts/prepare-libtailscale-source.py'), '--work-root', str(root)],
                   check=True, stdout=subprocess.DEVNULL)
    source = root / 'source'
    specs = profile['components']
    with tarfile.open(root/'libtailscale.tar.gz') as archive:
        pristine = {k: archive.extractfile('libtailscale-' + lock['libtailscale_commit'] + '/' + k).read()
                    for k in ('go.mod', 'go.sum')}
    if (requirements(go, source/'go.mod') != profile['modules'] or
            f"{WG} {lock['wireguard_version']} {lock['wireguard_sum']}" not in (source/'go.sum').read_text().splitlines()):
        raise ValueError('locked module list mismatch')
    changes = {}
    for key, module, old, new, filename in (
            ('tailscale', TS, lock['tailscale_module'], ts, f'tailscale-{ts}-ohos-platform.patch'),
            ('wireguard', WG, lock['wireguard_version'], wg, f'wireguard-go-{wire_version(wg)[1]}-ohos-tun.patch')):
        info = download(go, module, new)
        spec = specs[key]
        updated, patch = platform(go, work, key, spec, module, old, info)
        if old != new:
            changes[target_path(MANIFEST.parent, spec['patch'])] = None
            updated['patch'] = filename
            specs[key] = updated
            dest = MANIFEST.parent / filename
            if dest.exists():
                raise ValueError('candidate patch already exists')
            changes[dest] = patch
        if module == WG:
            wire_sum = info['Sum']
    go('get', TS+'@'+ts, WG+'@'+wg, cwd=source)
    go('mod', 'tidy', cwd=source)
    go('build', '-mod=readonly', '-o', os.devnull, '.', cwd=source)
    modules = requirements(go, source/'go.mod')
    for module, expected in ((TS, ts), (WG, wg)):
        selected = go('list', '-mod=readonly', '-m', '-json', module, cwd=source)
        entry = json.loads(selected)
        if modules[module] != expected or entry['Version'] != expected or entry.get('Replace'):
            raise ValueError('incompatible module selection: ' + module)
    after = {k: (source/k).read_bytes() for k in pristine}
    if f'{WG} {wg} {wire_sum}'.encode() not in after['go.sum'].splitlines():
        raise ValueError('WireGuard checksum mismatch')
    name = specs['dependencies']['patch']
    specs['dependencies'], changes[target_path(MANIFEST.parent, name)] = generate(work/'deps', name, pristine, after)
    for k, data in after.items():
        lock[k.replace('.', '_')+'_sha256'] = sha256(data)
    profile.update(modules=modules, tailscale_module=ts, wireguard_version=wg, wireguard_sum=wire_sum)
    profile['profile'] = re.sub(r'-ts\d+$', '-ts'+ts[1:].replace('.', ''), profile['profile'])
    changes[MANIFEST] = (json.dumps(profile, sort_keys=True, indent=2)+'\n').encode()
    lock.update(tailscale_module=ts, wireguard_version=wg, wireguard_sum=wire_sum,
                ohos_go_profile=profile['profile'], core_profile_sha256=sha256(changes[MANIFEST]))
    changes[LOCK] = ''.join(f'{k}={v}\n' for k, v in lock.items()).encode()
    major, minor, patch = semver(VERSION.read_text().strip())
    changes[VERSION] = f'v{major}.{minor}.{patch+1}\n'.encode()
    return changes


def publish(changes):
    saved = {p: p.read_bytes() if p.exists() else None for p in changes}
    def write(items):
        for path, data in items.items():
            if data is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(data)
    try:
        write(changes)
        load_profile()
    except BaseException:
        write(saved)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protocol', required=True, choices=('tailscale', 'wireguard'))
    parser.add_argument('--version')
    args = parser.parse_args()
    profile, lock = load_profile(), read_lock()
    root = Path(os.environ['OHOS_GO_ROOT']).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='protocol-') as tmp:
        work = Path(tmp)
        env = dict(os.environ, GOROOT=str(root), GOOS='linux', GOARCH='amd64', GOWORK='off',
                   GOFLAGS='', GOENV='off', GOTOOLCHAIN='local', GO111MODULE='on', CGO_ENABLED='1')
        def go(*args, cwd=work):
            return subprocess.check_output([root/'bin/go', *args], cwd=cwd, text=True, env=env).strip()
        if go('env', 'GOVERSION', 'GOHOSTOS', 'GOHOSTARCH').splitlines() != [profile['go_version'], 'linux', 'amd64']:
            raise ValueError('wrong Go toolchain')
        ts, wg = discover(go, lock, args.protocol, args.version)
        changed = (ts, wg) != (lock['tailscale_module'], lock['wireguard_version'])
        if changed:
            publish(prepare(work, go, profile, lock, ts, wg))
        print(json.dumps(dict(changed=changed, protocol=args.protocol, tailscale_module=ts,
                              wireguard_version=wg, version=VERSION.read_text().strip())))


if __name__ == '__main__':
    main()
