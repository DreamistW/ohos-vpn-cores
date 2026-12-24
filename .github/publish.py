"""Run only from the event SHA. Treat bundles and release files as data."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import core_profile as core
from release_checks import CATALOG, check_catalog, check_files, check_notices, digest, parse, require, unique

TARGET_IDS = tuple(core.TARGETS)
ARCHIVES = tuple(core.TARGETS[abi]['asset'] for abi in TARGET_IDS)
MANIFESTS = tuple(core.TARGETS[abi]['manifest'] for abi in TARGET_IDS)
SUMS = 'SHA256SUMS.txt'
ASSETS = (*ARCHIVES, *MANIFESTS, SUMS)
LEGACY_ASSETS = (ARCHIVES[0], MANIFESTS[0], SUMS)
PROFILE = 'patches/core-go1274.json'
LOCK = 'libtailscale/upstream.lock'
VERSION = r'v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)'


def git(*args):
    return subprocess.check_output(['git', *args], text=True).strip()


def api(path, *args):
    return subprocess.check_output(['gh', 'api', 'repos/{owner}/{repo}/' + path, *args])


def current():
    base = os.environ['GITHUB_SHA']
    require(git('rev-parse', 'HEAD') == base == parse(api('git/ref/heads/main'))['object']['sha'], 'main moved')
    version = Path('VERSION').read_text().strip()
    require(re.fullmatch(VERSION, version), 'bad VERSION')
    tag = git('rev-parse', '--verify', f'refs/tags/{version}^{{commit}}')
    require(git('log', '-1', '--format=%H', '--', 'VERSION') == tag and
            git('show', tag + ':VERSION') == version, 'tag does not identify VERSION commit')
    remote = parse(api('git/ref/tags/' + version))['object']
    require(remote['sha'] == git('rev-parse', 'refs/tags/' + version), 'remote tag changed')
    return base, version, tag


def validate_dependencies(commit):
    old = core.read_lock()
    new = unique(line.split('=', 1) for line in git('show', commit + ':' + LOCK).splitlines())
    mutable = {'upstream_go_tag', 'upstream_go_commit', 'go_version', 'go_toolchain_release',
               'go_toolchain_sha256', 'ohos_go_profile', 'core_profile_sha256', 'tailscale_module',
               'wireguard_version', 'wireguard_sum', 'go_mod_sha256', 'go_sum_sha256'}
    require(old.keys() == new.keys() and all(old[k] == new[k] for k in old.keys() - mutable),
            'unexpected lock changes')

    def versions(lock):
        wg = re.fullmatch(r'v0\.0\.0-([0-9]{14})-[0-9a-f]{12}', lock['wireguard_version'])
        require(wg, 'bad WireGuard version')
        require(lock['upstream_go_tag'] == 'go'+lock['go_version'], 'Go tag mismatch')
        port = core.toolchain_version(lock['go_toolchain_release'], lock['go_version'])
        ts = lock['tailscale_module']
        require(re.fullmatch(VERSION, ts), 'unstable dependency')
        return wg[1], port, tuple(map(int, ts[1:].split('.')))

    before, after = versions(old), versions(new)
    if old['upstream_go_tag'] == new['upstream_go_tag']:
        require(old['upstream_go_commit'] == new['upstream_go_commit'], 'upstream Go tag changed commit')
    require(all(a <= b for a, b in zip(before, after)) and before != after, 'not an upgrade')
    if before[1] == after[1]:
        require(all(old[k] == new[k] for k in ('upstream_go_commit', 'go_version', 'go_toolchain_sha256')),
                'same Go release changed identity')
    if before[0] == after[0]:
        require(all(old[k] == new[k] for k in ('wireguard_version', 'wireguard_sum')), 'WireGuard identity changed')
    module = (ROOT / 'go/go.mod').read_bytes().replace(b'go '+old['go_version'].encode(), b'go '+new['go_version'].encode())
    require(subprocess.check_output(['git', 'show', commit + ':go/go.mod']) == module, 'unexpected bridge module')


def candidate(bundle, base, old):
    git('-c', 'fetch.fsckObjects=true', 'fetch', '--no-tags', '--no-recurse-submodules',
        str(bundle), 'refs/heads/verified-update')
    commit = git('rev-parse', 'FETCH_HEAD^{commit}')
    require(git('show', '-s', '--format=%P', commit) == base, 'not a single direct child')
    prefix, patch = old.rsplit('.', 1)
    version = f'{prefix}.{int(patch)+1}'
    require(subprocess.check_output(['git', 'show', commit + ':VERSION']) == (version+'\n').encode(),
            'wrong next VERSION')
    before = core.load_profile()
    after = parse(git('show', commit + ':' + PROFILE))
    allowed = {'VERSION', LOCK, PROFILE, 'go/go.mod'}
    require(before['components'].keys() == after['components'].keys(), 'component inventory changed')
    for key, spec in before['components'].items():
        name = after['components'][key]['patch']
        if key == 'tailscale':
            require(re.fullmatch(VERSION, after['tailscale_module']) and
                    name == f"tailscale-{after['tailscale_module']}-ohos-platform.patch", 'bad TS path')
        elif key == 'wireguard':
            suffix = after['wireguard_version'].split('-')[-1]
            require(re.fullmatch('[a-f0-9]{12}', suffix) and name == f'wireguard-go-{suffix}-ohos-tun.patch',
                    'bad WG path')
        else:
            require(name == spec['patch'], 'unexpected patch rename')
        allowed.update(('patches/' + spec['patch'], 'patches/' + name))
    changed = set()
    raw = git('diff-tree', '--no-commit-id', '-r', '--no-renames', '--raw', '-z', base, commit).split('\0')
    for meta, path in zip(raw[::2], raw[1::2]):
        mode, new, _, _, status = meta.split()
        require(path in allowed and (mode, new, status) in {
            (':100644', '100644', 'M'), (':100644', '000000', 'D'), (':000000', '100644', 'A')},
            'unexpected path or mode')
        changed.add(path)
    require({'VERSION', PROFILE, LOCK} <= changed, 'missing locked changes')
    validate_dependencies(commit)
    git('diff', '--check', base, commit)
    return version, commit


def supports_dual(commit):
    try:
        return 'x86_64' in git('show', commit + ':scripts/core_profile.py')
    except subprocess.CalledProcessError:
        return False


def verify(path, version, commit, abi='arm64-v8a'):
    # Never import scripts from the checked worktree or extract archive paths.
    spec = core.TARGETS[abi]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'source'
        git('-c', 'core.autocrlf=false', 'worktree', 'add', '--quiet', '--detach', str(root), commit)
        try:
            core.PROJECT, core.LOCK, core.MANIFEST = root, root / LOCK, root / PROFILE
            core.toolchain_identity()
            profile, lock = core.load_profile(), core.read_lock()
            for item in profile['components'].values():
                require(digest((root / 'patches' / item['patch']).read_bytes()) == item['patch_sha256'], 'bad patch')
            identity = core.compute_build_id(root)
            manifest = dict(schema=1, version=version, sourceCommit=commit, buildId=identity, abiVersion=1,
                            target=spec['target'], goVersion=lock['upstream_go_tag'],
                            toolchainRelease=lock['go_toolchain_release'], toolchainSha256=lock['go_toolchain_sha256'])
            expected = {name: (root / source).read_bytes() for name, source in {
                'core-profile.json': PROFILE, 'upstream.lock': LOCK, 'AUTHORS': 'AUTHORS',
                'LICENSE': 'LICENSE', 'THIRD_PARTY_NOTICES.md': 'THIRD_PARTY_NOTICES.md'}.items()}
        finally:
            core.PROJECT, core.LOCK, core.MANIFEST = ROOT, ROOT / LOCK, ROOT / PROFILE
            git('worktree', 'remove', '--force', str(root))
    expected['core-manifest.json'] = (json.dumps(manifest, indent=2)+'\n').encode()
    allowed = expected.keys() | {'libvpncore.so', 'libvpncore.h', 'core-build-id.txt', 'SHA256SUMS.json',
                                 'third_party_licenses/index.json'}
    if version not in ('v0.1.0', 'v0.1.1'):
        allowed.add(CATALOG)
    files = {}
    budget = 512 << 20
    with tarfile.open(path, 'r:gz') as archive:
        for item in archive:
            name = item.name
            require(item.isfile() and not item.issparse() and name not in files and 0 < item.size <= budget and
                    (name in allowed or re.fullmatch(r'third_party_licenses/[\w-][\w.-]*/(?:LICENSE|COPYING|NOTICE|AUTHORS|PATENTS)[\w.-]*', name, re.I)),
                    'unsafe or unexpected archive member')
            budget -= item.size
            files[name] = archive.extractfile(item).read()
    require(all(files.get(k) == v for k, v in expected.items()), 'archive source or manifest mismatch')
    check_notices(files, profile, check_files(files, identity, profile, abi))
    if CATALOG in allowed:
        check_catalog(files[CATALOG], profile, lock['core_profile_sha256'])
    return expected['core-manifest.json']


def expected_release(folder, version, commit, abis):
    expected = {}
    sums = []
    for abi in abis:
        spec = core.TARGETS[abi]
        path = folder / spec['asset']
        expected[spec['manifest']] = verify(path, version, commit, abi)
        sums.append(f'{digest(path.read_bytes())}  {path.name}\n')
    expected[SUMS] = ''.join(sums).encode()
    return expected


def release(version):
    pages = parse(api('releases?per_page=100', '--paginate', '--slurp'))
    matches = [r for page in pages for r in page if r['tag_name'] == version]
    require(len(matches) <= 1, 'ambiguous releases')
    return matches[0] if matches else None


def inventory(record):
    result = {}
    for asset in record['assets'] if record else []:
        name = asset['name']
        require(name in ASSETS and name not in result, 'unexpected release assets')
        if asset['state'] == 'starter' and asset['size'] == 0:
            api(f"releases/assets/{int(asset['id'])}", '-X', 'DELETE')
            continue
        require(asset['state'] == 'uploaded', 'unfinished upload')
        result[name] = api(f"releases/assets/{int(asset['id'])}", '-H', 'Accept: application/octet-stream')
        require(asset['digest'] == 'sha256:' + digest(result[name]), 'GitHub asset digest mismatch')
    return result


def release_text(version, commit, body=''):
    lock = unique(line.split('=', 1) for line in git('show', commit + ':' + LOCK).splitlines())
    ts, wg = lock['tailscale_module'], lock['wireguard_version']
    go, port = lock['go_version'], lock['go_toolchain_release']
    core.toolchain_version(port, go)
    require(lock['upstream_go_tag'] == 'go'+go and re.fullmatch(VERSION, ts) and
            re.fullmatch(r'v0\.0\.0-[0-9]{14}-[0-9a-f]{12}', wg), 'bad release versions')
    title = version
    summary = (f'- Tailscale (`tailscale.com`): `{ts}`\n'
               f'- WireGuard (`github.com/tailscale/wireguard-go`): `{wg}`\n'
               f'- Go: `{go}` (`go-ohos-port`: `{port}`)\n'
               '- Targets: `openharmony/arm64` (`arm64-v8a`), `openharmony/amd64` (`x86_64`)')
    if body.replace('\r\n', '\n').startswith(summary):
        return title, body
    return title, summary + ('\n\n' + body if body else '')


def backfill():
    # 仅改公开版本标题，保留已有正文、资产和最新版本选择。
    for record in parse(api('releases?per_page=100')):
        version = record['tag_name']
        if not record['draft'] and re.fullmatch(VERSION, version) and record['name'] != version:
            result = parse(api(f"releases/{int(record['id'])}", '-X', 'PATCH', '-f', 'name='+version))
            require(result['name'] == version and result['body'] == record['body'], 'release metadata mismatch')


def reconcile(version, commit, incoming=None):
    record = release(version)
    existing = inventory(record)
    dual = incoming is not None or supports_dual(commit)
    abis = TARGET_IDS if dual else TARGET_IDS[:1]
    archive_names = tuple(core.TARGETS[abi]['asset'] for abi in abis)
    manifest_names = tuple(core.TARGETS[abi]['manifest'] for abi in abis)
    expected_names = (*archive_names, *manifest_names, SUMS)
    if incoming is None and not all(name in existing for name in archive_names):
        return False
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name in archive_names:
            path = folder / name
            path.write_bytes(existing[name] if name in existing else (incoming / name).read_bytes())
        for name, data in expected_release(folder, version, commit, abis).items():
            (folder / name).write_bytes(data)
        require(all((folder / k).read_bytes() == v for k, v in existing.items()), 'conflicting published assets')
        if not record:
            title, body = release_text(version, commit)
            record = parse(api('releases', '-f', 'tag_name='+version, '-f', 'target_commitish='+commit,
                               '-f', 'name='+title, '-f', 'body='+body, '-F', 'draft=true', '-F', 'generate_release_notes=true'))
        rid = int(record['id'])
        for name in expected_names:  # Archives first: sidecars are recoverable from their exact bytes.
            if name not in existing:
                subprocess.run(['gh', 'release', 'upload', version, str(folder / name)], check=True)
        if len(existing) != len(expected_names):
            actual = inventory(parse(api(f'releases/{rid}')))
            require(actual == {k: (folder / k).read_bytes() for k in expected_names}, 'upload verification failed')
        if record['draft'] or record['prerelease']:
            published = parse(api(f'releases/{rid}', '-X', 'PATCH', '-F', 'draft=false', '-F', 'prerelease=false'))
            require(not published['draft'] and not published['prerelease'], 'release still incomplete')
    return True


def main():
    if sys.argv[1] == 'backfill':
        return backfill()
    if sys.argv[1] == 'notes':
        title, body = release_text(os.environ['VERSION'], os.environ['GITHUB_SHA'])
        Path('release-notes.md').write_text(body+'\n')
        print(title)
        return
    base, version, tag = current()
    if sys.argv[1] == 'check':
        if not reconcile(version, tag):
            with open(os.environ['GITHUB_OUTPUT'], 'a') as out:
                print('rebuild='+tag, file=out)
        return
    incoming = Path(os.environ['RUNNER_TEMP']) / 'incoming'
    rebuild = os.environ.get('REBUILD')
    names = {p.name for p in incoming.iterdir()}
    if rebuild:
        abis = TARGET_IDS if ARCHIVES[1] in names else TARGET_IDS[:1]
        expected_names = set(core.TARGETS[abi]['asset'] for abi in abis) | \
            set(core.TARGETS[abi]['manifest'] for abi in abis) | {SUMS}
        require(names == expected_names and all(
            p.is_file() and not p.is_symlink() for p in incoming.iterdir()), 'invalid artifact inventory')
    else:
        require(names == {*ASSETS, 'candidate.bundle'} and all(
            p.is_file() and not p.is_symlink() for p in incoming.iterdir()), 'invalid artifact inventory')
        abis = TARGET_IDS
    if rebuild:
        require(rebuild == tag, 'recovery tag changed')
    else:
        require(reconcile(version, tag), 'previous release incomplete')
        version, tag = candidate(incoming / 'candidate.bundle', base, version)
        require(not release(version), 'next release already exists')
    expected = expected_release(incoming, version, tag, abis)
    require({p.name for p in incoming.iterdir() if p.suffix != '.bundle'} >= set(expected), 'missing sidecar')
    for name, data in expected.items():
        require((incoming / name).read_bytes() == data, 'invalid sidecar')
    current()
    if not rebuild:
        subprocess.run(['gh', 'auth', 'setup-git'], check=True)
        # 候选已验证为主线的唯一直接子提交；只允许快进和新增标签。
        git('push', '--atomic', 'origin', tag+':refs/heads/main', tag+':refs/tags/'+version)
    reconcile(version, tag, incoming)


if __name__ == '__main__':
    main()
