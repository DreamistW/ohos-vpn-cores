#!/usr/bin/env python3
"""Update the compatible profile and lock from a go-ohos-port release."""
import argparse
import json
import os
import re
import urllib.request

from core_profile import LOCK, MANIFEST, PROJECT, read_lock, sha256, toolchain_version

REPO = 'DreamistW/go-ohos-port'
ASSET = 'go-ohos-linux-amd64.tar.gz'


def semver(tag):
    if not re.fullmatch(r'v\d+\.\d+\.\d+', tag):
        raise ValueError('invalid release tag')
    return tuple(map(int, tag[1:].split('.')))


def bump_version(version):
    prerelease = re.fullmatch(r'(v\d+\.\d+\.\d+)-(pre|rc)\.(\d+)', version)
    if prerelease:
        return f'{prerelease[1]}-{prerelease[2]}.{int(prerelease[3]) + 1}'
    major, minor, patch = semver(version)
    return f'v{major}.{minor}.{patch + 1}'


def update(manifest, tag, archive_digest, bump):
    lock = read_lock()
    go = manifest['goVersion'].removeprefix('go')
    if manifest.get('schema') == 1:
        supported = manifest.get('target') == 'openharmony/arm64'
    elif manifest.get('schema') == 2:
        supported = manifest.get('targets') == ['openharmony/arm64', 'openharmony/amd64']
    else:
        supported = False
    if (not supported or manifest.get('version') != tag or
            manifest.get('asset') != ASSET or
            not re.fullmatch(r'1\.\d+\.\d+', go) or not re.fullmatch('[a-f0-9]{64}', archive_digest) or
            archive_digest == '0' * 64 or manifest.get('sha256') != archive_digest or
            not all(re.fullmatch('[a-f0-9]{40}', manifest.get(k, '')) for k in ('goCommit', 'sourceCommit'))):
        raise ValueError('invalid release manifest or asset digest')
    current = toolchain_version(lock['go_toolchain_release'], lock['go_version'])
    target = toolchain_version(tag, go)
    if manifest['goVersion'] != 'go' + go or lock['upstream_go_tag'] != 'go' + lock['go_version']:
        raise ValueError('invalid Go tag')
    if target < current:
        raise ValueError('refusing toolchain downgrade')
    if go == lock['go_version'] and manifest['goCommit'] != lock['upstream_go_commit']:
        raise ValueError('upstream Go tag changed commit')
    if target == current:
        if (lock['go_version'] != go or lock['upstream_go_commit'] != manifest['goCommit'] or
                lock['go_toolchain_sha256'] not in ('', archive_digest)):
            raise ValueError('same release changed identity')
        if lock['go_toolchain_sha256']:
            return
    profile = json.loads(MANIFEST.read_bytes())
    port = 'ohos' + str(target[-1]) if target[-1] else 'v020'
    name = 'go%s-port-%s-ts%s' % (go.replace('.', ''), port, profile['tailscale_module'][1:].replace('.', ''))
    profile.update(go_version='go' + go, profile=name)
    data = (json.dumps(profile, indent=2, sort_keys=True) + '\n').encode()
    lock.update(upstream_go_tag='go' + go, upstream_go_commit=manifest['goCommit'], go_version=go,
                go_toolchain_release=tag, go_toolchain_asset=ASSET, go_toolchain_sha256=archive_digest,
                ohos_go_profile=name, core_profile_sha256=sha256(data))
    MANIFEST.write_bytes(data)
    LOCK.write_bytes(''.join(f'{k}={v}\n' for k, v in lock.items()).encode())
    module = PROJECT / 'go/go.mod'
    module.write_bytes(re.sub(r'(?m)^go [\d.]+$', 'go ' + go, module.read_text()).encode())
    if bump:
        version = PROJECT / 'VERSION'
        version.write_bytes((bump_version(version.read_text().strip()) + '\n').encode())


def api_request(url, accept='application/vnd.github+json'):
    request = urllib.request.Request(url, headers={
        'Accept': accept, 'User-Agent': 'vpn-cores-update-toolchain'})
    if url.startswith('https://api.github.com/') and os.environ.get('GH_TOKEN'):
        request.add_unredirected_header('Authorization', 'Bearer ' + os.environ['GH_TOKEN'])
    return request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tag')
    parser.add_argument('--bump', action='store_true')
    args = parser.parse_args()
    endpoint = 'tags/' + args.tag if args.tag else 'latest'
    request = api_request(f'https://api.github.com/repos/{REPO}/releases/{endpoint}')
    with urllib.request.urlopen(request, timeout=60) as response:
        release = json.load(response)
    tag = release['tag_name']
    if release['draft'] or release['prerelease'] or (args.tag and tag != args.tag):
        raise ValueError('unexpected release')
    assets = {a['name']: a for a in release['assets']}
    asset = assets['toolchain-manifest.json']
    request = api_request(asset['url'], 'application/octet-stream')
    with urllib.request.urlopen(request, timeout=60) as response:
        raw = response.read()
    if 'sha256:' + sha256(raw) != asset['digest']:
        raise ValueError('release manifest digest mismatch')
    manifest = json.loads(raw)
    update(manifest, tag, assets[ASSET]['digest'].removeprefix('sha256:'), args.bump)


if __name__ == '__main__':
    main()
