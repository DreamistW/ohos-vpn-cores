#!/usr/bin/env python3
"""Package only validated outputs and their exact source metadata."""
import json
import re
import subprocess
import tarfile

from core_profile import PROJECT, LOCK, MANIFEST, TARGETS, compute_build_id, load_profile, read_lock, sha256, toolchain_identity
from release_checks import CATALOG, check_catalog, check_files, check_notices, require

VERSION_PATTERN = re.compile(r'^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:pre|rc)\.[1-9][0-9]*)?$')


def package_target(abi, spec, profile, lock, build_id, version):
    dist = PROJECT / 'dist' / abi
    names = ['libvpncore.so', 'libvpncore.h', 'core-build-id.txt', 'SHA256SUMS.json']
    files = {name: (dist / name).read_bytes() for name in names}
    modules = check_files(files, build_id, profile, abi)
    notices = dist / 'third_party_licenses'
    require(not notices.is_symlink() and notices.is_dir(), 'invalid license root')
    for path in notices.rglob('*'):
        require(not path.is_symlink(), 'unsafe license link')
        if path.is_dir():
            continue
        name = path.relative_to(dist).as_posix()
        require(path.is_file() and (name == 'third_party_licenses/index.json' or re.fullmatch(
            r'third_party_licenses/[\w-][\w.-]*/(?:LICENSE|COPYING|NOTICE|AUTHORS|PATENTS)[\w.-]*', name, re.I)),
            'invalid license path: ' + name)
        files[name] = path.read_bytes()
        require(files[name], 'empty notice: ' + name)
    check_notices(files, profile, modules)
    files[CATALOG] = (dist / CATALOG).read_bytes()
    check_catalog(files[CATALOG], profile, lock['core_profile_sha256'])
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=PROJECT, text=True).strip()
    manifest = dict(schema=1, version=version, sourceCommit=commit, buildId=build_id, abiVersion=1,
                    target=spec['target'], goVersion=lock['upstream_go_tag'],
                    toolchainRelease=lock['go_toolchain_release'], toolchainSha256=lock['go_toolchain_sha256'])
    (dist / 'core-manifest.json').write_bytes((json.dumps(manifest, indent=2) + '\n').encode())
    archive = PROJECT / 'dist' / spec['asset']
    with tarfile.open(archive, 'w:gz') as package:
        for name in (*sorted(files), 'core-manifest.json'):
            require(not (dist / name).is_symlink(), 'unsafe release link')
            package.add(dist / name, arcname=name)
        package.add(MANIFEST, arcname='core-profile.json')
        for path in (LOCK, PROJECT / 'LICENSE', PROJECT / 'THIRD_PARTY_NOTICES.md', PROJECT / 'AUTHORS'):
            package.add(path, arcname=path.name)
    return (json.dumps(manifest, indent=2) + '\n').encode()


def main():
    toolchain_identity()
    lock = read_lock()
    dist_root = PROJECT / 'dist'
    build_id = compute_build_id(PROJECT)
    version = (PROJECT / 'VERSION').read_text().strip()
    if not VERSION_PATTERN.fullmatch(version):
        raise ValueError('invalid version')
    profile = load_profile()
    sums = []
    for abi, spec in TARGETS.items():
        manifest = package_target(abi, spec, profile, lock, build_id, version)
        (dist_root / spec['manifest']).write_bytes(manifest)
        sums.append(f'{sha256((dist_root / spec["asset"]).read_bytes())}  {spec["asset"]}\n')
    (dist_root / 'SHA256SUMS.txt').write_text(''.join(sums))


if __name__ == '__main__':
    main()
