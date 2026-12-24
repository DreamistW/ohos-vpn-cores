#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""严格应用或验证锁定的平台补丁，拒绝未知源码和陈旧 host 工具。"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile

PROJECT = Path(__file__).resolve().parents[1]
MANIFEST = PROJECT / "patches/core-go1274.json"
TOOLS = ("bin/go", "bin/gofmt", "pkg/tool/linux_amd64/compile",
         "pkg/tool/linux_amd64/link", "pkg/tool/linux_amd64/asm")
TARGETS = {
    'arm64-v8a': {
        'target': 'openharmony/arm64',
        'goarch': 'arm64',
        'triple': 'aarch64-linux-ohos',
        'elf_machine': 183,
        'elf_label': 'AArch64',
        'asset': 'ohos-vpn-cores-arm64-v8a.tar.gz',
        'manifest': 'core-manifest.json',
    },
    'x86_64': {
        'target': 'openharmony/amd64',
        'goarch': 'amd64',
        'triple': 'x86_64-linux-ohos',
        'elf_machine': 62,
        'elf_label': 'X86-64',
        'asset': 'ohos-vpn-cores-x86_64.tar.gz',
        'manifest': 'core-manifest-x86_64.json',
    },
}


def sha256(data):
    """统一计算原始字节摘要，不隐式改写上游行尾。"""
    return hashlib.sha256(data).hexdigest()


LOCK = PROJECT / 'libtailscale/upstream.lock'


def read_lock():
    return dict(line.split('=', 1) for line in LOCK.read_text().splitlines() if '=' in line)


def load_profile():
    """固定 profile 由仓库清单决定，不能根据本机版本自动降级。"""
    data = MANIFEST.read_bytes()
    profile = json.loads(data)
    lock = read_lock()
    if (profile.get('schema') != 1 or not profile.get('profile') or
            profile['profile'] != lock['ohos_go_profile'] or sha256(data) != lock['core_profile_sha256'] or
            profile['go_version'] != 'go' + lock['go_version'] or profile['go_version'] != lock['upstream_go_tag']):
        raise ValueError("unsupported core profile")
    for key in ('libtailscale_commit', 'libtailscale_source_sha256', 'tailscale_module',
                'wireguard_module', 'wireguard_version', 'wireguard_sum'):
        if profile[key] != lock[key]:
            raise ValueError('profile/lock mismatch: ' + key)
    for name in ('go.mod', 'go.sum'):
        if profile['components']['dependencies']['files'][name]['after'] != lock[name.replace('.', '_') + '_sha256']:
            raise ValueError('profile/lock mismatch: ' + name)
    if (profile['wireguard_module'] != 'github.com/tailscale/wireguard-go' or
            not re.fullmatch(r'h1:[A-Za-z0-9+/]{43}=', profile['wireguard_sum'])):
        raise ValueError('invalid WireGuard module or checksum')
    for name, version in protocol_modules(profile).items():
        if (not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?', version) or
                profile['modules'].get(name) != version):
            raise ValueError('invalid protocol version: ' + name)
    return profile


def protocol_modules(profile):
    return {'tailscale.com': profile['tailscale_module'], profile['wireguard_module']: profile['wireguard_version']}


def toolchain_version(tag, go):
    """Order ports by upstream Go first; the original release predates numbered revisions."""
    if (tag, go) == ('v0.2.0', '1.27.5'):
        return (1, 27, 5, 0)
    match = re.fullmatch(r'go(1\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))-ohos\.([1-9][0-9]*)', tag)
    if not match or match[1] != go:
        raise ValueError('invalid toolchain release or Go version mismatch')
    return (*map(int, go.split('.')), int(match[2]))


def toolchain_identity():
    """Go 身份只依赖 Go 源和平台补丁，不随协议清单改变。"""
    profile = load_profile()
    lock = read_lock()
    toolchain_version(lock['go_toolchain_release'], lock['go_version'])
    if (lock['go_toolchain_repository'] != 'https://github.com/DreamistW/go-ohos-port' or
            not re.fullmatch('[a-f0-9]{40}', lock['upstream_go_commit']) or
            not re.fullmatch('[a-f0-9]{64}', lock['go_toolchain_sha256']) or
            lock['go_toolchain_sha256'] == '0' * 64 or lock['go_toolchain_asset'] != 'go-ohos-linux-amd64.tar.gz'):
        raise ValueError('go-ohos-port release archive SHA-256 is not locked')
    inputs = {"go_version": profile["go_version"], "go_commit": lock["upstream_go_commit"],
              "toolchain_repository": lock["go_toolchain_repository"],
              "toolchain_release": lock["go_toolchain_release"],
              "toolchain_asset": lock["go_toolchain_asset"],
              "toolchain_sha256": lock["go_toolchain_sha256"]}
    return sha256(json.dumps(inputs, sort_keys=True).encode())


def compute_build_id(root):
    """平台/依赖清单及全部 Go 产品输入形成跨核心一致指纹。"""
    if not (root / "libtailscale").is_dir():
        root = PROJECT
    inputs = {"go/go.mod", "libtailscale/upstream.lock"}
    for directory in ("go", "libtailscale", "libwireguard", "libtailnetmux"):
        inputs.update(path.relative_to(root).as_posix() for path in (root / directory).glob("*.go")
                      if not path.name.endswith("_test.go"))
    if (root / "go/go.sum").exists():
        inputs.add("go/go.sum")
    for folder in ("scripts", "patches"):
        inputs.update(path.relative_to(root).as_posix() for path in (root / folder).glob("*")
                      if path.is_file() and path.suffix in (".py", ".sh", ".json", ".patch"))
    digest = hashlib.sha256(MANIFEST.read_bytes())
    for name in sorted(inputs):
        digest.update(name.encode() + b"\0" + target_path(root, name).read_bytes() + b"\0")
    return digest.hexdigest()


def target_path(root, name):
    """清单路径必须处于受控源码树内，且不能经符号链接逃逸。"""
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("unsafe manifest path")
    result = root / relative
    if not result.resolve().is_relative_to(root.resolve()):
        raise ValueError("manifest path escapes source root")
    if result.is_symlink():
        raise ValueError("patched source must not be a symlink")
    return result


def verify_component(component, root, apply=False):
    """先检查全部文件再修改；只接受完整 pristine 或完整 patched 状态。"""
    profile = load_profile()
    spec = profile["components"][component]
    patch = PROJECT / "patches" / spec["patch"]
    payload = patch.read_bytes()
    if sha256(payload) != spec["patch_sha256"]:
        raise ValueError("platform patch digest mismatch")
    patch_paths = set()
    for raw in payload.decode().splitlines():
        if raw.startswith(("--- a/", "+++ b/")):
            patch_paths.add(raw[6:])
    if patch_paths != set(spec["files"]):
        raise ValueError("patch paths differ from manifest")
    before_ok = after_ok = True
    snapshots = {}
    for name, expected in spec["files"].items():
        path = target_path(root, name)
        content = path.read_bytes() if path.exists() else None
        actual = sha256(content) if content is not None else None
        snapshots[name] = (content, stat.S_IMODE(path.stat().st_mode) if path.exists() else None)
        before_ok = before_ok and actual == expected["before"]
        after_ok = after_ok and actual == expected["after"]
    if after_ok:
        return "patched"
    if not apply or not before_ok:
        raise ValueError("unknown or mixed platform source state: " + component)
    for name in spec["files"]:
        path = target_path(root, name)
        if path.with_name(path.name + ".orig").exists() or path.with_name(path.name + ".rej").exists():
            raise ValueError("existing patch recovery file")
    command = ["patch", "--batch", "--fuzz=0", "--no-backup-if-mismatch", "-p1", "-d", str(root)]
    check = subprocess.run(command + ["--dry-run"], input=payload, capture_output=True)
    if check.returncode:
        raise ValueError("platform patch dry run failed: " + check.stdout.decode(errors="replace"))
    try:
        for name in spec["files"]:
            path = target_path(root, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.parent.chmod(path.parent.stat().st_mode | stat.S_IWUSR)
            if path.exists():
                path.chmod(path.stat().st_mode | stat.S_IWUSR)
        result = subprocess.run(command, input=payload, capture_output=True)
        if result.returncode:
            raise ValueError("platform patch application failed")
        verify_component(component, root)
    except BaseException:
        # 精确恢复本轮目标，不删除目录或触碰清单以外的源码。
        for name, (content, mode) in snapshots.items():
            path = target_path(root, name)
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)
                path.chmod(mode)
            path.with_name(path.name + ".orig").unlink(missing_ok=True)
            path.with_name(path.name + ".rej").unlink(missing_ok=True)
        raise
    return "applied"


def verify_archive(archive):
    toolchain_identity()
    with archive.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != read_lock()['go_toolchain_sha256']:
            raise ValueError('go-ohos-port release archive digest mismatch')


def verify_tree(root, archive):
    """Compare the entire installation to trusted bytes before executing anything."""
    verify_archive(archive)
    files = set()
    with tarfile.open(archive, 'r|gz') as source:
        for member in source:
            name = Path(member.name).relative_to('go')
            if '..' in name.parts or not (member.isdir() or member.isfile()):
                raise ValueError('unexpected toolchain archive member')
            path = root / name
            if path.is_symlink() or (member.isdir() and not path.is_dir()) or (member.isfile() and not path.is_file()):
                raise ValueError('invalid toolchain path: ' + str(name))
            if member.isfile():
                with path.open('rb') as local, source.extractfile(member) as expected:
                    if local.read() != expected.read():
                        raise ValueError('toolchain archive mismatch: ' + str(name))
                files.add(name)
    for path in root.rglob('*'):
        if path.is_symlink() or (not path.is_dir() and path.relative_to(root) not in files):
            raise ValueError('unexpected toolchain file: ' + str(path))


def toolchain_proof(root):
    """源码、profile 与真正运行的 host 编译工具必须共同匹配。"""
    work = root.parent
    if root.name != 'target' or (work / '.homoxnet-isolated-toolchain').read_text().strip() != toolchain_identity():
        raise ValueError('wrong isolated toolchain identity')
    verify_tree(root, work / read_lock()['go_toolchain_asset'])
    actual = {"go_profile_sha256": toolchain_identity(), "tools": {}}
    for name in TOOLS:
        actual["tools"][name] = sha256(target_path(root, name).read_bytes())
    env = dict(os.environ, GOROOT=str(root), GOTOOLCHAIN="local", GOENV="off", GOFLAGS='', GOWORK='off')
    version = subprocess.check_output([str(root / "bin/go"), "env", "GOVERSION"], text=True, env=env).strip()
    if version != load_profile()["go_version"]:
        raise ValueError("unexpected actual Go version")
    targets = subprocess.check_output([str(root / "bin/go"), "tool", "dist", "list"],
                                      text=True, env=env).splitlines()
    required = {spec['target'] for spec in TARGETS.values()}
    if not required <= set(targets):
        raise ValueError("toolchain does not support " + ", ".join(sorted(required)))
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("apply", "verify", "verify-toolchain", "build-id", "protocols"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--component", choices=("tailscale", "wireguard", "dependencies"))
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if args.action == 'protocols':
        profile = load_profile()
        print(profile['tailscale_module'], profile['wireguard_module'], profile['wireguard_version'], profile['wireguard_sum'])
    elif args.action == "build-id":
        print(compute_build_id(root))
    elif args.action in ("apply", "verify"):
        if args.component is None:
            parser.error("--component is required")
        state = verify_component(args.component, root, args.action == "apply")
        print(json.dumps({"component": args.component, "state": state}))
    else:
        proof = toolchain_proof(root)
        print(json.dumps({"go_profile_sha256": proof["go_profile_sha256"], "host_tools": "verified"}))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print("CORE_PROFILE_ERROR: " + str(error), file=sys.stderr)
        raise SystemExit(1)
