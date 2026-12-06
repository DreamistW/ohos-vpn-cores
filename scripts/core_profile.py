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

PROJECT = Path(__file__).resolve().parents[1]
MANIFEST = PROJECT / "patches/core-go1274.json"
TOOLS = ("bin/go", "bin/gofmt", "pkg/tool/linux_amd64/compile",
         "pkg/tool/linux_amd64/link", "pkg/tool/linux_amd64/asm")


def sha256(data):
    """统一计算原始字节摘要，不隐式改写上游行尾。"""
    return hashlib.sha256(data).hexdigest()


def load_profile():
    """固定 profile 由仓库清单决定，不能根据本机版本自动降级。"""
    profile = json.loads(MANIFEST.read_bytes())
    if profile.get("schema") != 1 or profile.get("profile") != "go1274-ts1064":
        raise ValueError("unsupported core profile")
    return profile


def toolchain_identity():
    """Go 身份只依赖 Go 源和平台补丁，不随协议清单改变。"""
    profile = load_profile()
    inputs = {"go_version": profile["go_version"], "go_commit": profile["go_commit"],
              "sources": {key: profile["sources"][key] for key in ("pristine127", "bootstrap")},
              "platform": profile["components"]["go"]}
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


def toolchain_proof(root, record=False):
    """源码、profile 与真正运行的 host 编译工具必须共同匹配。"""
    verify_component("go", root)
    proof_path = root / ".homoxnet-toolchain-proof.json"
    actual = {"go_profile_sha256": toolchain_identity(), "tools": {}}
    for name in TOOLS:
        actual["tools"][name] = sha256(target_path(root, name).read_bytes())
    env = dict(os.environ, GOROOT=str(root), GOTOOLCHAIN="local", GOENV="off")
    version = subprocess.check_output([str(root / "bin/go"), "env", "GOVERSION"], text=True, env=env).strip()
    if version != load_profile()["go_version"]:
        raise ValueError("unexpected actual Go version")
    if record:
        proof_path.write_text(json.dumps(actual, sort_keys=True, indent=2) + "\n")
    elif not proof_path.is_file() or json.loads(proof_path.read_bytes()) != actual:
        raise ValueError("missing or stale host toolchain proof; rebuild the isolated toolchain")
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("apply", "verify", "verify-toolchain", "record-toolchain", "build-id"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--component", choices=("go", "tailscale", "wireguard", "dependencies"))
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if args.action == "build-id":
        print(compute_build_id(root))
    elif args.action in ("apply", "verify"):
        if args.component is None:
            parser.error("--component is required")
        state = verify_component(args.component, root, args.action == "apply")
        print(json.dumps({"component": args.component, "state": state}))
    else:
        proof = toolchain_proof(root, args.action == "record-toolchain")
        print(json.dumps({"go_profile_sha256": proof["go_profile_sha256"], "host_tools": "verified"}))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print("CORE_PROFILE_ERROR: " + str(error), file=sys.stderr)
        raise SystemExit(1)
