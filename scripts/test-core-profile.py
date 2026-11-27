#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""在实际上游文件上验证补丁幂等、未知/混合状态拒绝与失败回滚。"""
import argparse
from pathlib import Path
import shutil
import tempfile

import core_profile


def fixture(root, upstream, spec):
    """只复制本轮 patch 涉及的真实文件，避免触碰原始源码。"""
    for name, expected in spec["files"].items():
        if expected["before"] is None:
            continue
        source = upstream / name
        if core_profile.sha256(source.read_bytes()) != expected["before"]:
            raise AssertionError("unexpected pristine fixture: " + name)
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)


def snapshot(root, spec):
    """记录全部目标字节，包含本来不存在的文件。"""
    return {name: (root / name).read_bytes() if (root / name).exists() else None for name in spec["files"]}


def must_reject(action):
    """拒绝必须来自源码状态校验，不能把其他异常当作通过。"""
    try:
        action()
    except ValueError as error:
        if "unknown or mixed" not in str(error):
            raise
    else:
        raise AssertionError("unknown source unexpectedly accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pristine_go", type=Path)
    args = parser.parse_args()
    spec = core_profile.load_profile()["components"]["go"]
    with tempfile.TemporaryDirectory(prefix="homoxnet-profile-") as directory:
        root = Path(directory)
        fixture(root, args.pristine_go, spec)
        original = snapshot(root, spec)
        assert core_profile.verify_component("go", root, apply=True) == "applied"
        patched = snapshot(root, spec)
        assert core_profile.verify_component("go", root, apply=True) == "patched"
        assert snapshot(root, spec) == patched
        name = next(name for name, values in spec["files"].items() if values["before"] and values["after"])
        path = root / name
        path.write_bytes(patched[name] + b"\n// unknown source\n")
        unknown = snapshot(root, spec)
        must_reject(lambda: core_profile.verify_component("go", root, apply=True))
        assert snapshot(root, spec) == unknown
        path.write_bytes(original[name])
        mixed = snapshot(root, spec)
        must_reject(lambda: core_profile.verify_component("go", root, apply=True))
        assert snapshot(root, spec) == mixed
    with tempfile.TemporaryDirectory(prefix="homoxnet-rollback-") as directory:
        root = Path(directory)
        fixture(root, args.pristine_go, spec)
        original = snapshot(root, spec)
        run = core_profile.subprocess.run

        def simulate_partial_failure(command, **kwargs):
            """实际执行 patch 后模拟末尾写入损坏，必须完整回滚。"""
            result = run(command, **kwargs)
            if "--dry-run" not in command and result.returncode == 0:
                path = root / name
                path.write_bytes(path.read_bytes() + b"\n// simulated partial write\n")
            return result

        core_profile.subprocess.run = simulate_partial_failure
        try:
            must_reject(lambda: core_profile.verify_component("go", root, apply=True))
        finally:
            core_profile.subprocess.run = run
        assert snapshot(root, spec) == original
        assert not list(root.rglob("*.rej")) and not list(root.rglob("*.orig"))
    print("CORE_PROFILE_TESTS PASS apply=idempotent unknown=rejected mixed=rejected rollback=exact")


if __name__ == "__main__":
    main()
