#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""从固定官方归档构建独立 OHOS Go，不修改既有工具链或全局环境。"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request

from core_profile import load_profile, sha256, toolchain_identity, toolchain_proof, verify_component


def stage_source(work, name, asset):
    """先校验下载字节，再安全解包到新的受控子目录。"""
    archive = work / (name + ".tar.gz")
    if not archive.exists():
        pending = archive.with_suffix(".partial")
        with urllib.request.urlopen(asset["url"], timeout=60) as response, pending.open("wb") as output:
            shutil.copyfileobj(response, output)
        if sha256(pending.read_bytes()) != asset["sha256"]:
            raise ValueError("download digest mismatch: " + name)
        pending.rename(archive)
    if sha256(archive.read_bytes()) != asset["sha256"]:
        raise ValueError("archive digest mismatch: " + name)
    destination = work / name
    if destination.exists():
        return destination
    pending_root = work / (name + "-extract")
    if pending_root.exists():
        raise ValueError("incomplete extraction exists; inspect before resuming")
    pending_root.mkdir()
    with tarfile.open(archive) as source:
        source.extractall(pending_root, filter="data")
    members = list(pending_root.iterdir())
    if len(members) != 1 or not members[0].is_dir():
        raise ValueError("unexpected archive root")
    members[0].rename(destination)
    pending_root.rmdir()
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-root", type=Path, required=True)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    work = args.work_root.expanduser().resolve()
    if not args.work_root.is_absolute() or len(work.parts) < 4:
        raise ValueError("an explicit isolated work directory is required")
    identity = toolchain_identity()
    marker = work / ".homoxnet-isolated-toolchain"
    if work.exists() and any(work.iterdir()) and not marker.is_file():
        raise ValueError("refusing an existing non-isolated directory")
    work.mkdir(parents=True, exist_ok=True)
    if marker.exists() and marker.read_text().strip() != identity:
        raise ValueError("profile changed; choose a new isolated directory")
    marker.write_text(identity + "\n")
    target = work / "target"
    if args.verify_only:
        toolchain_proof(target)
        print("OHOS_GO_TOOLCHAIN verified")
        return
    profile = load_profile()
    bootstrap = stage_source(work, "bootstrap", profile["sources"]["bootstrap"])
    target = stage_source(work, "target", profile["sources"]["pristine127"])
    verify_component("go", target, apply=True)
    if (target / ".homoxnet-toolchain-proof.json").exists():
        toolchain_proof(target)
        print("OHOS_GO_TOOLCHAIN reused_verified=true")
        return
    # bootstrap、后续产品和测试各用独立 cache；同版本平台枚举不能混用旧对象。
    cache = work / ("selfhost-cache-" + identity[:16])
    if cache.exists():
        raise ValueError("unfinished selfhost cache exists; inspect before restarting")
    env = dict(os.environ, GOROOT=str(target), GOROOT_BOOTSTRAP=str(bootstrap), GOTOOLCHAIN="local",
               GOENV="off", GOOS="linux", GOARCH="amd64", CGO_ENABLED="1", GOCACHE=str(cache))
    env.pop("GOCACHEPROG", None)
    env.pop("GOFLAGS", None)
    with (work / "selfhost.log").open("w") as log:
        result = subprocess.run(["bash", "make.bash"], cwd=target / "src", env=env,
                                stdout=log, stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError("selfhost failed; inspect selfhost.log")
    proof = toolchain_proof(target, record=True)
    print(json.dumps({"result": "PASS", "go": profile["go_version"],
                      "go_profile_sha256": proof["go_profile_sha256"]}))


if __name__ == "__main__":
    main()
