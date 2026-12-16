#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""安装或只读校验锁定的 go-ohos-port Release。"""
import argparse
from pathlib import Path
import shutil
import tempfile
import tarfile
import urllib.request

import sys
sys.dont_write_bytecode = True
from core_profile import load_profile, read_lock, verify_archive, toolchain_identity, toolchain_proof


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
    target = work / 'target'
    if args.verify_only or target.exists() or target.is_symlink():
        if target.is_symlink() or not target.is_dir():
            raise ValueError('missing or unsafe target')
        toolchain_proof(target)
        print('OHOS_GO_TOOLCHAIN reused_verified=true source=go-ohos-port')
        return
    work.mkdir(parents=True, exist_ok=True)
    if marker.exists() and marker.read_text().strip() != identity:
        raise ValueError("profile changed; choose a new isolated directory")
    if not marker.exists():
        marker.write_text(identity + "\n")
    profile = load_profile()
    lock = read_lock()
    archive = work / lock["go_toolchain_asset"]
    repository = lock["go_toolchain_repository"].removesuffix(".git")
    url = (repository + "/releases/download/" + lock["go_toolchain_release"] +
           "/" + lock["go_toolchain_asset"])
    if not archive.is_file():
        pending = archive.with_suffix(".partial")
        with urllib.request.urlopen(url, timeout=120) as response, pending.open("wb") as output:
            shutil.copyfileobj(response, output)
        verify_archive(pending)
        pending.rename(archive)
    verify_archive(archive)
    if not target.exists():
        with tempfile.TemporaryDirectory(prefix="ohos-go-extract-", dir=work) as temporary:
            with tarfile.open(archive, "r:gz") as source:
                source.extractall(temporary, filter="data")
            extracted = Path(temporary) / "go"
            if not (extracted / "src").is_dir() or (Path(temporary) / "target").exists():
                raise ValueError("unexpected go-ohos-port archive layout")
            extracted.rename(target)
    if not (target / "src").is_dir():
        raise ValueError("go-ohos-port archive did not provide a Go source tree")
    proof = toolchain_proof(target)
    print("OHOS_GO_TOOLCHAIN result=PASS go=" + profile["go_version"] +
          " go_profile_sha256=" + proof["go_profile_sha256"])


if __name__ == "__main__":
    main()
