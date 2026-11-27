#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""从精确 commit 归档准备独立 libtailscale 源码并应用锁定依赖更新。"""
import argparse
import json
from pathlib import Path
import shutil
import tarfile
import urllib.request

from core_profile import load_profile, sha256, verify_component


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-root", type=Path, required=True)
    args = parser.parse_args()
    root = args.work_root.expanduser().resolve()
    if not args.work_root.is_absolute() or len(root.parts) < 4:
        raise ValueError("an explicit isolated source directory is required")
    profile = load_profile()
    identity = profile["libtailscale_source_sha256"]
    marker = root / ".homoxnet-core-source-work"
    if root.exists() and any(root.iterdir()) and not marker.is_file():
        raise ValueError("refusing existing non-isolated source directory")
    root.mkdir(parents=True, exist_ok=True)
    if marker.exists() and marker.read_text().strip() != identity:
        raise ValueError("source identity changed; use another work directory")
    marker.write_text(identity + "\n")
    archive = root / "libtailscale.tar.gz"
    if not archive.exists():
        url = "https://codeload.github.com/tailscale/libtailscale/tar.gz/" + profile["libtailscale_commit"]
        temporary = archive.with_suffix(".partial")
        with urllib.request.urlopen(url, timeout=60) as response, temporary.open("wb") as output:
            shutil.copyfileobj(response, output)
        if sha256(temporary.read_bytes()) != identity:
            raise ValueError("libtailscale archive hash mismatch")
        temporary.rename(archive)
    if sha256(archive.read_bytes()) != identity:
        raise ValueError("libtailscale archive hash mismatch")
    source = root / "source"
    if not source.exists():
        pending = root / "extract"
        if pending.exists():
            raise ValueError("incomplete extraction exists; inspect before resuming")
        pending.mkdir()
        with tarfile.open(archive) as tar:
            tar.extractall(pending, filter="data")
        children = list(pending.iterdir())
        if len(children) != 1 or not children[0].is_dir():
            raise ValueError("unexpected source archive layout")
        children[0].rename(source)
        pending.rmdir()
    actual = {path.name for path in source.glob("*.go") if not path.name.startswith("vpncore_")} - {"exports_ohos.go"}
    if actual != set(profile["libtailscale_go_files"]):
        raise ValueError("unexpected libtailscale source files")
    for name, expected in profile["libtailscale_go_files"].items():
        if sha256((source / name).read_bytes()) != expected:
            raise ValueError("unknown libtailscale source: " + name)
    verify_component("dependencies", source, apply=True)
    print(json.dumps({"source": str(source), "commit": profile["libtailscale_commit"], "state": "ready"}))


if __name__ == "__main__":
    main()
