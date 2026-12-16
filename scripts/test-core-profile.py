#!/usr/bin/env python3
# Copyright (c) 2026 DreamistW <yume.w@outlook.com>
# SPDX-License-Identifier: MIT
"""验证 Go 工具链 Release 固定信息与 VPN 核心 profile 一致。"""
import argparse

import core_profile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    profile = core_profile.load_profile()
    lock_path = core_profile.PROJECT / "libtailscale/upstream.lock"
    lock = dict(line.split("=", 1) for line in lock_path.read_text().splitlines() if "=" in line)
    assert profile["profile"] == lock["ohos_go_profile"]
    assert profile["go_version"] == 'go' + lock["go_version"] == lock["upstream_go_tag"]
    assert "go" not in profile["components"] and "sources" not in profile
    assert lock["go_toolchain_release"]
    assert lock["go_toolchain_asset"] == "go-ohos-linux-amd64.tar.gz"
    assert len(lock["go_toolchain_sha256"]) == 64
    assert set(lock["go_toolchain_sha256"]) <= set("0123456789abcdef")
    assert lock["go_toolchain_sha256"] != "0" * 64
    identity = core_profile.toolchain_identity()
    assert len(identity) == 64
    print("CORE_PROFILE_TESTS PASS pinned_release=true archive_sha256=true")


if __name__ == "__main__":
    main()
