# Third-party notices

Original integration code, build tools, examples, and documentation are MIT licensed by DreamistW <yume.w@outlook.com>. This does not relicense upstream code or erase upstream copyright.

The patches modify Tailscale (BSD-3-Clause) and the Tailscale fork of wireguard-go (MIT, with per-file exceptions). The libtailscale source used for assembly is BSD-3-Clause. Original upstream notices in modified files must be retained. New OpenHarmony TUN adapter and overlay files were authored in this project; their attribution is corrected to DreamistW, MIT. The SDK setup scripts `fetch-native-sdk.sh` and `ohos-env.sh` are from DreamistW/go-ohos-port (see `scripts/GO-PORT-LICENSE`).

The source tree includes a historical dependency license snapshot in `third_party_licenses/`. Release builds regenerate this directory from the actual linked modules and toolchain. `index.json` records module identity and the SHA-256 of each copied notice. The Go platform port and toolchain are maintained and distributed by the exact `go-ohos-port` release pinned in `libtailscale/upstream.lock`; retain its Go license and patent notices when redistributing.

When redistributing a compiled core, include these notices and the notices of any additional linked dependencies. MIT at the repository root applies to original contributions only. No affiliation or endorsement by Tailscale, WireGuard, Huawei, or the Go authors is claimed.
