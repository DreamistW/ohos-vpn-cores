# Third-party notices

Original integration code, build tools, examples, and documentation are MIT licensed by DreamistW <yume.w@outlook.com>. This does not relicense upstream code or erase upstream copyright.

The patches modify Go (BSD-3-Clause), Tailscale (BSD-3-Clause), and the Tailscale fork of wireguard-go (MIT, with per-file exceptions). The libtailscale source used for assembly is BSD-3-Clause. Original upstream notices in modified files must be retained. New OpenHarmony TUN adapter and overlay files were authored in this project; their attribution is corrected to DreamistW, MIT.

The dependency license texts distributed with this source are collected from the exact locked source/module versions into `third_party_licenses/`. `index.json` records module identity and the SHA-256 of each copied notice. The Go platform patch includes work derived from star4277/ohos-go; see its preserved upstream license and the source reference in `libtailscale/upstream.lock`.

When redistributing a compiled core, include these notices and the notices of any additional linked dependencies. MIT at the repository root applies to original contributions only. No affiliation or endorsement by Tailscale, WireGuard, Huawei, or the Go authors is claimed.
