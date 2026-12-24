# ohos-vpn-cores

OpenHarmony / HarmonyOS `arm64-v8a` 与 `x86_64` 的 Tailscale 与标准 WireGuard 适配。两个协议和诊断 ABI 装配到 **一个 `libvpncore.so`，共用一份 Go runtime**；每个 ABI 分别构建、校验并发布独立归档。协议源码分开维护，宿主选择一种模式使用。

## 构建核心

需要 Linux x86-64、Python 3.12+、GNU patch、binutils 和 OpenHarmony API 26 Native SDK。可设置 `DEVECO_CLI_CLT_PATH` 指向 CLT 根目录，或用 `bash scripts/fetch-native-sdk.sh "$SDK_WORK"` 下载并校验公开 SDK 后设置 `OHOS_SDK_NATIVE="$SDK_WORK/native"`。发行包不含 SDK。VPN 核心消费 `libtailscale/upstream.lock` 固定的 `go-ohos-port` Release 工具链；Go 源码、平台补丁和工具链构建只在 `go-ohos-port` 维护。`patches/core-go1274.json` 是兼容路径，实际版本由清单和锁共同确定。

```bash
git clone git@github.com:DreamistW/ohos-vpn-cores.git
cd ohos-vpn-cores
# 使用新的、明确的绝对目录；未知的已有目录会被拒绝。
python3 scripts/prepare-ohos-go-toolchain.py --work-root "$TOOLCHAIN_WORK"
python3 scripts/prepare-libtailscale-source.py --work-root "$CORE_SOURCE_WORK"
export OHOS_GO_ROOT="$TOOLCHAIN_WORK/target"
export DEVECO_CLI_CLT_PATH="$VERIFIED_CLT_ROOT"
bash scripts/build-core-ohos.sh "$CORE_SOURCE_WORK/source"
python3 scripts/security_catalog.py --dist dist/arm64-v8a --goarch arm64 --output dist/arm64-v8a/security-patch-catalog.json
python3 scripts/security_catalog.py --dist dist/x86_64 --goarch amd64 --output dist/x86_64/security-patch-catalog.json
python3 scripts/package-core.py
```

`build-core-ohos.sh` 依次为 `arm64-v8a`（Go `GOARCH=arm64`，Clang `aarch64-linux-ohos`，ELF `AArch64`）和 `x86_64`（Go `GOARCH=amd64`，Clang `x86_64-linux-ohos`，ELF `X86-64`）构建。`dist/<abi>/` 分别输出 `libvpncore.so`、`libvpncore.h`、`core-build-id.txt`、`SHA256SUMS.json`、`third_party_licenses/` 和 `security-patch-catalog.json`，每个 ABI 必须成套使用；`package-core.py` 在 `dist/` 生成 `ohos-vpn-cores-arm64-v8a.tar.gz`、`ohos-vpn-cores-x86_64.tar.gz`、`core-manifest.json`（ARM64）、`core-manifest-x86_64.json` 和 `SHA256SUMS.txt`。输出与缓存不提交 Git。核心不依赖任何产品工程目录或私有构建机；完整版本图由锁定的 libtailscale module 提供。

## 工具链更新与发布

- `python3 scripts/update-toolchain.py --bump` 检查最新稳定版，核对 GitHub Release 资产摘要和 `toolchain-manifest.json`，仅在升级时递增 VPN `VERSION` 的补丁号。可加 `--tag go1.27.5-ohos.1` 指定工具链。锁中 `go_version` 不带 `go`，profile 和核心 manifest 使用 `go` 前缀。依赖补丁中的 `go` 指令是模块最低版本。访问 GitHub API 时通过 `GH_TOKEN` 认证，避免匿名共享出口配额耗尽。
- 完整保留工具链工作目录。`python3 scripts/prepare-ohos-go-toolchain.py --work-root "$TOOLCHAIN_WORK" --verify-only` 只校验。安装树、归档或身份不匹配时使用新目录；不会从本地文件重建信任记录。
- 手动发布可推送与 `VERSION` 一致的新标签（稳定版 `vX.Y.Z` 或预发布 `vX.Y.Z-pre.N` / `vX.Y.Z-rc.N`）；带预发布后缀的标签会创建 GitHub Pre-release，不替换 Latest Release。每日自动升级由下面的工作流直接完成构建、打标签及发布。
- 下载对应 ABI 的 `ohos-vpn-cores-arm64-v8a.tar.gz` 或 `ohos-vpn-cores-x86_64.tar.gz`，先用同版 `SHA256SUMS.txt` 执行 `sha256sum -c SHA256SUMS.txt`。归档根含库、头文件、构建 ID、摘要、原始 profile、锁、`core-manifest.json` 与许可；顶层 `core-manifest-x86_64.json` 是 x86_64 归档对应的发布清单。CI 从实际 ELF 重新收集依赖许可，并用 API 26 Clang 按各自目标三元组链接同时引用两种协议的 C 消费库。

- 从 `v0.1.2` 起，校验归档后可用 `tar -xOf ohos-vpn-cores-arm64-v8a.tar.gz security-patch-catalog.json`（x86_64 使用对应归档）读取归档根的安全补丁清单。消费端应将清单与同包 `core-profile.json`、`upstream.lock` 和 `core-manifest.json` 一起保存、核对，按实际采用的核心版本审查补丁；旧版归档缺少清单不代表没有安全风险。
- 本地打包时，在构建完成后分别执行对应 ABI 的 `security_catalog.py --dist dist/<abi> --goarch <arm64|amd64> --output dist/<abi>/security-patch-catalog.json`，再运行 `python3 scripts/package-core.py`。生成器以 `patches/security-baseline.json` 为已审核基线，结合实际链接模块、Go 漏洞库、Tailscale 公告和 GitHub 安全公告筛选新增修复。证据不足的记录在构建日志中标记为 `REVIEW`，不列入已修复清单。

## 自动升级 Go、Tailscale 与 WireGuard

在 **Actions → Check Go, Tailscale and WireGuard updates → Run workflow** 选择 `tailscale`、`wireguard`、`go-ohos-port` 或 `all`。每日 03:17 UTC 也会检查全部来源。升级只在 `main` 上发起，仓库规则需允许 Actions 写入本仓库 `main`、新标签和 Release。

- `go-ohos-port` 使用 `go1.x.y-ohos.N`，先比较实际 Go 版本，再按数字比较同版修订号 `N`。旧 `v0.2.0` 对应 Go 1.27.5 修订 0；可直接升级至 `go1.27.5-ohos.1`。标签与清单不符、Go 降级或同版修订回退都会终止更新。清单可由历史 `schema: 1`（`target: openharmony/arm64`）迁移至双目标 `schema: 2`（`targets: ["openharmony/arm64", "openharmony/amd64"]`）。
- VPN Release 标题仅使用独立版本号，例如 `v0.1.2`。两条发布流程均按发布提交的锁在正文列出 Tailscale、WireGuard 完整伪版本、Go 版本和工具链标签；双 ABI 发布同时列出 `openharmony/arm64` 与 `openharmony/amd64`。
- Tailscale 跟踪 `tailscale.com` 稳定版本；WireGuard 跟踪实际链接的 `github.com/tailscale/wireguard-go`，使用 Go 解析出的精确版本和模块摘要。两协议共用一份 WireGuard 实现。Tailscale 升级若要求更新的 WireGuard，按 Go 模块解析结果一并更新；不回退已采用的新版本。
- 每轮先核对 `VERSION` 标签与最近修改版本号的提交，验证 Release 归档、清单和摘要。若发布中断，已有归档可直接补齐缺少的清单或摘要并完成草稿；缺少归档时本轮只从标签重建补发。标签、提交或已上传资产身份冲突时停止，不覆盖资产，也不进入下一次升级。
- `all` 在 `contents: read` 任务中按 Go → Tailscale → WireGuard 顺序生成一个候选，`VERSION` 补丁号只递增一次。无更新就跳过构建；任一步失败会终止本轮，可单独选择组件重试。候选使用锁定的 OHOS Go 工具链交叉编译并链接 API 26 C 调用方。
- 独立的 `contents: write` 任务只运行触发提交中的发布代码，不执行候选工具链或程序。它复核单一父提交、变更路径、版本、锁、归档内容、ABI、许可和构建指纹，再原子推送 `main` 快进提交与新标签，直接发布同一份归档，无需 PR。应用按独立锁文件选择何时采用新版本。

本地复现：先按上文准备 `OHOS_GO_ROOT`，在独立干净检出中执行下列任意一条，再使用新工作目录准备协议源码并执行完整构建。`--version` 可指定目标模块版本。

```bash
python3 scripts/update-protocols.py --protocol tailscale
python3 scripts/update-protocols.py --protocol wireguard
```

## WireGuard C ABI 调用示例

### 多实例架构探针

`TsnetWireGuardMultiProbeStart` / `TsnetWireGuardMultiProbeStatus` / `TsnetWireGuardMultiProbeStop` 是独立的架构验证接口，与旧单隧道 ABI 互斥。宿主仍须先保护扩展进程网络并创建唯一系统 TUN。探针创建多个 WireGuard 实例和有界内存队列，由单个 reader 按冻结路由分发、单个 writer 合流回包；停止只释放原 fd 的副本。

输入为至少两条配置的 JSON 数组，每条包含 `id`、`address`、`privateKey`、`peerPublicKey`、`presharedKey`、`endpoint`、`allowedIps`、`metric`、`createdOrder`、`keepalive` 和 `adaptSources`。状态白名单仅返回隧道 ID、上次握手时间戳及源地址/丢弃/回包计数。调用方不得记录输入或完整 IpcGet；托管字符串的所有副本不能保证可靠擦除。

`adaptSources` 显式启用每实例的有状态地址/端口映射候选。源地址原始不匹配计数继续保留，与已适配计数分开；拒绝没有出站归属的回包。当前候选只处理 TCP、UDP、ICMP echo，分片、IPv6 扩展头和 ICMP 错误包明确拒绝，不得直接作为通用 IP 转发承诺。宿主应限制此接口的输入、运行时长与测试资源，正式产品仍需补齐生命周期、恢复及数据面覆盖。

主机运行 `python3 scripts/verify-wireguard-mux.py --go /path/to/native-go/bin/go`，检查实际纯逻辑源码的路由排序、队列隔离、源地址检查、映射碰撞与回包归属，并运行 race detector 和两项限时 fuzz。脚本使用本轮临时缓存，不清理既有缓存；通过不代表 HarmonyOS TUN 或真实网络验收。

### 单实例接口

宿主的 VPN Extension 必须先 `await connection.protectProcessNet()`，再 `await connection.create(vpnConfig)` 获取原始 TUN fd。地址、路由、Endpoint 和 Peer 公钥全部由使用者提供；仓库不携带可用账户、节点或密钥配置。

```cpp
#include "libvpncore.h"

char privateKey[64] = {};
char publicKey[64] = {};
char status[1024] = {};
if (TsnetWireGuardGenerateKeyPair(privateKey, sizeof(privateKey),
                                publicKey, sizeof(publicKey)) != 0) {
    // 返回错误；不得记录 privateKey。
    return;
}
// 仅将 publicKey 配置到对端；所有变量来自本轮显式配置。
int result = TsnetWireGuardStart(tunFd, mtu, privateKey, peerPublicKey,
                                presharedKey, endpoint, allowedIPs,
                                keepaliveSeconds, status, sizeof(status));
// 用不可被优化掉的清零方法擦除 privateKey。
// result == 0 只表示状态已写入，仍需检查 status 中 running/connected。
TsnetWireGuardStatus(status, sizeof(status));
// 断开时先停止核心，再由宿主销毁 VPN connection。
TsnetWireGuardStop();
```

TUN adapter 会 `dup` 原 fd，核心停止时只关闭副本；原 fd 及系统 VPN connection 由宿主管理。NAPI 回调、异步工作、取消、VPN 授权、账户存储与后台任务也由宿主负责。不要把 UI 进程的普通业务流量与已 `protectProcessNet()` 的扩展进程混为一谈。

Tailscale 使用同一头文件中的 `TsnetNewServer`、`TsnetSetTunFD`、`TsnetStart`、`TsnetStartLoginInteractive` 和状态/认证 URL ABI；登录页面由宿主打开。服务器状态目录、物理接口提示和路由策略应由宿主显式配置。认证 URL、auth key 和私钥不得输出到日志。

## 可构建的 HarmonyOS 消费示例

[examples/harmonyos](examples/harmonyos) 包含独立 NAPI、UIAbility、VPN Extension 和 CMake，未引用任何产品代码。安装脚本只消费本仓库构建的核心产物，并核对全部摘要与来源指纹。

```powershell
devecocli create --app-name VpnCoreConsumer --bundle-name com.example.vpncoreconsumer --api-level 26 --device-types 2in1 --project-path $ConsumerProject
python examples/harmonyos/install.py --project $ConsumerProject --distribution $CoreDist --abi arm64-v8a
# 如需 x86_64 示例改用 --abi x86_64；$CoreDist 可直接指向含 libvpncore.so 的 dist/<abi>。
# 在独立工程中配置自己的开发签名；签名材料不能提交。
Set-Location $ConsumerProject
devecocli check lint
devecocli build --modules entry
devecocli run --module entry --device $ConfirmedDevice --skip-build
```

示例通过运行时 Want 参数接收 `run`、`endpoint`、`peerPublicKey`、`clientAddress`、`peerAddress`、`echoPort`、`token`。`run` 使用每轮唯一的 16–64 位小写字母/数字串；只用于关联测试。扩展在设备内存中生成临时密钥，仅输出公钥以便配置临时 Peer，不通过参数、源码或文件传入私钥。为处理首次系统授权后的 Want 重建，示例短时保存本轮非敏感连接请求，扩展停止时按 run 匹配删除；其中不含私钥、auth key 或账户信息。需要对端提供真实 TCP echo。看到 `CONSUMER_HANDSHAKE PASS` 后仍需 `CONSUMER_DATA PASS`，构建或 UI 启动不代表 WireGuard 数据面成功。传入 `action=stop` 结束示例，宿主必须恢复此前的 VPN 状态。

示例只覆盖单 IPv4 地址、单 Peer、一个显式路由和 TCP 回显，生产应用应补齐输入校验、权限拒绝、停止/启动串行化与错误恢复。
