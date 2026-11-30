# ohos-vpn-cores

OpenHarmony / HarmonyOS arm64 的 Tailscale 与标准 WireGuard 适配。两个协议和诊断 ABI 装配到 **一个 `libvpncore.so`，共用一份 Go runtime**。协议源码分开维护，宿主选择一种模式使用。

原创代码与示例采用 [MIT](LICENSE)，署名 DreamistW <yume.w@outlook.com>。上游代码保留自己的许可证，参见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和 [精确版本许可清单](third_party_licenses/index.json)。本项目不是 Tailscale 或 WireGuard 官方客户端。

## 构建核心

需要 Linux x86-64、Python 3、GNU patch、C 编译器与 OpenHarmony API 26 Native SDK。`DEVECO_CLI_CLT_PATH` 必须指向已安装的 CLT 根目录；脚本不会下载或重新分发 SDK。源码及版本由 `libtailscale/upstream.lock`、`patches/core-go1273.json` 锁定。

```bash
git clone git@github.com:DreamistW/ohos-vpn-cores.git
cd ohos-vpn-cores
# 使用新的、明确的绝对目录；未知的已有目录会被拒绝。
python3 scripts/prepare-ohos-go-toolchain.py --work-root "$TOOLCHAIN_WORK"
python3 scripts/prepare-libtailscale-source.py --work-root "$CORE_SOURCE_WORK"
export OHOS_GO_ROOT="$TOOLCHAIN_WORK/target"
export DEVECO_CLI_CLT_PATH="$VERIFIED_CLT_ROOT"
bash scripts/build-core-ohos.sh "$CORE_SOURCE_WORK/source"
```

`dist/` 输出 `libvpncore.so`、`libvpncore.h`、`core-build-id.txt` 和 `SHA256SUMS.json`，必须成套使用。输出与缓存不提交 Git。核心不依赖任何产品工程目录或私有构建机；完整版本图由锁定的 libtailscale module 提供。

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
python examples/harmonyos/install.py --project $ConsumerProject --distribution $CoreDist
# 在独立工程中配置自己的开发签名；签名材料不能提交。
Set-Location $ConsumerProject
devecocli check lint
devecocli build --modules entry
devecocli run --module entry --device $ConfirmedDevice --skip-build
```

示例通过运行时 Want 参数接收 `run`、`endpoint`、`peerPublicKey`、`clientAddress`、`peerAddress`、`echoPort`、`token`。`run` 使用每轮唯一的 16–64 位小写字母/数字串；只用于关联测试。扩展在设备内存中生成临时密钥，仅输出公钥以便配置临时 Peer，不通过参数、源码或文件传入私钥。为处理首次系统授权后的 Want 重建，示例短时保存本轮非敏感连接请求，扩展停止时按 run 匹配删除；其中不含私钥、auth key 或账户信息。需要对端提供真实 TCP echo。看到 `CONSUMER_HANDSHAKE PASS` 后仍需 `CONSUMER_DATA PASS`，构建或 UI 启动不代表 WireGuard 数据面成功。传入 `action=stop` 结束示例，宿主必须恢复此前的 VPN 状态。

示例只覆盖单 IPv4 地址、单 Peer、一个显式路由和 TCP 回显，生产应用应补齐输入校验、权限拒绝、停止/启动串行化与错误恢复。

## 隐私和验证边界

不包含私人 UID、设备标识、Tailnet 域名、节点地址、签名或密钥。协议标准常量、公共 DNS、保留测试地址与上游补丁上下文中的通用示例不代表任何个人环境；第三方版权声明必须完整保留。

运行 `python3 scripts/audit-public.py` 验证许可摘要、补丁摘要、版本锁与公开源文件边界。新仓库使用干净历史，不导入产品仓库的旧日志或 Git 历史。跨平台构建及实机验证的具体范围以维护者提供的测试记录为准；短时连接不代表长期稳定性或所有系统后台回收场景已通过。
