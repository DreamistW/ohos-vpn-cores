// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT
import { UIAbility, Want } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';
import { vpnExtension } from '@kit.NetworkKit';
import { fileIo } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import native from 'libconsumer.so';
interface ConsumerResult { run: string; connected: boolean; }
interface ConsumerRequest { run: string; endpoint: string; peerPublicKey: string; clientAddress: string; peerAddress: string; }

// UI 进程发起普通 socket 探针，独立于已保护物理网络的 VPN 扩展进程。
export default class EntryAbility extends UIAbility {
  private poll: number = -1;
  onCreate(want: Want): void { this.handle(want); }
  onNewWant(want: Want): void { this.handle(want); }
  onWindowStageCreate(stage: window.WindowStage): void { stage.loadContent('pages/Index'); }
  private handle(want: Want): void {
    if (this.poll >= 0) { clearInterval(this.poll); this.poll = -1; }
    const target: Want = { bundleName: this.context.applicationInfo.name, abilityName: 'ConsumerVpnExtension',
      parameters: want.parameters };
    if (want.parameters?.action === 'stop') {
      vpnExtension.stopVpnExtensionAbility(target).then((): void => {
        hilog.info(0, 'VpnCoreConsumer', 'CONSUMER_STOP_REQUEST PASS');
      }).catch((): void => {});
      return;
    }
    const run: string = String(want.parameters?.run ?? '');
    if (!run) { return; }
    const peer: string = String(want.parameters?.peerAddress ?? '');
    const token: string = String(want.parameters?.token ?? '');
    const port: number = Number(want.parameters?.echoPort ?? 0);
    // 系统首次授权可能重新创建 Want；只持久化本轮公开配置，绝不写入私钥。
    const request: ConsumerRequest = { run: run, endpoint: String(want.parameters?.endpoint ?? ''),
      peerPublicKey: String(want.parameters?.peerPublicKey ?? ''),
      clientAddress: String(want.parameters?.clientAddress ?? ''), peerAddress: peer };
    const requestPath: string = `${this.context.filesDir}/consumer-request.json`;
    const file: fileIo.File = fileIo.openSync(`${requestPath}.tmp`,
      fileIo.OpenMode.CREATE | fileIo.OpenMode.WRITE_ONLY | fileIo.OpenMode.TRUNC);
    try { fileIo.writeSync(file.fd, JSON.stringify(request)); } finally { fileIo.closeSync(file); }
    fileIo.renameSync(`${requestPath}.tmp`, requestPath);
    vpnExtension.startVpnExtensionAbility(target).then((): void => {
      const began: number = Date.now();
      this.poll = setInterval((): void => {
        let result: ConsumerResult | undefined = undefined;
        try { result = JSON.parse(fileIo.readTextSync(`${this.context.filesDir}/consumer-result.json`)) as ConsumerResult; }
        catch (_) { }
        if (result?.run === run && result.connected) {
          clearInterval(this.poll); this.poll = -1;
          native.probe(peer, port, token).then((status: string): void => {
            AppStorage.setOrCreate<string>('consumerStatus', status);
            hilog.info(0, 'VpnCoreConsumer', 'CONSUMER_DATA %{public}s|run=%{public}s|bytes=%{public}d', status, run, token.length);
          });
        } else if (Date.now() - began > 55000) {
          clearInterval(this.poll); this.poll = -1;
          hilog.error(0, 'VpnCoreConsumer', 'CONSUMER_DATA FAIL|run=%{public}s|reason=handshake-timeout', run);
        }
      }, 250);
    }).catch((): void => { hilog.error(0, 'VpnCoreConsumer', 'CONSUMER_START FAIL|run=%{public}s', run); });
  }
  onDestroy(): void { if (this.poll >= 0) { clearInterval(this.poll); this.poll = -1; } }
}
