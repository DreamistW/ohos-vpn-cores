// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT
import { Want } from '@kit.AbilityKit';
import { vpnExtension, VpnExtensionAbility } from '@kit.NetworkKit';
import { fileIo } from '@kit.CoreFileKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import native from 'libconsumer.so';
interface ConsumerRequest { run: string; endpoint: string; peerPublicKey: string; clientAddress: string; peerAddress: string; }

// 示例仅接收运行时配置，密钥在扩展进程中生成并在 Native 传递后清空引用。
export default class ConsumerVpnExtension extends VpnExtensionAbility {
  private connection: vpnExtension.VpnConnection | undefined = undefined;
  private timer: number = -1;
  private stopped: boolean = false;
  private run: string = '';
  onCreate(want: Want): void {
    this.start(want).catch(async (): Promise<void> => {
      native.stop();
      await this.connection?.destroy().catch((): void => {});
      this.report(false);
      hilog.error(0, 'VpnCoreConsumer', 'CONSUMER_EXTENSION_FAILED|run=%{public}s', this.run);
    });
  }
  private report(connected: boolean): void {
    const path: string = `${this.context.filesDir}/consumer-result.json`;
    let file: fileIo.File | undefined = undefined;
    try {
      file = fileIo.openSync(path, fileIo.OpenMode.CREATE | fileIo.OpenMode.WRITE_ONLY | fileIo.OpenMode.TRUNC);
      fileIo.writeSync(file.fd, JSON.stringify({ run: this.run, connected: connected }));
    } finally { if (file !== undefined) { fileIo.closeSync(file); } }
  }
  private async start(want: Want): Promise<void> {
    const request: ConsumerRequest = JSON.parse(fileIo.readTextSync(
      `${this.context.filesDir}/consumer-request.json`)) as ConsumerRequest;
    const expectedRun: string = String(want.parameters?.run ?? '');
    if (expectedRun && expectedRun !== request.run) { throw new Error('Stale connection request'); }
    this.run = request.run;
    const endpoint: string = request.endpoint;
    const peerKey: string = request.peerPublicKey;
    const client: string = request.clientAddress;
    const peer: string = request.peerAddress;
    if (!/^[a-z0-9]{16,64}$/.test(this.run) || !client || !peer || !endpoint || !peerKey) {
      throw new Error('Missing explicit runtime configuration');
    }
    this.connection = vpnExtension.createVpnConnection(this.context);
    await this.connection.protectProcessNet();
    if (this.stopped) { return; }
    const fd: number = await this.connection.create({
      addresses: [{ address: { address: client, family: 1 }, prefixLength: 32 }],
      routes: [{ interface: 'vpn-tun', destination: { address: { address: peer, family: 1 }, prefixLength: 32 },
        gateway: { address: '', family: 1 }, hasGateway: false, isDefaultRoute: false, isExcludedRoute: false }],
      mtu: 1280, dnsAddresses: [], isIPv4Accepted: true, isIPv6Accepted: false, isBlocking: false
    });
    if (this.stopped) { await this.connection.destroy(); return; }
    let keys: string = native.generate();
    const separator: number = keys.indexOf('|');
    let privateKey: string = keys.substring(0, separator);
    const publicKey: string = keys.substring(separator + 1);
    hilog.info(0, 'VpnCoreConsumer', 'CONSUMER_PUBLIC_KEY|run=%{public}s|key=%{public}s', this.run, publicKey);
    const result: string = native.start(fd, privateKey, peerKey, endpoint, `${peer}/32`, 5);
    privateKey = ''; keys = '';
    if (!result.startsWith('running=true|')) { throw new Error('Core start rejected configuration'); }
    hilog.info(0, 'VpnCoreConsumer', 'CONSUMER_CORE_STARTED|run=%{public}s|identity=%{public}s', this.run, native.identity());
    const began: number = Date.now();
    this.timer = setInterval((): void => {
      const status: string = native.status();
      if (status.includes('running=true|connected=true|')) {
        clearInterval(this.timer); this.timer = -1; this.report(true);
        hilog.info(0, 'VpnCoreConsumer', 'CONSUMER_HANDSHAKE PASS|run=%{public}s|%{public}s', this.run, status);
      } else if (Date.now() - began > 45000) {
        clearInterval(this.timer); this.timer = -1; this.report(false);
        hilog.error(0, 'VpnCoreConsumer', 'CONSUMER_HANDSHAKE FAIL|run=%{public}s', this.run);
      }
    }, 250);
  }
  onDestroy(): void {
    this.stopped = true;
    if (this.timer >= 0) { clearInterval(this.timer); this.timer = -1; }
    native.stop();
    this.connection?.destroy().catch((): void => {});
    try {
      const path: string = `${this.context.filesDir}/consumer-request.json`;
      const request: ConsumerRequest = JSON.parse(fileIo.readTextSync(path)) as ConsumerRequest;
      if (request.run === this.run) { fileIo.unlinkSync(path); }
    } catch (_) { }
    hilog.info(0, 'VpnCoreConsumer', 'CONSUMER_STOPPED|run=%{public}s', this.run);
  }
}
