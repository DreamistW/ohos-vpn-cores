// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT
@Entry
@Component
struct Index {
  @StorageLink('consumerStatus') status: string = 'Ready';
  build() {
    Column() {
      Text('VPN Core Consumer')
      Text(this.status).id('consumer-status')
    }.width('100%').height('100%').justifyContent(FlexAlign.Center)
  }
}
