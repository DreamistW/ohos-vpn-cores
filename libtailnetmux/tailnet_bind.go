// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"sync"

	wgtun "github.com/tailscale/wireguard-go/tun"
)

// TailnetServer 是 tsnet.Server 在 Start 前需要的最小绑定面。
// 产品代码把 *tsnet.Server 传入；这里不导入 tailscale.com，避免主机测试拉入 OHOS 补丁源码。
type TailnetServer interface {
	BindTun(device wgtun.Device)
}

type tailnetServerBinding struct {
	tun wgtun.Device
}

func (s *tailnetServerBinding) BindTun(device wgtun.Device) { s.tun = device }

// tailnetWireGuardTUN 把档案队列适配成 tsnet 所需的 tun.Device。
// 适配器不打开系统 fd；系统设备仍只属于 TailnetOwner。
type tailnetWireGuardTUN struct {
	profile string
	owner   *TailnetOwner
	queue   *TailnetQueue
	mtu     int
	events  chan wgtun.Event
	once    sync.Once
}

// BindProfileTun 在 tsnet.Server.Start 之前安装档案自己的内存 TUN。
// 调用方不得再对该 server 调用 TsnetSetTunFD。
func BindProfileTun(server TailnetServer, owner *TailnetOwner, profile string, queue *TailnetQueue, mtu int) (wgtun.Device, error) {
	if server == nil || owner == nil || queue == nil || profile == "" || mtu < 576 || mtu > 1500 {
		return nil, errTailnetInvalid
	}
	device := &tailnetWireGuardTUN{
		profile: profile,
		owner:   owner,
		queue:   queue,
		mtu:     mtu,
		events:  make(chan wgtun.Event, 1),
	}
	device.events <- wgtun.EventUp
	server.BindTun(device)
	return device, nil
}

func (t *tailnetWireGuardTUN) File() *os.File             { return nil }
func (t *tailnetWireGuardTUN) MTU() (int, error)          { return t.mtu, nil }
func (t *tailnetWireGuardTUN) Name() (string, error)      { return "tailnet-" + t.profile, nil }
func (t *tailnetWireGuardTUN) Events() <-chan wgtun.Event { return t.events }
func (t *tailnetWireGuardTUN) BatchSize() int             { return 1 }

func (t *tailnetWireGuardTUN) Read(slab []byte, packets []wgtun.ReadPacket) (int, error) {
	if len(packets) == 0 || len(slab) < 2*wgtun.ReadPacketSpacing+t.mtu {
		return 0, os.ErrInvalid
	}
	packet, err := t.queue.Take()
	if err != nil {
		return 0, os.ErrClosed
	}
	if len(packet) > t.mtu {
		return 0, os.ErrInvalid
	}
	copy(slab[wgtun.ReadPacketSpacing:], packet)
	packets[0] = wgtun.ReadPacket{Offset: wgtun.ReadPacketSpacing, Size: len(packet)}
	return 1, nil
}

func (t *tailnetWireGuardTUN) Write(buffers [][]byte, offset int) (int, error) {
	for index, buffer := range buffers {
		if offset < 0 || offset > len(buffer) {
			return index, os.ErrInvalid
		}
		if err := t.owner.ReturnFromProfile(t.profile, buffer[offset:]); err != nil {
			return index, err
		}
	}
	return len(buffers), nil
}

func (t *tailnetWireGuardTUN) Close() error {
	t.once.Do(func() {
		t.queue.Close()
		close(t.events)
	})
	return nil
}
