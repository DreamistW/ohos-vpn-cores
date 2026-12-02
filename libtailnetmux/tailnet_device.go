// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"os"

	wgtun "github.com/tailscale/wireguard-go/tun"
)

// TailnetDevice 是档案虚拟 TUN 的最小形状。产品绑定使用 tun.Device 适配器。
type TailnetDevice interface {
	File() *os.File
	Read(slab []byte, packets []TailnetReadPacket) (int, error)
	Close() error
}

const tailnetReadSpacing = 64

// TailnetReadPacket 保留 wireguard-go Read 契约的偏移和长度。
type TailnetReadPacket struct {
	Offset int
	Size   int
}

// NewTailnetDevice 返回不暴露系统 fd 的档案设备。
type tailnetDeviceAdapter struct{ device *tailnetWireGuardTUN }

func (d tailnetDeviceAdapter) File() *os.File { return nil }
func (d tailnetDeviceAdapter) Close() error   { return d.device.Close() }
func (d tailnetDeviceAdapter) Read(slab []byte, packets []TailnetReadPacket) (int, error) {
	converted := make([]wgtun.ReadPacket, len(packets))
	count, err := d.device.Read(slab, converted)
	for index := range packets {
		packets[index] = TailnetReadPacket{Offset: converted[index].Offset, Size: converted[index].Size}
	}
	return count, err
}

func NewTailnetDevice(owner *TailnetOwner, profile string, queue *TailnetQueue, mtu int) (TailnetDevice, error) {
	server := &tailnetServerBinding{}
	device, err := BindProfileTun(server, owner, profile, queue, mtu)
	if err != nil {
		return nil, err
	}
	return tailnetDeviceAdapter{device: device.(*tailnetWireGuardTUN)}, nil
}
