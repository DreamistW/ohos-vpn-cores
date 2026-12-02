// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

// 内存设备行为与绑定面耦合 wgtun/tsnet 类型，与 tailnet_bind*.go、
// tailnet_device.go 同属锁定源码工作根的专项测试，不属于纯逻辑主机测试。

import (
	"net/netip"
	"sync"
	"testing"

	wgtun "github.com/tailscale/wireguard-go/tun"
)

type tailnetDeviceSystemTUN struct {
	mu     sync.Mutex
	writes [][]byte
	closes int
}

func (f *tailnetDeviceSystemTUN) Read([]byte) (int, error) { return 0, errTailnetClosed }
func (f *tailnetDeviceSystemTUN) Write(packet []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, append([]byte(nil), packet...))
	return len(packet), nil
}
func (f *tailnetDeviceSystemTUN) Close() error {
	f.mu.Lock()
	f.closes++
	f.mu.Unlock()
	return nil
}

func TestTailnetMemoryDeviceDoesNotExposeSystemFD(t *testing.T) {
	if tailnetReadSpacing != wgtun.ReadPacketSpacing {
		t.Fatalf("device spacing %d must match wireguard slab contract %d",
			tailnetReadSpacing, wgtun.ReadPacketSpacing)
	}
	mux := NewTailnetMux()
	system := &tailnetDeviceSystemTUN{}
	owner, err := NewTailnetOwner(mux, system)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	queue := mustTailnetProfile(t, mux, "a")
	device, err := NewTailnetDevice(owner, "a", queue, 1280)
	if err != nil {
		t.Fatal(err)
	}
	if device.File() != nil {
		t.Fatal("profile device exposed a system file")
	}
	lease, err := mux.Lease("a", "node-a", netip.MustParseAddr("100.64.0.8"))
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Deliver(tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), lease.Effective, 42000, 80, []byte("mem"))); err != nil {
		t.Fatal(err)
	}
	slab := make([]byte, 2*tailnetReadSpacing+1280)
	packets := make([]TailnetReadPacket, 1)
	count, err := device.Read(slab, packets)
	if err != nil || count != 1 || packets[0].Size < 20 {
		t.Fatalf("memory read = %d %+v %v", count, packets[0], err)
	}
	_, destination, err := tailnetEndpoints(slab[packets[0].Offset : packets[0].Offset+packets[0].Size])
	if err != nil || destination != netip.MustParseAddr("100.64.0.8") {
		t.Fatalf("memory destination = %s %v", destination, err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	system.mu.Lock()
	defer system.mu.Unlock()
	if system.closes != 0 {
		t.Fatal("profile close released system device")
	}
}
