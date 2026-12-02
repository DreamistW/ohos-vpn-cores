// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"net/netip"
	"testing"

	wgtun "github.com/tailscale/wireguard-go/tun"
)

func TestBindProfileTunAssignsDistinctMemoryDevices(t *testing.T) {
	mux := NewTailnetMux()
	system := &fakeSystemTUN{}
	owner, err := NewTailnetOwner(mux, system)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	queueA := mustTailnetProfile(t, mux, "a")
	queueB := mustTailnetProfile(t, mux, "b")
	serverA := &tailnetServerBinding{}
	serverB := &tailnetServerBinding{}
	deviceA, err := BindProfileTun(serverA, owner, "a", queueA, 1280)
	if err != nil {
		t.Fatal(err)
	}
	deviceB, err := BindProfileTun(serverB, owner, "b", queueB, 1280)
	if err != nil {
		t.Fatal(err)
	}
	if serverA.tun != deviceA || serverB.tun != deviceB || serverA.tun == serverB.tun {
		t.Fatal("profile TUN was not assigned to its own server")
	}
	if _, ok := serverA.tun.(wgtun.Device); !ok || deviceA.File() != nil || deviceB.File() != nil {
		t.Fatal("assigned TUN is not a fileless tun.Device")
	}
	lease, err := mux.Lease("a", "node-a", netip.MustParseAddr("100.64.0.8"))
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Deliver(tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), lease.Effective, 43000, 80, []byte("bound"))); err != nil {
		t.Fatal(err)
	}
	slab := make([]byte, 2*wgtun.ReadPacketSpacing+1280)
	packets := make([]wgtun.ReadPacket, 1)
	count, err := deviceA.Read(slab, packets)
	if err != nil || count != 1 || packets[0].Offset != wgtun.ReadPacketSpacing {
		t.Fatalf("assigned read = %d %+v %v", count, packets[0], err)
	}
	_, destination, err := tailnetEndpoints(slab[packets[0].Offset : packets[0].Offset+packets[0].Size])
	if err != nil || destination != netip.MustParseAddr("100.64.0.8") {
		t.Fatalf("assigned destination = %s %v", destination, err)
	}
	if err := deviceA.Close(); err != nil {
		t.Fatal(err)
	}
	system.mu.Lock()
	defer system.mu.Unlock()
	if system.closes != 0 {
		t.Fatal("closing an assigned profile TUN closed the system device")
	}
}
