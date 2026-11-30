// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestMuxRouteOwnership(t *testing.T) {
	routes, err := muxRoutes([]muxRoute{
		{netip.MustParsePrefix("198.51.0.0/16"), "wide", 0, 1},
		{netip.MustParsePrefix("198.51.100.0/24"), "later", 50, 4},
		{netip.MustParsePrefix("198.51.100.0/24"), "expensive", 100, 2},
		{netip.MustParsePrefix("198.51.100.0/24"), "winner", 50, 3},
		{netip.MustParsePrefix("0.0.0.0/0"), "default4", 0, 5},
		{netip.MustParsePrefix("::/0"), "default6", 0, 6},
		{netip.MustParsePrefix("2001:db8:1::/64"), "specific6", 900, 7},
	})
	if err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]string{"198.51.100.1": "winner", "198.51.101.1": "wide", "192.0.2.1": "default4", "2001:db8:1::1": "specific6", "2001:db8:2::1": "default6"} {
		if got := muxLookup(routes, netip.MustParseAddr(input)); got != want {
			t.Fatalf("%s: got %s, want %s", input, got, want)
		}
	}
	// 关闭赢家只影响其队列，冻结路由仍返回赢家，不能切至 later。
	queue, _ := newMuxQueue(1)
	queue.close()
	if !errors.Is(queue.offer(muxPacket{bytes: []byte{1}}), errMuxClosed) {
		t.Fatal("closed queue accepted packet")
	}
	if got := muxLookup(routes, netip.MustParseAddr("198.51.100.1")); got != "winner" {
		t.Fatal("fault changed ownership")
	}
}

func TestMuxRouteSnapshotValidation(t *testing.T) {
	input := []muxRoute{{netip.MustParsePrefix("192.0.2.99/24"), "a", 100, 1}}
	routes, err := muxRoutes(input)
	if err != nil {
		t.Fatal(err)
	}
	input[0].tunnelID = "changed"
	if routes[0].prefix.String() != "192.0.2.0/24" || muxLookup(routes, netip.MustParseAddr("192.0.2.1")) != "a" {
		t.Fatal("mutable route snapshot")
	}
	if muxLookup(routes, netip.MustParseAddr("2001:db8::1")) != "" {
		t.Fatal("IPv6 matched IPv4")
	}
	for _, invalid := range [][]muxRoute{
		{{netip.Prefix{}, "a", 1, 1}},
		{{netip.MustParsePrefix("::ffff:192.0.2.0/120"), "a", 1, 1}},
		{{netip.MustParsePrefix("::/0"), "", 1, 1}},
		{{netip.MustParsePrefix("::/0"), "a", 1, 0}},
		{{netip.MustParsePrefix("::/0"), "a", 1, 1}, {netip.MustParsePrefix("::/0"), "b", 1, 1}},
		{{netip.MustParsePrefix("::/0"), "a", 1, 1}, {netip.MustParsePrefix("::/0"), "a", 1, 2}},
	} {
		if _, err := muxRoutes(invalid); err == nil {
			t.Fatal("invalid routes accepted")
		}
	}
}

func TestMuxQueueOwnershipAndIsolation(t *testing.T) {
	a, _ := newMuxQueue(1)
	defer a.close()
	b, _ := newMuxQueue(1)
	defer b.close()
	input := []byte{1, 2, 3}
	if err := a.offer(muxPacket{"a", 7, input}); err != nil {
		t.Fatal(err)
	}
	input[0] = 9
	if !errors.Is(a.offer(muxPacket{bytes: input}), errMuxBackpressure) {
		t.Fatal("unbounded queue")
	}
	if err := b.offer(muxPacket{"b", 8, []byte{4}}); err != nil {
		t.Fatal("A blocked B", err)
	}
	packet, err := a.take()
	if err != nil || packet.bytes[0] != 1 || packet.generation != 7 || packet.tunnelID != "a" {
		t.Fatal("lost packet ownership")
	}
	a.close()
	a.close()
	packet, err = b.take()
	if err != nil || packet.tunnelID != "b" {
		t.Fatal("A close affected B")
	}
}

func TestMuxCloseWakesReaderAndRaces(t *testing.T) {
	for round := 0; round < 100; round++ {
		queue, _ := newMuxQueue(2)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				if _, err := queue.take(); err != nil {
					return
				}
			}
		}()
		var senders sync.WaitGroup
		for i := 0; i < 4; i++ {
			senders.Add(1)
			go func() {
				defer senders.Done()
				for j := 0; j < 20; j++ {
					_ = queue.offer(muxPacket{bytes: []byte{1, 2, 3}})
				}
			}()
		}
		queue.close()
		senders.Wait()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("reader leaked")
		}
		if _, err := queue.take(); !errors.Is(err, errMuxClosed) {
			t.Fatal("closed queue drained data")
		}
	}
}

func TestMuxPacketValidation(t *testing.T) {
	v4 := make([]byte, 24)
	v4[0] = 0x45
	binary.BigEndian.PutUint16(v4[2:4], 24)
	copy(v4[12:16], []byte{192, 0, 2, 1})
	copy(v4[16:20], []byte{198, 51, 100, 1})
	v6 := make([]byte, 44)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 4)
	a := netip.MustParseAddr("2001:db8::1").As16()
	b := netip.MustParseAddr("2001:db8::2").As16()
	copy(v6[8:24], a[:])
	copy(v6[24:40], b[:])
	for _, p := range [][]byte{v4, v6} {
		s, d, err := muxAddresses(p)
		if err != nil || !s.IsValid() || !d.IsValid() {
			t.Fatal("valid packet rejected")
		}
	}
	badIHL := append([]byte(nil), v4...)
	badIHL[0] = 0x4f
	for _, p := range [][]byte{nil, {0x70}, v4[:19], v4[:23], append(v4, 0), badIHL, v6[:39], v6[:43], append(v6, 0)} {
		if _, _, err := muxAddresses(p); err == nil {
			t.Fatal("malformed packet accepted")
		}
	}
}

func FuzzMuxAddresses(f *testing.F) {
	f.Add([]byte{0x45})
	f.Add(make([]byte, 40))
	f.Fuzz(func(t *testing.T, packet []byte) { _, _, _ = muxAddresses(packet) })
}

func TestMuxDispatcherSourceAndFailedOwner(t *testing.T) {
	a, _ := newMuxQueue(1)
	defer a.close()
	b, _ := newMuxQueue(1)
	defer b.close()
	d, err := newMuxDispatcher([]muxRoute{
		{netip.MustParsePrefix("198.51.100.0/24"), "a", 100, 1},
		{netip.MustParsePrefix("198.51.100.0/24"), "b", 200, 2},
	}, []muxTarget{
		{"a", 1, netip.MustParseAddr("192.0.2.1"), a},
		{"b", 2, netip.MustParseAddr("192.0.2.2"), b},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := make([]byte, 20)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], 20)
	copy(p[12:16], []byte{192, 0, 2, 2})
	copy(p[16:20], []byte{198, 51, 100, 1})
	if id, match, err := d.dispatch(p); id != "a" || match || err == nil {
		t.Fatal("wrong source was accepted")
	}
	p[15] = 1
	if id, match, err := d.dispatch(p); id != "a" || !match || err != nil {
		t.Fatal("correct source rejected")
	}
	a.close()
	if id, match, err := d.dispatch(p); id != "a" || !match || !errors.Is(err, errMuxClosed) {
		t.Fatal("failed owner was bypassed")
	}
	if len(b.packets) != 0 {
		t.Fatal("packet leaked to backup")
	}
}
