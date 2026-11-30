// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// natTestPacket 构造带奇数字节载荷的最小传输报文，设备端再以真实 TCP 验证校验和。
func natTestPacket(source, destination string, protocol byte, sourcePort, destinationPort uint16) []byte {
	s := netip.MustParseAddr(source)
	d := netip.MustParseAddr(destination)
	offset := 40
	if s.Is4() {
		offset = 20
	}
	length := 8
	if protocol == 6 {
		length = 20
	}
	p := make([]byte, offset+length+3)
	if s.Is4() {
		p[0] = 0x45
		p[8] = 64
		p[9] = protocol
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		a := s.As4()
		b := d.As4()
		copy(p[12:16], a[:])
		copy(p[16:20], b[:])
	} else {
		p[0] = 0x60
		p[6] = protocol
		p[7] = 64
		binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40))
		a := s.As16()
		b := d.As16()
		copy(p[8:24], a[:])
		copy(p[24:40], b[:])
	}
	if protocol == 1 || protocol == 58 {
		p[offset] = 8
		if protocol == 58 {
			p[offset] = 128
		}
		binary.BigEndian.PutUint16(p[offset+4:offset+6], sourcePort)
	} else {
		binary.BigEndian.PutUint16(p[offset:offset+2], sourcePort)
		binary.BigEndian.PutUint16(p[offset+2:offset+4], destinationPort)
	}
	if protocol == 6 {
		p[offset+12] = 0x50
		p[offset+13] = 2
	}
	if protocol == 17 {
		binary.BigEndian.PutUint16(p[offset+4:offset+6], uint16(len(p)-offset))
		p[offset+6] = 0xff
		p[offset+7] = 0xff
	}
	copy(p[len(p)-3:], []byte{11, 22, 33})
	result, err := natRewrite(p, protocol, offset, true, s, sourcePort)
	if err != nil {
		panic(err)
	}
	return result
}

func TestNATChecksumVector(t *testing.T) {
	if got := natChecksum([]byte{0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7}); got != 0x220d {
		t.Fatalf("checksum=%x", got)
	}
}

func TestNATTransportRoundtrip(t *testing.T) {
	for _, family := range []int{4, 6} {
		for _, protocol := range []byte{6, 17, 1} {
			source, target, remote := "192.0.2.1", "192.0.2.99", "198.51.100.1"
			if family == 6 {
				source, target, remote = "2001:db8:1::1", "2001:db8:1::99", "2001:db8:2::1"
				if protocol == 1 {
					protocol = 58
				}
			}
			n, _ := newMuxNAT(netip.MustParseAddr(target), 16)
			request := natTestPacket(source, remote, protocol, 1234, 8080)
			translated, err := n.outbound(request)
			if err != nil {
				t.Fatal(err)
			}
			s, d, _ := muxAddresses(translated)
			if s.String() != target || d.String() != remote {
				t.Fatal("outbound address mismatch")
			}
			_, offset, _ := natLayout(translated)
			port, _ := natPorts(translated, protocol, offset)
			reply := natTestPacket(remote, target, protocol, 8080, port)
			if protocol == 1 || protocol == 58 {
				reply = natTestPacket(remote, target, protocol, port, 0)
				reply[offset] = 0
				if protocol == 58 {
					reply[offset] = 129
				}
				reply, _ = natRewrite(reply, protocol, offset, true, netip.MustParseAddr(remote), port)
			}
			restored, err := n.inbound(reply)
			if err != nil {
				t.Fatal(err)
			}
			s, d, _ = muxAddresses(restored)
			if s.String() != remote || d.String() != source {
				t.Fatal("reply address mismatch")
			}
			_, local := natPorts(restored, protocol, offset)
			if protocol == 1 || protocol == 58 {
				local, _ = natPorts(restored, protocol, offset)
			}
			if local != 1234 {
				t.Fatal("reply socket mismatch")
			}
			if request[0]>>4 == 4 && natChecksum(restored[:offset]) != 0 {
				t.Fatal("invalid IPv4 checksum")
			}
			originalSource, _, _ := muxAddresses(request)
			if originalSource.String() != source {
				t.Fatal("caller buffer mutated")
			}
		}
	}
}

func TestNATCollisionAndIsolation(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 16)
	a, _ := n.outbound(natTestPacket("192.0.2.1", "198.51.100.1", 6, 1234, 8080))
	b, _ := n.outbound(natTestPacket("192.0.2.2", "198.51.100.1", 6, 1234, 8080))
	pa, _ := natPorts(a, 6, 20)
	pb, _ := natPorts(b, 6, 20)
	if pa == pb {
		t.Fatal("translated sockets collided")
	}
	for port, want := range map[uint16]string{pa: "192.0.2.1", pb: "192.0.2.2"} {
		reply := natTestPacket("198.51.100.1", "192.0.2.99", 6, 8080, port)
		p, err := n.inbound(reply)
		if err != nil {
			t.Fatal(err)
		}
		_, d, _ := muxAddresses(p)
		if d.String() != want {
			t.Fatal("reply mapped to wrong socket")
		}
	}
	other, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 16)
	if _, err := other.inbound(natTestPacket("198.51.100.1", "192.0.2.99", 6, 8080, pa)); err == nil {
		t.Fatal("unsolicited cross-tunnel packet accepted")
	}
	if _, err := n.inbound(natTestPacket("198.51.100.2", "192.0.2.99", 6, 8080, pa)); err == nil {
		t.Fatal("wrong remote accepted")
	}
}

func TestNATBoundsAndExpiry(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 1)
	clock := time.Unix(1000, 0)
	n.now = func() time.Time { return clock }
	p := natTestPacket("192.0.2.1", "198.51.100.1", 17, 1234, 8080)
	if _, err := n.outbound(p); err != nil {
		t.Fatal(err)
	}
	if _, err := n.outbound(natTestPacket("192.0.2.2", "198.51.100.1", 17, 1234, 8080)); err == nil {
		t.Fatal("flow cap ignored")
	}
	clock = clock.Add(3 * time.Minute)
	if _, err := n.outbound(natTestPacket("192.0.2.2", "198.51.100.1", 17, 1234, 8080)); err != nil {
		t.Fatal("expired flow retained")
	}
	fragment := append([]byte(nil), p...)
	fragment[6] = 0x20
	if _, err := n.outbound(fragment); err == nil {
		t.Fatal("unsupported fragment forwarded")
	}
	bad := append([]byte(nil), p...)
	bad[9] = 47
	if _, err := n.outbound(bad); err == nil {
		t.Fatal("unsupported protocol forwarded")
	}
}

func FuzzNATLayout(f *testing.F) {
	f.Add(natTestPacket("192.0.2.1", "198.51.100.1", 17, 1, 2))
	f.Fuzz(func(t *testing.T, p []byte) { _, _, _ = natLayout(p) })
}

func TestNATConcurrentFlowsAndCorruption(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 64)
	var workers sync.WaitGroup
	for index := 0; index < 16; index++ {
		workers.Add(1)
		go func(port uint16) {
			defer workers.Done()
			packet := natTestPacket("192.0.2.1", "198.51.100.1", 17, port, 8080)
			if _, err := n.outbound(packet); err != nil {
				t.Error(err)
				return
			}
			if _, err := n.inbound(natTestPacket("198.51.100.1", "192.0.2.99", 17, 8080, port)); err != nil {
				t.Error(err)
			}
		}(uint16(12000 + index))
	}
	workers.Wait()
	corrupted := natTestPacket("192.0.2.1", "198.51.100.1", 17, 1, 8080)
	corrupted[len(corrupted)-1] ^= 1
	if _, err := n.outbound(corrupted); err == nil {
		t.Fatal("corrupted transport accepted")
	}
	v6 := natTestPacket("2001:db8::1", "2001:db8::2", 17, 1, 2)
	v6[46] = 0
	v6[47] = 0
	if _, _, err := natLayout(v6); err == nil {
		t.Fatal("IPv6 UDP without checksum accepted")
	}
}
