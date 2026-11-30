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

// natAddrBytes 返回地址的网络序字节（IPv4 为 4 字节，IPv6 为 16 字节）。
func natAddrBytes(address netip.Addr) []byte {
	if address.Is4() {
		a := address.As4()
		return a[:]
	}
	a := address.As16()
	return a[:]
}

// natTestL4 构造带奇数字节载荷的传输层段；长度与端口语义与 natTestPacket 一致。
func natTestL4(protocol byte, sourcePort, destinationPort uint16, payload int) []byte {
	size := 8
	if protocol == 6 {
		size = 20
	}
	segment := make([]byte, size+payload)
	switch protocol {
	case 6:
		binary.BigEndian.PutUint16(segment[0:2], sourcePort)
		binary.BigEndian.PutUint16(segment[2:4], destinationPort)
		segment[12] = 0x50
		segment[13] = 2
	case 17:
		binary.BigEndian.PutUint16(segment[0:2], sourcePort)
		binary.BigEndian.PutUint16(segment[2:4], destinationPort)
		binary.BigEndian.PutUint16(segment[4:6], uint16(len(segment)))
		segment[6], segment[7] = 0xff, 0xff
	default:
		segment[0] = 8
		if protocol == 58 {
			segment[0] = 128
		}
		binary.BigEndian.PutUint16(segment[4:6], sourcePort)
	}
	for index := size; index < len(segment); index++ {
		segment[index] = byte(index + 7)
	}
	return segment
}

// natTestApplyChecksum 按完整数据报计算并写入传输层校验和；首片携带的
// 就是这个覆盖全部载荷的校验和，翻译时只能增量更新。
func natTestApplyChecksum(packet []byte, protocol byte, offset int) {
	checksumOffset := offset + 16
	if protocol == 17 {
		checksumOffset = offset + 6
	} else if protocol == 1 || protocol == 58 {
		checksumOffset = offset + 2
	}
	packet[checksumOffset], packet[checksumOffset+1] = 0, 0
	var checksum uint16
	if protocol == 1 {
		checksum = natChecksum(packet[offset:])
	} else if packet[0]>>4 == 4 {
		pseudo := []byte{0, protocol, byte((len(packet) - offset) >> 8), byte(len(packet) - offset)}
		checksum = natChecksum(packet[12:20], pseudo, packet[offset:])
	} else {
		pseudo := make([]byte, 8)
		binary.BigEndian.PutUint32(pseudo, uint32(len(packet)-offset))
		pseudo[7] = protocol
		checksum = natChecksum(packet[8:40], pseudo, packet[offset:])
	}
	if protocol == 17 && checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(packet[checksumOffset:checksumOffset+2], checksum)
}

// natTestIPv4FragmentBase 构造带 flags 的 IPv4 头，头校验和始终有效。
func natTestIPv4FragmentBase(source, destination netip.Addr, protocol byte, total int, id uint16, mf bool) []byte {
	packet := make([]byte, 20)
	packet[0] = 0x45
	packet[8] = 64
	packet[9] = protocol
	binary.BigEndian.PutUint16(packet[2:4], uint16(total))
	binary.BigEndian.PutUint16(packet[4:6], id)
	if mf {
		packet[6] = 0x20
	}
	copy(packet[12:16], natAddrBytes(source))
	copy(packet[16:20], natAddrBytes(destination))
	binary.BigEndian.PutUint16(packet[10:12], natChecksum(packet[:20]))
	return packet
}

// natTestIPv4Packet 构造完整 IPv4 报文并写入正确的头与传输校验和。
func natTestIPv4Packet(source, destination netip.Addr, protocol byte, sourcePort, destinationPort uint16, payload int, id uint16, mf bool) []byte {
	segment := natTestL4(protocol, sourcePort, destinationPort, payload)
	packet := natTestIPv4FragmentBase(source, destination, protocol, 20+len(segment), id, mf)
	packet = append(packet, segment...)
	natTestApplyChecksum(packet, protocol, 20)
	return packet
}

// natTestIPv4First 构造首片视图：总长度改写为本片长度，头校验和重算，
// 传输校验和保持完整数据报值（真实首片的线上形态）。keep 为携带的传输字节数。
func natTestIPv4First(full []byte, keep int) []byte {
	view := append([]byte(nil), full[:20+keep]...)
	binary.BigEndian.PutUint16(view[2:4], uint16(len(view)))
	binary.BigEndian.PutUint16(view[10:12], 0)
	binary.BigEndian.PutUint16(view[10:12], natChecksum(view[:20]))
	return view
}

// natTestIPv4NonFirst 构造 IPv4 非首片：同一身份的头部加载荷切片。
func natTestIPv4NonFirst(first []byte, offsetUnits int, more bool, payload []byte) []byte {
	fragment := append([]byte(nil), first[:20]...)
	binary.BigEndian.PutUint16(fragment[2:4], uint16(20+len(payload)))
	flags := uint16(offsetUnits)
	if more {
		flags |= 0x2000
	}
	binary.BigEndian.PutUint16(fragment[6:8], flags)
	fragment = append(fragment, payload...)
	binary.BigEndian.PutUint16(fragment[10:12], 0)
	binary.BigEndian.PutUint16(fragment[10:12], natChecksum(fragment[:20]))
	return fragment
}

type natTestExt struct {
	kind   byte   // 0/43/44/51/60
	offset uint16 // 分片头专用：原始 16 位字段（偏移<<3 与 M 标志）
	id     uint32
}

// natTestIPv6Packet 构造带扩展头链的完整 IPv6 报文并写入正确校验和。
func natTestIPv6Packet(source, destination netip.Addr, exts []natTestExt, protocol byte, sourcePort, destinationPort uint16, payload int) ([]byte, int) {
	segment := natTestL4(protocol, sourcePort, destinationPort, payload)
	packet := make([]byte, 40)
	packet[0] = 0x60
	packet[7] = 64
	copy(packet[8:24], natAddrBytes(source))
	copy(packet[24:40], natAddrBytes(destination))
	offset := 40
	next := protocol
	chain := []byte(nil)
	for index := len(exts) - 1; index >= 0; index-- {
		ext := exts[index]
		var header []byte
		switch ext.kind {
		case 44:
			header = make([]byte, 8)
			binary.BigEndian.PutUint16(header[2:4], ext.offset)
			binary.BigEndian.PutUint32(header[4:8], ext.id)
		case 51:
			header = make([]byte, 12)
			header[1] = 1
		default:
			header = make([]byte, 8)
			header[1] = 0
		}
		header[0] = next
		next = ext.kind
		chain = append(header, chain...)
		offset += len(header)
	}
	packet[6] = next
	packet = append(packet, chain...)
	packet = append(packet, segment...)
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
	natTestApplyChecksum(packet, protocol, offset)
	return packet, offset
}

// natTestIPv6NonFirst 构造 IPv6 分片视图：基础头 + 分片头 + 载荷切片。
func natTestIPv6NonFirst(base []byte, id uint32, protocol byte, offsetUnits int, more bool, payload []byte) []byte {
	fragment := append([]byte(nil), base[:40]...)
	header := make([]byte, 8)
	header[0] = protocol
	field := uint16(offsetUnits) << 3
	if more {
		field |= 1
	}
	binary.BigEndian.PutUint16(header[2:4], field)
	binary.BigEndian.PutUint32(header[4:8], id)
	fragment = append(fragment, header...)
	fragment = append(fragment, payload...)
	binary.BigEndian.PutUint16(fragment[4:6], uint16(len(fragment)-40))
	return fragment
}

// natTestICMPError 构造 ICMP(v6) 错误报文；内嵌数据报由调用方提供。
func natTestICMPError(source, destination netip.Addr, protocol byte, icmpType, code byte, embedded []byte) []byte {
	headerSize := 40
	if source.Is4() {
		headerSize = 20
	}
	offset := headerSize
	packet := make([]byte, offset+8+len(embedded))
	if source.Is4() {
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		packet[8] = 64
		packet[9] = protocol
		copy(packet[12:16], natAddrBytes(source))
		copy(packet[16:20], natAddrBytes(destination))
		binary.BigEndian.PutUint16(packet[10:12], natChecksum(packet[:20]))
	} else {
		packet[0] = 0x60
		packet[6] = protocol
		packet[7] = 64
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
		copy(packet[8:24], natAddrBytes(source))
		copy(packet[24:40], natAddrBytes(destination))
	}
	packet[offset] = icmpType
	packet[offset+1] = code
	copy(packet[offset+8:], embedded)
	natTestApplyChecksum(packet, protocol, offset)
	return packet
}

// TestNATPatchChecksumMatchesFull 增量更新在完整报文上必须等于整体重算。
func TestNATPatchChecksumMatchesFull(t *testing.T) {
	source := netip.MustParseAddr("192.0.2.1")
	remote := netip.MustParseAddr("198.51.100.1")
	full := natTestIPv4Packet(source, remote, 6, 1234, 8080, 9, 7, false)
	restored := append([]byte(nil), full...)
	binary.BigEndian.PutUint16(restored[20:22], 54321)
	natTestApplyChecksum(restored, 6, 20)
	updated := natPatchChecksum(binary.BigEndian.Uint16(full[36:38]), [2]uint16{1234, 54321})
	if updated != binary.BigEndian.Uint16(restored[36:38]) {
		t.Fatalf("incremental %x != full recompute %x", updated, binary.BigEndian.Uint16(restored[36:38]))
	}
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
			info, layoutErr := natLayout(translated)
			if layoutErr != nil {
				t.Fatal(layoutErr)
			}
			offset := info.offset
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

// TestNATDFDatagramAccepted DF 置位不是分片；G0 曾把 DF 位当作分片拒绝。
func TestNATDFDatagramAccepted(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 16)
	packet := natTestIPv4Packet(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), 6, 1234, 8080, 9, 7, false)
	packet[6] = 0x40
	binary.BigEndian.PutUint16(packet[10:12], 0)
	binary.BigEndian.PutUint16(packet[10:12], natChecksum(packet[:20]))
	info, err := natLayout(packet)
	if err != nil {
		t.Fatalf("DF datagram rejected: %v", err)
	}
	if info.fragmented {
		t.Fatal("DF datagram marked fragmented")
	}
	if _, err := n.outbound(packet); err != nil {
		t.Fatalf("DF datagram outbound rejected: %v", err)
	}
}

// TestNATIPv4FragmentRoundtrip 首片建立绑定，非首片凭 ID 找回映射。
func TestNATIPv4FragmentRoundtrip(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 16)
	source := netip.MustParseAddr("192.0.2.1")
	remote := netip.MustParseAddr("198.51.100.1")
	// 先占用同端口映射，迫使本流的翻译端口重分配，让增量校验和非平凡。
	blocker := natTestIPv4Packet(netip.MustParseAddr("192.0.2.2"), remote, 17, 1234, 8080, 9, 0x9999, false)
	if _, err := n.outbound(blocker); err != nil {
		t.Fatal(err)
	}
	full := natTestIPv4Packet(source, remote, 17, 1234, 8080, 33, 0x1234, true)
	first := natTestIPv4First(full, 16)
	second := natTestIPv4NonFirst(full, 2, true, full[36:52])
	third := natTestIPv4NonFirst(full, 4, false, full[52:])
	translatedFirst, err := n.outbound(first)
	if err != nil {
		t.Fatal(err)
	}
	info, err := natLayout(translatedFirst)
	if err != nil {
		t.Fatal(err)
	}
	if !info.fragmented {
		t.Fatal("first fragment lost fragmentation state")
	}
	natPort, _ := natPorts(translatedFirst, 17, 20)
	if natPort == 1234 {
		t.Fatal("first fragment source port not translated")
	}
	// 增量校验和必须等于换端口换地址后的完整数据报重算值。
	expected := natTestIPv4Packet(netip.MustParseAddr("192.0.2.99"), remote, 17, natPort, 8080, 33, 0x1234, true)
	if got := binary.BigEndian.Uint16(translatedFirst[26:28]); got != binary.BigEndian.Uint16(expected[26:28]) {
		t.Fatalf("incremental checksum %x != full recompute %x", got, binary.BigEndian.Uint16(expected[26:28]))
	}
	translatedSecond, err := n.outbound(second)
	if err != nil {
		t.Fatal(err)
	}
	translatedThird, err := n.outbound(third)
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range [][]byte{translatedSecond, translatedThird} {
		s, _, _ := muxAddresses(fragment)
		if s.String() != "192.0.2.99" {
			t.Fatal("non-first fragment source not translated")
		}
		if natChecksum(fragment[:20]) != 0 {
			t.Fatal("fragment header checksum invalid")
		}
	}
	// 远端分片回包：首片凭端口归属，后续片凭 IP ID。
	replyFull := natTestIPv4Packet(remote, netip.MustParseAddr("192.0.2.99"), 17, 8080, natPort, 21, 0x5678, true)
	replyFirst := natTestIPv4First(replyFull, 8)
	replySecond := natTestIPv4NonFirst(replyFull, 1, false, replyFull[28:])
	restoredFirst, err := n.inbound(replyFirst)
	if err != nil {
		t.Fatal(err)
	}
	if _, d, _ := muxAddresses(restoredFirst); d.String() != source.String() {
		t.Fatal("fragmented reply not mapped to client")
	}
	// 目的端口必须还原为客户端原始端口，源端口保持对端身份。
	replySourcePort, replyDestinationPort := natPorts(restoredFirst, 17, 20)
	if replySourcePort != 8080 || replyDestinationPort != 1234 {
		t.Fatalf("fragmented reply ports wrong: src=%d dst=%d", replySourcePort, replyDestinationPort)
	}
	restoredSecond, err := n.inbound(replySecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, d, _ := muxAddresses(restoredSecond); d.String() != source.String() {
		t.Fatal("non-first reply fragment not mapped")
	}
	// 未知来源的碎片必须拒绝，不能借旧绑定改写。
	other := natTestIPv4NonFirst(natTestIPv4Packet(netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("192.0.2.99"), 17, 8080, natPort, 9, 0x5678, true), 1, false, []byte{1, 2, 3})
	if _, err := n.inbound(other); err == nil {
		t.Fatal("unowned fragment accepted")
	}
}

// TestNATICMPv4FragmentChecksum ICMPv4 校验和只覆盖 ICMP 头与数据，不含
// IPv4 伪头部；首片增量更新只能计入标识符变化，地址变化不得计入。
func TestNATICMPv4FragmentChecksum(t *testing.T) {
	source := netip.MustParseAddr("198.51.100.1")
	destination := netip.MustParseAddr("192.0.2.99")
	newSource := netip.MustParseAddr("192.0.2.50")
	const oldID, newID = 0x1234, 0x5678
	full := natTestIPv4Packet(source, destination, 1, oldID, 0, 64, 0x4321, true)
	first := natTestIPv4First(full, 8)
	info, err := natLayout(first)
	if err != nil {
		t.Fatal(err)
	}
	if !info.fragmented || info.protocol != 1 {
		t.Fatal("bad ICMPv4 first fragment layout")
	}
	rewritten, err := natRewriteFirstFragment(first, info, true, newSource, newID)
	if err != nil {
		t.Fatal(err)
	}
	if s, _, _ := muxAddresses(rewritten); s != newSource {
		t.Fatal("ICMPv4 fragment source not translated")
	}
	// 期望值仅随标识符变化；源地址改变不得影响 ICMPv4 校验和。
	expected := natTestIPv4Packet(source, destination, 1, newID, 0, 64, 0x4321, true)
	want := binary.BigEndian.Uint16(expected[22:24])
	got := binary.BigEndian.Uint16(rewritten[22:24])
	if got != want {
		t.Fatalf("ICMPv4 fragment incremental checksum %x != %x", got, want)
	}
	if natChecksum(rewritten[:20]) != 0 {
		t.Fatal("ICMPv4 fragment header checksum invalid")
	}
}

// TestNATIPv6FragmentRoundtrip IPv6 分片头决定首片语义，非首片只改地址。
func TestNATIPv6FragmentRoundtrip(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("2001:db8:1::99"), 16)
	source := netip.MustParseAddr("2001:db8:1::1")
	remote := netip.MustParseAddr("2001:db8:2::1")
	blocker, _ := natTestIPv6Packet(netip.MustParseAddr("2001:db8:1::2"), remote, nil, 17, 1234, 8080, 9)
	if _, err := n.outbound(blocker); err != nil {
		t.Fatal(err)
	}
	full, offset := natTestIPv6Packet(source, remote, []natTestExt{{kind: 44, id: 0x9abcdef0, offset: 1}}, 17, 1234, 8080, 40)
	if offset != 48 {
		t.Fatalf("unexpected L4 offset %d", offset)
	}
	first := natTestIPv6NonFirst(full[:48+16], 0x9abcdef0, 17, 0, true, full[48:48+16])
	translated, err := n.outbound(first)
	if err != nil {
		t.Fatal(err)
	}
	info, err := natLayout(translated)
	if err != nil {
		t.Fatal(err)
	}
	if !info.fragmented || info.fragment {
		t.Fatal("IPv6 first fragment state lost")
	}
	port, _ := natPorts(translated, 17, 48)
	if port == 1234 {
		t.Fatal("IPv6 first fragment port not translated")
	}
	// 增量校验和必须等于换端口换地址后的完整数据报校验和。
	expectedFull, _ := natTestIPv6Packet(netip.MustParseAddr("2001:db8:1::99"), remote, []natTestExt{{kind: 44, id: 0x9abcdef0, offset: 1}}, 17, port, 8080, 40)
	if got := binary.BigEndian.Uint16(translated[54:56]); got != binary.BigEndian.Uint16(expectedFull[54:56]) {
		t.Fatalf("IPv6 incremental checksum %x != %x", got, binary.BigEndian.Uint16(expectedFull[54:56]))
	}
	nonFirst := natTestIPv6NonFirst(full, 0x9abcdef0, 17, 4, true, full[48+16:])
	translatedNonFirst, err := n.outbound(nonFirst)
	if err != nil {
		t.Fatal(err)
	}
	if s, _, _ := muxAddresses(translatedNonFirst); s.String() != "2001:db8:1::99" {
		t.Fatal("IPv6 non-first fragment not translated")
	}
	unknown := natTestIPv6NonFirst(full, 0x11112222, 17, 4, true, full[48+16:])
	if _, err := n.outbound(unknown); err == nil {
		t.Fatal("IPv6 fragment without binding accepted")
	}
	// 远端回包分片：首片凭端口映射，非首片凭 ID。
	replyFull, _ := natTestIPv6Packet(remote, netip.MustParseAddr("2001:db8:1::99"), []natTestExt{{kind: 44, id: 0x55667788, offset: 1}}, 17, 8080, port, 24)
	replyFirst := natTestIPv6NonFirst(replyFull[:48+8], 0x55667788, 17, 0, true, replyFull[48:48+8])
	restored, err := n.inbound(replyFirst)
	if err != nil {
		t.Fatal(err)
	}
	if _, d, _ := muxAddresses(restored); d.String() != source.String() {
		t.Fatal("IPv6 fragmented reply not mapped")
	}
	replyNonFirst := natTestIPv6NonFirst(replyFull, 0x55667788, 17, 1, false, replyFull[48+8:])
	restoredNonFirst, err := n.inbound(replyNonFirst)
	if err != nil {
		t.Fatal(err)
	}
	if _, d, _ := muxAddresses(restoredNonFirst); d.String() != source.String() {
		t.Fatal("IPv6 non-first reply fragment not mapped")
	}
}

// TestNATICMPv4ErrorRoundtrip 错误报文按内嵌数据报找回映射，外层与内嵌一起还原。
func TestNATICMPv4ErrorRoundtrip(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 16)
	client := netip.MustParseAddr("192.0.2.1")
	remote := netip.MustParseAddr("198.51.100.1")
	natAddress := netip.MustParseAddr("192.0.2.99")
	blocker := natTestIPv4Packet(netip.MustParseAddr("192.0.2.2"), remote, 17, 1234, 8080, 9, 0x9999, false)
	if _, err := n.outbound(blocker); err != nil {
		t.Fatal(err)
	}
	request := natTestIPv4Packet(client, remote, 17, 1234, 8080, 9, 1, false)
	translated, err := n.outbound(request)
	if err != nil {
		t.Fatal(err)
	}
	localPort, _ := natPorts(translated, 17, 20)
	// 客户端自身发出的错误：内嵌是客户原始数据报。
	embedded := natTestIPv4Packet(client, remote, 17, 1234, 8080, 9, 2, false)
	outboundError := natTestICMPError(client, remote, 1, 3, 1, embedded)
	rewritten, err := n.outbound(outboundError)
	if err != nil {
		t.Fatal(err)
	}
	s, d, _ := muxAddresses(rewritten)
	if s.String() != "192.0.2.99" || d.String() != remote.String() {
		t.Fatal("outbound ICMP error addresses wrong")
	}
	if binary.BigEndian.Uint16(rewritten[28+20:28+22]) != localPort {
		t.Fatal("embedded source port not translated")
	}
	if natChecksum(rewritten[20:]) != 0 {
		t.Fatal("outbound ICMP checksum invalid after rewrite")
	}
	if natChecksum(rewritten[:20]) != 0 {
		t.Fatal("outbound IPv4 header checksum invalid")
	}
	// 远端发回的错误：内嵌是已翻译的数据报。
	embeddedTranslated := natTestIPv4Packet(natAddress, remote, 17, localPort, 8080, 9, 3, false)
	inboundError := natTestICMPError(remote, natAddress, 1, 3, 4, embeddedTranslated)
	restored, err := n.inbound(inboundError)
	if err != nil {
		t.Fatal(err)
	}
	if _, d, _ := muxAddresses(restored); d.String() != client.String() {
		t.Fatal("inbound ICMP error not mapped to client")
	}
	if binary.BigEndian.Uint16(restored[28+20:28+22]) != 1234 {
		t.Fatal("embedded source port not restored")
	}
	if natChecksum(restored[20:]) != 0 {
		t.Fatal("inbound ICMP checksum invalid after restore")
	}
	stranger := natTestICMPError(netip.MustParseAddr("198.51.100.2"), natAddress, 1, 3, 1, embeddedTranslated)
	if _, err := n.inbound(stranger); err == nil {
		t.Fatal("unrelated ICMP error accepted")
	}
	forged := natTestICMPError(remote, natAddress, 1, 3, 1, natTestIPv4Packet(natAddress, remote, 17, 9, 8080, 9, 3, false))
	if _, err := n.inbound(forged); err == nil {
		t.Fatal("forged embedded port accepted")
	}
}

// TestNATICMPv6ErrorRoundtrip IPv6 错误同样还原内外层身份；伪头部地址计入增量。
func TestNATICMPv6ErrorRoundtrip(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("2001:db8:1::99"), 16)
	client := netip.MustParseAddr("2001:db8:1::1")
	remote := netip.MustParseAddr("2001:db8:2::1")
	natAddress := netip.MustParseAddr("2001:db8:1::99")
	blocker, _ := natTestIPv6Packet(netip.MustParseAddr("2001:db8:1::2"), remote, nil, 17, 1234, 8080, 9)
	if _, err := n.outbound(blocker); err != nil {
		t.Fatal(err)
	}
	request, _ := natTestIPv6Packet(client, remote, nil, 17, 1234, 8080, 9)
	translated, err := n.outbound(request)
	if err != nil {
		t.Fatal(err)
	}
	localPort, _ := natPorts(translated, 17, 40)
	embedded, _ := natTestIPv6Packet(natAddress, remote, nil, 17, localPort, 8080, 9)
	inboundError := natTestICMPError(remote, natAddress, 58, 1, 0, embedded)
	restored, err := n.inbound(inboundError)
	if err != nil {
		t.Fatal(err)
	}
	if _, d, _ := muxAddresses(restored); d.String() != client.String() {
		t.Fatal("ICMPv6 error not mapped to client")
	}
	if binary.BigEndian.Uint16(restored[88:90]) != 1234 {
		t.Fatal("embedded source port not restored")
	}
	// ICMPv6 校验和必须连同伪头部一起验证。
	v6Pseudo := make([]byte, 8)
	binary.BigEndian.PutUint32(v6Pseudo, uint32(len(restored)-40))
	v6Pseudo[7] = 58
	if natChecksum(restored[8:40], v6Pseudo, restored[40:]) != 0 {
		t.Fatal("ICMPv6 checksum invalid after restore")
	}
	ownEmbedded, _ := natTestIPv6Packet(client, remote, nil, 17, 1234, 8080, 9)
	outboundError := natTestICMPError(client, remote, 58, 1, 0, ownEmbedded)
	rewritten, err := n.outbound(outboundError)
	if err != nil {
		t.Fatal(err)
	}
	if s, _, _ := muxAddresses(rewritten); s.String() != "2001:db8:1::99" {
		t.Fatal("outbound ICMPv6 error not translated")
	}
	if binary.BigEndian.Uint16(rewritten[88:90]) != localPort {
		t.Fatal("outbound embedded port not translated")
	}
	outPseudo := make([]byte, 8)
	binary.BigEndian.PutUint32(outPseudo, uint32(len(rewritten)-40))
	outPseudo[7] = 58
	if natChecksum(rewritten[8:40], outPseudo, rewritten[40:]) != 0 {
		t.Fatal("outbound ICMPv6 checksum invalid after rewrite")
	}
}

// TestNATIPv6ExtensionHeaders 标准扩展头链可达传输层，未知链被拒绝。
func TestNATIPv6ExtensionHeaders(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("2001:db8:1::99"), 16)
	source := netip.MustParseAddr("2001:db8:1::1")
	remote := netip.MustParseAddr("2001:db8:2::1")
	natAddress := netip.MustParseAddr("2001:db8:1::99")
	blocker, _ := natTestIPv6Packet(netip.MustParseAddr("2001:db8:1::2"), remote, nil, 17, 1234, 8080, 9)
	if _, err := n.outbound(blocker); err != nil {
		t.Fatal(err)
	}
	exts := []natTestExt{{kind: 0}, {kind: 43}, {kind: 60}, {kind: 51}}
	packet, offset := natTestIPv6Packet(source, remote, exts, 17, 1234, 8080, 9)
	if offset != 40+8*3+12 {
		t.Fatalf("unexpected L4 offset %d", offset)
	}
	translated, err := n.outbound(packet)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := natPorts(translated, 17, offset)
	if port == 1234 {
		t.Fatal("extension header packet not translated")
	}
	reply, _ := natTestIPv6Packet(remote, natAddress, exts, 17, 8080, port, 9)
	restored, err := n.inbound(reply)
	if err != nil {
		t.Fatal(err)
	}
	if _, d, _ := muxAddresses(restored); d.String() != source.String() {
		t.Fatal("extension header reply not mapped")
	}
	for _, invalid := range []struct {
		kind  byte
		label string
	}{
		{kind: 135, label: "mobility"},
		{kind: 59, label: "no-next"},
	} {
		rejected, _ := natTestIPv6Packet(source, remote, []natTestExt{{kind: invalid.kind}}, 17, 1234, 8080, 9)
		if _, err := n.outbound(rejected); err == nil {
			t.Fatalf("%s header accepted", invalid.label)
		}
	}
	long := make([]natTestExt, 9)
	for i := range long {
		long[i] = natTestExt{kind: 0}
	}
	rejected, _ := natTestIPv6Packet(source, remote, long, 17, 1234, 8080, 9)
	if _, err := n.outbound(rejected); err == nil {
		t.Fatal("overlong extension chain accepted")
	}
	// 带扩展头的 ICMPv6 错误仍可还原；内嵌端口凭已建立的映射回写。
	embedded, _ := natTestIPv6Packet(natAddress, remote, []natTestExt{{kind: 0}}, 17, port, 8080, 9)
	errorPacket, _ := natTestIPv6Packet(remote, natAddress, []natTestExt{{kind: 0}}, 58, 0, 0, 8+len(embedded))
	// 扩展头占 40..48，ICMPv6 头在 48，内嵌数据报在 56。
	copy(errorPacket[48:], []byte{1, 0})
	copy(errorPacket[56:], embedded)
	natTestApplyChecksum(errorPacket, 58, 48)
	restoredError, err := n.inbound(errorPacket)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(restoredError[104:106]); got != 1234 {
		t.Fatalf("embedded port behind extension headers not restored: %d", got)
	}
	extPseudo := make([]byte, 8)
	// 伪头部长度 = 上层报文长度：总长减去 IPv6 头与扩展头。
	binary.BigEndian.PutUint32(extPseudo, uint32(len(restoredError)-48))
	extPseudo[7] = 58
	if natChecksum(restoredError[8:40], extPseudo, restoredError[48:]) != 0 {
		t.Fatal("ICMPv6 checksum invalid behind extension headers")
	}
}

// TestNATFragmentBindingLifecycle 绑定过期与容量约束不得影响普通映射。
func TestNATFragmentBindingLifecycle(t *testing.T) {
	n, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 1)
	clock := time.Unix(2000, 0)
	n.now = func() time.Time { return clock }
	source := netip.MustParseAddr("192.0.2.1")
	remote := netip.MustParseAddr("198.51.100.1")
	full := natTestIPv4Packet(source, remote, 17, 1234, 8080, 17, 0xabcd, true)
	if _, err := n.outbound(natTestIPv4First(full, 16)); err != nil {
		t.Fatal(err)
	}
	late := natTestIPv4NonFirst(full, 2, false, full[36:])
	clock = clock.Add(natBindingTTL + time.Second)
	if _, err := n.outbound(late); err == nil {
		t.Fatal("fragment bound to expired first fragment accepted")
	}
	// 绑定容量：同一流但不同数据报 ID 的首片，第二条因 limit=1 被拒。
	n2, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 1)
	a := natTestIPv4Packet(source, remote, 17, 1234, 8080, 17, 1, true)
	if _, err := n2.outbound(natTestIPv4First(a, 16)); err != nil {
		t.Fatal(err)
	}
	b := natTestIPv4Packet(source, remote, 17, 1234, 8080, 17, 2, true)
	if _, err := n2.outbound(natTestIPv4First(b, 16)); err == nil {
		t.Fatal("fragment table limit ignored")
	}
	// 首/非首乱序：先到非首片必须拒绝且不建映射。
	n3, _ := newMuxNAT(netip.MustParseAddr("192.0.2.99"), 16)
	early := natTestIPv4NonFirst(full, 2, false, full[36:])
	if _, err := n3.outbound(early); err == nil {
		t.Fatal("non-first fragment before first accepted")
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
	bad := append([]byte(nil), p...)
	bad[9] = 47
	if _, err := n.outbound(bad); err == nil {
		t.Fatal("unsupported protocol forwarded")
	}
}

func FuzzNATLayout(f *testing.F) {
	f.Add(natTestPacket("192.0.2.1", "198.51.100.1", 17, 1, 2))
	f.Add(natTestIPv4Packet(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1"), 17, 1, 2, 9, 3, true))
	f.Add(natTestICMPError(netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("192.0.2.99"), 1, 3, 1,
		natTestIPv4Packet(netip.MustParseAddr("192.0.2.99"), netip.MustParseAddr("198.51.100.1"), 17, 5, 6, 9, 4, false)))
	f.Fuzz(func(t *testing.T, p []byte) { _, _ = natLayout(p) })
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
	if _, err := natLayout(v6); err == nil {
		t.Fatal("IPv6 UDP without checksum accepted")
	}
}
