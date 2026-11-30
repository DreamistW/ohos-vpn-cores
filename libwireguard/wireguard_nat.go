// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"time"
)

// natFlow 对每条隧道分别记录原始 socket 身份；回包不会跨隧道寻找映射。
type natFlow struct {
	protocol                    byte
	source, destination         netip.Addr
	sourcePort, destinationPort uint16
}

type natReverse struct {
	protocol              byte
	remote                netip.Addr
	remotePort, localPort uint16
}

type natEntry struct {
	flow     natFlow
	reverse  natReverse
	lastSeen time.Time
}

// muxNAT 是 G0 源地址适配候选。当前拒绝分片、扩展头和 ICMP 错误包；
// 这些能力必须在 G2 补齐，不能将 G0 TCP/UDP 往返当作完整 IP 转发验收。
type muxNAT struct {
	mu       sync.Mutex
	address  netip.Addr
	forward  map[natFlow]*natEntry
	backward map[natReverse]*natEntry
	now      func() time.Time
	limit    int
}

func newMuxNAT(address netip.Addr, limit int) (*muxNAT, error) {
	if !address.IsValid() || address.Is4In6() || limit < 1 || limit > 65536 {
		return nil, errors.New("invalid NAT configuration")
	}
	return &muxNAT{address: address, forward: make(map[natFlow]*natEntry), backward: make(map[natReverse]*natEntry), now: time.Now, limit: limit}, nil
}

// natLayout 严格拒绝尚未实现的报文种类，避免错误改写部分报文后继续转发。
func natLayout(packet []byte) (protocol byte, offset int, err error) {
	if _, _, err = muxAddresses(packet); err != nil {
		return 0, 0, err
	}
	if packet[0]>>4 == 4 {
		if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return 0, 0, errors.New("NAT fragment support required")
		}
		offset = int(packet[0]&15) * 4
		protocol = packet[9]
	} else {
		offset = 40
		protocol = packet[6]
	}
	minimum := 0
	switch protocol {
	case 6:
		minimum = 20
	case 17:
		minimum = 8
	case 1, 58:
		minimum = 8
	default:
		return 0, 0, errors.New("NAT protocol support required")
	}
	if len(packet)-offset < minimum {
		return 0, 0, errMuxPacket
	}
	if protocol == 6 {
		header := int(packet[offset+12]>>4) * 4
		if header < 20 || header > len(packet)-offset {
			return 0, 0, errMuxPacket
		}
	}
	if protocol == 17 && int(binary.BigEndian.Uint16(packet[offset+4:offset+6])) != len(packet)-offset {
		return 0, 0, errMuxPacket
	}
	if protocol == 1 && (packet[0]>>4 != 4 || packet[offset] != 8 && packet[offset] != 0) {
		return 0, 0, errors.New("NAT ICMP error support required")
	}
	if protocol == 58 && (packet[0]>>4 != 6 || packet[offset] != 128 && packet[offset] != 129) {
		return 0, 0, errors.New("NAT ICMPv6 error support required")
	}
	if packet[0]>>4 == 4 && natChecksum(packet[:offset]) != 0 {
		return 0, 0, errors.New("invalid IPv4 checksum")
	}
	checksumOffset := offset + 16
	if protocol == 17 {
		checksumOffset = offset + 6
	}
	if protocol == 1 || protocol == 58 {
		checksumOffset = offset + 2
	}
	if packet[0]>>4 == 6 && protocol == 17 && binary.BigEndian.Uint16(packet[checksumOffset:checksumOffset+2]) == 0 {
		return 0, 0, errors.New("IPv6 UDP checksum required")
	}
	if packet[0]>>4 == 4 && protocol == 17 && binary.BigEndian.Uint16(packet[checksumOffset:checksumOffset+2]) == 0 {
		return protocol, offset, nil
	}
	valid := false
	if protocol == 1 {
		valid = natChecksum(packet[offset:]) == 0
	} else if packet[0]>>4 == 4 {
		pseudo := []byte{0, protocol, byte((len(packet) - offset) >> 8), byte(len(packet) - offset)}
		valid = natChecksum(packet[12:20], pseudo, packet[offset:]) == 0
	} else {
		pseudo := make([]byte, 8)
		binary.BigEndian.PutUint32(pseudo, uint32(len(packet)-offset))
		pseudo[7] = protocol
		valid = natChecksum(packet[8:40], pseudo, packet[offset:]) == 0
	}
	if !valid {
		return 0, 0, errors.New("invalid transport checksum")
	}
	return protocol, offset, nil
}

func natPorts(packet []byte, protocol byte, offset int) (source, destination uint16) {
	if protocol == 1 || protocol == 58 {
		return binary.BigEndian.Uint16(packet[offset+4 : offset+6]), 0
	}
	return binary.BigEndian.Uint16(packet[offset : offset+2]), binary.BigEndian.Uint16(packet[offset+2 : offset+4])
}

// natChecksum 计算标准 Internet checksum；IPv4 UDP 零校验和由调用方保留。
func natChecksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, part := range parts {
		for len(part) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(part))
			part = part[2:]
		}
		if len(part) == 1 {
			sum += uint32(part[0]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// natRewrite 返回独占副本，不修改 TUN/WireGuard 持有的 slab。
func natRewrite(packet []byte, protocol byte, offset int, source bool, address netip.Addr, port uint16) ([]byte, error) {
	result := append([]byte(nil), packet...)
	ipv4 := packet[0]>>4 == 4
	if ipv4 != address.Is4() {
		return nil, errors.New("NAT address family mismatch")
	}
	addressOffset := 16
	if source {
		addressOffset = 12
	}
	if ipv4 {
		a := address.As4()
		copy(result[addressOffset:addressOffset+4], a[:])
		result[10] = 0
		result[11] = 0
		binary.BigEndian.PutUint16(result[10:12], natChecksum(result[:offset]))
	} else {
		addressOffset = 24
		if source {
			addressOffset = 8
		}
		a := address.As16()
		copy(result[addressOffset:addressOffset+16], a[:])
	}
	portOffset := offset
	if !source {
		portOffset += 2
	}
	checksumOffset := offset + 16
	if protocol == 17 {
		checksumOffset = offset + 6
	}
	if protocol == 1 || protocol == 58 {
		portOffset = offset + 4
		checksumOffset = offset + 2
	}
	binary.BigEndian.PutUint16(result[portOffset:portOffset+2], port)
	if ipv4 && protocol == 17 && binary.BigEndian.Uint16(packet[checksumOffset:checksumOffset+2]) == 0 {
		return result, nil
	}
	result[checksumOffset] = 0
	result[checksumOffset+1] = 0
	var checksum uint16
	if protocol == 1 {
		checksum = natChecksum(result[offset:])
	} else if ipv4 {
		pseudo := []byte{0, protocol, byte((len(result) - offset) >> 8), byte(len(result) - offset)}
		checksum = natChecksum(result[12:20], pseudo, result[offset:])
	} else {
		pseudo := make([]byte, 8)
		binary.BigEndian.PutUint32(pseudo, uint32(len(result)-offset))
		pseudo[7] = protocol
		checksum = natChecksum(result[8:40], pseudo, result[offset:])
	}
	if protocol == 17 && checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(result[checksumOffset:checksumOffset+2], checksum)
	return result, nil
}

// expire 只回收超时映射，保持活动 TCP 连接不被一轮短暂空闲错误回收。
func (n *muxNAT) expire(now time.Time) {
	for flow, entry := range n.forward {
		ttl := 2 * time.Minute
		if flow.protocol == 6 {
			ttl = 2 * time.Hour
		}
		if now.Sub(entry.lastSeen) > ttl {
			delete(n.forward, flow)
			delete(n.backward, entry.reverse)
		}
	}
}

// outbound 保留可用源端口，发生同隧道转换碰撞时分配独立端口或 ICMP ID。
func (n *muxNAT) outbound(packet []byte) ([]byte, error) {
	protocol, offset, err := natLayout(packet)
	if err != nil {
		return nil, err
	}
	source, destination, _ := muxAddresses(packet)
	if source.Is4() != n.address.Is4() {
		return nil, errors.New("NAT family mismatch")
	}
	sourcePort, destinationPort := natPorts(packet, protocol, offset)
	flow := natFlow{protocol, source, destination, sourcePort, destinationPort}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	n.expire(now)
	entry := n.forward[flow]
	if entry == nil {
		if len(n.forward) >= n.limit {
			return nil, errors.New("NAT flow limit reached")
		}
		reverse := natReverse{protocol, destination, destinationPort, sourcePort}
		if n.backward[reverse] != nil {
			found := false
			for candidate := 49152; candidate <= 65535; candidate++ {
				reverse.localPort = uint16(candidate)
				if n.backward[reverse] == nil {
					found = true
					break
				}
			}
			if !found {
				return nil, errors.New("NAT port pool exhausted")
			}
		}
		entry = &natEntry{flow, reverse, now}
		n.forward[flow] = entry
		n.backward[reverse] = entry
	}
	entry.lastSeen = now
	return natRewrite(packet, protocol, offset, true, n.address, entry.reverse.localPort)
}

// inbound 只接收已存在出站映射的回包，拒绝远端主动连接和无归属流量。
func (n *muxNAT) inbound(packet []byte) ([]byte, error) {
	protocol, offset, err := natLayout(packet)
	if err != nil {
		return nil, err
	}
	source, destination, _ := muxAddresses(packet)
	if destination != n.address {
		return nil, errors.New("NAT destination mismatch")
	}
	remotePort, localPort := natPorts(packet, protocol, offset)
	if protocol == 1 || protocol == 58 {
		localPort = remotePort
		remotePort = 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	n.expire(now)
	entry := n.backward[natReverse{protocol, source, remotePort, localPort}]
	if entry == nil {
		return nil, errors.New("NAT reply not owned")
	}
	entry.lastSeen = now
	return natRewrite(packet, protocol, offset, false, entry.flow.source, entry.flow.sourcePort)
}
