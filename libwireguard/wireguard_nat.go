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

// natBindingTTL 限定分片 ID 绑定的有效窗口；碎片必须在同窗口内到齐。
const natBindingTTL = 30 * time.Second

// natMaxExtensionChain 限制 IPv6 扩展头链长度，避免畸形报文拖垮解析。
const natMaxExtensionChain = 8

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

// natIdentity 把同一数据报的分片绑定到一条映射；非首片只携带 IP ID，
// 必须凭该身份找回首片建立或校验过的映射，绝不为分片新建映射。
type natIdentity struct {
	peer     netip.Addr // 出站为远端目的地，入站为远端来源
	protocol byte
	id       uint32
}

type natBinding struct {
	entry    *natEntry
	lastSeen time.Time
}

// natInfo 描述一次 natLayout 解析：非首片没有传输层头；首片的传输校验和
// 覆盖完整数据报载荷，只能增量更新，不能按本片长度整体重算。
type natInfo struct {
	protocol   byte // 传输层协议；非首片为首片声明值
	offset     int  // 传输层头偏移；非首片无意义
	fragment   bool // 非首片：没有传输层头
	fragmented bool // 数据报分片（含首片），需要记录 ID 绑定
	id         uint32
}

// natEmbedded 保存 ICMP 错误内嵌数据报的传输身份；偏移相对内嵌数据报起点。
type natEmbedded struct {
	protocol                    byte
	offset                      int
	source, destination         netip.Addr
	sourcePort, destinationPort uint16
	hasPorts                    bool
	fragment                    bool
}

// muxNAT 是多隧道源地址适配器。TCP/UDP/ICMP echo 走端口与 ICMP ID 映射；
// 分片按 IP ID 绑定找回映射；ICMP 错误要求内嵌数据报命中既有映射，
// 拒绝远端主动连接和无归属流量，映射超时与总量受 limit 约束。
type muxNAT struct {
	mu          sync.Mutex
	address     netip.Addr
	forward     map[natFlow]*natEntry
	backward    map[natReverse]*natEntry
	forwardIDs  map[natIdentity]natBinding
	backwardIDs map[natIdentity]natBinding
	now         func() time.Time
	limit       int
}

func newMuxNAT(address netip.Addr, limit int) (*muxNAT, error) {
	if !address.IsValid() || address.Is4In6() || limit < 1 || limit > 65536 {
		return nil, errors.New("invalid NAT configuration")
	}
	return &muxNAT{address: address, forward: make(map[natFlow]*natEntry), backward: make(map[natReverse]*natEntry),
		forwardIDs: make(map[natIdentity]natBinding), backwardIDs: make(map[natIdentity]natBinding),
		now: time.Now, limit: limit}, nil
}

// natIPv6Chain 沿扩展头链定位真实传输层；分片头决定首片/非首片语义。
func natIPv6Chain(packet []byte) (natInfo, error) {
	info := natInfo{offset: 40}
	next := packet[6]
	cursor := 40
	for hops := 0; hops < natMaxExtensionChain; hops++ {
		switch next {
		case 0, 43, 60: // 逐跳选项、路由头、目的地选项
			if cursor+8 > len(packet) {
				return natInfo{}, errMuxPacket
			}
			size := (int(packet[cursor+1]) + 1) * 8
			if cursor+size > len(packet) {
				return natInfo{}, errMuxPacket
			}
			next = packet[cursor]
			cursor += size
		case 44: // 分片头：偏移非零即非首片，后续没有传输层头
			if cursor+8 > len(packet) {
				return natInfo{}, errMuxPacket
			}
			field := binary.BigEndian.Uint16(packet[cursor+2 : cursor+4])
			info.id = binary.BigEndian.Uint32(packet[cursor+4 : cursor+8])
			info.fragmented = true
			next = packet[cursor]
			cursor += 8
			if field&0xfff8 != 0 {
				info.fragment = true
				info.protocol = next
				return info, nil
			}
		case 51: // AH 头按负载长度字段跳过
			if cursor+2 > len(packet) {
				return natInfo{}, errMuxPacket
			}
			size := (int(packet[cursor+1]) + 2) * 4
			if size < 12 || cursor+size > len(packet) {
				return natInfo{}, errMuxPacket
			}
			next = packet[cursor]
			cursor += size
		case 59:
			return natInfo{}, errors.New("NAT no-next-header support required")
		case 4, 41:
			return natInfo{}, errors.New("NAT protocol support required")
		default:
			info.protocol = next
			info.offset = cursor
			return info, nil
		}
	}
	return natInfo{}, errors.New("NAT extension chain too long")
}

// icmpEchoType 区分 echo 往返与错误类报文；两者共用 ICMP ID 但映射语义不同。
func icmpEchoType(protocol, value byte) bool {
	if protocol == 1 {
		return value == 8 || value == 0
	}
	return value == 128 || value == 129
}

// natLayout 严格解析报文结构。仅 DF 置位不是分片；首片不校验覆盖整个
// 数据报的传输校验和（载荷不在本片内），改写时按增量更新处理。
func natLayout(packet []byte) (natInfo, error) {
	if _, _, err := muxAddresses(packet); err != nil {
		return natInfo{}, err
	}
	var info natInfo
	if packet[0]>>4 == 4 {
		ihl := int(packet[0]&15) * 4
		if ihl < 20 {
			return natInfo{}, errMuxPacket
		}
		if natChecksum(packet[:ihl]) != 0 {
			return natInfo{}, errors.New("invalid IPv4 checksum")
		}
		info.id = uint32(binary.BigEndian.Uint16(packet[4:6]))
		info.protocol = packet[9]
		flags := binary.BigEndian.Uint16(packet[6:8])
		if flags&0x4000 != 0 && flags&0x1fff != 0 {
			return natInfo{}, errors.New("invalid IPv4 fragment")
		}
		if flags&0x1fff != 0 {
			info.fragment = true
			info.fragmented = true
			return info, nil
		}
		info.offset = ihl
		info.fragmented = flags&0x2000 != 0
	} else {
		var err error
		info, err = natIPv6Chain(packet)
		if err != nil {
			return natInfo{}, err
		}
		if info.fragment {
			return info, nil
		}
	}
	minimum := 0
	switch info.protocol {
	case 6:
		minimum = 20
	case 17:
		minimum = 8
	case 1, 58:
		minimum = 8
	default:
		return natInfo{}, errors.New("NAT protocol support required")
	}
	if len(packet)-info.offset < minimum {
		return natInfo{}, errMuxPacket
	}
	if info.protocol == 6 {
		header := int(packet[info.offset+12]>>4) * 4
		if header < 20 || header > len(packet)-info.offset {
			return natInfo{}, errMuxPacket
		}
	}
	if info.protocol == 17 && !info.fragmented && int(binary.BigEndian.Uint16(packet[info.offset+4:info.offset+6])) != len(packet)-info.offset {
		return natInfo{}, errMuxPacket
	}
	if info.protocol == 1 {
		switch packet[info.offset] {
		case 8, 0:
		case 3, 11, 5, 12:
			if _, err := natParseEmbedded(packet, info.offset); err != nil {
				return natInfo{}, err
			}
		default:
			return natInfo{}, errors.New("NAT ICMP support required")
		}
	}
	if info.protocol == 58 {
		switch packet[info.offset] {
		case 128, 129:
		case 1, 2, 3, 4:
			if _, err := natParseEmbedded(packet, info.offset); err != nil {
				return natInfo{}, err
			}
		default:
			return natInfo{}, errors.New("NAT ICMPv6 support required")
		}
	}
	checksumOffset := info.offset + 16
	if info.protocol == 17 {
		checksumOffset = info.offset + 6
	} else if info.protocol == 1 || info.protocol == 58 {
		checksumOffset = info.offset + 2
	}
	if packet[0]>>4 == 6 && info.protocol == 17 && binary.BigEndian.Uint16(packet[checksumOffset:checksumOffset+2]) == 0 {
		return natInfo{}, errors.New("IPv6 UDP checksum required")
	}
	if info.fragmented {
		return info, nil
	}
	if packet[0]>>4 == 4 && info.protocol == 17 && binary.BigEndian.Uint16(packet[checksumOffset:checksumOffset+2]) == 0 {
		return info, nil
	}
	valid := false
	if info.protocol == 1 {
		valid = natChecksum(packet[info.offset:]) == 0
	} else if packet[0]>>4 == 4 {
		pseudo := []byte{0, info.protocol, byte((len(packet) - info.offset) >> 8), byte(len(packet) - info.offset)}
		valid = natChecksum(packet[12:20], pseudo, packet[info.offset:]) == 0
	} else {
		pseudo := make([]byte, 8)
		binary.BigEndian.PutUint32(pseudo, uint32(len(packet)-info.offset))
		pseudo[7] = info.protocol
		valid = natChecksum(packet[8:40], pseudo, packet[info.offset:]) == 0
	}
	if !valid {
		return natInfo{}, errors.New("invalid transport checksum")
	}
	return info, nil
}

// natEmbedded 解析 ICMP 错误携带的原始数据报；只要求能定位身份字段，
// 不校验其已过期的传输校验和，也无法为内嵌分片找回映射。
func natParseEmbedded(packet []byte, icmpOffset int) (natEmbedded, error) {
	embedded := packet[icmpOffset+8:]
	if len(embedded) < 20 {
		return natEmbedded{}, errors.New("NAT ICMP embedded truncated")
	}
	var result natEmbedded
	switch embedded[0] >> 4 {
	case 4:
		ihl := int(embedded[0]&15) * 4
		if ihl < 20 || ihl > len(embedded) {
			return natEmbedded{}, errMuxPacket
		}
		result.protocol = embedded[9]
		result.source = netip.AddrFrom4([4]byte(embedded[12:16]))
		result.destination = netip.AddrFrom4([4]byte(embedded[16:20]))
		result.offset = ihl
		if binary.BigEndian.Uint16(embedded[6:8])&0x1fff != 0 {
			result.fragment = true
			return result, nil
		}
		l4 := embedded[ihl:]
		if result.protocol == 6 || result.protocol == 17 {
			if len(l4) < 4 {
				return natEmbedded{}, errors.New("NAT ICMP embedded truncated")
			}
			result.sourcePort = binary.BigEndian.Uint16(l4[0:2])
			result.destinationPort = binary.BigEndian.Uint16(l4[2:4])
			result.hasPorts = true
		} else if result.protocol == 1 {
			if len(l4) < 8 {
				return natEmbedded{}, errors.New("NAT ICMP embedded truncated")
			}
			result.sourcePort = binary.BigEndian.Uint16(l4[4:6])
			result.hasPorts = true
		} else {
			return natEmbedded{}, errors.New("NAT ICMP embedded unsupported")
		}
	case 6:
		if len(embedded) < 40 {
			return natEmbedded{}, errors.New("NAT ICMP embedded truncated")
		}
		info, err := natIPv6Chain(embedded)
		if err != nil {
			return natEmbedded{}, err
		}
		result.protocol = info.protocol
		result.offset = info.offset
		result.fragment = info.fragment
		result.source = netip.AddrFrom16([16]byte(embedded[8:24]))
		result.destination = netip.AddrFrom16([16]byte(embedded[24:40]))
		if info.fragment {
			return result, nil
		}
		l4 := embedded[info.offset:]
		if result.protocol == 6 || result.protocol == 17 {
			if len(l4) < 4 {
				return natEmbedded{}, errors.New("NAT ICMP embedded truncated")
			}
			result.sourcePort = binary.BigEndian.Uint16(l4[0:2])
			result.destinationPort = binary.BigEndian.Uint16(l4[2:4])
			result.hasPorts = true
		} else if result.protocol == 58 {
			if len(l4) < 8 {
				return natEmbedded{}, errors.New("NAT ICMP embedded truncated")
			}
			result.sourcePort = binary.BigEndian.Uint16(l4[4:6])
			result.hasPorts = true
		} else {
			return natEmbedded{}, errors.New("NAT ICMP embedded unsupported")
		}
	default:
		return natEmbedded{}, errors.New("NAT ICMP embedded version mismatch")
	}
	return result, nil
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

// natPatchChecksum 按 RFC 1624 增量更新校验和：HC' = ~(~HC + ~m + m')。
// 首片与跨片错误报文的完整载荷不可见，只能对受影响字段做增量修正。
func natPatchChecksum(checksum uint16, pairs ...[2]uint16) uint16 {
	sum := uint32(^checksum)
	for _, pair := range pairs {
		sum += uint32(^pair[0])
		sum += uint32(pair[1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// natPatchAddresses 就地改写副本中的 IP 地址并重算 IPv4 头校验和；
// 用于非首片分片、ICMP 内嵌数据报等没有完整传输上下文的改写。
func natPatchAddresses(result []byte, source bool, address netip.Addr, ipv4 bool) {
	if ipv4 {
		offset := 12
		if !source {
			offset = 16
		}
		var replacement [4]byte
		replacement = address.As4()
		copy(result[offset:offset+4], replacement[:])
		result[10], result[11] = 0, 0
		ihl := int(result[0]&15) * 4
		binary.BigEndian.PutUint16(result[10:12], natChecksum(result[:ihl]))
		return
	}
	offset := 8
	if !source {
		offset = 24
	}
	var replacement [16]byte
	replacement = address.As16()
	copy(result[offset:offset+16], replacement[:])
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

// natRewriteFirstFragment 改写首片地址与端口身份；传输校验和覆盖的载荷
// 不在本片内，整体重算不可行，只能按增量方式修正校验和字段。
// 伪头部包含源/目的地址，地址字与端口字都必须计入增量。
func natRewriteFirstFragment(packet []byte, info natInfo, source bool, address netip.Addr, port uint16) ([]byte, error) {
	result := append([]byte(nil), packet...)
	ipv4 := packet[0]>>4 == 4
	if ipv4 != address.Is4() {
		return nil, errors.New("NAT address family mismatch")
	}
	addrOffset, addrWords := 12, 2
	if !ipv4 {
		addrOffset, addrWords = 8, 8
	}
	var newAddr []byte
	if ipv4 {
		a := address.As4()
		newAddr = a[:]
	} else {
		a := address.As16()
		newAddr = a[:]
	}
	portOffset := info.offset
	if info.protocol == 1 || info.protocol == 58 {
		portOffset += 4
	} else if !source {
		// 入站方向必须还原目的端口；源端口属于对端身份，保持不变。
		portOffset += 2
	}
	checksumOffset := info.offset + 16
	if info.protocol == 17 {
		checksumOffset = info.offset + 6
	} else if info.protocol == 1 || info.protocol == 58 {
		checksumOffset = info.offset + 2
	}
	pairs := make([][2]uint16, 0, addrWords+1)
	// ICMPv4 校验和只覆盖 ICMP 头与数据，不含 IPv4 伪头部；地址字不得计入
	// 增量。TCP/UDP 与 ICMPv6 的校验和覆盖源/目的地址，必须计入地址字。
	if info.protocol != 1 {
		for i := 0; i < addrWords; i++ {
			pairs = append(pairs, [2]uint16{
				binary.BigEndian.Uint16(packet[addrOffset+2*i:]),
				binary.BigEndian.Uint16(newAddr[2*i:]),
			})
		}
	}
	oldPort := binary.BigEndian.Uint16(packet[portOffset : portOffset+2])
	pairs = append(pairs, [2]uint16{oldPort, port})
	natPatchAddresses(result, source, address, ipv4)
	binary.BigEndian.PutUint16(result[portOffset:portOffset+2], port)
	checksum := binary.BigEndian.Uint16(packet[checksumOffset : checksumOffset+2])
	if ipv4 && info.protocol == 17 && checksum == 0 {
		return result, nil
	}
	binary.BigEndian.PutUint16(result[checksumOffset:checksumOffset+2], natPatchChecksum(checksum, pairs...))
	return result, nil
}

// natRewriteICMPError 改写外层与内嵌数据报身份；ICMP 校验和与内嵌 IPv4 头
// 校验和都按增量更新。伪头部与 ICMP 数据覆盖范围内全部受影响字段（外层
// 地址、内嵌地址、内嵌端口、内嵌 IPv4 头校验和）都必须计入增量，且完整
// 位于本片内，跨片内嵌字段无法修正。
func natRewriteICMPError(packet []byte, info natInfo, outerSource bool, outerAddress netip.Addr, embedded natEmbedded, embeddedAddress netip.Addr, embeddedPort uint16) ([]byte, error) {
	ipv4 := packet[0]>>4 == 4
	embAbs := info.offset + 8
	portPos := embAbs + embedded.offset
	if embedded.protocol == 1 || embedded.protocol == 58 {
		portPos += 4
	}
	embAddrPos, embAddrWords := embAbs+12, 2
	if !ipv4 {
		embAddrPos, embAddrWords = embAbs+8, 8
	}
	outerAddrPos, outerAddrWords := 16, 2
	if outerSource {
		outerAddrPos = 12
	}
	if !ipv4 {
		outerAddrPos, outerAddrWords = 24, 8
		if outerSource {
			outerAddrPos = 8
		}
	}
	if portPos+2 > len(packet) || embAddrPos+2*embAddrWords > len(packet) || outerAddrPos+2*outerAddrWords > len(packet) {
		return nil, errors.New("NAT ICMP error field beyond fragment")
	}
	pairs := make([][2]uint16, 0, outerAddrWords+embAddrWords+3)
	// ICMPv6 伪头部包含源/目的地址，外层地址变化必须计入；ICMPv4 校验和
	// 不覆盖 IP 头，外层地址对不参与增量。
	if !ipv4 {
		var newOuter []byte
		a := outerAddress.As16()
		newOuter = a[:]
		for i := 0; i < outerAddrWords; i++ {
			pairs = append(pairs, [2]uint16{
				binary.BigEndian.Uint16(packet[outerAddrPos+2*i:]),
				binary.BigEndian.Uint16(newOuter[2*i:]),
			})
		}
	}
	var newEmb []byte
	if ipv4 {
		a := embeddedAddress.As4()
		newEmb = a[:]
	} else {
		a := embeddedAddress.As16()
		newEmb = a[:]
	}
	embeddedPairs := 0
	for i := 0; i < embAddrWords; i++ {
		pairs = append(pairs, [2]uint16{
			binary.BigEndian.Uint16(packet[embAddrPos+2*i:]),
			binary.BigEndian.Uint16(newEmb[2*i:]),
		})
		embeddedPairs++
	}
	var embeddedChecksumUpdate [2]uint16
	if ipv4 {
		position := embAbs + 10
		old := binary.BigEndian.Uint16(packet[position : position+2])
		embeddedChecksumUpdate = [2]uint16{old, natPatchChecksum(old, pairs[len(pairs)-embeddedPairs:]...)}
		pairs = append(pairs, embeddedChecksumUpdate)
	}
	oldPort := binary.BigEndian.Uint16(packet[portPos : portPos+2])
	pairs = append(pairs, [2]uint16{oldPort, embeddedPort})
	result := append([]byte(nil), packet...)
	natPatchAddresses(result, outerSource, outerAddress, ipv4)
	// 这里补内嵌地址、内嵌 IPv4 头校验和与内嵌端口；外层地址已由上面改写。
	if ipv4 {
		copy(result[embAddrPos:embAddrPos+4], newEmb)
		binary.BigEndian.PutUint16(result[embAbs+10:embAbs+12], embeddedChecksumUpdate[1])
	} else {
		copy(result[embAddrPos:embAddrPos+16], newEmb)
	}
	binary.BigEndian.PutUint16(result[portPos:portPos+2], embeddedPort)
	checksumPos := info.offset + 2
	binary.BigEndian.PutUint16(result[checksumPos:checksumPos+2], natPatchChecksum(binary.BigEndian.Uint16(packet[checksumPos:checksumPos+2]), pairs...))
	return result, nil
}

// expire 只回收超时映射与分片绑定，保持活动 TCP 连接不被短暂空闲错误回收。
// 分片绑定过期后，未到齐的后续碎片将被拒绝而不是错误归属。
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
	for key, binding := range n.forwardIDs {
		if now.Sub(binding.lastSeen) > natBindingTTL {
			delete(n.forwardIDs, key)
		}
	}
	for key, binding := range n.backwardIDs {
		if now.Sub(binding.lastSeen) > natBindingTTL {
			delete(n.backwardIDs, key)
		}
	}
}

// bindForward 记录出站数据报的分片绑定；同 ID 冲突时新数据报胜出，
// 旧数据报的后续碎片按 TTL 淘汰。映射总量受 limit 约束。
func (n *muxNAT) bindForward(key natIdentity, entry *natEntry, now time.Time) error {
	if existing, ok := n.forwardIDs[key]; ok {
		existing.entry = entry
		existing.lastSeen = now
		n.forwardIDs[key] = existing
		return nil
	}
	if len(n.forwardIDs) >= n.limit {
		return errors.New("NAT fragment table full")
	}
	n.forwardIDs[key] = natBinding{entry: entry, lastSeen: now}
	return nil
}

// bindBackward 记录入站回包数据报的分片绑定，语义与 bindForward 对称。
func (n *muxNAT) bindBackward(key natIdentity, entry *natEntry, now time.Time) error {
	if existing, ok := n.backwardIDs[key]; ok {
		existing.entry = entry
		existing.lastSeen = now
		n.backwardIDs[key] = existing
		return nil
	}
	if len(n.backwardIDs) >= n.limit {
		return errors.New("NAT fragment table full")
	}
	n.backwardIDs[key] = natBinding{entry: entry, lastSeen: now}
	return nil
}

// outbound 保留可用源端口，发生同隧道转换碰撞时分配独立端口或 ICMP ID。
func (n *muxNAT) outbound(packet []byte) ([]byte, error) {
	info, err := natLayout(packet)
	if err != nil {
		return nil, err
	}
	source, destination, _ := muxAddresses(packet)
	if source.Is4() != n.address.Is4() {
		return nil, errors.New("NAT family mismatch")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	n.expire(now)
	if info.fragment {
		// 非首片：凭 IP ID 找回首片绑定，只改写地址，不创建新映射。
		key := natIdentity{destination, info.protocol, info.id}
		binding := n.forwardIDs[key]
		if binding.entry == nil || binding.entry.flow.source != source {
			return nil, errors.New("NAT fragment without first fragment")
		}
		binding.lastSeen = now
		n.forwardIDs[key] = binding
		result := append([]byte(nil), packet...)
		natPatchAddresses(result, true, n.address, packet[0]>>4 == 4)
		return result, nil
	}
	if (info.protocol == 1 || info.protocol == 58) && !icmpEchoType(info.protocol, packet[info.offset]) {
		return n.outboundICMPError(packet, info, source, destination, now)
	}
	sourcePort, destinationPort := natPorts(packet, info.protocol, info.offset)
	flow := natFlow{info.protocol, source, destination, sourcePort, destinationPort}
	entry := n.forward[flow]
	if entry == nil {
		if len(n.forward) >= n.limit {
			return nil, errors.New("NAT flow limit reached")
		}
		reverse := natReverse{info.protocol, destination, destinationPort, sourcePort}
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
	if info.fragmented {
		if err := n.bindForward(natIdentity{destination, info.protocol, info.id}, entry, now); err != nil {
			return nil, err
		}
		return natRewriteFirstFragment(packet, info, true, n.address, entry.reverse.localPort)
	}
	return natRewrite(packet, info.protocol, info.offset, true, n.address, entry.reverse.localPort)
}

// outboundICMPError 只翻译与既有出站映射相关的错误；找不到归属的
// 内嵌数据报一律拒绝，不伪造端口身份。
func (n *muxNAT) outboundICMPError(packet []byte, info natInfo, source, destination netip.Addr, now time.Time) ([]byte, error) {
	embedded, err := natParseEmbedded(packet, info.offset)
	if err != nil {
		return nil, err
	}
	if embedded.fragment || !embedded.hasPorts {
		return nil, errors.New("NAT ICMP embedded unsupported")
	}
	if embedded.source != source || embedded.destination != destination {
		return nil, errors.New("NAT ICMP error embedded mismatch")
	}
	entry := n.forward[natFlow{embedded.protocol, embedded.source, embedded.destination, embedded.sourcePort, embedded.destinationPort}]
	if entry == nil {
		return nil, errors.New("NAT ICMP error unrelated")
	}
	if info.fragmented {
		if err := n.bindForward(natIdentity{destination, info.protocol, info.id}, entry, now); err != nil {
			return nil, err
		}
	}
	return natRewriteICMPError(packet, info, true, n.address, embedded, n.address, entry.reverse.localPort)
}

// inbound 只接收已存在出站映射的回包，拒绝远端主动连接和无归属流量。
func (n *muxNAT) inbound(packet []byte) ([]byte, error) {
	info, err := natLayout(packet)
	if err != nil {
		return nil, err
	}
	source, destination, _ := muxAddresses(packet)
	if destination != n.address {
		return nil, errors.New("NAT destination mismatch")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	n.expire(now)
	if info.fragment {
		// 非首片：凭 IP ID 找回入站首片绑定，只改写目的地地址。
		key := natIdentity{source, info.protocol, info.id}
		binding := n.backwardIDs[key]
		if binding.entry == nil {
			return nil, errors.New("NAT fragment without first fragment")
		}
		binding.lastSeen = now
		n.backwardIDs[key] = binding
		result := append([]byte(nil), packet...)
		natPatchAddresses(result, false, binding.entry.flow.source, packet[0]>>4 == 4)
		return result, nil
	}
	if (info.protocol == 1 || info.protocol == 58) && !icmpEchoType(info.protocol, packet[info.offset]) {
		return n.inboundICMPError(packet, info, source, now)
	}
	remotePort, localPort := natPorts(packet, info.protocol, info.offset)
	if info.protocol == 1 || info.protocol == 58 {
		localPort = remotePort
		remotePort = 0
	}
	entry := n.backward[natReverse{info.protocol, source, remotePort, localPort}]
	if entry == nil {
		return nil, errors.New("NAT reply not owned")
	}
	entry.lastSeen = now
	if info.fragmented {
		if err := n.bindBackward(natIdentity{source, info.protocol, info.id}, entry, now); err != nil {
			return nil, err
		}
		return natRewriteFirstFragment(packet, info, false, entry.flow.source, entry.flow.sourcePort)
	}
	return natRewrite(packet, info.protocol, info.offset, false, entry.flow.source, entry.flow.sourcePort)
}

// inboundICMPError 依据内嵌数据报找回既有映射；外层与内嵌身份一起还原，
// 让本地协议栈能按原始 socket 关联错误。
func (n *muxNAT) inboundICMPError(packet []byte, info natInfo, source netip.Addr, now time.Time) ([]byte, error) {
	embedded, err := natParseEmbedded(packet, info.offset)
	if err != nil {
		return nil, err
	}
	if embedded.fragment || !embedded.hasPorts {
		return nil, errors.New("NAT ICMP embedded unsupported")
	}
	if embedded.source != n.address || embedded.destination != source {
		return nil, errors.New("NAT ICMP error embedded mismatch")
	}
	entry := n.backward[natReverse{embedded.protocol, source, embedded.destinationPort, embedded.sourcePort}]
	if entry == nil {
		return nil, errors.New("NAT reply not owned")
	}
	if info.fragmented {
		if err := n.bindBackward(natIdentity{source, info.protocol, info.id}, entry, now); err != nil {
			return nil, err
		}
	}
	return natRewriteICMPError(packet, info, false, entry.flow.source, embedded, entry.flow.source, entry.flow.sourcePort)
}
