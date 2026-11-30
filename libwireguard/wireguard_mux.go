// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sort"
	"sync"
)

// muxRoute 保存不可变的路由归属；隧道故障不会删除路由或触发备用接管。
type muxRoute struct {
	prefix       netip.Prefix
	tunnelID     string
	metric       uint32
	createdOrder uint64
}

// muxPacket 保留隧道及代次，防止旧实例回包写入新会话。
type muxPacket struct {
	tunnelID   string
	generation uint64
	bytes      []byte
}

var errMuxClosed = errors.New("WireGuard packet queue closed")
var errMuxBackpressure = errors.New("WireGuard packet queue full")
var errMuxPacket = errors.New("invalid IP packet")

// muxQueue 是有界非阻塞投递队列；一条隧道拥塞不能卡住其他隧道。
type muxQueue struct {
	mu      sync.Mutex
	packets chan muxPacket
	done    chan struct{}
	closed  bool
}

func newMuxQueue(capacity int) (*muxQueue, error) {
	if capacity < 1 || capacity > 4096 {
		return nil, errors.New("invalid packet queue capacity")
	}
	return &muxQueue{packets: make(chan muxPacket, capacity), done: make(chan struct{})}, nil
}

// offer 复制数据所有权；调用方可在返回后重用 slab。
func (q *muxQueue) offer(packet muxPacket) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return errMuxClosed
	}
	copyPacket := packet
	copyPacket.bytes = append([]byte(nil), packet.bytes...)
	select {
	case q.packets <- copyPacket:
		return nil
	default:
		clear(copyPacket.bytes)
		return errMuxBackpressure
	}
}

// take 优先拒绝关闭队列，关闭时不继续转发积压流量。
func (q *muxQueue) take() (muxPacket, error) {
	select {
	case <-q.done:
		return muxPacket{}, errMuxClosed
	default:
	}
	select {
	case <-q.done:
		return muxPacket{}, errMuxClosed
	case packet := <-q.packets:
		q.mu.Lock()
		closed := q.closed
		q.mu.Unlock()
		if closed {
			clear(packet.bytes)
			return muxPacket{}, errMuxClosed
		}
		return packet, nil
	}
}

// depth 返回当前挂起报文数与容量，用于区分"队列满"与"写者阻塞"。
func (q *muxQueue) depth() (int, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.packets), cap(q.packets)
}
func (q *muxQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	close(q.done)
	for {
		select {
		case packet := <-q.packets:
			clear(packet.bytes)
		default:
			return
		}
	}
}

// muxRoutes 创建冻结路由表，拒绝不稳定的创建序号和重复身份。
func muxRoutes(routes []muxRoute) ([]muxRoute, error) {
	result := append([]muxRoute(nil), routes...)
	identities := make(map[string]uint64)
	orders := make(map[uint64]string)
	for i := range result {
		r := &result[i]
		if !r.prefix.IsValid() || r.prefix.Addr().Is4In6() || r.tunnelID == "" || r.createdOrder == 0 {
			return nil, errors.New("invalid WireGuard route")
		}
		if order, exists := identities[r.tunnelID]; exists && order != r.createdOrder {
			return nil, errors.New("inconsistent tunnel order")
		}
		if id, exists := orders[r.createdOrder]; exists && id != r.tunnelID {
			return nil, errors.New("duplicate tunnel order")
		}
		identities[r.tunnelID], orders[r.createdOrder] = r.createdOrder, r.tunnelID
		r.prefix = r.prefix.Masked()
	}
	sort.SliceStable(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.prefix.Bits() != b.prefix.Bits() {
			return a.prefix.Bits() > b.prefix.Bits()
		}
		if a.metric != b.metric {
			return a.metric < b.metric
		}
		return a.createdOrder < b.createdOrder
	})
	return result, nil
}

// muxLookup 只选择配置归属，不接受健康状态作为排序输入。
func muxLookup(routes []muxRoute, destination netip.Addr) string {
	for _, route := range routes {
		if route.prefix.Contains(destination) {
			return route.tunnelID
		}
	}
	return ""
}

// muxTarget 只持有一条隧道的发送队列和地址，不能借用其他隧道的源地址。
type muxTarget struct {
	id         string
	generation uint64
	address    netip.Addr
	queue      *muxQueue
}

// muxDispatcher 冻结一轮配置；路由选择、状态隔离与平台 TUN 的读写解耦。
type muxDispatcher struct {
	routes  []muxRoute
	targets map[string]muxTarget
	adapt   func(muxTarget, []byte) ([]byte, error)
}

// newMuxDispatcher 在任何 reader 启动前完整校验配置，避免部分有效的路由表上线。
func newMuxDispatcher(routes []muxRoute, targets []muxTarget) (*muxDispatcher, error) {
	frozen, err := muxRoutes(routes)
	if err != nil {
		return nil, err
	}
	d := &muxDispatcher{routes: frozen, targets: make(map[string]muxTarget)}
	for _, target := range targets {
		if target.id == "" || target.generation == 0 || !target.address.IsValid() || target.address.Is4In6() || target.queue == nil {
			return nil, errors.New("invalid WireGuard target")
		}
		if _, exists := d.targets[target.id]; exists {
			return nil, errors.New("duplicate WireGuard target")
		}
		d.targets[target.id] = target
	}
	for _, route := range frozen {
		if _, exists := d.targets[route.tunnelID]; !exists {
			return nil, errors.New("route target missing")
		}
	}
	return d, nil
}

// dispatch 在 G0 明确报告源地址不匹配；未经验证前绝不暗中改写报文头。
// 返回的身份只用于脱敏计数，包内容不得写入诊断日志。
func (d *muxDispatcher) dispatch(packet []byte) (id string, sourceMatches bool, err error) {
	source, destination, err := muxAddresses(packet)
	if err != nil {
		return "", false, err
	}
	id = muxLookup(d.routes, destination)
	if id == "" {
		return "", false, errors.New("WireGuard route not found")
	}
	target := d.targets[id]
	if d.adapt != nil {
		adapted, adaptErr := d.adapt(target, packet)
		if adaptErr != nil {
			return id, source == target.address, adaptErr
		}
		defer clear(adapted)
		return id, source == target.address, target.queue.offer(muxPacket{id, target.generation, adapted})
	}
	if source != target.address {
		return id, false, errors.New("WireGuard source adaptation required")
	}
	return id, true, target.queue.offer(muxPacket{id, target.generation, packet})
}

// muxAddresses 严格读取原始 IP 包，避免畸形长度或 Ethernet 数据误入隧道。
func muxAddresses(packet []byte) (source, destination netip.Addr, err error) {
	if len(packet) == 0 {
		return source, destination, errMuxPacket
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return source, destination, errMuxPacket
		}
		header := int(packet[0]&15) * 4
		if header < 20 || header > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
			return source, destination, errMuxPacket
		}
		source = netip.AddrFrom4([4]byte(packet[12:16]))
		destination = netip.AddrFrom4([4]byte(packet[16:20]))
	case 6:
		if len(packet) < 40 || int(binary.BigEndian.Uint16(packet[4:6]))+40 != len(packet) {
			return source, destination, errMuxPacket
		}
		source = netip.AddrFrom16([16]byte(packet[8:24]))
		destination = netip.AddrFrom16([16]byte(packet[24:40]))
	default:
		return source, destination, errMuxPacket
	}
	return source, destination, nil
}
