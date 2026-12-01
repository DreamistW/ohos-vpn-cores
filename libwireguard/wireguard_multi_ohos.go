//go:build openharmony

// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

/*
#include <errno.h>
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tailscale/wireguard-go/device"
	wgtun "github.com/tailscale/wireguard-go/tun"
)

// multiProbeConfig 只服务 G0 产品探针；密钥不进入状态输出。
type multiProbeConfig struct {
	ID            string `json:"id"`
	Address       string `json:"address"`
	PrivateKey    string `json:"privateKey"`
	PeerPublicKey string `json:"peerPublicKey"`
	PresharedKey  string `json:"presharedKey"`
	Endpoint      string `json:"endpoint"`
	AllowedIPs    string `json:"allowedIps"`
	Metric        uint32 `json:"metric"`
	CreatedOrder  uint64 `json:"createdOrder"`
	Keepalive     uint16 `json:"keepalive"`
	AdaptSources  bool   `json:"adaptSources"`
	// DNSDomains 是该隧道承担的域名后缀（逗号分隔），由 DNS 转发器使用。
	DNSDomains string `json:"dnsDomains"`
}

// multiProbeTunnel 持有独立设备与队列；故障不改变冻结路由归属。
type multiProbeTunnel struct {
	id             string
	address        netip.Addr
	device         *device.Device
	queue          *muxQueue
	sourceMatches  atomic.Uint64
	sourceMismatch atomic.Uint64
	dropped        atomic.Uint64
	delivered      atomic.Uint64
	adapted        atomic.Uint64
	nat            *muxNAT
}

// multiProbeManager 是唯一系统 TUN 的所有者，仅用于确认多地址转发的前置能力。
type multiProbeManager struct {
	raw        wgtun.Device
	dispatcher *muxDispatcher
	tunnels    map[string]*multiProbeTunnel
	order      []string
	replies    *muxQueue
	workers    sync.WaitGroup
	failed     atomic.Bool
	// dispatchDrops 统计无归属或无法解析的入站报文，用于区分分发层与回程层。
	dispatchDrops atomic.Uint64
	// writeBackpressure 统计 TUN 写侧短暂背压次数；持续增长说明回程拥堵。
	writeBackpressure atomic.Uint64
	writeRetries      atomic.Uint64
	writeDrops        atomic.Uint64
	writeFailed       atomic.Uint64
	writeLastErrno    atomic.Int64
	readPackets       atomic.Uint64
	repliesQueued     atomic.Uint64
	repliesTaken      atomic.Uint64
	mtu               int
	logs              multiProbeLogs
}

// multiProbeLogs 只统计日志模板出现次数，不带参数值，保证状态输出脱敏。
type multiProbeLogs struct {
	mu    sync.Mutex
	count map[string]uint64
}

func (l *multiProbeLogs) init() {
	l.count = make(map[string]uint64)
}

func (l *multiProbeLogs) add(prefix, format string) {
	if len(format) > 120 {
		format = format[:120]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.count == nil {
		l.count = make(map[string]uint64)
	}
	if _, exists := l.count[prefix+format]; !exists && len(l.count) >= 32 {
		return
	}
	l.count[prefix+format]++
}

func (l *multiProbeLogs) logger() *device.Logger {
	return &device.Logger{
		Verbosef: func(format string, args ...any) { l.add("v:", format) },
		Errorf:   func(format string, args ...any) { l.add("e:", format) },
	}
}

// multiProbeMemoryTUN 将独立 WG 实例接入管理器，绝不持有或关闭系统 fd。
type multiProbeMemoryTUN struct {
	manager *multiProbeManager
	tunnel  *multiProbeTunnel
	events  chan wgtun.Event
	once    sync.Once
}

func (t *multiProbeMemoryTUN) File() *os.File             { return nil }
func (t *multiProbeMemoryTUN) MTU() (int, error)          { return t.manager.mtu, nil }
func (t *multiProbeMemoryTUN) Name() (string, error)      { return "wg-" + t.tunnel.id, nil }
func (t *multiProbeMemoryTUN) Events() <-chan wgtun.Event { return t.events }
func (t *multiProbeMemoryTUN) BatchSize() int             { return 1 }

// Read 保留新版 wireguard-go 的 slab 前后空间，复制后释放队列持有的报文。
func (t *multiProbeMemoryTUN) Read(slab []byte, packets []wgtun.ReadPacket) (int, error) {
	if len(packets) == 0 || len(slab) < 2*wgtun.ReadPacketSpacing+t.manager.mtu {
		return 0, os.ErrInvalid
	}
	p, err := t.tunnel.queue.take()
	if err != nil {
		return 0, io.EOF
	}
	defer clear(p.bytes)
	if p.generation != 1 || len(p.bytes) > t.manager.mtu {
		return 0, os.ErrInvalid
	}
	copy(slab[wgtun.ReadPacketSpacing:], p.bytes)
	packets[0] = wgtun.ReadPacket{Offset: wgtun.ReadPacketSpacing, Size: len(p.bytes)}
	return 1, nil
}

// Write 合流前验证客户端地址；平台写入仅由管理器的唯一 writer 执行。
func (t *multiProbeMemoryTUN) Write(buffers [][]byte, offset int) (int, error) {
	for i, buffer := range buffers {
		if offset < 0 || offset >= len(buffer) {
			return i, os.ErrInvalid
		}
		p := buffer[offset:]
		_, dst, err := muxAddresses(p)
		if err != nil || dst != t.tunnel.address {
			t.tunnel.dropped.Add(1)
			continue
		}
		if t.tunnel.nat != nil {
			translated, translateErr := t.tunnel.nat.inbound(p)
			if translateErr != nil {
				t.tunnel.dropped.Add(1)
				continue
			}
			err = t.manager.replies.offer(muxPacket{t.tunnel.id, 1, translated})
			clear(translated)
			if err != nil {
				t.tunnel.dropped.Add(1)
			} else {
				t.manager.repliesQueued.Add(1)
			}
			continue
		}
		if err := t.manager.replies.offer(muxPacket{t.tunnel.id, 1, p}); err != nil {
			t.tunnel.dropped.Add(1)
		} else {
			t.manager.repliesQueued.Add(1)
		}
	}
	return len(buffers), nil
}

func (t *multiProbeMemoryTUN) Close() error {
	t.once.Do(func() { t.tunnel.queue.close(); close(t.events) })
	return nil
}

// 全局访问使用既有 WireGuard runtime mutex，与旧单隧道 ABI 互斥。
var ohosWireGuardMultiProbe *multiProbeManager

// close 先阻断所有新输入，再关闭每实例与原始 TUN 副本并等待读写退出。
func (m *multiProbeManager) close() {
	m.replies.close()
	_ = m.raw.Close()
	for _, id := range m.order {
		t := m.tunnels[id]
		t.queue.close()
		if t.device != nil {
			t.device.Close()
		}
	}
	m.workers.Wait()
}

func (m *multiProbeManager) readLoop() {
	defer m.workers.Done()
	slab := make([]byte, 2*wgtun.ReadPacketSpacing+m.mtu)
	packets := make([]wgtun.ReadPacket, 1)
	for {
		n, err := m.raw.Read(slab, packets)
		if n > 0 {
			p := packets[0]
			if p.Offset < 0 || p.Size < 0 || p.Offset > len(slab) || p.Size > len(slab)-p.Offset {
				m.failed.Store(true)
				return
			}
			id, match, dispatchErr := m.dispatcher.dispatch(slab[p.Offset : p.Offset+p.Size])
			// 出站包无论来源是否匹配都要记录下来，便于区分读取、分发与回程三段。
			m.readPackets.Add(1)
			if t := m.tunnels[id]; t != nil {
				if match {
					t.sourceMatches.Add(1)
				} else {
					t.sourceMismatch.Add(1)
				}
				if dispatchErr != nil {
					t.dropped.Add(1)
				} else if !match && t.nat != nil {
					t.adapted.Add(1)
				}
			} else if dispatchErr != nil {
				// 无归属或未解析到隧道的报文单独计数，便于区分分发层与回程层故障。
				m.dispatchDrops.Add(1)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrClosed) {
				m.failed.Store(true)
			}
			return
		}
	}
}

// writeLoop 是系统 TUN 的唯一写者。TUN 的 dup fd 是非阻塞的，
// 突发回包时 write 会返回 EAGAIN；这不是全局故障，必须短暂退避后重试，
// 否则写回通道会永久死亡并使所有隧道同时失联。
func (m *multiProbeManager) writeLoop() {
	defer m.workers.Done()
	backoff := time.Millisecond
	for {
		p, err := m.replies.take()
		if err != nil {
			return
		}
		// 取到即有出队义务，埋点区分"取不到"与"取到但写不进"。
		m.repliesTaken.Add(1)
		n, writeErr := m.raw.Write([][]byte{p.bytes}, 0)
		if writeErr != nil || n != 1 {
			m.writeLastErrno.Store(int64(errnoOf(writeErr)))
			m.writeFailed.Add(1)
			if t := m.tunnels[p.tunnelID]; t != nil {
				t.dropped.Add(1)
			}
			if isRetryableWrite(writeErr) {
				// 只有短暂背压：不丢弃、不终止写者，退避后重试同一报文。
				m.writeRetries.Add(1)
				time.Sleep(backoff)
				if backoff < 20*time.Millisecond {
					backoff *= 2
				}
				// 重新入队会造成乱序；这里直接在原地重试，故跳过 clear 并在成功后统一清理。
				for attempts := 0; attempts < 200; attempts++ {
					n, writeErr = m.raw.Write([][]byte{p.bytes}, 0)
					if writeErr == nil && n == 1 {
						break
					}
					m.writeLastErrno.Store(int64(errnoOf(writeErr)))
					time.Sleep(backoff)
				}
				if writeErr != nil || n != 1 {
					clear(p.bytes)
					m.writeDrops.Add(1)
					continue
				}
				backoff = time.Millisecond
				clear(p.bytes)
				if t := m.tunnels[p.tunnelID]; t != nil {
					t.delivered.Add(1)
				}
				continue
			}
			clear(p.bytes)
			m.writeFailed.Add(1)
			m.failed.Store(true)
			return
		}
		backoff = time.Millisecond
		clear(p.bytes)
		if t := m.tunnels[p.tunnelID]; t != nil {
			t.delivered.Add(1)
		}
	}
}

// isRetryableWrite 区分平台背压与真正的写失败。
func isRetryableWrite(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
		return true
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return errors.Is(pathErr.Err, syscall.EAGAIN) || errors.Is(pathErr.Err, syscall.EWOULDBLOCK)
	}
	return false
}

// errnoOf 提取写失败的真实 errno，只进入脱敏计数，不输出报文内容。
func errnoOf(err error) int {
	if err == nil {
		return 0
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return int(errno)
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && errors.As(pathErr.Err, &errno) {
		return int(errno)
	}
	return -1
}

// multiProbeStatus 是严格脱敏白名单，绝不输出完整 IpcGet 或配置 JSON。
func multiProbeStatus() string {
	type tunnelStatus struct {
		ID              string `json:"id"`
		LastHandshakeAt int64  `json:"lastHandshakeAt"`
		SourceMatches   uint64 `json:"sourceMatches"`
		SourceMismatch  uint64 `json:"sourceMismatch"`
		SourceAdapted   uint64 `json:"sourceAdapted"`
		Dropped         uint64 `json:"dropped"`
		Delivered       uint64 `json:"delivered"`
	}
	type report struct {
		Running bool              `json:"running"`
		Failed  bool              `json:"failed"`
		Tunnels []tunnelStatus    `json:"tunnels"`
		Logs    map[string]uint64 `json:"logs,omitempty"`
	}
	r := report{Tunnels: []tunnelStatus{}}
	if m := ohosWireGuardMultiProbe; m != nil {
		r.Running = true
		r.Failed = m.failed.Load()
		m.logs.mu.Lock()
		if len(m.logs.count) > 0 {
			r.Logs = make(map[string]uint64, len(m.logs.count))
			for key, value := range m.logs.count {
				r.Logs[key] = value
			}
		}
		m.logs.mu.Unlock()
		for _, id := range m.order {
			t := m.tunnels[id]
			last := int64(0)
			if ipc, err := t.device.IpcGet(); err == nil {
				for _, line := range strings.Split(ipc, "\n") {
					if value, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
						last, _ = strconv.ParseInt(value, 10, 64)
					}
				}
			}
			r.Tunnels = append(r.Tunnels, tunnelStatus{id, last * 1000, t.sourceMatches.Load(), t.sourceMismatch.Load(), t.adapted.Load(), t.dropped.Load(), t.delivered.Load()})
		}
	}
	encoded, _ := json.Marshal(r)
	return string(encoded)
}

// startMultiProbe 在 reader 启动前验证全部输入；失败释放所有已创建设备。
// endpoints 与 configs 按索引对齐，空串表示该隧道 endpoint 解析失败：
// 隧道不创建设备、不安装路由，ID 通过 excluded 返回给会话层标记 configError；
// 全部解析失败时无可用路由目标，整会话明确失败。
func startMultiProbe(fd, mtu int, configs []multiProbeConfig, endpoints []string) (result *multiProbeManager, excluded []string, err error) {
	// 单隧道产品会话合法：attach 允许 1 条，mux 分发器对单目标通用；
	// 多探针时代的“至少两条”门槛会拒绝所有单选隧道连接。
	if len(configs) < 1 || len(configs) > 16 {
		return nil, nil, errors.New("invalid tunnel count")
	}
	if len(endpoints) != len(configs) {
		return nil, nil, errors.New("inconsistent endpoint input")
	}
	routes := []muxRoute{}
	targets := []muxTarget{}
	m := &multiProbeManager{mtu: mtu, tunnels: make(map[string]*multiProbeTunnel)}
	for index, c := range configs {
		// 产品隧道 ID 是 36 字符 UUID；探针使用 t1/shape 短 ID，两者都必须通过。
		if len(c.ID) < 1 || len(c.ID) > 64 {
			return nil, nil, errors.New("invalid tunnel ID")
		}
		for _, r := range c.ID {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return nil, nil, errors.New("invalid tunnel ID")
			}
		}
		address, e := netip.ParsePrefix(c.Address)
		if e != nil {
			return nil, nil, e
		}
		prefixes, e := normalizeWireGuardAllowedIPs(c.AllowedIPs)
		if e != nil {
			return nil, nil, e
		}
		if endpoints[index] == "" {
			// 解析失败的隧道仍须语法合法（上面已校验），但不进入本轮：
			// 配置等待用户修改，路由不得黑洞进死隧道队列。
			excluded = append(excluded, c.ID)
			continue
		}
		queue, _ := newMuxQueue(64)
		m.tunnels[c.ID] = &multiProbeTunnel{id: c.ID, address: address.Addr(), queue: queue}
		if c.AdaptSources {
			m.tunnels[c.ID].nat, err = newMuxNAT(address.Addr(), 4096)
			if err != nil {
				return nil, nil, err
			}
		}
		m.order = append(m.order, c.ID)
		targets = append(targets, muxTarget{c.ID, 1, address.Addr(), queue})
		for _, p := range prefixes {
			prefix, _ := netip.ParsePrefix(p)
			routes = append(routes, muxRoute{prefix, c.ID, c.Metric, c.CreatedOrder})
		}
	}
	if len(targets) == 0 {
		return nil, excluded, errEndpointResolveFailed
	}
	m.dispatcher, err = newMuxDispatcher(routes, targets)
	if err != nil {
		return nil, nil, err
	}
	m.dispatcher.adapt = func(target muxTarget, packet []byte) ([]byte, error) {
		t := m.tunnels[target.id]
		if t.nat != nil {
			return t.nat.outbound(packet)
		}
		source, _, parseErr := muxAddresses(packet)
		if parseErr != nil {
			return nil, parseErr
		}
		if source != target.address {
			return nil, errors.New("source adaptation required")
		}
		return append([]byte(nil), packet...), nil
	}
	m.raw, err = wgtun.NewOpenHarmonyFromFD(fd, mtu)
	if err != nil {
		return nil, nil, err
	}
	m.replies, _ = newMuxQueue(128)
	defer func() {
		if err != nil {
			m.close()
		}
	}()
	for index, c := range configs {
		if endpoints[index] == "" {
			continue
		}
		private, e := wireGuardKeyHex(c.PrivateKey, "private", false)
		if e != nil {
			return nil, nil, e
		}
		public, e := wireGuardKeyHex(c.PeerPublicKey, "public", false)
		if e != nil {
			return nil, nil, e
		}
		psk, e := wireGuardKeyHex(c.PresharedKey, "psk", true)
		if e != nil {
			return nil, nil, e
		}
		t := m.tunnels[c.ID]
		memory := &multiProbeMemoryTUN{manager: m, tunnel: t, events: make(chan wgtun.Event, 1)}
		memory.events <- wgtun.EventUp
		t.device = device.NewDevice(memory, newOHOSWireGuardBind(), m.logs.logger())
		configuration := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nreplace_allowed_ips=true\n", private, public, psk, endpoints[index])
		prefixes, _ := normalizeWireGuardAllowedIPs(c.AllowedIPs)
		for _, p := range prefixes {
			configuration += "allowed_ip=" + p + "\n"
		}
		configuration += fmt.Sprintf("persistent_keepalive_interval=%d\n\n", c.Keepalive)
		if err = t.device.IpcSet(configuration); err != nil {
			return nil, nil, err
		}
		if err = t.device.Up(); err != nil {
			return nil, nil, err
		}
	}
	m.workers.Add(2)
	go m.readLoop()
	go m.writeLoop()
	return m, excluded, nil
}

//export TsnetWireGuardMultiProbeStart
func TsnetWireGuardMultiProbeStart(fd C.int, mtu C.int, input *C.char, buf *C.char, buflen C.size_t) C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	if ohosWireGuardRuntime.device != nil || ohosWireGuardMultiProbe != nil {
		return writeSessionStartFailure(buf, buflen, C.EBUSY, "session already running")
	}
	if input == nil {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, "missing session input")
	}
	raw := C.GoString(input)
	if len(raw) > 65536 {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, "session input too large")
	}
	var configs []multiProbeConfig
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&configs); err != nil {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, sessionConfigFailureReason(err))
	}
	if decoder.Decode(new(interface{})) != io.EOF {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, "invalid session input")
	}
	defer func() {
		for i := range configs {
			configs[i].PrivateKey = ""
			configs[i].PresharedKey = ""
		}
	}()
	values := make([]string, len(configs))
	for i, c := range configs {
		values[i] = c.Endpoint
	}
	endpoints, resolveErr := resolveSessionEndpoints(values)
	if resolveErr != nil {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, sessionStartFailureReason(resolveErr))
	}
	m, excluded, err := startMultiProbe(int(fd), int(mtu), configs, endpoints)
	if err != nil {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, sessionStartFailureReason(err))
	}
	// 探针路径没有会话状态层；解析失败隧道不进入探针状态输出，仅记录日志计数。
	_ = excluded
	ohosWireGuardMultiProbe = m
	if result := copyCString(buf, buflen, multiProbeStatus()); result != 0 {
		m.close()
		ohosWireGuardMultiProbe = nil
		return result
	}
	return 0
}

//export TsnetWireGuardMultiProbeStatus
func TsnetWireGuardMultiProbeStatus(buf *C.char, buflen C.size_t) C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	return copyCString(buf, buflen, multiProbeStatus())
}

//export TsnetWireGuardMultiProbeStop
func TsnetWireGuardMultiProbeStop() C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	if m := ohosWireGuardMultiProbe; m != nil {
		m.close()
		ohosWireGuardMultiProbe = nil
	}
	return 0
}
