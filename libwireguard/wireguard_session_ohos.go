//go:build openharmony

// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

// 产品多隧道会话 ABI：与 G2 探针共用同一 mux/NAT 运行时，
// 但导出命名与状态语义面向产品，供 HomoXnetVpnExtension 独立驱动。
// 输入输出版本化，错误只返回固定码，绝不回传密钥或原始配置。

/*
#include <errno.h>
*/
import "C"

import (
	"encoding/json"
	"io"
	"strings"
	"time"
)

// sessionABIVersion 是产品多隧道 ABI 版本，变更输入/输出结构时必须递增。
const sessionABIVersion = 3

// sessionRuntime 包住 mux 管理器并叠加会话级健康状态。
// 管理器持有唯一的系统 TUN reader/writer，状态只做投影，不改变路由归属。
type sessionRuntime struct {
	manager *multiProbeManager
	state   *sessionManager
}

var ohosWireGuardSession *sessionRuntime

// sessionStart 在 reader 启动前完整校验输入，失败释放全部已创建资源。
// 域名 endpoint 在此统一解析：语法错误硬失败；解析失败隧道被剔除并标记
// configError（等待用户修改配置，不自动重试），其余隧道正常启动。
func sessionStart(fd, mtu int, configs []multiProbeConfig) (*sessionRuntime, error) {
	projected := make([]sessionTunnelConfig, 0, len(configs))
	for _, c := range configs {
		projected = append(projected, sessionTunnelConfig{
			ID:            c.ID,
			Address:       c.Address,
			PrivateKey:    c.PrivateKey,
			PeerPublicKey: c.PeerPublicKey,
			PresharedKey:  c.PresharedKey,
			Endpoint:      c.Endpoint,
			AllowedIPs:    c.AllowedIPs,
			Metric:        c.Metric,
			CreatedOrder:  c.CreatedOrder,
			Keepalive:     c.Keepalive,
			AdaptSources:  c.AdaptSources,
			DNSDomains:    c.DNSDomains,
		})
	}
	state := newSessionManager()
	if err := state.attach(projected); err != nil {
		return nil, err
	}
	values := make([]string, len(configs))
	for i, c := range configs {
		values[i] = c.Endpoint
	}
	endpoints, resolveErr := resolveSessionEndpoints(values)
	if resolveErr != nil {
		return nil, resolveErr
	}
	manager, excluded, err := startMultiProbe(fd, mtu, configs, endpoints)
	if err != nil {
		return nil, err
	}
	for _, id := range excluded {
		state.configError(id, endpointResolveFailedReason)
	}
	return &sessionRuntime{manager: manager, state: state}, nil
}

// close 先停止会话代次再释放运行时，保证迟到的状态写入被拒绝。
func (s *sessionRuntime) close() {
	if s == nil {
		return
	}
	if s.state != nil {
		s.state.stopAll()
	}
	if s.manager != nil {
		s.manager.close()
	}
}

// lastHandshakeMillis 读取 wireguard-go 上报的握手秒级时间并换算为毫秒。
func (t *multiProbeTunnel) lastHandshakeMillis() int64 {
	if t.device == nil {
		return 0
	}
	ipc, err := t.device.IpcGet()
	if err != nil {
		return 0
	}
	var seconds int64
	for _, line := range strings.Split(ipc, "\n") {
		value, ok := strings.CutPrefix(line, "last_handshake_time_sec=")
		if !ok {
			continue
		}
		parsed := int64(0)
		valid := value != ""
		for _, r := range value {
			if r < '0' || r > '9' {
				valid = false
				break
			}
			parsed = parsed*10 + int64(r-'0')
		}
		if valid {
			seconds = parsed
		}
	}
	return seconds * 1000
}

// syncTunnelHealth 把运行时的握手事实投影到会话状态，不改变路由归属。
// 投影使用设备上报的真实握手毫秒（仅推进时视为新握手），不用轮询时间伪造；
// 握手停滞超过 sessionHandshakeStale 的隧道被标记 handshake-timeout。
func (s *sessionRuntime) syncTunnelHealth(now time.Time) {
	if s == nil || s.manager == nil || s.state == nil {
		return
	}
	for _, id := range s.manager.order {
		if ms := s.manager.tunnels[id].lastHandshakeMillis(); ms > 0 {
			s.state.handshakeReport(id, ms, now)
		}
	}
	// 启动等待窗结束仍未握手的隧道标记 start-timeout（部分成功语义）。
	s.state.markStartTimeouts(now)
	for _, id := range s.state.due() {
		s.state.retried(id)
	}
}

// sessionStatus 合并运行时计数与会话健康状态，输出严格脱敏白名单。
func sessionStatus(s *sessionRuntime) string {
	type tunnelState struct {
		ID              string `json:"id"`
		Phase           string `json:"phase"`
		Attempt         int    `json:"attempt"`
		LastHandshakeAt int64  `json:"lastHandshakeAt"`
		LastError       string `json:"lastError,omitempty"`
		// 计数仅用于数据面断言，不含报文内容。
		SourceMatches  uint64 `json:"sourceMatches"`
		SourceMismatch uint64 `json:"sourceMismatch"`
		SourceAdapted  uint64 `json:"sourceAdapted"`
		Dropped        uint64 `json:"dropped"`
		Delivered      uint64 `json:"delivered"`
	}
	type report struct {
		ABI               int           `json:"abi"`
		Running           bool          `json:"running"`
		Failed            bool          `json:"failed"`
		Summary           string        `json:"summary"`
		Generation        uint64        `json:"generation"`
		DispatchDrops     uint64        `json:"dispatchDrops"`
		WriteBackpressure uint64        `json:"writeBackpressure"`
		WriteRetries      uint64        `json:"writeRetries"`
		WriteDrops        uint64        `json:"writeDrops"`
		WriteLastErrno    int64         `json:"writeLastErrno"`
		ReadPackets       uint64        `json:"readPackets"`
		RepliesQueued     uint64        `json:"repliesQueued"`
		RepliesTaken      uint64        `json:"repliesTaken"`
		WriteFailed       uint64        `json:"writeFailed"`
		QueueDepth        int           `json:"queueDepth"`
		QueueCapacity     int           `json:"queueCapacity"`
		Tunnels           []tunnelState `json:"tunnels"`
	}
	r := report{ABI: sessionABIVersion, Tunnels: []tunnelState{}}
	if s == nil || s.manager == nil || s.state == nil {
		r.Summary = phaseStopped
		encoded, _ := json.Marshal(r)
		return string(encoded)
	}
	summary, generation, order, health := s.state.sessionSnapshot()
	r.Running = true
	r.Failed = s.manager.failed.Load()
	r.DispatchDrops = s.manager.dispatchDrops.Load()
	r.WriteBackpressure = s.manager.writeBackpressure.Load()
	r.WriteRetries = s.manager.writeRetries.Load()
	r.WriteDrops = s.manager.writeDrops.Load()
	r.WriteFailed = s.manager.writeFailed.Load()
	r.WriteLastErrno = s.manager.writeLastErrno.Load()
	r.ReadPackets = s.manager.readPackets.Load()
	r.RepliesQueued = s.manager.repliesQueued.Load()
	r.RepliesTaken = s.manager.repliesTaken.Load()
	if depth, capacity := s.manager.replies.depth(); true {
		r.QueueDepth = depth
		r.QueueCapacity = capacity
	}
	r.Summary = summary
	r.Generation = generation
	for _, id := range order {
		h, ok := health[id]
		if !ok {
			h.Phase = phaseStarting
		}
		last := int64(0)
		var sourceMatches, sourceMismatch, sourceAdapted, dropped, delivered uint64
		if t, live := s.manager.tunnels[id]; live {
			last = t.lastHandshakeMillis()
			if h.LastHandshake > last {
				last = h.LastHandshake
			}
			sourceMatches = t.sourceMatches.Load()
			sourceMismatch = t.sourceMismatch.Load()
			sourceAdapted = t.adapted.Load()
			dropped = t.dropped.Load()
			delivered = t.delivered.Load()
		}
		r.Tunnels = append(r.Tunnels, tunnelState{
			ID: id, Phase: h.Phase, Attempt: h.Attempt, LastHandshakeAt: last, LastError: h.LastError,
			SourceMatches: sourceMatches, SourceMismatch: sourceMismatch,
			SourceAdapted: sourceAdapted, Dropped: dropped, Delivered: delivered,
		})
	}
	encoded, _ := json.Marshal(r)
	return string(encoded)
}

// parseSessionConfigs 严格解析白名单字段，未知字段直接拒绝。
func parseSessionConfigs(raw string) ([]multiProbeConfig, error) {
	var configs []multiProbeConfig
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&configs); err != nil {
		return nil, err
	}
	if decoder.Decode(new(interface{})) != io.EOF {
		return nil, errInvalidSessionInput
	}
	return configs, nil
}

// writeSessionStartFailure 把白名单失败 JSON 写入输出缓冲并返回原错误码；
// NAPI 层检测到 buf 非空即原样透传，ABI 签名与返回码语义不变。
func writeSessionStartFailure(buf *C.char, buflen C.size_t, code C.int, reason string) C.int {
	copyCString(buf, buflen, sessionStartFailureJSON(int(code), reason))
	return code
}

//export TsnetWireGuardSessionStart
func TsnetWireGuardSessionStart(fd C.int, mtu C.int, input *C.char, buf *C.char, buflen C.size_t) C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	if ohosWireGuardRuntime.device != nil || ohosWireGuardMultiProbe != nil || ohosWireGuardSession != nil {
		return writeSessionStartFailure(buf, buflen, C.EBUSY, "session already running")
	}
	if input == nil {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, "missing session input")
	}
	raw := C.GoString(input)
	if len(raw) > 65536 {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, "session input too large")
	}
	configs, err := parseSessionConfigs(raw)
	if err != nil {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, sessionConfigFailureReason(err))
	}
	defer func() {
		for i := range configs {
			configs[i].PrivateKey = ""
			configs[i].PresharedKey = ""
		}
	}()
	session, err := sessionStart(int(fd), int(mtu), configs)
	if err != nil {
		return writeSessionStartFailure(buf, buflen, C.EINVAL, sessionStartFailureReason(err))
	}
	ohosWireGuardSession = session
	if result := copyCString(buf, buflen, sessionStatus(session)); result != 0 {
		session.close()
		ohosWireGuardSession = nil
		return result
	}
	return 0
}

//export TsnetWireGuardSessionStatus
func TsnetWireGuardSessionStatus(buf *C.char, buflen C.size_t) C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	if ohosWireGuardSession != nil {
		ohosWireGuardSession.syncTunnelHealth(sessionNowMillis())
	}
	return copyCString(buf, buflen, sessionStatus(ohosWireGuardSession))
}

//export TsnetWireGuardSessionStop
func TsnetWireGuardSessionStop() C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	if session := ohosWireGuardSession; session != nil {
		session.close()
		ohosWireGuardSession = nil
	}
	return 0
}
