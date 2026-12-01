// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

// 会话级契约（阶段、退避、批量状态）不依赖 cgo 或平台 fd，
// 因此同时参与 openharmony 产品构建与主机测试，避免两套语义漂移。

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const sessionABI = 3
const sessionMaxTunnels = 16
const sessionRetryBase = time.Second
const sessionRetryMax = time.Minute
const sessionStartBudget = 30 * time.Second

// sessionHandshakeStale 是“握手丢失”判定窗口：持久 keepalive 下健康隧道的
// 重握手间隔约为 120–180s，超过该窗口没有任何新握手视为该隧道握手失败。
// 判定只影响状态投影，不改变路由归属；恢复握手后自动回到就绪。
const sessionHandshakeStale = 3 * time.Minute

// sessionStartHandshakeTimeout 是启动等待窗：与 ArkTS 引擎的
// HANDSHAKE_TIMEOUT_MS(15s) 对齐。窗口结束时仍未握手的隧道标记
// start-timeout（部分成功语义：其余已就绪隧道不受影响），之后真实握手
// 到达即回 ready 清错。
const sessionStartHandshakeTimeout = 15 * time.Second

// errInvalidSessionInput 与 ABI 的 EINVAL 对齐，供严格解析拒绝尾随数据。
var errInvalidSessionInput = errors.New("invalid session input")

// sessionNowMillis 返回会话使用的统一时钟，便于 ABI 层注入毫秒时间。
func sessionNowMillis() time.Time {
	return time.UnixMilli(time.Now().UnixMilli())
}

// endpointInvalidReason 与 endpointResolveFailedReason 是 endpoint 校验的
// 两条白名单原因：前者为语法/端口错误（确定性配置错误），后者为域名解析
// 失败（环境性错误，单隧道 configError，不拖垮其他隧道）。两者都必须是
// 静态字符串，绝不携带域名、地址或系统错误原文。
const (
	endpointInvalidReason       = "endpoint must be an IP address and port"
	endpointResolveFailedReason = "endpoint resolve failed"
)

// endpointResolveTimeout 限制单个域名的解析等待；getaddrinfo 本身无超时，
// 超时后放弃等待，迟到的解析结果被丢弃。
const endpointResolveTimeout = 3 * time.Second

var errEndpointResolveFailed = errors.New(endpointResolveFailedReason)

// sessionEndpointResolver 由平台文件注入（openharmony 下为 libc getaddrinfo）；
// 主机测试直接赋值替换。nil 表示当前平台无可用解析器。
var sessionEndpointResolver func(host string) ([]netip.Addr, error)

// validEndpointDomain 按 RFC 1123 校验 ASCII 域名：总长 ≤253，每个标签
// 1–63 字符，仅字母数字与内部连字符，标签不以连字符开头或结尾。
func validEndpointDomain(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// parseEndpointHostPort 把 endpoint 拆成 host 与端口：IP 字面量原样返回，
// 域名做 ASCII 语法校验；端口必须为 1–65535。括号形式仅接受 IPv6 字面量。
func parseEndpointHostPort(value string) (string, uint16, error) {
	value = strings.TrimSpace(value)
	invalid := func() (string, uint16, error) { return "", 0, errors.New(endpointInvalidReason) }
	if value == "" {
		return invalid()
	}
	parsePort := func(text string) (uint16, bool) {
		if len(text) < 1 || len(text) > 5 {
			return 0, false
		}
		port := 0
		for i := 0; i < len(text); i++ {
			c := text[i]
			if c < '0' || c > '9' {
				return 0, false
			}
			port = port*10 + int(c-'0')
		}
		if port < 1 || port > 65535 {
			return 0, false
		}
		return uint16(port), true
	}
	if strings.HasPrefix(value, "[") {
		bracket := strings.Index(value, "]")
		if bracket <= 1 || bracket+1 >= len(value) || value[bracket+1] != ':' {
			return invalid()
		}
		host := value[1:bracket]
		port, ok := parsePort(value[bracket+2:])
		if !ok {
			return invalid()
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return invalid()
		}
		return host, port, nil
	}
	separator := strings.LastIndex(value, ":")
	if separator <= 0 || strings.Index(value, ":") != separator {
		return invalid()
	}
	port, ok := parsePort(value[separator+1:])
	if !ok {
		return invalid()
	}
	host := value[:separator]
	if _, err := netip.ParseAddr(host); err == nil {
		return host, port, nil
	}
	if validEndpointDomain(host) {
		return host, port, nil
	}
	return invalid()
}

// preferIPv4Endpoint 稳定排序候选地址：IPv4 在前（只接受真实 v4 与其
// 4-in-6 映射的 unmap 形式），其余 IPv6 保持原相对顺序。
func preferIPv4Endpoint(addrs []netip.Addr) []netip.Addr {
	ordered := make([]netip.Addr, 0, len(addrs))
	v6 := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		if addr.Is4() {
			ordered = append(ordered, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	return append(ordered, v6...)
}

// resolveEndpointCandidates 解析域名并返回 IPv4 优先的候选地址；
// 失败、超时或无解析器时返回 nil。并发下超时只放弃等待，不取消 cgo。
// 解析器在启动 goroutine 前捕获为局部值，避免迟到读取与测试替换竞争。
func resolveEndpointCandidates(host string, timeout time.Duration) []netip.Addr {
	resolver := sessionEndpointResolver
	if resolver == nil {
		return nil
	}
	type resolution struct {
		addrs []netip.Addr
	}
	done := make(chan resolution, 1)
	go func() {
		addrs, err := resolver(host)
		if err == nil && len(addrs) > 0 {
			done <- resolution{addrs: preferIPv4Endpoint(addrs)}
		}
	}()
	select {
	case result := <-done:
		return result.addrs
	case <-time.After(timeout):
		return nil
	}
}

// resolveSessionEndpoints 并发解析全部 endpoint，返回按输入索引对齐的
// "IP:端口" 归一化结果；解析失败的索引为空串，由调用方决定隧道去留。
// 语法/端口错误是确定性配置错误，立即硬失败，不进入部分成功路径。
func resolveSessionEndpoints(values []string) ([]string, error) {
	endpoints := make([]string, len(values))
	var wg sync.WaitGroup
	for index, value := range values {
		host, port, err := parseEndpointHostPort(value)
		if err != nil {
			return nil, err
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			endpoints[index] = netip.AddrPortFrom(addr.Unmap(), port).String()
			continue
		}
		wg.Add(1)
		go func(index int, host string, port uint16) {
			defer wg.Done()
			if addrs := resolveEndpointCandidates(host, endpointResolveTimeout); len(addrs) > 0 {
				endpoints[index] = netip.AddrPortFrom(addrs[0], port).String()
			}
		}(index, host, port)
	}
	wg.Wait()
	return endpoints, nil
}

// sessionTunnelConfig 是产品配置的白名单投影；私钥只在启动时使用，不进入状态。
type sessionTunnelConfig struct {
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
	DNSDomains    string `json:"dnsDomains"`
}

// sessionPhase 与 ArkTS 监督器使用同一套阶段名，避免两处语义漂移。
const (
	phaseStarting          = "starting"
	phaseAwaitingHandshake = "awaitingHandshake"
	phaseReady             = "ready"
	phaseRetrying          = "retrying"
	phaseConfigError       = "configError"
	phaseStopped           = "stopped"
)

// sessionTunnel 保存每条隧道的独立状态；故障只影响自身条目。
type sessionTunnel struct {
	id            string
	phase         string
	attempt       int
	nextRetryAt   time.Time
	lastHandshake atomic.Int64
	lastError     string
	startedAt     time.Time
}

// sessionManager 是一个会话的快照来源，状态输出严格脱敏。
type sessionManager struct {
	mu         sync.Mutex
	generation uint64
	stopped    bool
	tunnels    map[string]*sessionTunnel
	order      []string
	now        func() time.Time
}

func newSessionManager() *sessionManager {
	return &sessionManager{tunnels: make(map[string]*sessionTunnel), now: time.Now}
}

// attach 校验隧道集合并冻结顺序；重复 ID 或空集合明确拒绝。
func (m *sessionManager) attach(configs []sessionTunnelConfig) error {
	if len(configs) == 0 || len(configs) > sessionMaxTunnels {
		return errors.New("invalid tunnel count")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return errors.New("session already stopped")
	}
	m.tunnels = make(map[string]*sessionTunnel, len(configs))
	m.order = m.order[:0]
	for _, c := range configs {
		if c.ID == "" {
			return errors.New("invalid tunnel id")
		}
		if _, exists := m.tunnels[c.ID]; exists {
			return errors.New("duplicate tunnel id")
		}
		if !validSessionAddress(c.Address) {
			return errors.New("invalid tunnel address")
		}
		t := &sessionTunnel{id: c.ID, phase: phaseStarting, startedAt: m.now()}
		m.tunnels[c.ID] = t
		m.order = append(m.order, c.ID)
	}
	return nil
}

// validSessionAddress 只接受单播前缀地址，拒绝 4-in-6 与非法前缀。
func validSessionAddress(value string) bool {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return false
	}
	return !prefix.Addr().Is4In6()
}

// retryDelay 计算指数退避；抖动由调用方注入，保证主机测试可断言边界。
func sessionBackoff(attempt int, jitter func() float64) time.Duration {
	exponent := attempt
	if exponent < 1 {
		exponent = 1
	}
	if exponent > 16 {
		exponent = 16
	}
	raw := sessionRetryBase << uint(exponent-1)
	if raw > sessionRetryMax {
		raw = sessionRetryMax
	}
	spread := float64(raw) * 0.2
	value := float64(raw) - spread + jitter()*spread*2
	if value < float64(sessionRetryBase) {
		value = float64(sessionRetryBase)
	}
	if value > float64(sessionRetryMax) {
		value = float64(sessionRetryMax)
	}
	return time.Duration(value)
}

// fail 把单条隧道转入重试；其他隧道状态与路由归属保持不变。
func (m *sessionManager) fail(id string, detail string, jitter func() float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	t, ok := m.tunnels[id]
	if !ok {
		return
	}
	t.attempt++
	t.phase = phaseRetrying
	t.lastError = detail
	t.nextRetryAt = m.now().Add(sessionBackoff(t.attempt, jitter))
}

// ready 只推进握手时间，重复或更旧的回报不会让时间回退。
func (m *sessionManager) ready(id string, handshakeAt time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	t, ok := m.tunnels[id]
	if !ok {
		return
	}
	t.phase = phaseReady
	t.attempt = 0
	t.nextRetryAt = time.Time{}
	t.lastError = ""
	if ms := handshakeAt.UnixMilli(); ms > t.lastHandshake.Load() {
		t.lastHandshake.Store(ms)
	}
}

// markStartTimeouts 把超过启动等待窗仍未握手的隧道标记为 start-timeout
// （部分成功语义）：只影响从未握手的隧道，已就绪隧道不受影响；不排重试，
// 之后真实握手到达即回 ready 清错。startedAt 由 attach 记录。
func (m *sessionManager) markStartTimeouts(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	for _, id := range m.order {
		t := m.tunnels[id]
		if t.lastHandshake.Load() != 0 || t.phase == phaseConfigError {
			continue
		}
		if t.startedAt.Add(sessionStartHandshakeTimeout).After(now) {
			continue
		}
		if t.phase == phaseRetrying && t.lastError == "start-timeout" {
			continue
		}
		t.phase = phaseRetrying
		t.lastError = "start-timeout"
		t.nextRetryAt = time.Time{}
	}
}

// handshakeReport 投影设备上报的真实握手毫秒：仅当时间推进才视为新握手，
// 重复或更旧的回报不刷新时钟。已有握手且停滞超过 sessionHandshakeStale 时，
// 该隧道转入重试态并记录 handshake-timeout（不进入重试队列，恢复即清除）；
// 从未握手的隧道不参与停滞判定，由会话启动预算负责。
func (m *sessionManager) handshakeReport(id string, handshakeAtMillis int64, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	t, ok := m.tunnels[id]
	if !ok {
		return
	}
	if handshakeAtMillis > t.lastHandshake.Load() {
		t.phase = phaseReady
		t.attempt = 0
		t.nextRetryAt = time.Time{}
		t.lastError = ""
		t.lastHandshake.Store(handshakeAtMillis)
		return
	}
	last := t.lastHandshake.Load()
	if last > 0 && (t.phase == phaseReady || t.phase == phaseAwaitingHandshake) &&
		time.UnixMilli(last).Add(sessionHandshakeStale).Before(now) {
		t.phase = phaseRetrying
		t.lastError = "handshake-timeout"
		t.nextRetryAt = time.Time{}
	}
}

// configError 明确不排重试，等待用户断开后修改配置。
func (m *sessionManager) configError(id string, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	t, ok := m.tunnels[id]
	if !ok {
		return
	}
	t.phase = phaseConfigError
	t.lastError = detail
	t.nextRetryAt = time.Time{}
}

// due 返回到期可重试的隧道；配置错误与已就绪隧道永不返回。
func (m *sessionManager) due() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return nil
	}
	now := m.now()
	ready := make([]string, 0, len(m.order))
	for _, id := range m.order {
		t := m.tunnels[id]
		if t.phase != phaseRetrying || t.nextRetryAt.IsZero() {
			continue
		}
		if !t.nextRetryAt.After(now) {
			ready = append(ready, id)
		}
	}
	return ready
}

// retried 在重试被接受后回到等待握手，保留计数用于下一次退避。
func (m *sessionManager) retried(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	t, ok := m.tunnels[id]
	if !ok || t.phase != phaseRetrying {
		return
	}
	t.phase = phaseAwaitingHandshake
	t.nextRetryAt = time.Time{}
}

// stopAll 递增代次并停止全部隧道，迟到回调随后被拒绝。
func (m *sessionManager) stopAll() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopped = true
	m.generation++
	for _, id := range m.order {
		t := m.tunnels[id]
		t.phase = phaseStopped
		t.nextRetryAt = time.Time{}
	}
	return m.generation
}

// summary 只有全部就绪才返回就绪，故障与配置错误不会被静默吞掉。
func (m *sessionManager) summary() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return phaseStopped
	}
	if len(m.order) == 0 {
		return phaseStarting
	}
	ready := 0
	retrying := 0
	configErr := 0
	for _, id := range m.order {
		switch m.tunnels[id].phase {
		case phaseReady:
			ready++
		case phaseRetrying:
			retrying++
		case phaseConfigError:
			configErr++
		}
	}
	switch {
	case configErr > 0:
		return phaseConfigError
	case ready == len(m.order):
		return phaseReady
	case retrying > 0:
		return phaseRetrying
	default:
		return phaseStarting
	}
}

// snapshot 是严格白名单状态输出：不含私钥、PSK、完整配置或日志原文。
func (m *sessionManager) snapshot() string {
	type tunnelState struct {
		ID            string `json:"id"`
		Phase         string `json:"phase"`
		Attempt       int    `json:"attempt"`
		LastHandshake int64  `json:"lastHandshakeAt"`
		LastError     string `json:"lastError,omitempty"`
	}
	type report struct {
		ABI        int           `json:"abi"`
		Running    bool          `json:"running"`
		Stopped    bool          `json:"stopped"`
		Summary    string        `json:"summary"`
		Generation uint64        `json:"generation"`
		Tunnels    []tunnelState `json:"tunnels"`
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := report{ABI: sessionABI, Running: !m.stopped, Stopped: m.stopped,
		Summary: m.summaryLocked(), Generation: m.generation, Tunnels: []tunnelState{}}
	for _, id := range m.order {
		t := m.tunnels[id]
		r.Tunnels = append(r.Tunnels, tunnelState{ID: t.id, Phase: t.phase, Attempt: t.attempt,
			LastHandshake: t.lastHandshake.Load(), LastError: sanitizeSessionError(t.lastError)})
	}
	encoded, _ := json.Marshal(r)
	return string(encoded)
}

func (m *sessionManager) summaryLocked() string {
	if m.stopped {
		return phaseStopped
	}
	if len(m.order) == 0 {
		return phaseStarting
	}
	ready, retrying, configErr := 0, 0, 0
	for _, id := range m.order {
		switch m.tunnels[id].phase {
		case phaseReady:
			ready++
		case phaseRetrying:
			retrying++
		case phaseConfigError:
			configErr++
		}
	}
	switch {
	case configErr > 0:
		return phaseConfigError
	case ready == len(m.order):
		return phaseReady
	case retrying > 0:
		return phaseRetrying
	default:
		return phaseStarting
	}
}

// tunnelHealth 是单条隧道的会话健康投影，供 ABI 层合并计数输出。
type tunnelHealth struct {
	Phase         string
	Attempt       int
	LastHandshake int64
	LastError     string
}

// sessionSnapshot 返回当前代次与每隧道阶段，供 ABI 层组合计数输出。
// 顺序包含全部已 attach 隧道：启动时因 endpoint 解析失败被剔除的隧道
// 也必须在状态投影中出现，否则 UI 无法呈现其 configError。
func (m *sessionManager) sessionSnapshot() (string, uint64, []string, map[string]tunnelHealth) {
	m.mu.Lock()
	defer m.mu.Unlock()
	health := make(map[string]tunnelHealth, len(m.order))
	for _, id := range m.order {
		t := m.tunnels[id]
		health[id] = tunnelHealth{Phase: t.phase, Attempt: t.attempt, LastHandshake: t.lastHandshake.Load(),
			LastError: sanitizeSessionError(t.lastError)}
	}
	return m.summaryLocked(), m.generation, append([]string(nil), m.order...), health
}

// sessionStartKnownReasons 白名单会话启动校验错误：全部为静态字符串，
// 不含配置内容、地址或密钥材料，可安全通过 ABI 边界进入错误弹窗。
// 新增启动期错误必须显式加入该表；未登记错误只报类别不透原文。
var sessionStartKnownReasons = map[string]bool{
	"invalid session input":                   true,
	"invalid tunnel count":                    true,
	"session already stopped":                 true,
	"invalid tunnel id":                       true,
	"duplicate tunnel id":                     true,
	"invalid tunnel address":                  true,
	"invalid tunnel ID":                       true,
	"source adaptation required":              true,
	"invalid packet queue capacity":           true,
	"invalid WireGuard route":                 true,
	"inconsistent tunnel order":               true,
	"duplicate tunnel order":                  true,
	"invalid WireGuard target":                true,
	"duplicate WireGuard target":              true,
	"route target missing":                    true,
	"AllowedIPs is empty":                     true,
	"AllowedIPs must contain IP CIDRs":        true,
	"endpoint must be an IP address and port": true,
	"endpoint resolve failed":                 true,
}

// sessionStartFailureReason 对启动错误做稳定分类（对齐官方客户端
// BackendException.Reason 的做法）：白名单命中透出原因，未知错误只报类别。
func sessionStartFailureReason(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if sessionStartKnownReasons[message] {
		return message
	}
	if strings.HasSuffix(message, " must be a 32-byte base64 key") {
		return message
	}
	return "core-start-failed"
}

// sessionConfigFailureReason 分类会话配置解析错误：json 语法错误与
// 未知字段错误可能携带输入衍生文本，一律按类别透出，不透原文。
func sessionConfigFailureReason(err error) string {
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return "invalid-session-json"
	}
	if errors.Is(err, errInvalidSessionInput) {
		return "invalid session input"
	}
	return "invalid-session-config"
}

// errnoName 映射常见启动失败 errno 的稳定名称；未知码返回 UNKNOWN。
func errnoName(code int) string {
	switch code {
	case 1:
		return "EPERM"
	case 2:
		return "ENOENT"
	case 5:
		return "EIO"
	case 11:
		return "EAGAIN"
	case 12:
		return "ENOMEM"
	case 13:
		return "EACCES"
	case 16:
		return "EBUSY"
	case 22:
		return "EINVAL"
	case 28:
		return "ENOSPC"
	case 98:
		return "EADDRINUSE"
	case 99:
		return "EADDRNOTAVAIL"
	case 101:
		return "ENETUNREACH"
	default:
		return "UNKNOWN"
	}
}

// sessionStartFailureJSON 组装启动失败状态 JSON：结构与成功快照一致，
// 附带稳定 codeName 与白名单错误原因，供 NAPI 层在失败时原样返回。
func sessionStartFailureJSON(code int, reason string) string {
	return fmt.Sprintf(`{"abi":3,"running":false,"summary":"stopped","tunnels":[],"code":%d,"codeName":%q,"error":%q}`,
		code, errnoName(code), reason)
}

// sanitizeSessionError 只保留稳定错误码，避免原始错误文本泄漏敏感信息。
func sanitizeSessionError(detail string) string {
	switch detail {
	case "start-timeout", "handshake-timeout", "socket-error", "network-down", "config-error",
		"endpoint resolve failed":
		return detail
	case "":
		return ""
	default:
		return "unclassified"
	}
}
