//go:build !openharmony

// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
)

func fixedJitter(value float64) func() float64 {
	return func() float64 { return value }
}

func sessionConfigs(ids ...string) []sessionTunnelConfig {
	configs := make([]sessionTunnelConfig, 0, len(ids))
	for i, id := range ids {
		configs = append(configs, sessionTunnelConfig{
			ID:      id,
			Address: "198.51.100." + strconv.Itoa(i+1) + "/32",
		})
	}
	return configs
}

func TestSessionAttachRejectsInvalid(t *testing.T) {
	m := newSessionManager()
	if err := m.attach(nil); err == nil {
		t.Fatal("empty tunnel set accepted")
	}
	if err := m.attach([]sessionTunnelConfig{{ID: "a", Address: "192.0.2.2/32"},
		{ID: "a", Address: "192.0.2.3/32"}}); err == nil {
		t.Fatal("duplicate tunnel id accepted")
	}
	if err := m.attach([]sessionTunnelConfig{{ID: "", Address: "192.0.2.2/32"}}); err == nil {
		t.Fatal("empty tunnel id accepted")
	}
	if err := m.attach([]sessionTunnelConfig{{ID: "a", Address: "not-an-address"}}); err == nil {
		t.Fatal("invalid address accepted")
	}
	if err := m.attach(sessionConfigs("a", "b", "c")); err != nil {
		t.Fatal(err)
	}
	if got := m.summary(); got != phaseStarting {
		t.Fatalf("summary %q, want starting", got)
	}
}

func TestSessionReadinessRequiresAllTunnels(t *testing.T) {
	m := newSessionManager()
	if err := m.attach(sessionConfigs("a", "b")); err != nil {
		t.Fatal(err)
	}
	m.ready("a", time.UnixMilli(1000))
	if got := m.summary(); got != phaseStarting {
		t.Fatalf("partial readiness reported %q", got)
	}
	m.ready("b", time.UnixMilli(1200))
	if got := m.summary(); got != phaseReady {
		t.Fatalf("summary %q, want ready", got)
	}
	// 更旧的握手回报不得让时间回退。
	m.ready("a", time.UnixMilli(500))
	snapshot := m.snapshot()
	var report struct {
		Tunnels []struct {
			ID            string `json:"id"`
			LastHandshake int64  `json:"lastHandshakeAt"`
		} `json:"tunnels"`
	}
	if err := json.Unmarshal([]byte(snapshot), &report); err != nil {
		t.Fatal(err)
	}
	if report.Tunnels[0].LastHandshake != 1000 {
		t.Fatalf("handshake clock regressed to %d", report.Tunnels[0].LastHandshake)
	}
}

func TestSessionFailureIsIsolated(t *testing.T) {
	base := time.Unix(1000, 0)
	m := newSessionManager()
	m.now = func() time.Time { return base }
	if err := m.attach(sessionConfigs("a", "b", "c")); err != nil {
		t.Fatal(err)
	}
	m.ready("a", base)
	m.ready("b", base)
	m.ready("c", base)
	m.fail("b", "socket-error", fixedJitter(0.5))
	if got := m.summary(); got != phaseRetrying {
		t.Fatalf("summary %q, want retrying", got)
	}
	if due := m.due(); len(due) != 0 {
		t.Fatalf("retry became due before backoff: %v", due)
	}
	base = base.Add(sessionRetryMax)
	due := m.due()
	if len(due) != 1 || due[0] != "b" {
		t.Fatalf("due %v, want [b]", due)
	}
	m.retried("b")
	if got := m.summary(); got != phaseStarting {
		t.Fatalf("summary after retry %q", got)
	}
}

func TestSessionBackoffBounds(t *testing.T) {
	low := sessionBackoff(1, fixedJitter(0))
	mid := sessionBackoff(3, fixedJitter(0.5))
	high := sessionBackoff(30, fixedJitter(1))
	if low < sessionRetryBase {
		t.Fatalf("backoff %v below base", low)
	}
	if mid <= low {
		t.Fatalf("backoff did not grow: %v <= %v", mid, low)
	}
	if high > sessionRetryMax {
		t.Fatalf("backoff %v above cap", high)
	}
	if high < sessionRetryBase {
		t.Fatalf("capped backoff %v below base", high)
	}
}

func TestSessionConfigErrorNeverRetries(t *testing.T) {
	m := newSessionManager()
	if err := m.attach(sessionConfigs("a", "b")); err != nil {
		t.Fatal(err)
	}
	m.ready("a", time.UnixMilli(1))
	m.configError("b", "config-error")
	if got := m.summary(); got != phaseConfigError {
		t.Fatalf("summary %q, want configError", got)
	}
	time.Sleep(2 * time.Millisecond)
	if due := m.due(); len(due) != 0 {
		t.Fatalf("config error scheduled a retry: %v", due)
	}
}

func TestSessionHandshakeStaleMarksTunnel(t *testing.T) {
	m := newSessionManager()
	if err := m.attach(sessionConfigs("a")); err != nil {
		t.Fatal(err)
	}
	start := time.UnixMilli(10_000_000)
	// 设备上报的真实握手毫秒（略早于当前时间）。
	m.handshakeReport("a", start.Add(-5*time.Second).UnixMilli(), start)
	if got := m.summary(); got != phaseReady {
		t.Fatalf("summary %q, want ready", got)
	}
	// 阈值内的重复旧回报：不推进时钟、不改相位。
	m.handshakeReport("a", start.Add(-5*time.Second).UnixMilli(), start.Add(60*time.Second))
	if got := m.summary(); got != phaseReady {
		t.Fatalf("in-window report changed phase to %q", got)
	}
	// 超过 sessionHandshakeStale 无新握手 → retrying + handshake-timeout，
	// 且不进入重试队列（恢复由真实握手驱动，不由重试机械驱动）。
	m.handshakeReport("a", 9_000_000, start.Add(181*time.Second))
	if got := m.summary(); got != phaseRetrying {
		t.Fatalf("stale handshake left summary %q, want retrying", got)
	}
	snapshot := m.snapshot()
	if !strings.Contains(snapshot, `"phase":"retrying"`) ||
		!strings.Contains(snapshot, `"lastError":"handshake-timeout"`) {
		t.Fatalf("stale snapshot missing retrying/timeout: %s", snapshot)
	}
	if due := m.due(); len(due) != 0 {
		t.Fatalf("stale handshake scheduled retries: %v", due)
	}
	// 恢复握手：回到 ready 并清除错误。
	m.handshakeReport("a", 11_000_000, start.Add(200*time.Second))
	if got := m.summary(); got != phaseReady {
		t.Fatalf("recovery left summary %q, want ready", got)
	}
	if strings.Contains(m.snapshot(), `"lastError":"handshake-timeout"`) {
		t.Fatal("recovery did not clear the stale error")
	}
}

func TestSessionStartTimeoutMarksUnstarted(t *testing.T) {
	m := newSessionManager()
	base := time.UnixMilli(10_000_000)
	m.now = func() time.Time { return base }
	if err := m.attach(sessionConfigs("a", "b")); err != nil {
		t.Fatal(err)
	}
	// a 在窗口内握手，b 始终未握手。
	m.handshakeReport("a", base.Add(-2*time.Second).UnixMilli(), base)
	// 窗口内：不标记。
	m.markStartTimeouts(base.Add(sessionStartHandshakeTimeout - time.Second))
	snapshot := m.snapshot()
	if strings.Contains(snapshot, `"lastError":"start-timeout"`) {
		t.Fatalf("start timeout marked inside the wait window: %s", snapshot)
	}
	// 窗口结束：b 标记 start-timeout，a 不受影响；不进入重试队列。
	m.markStartTimeouts(base.Add(sessionStartHandshakeTimeout + time.Second))
	snapshot = m.snapshot()
	if !strings.Contains(snapshot, `"lastError":"start-timeout"`) {
		t.Fatalf("unstarted tunnel not marked after the wait window: %s", snapshot)
	}
	if !strings.Contains(snapshot, `"phase":"ready"`) {
		t.Fatalf("ready tunnel disturbed by start timeout: %s", snapshot)
	}
	if due := m.due(); len(due) != 0 {
		t.Fatalf("start timeout scheduled retries: %v", due)
	}
	// b 之后真实握手到达即回 ready 清错。
	m.handshakeReport("b", base.Add(time.Second).UnixMilli(), base.Add(20*time.Second))
	if got := m.summary(); got != phaseReady {
		t.Fatalf("late handshake did not recover: %q", got)
	}
	if strings.Contains(m.snapshot(), `"lastError":"start-timeout"`) {
		t.Fatal("recovery did not clear the start-timeout error")
	}
}

func TestSessionStopRejectsLateCallbacks(t *testing.T) {
	m := newSessionManager()
	if err := m.attach(sessionConfigs("a", "b")); err != nil {
		t.Fatal(err)
	}
	m.fail("a", "socket-error", fixedJitter(0.5))
	generation := m.stopAll()
	if generation == 0 {
		t.Fatal("stop must advance the generation")
	}
	if got := m.summary(); got != phaseStopped {
		t.Fatalf("summary %q, want stopped", got)
	}
	if due := m.due(); len(due) != 0 {
		t.Fatalf("stopped session scheduled retries: %v", due)
	}
	m.retried("a")
	m.ready("a", time.UnixMilli(9))
	m.fail("b", "socket-error", fixedJitter(0.5))
	snapshot := m.snapshot()
	if strings.Contains(snapshot, `"phase":"ready"`) || strings.Contains(snapshot, `"phase":"retrying"`) {
		t.Fatalf("late callbacks revived a stopped tunnel: %s", snapshot)
	}
}

func TestSessionSnapshotRedactsSecrets(t *testing.T) {
	m := newSessionManager()
	configs := sessionConfigs("a", "b")
	configs[0].PrivateKey = "kTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	configs[0].PresharedKey = "pTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
	if err := m.attach(configs); err != nil {
		t.Fatal(err)
	}
	m.fail("a", "raw socket failure with endpoint 192.0.2.1:1234", fixedJitter(0.5))
	snapshot := m.snapshot()
	if strings.Contains(snapshot, configs[0].PrivateKey) || strings.Contains(snapshot, configs[0].PresharedKey) {
		t.Fatalf("snapshot leaked key material: %s", snapshot)
	}
	if strings.Contains(snapshot, "192.0.2.1") || strings.Contains(snapshot, "socket failure") {
		t.Fatalf("snapshot leaked raw error text: %s", snapshot)
	}
	if !strings.Contains(snapshot, `"lastError":"unclassified"`) {
		t.Fatalf("unclassified error not normalized: %s", snapshot)
	}
	if !strings.Contains(snapshot, `"abi":3`) {
		t.Fatalf("snapshot missing abi: %s", snapshot)
	}
}

// TestSessionStartFailureClassification 锁定白名单分类：静态校验错误原样
// 透出，未知错误只报类别，json 错误按类型归类，不向 ABI 边界泄漏原文。
func TestSessionStartFailureClassification(t *testing.T) {
	known := []string{"invalid tunnel count", "duplicate tunnel id",
		"endpoint must be an IP address and port", "endpoint resolve failed", "invalid session input"}
	for _, reason := range known {
		if got := sessionStartFailureReason(errors.New(reason)); got != reason {
			t.Fatalf("known reason %q mapped to %q", reason, got)
		}
	}
	if got := sessionStartFailureReason(errors.New("private must be a 32-byte base64 key")); got != "private must be a 32-byte base64 key" {
		t.Fatalf("key format reason mapped to %q", got)
	}
	if got := sessionStartFailureReason(errors.New("listen udp4 :51820: cannot allocate memory")); got != "core-start-failed" {
		t.Fatalf("runtime error leaked raw text: %q", got)
	}
	if got := sessionStartFailureReason(nil); got != "" {
		t.Fatalf("nil error mapped to %q", got)
	}
	var broken interface{}
	if err := json.NewDecoder(strings.NewReader(`{"a" 1}`)).Decode(&broken); err == nil {
		t.Fatal("expected broken json")
	} else if got := sessionConfigFailureReason(err); got != "invalid-session-json" {
		t.Fatalf("syntax error classified as %q", got)
	}
	var typed map[string]int
	if err := json.Unmarshal([]byte(`{"a":"x"}`), &typed); err == nil {
		t.Fatal("expected type error")
	} else if got := sessionConfigFailureReason(err); got != "invalid-session-config" {
		t.Fatalf("type error classified as %q", got)
	}
	if got := sessionConfigFailureReason(errInvalidSessionInput); got != "invalid session input" {
		t.Fatalf("trailing data classified as %q", got)
	}
	payload := sessionStartFailureJSON(22, "invalid tunnel count")
	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(payload), &decoded); err != nil {
		t.Fatalf("failure JSON not valid: %v", err)
	}
	if decoded["abi"] != float64(3) || decoded["running"] != false ||
		decoded["code"] != float64(22) || decoded["codeName"] != "EINVAL" ||
		decoded["error"] != "invalid tunnel count" {
		t.Fatalf("unexpected failure payload: %s", payload)
	}
	if errnoName(16) != "EBUSY" || errnoName(22) != "EINVAL" || errnoName(42) != "UNKNOWN" {
		t.Fatal("errno name mapping drifted")
	}
}

// TestParseEndpointHostPort 锁定 endpoint 拆分规则：IP 与域名统一入口，
// 语法错误是确定性配置错误，必须立即硬失败。
func TestParseEndpointHostPort(t *testing.T) {
	valid := map[string]struct {
		host string
		port uint16
	}{
		"192.0.2.1:51820":     {"192.0.2.1", 51820},
		"example.com:51820":   {"example.com", 51820},
		"Example.COM:443":     {"Example.COM", 443},
		"a-b.example.co:1":    {"a-b.example.co", 1},
		"[2001:db8::1]:51820": {"2001:db8::1", 51820},
		" wg.example.com:9 ":  {"wg.example.com", 9},
	}
	for input, want := range valid {
		host, port, err := parseEndpointHostPort(input)
		if err != nil || host != want.host || port != want.port {
			t.Fatalf("parse %q -> (%q,%d,%v), want (%q,%d)", input, host, port, err, want.host, want.port)
		}
	}
	invalid := []string{
		"", " ", "192.0.2.1", "example.com", ":51820", "192.0.2.1:",
		"example.com:0", "example.com:65536", "example.com:99999",
		"example.com:abc", "example.com:-1",
		"[1.2.3.4]:51820", "[2001:db8::1]:0", "[2001:db8::1]", "[2001:db8::1]:",
		"[2001:db8::1%eth0]:51820", "[::ffff:1.2.3.4]:51820",
		"::1:51820", "2001:db8::1:51820",
		"-a.example.com", "a-.example.com", "a.-b.example.com", "ab-.example.com",
		"example.com.", ".example.com", "a..b.example.com",
		"例子.com:51820", "host_name.example.com:51820", "host!.example.com:51820",
		strings.Repeat("a", 64) + ".example.com:51820",
		strings.Repeat("a", 254) + ":51820",
	}
	for _, input := range invalid {
		if _, _, err := parseEndpointHostPort(input); err == nil {
			t.Fatalf("invalid endpoint accepted: %q", input)
		} else if err.Error() != endpointInvalidReason {
			t.Fatalf("endpoint %q rejected with wrong reason %q", input, err.Error())
		}
	}
}

// TestResolveEndpointCandidates 锁定候选排序：IPv4 优先，4-in-6 unmap，
// 失败与超时返回 nil，不向调用方泄漏解析器错误细节。
func TestResolveEndpointCandidates(t *testing.T) {
	previous := sessionEndpointResolver
	t.Cleanup(func() { sessionEndpointResolver = previous })
	v6 := netip.MustParseAddr("2001:db8::10")
	v4 := netip.MustParseAddr("192.0.2.1")
	mapped := netip.AddrFrom16(netip.MustParseAddr("192.0.2.2").As16())
	sessionEndpointResolver = func(host string) ([]netip.Addr, error) {
		if host != "wg.example.com" {
			return nil, errors.New("unexpected host")
		}
		return []netip.Addr{v6, v4, mapped}, nil
	}
	addrs := resolveEndpointCandidates("wg.example.com", time.Second)
	if len(addrs) != 3 || !addrs[0].Is4() || !addrs[1].Is4() || addrs[2].Is4() {
		t.Fatalf("candidate order not IPv4-first: %v", addrs)
	}
	sessionEndpointResolver = func(host string) ([]netip.Addr, error) {
		return nil, errors.New("resolver down")
	}
	if addrs := resolveEndpointCandidates("wg.example.com", time.Second); addrs != nil {
		t.Fatalf("resolver failure returned candidates: %v", addrs)
	}
	if addrs := resolveEndpointCandidates("wg.example.com", time.Millisecond); addrs != nil {
		t.Fatalf("resolver timeout returned candidates: %v", addrs)
	}
	// 迟到的解析结果不得 panic：超时后丢弃，通道带 1 缓冲。
	sessionEndpointResolver = func(host string) ([]netip.Addr, error) {
		time.Sleep(50 * time.Millisecond)
		return []netip.Addr{v4}, nil
	}
	if addrs := resolveEndpointCandidates("wg.example.com", time.Millisecond); addrs != nil {
		t.Fatalf("late resolution leaked into candidates: %v", addrs)
	}
	time.Sleep(80 * time.Millisecond)
}

// TestResolveSessionEndpoints 锁定并发解析契约：IP 直接归一化，域名走
// 注入解析器（IPv4 优先），失败索引为空串，语法错误硬失败。
func TestResolveSessionEndpoints(t *testing.T) {
	previous := sessionEndpointResolver
	t.Cleanup(func() { sessionEndpointResolver = previous })
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::10")
	sessionEndpointResolver = func(host string) ([]netip.Addr, error) {
		switch host {
		case "ok.example.com":
			return []netip.Addr{v6, v4}, nil
		default:
			return nil, errors.New("resolver down")
		}
	}
	endpoints, err := resolveSessionEndpoints([]string{
		"203.0.113.1:51820", "ok.example.com:51820", "down.example.com:51820",
	})
	if err != nil {
		t.Fatal(err)
	}
	if endpoints[0] != "203.0.113.1:51820" {
		t.Fatalf("IP endpoint changed: %q", endpoints[0])
	}
	if endpoints[1] != "192.0.2.1:51820" {
		t.Fatalf("domain endpoint did not pick IPv4: %q", endpoints[1])
	}
	if endpoints[2] != "" {
		t.Fatalf("failed resolution produced an endpoint: %q", endpoints[2])
	}
	if _, err := resolveSessionEndpoints([]string{"203.0.113.1:51820", "bad host:1"}); err == nil ||
		err.Error() != endpointInvalidReason {
		t.Fatalf("syntax error not hard-failed: %v", err)
	}
}

// TestSessionConfigErrorProjection 锁定部分成功投影：被剔除隧道的
// configError 必须出现在按状态顺序展开的快照里，计数为空视为存活。
func TestSessionConfigErrorProjection(t *testing.T) {
	m := newSessionManager()
	if err := m.attach(sessionConfigs("a", "b")); err != nil {
		t.Fatal(err)
	}
	m.ready("a", time.UnixMilli(1000))
	m.configError("b", endpointResolveFailedReason)
	summary, generation, order, health := m.sessionSnapshot()
	if summary != phaseConfigError || generation != 0 {
		t.Fatalf("summary %q generation %d, want configError/0", summary, generation)
	}
	if len(order) != 2 || order[0] != "a" || order[1] != "b" {
		t.Fatalf("snapshot order %v missing config error tunnel", order)
	}
	if health["b"].Phase != phaseConfigError || health["b"].LastError != endpointResolveFailedReason {
		t.Fatalf("config error projection drifted: %+v", health["b"])
	}
	if health["a"].Phase != phaseReady {
		t.Fatalf("ready tunnel disturbed: %+v", health["a"])
	}
	// configError 不受启动等待窗影响，也不进入重试队列。
	m.markStartTimeouts(time.Now().Add(time.Hour))
	summaryAfter, _, _, _ := m.sessionSnapshot()
	if summaryAfter != phaseConfigError {
		t.Fatalf("summary %q after start timeout window", summaryAfter)
	}
	if due := m.due(); len(due) != 0 {
		t.Fatalf("config error scheduled retries: %v", due)
	}
}
