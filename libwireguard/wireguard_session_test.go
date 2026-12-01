//go:build !openharmony

// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/json"
	"errors"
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
			Address: "10.99." + string(rune('1'+i)) + ".2/32",
		})
	}
	return configs
}

func TestSessionAttachRejectsInvalid(t *testing.T) {
	m := newSessionManager()
	if err := m.attach(nil); err == nil {
		t.Fatal("empty tunnel set accepted")
	}
	if err := m.attach([]sessionTunnelConfig{{ID: "a", Address: "10.0.0.2/32"},
		{ID: "a", Address: "10.0.0.3/32"}}); err == nil {
		t.Fatal("duplicate tunnel id accepted")
	}
	if err := m.attach([]sessionTunnelConfig{{ID: "", Address: "10.0.0.2/32"}}); err == nil {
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
		"endpoint must be an IP address and port", "invalid session input"}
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
