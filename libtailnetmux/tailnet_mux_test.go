// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func TestTailnetSameCanonicalAddressUsesDistinctLeases(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	queueB := mustTailnetProfile(t, mux, "b")
	canonical := netip.MustParseAddr("100.64.0.8")
	first, err := mux.Lease("a", "node-a", canonical)
	if err != nil {
		t.Fatal(err)
	}
	second, err := mux.Lease("b", "node-b", canonical)
	if err != nil {
		t.Fatal(err)
	}
	if first.Effective == second.Effective || first.Effective.Compare(second.Effective) >= 0 {
		t.Fatalf("leases = %s %s", first.Effective, second.Effective)
	}
	again, err := mux.Lease("a", "node-a", canonical)
	if err != nil || again.Effective != first.Effective {
		t.Fatalf("lease changed: %v %s", err, again.Effective)
	}
	packet := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), first.Effective, 40000, 80, []byte("alpha"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("forward = %+v %v", result, err)
	}
	delivered, err := queueA.Take()
	if err != nil {
		t.Fatal(err)
	}
	source, destination, err := tailnetEndpoints(delivered)
	if err != nil || source != netip.MustParseAddr("100.64.0.1") || destination != canonical {
		t.Fatalf("translated = %s -> %s (%v)", source, destination, err)
	}
	select {
	case unexpected := <-queueB.packets:
		t.Fatalf("other profile received %x", unexpected)
	default:
	}
}

func TestTailnetProfileChurnDoesNotReplaceSystemTun(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	lease, err := mux.Lease("a", "node-a", netip.MustParseAddr("100.64.0.8"))
	if err != nil {
		t.Fatal(err)
	}
	mustTailnetProfile(t, mux, "b")
	if _, err := mux.Lease("b", "node-b", netip.MustParseAddr("100.64.0.8")); err != nil {
		t.Fatal(err)
	}
	if err := mux.RemoveProfile("b"); err != nil {
		t.Fatal(err)
	}
	if mux.TunGeneration() != 0 {
		t.Fatal("profile churn replaced system TUN")
	}
	result, err := mux.FromHost(tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), lease.Effective, 40000, 80, []byte("alive")))
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("healthy profile = %+v %v", result, err)
	}
	if _, err := queueA.Take(); err != nil {
		t.Fatal(err)
	}
	reply := tailnetUDPPacket(t, netip.MustParseAddr("100.64.0.8"), netip.MustParseAddr("100.64.0.1"), 80, 40000, []byte("alive"))
	translated, err := mux.FromProfile("a", reply)
	if err != nil {
		t.Fatal(err)
	}
	source, destination, _ := tailnetEndpoints(translated)
	if source != lease.Effective || destination != netip.MustParseAddr("100.127.0.1") {
		t.Fatalf("reply = %s -> %s", source, destination)
	}
	mux.ReplaceSystemTun()
	if mux.TunGeneration() != 1 {
		t.Fatal("explicit replacement was not recorded")
	}
}

func TestTailnetRouteConflictPauseAndUnroute(t *testing.T) {
	mux := NewTailnetMux()
	mustTailnetProfile(t, mux, "a")
	mustTailnetProfile(t, mux, "b")
	prefix := netip.MustParsePrefix("198.51.100.0/24")
	if err := mux.SetRoutes([]TailnetRoute{{"a", prefix}, {"b", prefix}}, nil, "", false); err != nil {
		t.Fatal(err)
	}
	if conflicts := mux.Conflicts(); len(conflicts) != 1 || conflicts[0] != prefix {
		t.Fatalf("conflicts = %v", conflicts)
	}
	packet := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), netip.MustParseAddr("198.51.100.9"), 40000, 80, []byte("wait"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetPause {
		t.Fatalf("pause = %+v %v", result, err)
	}
	if counters := mux.RouteCounters(prefix); counters.Paused != 1 || counters.Forwarded != 0 || counters.Unrouted != 0 || counters.Dropped != 0 {
		t.Fatalf("pause counters = %+v", counters)
	}
	if err := mux.SetRoutes([]TailnetRoute{{"a", prefix}, {"b", prefix}}, []TailnetChoice{{Prefix: prefix, Unroute: true}}, "", false); err != nil {
		t.Fatal(err)
	}
	result, err = mux.FromHost(packet)
	if err != nil || result.Action != TailnetHostRoute {
		t.Fatalf("unroute = %+v %v", result, err)
	}
	if counters := mux.RouteCounters(prefix); counters.Unrouted != 1 || counters.Forwarded != 0 || counters.Paused != 0 || counters.Dropped != 0 {
		t.Fatalf("unroute counters = %+v", counters)
	}
	if mux.TunGeneration() != 0 {
		t.Fatal("route decision replaced system TUN")
	}
}

func TestTailnetRouteCountersArePrefixScopedAndReset(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	mustTailnetProfile(t, mux, "b")
	conflictPrefix := netip.MustParsePrefix("198.51.100.0/24")
	otherPrefix := netip.MustParsePrefix("203.0.113.0/24")
	routes := []TailnetRoute{{"a", conflictPrefix}, {"b", conflictPrefix}, {"a", otherPrefix}}
	conflictPacket := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"),
		netip.MustParseAddr("198.51.100.9"), 40000, 80, []byte("conflict"))
	otherPacket := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"),
		netip.MustParseAddr("203.0.113.8"), 40001, 80, []byte("other"))
	if err := mux.SetRoutes(routes, nil, "", false); err != nil {
		t.Fatal(err)
	}
	result, err := mux.FromHost(conflictPacket)
	if err != nil || result.Action != TailnetPause {
		t.Fatalf("conflict pause = %+v %v", result, err)
	}
	if counters := mux.RouteCounters(conflictPrefix); counters.Paused != 1 {
		t.Fatalf("conflict counters = %+v", counters)
	}
	if counters := mux.RouteCounters(otherPrefix); counters != (TailnetRouteCounters{}) {
		t.Fatalf("other prefix changed during conflict pause = %+v", counters)
	}
	result, err = mux.FromHost(otherPacket)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("other route = %+v %v", result, err)
	}
	if _, err := queueA.Take(); err != nil {
		t.Fatal(err)
	}
	if counters := mux.RouteCounters(conflictPrefix); counters.Paused != 1 || counters.Forwarded != 0 {
		t.Fatalf("other route changed conflict counters = %+v", counters)
	}
	if counters := mux.RouteCounters(otherPrefix); counters.Forwarded != 1 {
		t.Fatalf("other route counters = %+v", counters)
	}

	if err := mux.SetRoutes(routes, []TailnetChoice{{Prefix: conflictPrefix, Profile: "a"}}, "", false); err != nil {
		t.Fatal(err)
	}
	if counters := mux.RouteCounters(conflictPrefix); counters != (TailnetRouteCounters{}) {
		t.Fatalf("route generation did not reset counters = %+v", counters)
	}
	result, err = mux.FromHost(conflictPacket)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("chosen route = %+v %v", result, err)
	}
	if _, err := queueA.Take(); err != nil {
		t.Fatal(err)
	}
	if counters := mux.RouteCounters(conflictPrefix); counters.Forwarded != 1 || counters.Paused != 0 {
		t.Fatalf("chosen route counters = %+v", counters)
	}
	if counters := mux.RouteCounters(otherPrefix); counters != (TailnetRouteCounters{}) {
		t.Fatalf("unrelated prefix changed after choice = %+v", counters)
	}
	result, err = mux.FromHost(otherPacket)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("other route after choice = %+v %v", result, err)
	}
	if _, err := queueA.Take(); err != nil {
		t.Fatal(err)
	}
	if counters := mux.RouteCounters(conflictPrefix); counters.Forwarded != 1 {
		t.Fatalf("other route changed chosen-prefix counters = %+v", counters)
	}

	if err := mux.SetRoutes(nil, []TailnetChoice{{Prefix: conflictPrefix, Unroute: true}}, "", false); err != nil {
		t.Fatal(err)
	}
	result, err = mux.FromHost(conflictPacket)
	if err != nil || result.Action != TailnetHostRoute {
		t.Fatalf("choice-only unroute = %+v %v", result, err)
	}
	if counters := mux.RouteCounters(conflictPrefix); counters.Unrouted != 1 {
		t.Fatalf("choice-only unroute counters = %+v", counters)
	}

	broaderPrefix := netip.MustParsePrefix("198.51.0.0/16")
	if err := mux.SetRoutes([]TailnetRoute{{"a", broaderPrefix}},
		[]TailnetChoice{{Prefix: conflictPrefix, Unroute: true}}, "", false); err != nil {
		t.Fatal(err)
	}
	result, err = mux.FromHost(conflictPacket)
	if err != nil || result.Action != TailnetHostRoute {
		t.Fatalf("specific choice-only unroute = %+v %v", result, err)
	}
	if counters := mux.RouteCounters(conflictPrefix); counters.Unrouted != 1 {
		t.Fatalf("specific choice-only counters = %+v", counters)
	}
	if counters := mux.RouteCounters(broaderPrefix); counters != (TailnetRouteCounters{}) {
		t.Fatalf("broader route counted despite specific unroute = %+v", counters)
	}
}

func TestTailnetRouteCountersRecordQueueFailure(t *testing.T) {
	mux := NewTailnetMux()
	queue := mustTailnetProfile(t, mux, "a")
	prefix := netip.MustParsePrefix("198.51.100.0/24")
	if err := mux.SetRoutes([]TailnetRoute{{"a", prefix}}, nil, "", false); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < tailnetQueueLimit; i++ {
		if err := queue.offer([]byte{byte(i)}); err != nil {
			t.Fatalf("fill queue at %d: %v", i, err)
		}
	}
	packet := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"),
		netip.MustParseAddr("198.51.100.9"), 40000, 80, []byte("closed"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetDrop {
		t.Fatalf("closed queue = %+v %v", result, err)
	}
	if counters := mux.RouteCounters(prefix); counters.Dropped != 1 || counters.Forwarded != 0 {
		t.Fatalf("queue failure counters = %+v", counters)
	}
}

func TestTailnetDirectDestinationBypassesRouteCounters(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	mustTailnetProfile(t, mux, "b")
	lease, err := mux.Lease("a", "node-a", netip.MustParseAddr("100.64.0.8"))
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("100.127.0.0/16")
	if err := mux.SetRoutes([]TailnetRoute{{"b", prefix}}, nil, "", false); err != nil {
		t.Fatal(err)
	}
	packet := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), lease.Effective,
		40000, 80, []byte("direct"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("direct destination = %+v %v", result, err)
	}
	if _, err := queueA.Take(); err != nil {
		t.Fatal(err)
	}
	if counters := mux.RouteCounters(prefix); counters != (TailnetRouteCounters{}) {
		t.Fatalf("direct destination changed route counters = %+v", counters)
	}
}

func TestTailnetExitOutageDropsInsteadOfFallback(t *testing.T) {
	mux := NewTailnetMux()
	mustTailnetProfile(t, mux, "a")
	mustTailnetProfile(t, mux, "b")
	packet := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), netip.MustParseAddr("203.0.113.8"), 40000, 443, []byte("public"))
	if err := mux.SetRoutes(nil, nil, "b", false); err != nil {
		t.Fatal(err)
	}
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetDrop {
		t.Fatalf("outage = %+v %v", result, err)
	}
	if err := mux.SetRoutes(nil, nil, "b", true); err != nil {
		t.Fatal(err)
	}
	result, err = mux.FromHost(packet)
	if err != nil || result.Action != TailnetForward || result.Profile != "b" {
		t.Fatalf("exit = %+v %v", result, err)
	}
	source, destination, _ := tailnetEndpoints(result.Packet)
	if source != netip.MustParseAddr("100.70.0.1") || destination != netip.MustParseAddr("203.0.113.8") {
		t.Fatalf("exit translation = %s -> %s", source, destination)
	}
	if !tailnetChecksumValid(t, result.Packet) {
		t.Fatal("exit checksum invalid")
	}
	overlay := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), netip.MustParseAddr("100.64.0.9"), 40000, 80, []byte("cgnat"))
	result, err = mux.FromHost(overlay)
	if err != nil || result.Action != TailnetDrop {
		t.Fatalf("unknown tailscale address = %+v %v", result, err)
	}
}

func TestTailnetIPv6RoundTrip(t *testing.T) {
	mux := NewTailnetMux()
	mustTailnetProfile(t, mux, "a")
	lease, err := mux.Lease("a", "node-a", netip.MustParseAddr("fd7a:115c:a1e0::8"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := mux.FromHost(tailnetUDPPacket(t, netip.MustParseAddr("fd6d:6e65:7400::1"), lease.Effective, 40000, 80, []byte("v6")))
	if err != nil || result.Action != TailnetForward {
		t.Fatalf("ipv6 = %+v %v", result, err)
	}
	source, destination, _ := tailnetEndpoints(result.Packet)
	if source != netip.MustParseAddr("fd7a:115c:a1e0::1") || destination != netip.MustParseAddr("fd7a:115c:a1e0::8") {
		t.Fatalf("ipv6 translation = %s -> %s", source, destination)
	}
	if !tailnetChecksumValid(t, result.Packet) {
		t.Fatal("ipv6 checksum invalid")
	}
}

func TestTailnetCanonicalPeerKeepsKernelTuple(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	mustTailnetProfile(t, mux, "b")
	canonical := netip.MustParseAddr("100.96.49.123")
	if _, err := mux.Lease("a", "node-a", canonical); err != nil {
		t.Fatal(err)
	}
	packet := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), canonical, 40000, 18084, []byte("direct"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("canonical forward = %+v %v", result, err)
	}
	delivered, err := queueA.Take()
	if err != nil {
		t.Fatal(err)
	}
	source, destination, err := tailnetEndpoints(delivered)
	if err != nil || source != netip.MustParseAddr("100.64.0.1") || destination != canonical {
		t.Fatalf("canonical translation = %s -> %s (%v)", source, destination, err)
	}
	reply := tailnetUDPPacket(t, canonical, netip.MustParseAddr("100.64.0.1"), 18084, 40000, []byte("back"))
	translated, err := mux.FromProfile("a", reply)
	if err != nil {
		t.Fatal(err)
	}
	source, destination, _ = tailnetEndpoints(translated)
	if source != canonical || destination != netip.MustParseAddr("100.127.0.1") {
		t.Fatalf("canonical reply = %s -> %s", source, destination)
	}
}

func TestTailnetSharedCanonicalDropsDirectAndMapsReply(t *testing.T) {
	mux := NewTailnetMux()
	mustTailnetProfile(t, mux, "a")
	mustTailnetProfile(t, mux, "b")
	canonical := netip.MustParseAddr("100.64.0.8")
	first, err := mux.Lease("a", "node-a", canonical)
	if err != nil {
		t.Fatal(err)
	}
	second, err := mux.Lease("b", "node-b", canonical)
	if err != nil {
		t.Fatal(err)
	}
	packet := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), canonical, 40000, 80, []byte("ambiguous"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetDrop {
		t.Fatalf("shared canonical = %+v %v", result, err)
	}
	throughA := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), first.Effective, 40000, 80, []byte("to-a"))
	result, err = mux.FromHost(throughA)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("effective forward = %+v %v", result, err)
	}
	replyA := tailnetUDPPacket(t, canonical, netip.MustParseAddr("100.64.0.1"), 80, 40000, []byte("from-a"))
	translated, err := mux.FromProfile("a", replyA)
	if err != nil {
		t.Fatal(err)
	}
	source, _, _ := tailnetEndpoints(translated)
	if source != first.Effective {
		t.Fatalf("profile a reply source = %s", source)
	}
	replyB := tailnetUDPPacket(t, canonical, netip.MustParseAddr("100.70.0.1"), 80, 40000, []byte("from-b"))
	translated, err = mux.FromProfile("b", replyB)
	if err != nil {
		t.Fatal(err)
	}
	source, _, _ = tailnetEndpoints(translated)
	if source != second.Effective {
		t.Fatalf("profile b reply source = %s", source)
	}
	if effective, ok := mux.effectiveLocked("b", canonical); !ok || effective != second.Effective {
		t.Fatalf("effective lookup = %s %v", effective, ok)
	}
	if _, ok := mux.effectiveLocked("c", canonical); ok {
		t.Fatal("unknown profile returned an effective lease")
	}
}

func TestTailnetSelfAddressForwardsToOwner(t *testing.T) {
	mux := NewTailnetMux()
	mustTailnetProfile(t, mux, "a")
	queueB := mustTailnetProfile(t, mux, "b")
	// 档案自身地址属于唯一拥有者：主机可直达该档案的自环服务。
	packet := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), netip.MustParseAddr("100.70.0.1"), 40000, 18084, []byte("self-b"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetForward || result.Profile != "b" {
		t.Fatalf("self address = %+v %v", result, err)
	}
	delivered, err := queueB.Take()
	if err != nil {
		t.Fatal(err)
	}
	source, destination, _ := tailnetEndpoints(delivered)
	if source != netip.MustParseAddr("100.70.0.1") || destination != netip.MustParseAddr("100.70.0.1") {
		t.Fatalf("self translation = %s -> %s", source, destination)
	}
}

func TestTailnetCrossProfileCanonicalReplyIsRejected(t *testing.T) {
	mux := NewTailnetMux()
	mustTailnetProfile(t, mux, "a")
	mustTailnetProfile(t, mux, "b")
	canonical := netip.MustParseAddr("100.64.0.8")
	if _, err := mux.Lease("a", "node-a", canonical); err != nil {
		t.Fatal(err)
	}
	reply := tailnetUDPPacket(t, canonical, netip.MustParseAddr("100.70.0.1"), 80, 40000, []byte("spoof"))
	if _, err := mux.FromProfile("b", reply); err == nil {
		t.Fatal("profile b must not emit packets for a peer owned by profile a")
	}
}

func TestTailnetQuad100DNSSelectsProfileBySuffix(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	queueB := mustTailnetProfile(t, mux, "b")
	if err := mux.SetDNSSuffix("a", "tail-a.ts.net."); err != nil {
		t.Fatal(err)
	}
	if err := mux.SetDNSSuffix("b", "tail-b.ts.net"); err != nil {
		t.Fatal(err)
	}
	packet := tailnetUDPPayload(t, netip.MustParseAddr("100.127.0.1"), tailnetQuad100(), 40000, 53,
		tailnetDNSQuery(t, "debian-1.tail-a.ts.net"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("dns forward = %+v %v", result, err)
	}
	delivered, err := queueA.Take()
	if err != nil {
		t.Fatal(err)
	}
	source, destination, err := tailnetEndpoints(delivered)
	if err != nil || source != netip.MustParseAddr("100.64.0.1") || destination != tailnetQuad100() {
		t.Fatalf("dns translation = %s -> %s (%v)", source, destination, err)
	}
	select {
	case unexpected := <-queueB.packets:
		t.Fatalf("profile b received dns %x", unexpected)
	default:
	}
	// 回包：引擎以 quad-100 为源答复档案自身地址；主机侧必须保留 quad-100 源。
	reply := tailnetUDPPacket(t, tailnetQuad100(), netip.MustParseAddr("100.64.0.1"), 53, 40000, []byte("answ"))
	translated, err := mux.FromProfile("a", reply)
	if err != nil {
		t.Fatal(err)
	}
	source, destination, _ = tailnetEndpoints(translated)
	if source != tailnetQuad100() || destination != netip.MustParseAddr("100.127.0.1") {
		t.Fatalf("dns reply = %s -> %s", source, destination)
	}
}

func TestTailnetQuad100DNSFallsBackToPrimaryAndBoundary(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	mustTailnetProfile(t, mux, "b")
	if err := mux.SetDNSSuffix("a", "tail-a.ts.net"); err != nil {
		t.Fatal(err)
	}
	if err := mux.SetDNSSuffix("b", "tail-b.ts.net"); err != nil {
		t.Fatal(err)
	}
	// 公网名无后缀匹配：退回最先启动的档案 a。
	public := tailnetUDPPayload(t, netip.MustParseAddr("100.127.0.1"), tailnetQuad100(), 40000, 53,
		tailnetDNSQuery(t, "example.com"))
	result, err := mux.FromHost(public)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("public dns = %+v %v", result, err)
	}
	if _, err := queueA.Take(); err != nil {
		t.Fatal(err)
	}
	// 跨档案：b 的后缀查询不得进入 a。
	cross := tailnetUDPPayload(t, netip.MustParseAddr("100.127.0.1"), tailnetQuad100(), 40000, 53,
		tailnetDNSQuery(t, "host.tail-b.ts.net"))
	result, err = mux.FromHost(cross)
	if err != nil || result.Action != TailnetForward || result.Profile != "b" {
		t.Fatalf("cross dns = %+v %v", result, err)
	}
	// 标签边界：evil-tail-a.ts.net 不属于 tail-a.ts.net 的后缀。
	spoof := tailnetUDPPayload(t, netip.MustParseAddr("100.127.0.1"), tailnetQuad100(), 40000, 53,
		tailnetDNSQuery(t, "evil-tail-a.ts.net"))
	result, err = mux.FromHost(spoof)
	if err != nil || result.Action != TailnetForward || result.Profile != "a" {
		t.Fatalf("boundary dns = %+v %v", result, err)
	}
}

func TestTailnetQuad100DNSNonDNSPacketDrops(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	if err := mux.SetDNSSuffix("a", "tail-a.ts.net"); err != nil {
		t.Fatal(err)
	}
	// 非 53 端口的目的地不是 DNS：quad-100 不得转发，也不能交回主机。
	packet := tailnetUDPPayload(t, netip.MustParseAddr("100.127.0.1"), tailnetQuad100(), 40000, 7937,
		tailnetDNSQuery(t, "host.tail-a.ts.net"))
	result, err := mux.FromHost(packet)
	if err != nil || result.Action != TailnetDrop {
		t.Fatalf("non-dns quad-100 = %+v %v", result, err)
	}
	select {
	case unexpected := <-queueA.packets:
		t.Fatalf("profile a received %x", unexpected)
	default:
	}
}

func tailnetChecksumValid(t *testing.T, packet []byte) bool {
	t.Helper()
	checked := append([]byte(nil), packet...)
	if checked[0]>>4 == 4 {
		got := binary.BigEndian.Uint16(checked[10:12])
		binary.BigEndian.PutUint16(checked[10:12], 0)
		if tailnetChecksum(checked[:20]) != got {
			return false
		}
	}
	return true
}

func mustTailnetProfile(t *testing.T, mux *TailnetMux, id string) *TailnetQueue {
	t.Helper()
	addresses := map[string][2]string{
		"a": {"100.64.0.1", "fd7a:115c:a1e0::1"},
		"b": {"100.70.0.1", "fd7a:115c:a1e0::2"},
	}
	queue, err := mux.AddProfile(id, netip.MustParseAddr(addresses[id][0]), netip.MustParseAddr(addresses[id][1]))
	if err != nil {
		t.Fatal(err)
	}
	return queue
}

func tailnetUDPPacket(t *testing.T, source, destination netip.Addr, sourcePort, destinationPort uint16, payload []byte) []byte {
	t.Helper()
	header := 20
	if source.Is6() {
		header = 40
	}
	packet := make([]byte, header+8+len(payload))
	if source.Is4() {
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
		packet[8], packet[9] = 64, 17
		copy(packet[12:16], source.AsSlice())
		copy(packet[16:20], destination.AsSlice())
		binary.BigEndian.PutUint16(packet[10:], tailnetChecksum(packet[:20]))
	} else {
		packet[0] = 0x60
		binary.BigEndian.PutUint16(packet[4:], uint16(8+len(payload)))
		packet[6], packet[7] = 17, 64
		copy(packet[8:24], source.AsSlice())
		copy(packet[24:40], destination.AsSlice())
	}
	segment := packet[header:]
	binary.BigEndian.PutUint16(segment[0:], sourcePort)
	binary.BigEndian.PutUint16(segment[2:], destinationPort)
	binary.BigEndian.PutUint16(segment[4:], uint16(8+len(payload)))
	copy(segment[8:], payload)
	binary.BigEndian.PutUint16(segment[6:], tailnetTransportChecksum(source, destination, 17, segment))
	return packet
}

func tailnetUDPPayload(t *testing.T, source, destination netip.Addr, sourcePort, destinationPort uint16, payload []byte) []byte {
	return tailnetUDPPacket(t, source, destination, sourcePort, destinationPort, payload)
}

// tailnetDNSQuery 构造一条标准 UDP DNS 查询（ID 0x1234，单个问题，递归位）。
func tailnetDNSQuery(t *testing.T, name string) []byte {
	t.Helper()
	message := make([]byte, 12, 12+len(name)+2+4)
	binary.BigEndian.PutUint16(message[0:], 0x1234)
	message[2] = 0x01
	message[5] = 1
	for _, label := range strings.Split(strings.Trim(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 || len(message)+1+len(label)+4 > 512 {
			t.Fatalf("invalid dns query label %q", label)
		}
		message = append(message, byte(len(label)))
		message = append(message, label...)
	}
	message = append(message, 0)
	message = append(message, 0, 1, 0, 1)
	return message
}
