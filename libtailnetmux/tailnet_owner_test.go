// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakeSystemTUN struct {
	mu     sync.Mutex
	writes [][]byte
	closes int
}

func (f *fakeSystemTUN) Read([]byte) (int, error) { return 0, errTailnetClosed }
func (f *fakeSystemTUN) Write(packet []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, append([]byte(nil), packet...))
	return len(packet), nil
}
func (f *fakeSystemTUN) Close() error {
	f.mu.Lock()
	f.closes++
	f.mu.Unlock()
	return nil
}

func TestTailnetOwnerKeepsOneSystemDevice(t *testing.T) {
	mux := NewTailnetMux()
	system := &fakeSystemTUN{}
	owner, err := NewTailnetOwner(mux, system)
	if err != nil {
		t.Fatal(err)
	}
	if owner.Closed() {
		t.Fatal("new owner reported closed")
	}
	queueA := mustTailnetProfile(t, mux, "a")
	queueB := mustTailnetProfile(t, mux, "b")
	leaseA, err := mux.Lease("a", "node-a", netip.MustParseAddr("100.64.0.8"))
	if err != nil {
		t.Fatal(err)
	}
	leaseB, err := mux.Lease("b", "node-b", netip.MustParseAddr("100.64.0.8"))
	if err != nil {
		t.Fatal(err)
	}
	outbound := tailnetUDPPacket(t, netip.MustParseAddr("100.127.0.1"), leaseA.Effective, 41000, 80, []byte("only-a"))
	if err := owner.Deliver(outbound); err != nil {
		t.Fatal(err)
	}
	gotA, err := queueA.Take()
	if err != nil {
		t.Fatal(err)
	}
	if _, destination, err := tailnetEndpoints(gotA); err != nil || destination != netip.MustParseAddr("100.64.0.8") {
		t.Fatalf("profile A destination = %v", destination)
	}
	select {
	case packet := <-queueB.packets:
		t.Fatalf("profile B received %x", packet)
	default:
	}
	reply := tailnetUDPPacket(t, netip.MustParseAddr("100.64.0.8"), netip.MustParseAddr("100.64.0.1"), 80, 41000, []byte("back"))
	if err := owner.ReturnFromProfile("a", reply); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		system.mu.Lock()
		written := len(system.writes)
		system.mu.Unlock()
		if written == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if err := mux.RemoveProfile("b"); err != nil {
		t.Fatal(err)
	}
	system.mu.Lock()
	closes := system.closes
	system.mu.Unlock()
	if closes != 0 || mux.TunGeneration() != 0 {
		t.Fatalf("removing profile closed system device=%d generation=%d", closes, mux.TunGeneration())
	}
	if _, err := queueB.Take(); err == nil {
		t.Fatal("removed profile queue still open")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if !owner.Closed() {
		t.Fatal("closed owner remained available")
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	system.mu.Lock()
	defer system.mu.Unlock()
	if system.closes != 1 || len(system.writes) != 1 {
		t.Fatalf("system ownership writes=%d closes=%d", len(system.writes), system.closes)
	}
	source, destination, err := tailnetEndpoints(system.writes[0])
	if err != nil || source != leaseA.Effective || destination != netip.MustParseAddr("100.127.0.1") {
		t.Fatalf("system reply = %s -> %s (%v)", source, destination, err)
	}
	if leaseA.Effective == leaseB.Effective {
		t.Fatal("leases collided")
	}
}

func TestTailnetMuxCloseProfilesClosesAllQueues(t *testing.T) {
	mux := NewTailnetMux()
	queueA := mustTailnetProfile(t, mux, "a")
	queueB := mustTailnetProfile(t, mux, "b")
	if mux.ProfileCount() != 2 {
		t.Fatalf("profile count before shutdown = %d", mux.ProfileCount())
	}

	mux.CloseProfiles()
	if mux.ProfileCount() != 0 {
		t.Fatalf("profile count after shutdown = %d", mux.ProfileCount())
	}
	for name, queue := range map[string]*TailnetQueue{"a": queueA, "b": queueB} {
		if _, err := queue.Take(); err == nil {
			t.Fatalf("profile %s queue remained open after shutdown", name)
		}
	}
	if _, err := mux.AddProfile("a", netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd7a:115c:a1e0::1")); err != nil {
		t.Fatalf("mux could not be reused after full shutdown: %v", err)
	}
}
