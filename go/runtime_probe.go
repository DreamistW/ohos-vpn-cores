// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

/*
#include <stdint.h>
#include <stddef.h>
typedef uint64_t (*go_probe_callback)(uint64_t, uint64_t);
static inline uint64_t invoke_go_probe_callback(go_probe_callback cb, uint64_t token, uint64_t value) {
    return cb(token, value);
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// runtimeProbeReport 仅记录固定检查结果和当前构建，不包含账户或网络载荷。
type runtimeProbeReport struct {
	Sequence uint64          `json:"sequence"`
	Go       string          `json:"go"`
	BuildID  string          `json:"build"`
	PID      int             `json:"pid"`
	Checks   map[string]bool `json:"checks"`
	Passed   bool            `json:"passed"`
}

// vpnCoreBuildID 与另外两个核心共同标识实际源码输入。
var vpnCoreBuildID = "unlocked"

// probeUDP 验证标准库双栈收发与超时，专门捕获旧 OHOS 的零长度接收问题。
func probeUDP(network, address string) bool {
	listener, err := net.ListenPacket(network, address)
	if err != nil {
		return false
	}
	defer listener.Close()
	client, err := net.Dial(network, listener.LocalAddr().String())
	if err != nil {
		return false
	}
	defer client.Close()
	deadline := time.Now().Add(2 * time.Second)
	if listener.SetDeadline(deadline) != nil || client.SetDeadline(deadline) != nil {
		return false
	}
	payload := []byte("homoxnet-go1273-runtime-udp")
	if n, err := client.Write(payload); err != nil || n != len(payload) {
		return false
	}
	buffer := make([]byte, 256)
	n, peer, err := listener.ReadFrom(buffer)
	if err != nil || string(buffer[:n]) != string(payload) {
		return false
	}
	if n, err = listener.WriteTo(buffer[:n], peer); err != nil || n != len(payload) {
		return false
	}
	n, err = client.Read(buffer)
	if err != nil || string(buffer[:n]) != string(payload) {
		return false
	}
	if client.SetReadDeadline(time.Now().Add(20*time.Millisecond)) != nil {
		return false
	}
	_, err = client.Read(buffer)
	timeout, ok := err.(net.Error)
	return ok && timeout.Timeout()
}

// probeTCP 验证双栈字节流精确往返以及 Close 唤醒阻塞读取。
func probeTCP(network, address string) bool {
	listener, err := net.Listen(network, address)
	if err != nil {
		return false
	}
	defer listener.Close()
	client, err := net.DialTimeout(network, listener.Addr().String(), 2*time.Second)
	if err != nil {
		return false
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		return false
	}
	defer server.Close()
	deadline := time.Now().Add(2 * time.Second)
	if client.SetDeadline(deadline) != nil || server.SetDeadline(deadline) != nil {
		return false
	}
	payload := []byte("homoxnet-go1273-runtime-tcp")
	buffer := make([]byte, len(payload))
	if n, err := client.Write(payload); err != nil || n != len(payload) {
		return false
	}
	if _, err := io.ReadFull(server, buffer); err != nil || string(buffer) != string(payload) {
		return false
	}
	if _, err := server.Write(buffer); err != nil {
		return false
	}
	if _, err := io.ReadFull(client, buffer); err != nil || string(buffer) != string(payload) {
		return false
	}
	done := make(chan error, 1)
	go func() { _, readErr := server.Read(buffer); done <- readErr }()
	server.Close()
	select {
	case readErr := <-done:
		return readErr != nil
	case <-time.After(2 * time.Second):
		return false
	}
}

// GoRunRuntimeProbe 由 Native 异步 worker 调用；Go 指针不跨越 C ABI。
//
//export GoRunRuntimeProbe
func GoRunRuntimeProbe(sequence C.uint64_t, callback C.go_probe_callback, token C.uint64_t, output *C.char, capacity C.size_t) C.int {
	if output == nil || capacity < 2 || capacity > 65536 || callback == nil {
		return -1
	}
	checks := make(map[string]bool)
	var callbacks atomic.Int32
	var group sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		group.Add(1)
		go func(value int) {
			defer group.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			data := make([]byte, 32768)
			data[len(data)-1] = byte(value)
			if C.invoke_go_probe_callback(callback, token, C.uint64_t(value)) == C.uint64_t(value+1) && data[len(data)-1] == byte(value) {
				callbacks.Add(1)
			}
		}(worker)
	}
	group.Wait()
	runtime.GC()
	checks["callbacks_threads_gc"] = callbacks.Load() == 16
	checks["udp4_timeout"] = probeUDP("udp4", "127.0.0.1:0")
	checks["udp6_timeout"] = probeUDP("udp6", "[::1]:0")
	checks["tcp4_close"] = probeTCP("tcp4", "127.0.0.1:0")
	checks["tcp6_close"] = probeTCP("tcp6", "[::1]:0")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:1")
	checks["cancellation"] = err != nil
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	addresses, err := net.DefaultResolver.LookupHost(ctx, "localhost")
	cancel()
	checks["resolver_localhost"] = err == nil && len(addresses) > 0
	interfaces, err := net.Interfaces()
	checks["interfaces"] = err == nil && len(interfaces) > 0
	passed := true
	for _, ok := range checks {
		passed = passed && ok
	}
	report, err := json.Marshal(runtimeProbeReport{Sequence: uint64(sequence), Go: runtime.Version(),
		BuildID: vpnCoreBuildID, PID: os.Getpid(), Checks: checks, Passed: passed})
	if err != nil || len(report)+1 > int(capacity) {
		return -2
	}
	buffer := unsafe.Slice((*byte)(unsafe.Pointer(output)), int(capacity))
	copy(buffer, report)
	buffer[len(report)] = 0
	return 0
}
