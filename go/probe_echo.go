// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// probeEcho 只绑定本轮隧道地址，仅接受指定测试 Peer 和一次性 token。
type probeEcho struct {
	run         uint64
	address     netip.Addr
	peer        netip.Addr
	token       string
	tcp         net.Listener
	udp         *net.UDPConn
	timer       *time.Timer
	group       sync.WaitGroup
	stop        sync.Once
	connections chan struct{}
	tcpCount    atomic.Uint64
	udpCount    atomic.Uint64
}

var probeEchoState struct {
	sync.Mutex
	active *probeEcho
}

// probeEchoReport 不含一次性 token、账户或密钥，供 PID 绑定的收尾断言使用。
type probeEchoReport struct {
	State       string `json:"state"`
	Run         uint64 `json:"run"`
	PID         int    `json:"pid"`
	Build       string `json:"build"`
	Address     string `json:"address"`
	TCPPort     int    `json:"tcpPort"`
	UDPPort     int    `json:"udpPort"`
	TCPRequests uint64 `json:"tcpRequests"`
	UDPRequests uint64 `json:"udpRequests"`
}

// probeEchoAddress 将 debug 服务限定到项目专用 VPN 地址空间。
func probeEchoAddress(value string) (netip.Addr, bool) {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		return netip.Addr{}, false
	}
	address = address.Unmap()
	if address.IsPrivate() { return address, true }
	for _, prefix := range []string{"100.64.0.0/10", "198.18.0.0/15", "2001:db8::/32"} {
		if netip.MustParsePrefix(prefix).Contains(address) {
			return address, true
		}
	}
	return netip.Addr{}, false
}

// report 在监听器关闭后仍保留端口和计数，便于独立确认资源已释放。
func (echo *probeEcho) report(state string) probeEchoReport {
	return probeEchoReport{State: state, Run: echo.run, PID: os.Getpid(), Build: vpnCoreBuildID,
		Address: echo.address.String(), TCPPort: echo.tcp.Addr().(*net.TCPAddr).Port,
		UDPPort:     echo.udp.LocalAddr().(*net.UDPAddr).Port,
		TCPRequests: echo.tcpCount.Load(), UDPRequests: echo.udpCount.Load()}
}

// close 关闭所有接收入口并等待有总期限的 handler，不遗留监听 goroutine。
func (echo *probeEcho) close() {
	echo.stop.Do(func() {
		if echo.timer != nil {
			echo.timer.Stop()
		}
		echo.tcp.Close()
		echo.udp.Close()
	})
	echo.group.Wait()
}

// serveTCP 经普通 OS TCP socket 接收 HTTP，确保测试流量实际经过产品 TUN。
func (echo *probeEcho) serveTCP() {
	defer echo.group.Done()
	for {
		connection, err := echo.tcp.Accept()
		if err != nil {
			return
		}
		peer := connection.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		if peer != echo.peer {
			connection.Close()
			continue
		}
		select {
		case echo.connections <- struct{}{}:
			echo.group.Add(1)
			go func() {
				defer echo.group.Done()
				defer func() { <-echo.connections }()
				defer connection.Close()
				if connection.SetDeadline(time.Now().Add(3*time.Second)) != nil {
					return
				}
				reader := bufio.NewReaderSize(connection, 1024)
				line, err := reader.ReadSlice('\n')
				if err != nil || strings.TrimSpace(string(line)) != "GET /"+echo.token+" HTTP/1.1" {
					return
				}
				remaining := 2048
				for {
					header, readErr := reader.ReadSlice('\n')
					remaining -= len(header)
					if readErr != nil || remaining < 0 {
						return
					}
					if string(header) == "\r\n" {
						break
					}
				}
				response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(echo.token), echo.token)
				if n, err := fmt.Fprint(connection, response); err == nil && n == len(response) {
					echo.tcpCount.Add(1)
				}
			}()
		default:
			connection.Close()
		}
	}
}

// serveUDP 只回显完整 token，拒绝其他来源和任意网络载荷。
func (echo *probeEcho) serveUDP() {
	defer echo.group.Done()
	buffer := make([]byte, 256)
	for {
		n, peer, err := echo.udp.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		if peer.Addr().Unmap() != echo.peer || string(buffer[:n]) != echo.token {
			continue
		}
		if written, err := echo.udp.WriteToUDPAddrPort(buffer[:n], peer); err == nil && written == n {
			echo.udpCount.Add(1)
		}
	}
}

// stopProbeEcho 只按本轮 run 回收，不影响其他会话或用户服务。
func stopProbeEcho(run uint64) (probeEchoReport, error) {
	probeEchoState.Lock()
	echo := probeEchoState.active
	if echo == nil || echo.run != run {
		probeEchoState.Unlock()
		return probeEchoReport{}, fmt.Errorf("missing echo run")
	}
	probeEchoState.active = nil
	probeEchoState.Unlock()
	echo.close()
	return echo.report("stopped"), nil
}

// GoProbeEcho 由 debug ArkTS 请求间接调用，最多一个服务且八十分钟自动回收。
//
//export GoProbeEcho
func GoProbeEcho(action C.int, run C.uint64_t, addressText, peerText, tokenText *C.char, output *C.char, capacity C.size_t) C.int {
	if output == nil || capacity < 2 || capacity > 65536 || run == 0 {
		return -1
	}
	var report probeEchoReport
	if action == 2 {
		var err error
		report, err = stopProbeEcho(uint64(run))
		if err != nil {
			return -2
		}
	} else if action == 1 && addressText != nil && peerText != nil && tokenText != nil {
		address, validAddress := probeEchoAddress(C.GoString(addressText))
		peer, validPeer := probeEchoAddress(C.GoString(peerText))
		token := C.GoString(tokenText)
		if !validAddress || !validPeer || address.Is4() != peer.Is4() || !regexp.MustCompile(`^[a-z0-9]{16,64}$`).MatchString(token) {
			return -3
		}
		probeEchoState.Lock()
		if probeEchoState.active != nil {
			probeEchoState.Unlock()
			return -4
		}
		networkTCP, networkUDP := "tcp6", "udp6"
		if address.Is4() {
			networkTCP, networkUDP = "tcp4", "udp4"
		}
		tcp, err := net.Listen(networkTCP, net.JoinHostPort(address.String(), "0"))
		if err != nil {
			probeEchoState.Unlock()
			return -5
		}
		udp, err := net.ListenUDP(networkUDP, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
		if err != nil {
			tcp.Close()
			probeEchoState.Unlock()
			return -6
		}
		echo := &probeEcho{run: uint64(run), address: address, peer: peer, token: token,
			tcp: tcp, udp: udp, connections: make(chan struct{}, 4)}
		probeEchoState.active = echo
		echo.group.Add(2)
		go echo.serveTCP()
		go echo.serveUDP()
		echo.timer = time.AfterFunc(80*time.Minute, func() { _, _ = stopProbeEcho(echo.run) })
		report = echo.report("ready")
		probeEchoState.Unlock()
	} else {
		return -7
	}
	data, err := json.Marshal(report)
	if err != nil || len(data)+1 > int(capacity) {
		if action == 1 {
			_, _ = stopProbeEcho(uint64(run))
		}
		return -8
	}
	buffer := unsafe.Slice((*byte)(unsafe.Pointer(output)), int(capacity))
	copy(buffer, data)
	buffer[len(data)] = 0
	return 0
}
