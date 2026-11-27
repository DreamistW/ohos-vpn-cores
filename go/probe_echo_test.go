// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// testEcho 只替换测试地址策略，实际执行产品的 socket handler 与精确回收逻辑。
func testEcho(t *testing.T, run uint64) *probeEcho {
	t.Helper()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	echo := &probeEcho{run: run, address: netip.MustParseAddr("127.0.0.1"), peer: netip.MustParseAddr("127.0.0.1"),
		token: "0123456789abcdef0123456789abcdef", tcp: tcp, udp: udp, connections: make(chan struct{}, 4)}
	probeEchoState.Lock()
	if probeEchoState.active != nil {
		t.Fatal("another echo fixture is active")
	}
	probeEchoState.active = echo
	probeEchoState.Unlock()
	echo.group.Add(2)
	go echo.serveTCP()
	go echo.serveUDP()
	t.Cleanup(func() {
		probeEchoState.Lock()
		active := probeEchoState.active == echo
		probeEchoState.Unlock()
		if active {
			_, _ = stopProbeEcho(echo.run)
		}
	})
	return echo
}

// TestEchoNetworkAndCleanup 验证分片请求、错误 token、双向 UDP 与按 run 关闭端口。
func TestEchoNetworkAndCleanup(t *testing.T) {
	echo := testEcho(t, 1)
	request := func(token string) (string, error) {
		connection, err := net.Dial("tcp4", echo.tcp.Addr().String())
		if err != nil {
			return "", err
		}
		defer connection.Close()
		connection.SetDeadline(time.Now().Add(2 * time.Second))
		for _, part := range []string{"GET /" + token + " HTTP/1.1\r\n", "Host: fixture\r\n", "\r\n"} {
			if _, err := io.WriteString(connection, part); err != nil {
				return "", err
			}
		}
		response, err := http.ReadResponse(bufio.NewReader(connection), nil)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return string(body), err
	}
	if _, err := request("wrong"); err == nil {
		t.Fatal("wrong token was accepted")
	}
	if body, err := request(echo.token); err != nil || body != echo.token {
		t.Fatalf("HTTP echo mismatch: %q, %v", body, err)
	}
	client, err := net.DialUDP("udp4", nil, echo.udp.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte(echo.token)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 128)
	n, err := client.Read(buffer)
	if err != nil || string(buffer[:n]) != echo.token {
		t.Fatalf("UDP echo mismatch: %v", err)
	}
	if _, err := stopProbeEcho(99); err == nil {
		t.Fatal("wrong run unexpectedly closed the fixture")
	}
	if _, err := request(echo.token); err != nil {
		t.Fatal("wrong-run request damaged live listener", err)
	}
	address := echo.tcp.Addr().String()
	udpAddress := echo.udp.LocalAddr().(*net.UDPAddr)
	report, err := stopProbeEcho(echo.run)
	if err != nil || report.State != "stopped" || report.TCPRequests != 2 || report.UDPRequests != 1 {
		t.Fatalf("invalid final counters: %+v, %v", report, err)
	}
	if connection, err := net.DialTimeout("tcp4", address, time.Second); err == nil {
		connection.Close()
		t.Fatal("TCP listener survived stop")
	}
	rebound, err := net.ListenUDP("udp4", udpAddress)
	if err != nil {
		t.Fatal("UDP descriptor was not released", err)
	}
	rebound.Close()
}

// TestEchoAddressBoundary 防止 debug 服务绑定物理 LAN、公网或 loopback。
func TestEchoAddressBoundary(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "0.0.0.0", "192.0.2.1", "8.8.8.8", "::", "fe80::1%wlan0"} {
		if _, allowed := probeEchoAddress(address); allowed {
			t.Fatal("unexpected allowed echo address", address)
		}
	}
	for _, address := range []string{"100.64.0.1", "fd7a:115c:a1e0::1", "198.18.0.2", "2001:db8::2"} {
		if _, allowed := probeEchoAddress(address); !allowed {
			t.Fatal("dedicated VPN address was rejected", address)
		}
	}
}
