//go:build openharmony

// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

/*
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int homox_wg_udp_open4(uint16_t requested_port, uint16_t *actual_port) {
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) return -errno;
	struct sockaddr_in address;
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_ANY);
	address.sin_port = htons(requested_port);
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
		int error = errno;
		close(fd);
		return -error;
	}
	socklen_t length = sizeof(address);
	if (getsockname(fd, (struct sockaddr *)&address, &length) != 0) {
		int error = errno;
		close(fd);
		return -error;
	}
	*actual_port = ntohs(address.sin_port);
	return fd;
}

static int homox_wg_udp_receive4(int fd, void *buffer, size_t length,
		uint32_t *source_address, uint16_t *source_port) {
	struct pollfd event;
	event.fd = fd;
	event.events = POLLIN;
	event.revents = 0;
	int ready = poll(&event, 1, 250);
	if (ready == 0) return -EAGAIN;
	if (ready < 0) return -errno;
	if ((event.revents & POLLIN) == 0) {
		// POLLERR/POLLHUP（如对端 ICMP 不可达）不是致命错误：
		// 必须清除挂起错误并继续等待，否则接收例程退出后隧道永久失联。
		int socket_error = 0;
		socklen_t error_length = sizeof(socket_error);
		(void)getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &error_length);
		return -EAGAIN;
	}
	struct sockaddr_in source;
	socklen_t source_length = sizeof(source);
	ssize_t received = recvfrom(fd, buffer, length, 0,
		(struct sockaddr *)&source, &source_length);
	if (received < 0) return -errno;
	*source_address = ntohl(source.sin_addr.s_addr);
	*source_port = ntohs(source.sin_port);
	return (int)received;
}

static int homox_wg_udp_send4(int fd, const void *buffer, size_t length,
		uint32_t destination_address, uint16_t destination_port) {
	struct sockaddr_in destination;
	memset(&destination, 0, sizeof(destination));
	destination.sin_family = AF_INET;
	destination.sin_addr.s_addr = htonl(destination_address);
	destination.sin_port = htons(destination_port);
	ssize_t sent = sendto(fd, buffer, length, 0,
		(struct sockaddr *)&destination, sizeof(destination));
	if (sent < 0) return -errno;
	return (int)sent;
}

static int homox_wg_udp_open6(uint16_t requested_port, uint16_t *actual_port) {
	int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) return -errno;
	int ipv6_only = 1;
	if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &ipv6_only, sizeof(ipv6_only)) != 0) {
		int error = errno;
		close(fd);
		return -error;
	}
	struct sockaddr_in6 address;
	memset(&address, 0, sizeof(address));
	address.sin6_family = AF_INET6;
	address.sin6_addr = in6addr_any;
	address.sin6_port = htons(requested_port);
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
		int error = errno;
		close(fd);
		return -error;
	}
	socklen_t length = sizeof(address);
	if (getsockname(fd, (struct sockaddr *)&address, &length) != 0) {
		int error = errno;
		close(fd);
		return -error;
	}
	*actual_port = ntohs(address.sin6_port);
	return fd;
}

static int homox_wg_udp_receive6(int fd, void *buffer, size_t length,
		uint8_t source_address[16], uint16_t *source_port) {
	struct pollfd event;
	event.fd = fd;
	event.events = POLLIN;
	event.revents = 0;
	int ready = poll(&event, 1, 250);
	if (ready == 0) return -EAGAIN;
	if (ready < 0) return -errno;
	if ((event.revents & POLLIN) == 0) {
		// 同 IPv4：POLLERR/POLLHUP 只表示可恢复的 socket 错误。
		int socket_error = 0;
		socklen_t error_length = sizeof(socket_error);
		(void)getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &error_length);
		return -EAGAIN;
	}
	struct sockaddr_in6 source;
	socklen_t source_length = sizeof(source);
	ssize_t received = recvfrom(fd, buffer, length, 0,
		(struct sockaddr *)&source, &source_length);
	if (received < 0) return -errno;
	memcpy(source_address, &source.sin6_addr, 16);
	*source_port = ntohs(source.sin6_port);
	return (int)received;
}

static int homox_wg_udp_send6(int fd, const void *buffer, size_t length,
		const uint8_t destination_address[16], uint16_t destination_port) {
	struct sockaddr_in6 destination;
	memset(&destination, 0, sizeof(destination));
	destination.sin6_family = AF_INET6;
	memcpy(&destination.sin6_addr, destination_address, 16);
	destination.sin6_port = htons(destination_port);
	ssize_t sent = sendto(fd, buffer, length, 0,
		(struct sockaddr *)&destination, sizeof(destination));
	if (sent < 0) return -errno;
	return (int)sent;
}

static int homox_wg_udp_close(int fd) {
	if (close(fd) != 0) return -errno;
	return 0;
}

// sockaddr 中的地址已经是网络字节序，按原始字节复制供 Go 构造 IP。
static void homox_wg_copy_in4(const struct sockaddr_in *src, uint8_t out[4]) {
	memcpy(out, &src->sin_addr, 4);
}

static void homox_wg_copy_in6(const struct sockaddr_in6 *src, uint8_t out[16]) {
	memcpy(out, &src->sin6_addr, 16);
}
*/
import "C"

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	wgconn "github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	wgtun "github.com/tailscale/wireguard-go/tun"
)

//export TsnetWireGuardGenerateKeyPair
func TsnetWireGuardGenerateKeyPair(privateBuf *C.char, privateBufLen C.size_t,
	publicBuf *C.char, publicBufLen C.size_t) C.int {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return C.EIO
	}
	privateBytes := privateKey.Bytes()
	defer clear(privateBytes)
	publicBytes := privateKey.PublicKey().Bytes()
	defer clear(publicBytes)
	privateValue := base64.StdEncoding.EncodeToString(privateBytes)
	if result := copyCString(privateBuf, privateBufLen, privateValue); result != 0 {
		return result
	}
	publicValue := base64.StdEncoding.EncodeToString(publicBytes)
	return copyCString(publicBuf, publicBufLen, publicValue)
}

// vpnCoreBuildID 由构建器注入，与 Tailscale 使用相同来源指纹。
var vpnCoreBuildID = "unlocked"
var vpnCoreWireGuardVersion = "unknown"

//export TsnetGetWireGuardIdentity
func TsnetGetWireGuardIdentity(buf *C.char, buflen C.size_t) C.int {
	version := vpnCoreWireGuardVersion
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dependency := range info.Deps {
			if dependency.Path == "github.com/tailscale/wireguard-go" {
				version = dependency.Version
				break
			}
		}
	}
	return copyCString(buf, buflen, "version="+version+"|engine=available|transport=libc-dualstack|go="+runtime.Version()+"|build="+vpnCoreBuildID)
}

type ohosWireGuardEndpoint struct {
	address netip.AddrPort
}

func (endpoint *ohosWireGuardEndpoint) ClearSrc()           {}
func (endpoint *ohosWireGuardEndpoint) SrcToString() string { return "" }
func (endpoint *ohosWireGuardEndpoint) DstToString() string { return endpoint.address.String() }
func (endpoint *ohosWireGuardEndpoint) DstIP() netip.Addr   { return endpoint.address.Addr() }
func (endpoint *ohosWireGuardEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (endpoint *ohosWireGuardEndpoint) DstToBytes() []byte {
	value, _ := endpoint.address.MarshalBinary()
	return value
}

type ohosWireGuardBind struct {
	mu  sync.RWMutex
	fd4 int
	fd6 int
}

var _ wgconn.Bind = (*ohosWireGuardBind)(nil)

func newOHOSWireGuardBind() *ohosWireGuardBind {
	return &ohosWireGuardBind{fd4: -1, fd6: -1}
}

func (bind *ohosWireGuardBind) Open(port uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if bind.fd4 >= 0 || bind.fd6 >= 0 {
		return nil, 0, wgconn.ErrBindAlreadyOpen
	}
	var actualPort4 C.uint16_t
	fd4 := int(C.homox_wg_udp_open4(C.uint16_t(port), &actualPort4))
	if fd4 < 0 {
		return nil, 0, syscall.Errno(-fd4)
	}
	var actualPort6 C.uint16_t
	fd6 := int(C.homox_wg_udp_open6(actualPort4, &actualPort6))
	if fd6 < 0 {
		_ = C.homox_wg_udp_close(C.int(fd4))
		return nil, 0, syscall.Errno(-fd6)
	}
	bind.fd4 = fd4
	bind.fd6 = fd6
	return []wgconn.ReceiveFunc{bind.receiveIPv4, bind.receiveIPv6}, uint16(actualPort4), nil
}

func (bind *ohosWireGuardBind) Close() error {
	bind.mu.Lock()
	fd4 := bind.fd4
	fd6 := bind.fd6
	bind.fd4 = -1
	bind.fd6 = -1
	bind.mu.Unlock()
	var closeErr error
	if fd4 >= 0 {
		result := int(C.homox_wg_udp_close(C.int(fd4)))
		if result < 0 {
			closeErr = syscall.Errno(-result)
		}
	}
	if fd6 >= 0 {
		result := int(C.homox_wg_udp_close(C.int(fd6)))
		if result < 0 && closeErr == nil {
			closeErr = syscall.Errno(-result)
		}
	}
	return closeErr
}

func (bind *ohosWireGuardBind) SetMark(mark uint32) error { return nil }
func (bind *ohosWireGuardBind) BatchSize() int            { return 1 }

func (bind *ohosWireGuardBind) ParseEndpoint(value string) (wgconn.Endpoint, error) {
	address, err := netip.ParseAddrPort(value)
	if err != nil {
		return nil, err
	}
	address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	return &ohosWireGuardEndpoint{address: address}, nil
}

func (bind *ohosWireGuardBind) Send(buffers [][]byte, endpoint wgconn.Endpoint, offset int) error {
	destination, ok := endpoint.(*ohosWireGuardEndpoint)
	if !ok {
		return wgconn.ErrWrongEndpointType
	}
	bind.mu.RLock()
	defer bind.mu.RUnlock()
	fd := bind.fd4
	if destination.address.Addr().Is6() {
		fd = bind.fd6
	}
	if fd < 0 {
		return net.ErrClosed
	}
	for _, buffer := range buffers {
		if offset < 0 || offset > len(buffer) {
			return errors.New("invalid WireGuard UDP offset")
		}
		payload := buffer[offset:]
		if len(payload) == 0 {
			continue
		}
		var sent int
		if destination.address.Addr().Is4() {
			addressBytes := destination.address.Addr().As4()
			address := binary.BigEndian.Uint32(addressBytes[:])
			sent = int(C.homox_wg_udp_send4(C.int(fd), unsafe.Pointer(&payload[0]), C.size_t(len(payload)),
				C.uint32_t(address), C.uint16_t(destination.address.Port())))
		} else {
			addressBytes := destination.address.Addr().As16()
			sent = int(C.homox_wg_udp_send6(C.int(fd), unsafe.Pointer(&payload[0]), C.size_t(len(payload)),
				(*C.uint8_t)(unsafe.Pointer(&addressBytes[0])), C.uint16_t(destination.address.Port())))
		}
		if sent < 0 {
			return syscall.Errno(-sent)
		}
		if sent != len(payload) {
			return fmt.Errorf("short WireGuard UDP send: %d/%d", sent, len(payload))
		}
	}
	return nil
}

// receiveIPv4 将 libc datagram 写入新版 slab，并返回独立的端点描述。
func (bind *ohosWireGuardBind) receiveIPv4(slab []byte, packets []wgconn.ReceivedPacket) (int, error) {
	if len(packets) == 0 || len(slab) == 0 {
		return 0, errors.New("invalid WireGuard receive buffers")
	}
	for {
		bind.mu.RLock()
		fd := bind.fd4
		if fd < 0 {
			bind.mu.RUnlock()
			return 0, net.ErrClosed
		}
		var sourceAddress C.uint32_t
		var sourcePort C.uint16_t
		received := int(C.homox_wg_udp_receive4(C.int(fd), unsafe.Pointer(&slab[0]),
			C.size_t(len(slab)), &sourceAddress, &sourcePort))
		bind.mu.RUnlock()
		if received == -int(syscall.EAGAIN) || received == -int(syscall.EINTR) {
			continue
		}
		if received == -int(syscall.ECONNREFUSED) || received == -int(syscall.EHOSTUNREACH) ||
			received == -int(syscall.ENETUNREACH) || received == -int(syscall.EBADF) {
			// 对端 ICMP 不可达等可恢复错误：继续接收，绝不退出例程。
			continue
		}
		if received < 0 {
			return 0, syscall.Errno(-received)
		}
		var addressBytes [4]byte
		binary.BigEndian.PutUint32(addressBytes[:], uint32(sourceAddress))
		packets[0] = wgconn.ReceivedPacket{Offset: 0, Size: received,
			Endpoint: &ohosWireGuardEndpoint{address: netip.AddrPortFrom(
				netip.AddrFrom4(addressBytes), uint16(sourcePort))}}
		return 1, nil
	}
}

// receiveIPv6 与 IPv4 共用同一监听端口，保持 Close 的 fd 所有权保护。
func (bind *ohosWireGuardBind) receiveIPv6(slab []byte, packets []wgconn.ReceivedPacket) (int, error) {
	if len(packets) == 0 || len(slab) == 0 {
		return 0, errors.New("invalid WireGuard receive buffers")
	}
	for {
		bind.mu.RLock()
		fd := bind.fd6
		if fd < 0 {
			bind.mu.RUnlock()
			return 0, net.ErrClosed
		}
		var sourceAddress [16]C.uint8_t
		var sourcePort C.uint16_t
		received := int(C.homox_wg_udp_receive6(C.int(fd), unsafe.Pointer(&slab[0]),
			C.size_t(len(slab)), (*C.uint8_t)(unsafe.Pointer(&sourceAddress[0])), &sourcePort))
		bind.mu.RUnlock()
		if received == -int(syscall.EAGAIN) || received == -int(syscall.EINTR) {
			continue
		}
		if received == -int(syscall.ECONNREFUSED) || received == -int(syscall.EHOSTUNREACH) ||
			received == -int(syscall.ENETUNREACH) || received == -int(syscall.EBADF) {
			continue
		}
		if received < 0 {
			return 0, syscall.Errno(-received)
		}
		var addressBytes [16]byte
		for index := range addressBytes {
			addressBytes[index] = byte(sourceAddress[index])
		}
		packets[0] = wgconn.ReceivedPacket{Offset: 0, Size: received,
			Endpoint: &ohosWireGuardEndpoint{address: netip.AddrPortFrom(
				netip.AddrFrom16(addressBytes), uint16(sourcePort))}}
		return 1, nil
	}
}

//export TsnetRunWireGuardUDPProbe
func TsnetRunWireGuardUDPProbe(buf *C.char, buflen C.size_t) C.int {
	_ = device.NewDevice
	bind := newOHOSWireGuardBind()
	receivers, port, err := bind.Open(0)
	if err != nil {
		return copyCString(buf, buflen, "engine=available|udp=error|detail="+sanitizeWireGuardProbeDetail(err))
	}
	defer bind.Close()
	type receiveResult struct {
		payload string
		err     error
	}
	probe := func(receiver wgconn.ReceiveFunc, host, payload string) error {
		endpoint, parseErr := bind.ParseEndpoint(net.JoinHostPort(host, fmt.Sprint(port)))
		if parseErr != nil {
			return parseErr
		}
		resultChannel := make(chan receiveResult, 1)
		go func() {
			slab := make([]byte, 2048)
			packets := make([]wgconn.ReceivedPacket, 1)
			n, receiveErr := receiver(slab, packets)
			if receiveErr != nil {
				resultChannel <- receiveResult{err: receiveErr}
				return
			}
			packet := packets[0]
			if n != 1 || packet.Offset < 0 || packet.Size < 0 || packet.Offset > len(slab) ||
				packet.Size > len(slab)-packet.Offset || packet.Endpoint == nil {
				resultChannel <- receiveResult{err: errors.New("invalid received packet layout")}
				return
			}
			resultChannel <- receiveResult{payload: string(packet.Bytes(slab))}
		}()
		if sendErr := bind.Send([][]byte{[]byte(payload)}, endpoint, 0); sendErr != nil {
			return sendErr
		}
		select {
		case result := <-resultChannel:
			if result.err != nil {
				return result.err
			}
			if result.payload != payload {
				return errors.New("payload mismatch")
			}
			return nil
		case <-time.After(2 * time.Second):
			return errors.New("timeout")
		}
	}
	if len(receivers) != 2 {
		return copyCString(buf, buflen, "engine=available|udp=error|detail=receiver-count")
	}
	if err := probe(receivers[0], "127.0.0.1", "homoxnet-wireguard-udp-probe-v4"); err != nil {
		return copyCString(buf, buflen, "engine=available|udp=error|family=ipv4|detail="+
			sanitizeWireGuardProbeDetail(err))
	}
	if err := probe(receivers[1], "::1", "homoxnet-wireguard-udp-probe-v6"); err != nil {
		return copyCString(buf, buflen, "engine=available|udp=error|family=ipv6|detail="+
			sanitizeWireGuardProbeDetail(err))
	}
	return copyCString(buf, buflen,
		"engine=available|udp=ready|families=ipv4,ipv6|receivers=2|batch=1|transport=libc-dualstack")
}

func sanitizeWireGuardProbeDetail(err error) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "|", " ").Replace(err.Error())
}

type ohosWireGuardRuntimeState struct {
	mu     sync.Mutex
	device *device.Device
}

var ohosWireGuardRuntime ohosWireGuardRuntimeState

func wireGuardKeyHex(value, name string, optional bool) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" && optional {
		return strings.Repeat("0", 64), nil
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("%s must be a 32-byte base64 key", name)
	}
	defer func() {
		for index := range decoded {
			decoded[index] = 0
		}
	}()
	return hex.EncodeToString(decoded), nil
}

// init 注册平台解析器：libc getaddrinfo 直接使用当前网络的 DNS 配置，
// 与 WireGuard bind 的 libc socket 同源，不引入第二套解析实现。
func init() {
	sessionEndpointResolver = libcResolveEndpointHost
}

// libcResolveEndpointHost 通过 getaddrinfo 解析域名（AF_UNSPEC，只接受
// SOCK_DGRAM 可用的地址族）。失败时只返回白名单错误，不透出 gai_strerror
// 的动态文本，也不包含域名本身。
func libcResolveEndpointHost(host string) ([]netip.Addr, error) {
	cHost := C.CString(host)
	defer C.free(unsafe.Pointer(cHost))
	var hints C.struct_addrinfo
	C.memset(unsafe.Pointer(&hints), 0, C.size_t(unsafe.Sizeof(hints)))
	hints.ai_family = C.AF_UNSPEC
	hints.ai_socktype = C.SOCK_DGRAM
	var info *C.struct_addrinfo
	if rc := C.getaddrinfo(cHost, nil, &hints, &info); rc != 0 || info == nil {
		return nil, errEndpointResolveFailed
	}
	defer C.freeaddrinfo(info)
	addrs := make([]netip.Addr, 0, 8)
	for node := info; node != nil; node = node.ai_next {
		if node.ai_addr == nil {
			continue
		}
		switch node.ai_family {
		case C.AF_INET:
			in := (*C.struct_sockaddr_in)(unsafe.Pointer(node.ai_addr))
			var octets [4]byte
			C.homox_wg_copy_in4(in, (*C.uint8_t)(unsafe.Pointer(&octets[0])))
			addrs = append(addrs, netip.AddrFrom4(octets))
		case C.AF_INET6:
			in6 := (*C.struct_sockaddr_in6)(unsafe.Pointer(node.ai_addr))
			var octets [16]byte
			C.homox_wg_copy_in6(in6, (*C.uint8_t)(unsafe.Pointer(&octets[0])))
			addr := netip.AddrFrom16(octets)
			if addr.Is4In6() {
				addr = addr.Unmap()
			}
			addrs = append(addrs, addr)
		}
		if len(addrs) >= 16 {
			break
		}
	}
	if len(addrs) == 0 {
		return nil, errEndpointResolveFailed
	}
	return addrs, nil
}

// normalizeWireGuardEndpoint 校验并归一化 endpoint：IP 字面量原样归一化，
// 域名经平台解析器解析（IPv4 优先）后回填首个候选地址。解析失败只返回
// 白名单错误；语法错误保持既有 "endpoint must be an IP address and port"。
func normalizeWireGuardEndpoint(value string) (string, error) {
	host, port, err := parseEndpointHostPort(value)
	if err != nil {
		return "", err
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(addr.Unmap(), port).String(), nil
	}
	addrs := resolveEndpointCandidates(host, endpointResolveTimeout)
	if len(addrs) == 0 {
		return "", errEndpointResolveFailed
	}
	return netip.AddrPortFrom(addrs[0], port).String(), nil
}

func normalizeWireGuardAllowedIPs(value string) ([]string, error) {
	parts := strings.Split(value, ",")
	prefixes := make([]string, 0, len(parts))
	seen := make(map[string]bool)
	for _, part := range parts {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil {
			return nil, errors.New("AllowedIPs must contain IP CIDRs")
		}
		normalized := prefix.Masked().String()
		if !seen[normalized] {
			seen[normalized] = true
			prefixes = append(prefixes, normalized)
		}
	}
	if len(prefixes) == 0 {
		return nil, errors.New("AllowedIPs is empty")
	}
	return prefixes, nil
}

func wireGuardStatusLocked() string {
	if ohosWireGuardRuntime.device == nil {
		return "running=false|connected=false|handshakeAge=-1|rx=0|tx=0"
	}
	status, err := ohosWireGuardRuntime.device.IpcGet()
	if err != nil {
		return "running=true|connected=false|handshakeAge=-1|rx=0|tx=0|detail=" +
			sanitizeWireGuardProbeDetail(err)
	}
	var lastHandshake int64
	var rxBytes uint64
	var txBytes uint64
	for _, line := range strings.Split(status, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "last_handshake_time_sec":
			parsed, parseErr := strconv.ParseInt(value, 10, 64)
			if parseErr == nil && parsed > lastHandshake {
				lastHandshake = parsed
			}
		case "rx_bytes":
			parsed, parseErr := strconv.ParseUint(value, 10, 64)
			if parseErr == nil {
				rxBytes += parsed
			}
		case "tx_bytes":
			parsed, parseErr := strconv.ParseUint(value, 10, 64)
			if parseErr == nil {
				txBytes += parsed
			}
		}
	}
	age := int64(-1)
	connected := false
	if lastHandshake > 0 {
		age = time.Now().Unix() - lastHandshake
		if age < 0 {
			age = 0
		}
		connected = age <= 180
	}
	return fmt.Sprintf("running=true|connected=%t|handshakeAge=%d|rx=%d|tx=%d",
		connected, age, rxBytes, txBytes)
}

//export TsnetWireGuardStart
func TsnetWireGuardStart(tunFD C.int, mtu C.int, privateKey *C.char, peerPublicKey *C.char,
	presharedKey *C.char, endpointValue *C.char, allowedIPsValue *C.char, keepalive C.int,
	buf *C.char, buflen C.size_t) C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	if ohosWireGuardRuntime.device != nil || ohosWireGuardMultiProbe != nil {
		return copyCString(buf, buflen, "running=false|detail=WireGuard engine is already running")
	}
	if int(tunFD) <= 0 || int(mtu) < 576 || int(mtu) > 1500 || int(keepalive) < 0 || int(keepalive) > 65535 {
		return copyCString(buf, buflen, "running=false|detail=invalid WireGuard numeric configuration")
	}
	privateKeyHex, err := wireGuardKeyHex(C.GoString(privateKey), "private key", false)
	if err != nil {
		return copyCString(buf, buflen, "running=false|detail="+sanitizeWireGuardProbeDetail(err))
	}
	peerPublicKeyHex, err := wireGuardKeyHex(C.GoString(peerPublicKey), "peer public key", false)
	if err != nil {
		return copyCString(buf, buflen, "running=false|detail="+sanitizeWireGuardProbeDetail(err))
	}
	presharedKeyHex, err := wireGuardKeyHex(C.GoString(presharedKey), "preshared key", true)
	if err != nil {
		return copyCString(buf, buflen, "running=false|detail="+sanitizeWireGuardProbeDetail(err))
	}
	endpoint, err := normalizeWireGuardEndpoint(C.GoString(endpointValue))
	if err != nil {
		return copyCString(buf, buflen, "running=false|detail="+sanitizeWireGuardProbeDetail(err))
	}
	allowedIPs, err := normalizeWireGuardAllowedIPs(C.GoString(allowedIPsValue))
	if err != nil {
		return copyCString(buf, buflen, "running=false|detail="+sanitizeWireGuardProbeDetail(err))
	}
	tunDevice, err := wgtun.NewOpenHarmonyFromFD(int(tunFD), int(mtu))
	if err != nil {
		return copyCString(buf, buflen, "running=false|detail="+sanitizeWireGuardProbeDetail(err))
	}
	bind := newOHOSWireGuardBind()
	logger := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	wgDevice := device.NewDevice(tunDevice, bind, logger)
	cleanup := true
	defer func() {
		if cleanup {
			wgDevice.Close()
		}
	}()
	if err := wgDevice.Up(); err != nil {
		return copyCString(buf, buflen, "running=false|detail="+sanitizeWireGuardProbeDetail(err))
	}
	configuration := strings.Builder{}
	fmt.Fprintf(&configuration, "private_key=%s\nreplace_peers=true\npublic_key=%s\n", privateKeyHex,
		peerPublicKeyHex)
	fmt.Fprintf(&configuration, "preshared_key=%s\nendpoint=%s\nreplace_allowed_ips=true\n",
		presharedKeyHex, endpoint)
	for _, allowedIP := range allowedIPs {
		fmt.Fprintf(&configuration, "allowed_ip=%s\n", allowedIP)
	}
	fmt.Fprintf(&configuration, "persistent_keepalive_interval=%d\n\n", int(keepalive))
	if err := wgDevice.IpcSet(configuration.String()); err != nil {
		return copyCString(buf, buflen, "running=false|detail="+sanitizeWireGuardProbeDetail(err))
	}
	ohosWireGuardRuntime.device = wgDevice
	cleanup = false
	return copyCString(buf, buflen, wireGuardStatusLocked())
}

//export TsnetWireGuardStatus
func TsnetWireGuardStatus(buf *C.char, buflen C.size_t) C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	return copyCString(buf, buflen, wireGuardStatusLocked())
}

//export TsnetWireGuardStop
func TsnetWireGuardStop() C.int {
	ohosWireGuardRuntime.mu.Lock()
	defer ohosWireGuardRuntime.mu.Unlock()
	if ohosWireGuardRuntime.device != nil {
		ohosWireGuardRuntime.device.Close()
		ohosWireGuardRuntime.device = nil
	}
	return 0
}
