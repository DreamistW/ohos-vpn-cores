// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

/*
#include <stdint.h>
*/
import "C"

import (
	"encoding/binary"
	"syscall"
	"time"
)

const (
	tunTestPort = 49731
	tunTimeout  = 3 * time.Second
)

var (
	tunLocalIP  = [4]byte{198, 18, 0, 1}
	tunRemoteIP = [4]byte{198, 18, 0, 2}
	tunPayload  = []byte("tailscale-harmony-tun-loopback")
)

//export GoAdd
func GoAdd(a, b C.int64_t) C.int64_t {
	return a + b
}

//export GoProbeFd
func GoProbeFd(fd C.int32_t) C.int64_t {
	if fd < 0 {
		return -1
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	if errno != 0 {
		return -2
	}
	return C.int64_t(flags)
}

//export GoTunLoopback
func GoTunLoopback(fd C.int32_t) C.int64_t {
	if fd < 0 {
		return -1
	}

	tunFD, err := syscall.Dup(int(fd))
	if err != nil {
		return -2
	}
	defer syscall.Close(tunFD)
	if err = syscall.SetNonblock(tunFD, true); err != nil {
		return -3
	}

	socketFD, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_UDP)
	if err != nil {
		return -4
	}
	defer syscall.Close(socketFD)

	receiveTimeout := syscall.NsecToTimeval(tunTimeout.Nanoseconds())
	if err = syscall.SetsockoptTimeval(socketFD, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &receiveTimeout); err != nil {
		return -5
	}

	destination := &syscall.SockaddrInet4{Port: tunTestPort, Addr: tunRemoteIP}
	if err = syscall.Sendto(socketFD, tunPayload, 0, destination); err != nil {
		return -6
	}

	packet, ipOffset, udpOffset, status := readTestPacket(tunFD)
	if status != 0 {
		return C.int64_t(status)
	}
	makeUDPReply(packet, ipOffset, udpOffset)
	if _, err = syscall.Write(tunFD, packet); err != nil {
		return -10
	}

	received := make([]byte, 256)
	receivedLength, _, err := syscall.Recvfrom(socketFD, received, 0)
	if err != nil {
		return -11
	}
	if string(received[:receivedLength]) != string(tunPayload) {
		return -12
	}
	return 0
}

func readTestPacket(tunFD int) ([]byte, int, int, int) {
	buffer := make([]byte, 2048)
	deadline := time.Now().Add(tunTimeout)
	for time.Now().Before(deadline) {
		packetLength, err := syscall.Read(tunFD, buffer)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK || err == syscall.EINTR {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return nil, 0, 0, -7
		}
		if packetLength == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}

		packet := append([]byte(nil), buffer[:packetLength]...)
		ipOffset := ipv4Offset(packet)
		if ipOffset < 0 || len(packet) < ipOffset+20 {
			continue
		}
		headerLength := int(packet[ipOffset]&0x0f) * 4
		udpOffset := ipOffset + headerLength
		if headerLength < 20 || len(packet) < udpOffset+8 || packet[ipOffset+9] != syscall.IPPROTO_UDP {
			continue
		}
		if [4]byte(packet[ipOffset+16:ipOffset+20]) != tunRemoteIP ||
			binary.BigEndian.Uint16(packet[udpOffset+2:udpOffset+4]) != tunTestPort {
			continue
		}
		udpLength := int(binary.BigEndian.Uint16(packet[udpOffset+4 : udpOffset+6]))
		if udpLength < 8 || udpOffset+udpLength > len(packet) {
			continue
		}
		if string(packet[udpOffset+8:udpOffset+udpLength]) != string(tunPayload) {
			continue
		}
		return packet, ipOffset, udpOffset, 0
	}
	return nil, 0, 0, -8
}

func ipv4Offset(packet []byte) int {
	if len(packet) > 0 && packet[0]>>4 == 4 {
		return 0
	}
	if len(packet) > 4 && packet[4]>>4 == 4 {
		return 4
	}
	return -1
}

func makeUDPReply(packet []byte, ipOffset int, udpOffset int) {
	sourceIP := append([]byte(nil), packet[ipOffset+12:ipOffset+16]...)
	copy(packet[ipOffset+12:ipOffset+16], packet[ipOffset+16:ipOffset+20])
	copy(packet[ipOffset+16:ipOffset+20], sourceIP)

	sourcePort := binary.BigEndian.Uint16(packet[udpOffset : udpOffset+2])
	destinationPort := binary.BigEndian.Uint16(packet[udpOffset+2 : udpOffset+4])
	binary.BigEndian.PutUint16(packet[udpOffset:udpOffset+2], destinationPort)
	binary.BigEndian.PutUint16(packet[udpOffset+2:udpOffset+4], sourcePort)
	packet[udpOffset+6] = 0
	packet[udpOffset+7] = 0

	headerLength := int(packet[ipOffset]&0x0f) * 4
	packet[ipOffset+10] = 0
	packet[ipOffset+11] = 0
	binary.BigEndian.PutUint16(packet[ipOffset+10:ipOffset+12], internetChecksum(packet[ipOffset:ipOffset+headerLength]))
}

func internetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func main() {}
