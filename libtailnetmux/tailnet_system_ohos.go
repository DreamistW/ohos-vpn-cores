// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

//go:build openharmony

package main

import (
	"errors"
	"io"
	"os"
	"syscall"
	"time"

	wgtun "github.com/tailscale/wireguard-go/tun"
	"tailscale.com/tsnet"
)

type tsnetProfileBinding struct{ server *tsnet.Server }

func (b tsnetProfileBinding) BindTun(device wgtun.Device) { b.server.Tun = device }

// rawSystemTUN 独占系统返回的原始 fd。读语义与单账号路径
// （wireguard-go tun.NewOpenHarmonyFromFD）保持一致：复制描述符、设为非阻塞，
// 之后读写交给 Go 运行时 netpoller。关闭只关闭副本，不碰宿主 fd。
type rawSystemTUN struct {
	file *os.File
}

func newRawSystemTUN(fd int) (rawSystemTUN, error) {
	if fd <= 0 {
		return rawSystemTUN{}, syscall.EINVAL
	}
	duplicated, err := syscall.Dup(fd)
	if err != nil {
		return rawSystemTUN{}, err
	}
	if err := syscall.SetNonblock(duplicated, true); err != nil {
		syscall.Close(duplicated)
		return rawSystemTUN{}, err
	}
	return rawSystemTUN{file: os.NewFile(uintptr(duplicated), "vpn-tun")}, nil
}

func (d rawSystemTUN) Read(buffer []byte) (int, error) { return d.file.Read(buffer) }

func (d rawSystemTUN) Write(packet []byte) (int, error) {
	count, err := d.file.Write(packet)
	if err != nil {
		return 0, err
	}
	if count != len(packet) {
		return 0, io.ErrShortWrite
	}
	return len(packet), nil
}

func (d rawSystemTUN) Close() error { return d.file.Close() }

// OwnOpenHarmonyTun 独占系统返回的原始 fd。每个 tsnet 之后只能拿到内存 TUN。
func OwnOpenHarmonyTun(fd, mtu int) (*TailnetOwner, error) {
	if fd <= 0 || mtu < 576 || mtu > 1500 {
		return nil, os.ErrInvalid
	}
	system, err := newRawSystemTUN(fd)
	if err != nil {
		return nil, err
	}
	owner, err := NewTailnetOwner(NewTailnetMux(), system)
	if err != nil {
		_ = system.Close()
		return nil, err
	}
	owner.workers.Add(1)
	go owner.pump()
	return owner, nil
}

func (o *TailnetOwner) pump() {
	defer o.workers.Done()
	buffer := make([]byte, 65536)
	for {
		size, err := o.system.Read(buffer)
		if size > 0 {
			_ = o.Deliver(append([]byte(nil), buffer[:size]...))
			o.mux.mu.Lock()
			o.mux.readPackets++
			o.mux.lastReadErrno = 0
			o.mux.mu.Unlock()
		}
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) || errors.Is(err, os.ErrClosed) {
			return
		}
		o.mux.mu.Lock()
		o.mux.readErrors++
		o.mux.lastReadErrno = tailnetReadErrno(err)
		o.mux.mu.Unlock()
		// 真实错误不应该忙转；轻微退避后继续读，让计数暴露问题而不是退出转发。
		time.Sleep(5 * time.Millisecond)
	}
}

// tailnetReadErrno 从读错误中提取系统错误码，供诊断计数暴露。
func tailnetReadErrno(err error) uint64 {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uint64(errno)
	}
	return 0
}

// AttachTsnetProfile 在 Start 前把档案内存 TUN 赋给 server.Tun，不设置 TunFD。
func AttachTsnetProfile(server *tsnet.Server, owner *TailnetOwner, profile string, queue *TailnetQueue, mtu int) (wgtun.Device, error) {
	return BindProfileTun(tsnetProfileBinding{server: server}, owner, profile, queue, mtu)
}
