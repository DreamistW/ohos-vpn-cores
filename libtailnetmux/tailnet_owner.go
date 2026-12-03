// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"io"
	"sync"
)

// tailnetSystemDevice 是唯一允许接触系统 TUN 的接口。档案只持有内存队列。
type tailnetSystemDevice interface {
	Read(buffer []byte) (int, error)
	Write(packet []byte) (int, error)
	Close() error
}

// tailnetSwitchDevice 保留转发器和账号队列，只切换系统 TUN 的底层设备。
type tailnetSwitchDevice struct {
	mu sync.Mutex
	device tailnetSystemDevice
	generation uint64
	changed chan struct{}
	closed bool
}

func (d *tailnetSwitchDevice) Read(buffer []byte) (int, error) {
	for {
		d.mu.Lock()
		device, generation := d.device, d.generation
		notify, closed := d.changed, d.closed
		d.mu.Unlock()
		if closed { return 0, io.EOF }
		if device == nil { <-notify; continue }
		n, err := device.Read(buffer)
		d.mu.Lock()
		changed := generation != d.generation
		d.mu.Unlock()
		// 旧设备关闭会唤醒阻塞读取；切换后继续等待新设备，不退出 pump。
		if changed { continue }
		return n, err
	}
}

func (d *tailnetSwitchDevice) Write(packet []byte) (int, error) {
	d.mu.Lock()
	device := d.device
	generation := d.generation
	d.mu.Unlock()
	if device == nil { return 0, io.EOF }
	n, err := device.Write(packet)
	if err != nil && n == 0 {
		d.mu.Lock()
		next, changed := d.device, generation != d.generation
		d.mu.Unlock()
		if changed {
			if next == nil { return 0, io.EOF }
			return next.Write(packet)
		}
	}
	return n, err
}

func (d *tailnetSwitchDevice) Close() error {
	d.mu.Lock()
	device := d.device
	d.device = nil
	d.generation++
	if !d.closed { d.closed = true; close(d.changed) }
	d.mu.Unlock()
	if device != nil { return device.Close() }
	return nil
}

// Replace 先发布新设备再关闭旧副本；宿主持有的原始 fd 不由这里关闭。
func (d *tailnetSwitchDevice) Replace(next tailnetSystemDevice) error {
	if next == nil { return errTailnetInvalid }
	d.mu.Lock()
	previous := d.device
	if d.closed { d.mu.Unlock(); return errTailnetClosed }
	d.device = next
	d.generation++
	close(d.changed)
	d.changed = make(chan struct{})
	d.mu.Unlock()
	if previous != nil { return previous.Close() }
	return nil
}

// Suspend 在宿主销毁旧 VPN 前关闭 fd 副本，读取等待 Replace，不销毁账号。
func (d *tailnetSwitchDevice) Suspend() error {
	d.mu.Lock()
	if d.closed { d.mu.Unlock(); return errTailnetClosed }
	previous := d.device
	d.device = nil
	d.generation++
	d.mu.Unlock()
	if previous != nil { return previous.Close() }
	return nil
}

// TailnetOwner 独占一个系统设备，并把翻译后的流量送进各档案队列。
type TailnetOwner struct {
	mux      *TailnetMux
	system   tailnetSystemDevice
	once     sync.Once
	done     chan struct{}
	workers  sync.WaitGroup
	writes   chan []byte
	closeErr error
}

// NewTailnetOwner 记录系统设备的唯一所有者。调用方不得把同一设备交给 tsnet。
func NewTailnetOwner(mux *TailnetMux, system tailnetSystemDevice) (*TailnetOwner, error) {
	if mux == nil || system == nil {
		return nil, errTailnetInvalid
	}
	owner := &TailnetOwner{
		mux:    mux,
		system: &tailnetSwitchDevice{device: system, changed: make(chan struct{})},
		done:   make(chan struct{}),
		writes: make(chan []byte, tailnetQueueLimit),
	}
	owner.workers.Add(1)
	go owner.writeLoop()
	return owner, nil
}

// ReplaceSystemTun 不关闭账号队列或流映射，现有连接可在路由更新后继续传输。
func (o *TailnetOwner) ReplaceSystemTun(next tailnetSystemDevice) error {
	device, ok := o.system.(*tailnetSwitchDevice)
	if !ok || o.Closed() { return errTailnetClosed }
	if err := device.Replace(next); err != nil { return err }
	o.mux.ReplaceSystemTun()
	return nil
}

// SuspendSystemTun 与 ReplaceSystemTun 成对使用，停止全部账号才调用 Close。
func (o *TailnetOwner) SuspendSystemTun() error {
	device, ok := o.system.(*tailnetSwitchDevice)
	if !ok || o.Closed() { return errTailnetClosed }
	return device.Suspend()
}

// Deliver 读取一包系统流量并按当前路由代次分发。档案队列满时只丢弃该包。
func (o *TailnetOwner) Deliver(packet []byte) error {
	_, err := o.mux.FromHost(packet)
	return err
}

// ReturnFromProfile 把档案回包翻译后交给唯一写者，不让档案直接写系统设备。
func (o *TailnetOwner) ReturnFromProfile(profileID string, packet []byte) error {
	translated, err := o.mux.FromProfile(profileID, packet)
	if err != nil {
		return err
	}
	select {
	case <-o.done:
		return errTailnetClosed
	case o.writes <- translated:
		return nil
	default:
		return errTailnetClosed
	}
}

// Close 关闭系统设备一次。移除档案不会调用这里。
func (o *TailnetOwner) Close() error {
	o.once.Do(func() {
		close(o.done)
		o.closeErr = o.system.Close()
		o.workers.Wait()
	})
	return o.closeErr
}

// Closed reports whether shutdown has begun. A failed system close must not be
// mistaken for a usable owner or receive new profile queues.
func (o *TailnetOwner) Closed() bool {
	select {
	case <-o.done:
		return true
	default:
		return false
	}
}

func (o *TailnetOwner) writeLoop() {
	defer o.workers.Done()
	for {
		select {
		case <-o.done:
			return
		case packet := <-o.writes:
			if _, err := o.system.Write(packet); err != nil && !errors.Is(err, io.EOF) {
				return
			}
		}
	}
}
