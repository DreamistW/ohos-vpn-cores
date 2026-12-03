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
		system: system,
		done:   make(chan struct{}),
		writes: make(chan []byte, tailnetQueueLimit),
	}
	owner.workers.Add(1)
	go owner.writeLoop()
	return owner, nil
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
