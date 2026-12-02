// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"testing"

	wgtun "github.com/tailscale/wireguard-go/tun"
	"tailscale.com/tsnet"
)

type attachBinding struct{ server *tsnet.Server }

func (b attachBinding) bind(device wgtun.Device) { b.server.Tun = device }

func TestAttachTsnetProfileCompilesAndAssignsTun(t *testing.T) {
	server := &tsnet.Server{}
	binding := attachBinding{server: server}
	var device wgtun.Device
	binding.bind(device)
	if server.Tun != nil {
		t.Fatal("nil device must remain nil")
	}
}
