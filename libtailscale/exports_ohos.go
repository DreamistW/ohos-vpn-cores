// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT
// Integration with libtailscale retains its upstream BSD-3-Clause license.

package main

/*
#include <errno.h>
#include <stdint.h>
#include <unistd.h>
typedef void (*ohos_product_callback)(uint64_t token);
static inline void call_product_callback(ohos_product_callback cb, uint64_t token) { cb(token); }
*/
import "C"

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"

	// tsnet 不会主动注册 Taildrop；产品核心需要加载其 LocalAPI 和 PeerAPI。
	_ "tailscale.com/feature/taildrop"
	"tailscale.com/hostinfo"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/dnscache"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/version"
)

const (
	maxOHOSLogBytes = 64 * 1024
	ohosClientOS    = "OpenHarmony"
)

// TsnetTaildropList 返回当前档案的发送目标或收件箱，不经过系统网络。
//
//export TsnetTaildropList
func TsnetTaildropList(sd C.int, inbox C.int, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return s.recErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var entries any
	if inbox != 0 {
		entries, err = lc.WaitingFiles(ctx)
	} else {
		targets, listErr := lc.FileTargets(ctx)
		err = listErr
		type targetEntry struct {
			ID   tailcfg.StableNodeID `json:"id"`
			Name string               `json:"name"`
		}
		result := make([]targetEntry, 0, len(targets))
		for _, target := range targets {
			if target.Node != nil {
				result = append(result, targetEntry{ID: target.Node.StableID, Name: target.Node.Name})
			}
		}
		entries = result
	}
	if err != nil {
		return s.recErr(err)
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return s.recErr(err)
	}
	return copyCString(buf, buflen, string(data))
}

// TsnetTaildropTransfer 从调用者提供的 fd 发送文件，或将收件箱中的文件复制到 fd。
// 接收时 target 为空；原件保留，直到调用者确认导出完成。
//
//export TsnetTaildropTransfer
func TsnetTaildropTransfer(sd C.int, target *C.char, name *C.char, fd C.int, size C.int64_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	filename := C.GoString(name)
	if filename == "" || filename == "." || filename == ".." || strings.ContainsAny(filename, `/\`) {
		return C.EINVAL
	}
	dup, err := C.dup(fd)
	if dup < 0 {
		return s.recErr(err)
	}
	file := os.NewFile(uintptr(dup), "taildrop-transfer")
	defer file.Close()
	lc, err := s.s.LocalClient()
	if err != nil {
		return s.recErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if id := C.GoString(target); id != "" {
		return s.recErr(lc.PushFile(ctx, tailcfg.StableNodeID(id), int64(size), filename, file))
	}
	source, length, err := lc.GetWaitingFile(ctx, filename)
	if err != nil {
		return s.recErr(err)
	}
	defer source.Close()
	written, err := io.Copy(file, source)
	if err == nil && length >= 0 && written != length {
		err = io.ErrUnexpectedEOF
	}
	return s.recErr(err)
}

// vpnCoreBuildID 由锁定构建器注入，用于拒绝混用旧核心的设备证据。
var vpnCoreBuildID = "unlocked"

func init() {
	// The OHOS Go port builds with GOOS=openharmony, but some Linux-compatible
	// runtime paths still identify the host as Linux. Override only the
	// control-plane Hostinfo label; keep the system-provided OSVersion (for
	// example, "HongMeng Kernel 1.13.0") intact.
	hostinfo.RegisterHostinfoNewHook(func(hi *tailcfg.Hostinfo) {
		hi.OS = ohosClientOS
	})
}

// TsnetGetClientIdentity returns the non-sensitive version and operating
// system values sent in Tailscale Hostinfo. Keeping this observable through
// the native bridge lets the signed-HAP gate reject unstamped builds.
//
//export TsnetGetClientIdentity
func TsnetGetClientIdentity(buf *C.char, buflen C.size_t) C.int {
	hi := hostinfo.New()
	osVersion := strings.NewReplacer("\r", " ", "\n", " ", "|", " ").Replace(hi.OSVersion)
	return copyCString(buf, buflen, fmt.Sprintf("version=%s|os=%s|osVersion=%s|go=%s|build=%s",
		version.Long(), hi.OS, osVersion, runtime.Version(), vpnCoreBuildID))
}

type ohosLogBuffer struct {
	mu       sync.Mutex
	text     []byte
	timeline []byte
}

var ohosLogs struct {
	sync.Mutex
	current *ohosLogBuffer
	owner   *server
}

var ohosHTTPTracePattern = regexp.MustCompile(`^ohos-http\|request=[0-9]+\|kind=(key|register|map)\|stage=(begin|dns-start|dns-done|tcp-start|tcp-done|tls-start|tls-done|connection|reused|written|first-byte|headers)\|elapsed_ms=[0-9]+\|ok=(true|false)$`)

type ohosStatusSnapshot struct {
	routes         string
	exitNodeStatus string
	authURL        string
	exitNodeNodeID tailcfg.NodeID
}

type ohosProductPeer struct {
	Name           string   `json:"name"`
	DNSName        string   `json:"dnsName"`
	IP             string   `json:"ip"`
	Online         bool     `json:"online"`
	ExitNodeOption bool     `json:"exitNodeOption"`
	Tags           []string `json:"tags"`
}

type ohosProductStatus struct {
	DNSName string            `json:"dnsName"`
	Account string            `json:"account"`
	Peers   []ohosProductPeer `json:"peers"`
}

type ohosStatusCache struct {
	mu                   sync.RWMutex
	owner                *server
	snapshot             ohosStatusSnapshot
	authURLRefreshNeeded bool
	productCallback      C.ohos_product_callback
	productToken         C.uint64_t
}

// TsnetSetProductStatusCallback sends a payload-free invalidation. Native owns
// the callback lifetime and rejects tokens from replaced sessions.
//
//export TsnetSetProductStatusCallback
func TsnetSetProductStatusCallback(sd C.int, cb C.ohos_product_callback, token C.uint64_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if _, err := getOHOSStatusSnapshot(sd, s); err != nil {
		return s.recErr(err)
	}
	ohosStatusCaches.Lock()
	cache := ohosStatusCaches.byDescriptor[sd]
	ohosStatusCaches.Unlock()
	if cache == nil || cache.owner != s {
		return C.EBADF
	}
	cache.mu.Lock()
	cache.productCallback, cache.productToken = cb, token
	cache.mu.Unlock()
	return 0
}

var ohosStatusCaches = struct {
	sync.Mutex
	byDescriptor map[C.int]*ohosStatusCache
}{byDescriptor: make(map[C.int]*ohosStatusCache)}

func snapshotFromStatus(status *ipnstate.Status) ohosStatusSnapshot {
	routeSet := make(map[string]struct{})
	for _, peer := range status.Peer {
		if peer == nil || peer.PrimaryRoutes == nil {
			continue
		}
		for i := 0; i < peer.PrimaryRoutes.Len(); i++ {
			prefix := peer.PrimaryRoutes.At(i)
			if !prefix.IsValid() || prefix.Bits() == 0 {
				continue
			}
			routeSet[prefix.Masked().String()] = struct{}{}
		}
	}
	routes := make([]string, 0, len(routeSet))
	for route := range routeSet {
		routes = append(routes, route)
	}
	sort.Strings(routes)

	exitNodeStatus := ""
	var exitNodeNodeID tailcfg.NodeID
	if status.ExitNodeStatus != nil {
		ips := make([]string, 0, len(status.ExitNodeStatus.TailscaleIPs))
		for _, prefix := range status.ExitNodeStatus.TailscaleIPs {
			if prefix.IsValid() {
				ips = append(ips, prefix.Addr().Unmap().String())
			}
		}
		sort.Strings(ips)
		exitNodeStatus = fmt.Sprintf("online=%t|ips=%s",
			status.ExitNodeStatus.Online, strings.Join(ips, ","))
		for _, peer := range status.Peer {
			if peer != nil && peer.ID == status.ExitNodeStatus.ID {
				exitNodeNodeID = peer.NodeID
				break
			}
		}
	}
	return ohosStatusSnapshot{
		routes:         strings.Join(routes, ","),
		exitNodeStatus: exitNodeStatus,
		authURL:        status.AuthURL,
		exitNodeNodeID: exitNodeNodeID,
	}
}

func refreshOHOSStatusCache(ctx context.Context, s *server, cache *ohosStatusCache) error {
	lc, err := s.s.LocalClient()
	if err != nil {
		return err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return err
	}
	cache.mu.Lock()
	cache.snapshot = snapshotFromStatus(status)
	cache.mu.Unlock()
	return nil
}

func watchOHOSStatus(sd C.int, s *server, cache *ohosStatusCache) {
	lc, err := s.s.LocalClient()
	if err != nil {
		s.s.Logf("ohos status watch: local client: %v", err)
		return
	}
	watcher, err := lc.WatchIPNBus(context.Background(),
		ipn.NotifyInitialStatus|ipn.NotifyPeerChanges|ipn.NotifyPeerPatches)
	if err != nil {
		s.s.Logf("ohos status watch: subscribe: %v", err)
		return
	}
	defer watcher.Close()
	defer func() {
		ohosStatusCaches.Lock()
		if ohosStatusCaches.byDescriptor[sd] == cache {
			delete(ohosStatusCaches.byDescriptor, sd)
		}
		ohosStatusCaches.Unlock()
	}()
	for {
		notify, err := watcher.Next()
		if err != nil {
			return
		}
		// 新版移除了 Notify.NetMap，初始状态与 SelfChange 取代完整映射事件。
		if notify.InitialStatus != nil {
			cache.mu.Lock()
			cache.snapshot = snapshotFromStatus(notify.InitialStatus)
			cache.mu.Unlock()
		}
		cache.mu.RLock()
		exitNodeNodeID := cache.snapshot.exitNodeNodeID
		cache.mu.RUnlock()
		for _, peerChange := range notify.PeerChangedPatch {
			if peerChange != nil && peerChange.NodeID == exitNodeNodeID && peerChange.Online != nil {
				cache.mu.Lock()
				_, ips, ok := strings.Cut(cache.snapshot.exitNodeStatus, "|ips=")
				if ok {
					cache.snapshot.exitNodeStatus = fmt.Sprintf("online=%t|ips=%s", *peerChange.Online, ips)
				}
				cache.mu.Unlock()
			}
		}
		refresh := notify.SelfChange != nil || notify.State != nil || notify.Prefs != nil ||
			len(notify.PeersChanged) > 0 || len(notify.PeersRemoved) > 0 || len(notify.UserProfiles) > 0
		if refresh {
			if err := refreshOHOSStatusCache(context.Background(), s, cache); err != nil {
				s.s.Logf("ohos status watch: refresh: %v", err)
			}
		}
		if notify.InitialStatus != nil || refresh ||
			len(notify.PeersChanged) > 0 || len(notify.PeersRemoved) > 0 || len(notify.PeerChangedPatch) > 0 {
			cache.mu.RLock()
			cb, token := cache.productCallback, cache.productToken
			cache.mu.RUnlock()
			if cb != nil {
				C.call_product_callback(cb, token)
			}
		}
	}
}

func getOHOSStatusSnapshot(sd C.int, s *server) (ohosStatusSnapshot, error) {
	ohosStatusCaches.Lock()
	cache := ohosStatusCaches.byDescriptor[sd]
	if cache == nil || cache.owner != s {
		cache = &ohosStatusCache{owner: s}
		if err := refreshOHOSStatusCache(context.Background(), s, cache); err != nil {
			ohosStatusCaches.Unlock()
			return ohosStatusSnapshot{}, err
		}
		ohosStatusCaches.byDescriptor[sd] = cache
		go watchOHOSStatus(sd, s, cache)
	}
	ohosStatusCaches.Unlock()
	cache.mu.RLock()
	snapshot := cache.snapshot
	cache.mu.RUnlock()
	return snapshot, nil
}

func refreshAndGetOHOSStatusSnapshot(sd C.int, s *server) (ohosStatusSnapshot, error) {
	if _, err := getOHOSStatusSnapshot(sd, s); err != nil {
		return ohosStatusSnapshot{}, err
	}
	ohosStatusCaches.Lock()
	cache := ohosStatusCaches.byDescriptor[sd]
	ohosStatusCaches.Unlock()
	if cache == nil || cache.owner != s {
		return ohosStatusSnapshot{}, fmt.Errorf("ohos status cache unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := refreshOHOSStatusCache(ctx, s, cache); err != nil {
		return ohosStatusSnapshot{}, err
	}
	cache.mu.RLock()
	snapshot := cache.snapshot
	cache.mu.RUnlock()
	return snapshot, nil
}

func setOHOSAuthURLRefreshNeeded(sd C.int, s *server, needed bool) {
	ohosStatusCaches.Lock()
	cache := ohosStatusCaches.byDescriptor[sd]
	if cache != nil && cache.owner == s {
		cache.mu.Lock()
		cache.authURLRefreshNeeded = needed
		cache.mu.Unlock()
	}
	ohosStatusCaches.Unlock()
}

func isOHOSAuthURLRefreshNeeded(sd C.int, s *server) bool {
	ohosStatusCaches.Lock()
	defer ohosStatusCaches.Unlock()
	cache := ohosStatusCaches.byDescriptor[sd]
	if cache == nil || cache.owner != s {
		return false
	}
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	return cache.authURLRefreshNeeded
}

// TsnetSetPhysicalInterface supplies the real HarmonyOS policy-network
// interface to netmon. POSIX interface flags retain stale WLAN state after a
// WLAN-to-cellular switch and cannot identify the active underlay alone.
//
//export TsnetSetPhysicalInterface
func TsnetSetPhysicalInterface(value *C.char) C.int {
	if value == nil {
		return C.EINVAL
	}
	name := strings.TrimSpace(C.GoString(value))
	if name == "" {
		return C.EINVAL
	}
	if err := netmon.SetOpenHarmonyDefaultRouteInterface(name); err != nil {
		return C.ENODEV
	}
	return 0
}

//export TsnetSetTunFD
func TsnetSetTunFD(sd, fd, mtu C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if fd <= 0 || mtu < 576 || mtu > 1500 {
		return C.EINVAL
	}
	s.s.TunFD = int(fd)
	s.s.TunMTU = int(mtu)
	s.s.AcceptRoutes = true
	s.recErr(nil)
	return 0
}

var ohosTailnetOwner *TailnetOwner

// TsnetTailnetMuxOwned 报告转发器是否已持有系统 TUN。
//
//export TsnetTailnetMuxOwned
func TsnetTailnetMuxOwned() C.int {
	if ohosTailnetOwner != nil && !ohosTailnetOwner.Closed() {
		return 1
	}
	return 0
}

// TsnetTailnetMuxDetach 移除一个档案并关闭其队列，不触碰系统 TUN。
// Native 生命周期锁内先调用本函数，再关闭该档案的 tsnet server，避免读循环等待队列。
//
//export TsnetTailnetMuxDetach
func TsnetTailnetMuxDetach(profile *C.char) C.int {
	if ohosTailnetOwner == nil || profile == nil {
		return C.EBADF
	}
	name := strings.TrimSpace(C.GoString(profile))
	if name == "" {
		return C.EINVAL
	}
	if err := ohosTailnetOwner.mux.RemoveProfile(name); err != nil {
		if errors.Is(err, errTailnetMissing) {
			// Detach is idempotent: an already-removed queue cannot retain a live server binding.
			return 0
		}
		return C.EIO
	}
	return 0
}

// TsnetTailnetMuxShutdown closes all profile queues and releases the shared system TUN owner.
// It is the full-stop path; normal profile changes must use TsnetTailnetMuxDetach.
//
//export TsnetTailnetMuxShutdown
func TsnetTailnetMuxShutdown() C.int {
	owner := ohosTailnetOwner
	if owner == nil {
		return 0
	}
	owner.mux.CloseProfiles()
	err := owner.Close()
	if err != nil {
		return C.EIO
	}
	ohosTailnetOwner = nil
	return 0
}

// TsnetTailnetMuxOpen 让转发器独占系统 TUN。已有单账号 TunFD 路径不得同时使用。
//
//export TsnetTailnetMuxOpen
func TsnetTailnetMuxOpen(fd, mtu C.int) C.int {
	if ohosTailnetOwner != nil || fd <= 0 || mtu < 576 || mtu > 1500 {
		return C.EBUSY
	}
	owner, err := OwnOpenHarmonyTun(int(fd), int(mtu))
	if err != nil {
		return C.EIO
	}
	ohosTailnetOwner = owner
	return 0
}

// TsnetTailnetMuxAttach 在 TsnetStart 前把该 server 接到自己的内存 TUN。
//
//export TsnetTailnetMuxAttach
func TsnetTailnetMuxAttach(sd C.int, profile *C.char) C.int {
	server := getServer(sd)
	if server == nil || ohosTailnetOwner == nil || profile == nil {
		return C.EBADF
	}
	name := strings.TrimSpace(C.GoString(profile))
	self4, self6, err := ohosTailnetOwner.mux.NextSelfAddresses()
	if err != nil {
		return C.ENOMEM
	}
	queue, err := ohosTailnetOwner.mux.AddProfile(name, self4, self6)
	if err != nil {
		return C.EEXIST
	}
	if _, err = AttachTsnetProfile(server.s, ohosTailnetOwner, name, queue, 1280); err != nil {
		_ = ohosTailnetOwner.mux.RemoveProfile(name)
		return C.EIO
	}
	server.s.TunFD = 0
	return 0
}

// TsnetTailnetMuxCounters 返回转发器诊断计数：转发/丢弃包数、系统 fd 读取的
// 包数与错误数、最后一次读错误码、系统 TUN 代次。不包含地址或载荷。
// 档案增减不得改变 tunGeneration；非零说明系统 TUN 被替换过。
//
//export TsnetTailnetMuxCounters
func TsnetTailnetMuxCounters(forwarded, dropped, readPackets, readErrors, lastReadErrno, tunGeneration *C.uint64_t) C.int {
	if ohosTailnetOwner == nil || forwarded == nil || dropped == nil ||
		readPackets == nil || readErrors == nil || lastReadErrno == nil || tunGeneration == nil {
		return C.EBADF
	}
	mux := ohosTailnetOwner.mux
	mux.mu.Lock()
	defer mux.mu.Unlock()
	*forwarded = C.uint64_t(mux.forwarded)
	*dropped = C.uint64_t(mux.dropped)
	*readPackets = C.uint64_t(mux.readPackets)
	*readErrors = C.uint64_t(mux.readErrors)
	*lastReadErrno = C.uint64_t(mux.lastReadErrno)
	*tunGeneration = C.uint64_t(mux.tunGeneration)
	return 0
}

// TsnetTailnetMuxRouteCounters 返回指定路由前缀的转发、暂停、不路由和丢弃计数。
//
//export TsnetTailnetMuxRouteCounters
func TsnetTailnetMuxRouteCounters(prefix *C.char, forwarded, paused, unrouted, dropped *C.uint64_t) C.int {
	if ohosTailnetOwner == nil || prefix == nil || forwarded == nil || paused == nil ||
		unrouted == nil || dropped == nil {
		return C.EBADF
	}
	routePrefix, err := netip.ParsePrefix(C.GoString(prefix))
	if err != nil || !routePrefix.IsValid() {
		return C.EINVAL
	}
	counters := ohosTailnetOwner.mux.RouteCounters(routePrefix.Masked())
	*forwarded = C.uint64_t(counters.Forwarded)
	*paused = C.uint64_t(counters.Paused)
	*unrouted = C.uint64_t(counters.Unrouted)
	*dropped = C.uint64_t(counters.Dropped)
	return 0
}

// TsnetTailnetMuxSetSelf 在节点拿到尾网地址后更新档案身份，不重建系统 TUN。
//
//export TsnetTailnetMuxSetSelf
func TsnetTailnetMuxSetSelf(sd C.int, profile *C.char) C.int {
	server := getServer(sd)
	if server == nil || ohosTailnetOwner == nil || profile == nil || !server.started {
		return C.EBADF
	}
	ip4, ip6 := server.s.TailscaleIPs()
	if !ip4.IsValid() || !ip6.IsValid() {
		return C.EAGAIN
	}
	name := strings.TrimSpace(C.GoString(profile))
	if err := ohosTailnetOwner.mux.SetSelf(name, ip4, ip6); err != nil {
		return C.ENOENT
	}
	client, err := server.s.LocalClient()
	if err != nil {
		return server.recErr(err)
	}
	status, err := client.Status(context.Background())
	if err != nil {
		return server.recErr(err)
	}
	if status.CurrentTailnet != nil && status.CurrentTailnet.MagicDNSSuffix != "" {
		_ = ohosTailnetOwner.mux.SetDNSSuffix(name, status.CurrentTailnet.MagicDNSSuffix)
	} else if status.MagicDNSSuffix != "" {
		_ = ohosTailnetOwner.mux.SetDNSSuffix(name, status.MagicDNSSuffix)
	}
	for _, peer := range status.Peer {
		if peer == nil {
			continue
		}
		for _, address := range peer.TailscaleIPs {
			if _, err := ohosTailnetOwner.mux.Lease(name, string(peer.ID), address.Unmap()); err != nil {
				return C.EIO
			}
		}
	}
	return 0
}

// TsnetSetExitNodeIP selects an approved Tailnet peer for default-route
// traffic. An empty string explicitly disables exit-node selection.
//
//export TsnetSetExitNodeIP
func TsnetSetExitNodeIP(sd C.int, value *C.char) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if value == nil {
		return C.EINVAL
	}
	raw := strings.TrimSpace(C.GoString(value))
	// 已启动账号通过 LocalAPI 就地修改出口，不重启其他账号或共享 TUN。
	if s.started {
		var address netip.Addr
		if raw != "" {
			parsed, err := netip.ParseAddr(raw)
			if err != nil {
				return s.recErr(err)
			}
			address = parsed.Unmap()
		}
		lc, err := s.s.LocalClient()
		if err != nil {
			return s.recErr(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err = lc.EditPrefs(ctx, &ipn.MaskedPrefs{
			Prefs: ipn.Prefs{ExitNodeIP: address},
			ExitNodeIPSet: true,
			ExitNodeIDSet: true,
		})
		if err != nil {
			return s.recErr(err)
		}
		s.s.ExitNodeIP = address
		return s.recErr(nil)
	}
	if raw == "" {
		s.s.ExitNodeIP = netip.Addr{}
		s.recErr(nil)
		return 0
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return s.recErr(err)
	}
	s.s.ExitNodeIP = ip.Unmap()
	s.recErr(nil)
	return 0
}

// TsnetTailnetMuxReplaceTun 替换系统设备但保留账号队列、地址租约与流映射。
//
//export TsnetTailnetMuxSuspendTun
func TsnetTailnetMuxSuspendTun() C.int {
	if ohosTailnetOwner == nil || ohosTailnetOwner.Closed() { return C.EBADF }
	if err := ohosTailnetOwner.SuspendSystemTun(); err != nil { return C.EIO }
	return 0
}

// TsnetTailnetMuxReplaceTun 在路由重建后恢复系统设备。
//
//export TsnetTailnetMuxReplaceTun
func TsnetTailnetMuxReplaceTun(fd C.int) C.int {
	if ohosTailnetOwner == nil || ohosTailnetOwner.Closed() { return C.EBADF }
	next, err := newRawSystemTUN(int(fd))
	if err != nil { return C.EINVAL }
	if err := ohosTailnetOwner.ReplaceSystemTun(next); err != nil { return C.EIO }
	return 0
}

// TsnetGetPrimaryRoutes returns control-plane-selected subnet routes as a
// comma-separated list. Default routes are intentionally excluded; selecting
// an exit node is a separate, explicit operation.
//
//export TsnetGetPrimaryRoutes
func TsnetGetPrimaryRoutes(sd C.int, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	snapshot, err := getOHOSStatusSnapshot(sd, s)
	if err != nil {
		return s.recErr(err)
	}
	s.recErr(nil)
	return copyCString(buf, buflen, snapshot.routes)
}

// TsnetGetExitNodeStatus returns the selected exit node as
// "online=<bool>|ips=<comma-separated Tailnet IPs>". An empty string means no
// exit node has been selected by LocalBackend yet.
//
//export TsnetGetExitNodeStatus
func TsnetGetExitNodeStatus(sd C.int, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	snapshot, err := getOHOSStatusSnapshot(sd, s)
	if err != nil {
		return s.recErr(err)
	}
	s.recErr(nil)
	return copyCString(buf, buflen, snapshot.exitNodeStatus)
}

// TsnetTailnetMuxEffective 返回某档案内规范地址当前的有效租约地址。
// 附加档案的对端若与主档案共用规范地址，主机只能经该地址访问。
//
//export TsnetTailnetMuxEffective
func TsnetTailnetMuxEffective(profile, canonical *C.char, buf *C.char, buflen C.size_t) C.int {
	if ohosTailnetOwner == nil || profile == nil || canonical == nil || buf == nil || buflen == 0 {
		return C.EBADF
	}
	name := strings.TrimSpace(C.GoString(profile))
	addr, err := netip.ParseAddr(strings.TrimSpace(C.GoString(canonical)))
	if err != nil {
		return C.EINVAL
	}
	ohosTailnetOwner.mux.mu.Lock()
	effective, ok := ohosTailnetOwner.mux.effectiveLocked(name, addr.Unmap())
	ohosTailnetOwner.mux.mu.Unlock()
	if !ok {
		return C.ENOENT
	}
	return copyCString(buf, buflen, effective.String())
}

// TsnetTailnetEchoListen 在 debug 闸门档案的 netstack 内启动精确回显
// （TCP 逐行 + UDP 数据报，同一端口）。仅限闸门进程调用，产品路径不得使用。
//
//export TsnetTailnetEchoListen
func TsnetTailnetEchoListen(sd, port C.int) C.int {
	server := getServer(sd)
	if server == nil || !server.started || port < 1024 || port > 65535 {
		return C.EBADF
	}
	address := fmt.Sprintf(":%d", int(port))
	tcpListener, err := server.s.Listen("tcp", address)
	if err != nil {
		return C.EIO
	}
	go serveTailnetEchoTCP(tcpListener)
	packetConn, err := server.s.ListenPacket("udp", address)
	if err != nil {
		// TCP 回显已可用；UDP 失败不阻塞闸门。
		return 0
	}
	go serveTailnetEchoUDP(packetConn)
	return 0
}

func serveTailnetEchoTCP(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			reader := bufio.NewReader(c)
			for {
				line, err := reader.ReadString('\n')
				if err != nil && line == "" {
					return
				}
				token := strings.TrimSuffix(line, "\n")
				if len(token) < 8 || len(token) > 96 {
					return
				}
				if _, err := c.Write([]byte(token + "\n")); err != nil {
					return
				}
			}
		}(conn)
	}
}

func serveTailnetEchoUDP(conn net.PacketConn) {
	buffer := make([]byte, 256)
	for {
		size, remote, err := conn.ReadFrom(buffer)
		if err != nil {
			return
		}
		token := string(buffer[:size])
		if len(token) < 8 || len(token) > 96 {
			continue
		}
		conn.WriteTo(buffer[:size], remote)
	}
}

// TsnetTailnetMuxSetRoutes 整体切换公告路由、冲突选择与唯一出口。
// routesSpec 为 "prefix|profile" 逗号列表；choicesSpec 为 "prefix|profile"
// （归属）或 "prefix|"（不路由）。产品按档案路由状态调用，闸门用合成冲突。
//
//export TsnetTailnetMuxSetRoutes
func TsnetTailnetMuxSetRoutes(routesSpec, choicesSpec, exitProfile *C.char, exitReady C.int) C.int {
	if ohosTailnetOwner == nil || routesSpec == nil || choicesSpec == nil || exitProfile == nil {
		return C.EBADF
	}
	routes := []TailnetRoute{}
	for _, entry := range strings.Split(C.GoString(routesSpec), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, "|", 2)
		if len(parts) != 2 {
			return C.EINVAL
		}
		prefix, err := netip.ParsePrefix(parts[0])
		if err != nil {
			return C.EINVAL
		}
		routes = append(routes, TailnetRoute{Profile: strings.TrimSpace(parts[1]), Prefix: prefix})
	}
	choices := []TailnetChoice{}
	for _, entry := range strings.Split(C.GoString(choicesSpec), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, "|", 2)
		if len(parts) != 2 {
			return C.EINVAL
		}
		prefix, err := netip.ParsePrefix(parts[0])
		if err != nil {
			return C.EINVAL
		}
		choices = append(choices, TailnetChoice{
			Prefix:  prefix,
			Profile: strings.TrimSpace(parts[1]),
			Unroute: strings.TrimSpace(parts[1]) == "",
		})
	}
	exit := strings.TrimSpace(C.GoString(exitProfile))
	if err := ohosTailnetOwner.mux.SetRoutes(routes, choices, exit, exitReady != 0); err != nil {
		if errors.Is(err, errTailnetConflict) {
			return C.EEXIST
		}
		if errors.Is(err, errTailnetMissing) {
			return C.ENOENT
		}
		return C.EINVAL
	}
	return 0
}

// TsnetTailnetMuxConflicts 返回尚无归属选择、由多个档案同时公告的前缀列表。
//
//export TsnetTailnetMuxConflicts
func TsnetTailnetMuxConflicts(buf *C.char, buflen C.size_t) C.int {
	if ohosTailnetOwner == nil || buf == nil || buflen == 0 {
		return C.EBADF
	}
	prefixes := ohosTailnetOwner.mux.Conflicts()
	parts := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		parts = append(parts, prefix.String())
	}
	return copyCString(buf, buflen, strings.Join(parts, ","))
}

func copyCString(dst *C.char, dstLen C.size_t, value string) C.int {
	if dst == nil || dstLen == 0 {
		return C.EINVAL
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(dstLen))
	if len(value) >= len(out) {
		copy(out[:len(out)-1], value)
		out[len(out)-1] = 0
		return C.ERANGE
	}
	n := copy(out, value)
	out[n] = 0
	return 0
}

func selfFDCount() (int, error) {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, err
	}
	return len(entries), nil
}

// TsnetRunSocketCloseProbe distinguishes OHOS Go socket-close and interface
// enumeration behavior from long-running Tailscale engine behavior.
//
//export TsnetRunSocketCloseProbe
func TsnetRunSocketCloseProbe(iterations C.int, buf *C.char, buflen C.size_t) C.int {
	if iterations <= 0 || iterations > 10000 {
		return C.EINVAL
	}
	baseline, err := selfFDCount()
	if err != nil {
		return copyCString(buf, buflen, fmt.Sprintf("FAIL|stage=baseline|detail=%v", err))
	}
	for i := 0; i < int(iterations); i++ {
		listener, listenErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if listenErr != nil {
			return copyCString(buf, buflen,
				fmt.Sprintf("FAIL|stage=listen-udp|iteration=%d|detail=%v", i, listenErr))
		}
		if closeErr := listener.Close(); closeErr != nil {
			return copyCString(buf, buflen,
				fmt.Sprintf("FAIL|stage=close-udp|iteration=%d|detail=%v", i, closeErr))
		}
	}
	afterUDP, err := selfFDCount()
	if err != nil {
		return copyCString(buf, buflen, fmt.Sprintf("FAIL|stage=after-udp|detail=%v", err))
	}
	for i := 0; i < int(iterations); i++ {
		if _, interfacesErr := net.Interfaces(); interfacesErr != nil {
			return copyCString(buf, buflen,
				fmt.Sprintf("FAIL|stage=interfaces|iteration=%d|detail=%v", i, interfacesErr))
		}
	}
	afterInterfaces, err := selfFDCount()
	if err != nil {
		return copyCString(buf, buflen, fmt.Sprintf("FAIL|stage=after-interfaces|detail=%v", err))
	}
	return copyCString(buf, buflen,
		fmt.Sprintf("PASS|iterations=%d|baseline=%d|afterUdp=%d|udpDelta=%d|afterInterfaces=%d|interfacesDelta=%d",
			iterations, baseline, afterUDP, afterUDP-baseline,
			afterInterfaces, afterInterfaces-afterUDP))
}

// TsnetGetAuthURL exposes the interactive login URL maintained by tsnet's
// LocalAPI. It is intentionally kept as a small overlay so the upstream
// libtailscale source can remain unmodified.
//
//export TsnetGetAuthURL
func TsnetGetAuthURL(sd C.int, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	snapshot, err := getOHOSStatusSnapshot(sd, s)
	if err != nil {
		return s.recErr(err)
	}
	// StartLoginInteractive requests refreshes until AuthURL becomes available
	// because that transition does not necessarily include peer or prefs
	// changes. Do not infer this from an empty URL: successful authorization also
	// clears the URL and foreground status checks must remain non-blocking.
	if isOHOSAuthURLRefreshNeeded(sd, s) {
		snapshot, err = refreshAndGetOHOSStatusSnapshot(sd, s)
		if err != nil {
			return s.recErr(err)
		}
		if snapshot.authURL != "" {
			setOHOSAuthURLRefreshNeeded(sd, s, false)
		}
	}
	s.recErr(nil)
	return copyCString(buf, buflen, snapshot.authURL)
}

// TsnetStartLoginInteractive handles platforms where LocalBackend reaches
// NeedsLogin after tsnet's one-time startup check has already run.
//
//export TsnetStartLoginInteractive
func TsnetStartLoginInteractive(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return s.recErr(err)
	}
	if err := lc.StartLoginInteractive(context.Background()); err != nil {
		return s.recErr(err)
	}
	setOHOSAuthURLRefreshNeeded(sd, s, true)
	return s.recErr(nil)
}

// TsnetLogout removes the current node identity through Tailscale LocalAPI.
// It must run in the process that owns the active tsnet server.
//
//export TsnetLogout
func TsnetLogout(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return s.recErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := lc.Logout(ctx); err != nil {
		return s.recErr(err)
	}
	setOHOSAuthURLRefreshNeeded(sd, s, false)
	return s.recErr(nil)
}

// TsnetGetStatusJSON refreshes the route/exit snapshot from the same status
// that supplies OHOSControlMapReady. Peer details are omitted from the JSON.
//
//export TsnetGetStatusJSON
func TsnetGetStatusJSON(sd C.int, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return s.recErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	status, err := lc.Status(ctx)
	if err != nil {
		return s.recErr(err)
	}
	if _, err := getOHOSStatusSnapshot(sd, s); err != nil {
		return s.recErr(err)
	}
	ohosStatusCaches.Lock()
	cache := ohosStatusCaches.byDescriptor[sd]
	ohosStatusCaches.Unlock()
	if cache != nil && cache.owner == s {
		cache.mu.Lock()
		cache.snapshot = snapshotFromStatus(status)
		cache.mu.Unlock()
	}
	status.Peer = nil
	encoded, err := json.Marshal(status)
	if err != nil {
		return s.recErr(err)
	}
	s.recErr(nil)
	return copyCString(buf, buflen, string(encoded))
}

// TsnetGetProductStatusJSON returns the user-facing identity and peer list in
// a stable, minimal JSON shape. It deliberately excludes node keys, endpoints,
// profile images and other diagnostic-only status fields.
//
//export TsnetGetProductStatusJSON
func TsnetGetProductStatusJSON(sd C.int, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return s.recErr(err)
	}
	status, err := lc.Status(context.Background())
	if err != nil {
		return s.recErr(err)
	}
	product := ohosProductStatus{Peers: make([]ohosProductPeer, 0, len(status.Peer))}
	if status.Self != nil {
		product.DNSName = strings.TrimSuffix(status.Self.DNSName, ".")
		if profile, ok := status.User[status.Self.UserID]; ok {
			product.Account = profile.LoginName
		}
	}
	for _, peer := range status.Peer {
		if peer == nil || len(peer.TailscaleIPs) == 0 {
			continue
		}
		ip := ""
		for _, candidate := range peer.TailscaleIPs {
			if candidate.Is4() {
				ip = candidate.String()
				break
			}
		}
		if ip == "" {
			ip = peer.TailscaleIPs[0].String()
		}
		name := peer.HostName
		if name == "" {
			name = strings.TrimSuffix(peer.DNSName, ".")
		}
		exitNodeOption := peer.ExitNodeOption
		if !exitNodeOption && peer.AllowedIPs != nil {
			for i := 0; i < peer.AllowedIPs.Len(); i++ {
				prefix := peer.AllowedIPs.At(i)
				if prefix.IsValid() && prefix.Bits() == 0 {
					exitNodeOption = true
					break
				}
			}
		}
		tags := make([]string, 0)
		if peer.Tags != nil {
			for i := 0; i < peer.Tags.Len(); i++ {
				tags = append(tags, peer.Tags.At(i))
			}
		}
		product.Peers = append(product.Peers, ohosProductPeer{
			Name: name, DNSName: strings.TrimSuffix(peer.DNSName, "."), IP: ip, Online: peer.Online,
			ExitNodeOption: exitNodeOption, Tags: tags,
		})
	}
	sort.Slice(product.Peers, func(i, j int) bool {
		if product.Peers[i].Name == product.Peers[j].Name {
			return product.Peers[i].IP < product.Peers[j].IP
		}
		return product.Peers[i].Name < product.Peers[j].Name
	})
	encoded, err := json.Marshal(product)
	if err != nil {
		return s.recErr(err)
	}
	s.recErr(nil)
	return copyCString(buf, buflen, string(encoded))
}

// TsnetPing performs the same TSMP probe used by `tailscale ping`. The result
// is returned as ipnstate.PingResult JSON so callers can show measured latency
// without requiring raw-socket privileges in the HarmonyOS application.
//
//export TsnetPing
func TsnetPing(sd C.int, value *C.char, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if value == nil {
		return C.EINVAL
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(C.GoString(value)))
	if err != nil {
		return s.recErr(err)
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return s.recErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := lc.Ping(ctx, ip.Unmap(), tailcfg.PingTSMP)
	if err != nil {
		return s.recErr(err)
	}
	if result.Err != "" {
		return s.recErr(fmt.Errorf("%s", result.Err))
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return s.recErr(err)
	}
	s.recErr(nil)
	return copyCString(buf, buflen, string(encoded))
}

// TsnetEnableMemoryLogs installs a bounded in-memory logger. HarmonyOS does
// not reliably route a Go shared library's stderr into hilog.
//
//export TsnetEnableMemoryLogs
func TsnetEnableMemoryLogs(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	buffer := new(ohosLogBuffer)
	started := time.Now()
	dnscache.SetDebugLoggingEnabled(true)
	ohosLogs.Lock()
	ohosLogs.current = buffer
	ohosLogs.owner = s
	ohosLogs.Unlock()
	s.s.Logf = func(format string, args ...any) {
		line := []byte(fmt.Sprintf(format, args...) + "\n")
		buffer.mu.Lock()
		defer buffer.mu.Unlock()
		stage := ""
		message := string(line)
		if offset := strings.Index(message, "ohos-http|"); offset >= 0 && len(buffer.timeline) < 32768 {
			event := strings.TrimSpace(message[offset:])
			if ohosHTTPTracePattern.MatchString(event) {
				buffer.timeline = fmt.Appendf(buffer.timeline, "%s|core_ms=%d\n", event, time.Since(started).Milliseconds())
			}
		}
		switch {
		case strings.Contains(message, "doLogin(regen="):
			stage = "login-begin"
		case strings.Contains(message, "control server key from"):
			stage = "server-key-ready"
		case strings.Contains(message, "RegisterReq: onode="):
			stage = "register-send"
		case strings.Contains(message, "RegisterReq: got response;"):
			stage = "register-response"
		case strings.Contains(message, "using fallback resolver"):
			stage = "dns-fallback"
		case strings.Contains(message, "resolved to IP"):
			stage = "dns-resolved"
		case strings.Contains(message, "controlhttp: succeeded dialing"):
			stage = "control-dial-ready"
		case strings.Contains(message, "controlhttp: failed dialing"):
			stage = "control-dial-failed"
		case strings.Contains(message, "netmap diff:"), strings.Contains(message, "netmap: got new map"):
			stage = "map-received"
		}
		if stage != "" && len(buffer.timeline) < 32768 {
			buffer.timeline = fmt.Appendf(buffer.timeline, "stage=%s|elapsed_ms=%d\n", stage, time.Since(started).Milliseconds())
		}
		if len(line) >= maxOHOSLogBytes {
			buffer.text = append(buffer.text[:0], line[len(line)-maxOHOSLogBytes:]...)
			return
		}
		if overflow := len(buffer.text) + len(line) - maxOHOSLogBytes; overflow > 0 {
			copy(buffer.text, buffer.text[overflow:])
			buffer.text = buffer.text[:len(buffer.text)-overflow]
		}
		buffer.text = append(buffer.text, line...)
	}
	s.recErr(nil)
	return 0
}

// TsnetGetConnectionTimeline exposes only fixed categories and durations;
// raw control logs, URLs, keys, node identity and addresses never cross this ABI.
//
//export TsnetGetConnectionTimeline
func TsnetGetConnectionTimeline(sd C.int, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	ohosLogs.Lock()
	buffer := ohosLogs.current
	if ohosLogs.owner != s {
		buffer = nil
	}
	ohosLogs.Unlock()
	if buffer == nil {
		return copyCString(buf, buflen, "")
	}
	buffer.mu.Lock()
	timeline := string(buffer.timeline)
	buffer.mu.Unlock()
	return copyCString(buf, buflen, timeline)
}

//export TsnetGetMemoryLogs
func TsnetGetMemoryLogs(sd C.int, buf *C.char, buflen C.size_t) C.int {
	if getServer(sd) == nil {
		return C.EBADF
	}
	ohosLogs.Lock()
	buffer := ohosLogs.current
	ohosLogs.Unlock()
	if buffer == nil {
		return copyCString(buf, buflen, "")
	}
	buffer.mu.Lock()
	text := string(buffer.text)
	buffer.mu.Unlock()
	return copyCString(buf, buflen, text)
}

// TsnetQueryDNSDiagnostics runs a bounded query through Tailscale's internal
// resolver. It returns only the outcome, rcode, answer count and selected
// upstream resolver addresses; DNS response bytes are deliberately not exposed.
//
//export TsnetQueryDNSDiagnostics
func TsnetQueryDNSDiagnostics(sd C.int, name *C.char, buf *C.char, buflen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if name == nil {
		return C.EINVAL
	}
	host := strings.TrimSpace(C.GoString(name))
	if host == "" {
		return C.EINVAL
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return s.recErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	response, resolvers, err := lc.QueryDNS(ctx, host, "A")
	if err != nil {
		detail := strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
		s.recErr(nil)
		return copyCString(buf, buflen, "result=error|detail="+detail)
	}
	upstreams := make([]string, 0, len(resolvers))
	for _, item := range resolvers {
		if item != nil && item.Addr != "" {
			upstreams = append(upstreams, item.Addr)
		}
	}
	sort.Strings(upstreams)
	rcode, answers := dnsResponseSummary(response)
	dohDial := resolver.LastDoHDial()
	s.recErr(nil)
	detail := fmt.Sprintf("result=ok|rcode=%s|answers=%d|responseBytes=%d|resolvers=%s",
		rcode, answers, len(response), strings.Join(upstreams, ","))
	if dohDial != "" {
		detail += "|doh=" + dohDial
	}
	return copyCString(buf, buflen, detail)
}

func dnsResponseSummary(response []byte) (string, int) {
	if len(response) < 12 {
		return "truncated", 0
	}
	return dnsRCodeName(int(response[3] & 0x0F)), int(response[6])<<8 | int(response[7])
}

func dnsRCodeName(rcode int) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rcode)
	}
}

// ohosDNSCase 仅返回测试域的公开结果，不记录 DNS 原始载荷或错误正文。
type ohosDNSCase struct {
	Name    string `json:"name"`
	RCode   string `json:"rcode"`
	Answer  string `json:"answer"`
	TTL     uint32 `json:"ttl"`
	Error   bool   `json:"error"`
	Elapsed int64  `json:"elapsed_ms"`
}

// TsnetRunDNSFixtureProbe 在真实 resolver 上运行短时、一次性域故障矩阵。
//
//export TsnetRunDNSFixtureProbe
func TsnetRunDNSFixtureProbe(sd C.int, serverText, zoneText *C.char, output *C.char, capacity C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if serverText == nil || zoneText == nil || output == nil || capacity < 2048 || capacity > 65536 {
		return C.EINVAL
	}
	upstream, zone := C.GoString(serverText), C.GoString(zoneText)
	clear, err := resolver.InstallOHOSDNSProbe(zone, upstream)
	if err != nil {
		return C.EINVAL
	}
	defer clear()
	lc, err := s.s.LocalClient()
	if err != nil {
		return C.EIO
	}
	cases := make(map[string]bool)
	details := make([]ohosDNSCase, 0, 10)
	query := func(label, name, kind string, budget time.Duration) ohosDNSCase {
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		started := time.Now()
		packet, _, queryErr := lc.QueryDNS(ctx, name, kind)
		result := ohosDNSCase{Name: label, Error: queryErr != nil, Elapsed: time.Since(started).Milliseconds()}
		if queryErr == nil {
			var parser dnsmessage.Parser
			header, parseErr := parser.Start(packet)
			if parseErr == nil {
				_, parseErr = parser.AllQuestions()
			}
			if parseErr == nil {
				answers, answerErr := parser.AllAnswers()
				parseErr = answerErr
				result.RCode = dnsRCodeName(int(header.RCode))
				if len(answers) > 0 {
					result.TTL = answers[0].Header.TTL
					switch body := answers[0].Body.(type) {
					case *dnsmessage.AResource:
						result.Answer = netip.AddrFrom4(body.A).String()
					case *dnsmessage.AAAAResource:
						result.Answer = netip.AddrFrom16(body.AAAA).String()
					}
				}
			}
			result.Error = parseErr != nil
		}
		details = append(details, result)
		return result
	}
	unrelatedBefore := query("unrelated_before", "example.com", "A", 3*time.Second)
	if upstream == "https://dns.alidns.com/dns-query" {
		answer := query("doh", "nx."+zone, "A", 8*time.Second)
		trace := resolver.LastDoHDial()
		cases["doh_response"] = !answer.Error && answer.RCode == "NXDOMAIN"
		cases["doh_netstack"] = strings.Contains(trace, "via=netstack") && strings.Contains(trace, "url=https://dns.alidns.com/dns-query")
	} else {
		a := query("a", "a."+zone, "A", 3*time.Second)
		cases["a"] = !a.Error && a.RCode == "NOERROR" && a.Answer == "203.0.113.10"
		aaaa := query("aaaa", "aaaa."+zone, "AAAA", 3*time.Second)
		cases["aaaa"] = !aaaa.Error && aaaa.RCode == "NOERROR" && aaaa.Answer == "2001:db8::10"
		nx := query("nxdomain", "nx."+zone, "A", 3*time.Second)
		cases["nxdomain"] = !nx.Error && nx.RCode == "NXDOMAIN" && nx.Answer == ""
		failure := query("servfail", "servfail."+zone, "A", 3*time.Second)
		cases["servfail"] = !failure.Error && failure.RCode == "SERVFAIL"
		timeout := query("timeout", "timeout."+zone, "A", time.Second)
		cases["timeout"] = timeout.Elapsed >= 700 && (timeout.Error || timeout.RCode == "SERVFAIL")
		first := query("ttl_before", "ttl."+zone, "A", 3*time.Second)
		time.Sleep(1200 * time.Millisecond)
		second := query("ttl_after", "ttl."+zone, "A", 3*time.Second)
		cases["ttl"] = !first.Error && !second.Error && first.TTL <= 1 && first.Answer == "203.0.113.20" && second.Answer == "203.0.113.21"
		recovered := query("recovery", "a."+zone, "A", 3*time.Second)
		cases["recovery"] = !recovered.Error && recovered.RCode == "NOERROR" && recovered.Answer == "203.0.113.10"
	}
	unrelated := query("unrelated_magicdns", "example.com", "A", 3*time.Second)
	cases["unrelated_dns_unchanged"] = !unrelatedBefore.Error && !unrelated.Error && unrelated.RCode == unrelatedBefore.RCode && unrelated.Answer == unrelatedBefore.Answer
	cases["scope_removed"] = clear()
	passed := true
	for _, ok := range cases {
		passed = passed && ok
	}
	report, err := json.Marshal(struct {
		PID     int             `json:"pid"`
		Build   string          `json:"build"`
		Passed  bool            `json:"passed"`
		Cases   map[string]bool `json:"cases"`
		Details []ohosDNSCase   `json:"details"`
	}{os.Getpid(), vpnCoreBuildID, passed, cases, details})
	if err != nil {
		return C.EIO
	}
	return copyCString(output, capacity, string(report))
}
