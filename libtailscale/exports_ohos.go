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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"

	"tailscale.com/client/tailscale/apitype"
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
// 旧诊断入口以展示名或内部 basename 调用接收：先按内部 basename 精确匹配，
// 否则按侧车 displayName 解析到内部 basename 再做 I/O。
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
	// 旧入口兼容：展示名先解析到内部 basename，找不到则按原样当作内部键。
	storedName := ohosTaildropResolveStoredName(sd, lc, filename)
	source, length, err := lc.GetWaitingFile(ctx, storedName)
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

// ohosTaildropResolveStoredName 把旧入口传入的名称解析为收件箱内部 basename。
// 精确命中内部名时原样返回；否则按侧车 displayName 查找对应内部名。
// 旧入口没有可取消语义，使用有界后台 context。
func ohosTaildropResolveStoredName(sd C.int, lc ohosTaildropLocalAPI, name string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	entries, err := ohosTaildropReadInboxEntries(ctx, lc)
	if err != nil {
		return name
	}
	for _, entry := range entries {
		if entry.Name == name {
			return name
		}
	}
	for _, file := range ohosTaildropInboxSnapshot(sd, ohosTaildropStateDir(sd), entries) {
		if file.Name == name {
			return file.StoredName
		}
	}
	return name
}

const (
	maxTaildropNameBytes = 255
	// 内部 basename 由上游按 "展示名.StableNodeID.partial" 等规则生成，
	// 可能超过展示名上限，因此单独放宽；仍然拒绝路径分隔符与 NUL。
	maxTaildropStoredNameBytes = 512
	maxTaildropReceiveIDLen    = 96
	ohosTaildropSpoolDir       = "taildrop-spool"
)

// validTaildropFilename 只接受单段文件名，拒绝目录穿越与 NUL。
func validTaildropFilename(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > maxTaildropNameBytes {
		return false
	}
	return !strings.ContainsAny(name, "/\\") && !strings.ContainsRune(name, 0)
}

// validTaildropStoredName 校验收件箱内部 basename：单段、无 NUL，上限放宽。
func validTaildropStoredName(name string) bool {
	if name == "" || len(name) > maxTaildropStoredNameBytes {
		return false
	}
	return !strings.ContainsAny(name, "/\\") && !strings.ContainsRune(name, 0)
}

// validTaildropReceiveID 允许侧车生成的随机接收 ID 与本进程合成 ID。
func validTaildropReceiveID(id string) bool {
	if id == "" || len(id) > maxTaildropReceiveIDLen {
		return false
	}
	for index := 0; index < len(id); index++ {
		value := id[index]
		if !((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
			(value >= '0' && value <= '9') || value == '-' || value == '_' || value == '.') {
			return false
		}
	}
	return true
}

// ohosTaildropError 把本次调用的错误写入调用方缓冲，避免并发请求互相覆盖
// 会话级 lastError。文本只包含文件名与错误原因，不含收件内容。
func ohosTaildropError(buf *C.char, buflen C.size_t, err error) C.int {
	if buf != nil && buflen > 0 {
		message := ""
		if err != nil {
			message = strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
		}
		copyCString(buf, buflen, message)
	}
	if err == nil {
		return 0
	}
	return C.EIO
}

// ohosTaildropFailErrno 在已确定 errno 语义时返回该 errno，同时携带文本。
func ohosTaildropFailErrno(buf *C.char, buflen C.size_t, code C.int, err error) C.int {
	if buf != nil && buflen > 0 {
		message := ""
		if err != nil {
			message = strings.NewReplacer("\r", " ", "\n", " ").Replace(err.Error())
		}
		copyCString(buf, buflen, message)
	}
	return code
}

// ohosTaildropInboxID 生成后备收件标识：当侧车没有真实接收 ID 时使用。
// 只用名称/大小会无法区分“同名重新发送”，因此再叠加同名重复序号与该
// (name,size) 的确认代数：确认删除一次就换新标识。
type ohosTaildropInboxIDs struct {
	ids      map[string]string
	ackEpoch map[string]uint64
}

var ohosTaildropInbox = struct {
	sync.Mutex
	byServer map[C.int]*ohosTaildropInboxIDs
}{byServer: make(map[C.int]*ohosTaildropInboxIDs)}

func ohosTaildropIDs(sd C.int) *ohosTaildropInboxIDs {
	entry := ohosTaildropInbox.byServer[sd]
	if entry == nil {
		entry = &ohosTaildropInboxIDs{ids: make(map[string]string), ackEpoch: make(map[string]uint64)}
		ohosTaildropInbox.byServer[sd] = entry
	}
	return entry
}

func ohosTaildropSlot(name string, size int64) string {
	return fmt.Sprintf("%s\x00%d", name, size)
}

func ohosTaildropFileID(sd C.int, name string, size int64, occurrence int) string {
	ohosTaildropInbox.Lock()
	defer ohosTaildropInbox.Unlock()
	entry := ohosTaildropIDs(sd)
	slot := ohosTaildropSlot(name, size)
	base := fmt.Sprintf("%s\x00%d", slot, occurrence)
	composite := fmt.Sprintf("%s\x00%d", base, entry.ackEpoch[slot])
	if id, ok := entry.ids[composite]; ok {
		return id
	}
	digest := sha256.Sum256([]byte(composite))
	id := "f" + hex.EncodeToString(digest[:8])
	entry.ids[composite] = id
	return id
}

// ohosTaildropForgetInboxEntry 在确认删除后轮换该 (name,size) 的代数。
func ohosTaildropForgetInboxEntry(sd C.int, name string, size int64) {
	ohosTaildropInbox.Lock()
	defer ohosTaildropInbox.Unlock()
	entry := ohosTaildropIDs(sd)
	slot := ohosTaildropSlot(name, size)
	entry.ackEpoch[slot]++
	prefix := slot + "\x00"
	for key := range entry.ids {
		if strings.HasPrefix(key, prefix) {
			delete(entry.ids, key)
		}
	}
}

// 上游 Taildrop 在发布完整文件前写入来源侧车。遗留文件没有侧车时，
// 报告 originKnown=false，避免把账号名误作来源。
const (
	ohosTaildropOriginFile    = "taildrop-origin.json"
	ohosTaildropOriginVersion = 1
)

// 每个 server 的状态目录由宿主显式登记，用于定位侧车；未登记则禁用来源解析。
var ohosTaildropStateDirs = struct {
	sync.Mutex
	byServer map[C.int]string
}{byServer: make(map[C.int]string)}

// TsnetSetTaildropStateDir 由宿主在启动后登记该 server 的持久状态目录。
// 目录用于读取上游封包写下的来源侧车，不存放任何密钥。
//
//export TsnetSetTaildropStateDir
func TsnetSetTaildropStateDir(sd C.int, dir *C.char, errbuf *C.char, errlen C.size_t) C.int {
	if getServer(sd) == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EBADF, errors.New("taildrop server is not open"))
	}
	if dir == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("taildrop state directory is missing"))
	}
	value := strings.TrimSpace(C.GoString(dir))
	if value == "" {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("taildrop state directory is empty"))
	}
	ohosTaildropStateDirs.Lock()
	ohosTaildropStateDirs.byServer[sd] = value
	ohosTaildropStateDirs.Unlock()
	return 0
}

func ohosTaildropStateDir(sd C.int) string {
	ohosTaildropStateDirs.Lock()
	defer ohosTaildropStateDirs.Unlock()
	return ohosTaildropStateDirs.byServer[sd]
}

type ohosTaildropOriginEntry struct {
	ReceiveID string `json:"receiveId"`
	// StoredName 是 WaitingFile.Name，即不可复用的内部 basename；
	// 导出与 ack 的所有 I/O 都必须用它，不能用展示名。
	StoredName string `json:"storedName"`
	// DisplayName 是发送方原始文件名，仅用于展示。
	DisplayName string `json:"displayName"`
	// Name 兼容早期 schema（当时它既当展示名又当查找键）。
	Name       string `json:"name"`
	StableID   string `json:"stableId"`
	Sender     string `json:"sender"`
	ReceivedAt int64  `json:"receivedAt"`
	Size       int64  `json:"size"`
	MTimeNS    int64  `json:"mtimeNs"`
}

// ohosTaildropStoredName 返回内部 basename；旧 schema 用 Name 充当该角色。
func (entry ohosTaildropOriginEntry) ohosTaildropStoredName() string {
	if entry.StoredName != "" {
		return entry.StoredName
	}
	return entry.Name
}

// ohosTaildropDisplayName 返回展示名；旧 schema 只有 Name。
func (entry ohosTaildropOriginEntry) ohosTaildropDisplayName() string {
	if entry.DisplayName != "" {
		return entry.DisplayName
	}
	return entry.Name
}

// ohosTaildropReceivedAt 归一化接收时间（毫秒），旧 schema 用 mtimeNs。
func (entry ohosTaildropOriginEntry) ohosTaildropReceivedAt() int64 {
	if entry.ReceivedAt > 0 {
		return entry.ReceivedAt
	}
	if entry.MTimeNS > 0 {
		return entry.MTimeNS / int64(time.Millisecond)
	}
	return 0
}

type ohosTaildropOriginDB struct {
	Version int                       `json:"version"`
	Files   []ohosTaildropOriginEntry `json:"files"`
}

// 已确认接收 ID 由核心持久化：删除原件后同名新到达不会再复用旧来源，
// 进程重启后同样有效。只保存不透明的接收 ID，不含文件名或发送方信息。
const (
	ohosTaildropAckedFile    = "taildrop-acked.json"
	ohosTaildropAckedVersion = 1
	ohosTaildropMaxAckedIDs  = 4096
)

// 已确认集合写入去重与上限保留。ack 时仅记录不透明接收 ID。

type ohosTaildropAckedDB struct {
	Version    int      `json:"version"`
	ReceiveIDs []string `json:"receiveIds"`
}

var ohosTaildropAcked = struct {
	sync.Mutex
	byStateDir map[string]map[string]struct{}
}{byStateDir: make(map[string]map[string]struct{})}

func ohosTaildropAckedPath(stateDir string) string {
	if stateDir == "" {
		return ""
	}
	return filepath.Join(stateDir, ohosTaildropAckedFile)
}

// ohosTaildropAckedSetLocked 需持有 ohosTaildropAcked 锁。
func ohosTaildropAckedSetLocked(stateDir string) map[string]struct{} {
	if set, ok := ohosTaildropAcked.byStateDir[stateDir]; ok {
		return set
	}
	set := make(map[string]struct{})
	if path := ohosTaildropAckedPath(stateDir); path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var db ohosTaildropAckedDB
			if json.Unmarshal(data, &db) == nil && db.Version == ohosTaildropAckedVersion {
				for _, id := range db.ReceiveIDs {
					set[id] = struct{}{}
				}
			}
		}
	}
	ohosTaildropAcked.byStateDir[stateDir] = set
	return set
}

// ohosTaildropMarkAcked 记录并持久化已确认接收 ID；写入失败不影响 ack 结果，
// 只可能让重启后多显示一次已导入条目，产品侧仍按自身记录去重。
func ohosTaildropMarkAcked(stateDir, receiveID string) {
	if stateDir == "" || receiveID == "" {
		return
	}
	ohosTaildropAcked.Lock()
	defer ohosTaildropAcked.Unlock()
	set := ohosTaildropAckedSetLocked(stateDir)
	if _, exists := set[receiveID]; exists {
		return
	}
	set[receiveID] = struct{}{}
	slice := make([]string, 0, len(set))
	for id := range set {
		slice = append(slice, id)
	}
	// 超上限时丢弃一部分（排序后截断），保证有界。
	if len(slice) > ohosTaildropMaxAckedIDs {
		sort.Strings(slice)
		for _, id := range slice[:len(slice)-ohosTaildropMaxAckedIDs] {
			delete(set, id)
		}
		slice = slice[len(slice)-ohosTaildropMaxAckedIDs:]
	}
	db := ohosTaildropAckedDB{Version: ohosTaildropAckedVersion, ReceiveIDs: slice}
	if data, err := json.Marshal(db); err == nil {
		_ = os.WriteFile(ohosTaildropAckedPath(stateDir), data, 0o600)
	}
}

func ohosTaildropIsAcked(stateDir, receiveID string) bool {
	if stateDir == "" || receiveID == "" {
		return false
	}
	ohosTaildropAcked.Lock()
	defer ohosTaildropAcked.Unlock()
	_, ok := ohosTaildropAckedSetLocked(stateDir)[receiveID]
	return ok
}

// ohosTaildropOriginPath 返回侧车路径；stateDir 为空时禁用来源解析。
func ohosTaildropOriginPath(stateDir string) string {
	if stateDir == "" {
		return ""
	}
	return filepath.Join(stateDir, ohosTaildropOriginFile)
}

// ohosTaildropLoadOrigin 读取侧车。损坏或版本不符时按“无来源”处理，
// 不能让来源缺失阻断收件列表与导出。
func ohosTaildropLoadOrigin(stateDir string) []ohosTaildropOriginEntry {
	path := ohosTaildropOriginPath(stateDir)
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var db ohosTaildropOriginDB
	if err := json.Unmarshal(data, &db); err != nil || db.Version != ohosTaildropOriginVersion {
		return nil
	}
	// 按接收时间升序，保证同名条目按到达顺序对应内部 basename。
	sort.SliceStable(db.Files, func(i, j int) bool {
		return db.Files[i].ohosTaildropReceivedAt() < db.Files[j].ohosTaildropReceivedAt()
	})
	return db.Files
}

// ohosTaildropInboxFile 是列表、导出与确认共用的收件视图。
//
// StoredName 是 WaitingFile.Name（内部 basename，I/O 与匹配唯一依据）；
// Name 是展示名（有侧车时为发送方原始文件名，否则回退为 StoredName）。
type ohosTaildropInboxFile struct {
	ID          string
	StoredName  string
	Name        string
	Size        int64
	OriginKnown bool
	Origin      string
	OriginID    string
	ReceivedAt  int64
}

// ohosTaildropInboxSnapshot 合并上游收件条目与侧车来源。
//
// 侧车以内部 basename 为主键匹配：命中则采用真实接收 ID、展示名与发送方；
// 未命中（旧核心或侧车缺失）时回退到 (basename,size,重复序号) 合成标识，
// 展示名与内部名相同，且 originKnown=false，绝不猜测来源。
func ohosTaildropInboxSnapshot(sd C.int, stateDir string, entries []ohosTaildropInboxEntry) []ohosTaildropInboxFile {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name == entries[j].Name {
			return entries[i].Size < entries[j].Size
		}
		return entries[i].Name < entries[j].Name
	})
	origins := ohosTaildropLoadOrigin(stateDir)
	byStored := make(map[string][]ohosTaildropOriginEntry)
	for _, origin := range origins {
		key := origin.ohosTaildropStoredName()
		if key != "" {
			byStored[key] = append(byStored[key], origin)
		}
	}
	occurrence := 0
	result := make([]ohosTaildropInboxFile, 0, len(entries))
	for index, entry := range entries {
		if index > 0 && entries[index-1].Name == entry.Name && entries[index-1].Size == entry.Size {
			occurrence++
		} else {
			occurrence = 0
		}
		file := ohosTaildropInboxFile{
			ID:         ohosTaildropFileID(sd, entry.Name, entry.Size, occurrence),
			StoredName: entry.Name,
			Name:       entry.Name,
			Size:       entry.Size,
		}
		// 内部 basename 唯一；多条同键侧车按 mtime 升序取最早的未确认记录。
		for _, origin := range byStored[entry.Name] {
			if origin.ReceiveID == "" || ohosTaildropIsAcked(stateDir, origin.ReceiveID) {
				continue
			}
			if origin.Size > 0 && origin.Size != entry.Size {
				continue
			}
			file.ID = origin.ReceiveID
			if display := origin.ohosTaildropDisplayName(); display != "" {
				file.Name = display
			}
			file.ReceivedAt = origin.ohosTaildropReceivedAt()
			if origin.StableID != "" || origin.Sender != "" {
				file.OriginKnown = true
				file.Origin = origin.Sender
				file.OriginID = origin.StableID
			}
			break
		}
		result = append(result, file)
	}
	return result
}

// ohosTaildropFindInboxFile 按标识查找当前收件条目。
// 匹配同时校验接收 ID 与内部 basename，展示名不参与 I/O 决策。
func ohosTaildropFindInboxFile(sd C.int, stateDir string, entries []ohosTaildropInboxEntry, id, storedName string) (ohosTaildropInboxFile, bool) {
	for _, file := range ohosTaildropInboxSnapshot(sd, stateDir, entries) {
		if file.StoredName == storedName && file.ID == id {
			return file, true
		}
	}
	// 旧诊断入口按展示名查找：侧车提供展示名时允许用展示名解析到内部键。
	for _, file := range ohosTaildropInboxSnapshot(sd, stateDir, entries) {
		if file.Name == storedName && file.ID == id {
			return file, true
		}
	}
	return ohosTaildropInboxFile{}, false
}

// 每个进行中的操作在进入任何阻塞预检之前登记可取消 context。
// 键为 sd + "\x00" + opID，避免不同会话的同名操作互相取消或占位。
// Native 入队时会先用 TsnetTaildropReserve 预留令牌，因此取消永远能找到
// 已登记的操作：不存在“取消早于 Go 登记”的窗口。
type ohosTaildropTransfer struct {
	sd       C.int
	cancel   context.CancelFunc
	ctx      context.Context
	reserved bool
}

var ohosTaildropTransfers = struct {
	sync.Mutex
	byKey map[string]*ohosTaildropTransfer
}{byKey: make(map[string]*ohosTaildropTransfer)}

func ohosTaildropTransferKey(sd C.int, opID string) string {
	return fmt.Sprintf("%d\x00%s", int(sd), opID)
}

// TsnetTaildropReserve 预留取消令牌。Native 在入队阶段（持生命周期锁）调用，
// 使随后任意线程的 TsnetTaildropCancel 一定能中断该操作，包括尚未开始的。
// 重复预留返回 EBUSY。
//
//export TsnetTaildropReserve
func TsnetTaildropReserve(sd C.int, opID *C.char, errbuf *C.char, errlen C.size_t) C.int {
	if getServer(sd) == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EBADF, errors.New("taildrop server is not open"))
	}
	if opID == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("taildrop operation id is missing"))
	}
	id := strings.TrimSpace(C.GoString(opID))
	if !validTaildropReceiveID(id) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop operation id"))
	}
	key := ohosTaildropTransferKey(sd, id)
	ohosTaildropTransfers.Lock()
	defer ohosTaildropTransfers.Unlock()
	if _, exists := ohosTaildropTransfers.byKey[key]; exists {
		return ohosTaildropFailErrno(errbuf, errlen, C.EBUSY,
			errors.New("taildrop operation id is already in use"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	ohosTaildropTransfers.byKey[key] = &ohosTaildropTransfer{
		sd: sd, cancel: cancel, ctx: ctx, reserved: true,
	}
	return 0
}

// reserveOHOSTaildropTransfer 取得操作的可取消父 context。
//
// 优先复用 Native 预留下的令牌（reserved=true），因此取消不会落空；
// 未预留时（旧诊断入口等）自行登记。重复占用返回 EBUSY。
// release 释放占位并取消 context；超时由调用方派生子 context 实现。
func reserveOHOSTaildropTransfer(sd C.int, opID string) (context.Context, func(), C.int) {
	key := ohosTaildropTransferKey(sd, opID)
	ohosTaildropTransfers.Lock()
	defer ohosTaildropTransfers.Unlock()
	if entry, exists := ohosTaildropTransfers.byKey[key]; exists {
		if !entry.reserved {
			return nil, nil, C.EBUSY
		}
		// 预留令牌被正式操作接管，取消标记继续有效。
		entry.reserved = false
		return entry.ctx, func() {
			ohosTaildropTransfers.Lock()
			if current, ok := ohosTaildropTransfers.byKey[key]; ok && current == entry {
				delete(ohosTaildropTransfers.byKey, key)
			}
			ohosTaildropTransfers.Unlock()
			entry.cancel()
		}, 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	entry := &ohosTaildropTransfer{sd: sd, cancel: cancel, ctx: ctx}
	ohosTaildropTransfers.byKey[key] = entry
	release := func() {
		ohosTaildropTransfers.Lock()
		if current, ok := ohosTaildropTransfers.byKey[key]; ok && current == entry {
			delete(ohosTaildropTransfers.byKey, key)
		}
		ohosTaildropTransfers.Unlock()
		cancel()
	}
	return ctx, release, 0
}

// releaseOHOSTaildropReservation 释放未被任何操作接管的预留令牌。
func releaseOHOSTaildropReservation(sd C.int, opID string) {
	key := ohosTaildropTransferKey(sd, opID)
	ohosTaildropTransfers.Lock()
	entry, ok := ohosTaildropTransfers.byKey[key]
	reserved := ok && entry.reserved
	if reserved {
		delete(ohosTaildropTransfers.byKey, key)
	}
	ohosTaildropTransfers.Unlock()
	if reserved {
		entry.cancel()
	}
}

// requestOHOSTaildropCancel 取消已登记（含仅预留）的操作。
// 预留令牌同样会被取消，因此 detach/stop 不会漏掉“已入队但未开始”的任务。
// 未登记返回 false。
func requestOHOSTaildropCancel(sd C.int, opID string) bool {
	key := ohosTaildropTransferKey(sd, opID)
	ohosTaildropTransfers.Lock()
	entry, ok := ohosTaildropTransfers.byKey[key]
	ohosTaildropTransfers.Unlock()
	if ok {
		entry.cancel()
	}
	return ok
}

// ohosTaildropPrecheck 在进入阻塞调用前检查是否已请求取消或已超时。
// 区分主动取消（context.Canceled）与超时（context.DeadlineExceeded），
// 不依赖调用返回后再读 ctx.Err()。
func ohosTaildropPrecheck(ctx context.Context) (C.int, error) {
	if ctx == nil {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.Canceled) {
			return C.ECANCELED, context.Canceled
		}
		return C.EIO, err
	}
	return 0, nil
}

// 已排队的旧任务在档案关闭后仍应返回主动取消，不能落到重建后的会话。
func ohosTaildropClosed(sd C.int, operation *C.char, buf *C.char, size C.size_t) C.int {
	if operation != nil {
		id := strings.TrimSpace(C.GoString(operation))
		ohosTaildropTransfers.Lock()
		entry := ohosTaildropTransfers.byKey[ohosTaildropTransferKey(sd, id)]
		cancelled := entry != nil && errors.Is(entry.ctx.Err(), context.Canceled)
		ohosTaildropTransfers.Unlock()
		if cancelled {
			return ohosTaildropFailErrno(buf, size, C.ECANCELED, context.Canceled)
		}
	}
	return ohosTaildropFailErrno(buf, size, C.EBADF, errors.New("taildrop server is not open"))
}

// TsnetTaildropListJSON 返回指定会话的发送目标或收件箱元数据。
//
// targets：列出该账号全部节点（含不可接收），canReceive 由 FileTargets 的
// StableID 集合决定，online/ipv4 来自同一控制面状态；不做名称或账号名推断。
// inbox：逐条列出上游条目。storedName 是内部 basename（I/O 与 ack 唯一键），
// name 是展示名；id 优先取上游封包侧车写入的真实接收 ID，缺失时回退为进程内
// 合成标识；originKnown=false 表示来源未知，绝不以账号名冒充来源。
//
// opID 使该次查询同样可被 detach/stop 取消（sd+opID 独占登记）。
// 本次调用的错误写入 errbuf，不使用会话级 lastError。
//
//export TsnetTaildropListJSON
func TsnetTaildropListJSON(sd C.int, inbox C.int, opID *C.char, buf *C.char, buflen C.size_t,
	errbuf *C.char, errlen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return ohosTaildropClosed(sd, opID, errbuf, errlen)
	}
	if opID == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("taildrop list operation id is missing"))
	}
	listID := strings.TrimSpace(C.GoString(opID))
	if !validTaildropReceiveID(listID) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop operation id"))
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return ohosTaildropError(errbuf, errlen, err)
	}
	ctx, release, reserved := reserveOHOSTaildropTransfer(sd, listID)
	if reserved != 0 {
		return ohosTaildropFailErrno(errbuf, errlen, reserved,
			errors.New("taildrop operation id is already in use"))
	}
	defer release()
	if code, precheckErr := ohosTaildropPrecheck(ctx); precheckErr != nil {
		return ohosTaildropFailErrno(errbuf, errlen, code, precheckErr)
	}
	listCtx, listCancel := context.WithTimeout(ctx, 8*time.Second)
	defer listCancel()

	type fileEntry struct {
		// ID 是稳定接收标识（侧车真实 ID 或进程内合成）。
		ID string `json:"id"`
		// StoredName 是收件箱内部 basename，导出与 ack 的唯一 I/O 键。
		StoredName string `json:"storedName"`
		// Name 是展示名（发送方原始文件名）；来源未知时等于 StoredName。
		Name        string `json:"name"`
		Size        int64  `json:"size"`
		OriginKnown bool   `json:"originKnown"`
		Origin      string `json:"origin"`
		OriginID    string `json:"originId"`
		ReceivedAt  int64  `json:"receivedAt"`
	}
	type peerEntry struct {
		ID         tailcfg.StableNodeID `json:"id"`
		Name       string               `json:"name"`
		DNSName    string               `json:"dnsName"`
		IPv4       string               `json:"ipv4"`
		Online     bool                 `json:"online"`
		CanReceive bool                 `json:"canReceive"`
	}
	type payload struct {
		Kind  string      `json:"kind"`
		Files []fileEntry `json:"files,omitempty"`
		Peers []peerEntry `json:"peers,omitempty"`
	}
	out := payload{Kind: "targets"}
	if inbox != 0 {
		out.Kind = "inbox"
		entries, listErr := ohosTaildropReadInboxEntries(listCtx, lc)
		if listErr != nil {
			return ohosTaildropError(errbuf, errlen, listErr)
		}
		// 侧车存在时使用真实接收 ID、展示名与来源；否则回退到进程内合成标识。
		files := ohosTaildropInboxSnapshot(sd, ohosTaildropStateDir(sd), entries)
		out.Files = make([]fileEntry, 0, len(files))
		for _, file := range files {
			out.Files = append(out.Files, fileEntry{
				ID:          file.ID,
				StoredName:  file.StoredName,
				Name:        file.Name,
				Size:        file.Size,
				OriginKnown: file.OriginKnown,
				Origin:      file.Origin,
				OriginID:    file.OriginID,
				ReceivedAt:  file.ReceivedAt,
			})
		}
	} else {
		// 在线状态与 IPv4 来自同一控制面状态，避免按名称或账号名猜测来源。
		status, statusErr := lc.Status(listCtx)
		if statusErr != nil {
			return ohosTaildropError(errbuf, errlen, statusErr)
		}
		targets, listErr := lc.FileTargets(listCtx)
		if listErr != nil {
			return ohosTaildropError(errbuf, errlen, listErr)
		}
		receivable := make(map[tailcfg.StableNodeID]struct{}, len(targets))
		for _, target := range targets {
			if target.Node != nil {
				receivable[target.Node.StableID] = struct{}{}
			}
		}
		out.Peers = make([]peerEntry, 0, len(status.Peer))
		for _, nodeStatus := range status.Peer {
			if nodeStatus == nil {
				continue
			}
			peer := peerEntry{
				ID:      nodeStatus.ID,
				Name:    nodeStatus.HostName,
				DNSName: strings.TrimSuffix(nodeStatus.DNSName, "."),
			}
			if peer.Name == "" {
				peer.Name = peer.DNSName
			}
			_, peer.CanReceive = receivable[nodeStatus.ID]
			peer.Online = nodeStatus.Online
			for _, address := range nodeStatus.TailscaleIPs {
				if address.Is4() {
					peer.IPv4 = address.String()
					break
				}
			}
			out.Peers = append(out.Peers, peer)
		}
		sort.Slice(out.Peers, func(i, j int) bool {
			if out.Peers[i].Name == out.Peers[j].Name {
				return out.Peers[i].ID < out.Peers[j].ID
			}
			return out.Peers[i].Name < out.Peers[j].Name
		})
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return ohosTaildropError(errbuf, errlen, err)
	}
	if result := copyCString(buf, buflen, string(encoded)); result != 0 {
		return ohosTaildropFailErrno(errbuf, errlen, result, errors.New("taildrop list does not fit the output buffer"))
	}
	return 0
}

// TsnetTaildropSend 从调用者 fd 发送文件到显式指定目标。
// opID 是调用方生成的稳定键（sd+opID 唯一），用于 TsnetTaildropCancel。
// 取消通过 context 中断 HTTP/TLS 请求，两者都表现为 errors.Is(err, Canceled)。
// PushFile 返回 nil 一律视为成功：即使取消与完成同时发生，也不能把已交付
// 的文件报成取消。
//
//export TsnetTaildropSend
func TsnetTaildropSend(sd C.int, opID *C.char, target *C.char, name *C.char,
	fd C.int, size C.int64_t, errbuf *C.char, errlen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return ohosTaildropClosed(sd, opID, errbuf, errlen)
	}
	if opID == nil || target == nil || name == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("taildrop send arguments are incomplete"))
	}
	id := strings.TrimSpace(C.GoString(opID))
	if !validTaildropReceiveID(id) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop operation id"))
	}
	filename := C.GoString(name)
	if !validTaildropFilename(filename) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop file name"))
	}
	stableID := tailcfg.StableNodeID(strings.TrimSpace(C.GoString(target)))
	if stableID == "" || size < 0 {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop target or size"))
	}
	dup, err := C.dup(fd)
	if dup < 0 {
		return ohosTaildropError(errbuf, errlen, err)
	}
	file := os.NewFile(uintptr(dup), "taildrop-send")
	defer file.Close()
	// 在任何可能阻塞的调用之前登记，使 detach/stop 取消无空窗。
	ctx, release, reserved := reserveOHOSTaildropTransfer(sd, id)
	if reserved != 0 {
		return ohosTaildropFailErrno(errbuf, errlen, reserved,
			errors.New("taildrop operation id is already in use"))
	}
	defer release()
	if code, precheckErr := ohosTaildropPrecheck(ctx); precheckErr != nil {
		return ohosTaildropFailErrno(errbuf, errlen, code, precheckErr)
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return ohosTaildropError(errbuf, errlen, err)
	}

	err = lc.PushFile(ctx, stableID, int64(size), filename, file)
	if err == nil {
		return 0
	}
	if errors.Is(err, context.Canceled) {
		return ohosTaildropFailErrno(errbuf, errlen, C.ECANCELED, context.Canceled)
	}
	return ohosTaildropError(errbuf, errlen, err)
}

// TsnetTaildropCancel 取消该 server 上仍在进行的操作。
// 未知或已结束的 opID 返回 ENOENT，调用方可按幂等处理。
//
//export TsnetTaildropCancel
func TsnetTaildropCancel(sd C.int, opID *C.char, errbuf *C.char, errlen C.size_t) C.int {
	if opID == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("taildrop operation id is missing"))
	}
	id := strings.TrimSpace(C.GoString(opID))
	if !validTaildropReceiveID(id) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop operation id"))
	}
	if getServer(sd) == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EBADF, errors.New("taildrop server is not open"))
	}
	if !requestOHOSTaildropCancel(sd, id) {
		return ohosTaildropFailErrno(errbuf, errlen, C.ENOENT, errors.New("taildrop operation is not active"))
	}
	return 0
}

// TsnetTaildropRelease 释放 Native 预留但未执行的操作令牌。
// 入队失败或提前取消后调用，避免预留永久占位。
//
//export TsnetTaildropRelease
func TsnetTaildropRelease(sd C.int, opID *C.char) C.int {
	if opID == nil {
		return C.EINVAL
	}
	id := strings.TrimSpace(C.GoString(opID))
	if !validTaildropReceiveID(id) {
		return C.EINVAL
	}
	releaseOHOSTaildropReservation(sd, id)
	return 0
}

// ohosTaildropReceiveRecord 记录一次导出的受控校验信息。
// SpoolPath 以接收 ID 命名，绝不与可重复的收件箱 basename 冲突。
type ohosTaildropReceiveRecord struct {
	StoredName string
	Name       string
	Size       int64
	SHA256     string
	SpoolPath  string
}

var ohosTaildropReceives = struct {
	sync.Mutex
	byKey map[string]ohosTaildropReceiveRecord
}{byKey: make(map[string]ohosTaildropReceiveRecord)}

func ohosTaildropReceiveKey(sd C.int, receiveID string) string {
	return ohosTaildropTransferKey(sd, receiveID)
}

// ohosTaildropSpoolPath 返回该接收 ID 的唯一 spool 路径。
func ohosTaildropSpoolPath(stateDir, receiveID string) string {
	if stateDir == "" {
		return ""
	}
	return filepath.Join(stateDir, ohosTaildropSpoolDir, receiveID+".bin")
}

// ohosTaildropCopyWithDigest 边复制边计算摘要，并在分片间响应取消。
func ohosTaildropCopyWithDigest(ctx context.Context, dst io.Writer, src io.Reader) (int64, string, error) {
	digest := sha256.New()
	buffer := make([]byte, 64*1024)
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			return written, "", err
		}
		read, readErr := src.Read(buffer)
		if read > 0 {
			if _, writeErr := dst.Write(buffer[:read]); writeErr != nil {
				return written, "", writeErr
			}
			digest.Write(buffer[:read])
			written += int64(read)
		}
		if readErr == io.EOF {
			return written, hex.EncodeToString(digest.Sum(nil)), nil
		}
		if readErr != nil {
			return written, "", readErr
		}
	}
}

// TsnetTaildropReceive 把收件箱文件导出到调用者 fd，并写一份以接收 ID 命名的
// 受控 spool 副本用于 ack 校验；原件保留到 TsnetTaildropAck。
// name 必须是收件箱内部 basename（WaitingFile.Name），不是展示名。
// 取消（主动或超时）通过 errors.Is(err, context.Canceled) 区分。
//
//export TsnetTaildropReceive
func TsnetTaildropReceive(sd C.int, receiveID *C.char, name *C.char, fd C.int,
	errbuf *C.char, errlen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return ohosTaildropClosed(sd, receiveID, errbuf, errlen)
	}
	if receiveID == nil || name == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("taildrop receive arguments are incomplete"))
	}
	wanted := strings.TrimSpace(C.GoString(receiveID))
	if !validTaildropReceiveID(wanted) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop receive id"))
	}
	filename := C.GoString(name)
	if !validTaildropStoredName(filename) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop inbox basename"))
	}
	dup, err := C.dup(fd)
	if dup < 0 {
		return ohosTaildropError(errbuf, errlen, err)
	}
	file := os.NewFile(uintptr(dup), "taildrop-receive")
	defer file.Close()
	// 先登记再预检，保证 detach/stop 的取消不会落空。
	ctx, release, reserved := reserveOHOSTaildropTransfer(sd, wanted)
	if reserved != 0 {
		return ohosTaildropFailErrno(errbuf, errlen, reserved,
			errors.New("taildrop receive id is already in use"))
	}
	defer release()
	if code, precheckErr := ohosTaildropPrecheck(ctx); precheckErr != nil {
		return ohosTaildropFailErrno(errbuf, errlen, code, precheckErr)
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return ohosTaildropError(errbuf, errlen, err)
	}
	// 收件导出有上限，避免挂起到进程退出；超时与主动取消仍可区分。
	transferCtx, transferCancel := context.WithTimeout(ctx, 30*time.Minute)
	defer transferCancel()

	present, matched, err := ohosTaildropFindInboxEntry(sd, transferCtx, lc, wanted, filename)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return ohosTaildropFailErrno(errbuf, errlen, C.ECANCELED, context.Canceled)
		}
		return ohosTaildropError(errbuf, errlen, err)
	}
	if !present {
		return ohosTaildropFailErrno(errbuf, errlen, C.ENOENT,
			errors.New("taildrop inbox entry no longer matches"))
	}

	spoolPath := ohosTaildropSpoolPath(ohosTaildropStateDir(sd), wanted)
	if spoolPath == "" {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL,
			errors.New("taildrop state directory is not configured"))
	}
	var spool *os.File
	spoolSucceeded := false
	if err := os.MkdirAll(filepath.Dir(spoolPath), 0o700); err != nil {
		return ohosTaildropError(errbuf, errlen, fmt.Errorf("taildrop spool: %w", err))
	}
	// 重试同一 receiveID 时允许覆盖旧副本；并发重复已由 reserve 拒绝。
	spool, err = os.OpenFile(spoolPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return ohosTaildropError(errbuf, errlen, fmt.Errorf("taildrop spool: %w", err))
	}
	// 只有成功导出才保留 spool 副本供 ack 校验；失败路径立即清理。
	defer func() {
		spool.Close()
		if !spoolSucceeded {
			os.Remove(spoolPath)
		}
	}()

	// name 可传展示名或内部 basename；定位后一律用内部 basename 做 I/O。
	source, length, err := lc.GetWaitingFile(transferCtx, matched.StoredName)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return ohosTaildropFailErrno(errbuf, errlen, C.ECANCELED, context.Canceled)
		}
		return ohosTaildropError(errbuf, errlen, err)
	}
	dst := io.Writer(file)
	if spool != nil {
		dst = io.MultiWriter(file, spool)
	}
	written, sum, copyErr := ohosTaildropCopyWithDigest(transferCtx, dst, source)
	source.Close()
	if copyErr != nil {
		if errors.Is(copyErr, context.Canceled) {
			return ohosTaildropFailErrno(errbuf, errlen, C.ECANCELED, context.Canceled)
		}
		if errors.Is(copyErr, context.DeadlineExceeded) {
			return ohosTaildropError(errbuf, errlen, copyErr)
		}
		return ohosTaildropError(errbuf, errlen, copyErr)
	}
	if length >= 0 && written != length {
		return ohosTaildropError(errbuf, errlen, io.ErrUnexpectedEOF)
	}
	if spool != nil {
		if err := spool.Sync(); err != nil {
			return ohosTaildropError(errbuf, errlen, fmt.Errorf("taildrop spool: %w", err))
		}
	}
	ohosTaildropReceives.Lock()
	ohosTaildropReceives.byKey[ohosTaildropReceiveKey(sd, wanted)] = ohosTaildropReceiveRecord{
		StoredName: matched.StoredName, Name: matched.Name,
		Size: written, SHA256: sum, SpoolPath: spoolPath,
	}
	ohosTaildropReceives.Unlock()
	spoolSucceeded = true
	return 0
}

// ohosTaildropLocalAPI 只声明本文件用到的 LocalAPI 方法，避免依赖具体客户端类型。
type ohosTaildropLocalAPI interface {
	WaitingFiles(context.Context) ([]apitype.WaitingFile, error)
}

// ohosTaildropReadInboxEntries 在调用方 context 内读取收件箱并压缩为中性条目。
// 使用传入 ctx 而不是新开 Background，使 detach/stop 的取消能真正中断等待。
func ohosTaildropReadInboxEntries(ctx context.Context, lc ohosTaildropLocalAPI) ([]ohosTaildropInboxEntry, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	readCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	files, err := lc.WaitingFiles(readCtx)
	if err != nil {
		return nil, err
	}
	return ohosTaildropInboxEntries(files), nil
}

// ohosTaildropInboxEntries 把上游收件列表压缩为中性条目，不暴露路径。
func ohosTaildropInboxEntries(files []apitype.WaitingFile) []ohosTaildropInboxEntry {
	entries := make([]ohosTaildropInboxEntry, 0, len(files))
	for _, file := range files {
		entries = append(entries, ohosTaildropInboxEntry{Name: file.Name, Size: file.Size})
	}
	return entries
}

// ohosTaildropInboxEntry 是列表与校验共用的中性收件条目。
type ohosTaildropInboxEntry struct {
	Name string
	Size int64
}

// ohosTaildropFindInboxEntry 按稳定 ID 与内部 basename 定位当前收件条目。
func ohosTaildropFindInboxEntry(sd C.int, ctx context.Context, lc ohosTaildropLocalAPI, wanted, storedName string) (bool, ohosTaildropInboxFile, error) {
	entries, err := ohosTaildropReadInboxEntries(ctx, lc)
	if err != nil {
		return false, ohosTaildropInboxFile{}, err
	}
	file, ok := ohosTaildropFindInboxFile(sd, ohosTaildropStateDir(sd), entries, wanted, storedName)
	return ok, file, nil
}

// TsnetTaildropAck 在导出已持久化后删除收件箱原件。
//
// 只信任该 receiveID 对应的 spool 副本与该次导出的内部 basename：
// 1) spool 副本必须存在（表示确实导出过）；
// 2) 收件箱仍存在同一内部 basename 且大小匹配；
// 3) 该条目内容摘要与 spool 一致才删除。
// name 必须是内部 basename；展示名不参与删除决策，因此同名重发不会被误删。
// 进程重启后 spool 仍在，校验照常成立。
// opID 仅用于 sd+opID 独占登记与 detach/stop 取消覆盖，不影响校验语义。
//
//export TsnetTaildropAck
func TsnetTaildropAck(sd C.int, receiveID *C.char, name *C.char, opID *C.char,
	errbuf *C.char, errlen C.size_t) C.int {
	s := getServer(sd)
	if s == nil {
		return ohosTaildropClosed(sd, opID, errbuf, errlen)
	}
	if receiveID == nil || name == nil || opID == nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("taildrop ack arguments are incomplete"))
	}
	wanted := strings.TrimSpace(C.GoString(receiveID))
	storedName := C.GoString(name)
	ackID := strings.TrimSpace(C.GoString(opID))
	if !validTaildropReceiveID(wanted) || !validTaildropStoredName(storedName) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop ack arguments"))
	}
	if !validTaildropReceiveID(ackID) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL, errors.New("invalid taildrop ack operation id"))
	}
	ackCtx, release, reserved := reserveOHOSTaildropTransfer(sd, ackID)
	if reserved != 0 {
		return ohosTaildropFailErrno(errbuf, errlen, reserved,
			errors.New("taildrop ack operation id is already in use"))
	}
	defer release()
	if code, precheckErr := ohosTaildropPrecheck(ackCtx); precheckErr != nil {
		return ohosTaildropFailErrno(errbuf, errlen, code, precheckErr)
	}
	stateDir := ohosTaildropStateDir(sd)
	spoolPath := ohosTaildropSpoolPath(stateDir, wanted)
	if spoolPath == "" {
		return ohosTaildropFailErrno(errbuf, errlen, C.ENOENT,
			errors.New("taildrop receive state directory is not configured"))
	}
	spoolFile, err := os.Open(spoolPath)
	if err != nil {
		return ohosTaildropFailErrno(errbuf, errlen, C.ENOENT,
			errors.New("taildrop exported copy is missing"))
	}
	expectedSize, expected, digestErr := ohosTaildropCopyWithDigest(ackCtx, io.Discard, spoolFile)
	spoolFile.Close()
	if errors.Is(digestErr, context.Canceled) {
		return ohosTaildropFailErrno(errbuf, errlen, C.ECANCELED, digestErr)
	}
	if digestErr != nil {
		return ohosTaildropError(errbuf, errlen, digestErr)
	}

	ohosTaildropReceives.Lock()
	record, recorded := ohosTaildropReceives.byKey[ohosTaildropReceiveKey(sd, wanted)]
	ohosTaildropReceives.Unlock()
	if recorded && (record.StoredName != storedName || record.Size != expectedSize || record.SHA256 != expected) {
		return ohosTaildropFailErrno(errbuf, errlen, C.EINVAL,
			errors.New("taildrop receive record does not match exported copy"))
	}

	lc, err := s.s.LocalClient()
	if err != nil {
		return ohosTaildropError(errbuf, errlen, err)
	}
	present, matched, err := ohosTaildropFindInboxEntry(sd, ackCtx, lc, wanted, storedName)
	if err != nil {
		return ohosTaildropError(errbuf, errlen, err)
	}
	if !present || matched.StoredName != storedName || matched.Size != expectedSize {
		return ohosTaildropFailErrno(errbuf, errlen, C.ENOENT,
			errors.New("taildrop inbox no longer has the exported file"))
	}
	// 内容摘要必须与 spool 一致；内部 basename 若被新的同名条目复用则保留。
	verifyCtx, verifyCancel := context.WithTimeout(ackCtx, 30*time.Minute)
	defer verifyCancel()
	source, length, err := lc.GetWaitingFile(verifyCtx, storedName)
	if err != nil {
		return ohosTaildropError(errbuf, errlen, err)
	}
	current := sha256.New()
	written, copyErr := io.Copy(current, source)
	source.Close()
	if copyErr != nil {
		return ohosTaildropError(errbuf, errlen, copyErr)
	}
	if (length >= 0 && written != length) || written != expectedSize ||
		hex.EncodeToString(current.Sum(nil)) != expected {
		return ohosTaildropFailErrno(errbuf, errlen, C.EEXIST,
			errors.New("taildrop inbox entry changed since export"))
	}
	if err := lc.DeleteWaitingFile(verifyCtx, storedName); err != nil {
		return ohosTaildropError(errbuf, errlen, err)
	}
	ohosTaildropMarkAcked(stateDir, wanted)
	ohosTaildropForgetInboxEntry(sd, storedName, expectedSize)
	_ = os.Remove(spoolPath)
	ohosTaildropReceives.Lock()
	delete(ohosTaildropReceives.byKey, ohosTaildropReceiveKey(sd, wanted))
	ohosTaildropReceives.Unlock()
	return 0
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
	cancelWatch          context.CancelFunc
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

// TsnetCloseOHOS 先终止该实例的 LocalAPI 长连接，避免关闭时等待自己的状态订阅。
//
//export TsnetCloseOHOS
func TsnetCloseOHOS(sd C.int) C.int {
	ohosStatusCaches.Lock()
	cache := ohosStatusCaches.byDescriptor[sd]
	ohosStatusCaches.Unlock()
	if cache != nil {
		cache.cancelWatch()
	}
	return TsnetClose(sd)
}

func watchOHOSStatus(ctx context.Context, sd C.int, s *server, cache *ohosStatusCache) {
	defer func() {
		cache.cancelWatch()
		ohosStatusCaches.Lock()
		if ohosStatusCaches.byDescriptor[sd] == cache {
			delete(ohosStatusCaches.byDescriptor, sd)
		}
		ohosStatusCaches.Unlock()
	}()
	lc, err := s.s.LocalClient()
	if err != nil {
		s.s.Logf("ohos status watch: local client: %v", err)
		return
	}
	watcher, err := lc.WatchIPNBus(ctx,
		ipn.NotifyInitialStatus|ipn.NotifyPeerChanges|ipn.NotifyPeerPatches)
	if err != nil {
		s.s.Logf("ohos status watch: subscribe: %v", err)
		return
	}
	defer watcher.Close()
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
			if err := refreshOHOSStatusCache(ctx, s, cache); err != nil {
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
		ctx, cancel := context.WithCancel(context.Background())
		cache.cancelWatch = cancel
		ohosStatusCaches.byDescriptor[sd] = cache
		go watchOHOSStatus(ctx, sd, s, cache)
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
	// 逐账号核心也须接收已批准的路由；产品的开关在系统 TUN 和 mux 两层控制转发。
	server.s.AcceptRoutes = true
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

// ohosPingPathTimeout 限定单次 Disco 探测时长。宿主按轮串行探测，断开重开时
// 会放弃尚未取走的结果，因此单轮不宜长时间占用进程间单槽通道。
const ohosPingPathTimeout = 3 * time.Second

// TsnetPingPath 执行一次 Disco 探测并返回归一化的路径摘要。
//
// 与 TsnetPing 的 TSMP 探测不同：上游 TSMP 结果只填充延迟，不填 Endpoint、
// PeerRelay 与 DERPRegionCode，无法据此判断直连或中转。这里独立走 Disco 并
// 只输出宿主展示所需字段，旧 TSMP ABI 与其诊断语义保持不变。
//
// 返回值字段：via=direct|derp|peer-relay|unknown，latencyMs，relayCode
// （DERP 地区码大写；节点中继返回能够唯一识别的设备名称）。失败写入 errbuf。
//
//export TsnetPingPath
func TsnetPingPath(sd C.int, value *C.char, buf *C.char, buflen C.size_t,
	errbuf *C.char, errlen C.size_t) C.int {
	// 每次调用独享错误缓冲，避免更新共享的会话级 lastError。
	if errbuf != nil && errlen > 0 {
		copyCString(errbuf, errlen, "")
	}
	fail := func(code C.int, err error) C.int {
		return ohosTaildropFailErrno(errbuf, errlen, code, err)
	}
	s := getServer(sd)
	if s == nil {
		return fail(C.EBADF, errors.New("tailnet session is not running"))
	}
	if value == nil || buf == nil || buflen == 0 {
		return fail(C.EINVAL, errors.New("ping address or result buffer is missing"))
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(C.GoString(value)))
	if err != nil {
		return fail(C.EINVAL, err)
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return fail(C.EIO, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), ohosPingPathTimeout)
	defer cancel()
	result, err := lc.Ping(ctx, ip.Unmap(), tailcfg.PingDisco)
	if err != nil {
		return fail(C.EIO, err)
	}
	if result == nil {
		return fail(C.EIO, errors.New("disco ping returned no result"))
	}
	if result.Err != "" {
		return fail(C.EIO, errors.New(result.Err))
	}
	// 仅返回延迟和路径类别，不把对端 UDP 地址透出给产品层。
	via := "unknown"
	relayCode := ""
	switch {
	case result.Endpoint != "":
		via = "direct"
	case result.PeerRelay != "":
		via = "peer-relay"
		// 名称匹配使用独立短超时，避免探测已接近 3s 时状态查询必然失败。
		statusCtx, statusCancel := context.WithTimeout(context.Background(), 2*time.Second)
		status, statusErr := lc.Status(statusCtx)
		statusCancel()
		if statusErr == nil && status != nil {
			relayCode = ohosPeerRelayName(status, result.PeerRelay)
		}
	case result.DERPRegionID != 0 || result.DERPRegionCode != "":
		via = "derp"
		relayCode = strings.ToUpper(strings.TrimSpace(result.DERPRegionCode))
		if relayCode == "" {
			relayCode = fmt.Sprint(result.DERPRegionID)
		}
	}
	out, err := json.Marshal(struct {
		Via       string `json:"via"`
		LatencyMs int64  `json:"latencyMs"`
		RelayCode string `json:"relayCode"`
	}{Via: via, LatencyMs: int64(result.LatencySeconds*1000 + 0.5), RelayCode: relayCode})
	if err != nil {
		return fail(C.EIO, err)
	}
	if code := copyCString(buf, buflen, string(out)); code != 0 {
		return fail(code, errors.New("ping summary is too large"))
	}
	return 0
}

// Disco 只返回 Peer Relay 的 UDP 端点；用同一 tailnet 的状态尽力匹配设备名称。
// 端点未知或存在歧义时不猜测，也不向界面暴露原始公网地址。
func ohosPeerRelayName(status *ipnstate.Status, relay string) string {
	endpoint, _, _ := strings.Cut(relay, ":vni:")
	if endpoint == "" {
		return ""
	}
	var match *ipnstate.PeerStatus
	for _, peer := range status.Peer {
		if peer == nil || (peer.CurAddr != endpoint && !slices.Contains(peer.Addrs, endpoint)) {
			continue
		}
		if match != nil {
			return ""
		}
		match = peer
	}
	if match == nil {
		return ""
	}
	if name, _, _ := strings.Cut(match.DNSName, "."); name != "" {
		return name
	}
	return match.HostName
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
