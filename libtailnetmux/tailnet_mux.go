// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
)

// 多 tailnet 的主机侧转发逻辑。系统 TUN 不在这里打开或关闭；
// 档案增减只改变队列和路由代次，不能借此重建系统 TUN。

const tailnetQueueLimit = 32
const tailnetFlowLimit = 8192

var (
	errTailnetClosed   = errors.New("tailnet profile closed")
	errTailnetInvalid  = errors.New("tailnet packet unsupported")
	errTailnetExists   = errors.New("tailnet profile exists")
	errTailnetMissing  = errors.New("tailnet profile missing")
	errTailnetConflict = errors.New("tailnet route conflict")
)

// TailnetAction 是一张路由代次对单个包的决定。
type TailnetAction string

const (
	TailnetForward   TailnetAction = "forward"
	TailnetDrop      TailnetAction = "drop"
	TailnetPause     TailnetAction = "pause"
	TailnetHostRoute TailnetAction = "host"
)

// TailnetLease 把一个档案内的规范地址固定映射到主机可见的有效地址。
type TailnetLease struct {
	Profile   string
	Target    string
	Canonical netip.Addr
	Effective netip.Addr
}

type tailnetLeaseKey struct {
	profile   string
	target    string
	canonical netip.Addr
}

// TailnetRoute 是某个档案公告的一条非默认路由。
type TailnetRoute struct {
	Profile string
	Prefix  netip.Prefix
}

// TailnetChoice 记录用户对冲突前缀的归属；Unroute 表示交还主机原路由。
type TailnetChoice struct {
	Prefix  netip.Prefix
	Profile string
	Unroute bool
}

// TailnetRouteCounters 统计一个路由前缀在当前路由代次的最终决策。
type TailnetRouteCounters struct {
	Forwarded uint64
	Paused    uint64
	Unrouted  uint64
	Dropped   uint64
}

// tailnetFlowKey 记录主机出向流使用的地址形态，回包按同一形态返回，
// 保证内核 socket 五元组匹配。peer 是档案内的规范地址。
type tailnetFlowKey struct {
	profile string
	peer    netip.Addr
}

// TailnetResult 是一次主机包分类结果。Packet 仅在 Forward 时有效。
type TailnetResult struct {
	Action     TailnetAction
	Profile    string
	Packet     []byte
	Generation uint64
}

// TailnetQueue 是一个档案的虚拟 TUN 入队侧，不持有系统 fd。
type TailnetQueue struct {
	packets chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newTailnetQueue() *TailnetQueue {
	return &TailnetQueue{packets: make(chan []byte, tailnetQueueLimit), closed: make(chan struct{})}
}

// Close 使后续投递和读取失败，不影响其他档案的队列。
func (q *TailnetQueue) Close() {
	q.once.Do(func() { close(q.closed) })
}

// Take 取出已经翻译成规范地址的主机包。
func (q *TailnetQueue) Take() ([]byte, error) {
	select {
	case packet := <-q.packets:
		return packet, nil
	case <-q.closed:
		return nil, errTailnetClosed
	}
}

func (q *TailnetQueue) offer(packet []byte) error {
	owned := append([]byte(nil), packet...)
	select {
	case <-q.closed:
		return errTailnetClosed
	case q.packets <- owned:
		return nil
	default:
		return errTailnetClosed
	}
}

type tailnetProfile struct {
	self4     netip.Addr
	self6     netip.Addr
	exit      bool
	dnsSuffix string
	queue     *TailnetQueue
}

type tailnetPlan struct {
	generation uint64
	direct     map[netip.Addr]tailnetLeaseKey
	routes     []TailnetRoute
	choices    map[netip.Prefix]TailnetChoice
	exit       string
	exitReady  bool
}

// TailnetMux 保存有效地址租约，并按不可变路由代次翻译地址。
type TailnetMux struct {
	mu            sync.Mutex
	profiles      map[string]*tailnetProfile
	profileOrder  []string
	leases        map[tailnetLeaseKey]netip.Addr
	tunGeneration uint64
	plan          tailnetPlan
	next4         uint32
	next6         uint64
	forwarded     uint64
	dropped       uint64
	readPackets   uint64
	readErrors    uint64
	lastReadErrno uint64
	flowVisible   map[tailnetFlowKey]netip.Addr
	routeCounters map[netip.Prefix]TailnetRouteCounters
}

// NewTailnetMux 使用固定的有效地址池。主机 NAT 地址保留，不分配给节点。
func NewTailnetMux() *TailnetMux {
	return &TailnetMux{
		profiles:      map[string]*tailnetProfile{},
		leases:        map[tailnetLeaseKey]netip.Addr{},
		flowVisible:   map[tailnetFlowKey]netip.Addr{},
		routeCounters: map[netip.Prefix]TailnetRouteCounters{},
		plan:          tailnetPlan{direct: map[netip.Addr]tailnetLeaseKey{}, choices: map[netip.Prefix]TailnetChoice{}},
		next4:         binary.BigEndian.Uint32(netip.MustParseAddr("100.127.0.2").AsSlice()),
		next6:         2,
	}
}

// TunGeneration 只有系统 TUN 被替换时才增长。档案增减不得调用它。
func (m *TailnetMux) TunGeneration() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tunGeneration
}

// ReplaceSystemTun 显式记录一次系统 TUN 重建。转发器自身没有重建能力。
func (m *TailnetMux) ReplaceSystemTun() {
	m.mu.Lock()
	m.tunGeneration++
	m.mu.Unlock()
}

// AddProfile 登记档案及其规范本机地址，返回该档案独占的虚拟队列。
func (m *TailnetMux) AddProfile(id string, self4, self6 netip.Addr) (*TailnetQueue, error) {
	if id == "" || !self4.Is4() || !self6.Is6() {
		return nil, errTailnetInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.profiles[id]; exists {
		return nil, errTailnetExists
	}
	queue := newTailnetQueue()
	m.profiles[id] = &tailnetProfile{self4: self4.Unmap(), self6: self6, queue: queue}
	m.profileOrder = append(m.profileOrder, id)
	return queue, nil
}

// SetSelf 用控制面分配的本机地址替换建档时的占位地址。系统 TUN 代次不变。
func (m *TailnetMux) SetSelf(id string, self4, self6 netip.Addr) error {
	if !self4.Is4() || !self6.Is6() {
		return errTailnetInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	profile := m.profiles[id]
	if profile == nil {
		return errTailnetMissing
	}
	profile.self4 = self4.Unmap()
	profile.self6 = self6
	return nil
}

// SetDNSSuffix 记录档案的 MagicDNS 完整后缀，供 quad-100 DNS 按查询名归属。
func (m *TailnetMux) SetDNSSuffix(id, suffix string) error {
	suffix = strings.ToLower(strings.TrimSpace(strings.Trim(suffix, ".")))
	if id == "" || suffix == "" {
		return errTailnetInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	profile := m.profiles[id]
	if profile == nil {
		return errTailnetMissing
	}
	profile.dnsSuffix = suffix
	return nil
}

// RemoveProfile 停止一个档案并关闭其队列，保留租约和系统 TUN 代次。
func (m *TailnetMux) RemoveProfile(id string) error {
	m.mu.Lock()
	profile := m.profiles[id]
	if profile == nil {
		m.mu.Unlock()
		return errTailnetMissing
	}
	delete(m.profiles, id)
	for index, name := range m.profileOrder {
		if name == id {
			m.profileOrder = append(m.profileOrder[:index], m.profileOrder[index+1:]...)
			break
		}
	}
	for key := range m.flowVisible {
		if key.profile == id {
			delete(m.flowVisible, key)
		}
	}
	if m.plan.exit == id {
		m.plan.exit = ""
		m.plan.exitReady = false
		m.plan.generation++
	}
	m.mu.Unlock()
	profile.queue.Close()
	return nil
}

// ProfileCount reports the number of live queues owned by this mux.
func (m *TailnetMux) ProfileCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.profiles)
}

// CloseProfiles forcibly closes every queue during full owner shutdown.
// Normal profile removal must continue to use RemoveProfile so healthy peers remain online.
func (m *TailnetMux) CloseProfiles() {
	m.mu.Lock()
	profiles := m.profiles
	m.profiles = map[string]*tailnetProfile{}
	m.profileOrder = nil
	m.leases = map[tailnetLeaseKey]netip.Addr{}
	m.flowVisible = map[tailnetFlowKey]netip.Addr{}
	m.plan = tailnetPlan{
		generation: m.plan.generation + 1,
		direct:     map[netip.Addr]tailnetLeaseKey{},
		choices:    map[netip.Prefix]TailnetChoice{},
	}
	m.routeCounters = map[netip.Prefix]TailnetRouteCounters{}
	m.mu.Unlock()
	for _, profile := range profiles {
		profile.queue.Close()
	}
}

// Lease 为同一档案、目标和规范地址返回稳定有效地址。
func (m *TailnetMux) Lease(profile, target string, canonical netip.Addr) (TailnetLease, error) {
	canonical = canonical.Unmap()
	if profile == "" || target == "" || !canonical.IsValid() || canonical.IsUnspecified() {
		return TailnetLease{}, errTailnetInvalid
	}
	key := tailnetLeaseKey{profile, target, canonical}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.profiles[profile] == nil {
		return TailnetLease{}, errTailnetMissing
	}
	effective, exists := m.leases[key]
	if !exists {
		var err error
		effective, err = m.allocateLocked(canonical.Is6())
		if err != nil {
			return TailnetLease{}, err
		}
		m.leases[key] = effective
	}
	m.plan.direct[effective] = key
	return TailnetLease{profile, target, canonical, effective}, nil
}

// SetRoutes 整体切换公告路由、冲突选择和唯一出口，不替换系统 TUN。
func (m *TailnetMux) SetRoutes(routes []TailnetRoute, choices []TailnetChoice, exit string, exitReady bool) error {
	normalized := make([]TailnetRoute, 0, len(routes))
	routeCounters := make(map[netip.Prefix]TailnetRouteCounters, len(routes)+len(choices))
	for _, route := range routes {
		prefix := route.Prefix.Masked()
		if route.Profile == "" || !prefix.IsValid() || prefix.Bits() == 0 {
			return errTailnetInvalid
		}
		normalized = append(normalized, TailnetRoute{route.Profile, prefix})
		routeCounters[prefix] = TailnetRouteCounters{}
	}
	selected := make(map[netip.Prefix]TailnetChoice, len(choices))
	for _, choice := range choices {
		prefix := choice.Prefix.Masked()
		if !prefix.IsValid() || prefix.Bits() == 0 || (choice.Unroute == (choice.Profile != "")) {
			return errTailnetInvalid
		}
		if _, exists := selected[prefix]; exists {
			return errTailnetConflict
		}
		selected[prefix] = TailnetChoice{prefix, choice.Profile, choice.Unroute}
		routeCounters[prefix] = TailnetRouteCounters{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if exit != "" && m.profiles[exit] == nil {
		return errTailnetMissing
	}
	m.plan.routes = normalized
	m.plan.choices = selected
	m.plan.exit = exit
	m.plan.exitReady = exit != "" && exitReady
	m.plan.generation++
	m.routeCounters = routeCounters
	return nil
}

// RouteCounters 返回指定前缀在当前路由代次的决策计数。
func (m *TailnetMux) RouteCounters(prefix netip.Prefix) TailnetRouteCounters {
	if !prefix.IsValid() {
		return TailnetRouteCounters{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.routeCounters[prefix.Masked()]
}

func (m *TailnetMux) recordRouteDecisionLocked(generation uint64, prefix netip.Prefix, action TailnetAction) {
	if !prefix.IsValid() || m.plan.generation != generation {
		return
	}
	prefix = prefix.Masked()
	counters, exists := m.routeCounters[prefix]
	if !exists {
		return
	}
	switch action {
	case TailnetForward:
		counters.Forwarded++
	case TailnetPause:
		counters.Paused++
	case TailnetHostRoute:
		counters.Unrouted++
	case TailnetDrop:
		counters.Dropped++
	}
	m.routeCounters[prefix] = counters
}

// Conflicts 返回尚无用户选择、由多个档案同时公告的前缀。
func (m *TailnetMux) Conflicts() []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	owners := map[netip.Prefix]map[string]struct{}{}
	for _, route := range m.plan.routes {
		if owners[route.Prefix] == nil {
			owners[route.Prefix] = map[string]struct{}{}
		}
		owners[route.Prefix][route.Profile] = struct{}{}
	}
	var conflicts []netip.Prefix
	for prefix, profiles := range owners {
		if len(profiles) > 1 && m.plan.choices[prefix] == (TailnetChoice{}) {
			conflicts = append(conflicts, prefix)
		}
	}
	return conflicts
}

// FromHost 按当前代次翻译主机发出的包，并把可转发的包送入目标档案队列。
func (m *TailnetMux) FromHost(packet []byte) (TailnetResult, error) {
	source, destination, err := tailnetEndpoints(packet)
	if err != nil {
		return TailnetResult{}, err
	}
	m.mu.Lock()
	plan := m.plan
	generation := plan.generation
	var profile *tailnetProfile
	var translated []byte
	var routePrefix netip.Prefix
	routeDecision := false
	action := TailnetDrop
	name := ""
	if key, ok := plan.direct[destination]; ok {
		profile = m.profiles[key.profile]
		if profile != nil && source == tailnetHostNAT(destination.Is6()) {
			translated, err = tailnetRewrite(packet, source, profileSelf(profile, destination.Is6()), destination, key.canonical)
			action, name = TailnetForward, key.profile
			m.rememberFlowLocked(key.profile, key.canonical, destination)
		}
	} else if route, choice, status := tailnetRouteDecision(plan, destination); status != "" {
		routePrefix = route.Prefix
		routeDecision = true
		action = status
		if status == TailnetForward {
			profile = m.profiles[choice.Profile]
			if profile == nil || source != tailnetHostNAT(destination.Is6()) {
				action = TailnetDrop
			} else {
				translated, err = tailnetRewrite(packet, source, profileSelf(profile, destination.Is6()), destination, destination)
				name = choice.Profile
				m.rememberFlowLocked(choice.Profile, destination, destination)
			}
		} else if status == TailnetHostRoute && plan.exit != "" && tailnetPublic(destination) {
			// 冲突选择不路由只撤销子网归属；默认公网出口仍按全局规则接管。
			// 出口不可用时保持丢弃，不能把流量交回物理公网。
			action = TailnetDrop
			if plan.exitReady {
				profile = m.profiles[plan.exit]
				if profile != nil && source == tailnetHostNAT(destination.Is6()) {
					translated, err = tailnetRewrite(packet, source, profileSelf(profile, destination.Is6()), destination, destination)
					action, name = TailnetForward, plan.exit
					m.rememberFlowLocked(plan.exit, destination, destination)
				}
			}
		}
	} else if owner, unique := m.canonicalOwnerLocked(destination); unique {
		// 唯一拥有者的规范节点地址直连转发；不翻译目的地址，回包也保留规范源。
		profile = m.profiles[owner]
		if profile != nil && source == tailnetHostNAT(destination.Is6()) {
			translated, err = tailnetRewrite(packet, source, profileSelf(profile, destination.Is6()), destination, destination)
			action, name = TailnetForward, owner
			m.rememberFlowLocked(owner, destination, destination)
		}
	} else if destination == tailnetQuad100() {
		// quad-100 DNS：按查询名完整后缀归属档案；未匹配走最先启动的档案，
		// 由该档案的上游解析器继续解析公网名。非 53 端口的目的地直接丢弃。
		queryName, isDNS := tailnetDNSQueryName(packet)
		if isDNS {
			dnsID, dnsProfile := m.dnsProfileLocked(queryName)
			profile = dnsProfile
			if profile != nil && source == tailnetHostNAT(false) {
				translated, err = tailnetRewrite(packet, source, profile.self4, destination, destination)
				action, name = TailnetForward, dnsID
				m.rememberFlowLocked(dnsID, destination, destination)
			}
		}
	} else if tailnetOverlay(destination) {
		// 未登记的 Tailscale 地址不能交回主机，否则系统路由会把它再次送入 TUN。
		action = TailnetDrop
	} else if plan.exit != "" && tailnetPublic(destination) {
		if !plan.exitReady {
			action = TailnetDrop
		} else if profile = m.profiles[plan.exit]; profile != nil && source == tailnetHostNAT(destination.Is6()) {
			translated, err = tailnetRewrite(packet, source, profileSelf(profile, destination.Is6()), destination, destination)
			action, name = TailnetForward, plan.exit
		}
	} else {
		action = TailnetHostRoute
	}
	var queue *TailnetQueue
	if err == nil && action == TailnetForward && profile != nil {
		queue = profile.queue
	}
	m.mu.Unlock()
	if err != nil {
		return TailnetResult{}, err
	}
	if action == TailnetForward {
		if err := queue.offer(translated); err != nil {
			m.mu.Lock()
			m.dropped++
			if routeDecision {
				m.recordRouteDecisionLocked(generation, routePrefix, TailnetDrop)
			}
			m.mu.Unlock()
			return TailnetResult{Action: TailnetDrop, Generation: generation}, nil
		}
		m.mu.Lock()
		m.forwarded++
		if routeDecision {
			m.recordRouteDecisionLocked(generation, routePrefix, TailnetForward)
		}
		m.mu.Unlock()
	} else {
		m.mu.Lock()
		if action == TailnetDrop {
			m.dropped++
		}
		if routeDecision {
			m.recordRouteDecisionLocked(generation, routePrefix, action)
		}
		m.mu.Unlock()
	}
	return TailnetResult{action, name, translated, generation}, nil
}

// FromProfile 把档案回包翻译回主机可见地址，并校验回包确实属于该档案。
func (m *TailnetMux) FromProfile(profileID string, packet []byte) ([]byte, error) {
	source, destination, err := tailnetEndpoints(packet)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	profile := m.profiles[profileID]
	if profile == nil {
		return nil, errTailnetMissing
	}
	if destination != profileSelf(profile, destination.Is6()) {
		return nil, errTailnetInvalid
	}
	visibleSource := source
	if form, ok := m.flowVisible[tailnetFlowKey{profileID, source.Unmap()}]; ok {
		visibleSource = form
	} else if owner, unique := m.canonicalOwnerLocked(source); unique && owner == profileID {
		// 唯一规范地址保留真实源，内核才能按五元组匹配回包。
	} else {
		for effective, key := range m.plan.direct {
			if key.profile == profileID && key.canonical == source {
				visibleSource = effective
				break
			}
		}
		if visibleSource == source && !tailnetRouteOwned(m.plan, profileID, source) && m.plan.exit != profileID {
			return nil, errTailnetInvalid
		}
	}
	return tailnetRewrite(packet, source, visibleSource, destination, tailnetHostNAT(destination.Is6()))
}

// rememberFlowLocked 记录主机出向流使用的可见目的形态，供回包保持同一源形态。
func (m *TailnetMux) rememberFlowLocked(profile string, peer, visible netip.Addr) {
	if profile == "" || !peer.IsValid() || !visible.IsValid() {
		return
	}
	if len(m.flowVisible) >= tailnetFlowLimit {
		for key := range m.flowVisible {
			delete(m.flowVisible, key)
			break
		}
	}
	m.flowVisible[tailnetFlowKey{profile, peer.Unmap()}] = visible.Unmap()
}

// canonicalOwnerLocked 返回唯一登记了该规范地址的档案。多个档案共用同一
// 规范地址时返回 not-unique，主机只能经有效地址访问这类节点。
func (m *TailnetMux) canonicalOwnerLocked(canonical netip.Addr) (string, bool) {
	if !canonical.IsValid() || canonical.IsUnspecified() {
		return "", false
	}
	target := canonical.Unmap()
	owner := ""
	unique := false
	claim := func(id string) bool {
		if !unique {
			owner, unique = id, true
			return true
		}
		return id == owner
	}
	for key := range m.leases {
		if key.canonical != target {
			continue
		}
		if !claim(key.profile) {
			return "", false
		}
	}
	for id, profile := range m.profiles {
		if profile.self4 != target && profile.self6 != target {
			continue
		}
		if !claim(id) {
			return "", false
		}
	}
	return owner, unique
}

// tailnetQuad100 是 Tailscale MagicDNS 解析器地址；DNS 按查询名归属档案。
func tailnetQuad100() netip.Addr {
	return netip.MustParseAddr("100.100.100.100")
}

// effectiveLocked 返回档案内规范地址当前的有效租约地址。
func (m *TailnetMux) effectiveLocked(profile string, canonical netip.Addr) (netip.Addr, bool) {
	target := canonical.Unmap()
	for key, effective := range m.leases {
		if key.profile == profile && key.canonical == target {
			return effective, true
		}
	}
	return netip.Addr{}, false
}

// dnsProfileLocked 按查询名完整后缀选择档案。后缀匹配必须落在标签边界；
// 无档案匹配时退回最先启动的档案，让公网名由主档案的上游解析器继续。
func (m *TailnetMux) dnsProfileLocked(queryName string) (string, *tailnetProfile) {
	name := strings.ToLower(strings.TrimSuffix(queryName, "."))
	if len(m.profileOrder) == 0 {
		return "", nil
	}
	if name != "" {
		for _, id := range m.profileOrder {
			profile := m.profiles[id]
			if profile == nil || profile.dnsSuffix == "" {
				continue
			}
			suffix := profile.dnsSuffix
			if len(name) == len(suffix) && name == suffix {
				return id, profile
			}
			if len(name) > len(suffix) &&
				strings.HasSuffix(name, suffix) &&
				name[len(name)-len(suffix)-1] == '.' {
				return id, profile
			}
		}
	}
	fallback := m.profileOrder[0]
	return fallback, m.profiles[fallback]
}

// tailnetDNSQueryName 从 UDP:53 或 TCP:53 包中提取查询 QNAME（不含末尾点）。
// 非端口 53 的包返回 isDNS=false；无法安全解析的 DNS 包返回空名（退回主档案）。
func tailnetDNSQueryName(packet []byte) (string, bool) {
	if len(packet) < 24 || packet[0]>>4 != 4 {
		return "", false
	}
	header := int(packet[0]&0x0f) * 4
	if header < 20 || len(packet) <= header {
		return "", false
	}
	var payloadOffset int
	switch packet[9] {
	case 17:
		if len(packet) < header+8 {
			return "", false
		}
		port := binary.BigEndian.Uint16(packet[header+2 : header+4])
		if port != 53 {
			return "", false
		}
		payloadOffset = header + 8
	case 6:
		if len(packet) < header+20 {
			return "", false
		}
		port := binary.BigEndian.Uint16(packet[header+2 : header+4])
		if port != 53 {
			return "", false
		}
		dataOffset := int(packet[header+12]>>4) * 4
		if dataOffset < 20 || len(packet) < header+dataOffset {
			return "", false
		}
		payloadOffset = header + dataOffset
	default:
		return "", false
	}
	dnsHeader := payloadOffset
	if packet[9] == 6 {
		// TCP DNS 带两字节长度前缀。
		dnsHeader += 2
	}
	if len(packet) < dnsHeader+17 {
		return "", true
	}
	var name []byte
	offset := dnsHeader + 12
	for len(name) < 253 {
		length := int(packet[offset])
		if length == 0 {
			break
		}
		if length&0xc0 != 0 || len(packet) < offset+1+length {
			return string(name), true
		}
		if len(name) > 0 {
			name = append(name, '.')
		}
		name = append(name, packet[offset+1:offset+1+length]...)
		offset += 1 + length
	}
	return string(name), true
}

func (m *TailnetMux) allocateLocked(ipv6 bool) (netip.Addr, error) {
	if ipv6 {
		if m.next6 == 0 {
			return netip.Addr{}, errTailnetInvalid
		}
		value := m.next6
		m.next6++
		var raw [16]byte
		copy(raw[:], netip.MustParseAddr("fd6d:6e65:7400::").AsSlice())
		binary.BigEndian.PutUint64(raw[8:], value)
		return netip.AddrFrom16(raw), nil
	}
	raw := make([]byte, 4)
	binary.BigEndian.PutUint32(raw, m.next4)
	m.next4++
	return netip.AddrFrom4([4]byte(raw)), nil
}

// NextSelfAddresses 为新档案分配一对不会与其他档案冲突的占位本机地址。
func (m *TailnetMux) NextSelfAddresses() (netip.Addr, netip.Addr, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	self4, err := m.allocateLocked(false)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	self6, err := m.allocateLocked(true)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	return self4, self6, nil
}

func tailnetHostNAT(ipv6 bool) netip.Addr {
	if ipv6 {
		return netip.MustParseAddr("fd6d:6e65:7400::1")
	}
	return netip.MustParseAddr("100.127.0.1")
}

func profileSelf(profile *tailnetProfile, ipv6 bool) netip.Addr {
	if ipv6 {
		return profile.self6
	}
	return profile.self4
}

func tailnetRouteDecision(plan tailnetPlan, destination netip.Addr) (TailnetRoute, TailnetChoice, TailnetAction) {
	var selected TailnetRoute
	owners := map[string]struct{}{}
	found := false
	for _, route := range plan.routes {
		if !route.Prefix.Contains(destination) {
			continue
		}
		if !found || route.Prefix.Bits() > selected.Prefix.Bits() {
			selected = route
			owners = map[string]struct{}{route.Profile: {}}
			found = true
			continue
		}
		if route.Prefix.Bits() == selected.Prefix.Bits() {
			owners[route.Profile] = struct{}{}
		}
	}
	var unroutePrefix netip.Prefix
	var unrouteChoice TailnetChoice
	for prefix, choice := range plan.choices {
		if !choice.Unroute || !prefix.Contains(destination) {
			continue
		}
		// 选择前缀没有对应公告路由时仍需生效；若存在较具体公告，
		// 仍按最长前缀优先处理。
		announced := false
		for _, route := range plan.routes {
			if route.Prefix == prefix {
				announced = true
				break
			}
		}
		if announced || (found && prefix.Bits() <= selected.Prefix.Bits()) {
			continue
		}
		if !unroutePrefix.IsValid() || prefix.Bits() > unroutePrefix.Bits() {
			unroutePrefix = prefix
			unrouteChoice = choice
		}
	}
	if unroutePrefix.IsValid() {
		return TailnetRoute{Prefix: unroutePrefix}, unrouteChoice, TailnetHostRoute
	}
	if !found {
		return TailnetRoute{}, TailnetChoice{}, ""
	}
	choice, chosen := plan.choices[selected.Prefix]
	if !chosen && len(owners) > 1 {
		return selected, TailnetChoice{}, TailnetPause
	}
	if chosen && choice.Unroute {
		return selected, choice, TailnetHostRoute
	}
	if chosen {
		selected.Profile = choice.Profile
	}
	return selected, TailnetChoice{Profile: selected.Profile}, TailnetForward
}

func tailnetRouteOwned(plan tailnetPlan, profile string, source netip.Addr) bool {
	for _, route := range plan.routes {
		choice := plan.choices[route.Prefix]
		owner := route.Profile
		if choice.Profile != "" {
			owner = choice.Profile
		}
		if choice.Unroute || owner != profile {
			continue
		}
		if route.Prefix.Contains(source) {
			return true
		}
	}
	return false
}

func tailnetOverlay(destination netip.Addr) bool {
	return netip.MustParsePrefix("100.64.0.0/10").Contains(destination) ||
		netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(destination) ||
		netip.MustParsePrefix("100.127.0.0/16").Contains(destination) ||
		netip.MustParsePrefix("fd6d:6e65:7400::/56").Contains(destination)
}

func tailnetPublic(destination netip.Addr) bool {
	return destination.IsGlobalUnicast() && !destination.IsPrivate() && !tailnetOverlay(destination)
}

func tailnetEndpoints(packet []byte) (netip.Addr, netip.Addr, error) {
	if len(packet) < 20 || packet[0]>>4 != 4 && packet[0]>>4 != 6 {
		return netip.Addr{}, netip.Addr{}, errTailnetInvalid
	}
	if packet[0]>>4 == 4 {
		if int(packet[0]&0x0f) != 5 || len(packet) < int(binary.BigEndian.Uint16(packet[2:4])) {
			return netip.Addr{}, netip.Addr{}, errTailnetInvalid
		}
		if binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return netip.Addr{}, netip.Addr{}, errTailnetInvalid
		}
		return netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20])), nil
	}
	if len(packet) < 40 || packet[6] == 0 || packet[6] == 43 || packet[6] == 44 || packet[6] == 60 {
		return netip.Addr{}, netip.Addr{}, errTailnetInvalid
	}
	return netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40])), nil
}

func tailnetRewrite(packet []byte, oldSource, newSource, oldDestination, newDestination netip.Addr) ([]byte, error) {
	source, destination, err := tailnetEndpoints(packet)
	if err != nil || source != oldSource || destination != oldDestination || oldSource.BitLen() != newSource.BitLen() ||
		oldDestination.BitLen() != newDestination.BitLen() {
		return nil, errTailnetInvalid
	}
	out := append([]byte(nil), packet...)
	if out[0]>>4 == 4 {
		copy(out[12:16], newSource.AsSlice())
		copy(out[16:20], newDestination.AsSlice())
		binary.BigEndian.PutUint16(out[10:12], 0)
		binary.BigEndian.PutUint16(out[10:12], tailnetChecksum(out[:20]))
	} else {
		copy(out[8:24], newSource.AsSlice())
		copy(out[24:40], newDestination.AsSlice())
	}
	if err := tailnetRewriteTransport(out); err != nil {
		return nil, err
	}
	return out, nil
}

func tailnetRewriteTransport(packet []byte) error {
	header, protocol, source, destination := 20, packet[9], netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
	if packet[0]>>4 == 6 {
		header, protocol = 40, packet[6]
		source, destination = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
	}
	segment := packet[header:]
	switch protocol {
	case 6, 17:
		if len(segment) < 8 {
			return errTailnetInvalid
		}
		offset := 16
		if protocol == 17 {
			offset = 6
			if binary.BigEndian.Uint16(segment[offset:]) == 0 && packet[0]>>4 == 4 {
				return nil
			}
		}
		binary.BigEndian.PutUint16(segment[offset:], 0)
		checksum := tailnetTransportChecksum(source, destination, protocol, segment)
		// UDP 校验和 0 表示未计算；计算结果为 0 时必须编码成 0xffff。
		if protocol == 17 && checksum == 0 {
			checksum = 0xffff
		}
		binary.BigEndian.PutUint16(segment[offset:], checksum)
	case 1:
		if len(segment) < 4 {
			return errTailnetInvalid
		}
		binary.BigEndian.PutUint16(segment[2:4], 0)
		binary.BigEndian.PutUint16(segment[2:4], tailnetChecksum(segment))
	case 58:
		if len(segment) < 4 {
			return errTailnetInvalid
		}
		binary.BigEndian.PutUint16(segment[2:4], 0)
		binary.BigEndian.PutUint16(segment[2:4], tailnetTransportChecksum(source, destination, protocol, segment))
	default:
		return errTailnetInvalid
	}
	return nil
}

func tailnetTransportChecksum(source, destination netip.Addr, protocol byte, segment []byte) uint16 {
	total := uint32(len(segment))
	raw := make([]byte, 0, 40)
	raw = append(raw, source.AsSlice()...)
	raw = append(raw, destination.AsSlice()...)
	if source.Is4() {
		raw = append(raw, 0, protocol, byte(total>>8), byte(total))
	} else {
		raw = append(raw, byte(total>>24), byte(total>>16), byte(total>>8), byte(total), 0, 0, 0, protocol)
	}
	sum := uint32(tailnetChecksum(raw)) ^ 0xffff
	sum += uint32(tailnetChecksum(segment)) ^ 0xffff
	return ^tailnetFold(sum)
}

func tailnetChecksum(data []byte) uint16 {
	sum := uint32(0)
	for index := 0; index+1 < len(data); index += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[index:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	return ^tailnetFold(sum)
}

func tailnetFold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return uint16(sum)
}
