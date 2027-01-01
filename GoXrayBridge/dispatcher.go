package xray

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/router"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

const (
	maxTrackedConnections          = 250
	closedConnectionRetentionLow   = 30 * time.Second // Standard 50 MiB profile (memoryLimitMB <= 32)
	closedConnectionRetentionHigh  = 90 * time.Second // TrollStore / macOS high-memory profile
	lowMemoryRetentionThresholdMB  = int32(32)
)

var (
	configuredMemoryLimitMB atomic.Int32

	sidecarAttrMu  sync.RWMutex
	sidecarAttrMap = make(map[string]string)
)

func closedConnectionRetentionDuration() time.Duration {
	limit := configuredMemoryLimitMB.Load()
	if limit <= 0 {
		limit = defaultMemoryLimitMB
	}
	if limit <= lowMemoryRetentionThresholdMB {
		return closedConnectionRetentionLow
	}
	return closedConnectionRetentionHigh
}

func setSidecarAttribution(bridgeTag, nodeName string) {
	tag := strings.TrimSpace(bridgeTag)
	if tag == "" {
		return
	}
	name := strings.TrimSpace(nodeName)
	sidecarAttrMu.Lock()
	if name == "" {
		delete(sidecarAttrMap, tag)
	} else {
		sidecarAttrMap[tag] = name
	}
	sidecarAttrMu.Unlock()
}

func getSidecarAttribution(tag string) (string, bool) {
	sidecarAttrMu.RLock()
	name, ok := sidecarAttrMap[tag]
	sidecarAttrMu.RUnlock()
	return name, ok
}

func isSidecarBridgeTag(tag string) bool {
	_, ok := getSidecarAttribution(tag)
	return ok
}

type outboundMeta struct {
	protocol    string
	dialerProxy string
	proxyHost   string
}

type connectionDTO struct {
	ID            string   `json:"id"`
	Inbound       string   `json:"inbound"`
	Network       string   `json:"network"`
	Source        string   `json:"source"`
	Destination   string   `json:"destination"`
	Domain        string   `json:"domain"`
	ProtocolName  string   `json:"protocolName"`
	Rule          string   `json:"rule"`
	Outbound      string   `json:"outbound"`
	OutboundType  string   `json:"outboundType"`
	Chain         []string `json:"chain"`
	CreatedAtMs   int64    `json:"createdAtMs"`
	ClosedAtMs    int64    `json:"closedAtMs"`
	UplinkBps     int64    `json:"uplinkBps"`
	DownlinkBps   int64    `json:"downlinkBps"`
	UplinkTotal   int64    `json:"uplinkTotal"`
	DownlinkTotal int64    `json:"downlinkTotal"`
}

type routingSnapshot struct {
	inboundTag  string
	source      xnet.Destination
	local       xnet.Destination
	target      xnet.Destination
	routeTarget xnet.Destination
	protocol    string
}

type trackedConnection struct {
	id          string
	inbound     string
	network     string
	source      string
	destination string
	createdAtMs int64

	mu            sync.Mutex
	domain        string
	protocolName  string
	rule          string
	ruleResolved  bool
	routerEpoch   uint64
	routeSnapGen  uint64
	routeSnap     routingSnapshot
	outbound      string
	outboundType  string
	chain         []string
	closedAtMs    atomic.Int64
	cancel        context.CancelFunc
	interruptFn   func()
	lastSampleAt  time.Time
	lastUpBytes   int64
	lastDownBytes int64
	lastUpBps     int64
	lastDownBps   int64

	uplinkBytes   atomic.Int64
	downlinkBytes atomic.Int64
}

func (c *trackedConnection) isActive() bool {
	return c.closedAtMs.Load() == 0
}

func (c *trackedConnection) markClosed() {
	c.mu.Lock()
	if c.closedAtMs.Load() == 0 {
		c.closedAtMs.Store(time.Now().UnixMilli())
		c.lastUpBps = 0
		c.lastDownBps = 0
	}
	c.cancel = nil
	c.interruptFn = nil
	c.mu.Unlock()
}

func (c *trackedConnection) forceClose() bool {
	c.mu.Lock()
	wasActive := c.closedAtMs.Load() == 0
	cancel := c.cancel
	interrupt := c.interruptFn
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if interrupt != nil {
		interrupt()
	}
	return wasActive
}

func (c *trackedConnection) resolveRuleLazily(xrayRouter *router.Router, currentEpoch uint64) {
	if xrayRouter == nil {
		return
	}

	c.mu.Lock()
	if c.ruleResolved {
		c.mu.Unlock()
		return
	}
	if c.routerEpoch != currentEpoch {
		c.ruleResolved = true
		c.mu.Unlock()
		return
	}
	snap := c.routeSnap
	snapGen := c.routeSnapGen
	c.mu.Unlock()

	if !snap.target.IsValid() && !snap.routeTarget.IsValid() {
		c.mu.Lock()
		if c.routeSnapGen == snapGen {
			c.ruleResolved = true
		}
		c.mu.Unlock()
		return
	}

	rc := &routing_session.Context{
		Ctx: context.Background(),
		Inbound: &session.Inbound{
			Tag:    snap.inboundTag,
			Source: snap.source,
			Local:  snap.local,
		},
		Outbound: &session.Outbound{
			Target:      snap.target,
			RouteTarget: snap.routeTarget,
		},
		Content: &session.Content{
			Protocol:       snap.protocol,
			SkipDNSResolve: true,
		},
	}

	var ruleTag string
	if r, err := xrayRouter.PickRoute(rc); err == nil && r != nil {
		ruleTag = r.GetRuleTag()
	}

	c.mu.Lock()
	if c.routerEpoch == currentEpoch && c.routeSnapGen == snapGen {
		if ruleTag != "" {
			c.rule = ruleTag
		}
		c.ruleResolved = true
	}
	c.mu.Unlock()
}

func (c *trackedConnection) snapshot(now time.Time, xrayRouter *router.Router, currentEpoch uint64) connectionDTO {
	c.resolveRuleLazily(xrayRouter, currentEpoch)

	upTotal := c.uplinkBytes.Load()
	downTotal := c.downlinkBytes.Load()

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closedAtMs.Load() == 0 {
		if !c.lastSampleAt.IsZero() {
			dt := now.Sub(c.lastSampleAt).Seconds()
			if dt >= 0.1 {
				dUp := upTotal - c.lastUpBytes
				dDown := downTotal - c.lastDownBytes
				if dUp < 0 {
					dUp = 0
				}
				if dDown < 0 {
					dDown = 0
				}
				c.lastUpBps = int64(float64(dUp) / dt)
				c.lastDownBps = int64(float64(dDown) / dt)
				c.lastUpBytes = upTotal
				c.lastDownBytes = downTotal
				c.lastSampleAt = now
			}
		} else {
			c.lastSampleAt = now
			c.lastUpBytes = upTotal
			c.lastDownBytes = downTotal
		}
	} else {
		c.lastUpBps = 0
		c.lastDownBps = 0
	}

	chainCopy := make([]string, len(c.chain))
	copy(chainCopy, c.chain)

	return connectionDTO{
		ID:            c.id,
		Inbound:       c.inbound,
		Network:       c.network,
		Source:        c.source,
		Destination:   c.destination,
		Domain:        c.domain,
		ProtocolName:  c.protocolName,
		Rule:          c.rule,
		Outbound:      c.outbound,
		OutboundType:  c.outboundType,
		Chain:         chainCopy,
		CreatedAtMs:   c.createdAtMs,
		ClosedAtMs:    c.closedAtMs.Load(),
		UplinkBps:     c.lastUpBps,
		DownlinkBps:   c.lastDownBps,
		UplinkTotal:   upTotal,
		DownlinkTotal: downTotal,
	}
}

type connectionTable struct {
	mu            sync.RWMutex
	entries       map[string]*trackedConnection
	nextID        atomic.Uint64
	totalUplink   atomic.Int64
	totalDownlink atomic.Int64
	xrayRouter    atomic.Pointer[router.Router]
	routerEpoch   atomic.Uint64
}

func newConnectionTable() *connectionTable {
	t := &connectionTable{
		entries: make(map[string]*trackedConnection),
	}
	t.routerEpoch.Store(1)
	return t
}

func (t *connectionTable) setRouter(r *router.Router) {
	t.xrayRouter.Store(r)
}

func (t *connectionTable) bumpRouterEpoch() uint64 {
	return t.routerEpoch.Add(1)
}

func (t *connectionTable) currentRouterEpoch() uint64 {
	return t.routerEpoch.Load()
}

func (t *connectionTable) add(entry *trackedConnection) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries[entry.id] = entry
	if len(t.entries) > maxTrackedConnections {
		t.pruneLocked(time.Now().UnixMilli())
	}
}

func (t *connectionTable) pruneLocked(nowMs int64) {
	cutoff := nowMs - closedConnectionRetentionDuration().Milliseconds()
	var closed []struct {
		id       string
		closedAt int64
	}
	for id, entry := range t.entries {
		closedAt := entry.closedAtMs.Load()
		if closedAt <= 0 {
			continue
		}
		if closedAt < cutoff {
			delete(t.entries, id)
			continue
		}
		closed = append(closed, struct {
			id       string
			closedAt int64
		}{id: id, closedAt: closedAt})
	}
	if len(t.entries) <= maxTrackedConnections || len(closed) == 0 {
		return
	}
	sort.Slice(closed, func(i, j int) bool { return closed[i].closedAt < closed[j].closedAt })
	for i := 0; i < len(closed) && len(t.entries) > maxTrackedConnections; i++ {
		delete(t.entries, closed[i].id)
	}
}

func (t *connectionTable) snapshot() ([]connectionDTO, int) {
	now := time.Now()
	nowMs := now.UnixMilli()
	xrayRouter := t.xrayRouter.Load()
	currentEpoch := t.routerEpoch.Load()

	t.mu.Lock()
	t.pruneLocked(nowMs)
	list := make([]*trackedConnection, 0, len(t.entries))
	for _, entry := range t.entries {
		list = append(list, entry)
	}
	t.mu.Unlock()

	out := make([]connectionDTO, 0, len(list))
	activeCount := 0
	for _, entry := range list {
		dto := entry.snapshot(now, xrayRouter, currentEpoch)
		if dto.ClosedAtMs == 0 {
			activeCount++
		}
		out = append(out, dto)
	}

	sort.Slice(out, func(i, j int) bool {
		iActive := out[i].ClosedAtMs == 0
		jActive := out[j].ClosedAtMs == 0
		if iActive != jActive {
			return iActive
		}
		return out[i].CreatedAtMs > out[j].CreatedAtMs
	})
	return out, activeCount
}

func (t *connectionTable) activeCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	count := 0
	for _, entry := range t.entries {
		if entry.isActive() {
			count++
		}
	}
	return count
}

func (t *connectionTable) activeCountMatching(pred func(outbound string, chain []string) bool) int {
	if pred == nil {
		return 0
	}
	t.mu.RLock()
	list := make([]*trackedConnection, 0, len(t.entries))
	for _, entry := range t.entries {
		if entry.isActive() {
			list = append(list, entry)
		}
	}
	t.mu.RUnlock()

	count := 0
	for _, entry := range list {
		entry.mu.Lock()
		outTag := entry.outbound
		chain := entry.chain
		entry.mu.Unlock()
		if (outTag != "" || len(chain) > 0) && pred(outTag, chain) {
			count++
		}
	}
	return count
}

func (t *connectionTable) closeByID(id string) bool {
	t.mu.RLock()
	entry := t.entries[id]
	t.mu.RUnlock()
	if entry == nil {
		return false
	}
	return entry.forceClose()
}

func (t *connectionTable) closeAll() (closed int, canceled int) {
	t.mu.RLock()
	list := make([]*trackedConnection, 0, len(t.entries))
	for _, entry := range t.entries {
		list = append(list, entry)
	}
	t.mu.RUnlock()

	for _, entry := range list {
		if entry.forceClose() {
			closed++
			canceled++
		}
	}
	return closed, canceled
}

func (t *connectionTable) totals() (uplink int64, downlink int64) {
	return t.totalUplink.Load(), t.totalDownlink.Load()
}

// trackingDispatcher wraps Xray's DefaultDispatcher to:
//  1. Disable content sniffing on UDP/TCP port 53 (DNS) and 123 (NTP) for 0ms DNS latency.
//  2. Track active/closed tunnel connections with atomic byte counters and per-flow cancel().
//  3. Observe port-53 DNS queries/responses into dnsQueryBuffer with zero non-DNS overhead.
type trackingDispatcher struct {
	inner        routing.Dispatcher
	table        *connectionTable
	metaMu       sync.RWMutex
	outboundMeta map[string]outboundMeta
	dnsBuf       *dnsQueryBuffer
}

func newTrackingDispatcher(
	inner routing.Dispatcher,
	table *connectionTable,
	xrayRouter *router.Router,
	meta map[string]outboundMeta,
) *trackingDispatcher {
	if table != nil && xrayRouter != nil {
		table.setRouter(xrayRouter)
	}
	metaCopy := make(map[string]outboundMeta, len(meta))
	for k, v := range meta {
		metaCopy[k] = v
	}
	return &trackingDispatcher{
		inner:        inner,
		table:        table,
		outboundMeta: metaCopy,
		dnsBuf:       globalDNSQueryBuffer,
	}
}

func (d *trackingDispatcher) setOutboundMeta(meta map[string]outboundMeta) {
	metaCopy := make(map[string]outboundMeta, len(meta))
	for k, v := range meta {
		metaCopy[k] = v
	}
	d.metaMu.Lock()
	d.outboundMeta = metaCopy
	d.metaMu.Unlock()
}

func (d *trackingDispatcher) getOutboundMeta(tag string) (outboundMeta, bool) {
	d.metaMu.RLock()
	m, ok := d.outboundMeta[tag]
	d.metaMu.RUnlock()
	return m, ok
}

func (d *trackingDispatcher) disableDNSNTPSniff(ctx context.Context, dest xnet.Destination) context.Context {
	if dest.Port != 53 && dest.Port != 123 {
		return ctx
	}
	content := session.ContentFromContext(ctx)
	if content == nil || !content.SniffingRequest.Enabled {
		return ctx
	}
	cloned := *content
	cloned.SniffingRequest.Enabled = false
	return session.ContextWithContent(ctx, &cloned)
}

func (d *trackingDispatcher) shouldTrack(ctx context.Context) bool {
	if session.GetForcedOutboundTagFromContext(ctx) != "" {
		return false
	}
	inb := session.InboundFromContext(ctx)
	return inb != nil && inb.Tag != ""
}

func (d *trackingDispatcher) newEntry(ctx context.Context, dest xnet.Destination, cancel context.CancelFunc) *trackedConnection {
	inb := session.InboundFromContext(ctx)
	inboundTag := ""
	source := ""
	var srcDest, localDest xnet.Destination
	if inb != nil {
		inboundTag = inb.Tag
		srcDest = inb.Source
		localDest = inb.Local
		if inb.Source.IsValid() {
			source = inb.Source.NetAddr()
		}
	}
	domain := ""
	if dest.Address != nil && dest.Address.Family().IsDomain() {
		domain = dest.Address.Domain()
	}
	network := strings.ToLower(dest.Network.SystemString())
	if network == "" {
		network = "tcp"
	}

	id := strconv.FormatUint(d.table.nextID.Add(1), 10)
	return &trackedConnection{
		id:          id,
		inbound:     inboundTag,
		network:     network,
		source:      source,
		destination: dest.NetAddr(),
		domain:      domain,
		createdAtMs: time.Now().UnixMilli(),
		routerEpoch: d.table.currentRouterEpoch(),
		routeSnap: routingSnapshot{
			inboundTag: inboundTag,
			source:     srcDest,
			local:      localDest,
			target:     dest,
		},
		cancel: cancel,
	}
}

func (d *trackingDispatcher) buildChain(tag string) []string {
	if tag == "" {
		return nil
	}
	if nodeName, ok := getSidecarAttribution(tag); ok {
		return []string{coreTypeXray, "sing-box", nodeName}
	}
	meta, ok := d.getOutboundMeta(tag)
	if !ok || meta.dialerProxy == "" {
		return []string{tag}
	}
	chain := make([]string, 1, 4)
	chain[0] = tag
	cur := meta.dialerProxy
	for cur != "" && len(chain) < 8 {
		if nodeName, isBridge := getSidecarAttribution(cur); isBridge {
			chain = append(chain, coreTypeXray, "sing-box", nodeName)
			break
		}
		dup := false
		for _, existing := range chain {
			if existing == cur {
				dup = true
				break
			}
		}
		if dup {
			break
		}
		chain = append(chain, cur)
		nextMeta, exists := d.getOutboundMeta(cur)
		if !exists {
			break
		}
		cur = nextMeta.dialerProxy
	}
	return chain
}

func (d *trackingDispatcher) syncEntryMetadata(entry *trackedConnection, ob *session.Outbound, content *session.Content) {
	if entry == nil {
		return
	}
	var domain, protoName, outTag, outType string
	var chain []string
	var targetDest, routeTargetDest xnet.Destination

	if ob != nil {
		outTag = ob.Tag
		targetDest = ob.Target
		routeTargetDest = ob.RouteTarget
		if ob.RouteTarget.IsValid() && ob.RouteTarget.Address.Family().IsDomain() {
			domain = ob.RouteTarget.Address.Domain()
		} else if ob.Target.IsValid() && ob.Target.Address.Family().IsDomain() {
			domain = ob.Target.Address.Domain()
		}
	}
	if content != nil {
		protoName = content.Protocol
	}
	if outTag != "" {
		if meta, ok := d.getOutboundMeta(outTag); ok {
			outType = meta.protocol
		}
		chain = d.buildChain(outTag)
		if isSidecarBridgeTag(outTag) {
			globalSidecar.touchActivity()
		} else {
			for _, hop := range chain {
				if hop == "sing-box" {
					globalSidecar.touchActivity()
					break
				}
			}
		}
	}

	entry.mu.Lock()
	snapChanged := false
	if targetDest.IsValid() {
		entry.routeSnap.target = targetDest
		snapChanged = true
	}
	if routeTargetDest.IsValid() {
		entry.routeSnap.routeTarget = routeTargetDest
		snapChanged = true
	}
	if domain != "" {
		entry.domain = domain
	}
	if protoName != "" {
		entry.protocolName = protoName
		if entry.routeSnap.protocol != protoName {
			entry.routeSnap.protocol = protoName
			snapChanged = true
		}
	}
	if snapChanged {
		entry.routeSnapGen++
		entry.ruleResolved = false
	}
	if outTag != "" {
		entry.outbound = outTag
		entry.outboundType = outType
		entry.chain = chain
	}
	entry.mu.Unlock()
}

func ensureSessionContainers(ctx context.Context) (context.Context, *session.Outbound, *session.Content) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		outbounds = []*session.Outbound{{}}
		ctx = session.ContextWithOutbounds(ctx, outbounds)
	}
	ob := outbounds[len(outbounds)-1]

	content := session.ContentFromContext(ctx)
	if content == nil {
		content = new(session.Content)
		ctx = session.ContextWithContent(ctx, content)
	}
	return ctx, ob, content
}

// Dispatch implements routing.Dispatcher (async link returned to caller).
func (d *trackingDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*buf.Link, error) {
	ctx = d.disableDNSNTPSniff(ctx, dest)
	if !d.shouldTrack(ctx) {
		return d.inner.Dispatch(ctx, dest)
	}

	flowCtx, cancel := context.WithCancel(ctx)
	flowCtx, ob, content := ensureSessionContainers(flowCtx)

	entry := d.newEntry(flowCtx, dest, cancel)
	link, err := d.inner.Dispatch(flowCtx, dest)
	if err != nil {
		cancel()
		return nil, err
	}

	var dnsInsp *dnsFlowInspector
	var onUpPayload, onDownPayload func(buf.MultiBuffer)
	if dest.Port == 53 {
		dnsInsp = newDNSFlowInspector(d.dnsBuf, dest, entry)
		onUpPayload = dnsInsp.observeQuery
		onDownPayload = dnsInsp.observeResponse
	}

	var (
		syncOnce   atomic.Bool
		upClosed   atomic.Bool
		downClosed atomic.Bool
		stopAfter  atomic.Pointer[func() bool]
		closeOnce  sync.Once
	)
	doSync := func() {
		if syncOnce.CompareAndSwap(false, true) {
			d.syncEntryMetadata(entry, ob, content)
		}
	}
	finalizeFlow := func() {
		closeOnce.Do(func() {
			if p := stopAfter.Load(); p != nil {
				(*p)()
			}
			cancel()
			doSync()
			if dnsInsp != nil {
				dnsInsp.finish(nil)
			}
			entry.markClosed()
		})
	}
	onUpClose := func() {
		upClosed.Store(true)
		if downClosed.Load() {
			finalizeFlow()
		}
	}
	onDownEOF := func() {
		downClosed.Store(true)
		finalizeFlow()
	}

	// For Dispatch(), returned inboundLink.Writer is uplink (client->outbound)
	// and inboundLink.Reader is downlink (outbound->client).
	upWriter := &countingWriter{
		inner:     link.Writer,
		entry:     entry,
		table:     d.table,
		isUp:      true,
		onPayload: onUpPayload,
		onClose:   onUpClose,
	}
	downReader := &countingReader{
		inner:      link.Reader,
		entry:      entry,
		table:      d.table,
		isUp:       false,
		onActivity: doSync,
		onPayload:  onDownPayload,
		onEOF:      onDownEOF,
	}

	entry.mu.Lock()
	entry.interruptFn = func() {
		common.Interrupt(link.Reader)
		_ = common.Close(link.Writer)
	}
	entry.mu.Unlock()

	d.table.add(entry)
	stopFn := context.AfterFunc(flowCtx, finalizeFlow)
	stopAfter.Store(&stopFn)
	if downClosed.Load() {
		stopFn()
	}

	return &buf.Link{
		Reader: downReader,
		Writer: upWriter,
	}, nil
}

// DispatchLink implements routing.Dispatcher (synchronous; used by proxy/tun).
func (d *trackingDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *buf.Link) error {
	ctx = d.disableDNSNTPSniff(ctx, dest)
	if !d.shouldTrack(ctx) || link == nil {
		return d.inner.DispatchLink(ctx, dest, link)
	}

	flowCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	flowCtx, ob, content := ensureSessionContainers(flowCtx)

	entry := d.newEntry(flowCtx, dest, cancel)

	var dnsInsp *dnsFlowInspector
	var onUpPayload, onDownPayload func(buf.MultiBuffer)
	if dest.Port == 53 {
		dnsInsp = newDNSFlowInspector(d.dnsBuf, dest, entry)
		onUpPayload = dnsInsp.observeQuery
		onDownPayload = dnsInsp.observeResponse
	}

	var syncOnce sync.Once
	onDownlinkActivity := func() {
		syncOnce.Do(func() {
			d.syncEntryMetadata(entry, ob, content)
		})
	}

	// For DispatchLink(), link.Reader is uplink (TUN->outbound) and
	// link.Writer is downlink (outbound->TUN).
	upReader := &countingReader{
		inner:     link.Reader,
		entry:     entry,
		table:     d.table,
		isUp:      true,
		onPayload: onUpPayload,
	}
	downWriter := &countingWriter{
		inner:      link.Writer,
		entry:      entry,
		table:      d.table,
		isUp:       false,
		onActivity: onDownlinkActivity,
		onPayload:  onDownPayload,
	}

	entry.mu.Lock()
	entry.interruptFn = func() {
		common.Interrupt(link.Reader)
		_ = common.Close(link.Writer)
	}
	entry.mu.Unlock()

	d.table.add(entry)
	wrappedLink := &buf.Link{
		Reader: upReader,
		Writer: downWriter,
	}

	err := d.inner.DispatchLink(flowCtx, dest, wrappedLink)
	// DispatchLink has completed, so DefaultDispatcher will no longer mutate ob/content.
	// Guard with syncOnce so flows that already synced on first downlink avoid duplicate work,
	// while zero-downlink / blocked flows still capture outbound metadata once.
	syncOnce.Do(func() {
		d.syncEntryMetadata(entry, ob, content)
	})
	if dnsInsp != nil {
		dnsInsp.finish(err)
	}
	entry.markClosed()
	return err
}

type countingReader struct {
	inner      buf.Reader
	entry      *trackedConnection
	table      *connectionTable
	isUp       bool
	onActivity func()
	onPayload  func(buf.MultiBuffer)
	onEOF      func()

	fallbackMu sync.Mutex
	fallbackTR *buf.TimeoutWrapperReader
}

func (r *countingReader) record(mb buf.MultiBuffer) {
	if r.onActivity != nil {
		r.onActivity()
	}
	if r.onPayload != nil {
		r.onPayload(mb)
	}
	n := int64(mb.Len())
	if n <= 0 {
		return
	}
	if r.isUp {
		r.entry.uplinkBytes.Add(n)
		r.table.totalUplink.Add(n)
	} else {
		r.entry.downlinkBytes.Add(n)
		r.table.totalDownlink.Add(n)
	}
}

func (r *countingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.inner.ReadMultiBuffer()
	if !mb.IsEmpty() {
		r.record(mb)
	}
	if err != nil && r.onEOF != nil {
		r.onEOF()
	}
	return mb, err
}

func (r *countingReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	var (
		mb  buf.MultiBuffer
		err error
	)
	if tr, ok := r.inner.(buf.TimeoutReader); ok {
		mb, err = tr.ReadMultiBufferTimeout(d)
	} else {
		r.fallbackMu.Lock()
		if r.fallbackTR == nil {
			r.fallbackTR = &buf.TimeoutWrapperReader{Reader: r.inner}
		}
		tr := r.fallbackTR
		r.fallbackMu.Unlock()
		mb, err = tr.ReadMultiBufferTimeout(d)
	}
	if !mb.IsEmpty() {
		r.record(mb)
	}
	if err != nil && err != buf.ErrReadTimeout && r.onEOF != nil {
		r.onEOF()
	}
	return mb, err
}

func (r *countingReader) Interrupt() {
	common.Interrupt(r.inner)
}

type countingWriter struct {
	inner      buf.Writer
	entry      *trackedConnection
	table      *connectionTable
	isUp       bool
	onActivity func()
	onPayload  func(buf.MultiBuffer)
	onClose    func()
}

func (w *countingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.onActivity != nil {
		w.onActivity()
	}
	if w.onPayload != nil && !mb.IsEmpty() {
		w.onPayload(mb)
	}
	n := int64(mb.Len())
	err := w.inner.WriteMultiBuffer(mb)
	if err == nil && n > 0 {
		if w.isUp {
			w.entry.uplinkBytes.Add(n)
			w.table.totalUplink.Add(n)
		} else {
			w.entry.downlinkBytes.Add(n)
			w.table.totalDownlink.Add(n)
		}
	}
	return err
}

func (w *countingWriter) Close() error {
	err := common.Close(w.inner)
	if w.onClose != nil {
		w.onClose()
	}
	return err
}
