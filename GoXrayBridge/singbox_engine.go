package xray

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	sbjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

var (
	physicalIfaceMu   sync.RWMutex
	physicalIfaceName string
)

func setPhysicalInterfaceName(name string) {
	physicalIfaceMu.Lock()
	physicalIfaceName = strings.TrimSpace(name)
	physicalIfaceMu.Unlock()
}

func getPhysicalInterfaceName() string {
	physicalIfaceMu.RLock()
	name := physicalIfaceName
	physicalIfaceMu.RUnlock()
	return name
}

func buildSingBoxContext(opts SetupOptions, platform adapter.PlatformInterface) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	workingPath := strings.TrimSpace(opts.WorkingPath)
	if workingPath == "" {
		workingPath = os.TempDir()
	}
	tempPath := strings.TrimSpace(opts.TempPath)
	if tempPath == "" {
		tempPath = os.TempDir()
	}
	ctx = filemanager.WithDefault(ctx, workingPath, tempPath, os.Getuid(), os.Getgid())
	ctx = include.Context(ctx)
	if platform != nil {
		ctx = service.ContextWith[adapter.PlatformInterface](ctx, platform)
	}
	return ctx, cancel
}

func parseSingBoxOptions(ctx context.Context, configJSON string) (option.Options, error) {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return option.Options{}, fmt.Errorf("config JSON is empty")
	}
	var options option.Options
	if err := sbjson.UnmarshalContext(ctx, []byte(trimmed), &options); err != nil {
		return option.Options{}, fmt.Errorf("decode sing-box config: %w", err)
	}
	return options, nil
}

func validateSingBoxConfig(configJSON string) error {
	opts := globalEngine.getOptions()
	stub := &singBoxPlatformInterface{tunFD: -1, isSidecar: true}
	ctx, cancel := buildSingBoxContext(opts, stub)
	defer cancel()

	options, err := parseSingBoxOptions(ctx, configJSON)
	if err != nil {
		return err
	}
	// Avoid creating/modifying cache.db or emitting log files during dry validation.
	options.Log = &option.LogOptions{Disabled: true}
	if options.Experimental != nil && options.Experimental.CacheFile != nil {
		cf := *options.Experimental.CacheFile
		cf.Enabled = false
		exp := *options.Experimental
		exp.CacheFile = &cf
		options.Experimental = &exp
	}

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: options,
	})
	if err != nil {
		return fmt.Errorf("build sing-box instance: %w", err)
	}
	_ = instance.Close()
	return nil
}

var (
	_ adapter.PlatformInterface   = (*singBoxPlatformInterface)(nil)
	_ tun.DefaultInterfaceMonitor = (*singBoxInterfaceMonitor)(nil)
	_ sblog.PlatformWriter        = (*singBoxLogWriter)(nil)
	_ adapter.ConnectionTracker   = (*singBoxConnTracker)(nil)
	_ tun.FlowTracker             = (*singBoxFlowTracker)(nil)
)

type singBoxPlatformInterface struct {
	tunFD     int32
	isSidecar bool

	mu         sync.Mutex
	myTunName  string
	myTunAddrs []netip.Addr
}

func (p *singBoxPlatformInterface) Initialize(_ adapter.NetworkManager) error {
	return nil
}

func (p *singBoxPlatformInterface) UsePlatformAutoDetectInterfaceControl() bool {
	return true
}

func (p *singBoxPlatformInterface) AutoDetectInterfaceControl(fd int) error {
	idx, _, err := detectPhysicalInterfaceIndex(getPhysicalInterfaceName())
	if err != nil {
		// On non-Darwin hosts bindSocketToInterface is a no-op; avoid breaking
		// loopback unit tests when no physical interface is detected.
		if runtime.GOOS != "darwin" {
			return nil
		}
		return err
	}
	return bindSocketToInterface(fd, idx)
}

func (p *singBoxPlatformInterface) UsePlatformInterface() bool {
	return !p.isSidecar && p.tunFD >= 0
}

func (p *singBoxPlatformInterface) OpenInterface(options *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	if p.tunFD < 0 {
		return nil, fmt.Errorf("sing-box OpenInterface called without valid tunFD")
	}
	dupFD, err := dupTUNFD(int(p.tunFD))
	if err != nil {
		return nil, err
	}
	name, err := queryTunnelInterfaceName(dupFD)
	if err != nil {
		_ = closeFD(dupFD)
		return nil, err
	}
	options.Name = name
	if options.InterfaceMonitor != nil {
		options.InterfaceMonitor.RegisterMyInterface(name)
	}
	options.FileDescriptor = dupFD

	addrs := make([]netip.Addr, 0, len(options.Inet4Address)+len(options.Inet6Address))
	for _, prefix := range options.Inet4Address {
		addrs = append(addrs, prefix.Addr())
	}
	for _, prefix := range options.Inet6Address {
		addrs = append(addrs, prefix.Addr())
	}
	p.mu.Lock()
	p.myTunName = name
	p.myTunAddrs = addrs
	p.mu.Unlock()

	tunIf, err := tun.New(*options)
	if err != nil {
		_ = closeFD(dupFD)
		return nil, fmt.Errorf("tun.New(%s): %w", name, err)
	}
	return tunIf, nil
}

func closeFD(fd int) error {
	if fd < 0 {
		return nil
	}
	f := os.NewFile(uintptr(fd), "")
	if f == nil {
		return nil
	}
	return f.Close()
}

func (p *singBoxPlatformInterface) ProcessPlatformOptions(_ option.TunPlatformOptions) error {
	return nil
}

func (p *singBoxPlatformInterface) UsePlatformDefaultInterfaceMonitor() bool {
	return true
}

func (p *singBoxPlatformInterface) CreateDefaultInterfaceMonitor(_ logger.Logger) tun.DefaultInterfaceMonitor {
	return &singBoxInterfaceMonitor{}
}

func (p *singBoxPlatformInterface) UsePlatformNetworkInterfaces() bool {
	return false
}

func (p *singBoxPlatformInterface) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	return nil, os.ErrInvalid
}

func (p *singBoxPlatformInterface) UnderNetworkExtension() bool {
	return !p.isSidecar && p.tunFD >= 0
}

func (p *singBoxPlatformInterface) UnderAppStore() bool {
	return false
}

func (p *singBoxPlatformInterface) NetworkExtensionIncludeAllNetworks() bool {
	return false
}

func (p *singBoxPlatformInterface) ClearDNSCache() {}

func (p *singBoxPlatformInterface) RequestPermissionForWIFIState() error {
	return nil
}

func (p *singBoxPlatformInterface) ReadWIFIState(_ context.Context) adapter.WIFIState {
	return adapter.WIFIState{}
}

func (p *singBoxPlatformInterface) UsePlatformConnectionOwnerFinder() bool {
	return false
}

func (p *singBoxPlatformInterface) FindConnectionOwner(_ *adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, os.ErrInvalid
}

func (p *singBoxPlatformInterface) UsePlatformWIFIMonitor() bool {
	return false
}

func (p *singBoxPlatformInterface) UsePlatformNotification() bool {
	return false
}

func (p *singBoxPlatformInterface) SendNotification(_ *adapter.Notification) error {
	return nil
}

func (p *singBoxPlatformInterface) CancelNotification(_ string, _ int32) error {
	return nil
}

func (p *singBoxPlatformInterface) MyInterfaceAddress() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.myTunAddrs) == 0 {
		return nil
	}
	out := make([]netip.Addr, len(p.myTunAddrs))
	copy(out, p.myTunAddrs)
	return out
}

func (p *singBoxPlatformInterface) UsePlatformNeighborResolver() bool {
	return false
}

func (p *singBoxPlatformInterface) StartNeighborMonitor(_ adapter.NeighborUpdateListener) error {
	return os.ErrInvalid
}

func (p *singBoxPlatformInterface) CloseNeighborMonitor(_ adapter.NeighborUpdateListener) error {
	return nil
}

func (p *singBoxPlatformInterface) UsePlatformShell() bool {
	return false
}

func (p *singBoxPlatformInterface) CheckPlatformShell() error {
	return nil
}

func (p *singBoxPlatformInterface) OpenShellSession(_ *adapter.PlatformUser, _ string, _ []string, _ string, _ int32, _ int32) (adapter.ShellSession, error) {
	return nil, os.ErrInvalid
}

func (p *singBoxPlatformInterface) LookupUser(_ string) (*adapter.PlatformUser, error) {
	return nil, os.ErrInvalid
}

func (p *singBoxPlatformInterface) LookupSFTPServer() (string, error) {
	return "", os.ErrInvalid
}

func (p *singBoxPlatformInterface) ReadSystemSSHHostKey() ([]byte, error) {
	return nil, os.ErrInvalid
}

func (p *singBoxPlatformInterface) TailscaleHostname() string {
	return ""
}

func (p *singBoxPlatformInterface) UsePlatformBridge() bool {
	return false
}

func (p *singBoxPlatformInterface) CreateBridge(_ adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, os.ErrInvalid
}

type singBoxInterfaceMonitor struct {
	mu           sync.Mutex
	myInterfaces []string
}

func (m *singBoxInterfaceMonitor) Start() error {
	return nil
}

func (m *singBoxInterfaceMonitor) Close() error {
	return nil
}

func (m *singBoxInterfaceMonitor) DefaultInterface() *control.Interface {
	idx, name, err := detectPhysicalInterfaceIndex(getPhysicalInterfaceName())
	if err != nil || idx <= 0 || name == "" {
		return nil
	}
	return &control.Interface{
		Index: idx,
		Name:  name,
	}
}

func (m *singBoxInterfaceMonitor) OverrideAndroidVPN() bool {
	return false
}

func (m *singBoxInterfaceMonitor) AndroidVPNEnabled() bool {
	return false
}

func (m *singBoxInterfaceMonitor) RegisterCallback(_ tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return nil
}

func (m *singBoxInterfaceMonitor) UnregisterCallback(_ *list.Element[tun.DefaultInterfaceUpdateCallback]) {
}

func (m *singBoxInterfaceMonitor) RegisterMyInterface(interfaceName string) {
	name := strings.TrimSpace(interfaceName)
	if name == "" {
		return
	}
	m.mu.Lock()
	for _, existing := range m.myInterfaces {
		if existing == name {
			m.mu.Unlock()
			return
		}
	}
	m.myInterfaces = append(m.myInterfaces, name)
	m.mu.Unlock()
}

func (m *singBoxInterfaceMonitor) MyInterfaces() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.myInterfaces) == 0 {
		return nil
	}
	out := make([]string, len(m.myInterfaces))
	copy(out, m.myInterfaces)
	return out
}

type singBoxLogWriter struct {
	buf *logRingBuffer
}

func (w *singBoxLogWriter) WriteMessage(level sblog.Level, message string) {
	if w == nil || w.buf == nil {
		return
	}
	var mapped int32
	switch level {
	case sblog.LevelPanic, sblog.LevelFatal, sblog.LevelError:
		mapped = logLevelError
	case sblog.LevelWarn:
		mapped = logLevelWarning
	case sblog.LevelInfo:
		mapped = logLevelInfo
	default:
		mapped = logLevelDebug
	}
	w.buf.Append(mapped, "(sing-box) "+message)
}

type singBoxConnTracker struct {
	table *connectionTable
}

func newSingBoxConnTracker(table *connectionTable) *singBoxConnTracker {
	return &singBoxConnTracker{table: table}
}

func (t *singBoxConnTracker) newEntry(metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) *trackedConnection {
	id := fmt.Sprintf("sb-%d", t.table.nextID.Add(1))
	network := strings.ToLower(strings.TrimSpace(metadata.Network))
	if network == "" {
		network = "tcp"
	}
	domain := strings.TrimSpace(metadata.Domain)
	if domain == "" && metadata.Destination.IsFqdn() {
		domain = metadata.Destination.Fqdn
	}
	rule := strings.TrimSpace(metadata.RouteRule)
	if rule == "" && matchedRule != nil {
		rule = matchedRule.String()
	}
	outTag := strings.TrimSpace(metadata.RouteOutbound)
	outType := ""
	chain := make([]string, 0, len(metadata.OutboundChain))
	for i := len(metadata.OutboundChain) - 1; i >= 0; i-- {
		ob := metadata.OutboundChain[i]
		if ob == nil {
			continue
		}
		if tag := ob.Tag(); tag != "" {
			chain = append(chain, tag)
		}
	}
	if len(metadata.OutboundChain) > 0 {
		if leaf := metadata.OutboundChain[len(metadata.OutboundChain)-1]; leaf != nil {
			if leaf.Tag() != "" {
				outTag = leaf.Tag()
			}
			outType = leaf.Type()
		}
	} else if matchOutbound != nil {
		if outTag == "" {
			outTag = matchOutbound.Tag()
		}
		outType = matchOutbound.Type()
		if outTag != "" {
			chain = append(chain, outTag)
		}
	}
	source := ""
	if metadata.Source.IsValid() {
		source = metadata.Source.String()
	}
	dest := ""
	if metadata.Destination.IsValid() {
		dest = metadata.Destination.String()
	}
	return &trackedConnection{
		id:           id,
		inbound:      metadata.Inbound,
		network:      network,
		source:       source,
		destination:  dest,
		domain:       domain,
		protocolName: metadata.Protocol,
		rule:         rule,
		ruleResolved: true,
		outbound:     outTag,
		outboundType: outType,
		chain:        chain,
		createdAtMs:  time.Now().UnixMilli(),
	}
}

func (t *singBoxConnTracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	entry := t.newEntry(metadata, matchedRule, matchOutbound)
	// On RoutedConnection, conn is the client-facing inbound stream: Read=upload, Write=download.
	counted := bufio.NewInt64CounterConn(
		conn,
		[]*atomic.Int64{&entry.uplinkBytes, &t.table.totalUplink},
		[]*atomic.Int64{&entry.downlinkBytes, &t.table.totalDownlink},
	)
	wrapped := &singBoxTrackedConn{
		ExtendedConn: counted,
		entry:        entry,
	}
	entry.mu.Lock()
	entry.interruptFn = func() {
		_ = wrapped.Close()
	}
	entry.mu.Unlock()
	t.table.add(entry)
	return wrapped
}

func (t *singBoxConnTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	entry := t.newEntry(metadata, matchedRule, matchOutbound)
	counted := bufio.NewInt64CounterPacketConn(
		conn,
		[]*atomic.Int64{&entry.uplinkBytes, &t.table.totalUplink},
		nil,
		[]*atomic.Int64{&entry.downlinkBytes, &t.table.totalDownlink},
		nil,
	)
	wrapped := &singBoxTrackedPacketConn{
		PacketConn: counted,
		entry:      entry,
	}
	entry.mu.Lock()
	entry.interruptFn = func() {
		_ = wrapped.Close()
	}
	entry.mu.Unlock()
	t.table.add(entry)
	return wrapped
}

func (t *singBoxConnTracker) RoutedFlow(_ context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	entry := t.newEntry(metadata, matchedRule, matchOutbound)
	return &singBoxFlowTracker{
		table: t.table,
		entry: entry,
	}
}

type singBoxTrackedConn struct {
	N.ExtendedConn
	entry     *trackedConnection
	closeOnce sync.Once
}

func (c *singBoxTrackedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.entry.markClosed()
		err = c.ExtendedConn.Close()
	})
	return err
}

func (c *singBoxTrackedConn) Upstream() any {
	return c.ExtendedConn
}

func (c *singBoxTrackedConn) ReaderReplaceable() bool {
	return true
}

func (c *singBoxTrackedConn) WriterReplaceable() bool {
	return true
}

type singBoxTrackedPacketConn struct {
	N.PacketConn
	entry     *trackedConnection
	closeOnce sync.Once
}

func (c *singBoxTrackedPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.entry.markClosed()
		err = c.PacketConn.Close()
	})
	return err
}

func (c *singBoxTrackedPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *singBoxTrackedPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *singBoxTrackedPacketConn) WriterReplaceable() bool {
	return true
}

type singBoxFlowTracker struct {
	table     *connectionTable
	entry     *trackedConnection
	handle    atomic.Pointer[tun.FlowHandle]
	closeOnce sync.Once
}

func (f *singBoxFlowTracker) AttachFlow(handle tun.FlowHandle) {
	if handle != nil {
		h := handle
		f.handle.Store(&h)
		f.entry.mu.Lock()
		f.entry.interruptFn = func() {
			h.CloseFlow()
		}
		f.entry.mu.Unlock()
	}
	f.table.add(f.entry)
}

func (f *singBoxFlowTracker) CountForward(n int) {
	if n > 0 {
		v := int64(n)
		f.entry.uplinkBytes.Add(v)
		f.table.totalUplink.Add(v)
	}
}

func (f *singBoxFlowTracker) CountReverse(n int) {
	if n > 0 {
		v := int64(n)
		f.entry.downlinkBytes.Add(v)
		f.table.totalDownlink.Add(v)
	}
}

func (f *singBoxFlowTracker) FlowEstablished() {}

func (f *singBoxFlowTracker) CloseFlow(_ tun.FlowCloseReason) {
	f.closeOnce.Do(func() {
		f.entry.markClosed()
	})
}

func (f *singBoxFlowTracker) Close() error {
	if hp := f.handle.Load(); hp != nil && *hp != nil {
		(*hp).CloseFlow()
	} else {
		f.closeOnce.Do(func() {
			f.entry.markClosed()
		})
	}
	return nil
}

type singBoxEngine struct {
	mu              sync.Mutex
	instance        *box.Box
	cancel          context.CancelFunc
	connTable       *connectionTable
	scavengerCancel context.CancelFunc
	lastConfigJSON  string
	lastTunFD       int32
	activeMode      string
	selectedTag     string
	selectorTag     string
	proxyTags       []string

	lastSampleAt  time.Time
	lastUpTotal   int64
	lastDownTotal int64
	lastUpBps     int64
	lastDownBps   int64
}

var globalSingBox = &singBoxEngine{
	activeMode: "rule",
	lastTunFD:  -1,
}

func parseSingBoxMetadata(options option.Options) (activeMode, selectedTag, selectorTag string, proxyTags []string) {
	activeMode = "rule"
	for _, ob := range options.Outbounds {
		if ob.Tag == "" {
			continue
		}
		if ob.Type == C.TypeSelector && selectorTag == "" {
			selectorTag = ob.Tag
			if selOpts, ok := ob.Options.(*option.SelectorOutboundOptions); ok && selOpts != nil {
				selectedTag = selOpts.Default
			}
		}
		if ob.Type != C.TypeDirect && ob.Type != C.TypeBlock {
			proxyTags = append(proxyTags, ob.Tag)
		}
	}
	for _, ep := range options.Endpoints {
		if ep.Tag != "" {
			proxyTags = append(proxyTags, ep.Tag)
		}
	}
	if options.Route != nil && strings.EqualFold(strings.TrimSpace(options.Route.Final), "direct") {
		activeMode = "direct"
	}
	if selectedTag == "" {
		if options.Route != nil && strings.TrimSpace(options.Route.Final) != "" && options.Route.Final != "direct" {
			selectedTag = options.Route.Final
		} else if len(proxyTags) > 0 {
			selectedTag = proxyTags[0]
		}
	}
	return activeMode, selectedTag, selectorTag, proxyTags
}

func (e *singBoxEngine) start(configJSON string, tunFD int32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked(configJSON, tunFD, false)
}

func (e *singBoxEngine) reload(configJSON string, tunFD int32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked(configJSON, tunFD, true)
}

func (e *singBoxEngine) startLocked(configJSON string, tunFD int32, allowRollback bool) error {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return globalEngine.recordError("sing-box start", fmt.Errorf("config JSON is empty"))
	}

	// Validate before stopping the running instance.
	if err := validateSingBoxConfig(trimmed); err != nil {
		return globalEngine.recordError("sing-box start", err)
	}

	prevConfig := ""
	prevTunFD := e.lastTunFD
	if allowRollback && e.instance != nil {
		prevConfig = e.lastConfigJSON
	}

	_ = e.stopLocked()

	if err := e.bootLocked(trimmed, tunFD); err != nil {
		if prevConfig != "" {
			rollbackFD := prevTunFD
			if tunFD >= 0 && prevTunFD >= 0 && tunFD != prevTunFD {
				rollbackFD = tunFD
			}
			globalLogBuffer.Append(logLevelWarning, fmt.Sprintf("(XenZVPN) sing-box reload failed (%v); rolling back", err))
			if rbErr := e.bootLocked(prevConfig, rollbackFD); rbErr != nil {
				return globalEngine.recordError("sing-box start", fmt.Errorf("%s (rollback failed: %v)", err.Error(), rbErr))
			}
		}
		return globalEngine.recordError("sing-box start", err)
	}
	globalEngine.clearLastError()
	return nil
}

func (e *singBoxEngine) bootLocked(trimmed string, tunFD int32) error {
	opts := globalEngine.getOptions()
	platform := &singBoxPlatformInterface{
		tunFD:     tunFD,
		isSidecar: false,
	}
	ctx, cancel := buildSingBoxContext(opts, platform)

	sbOpts, err := parseSingBoxOptions(ctx, trimmed)
	if err != nil {
		cancel()
		return err
	}

	// Ensure outbound sockets go through AutoDetectInterfaceControl on primary TUN mode
	// unless the config explicitly pinned a default interface.
	if tunFD >= 0 {
		if sbOpts.Route == nil {
			sbOpts.Route = &option.RouteOptions{}
		}
		if sbOpts.Route.DefaultInterface == "" {
			sbOpts.Route.AutoDetectInterface = true
		}
	}

	instance, err := box.New(box.Options{
		Context:           ctx,
		Options:           sbOpts,
		PlatformLogWriter: &singBoxLogWriter{buf: globalLogBuffer},
	})
	if err != nil {
		cancel()
		return fmt.Errorf("box.New: %w", err)
	}

	// Attach connection tracker ONLY on the primary sing-box instance (never on sidecar).
	table := newConnectionTable()
	instance.Router().AppendTracker(newSingBoxConnTracker(table))

	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		return fmt.Errorf("box.Start: %w", err)
	}

	activeMode, selectedTag, selectorTag, proxyTags := parseSingBoxMetadata(sbOpts)

	e.instance = instance
	e.cancel = cancel
	e.connTable = table
	e.lastConfigJSON = trimmed
	e.lastTunFD = tunFD
	e.activeMode = activeMode
	e.selectedTag = selectedTag
	e.selectorTag = selectorTag
	e.proxyTags = proxyTags
	e.lastSampleAt = time.Now()
	e.lastUpTotal = 0
	e.lastDownTotal = 0
	e.lastUpBps = 0
	e.lastDownBps = 0

	if opts.MemoryLimitMB > 0 {
		e.scavengerCancel = startMemoryScavenger(ctx, opts.MemoryLimitMB)
	}
	freeOSMemory()
	return nil
}

func (e *singBoxEngine) stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.stopLocked()
	e.lastConfigJSON = ""
	e.lastTunFD = -1
	freeOSMemory()
	return err
}

func (e *singBoxEngine) stopLocked() error {
	if e.scavengerCancel != nil {
		e.scavengerCancel()
		e.scavengerCancel = nil
	}
	if e.connTable != nil {
		e.connTable.closeAll()
		e.connTable = nil
	}
	var err error
	if e.instance != nil {
		err = e.instance.Close()
		e.instance = nil
	}
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	e.lastUpBps = 0
	e.lastDownBps = 0
	return err
}

func (e *singBoxEngine) isRunning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.instance != nil
}

func (e *singBoxEngine) resetNetwork() {
	e.mu.Lock()
	inst := e.instance
	table := e.connTable
	e.mu.Unlock()

	if table != nil {
		table.closeAll()
	}
	if inst != nil {
		resetSingBoxInstanceNetwork(inst)
	}
}

func resetSingBoxInstanceNetwork(inst *box.Box) {
	if inst == nil {
		return
	}
	if r := inst.Router(); r != nil {
		r.ResetNetwork()
	}
	if nm := inst.Network(); nm != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		nm.ResetNetwork(ctx)
		cancel()
	}
	inst.CloseIdleConnections()
}

func (e *singBoxEngine) status() statusSnapshot {
	e.mu.Lock()
	inst := e.instance
	table := e.connTable
	activeMode := e.activeMode
	selectedTag := e.selectedTag
	selectorTag := e.selectorTag
	e.mu.Unlock()

	running := inst != nil
	var upTotal, downTotal int64
	var activeConns int
	if table != nil {
		upTotal, downTotal = table.totals()
		activeConns = table.activeCount()
	}

	now := time.Now()
	e.mu.Lock()
	if running && e.instance == inst {
		if !e.lastSampleAt.IsZero() {
			dt := now.Sub(e.lastSampleAt).Seconds()
			if dt >= 0.1 {
				dUp := max(int64(0), upTotal-e.lastUpTotal)
				dDown := max(int64(0), downTotal-e.lastDownTotal)
				e.lastUpBps = int64(float64(dUp) / dt)
				e.lastDownBps = int64(float64(dDown) / dt)
				e.lastUpTotal = upTotal
				e.lastDownTotal = downTotal
				e.lastSampleAt = now
			}
		} else {
			e.lastSampleAt = now
			e.lastUpTotal = upTotal
			e.lastDownTotal = downTotal
		}
	} else if !running {
		e.lastUpBps = 0
		e.lastDownBps = 0
	}
	upBps := e.lastUpBps
	downBps := e.lastDownBps
	e.mu.Unlock()

	autoSelectedTag := ""
	if running && inst != nil {
		if om := inst.Outbound(); om != nil {
			if out, ok := om.Outbound("auto"); ok {
				if grp, ok := out.(adapter.OutboundGroup); ok {
					if selected := grp.Selected(N.NetworkTCP); selected != nil {
						autoSelectedTag = selected.Tag()
					}
				}
			}
			if selectorTag != "" {
				if out, ok := om.Outbound(selectorTag); ok {
					if grp, ok := out.(adapter.OutboundGroup); ok {
						if selected := grp.Selected(N.NetworkTCP); selected != nil {
							if nowTag := selected.Tag(); nowTag != "" {
								selectedTag = nowTag
							}
						}
					}
				}
			}
		}
	}

	sidecarActive, sidecarPort := globalSidecar.snapshotActivePort()
	return statusSnapshot{
		Running:         running,
		Version:         C.Version,
		GoVersion:       runtime.Version(),
		MemoryBytes:     currentMemoryBytes(),
		Goroutines:      int32(runtime.NumGoroutine()),
		UplinkBps:       upBps,
		DownlinkBps:     downBps,
		UplinkTotal:     upTotal,
		DownlinkTotal:   downTotal,
		ConnectionsIn:   int32(activeConns),
		ConnectionsOut:  int32(activeConns),
		ActiveMode:      activeMode,
		SelectedTag:     selectedTag,
		AutoSelectedTag: autoSelectedTag,
		GroupDelays:     map[string]int{},
		ActiveCore:      ActiveCore(),
		SingBoxVersion:  C.Version,
		SidecarActive:   sidecarActive,
		SidecarPort:     sidecarPort,
	}
}

func (e *singBoxEngine) connections() ([]connectionDTO, int) {
	e.mu.Lock()
	table := e.connTable
	e.mu.Unlock()
	if table == nil {
		return []connectionDTO{}, 0
	}
	return table.snapshot()
}

func (e *singBoxEngine) closeConnection(id string) bool {
	e.mu.Lock()
	table := e.connTable
	e.mu.Unlock()
	if table == nil {
		return false
	}
	return table.closeByID(id)
}

func (e *singBoxEngine) closeAllConnections() (int, int) {
	e.mu.Lock()
	table := e.connTable
	e.mu.Unlock()
	if table == nil {
		return 0, 0
	}
	return table.closeAll()
}

func (e *singBoxEngine) selectOutbound(tag string) (string, error) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return "", fmt.Errorf("tag is required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.instance == nil || e.instance.Outbound() == nil {
		return "", fmt.Errorf("sing-box instance is not running")
	}
	if e.selectorTag != "" {
		if ob, ok := e.instance.Outbound().Outbound(e.selectorTag); ok {
			if sel, ok := ob.(*group.Selector); ok {
				if sel.SelectOutbound(tag) {
					e.selectedTag = tag
					return tag, nil
				}
				return "", fmt.Errorf("outbound tag %q not found in selector %q", tag, e.selectorTag)
			}
		}
	}
	return "", fmt.Errorf("sing-box selector outbound not available")
}

func runEphemeralSingBoxNodeTestJSON(configJSON, testURL string, timeoutMs int32) ([]byte, error) {
	res := runEphemeralSingBoxNodeTest(configJSON, testURL, timeoutMs)
	return json.Marshal(res)
}

func selectSingBoxTestOutboundTag(opts option.Options) string {
	candidates := make([]string, 0, len(opts.Outbounds)+len(opts.Endpoints))
	for _, ob := range opts.Outbounds {
		if ob.Tag == "" || ob.Type == C.TypeDirect || ob.Type == C.TypeBlock {
			continue
		}
		if ob.Tag == "test-proxy" || ob.Tag == "proxy" {
			return ob.Tag
		}
		candidates = append(candidates, ob.Tag)
	}
	for _, ep := range opts.Endpoints {
		if ep.Tag == "" {
			continue
		}
		if ep.Tag == "test-proxy" || ep.Tag == "proxy" {
			return ep.Tag
		}
		candidates = append(candidates, ep.Tag)
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

func runEphemeralSingBoxNodeTest(configJSON, testURL string, timeoutMs int32) nodeTestResult {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return nodeTestResult{LatencyMs: -1, Error: "config JSON is empty"}
	}

	stub := &singBoxPlatformInterface{tunFD: -1, isSidecar: true}
	ctx, cancelCtx := buildSingBoxContext(globalEngine.getOptions(), stub)
	defer cancelCtx()

	sbOpts, err := parseSingBoxOptions(ctx, trimmed)
	if err != nil {
		return nodeTestResult{LatencyMs: -1, Error: err.Error()}
	}

	// Zero-TUN, zero-inbound, zero-tracker, quiet logging for ephemeral tests.
	sbOpts.Inbounds = nil
	sbOpts.Log = &option.LogOptions{Disabled: true}
	if sbOpts.Experimental != nil && sbOpts.Experimental.CacheFile != nil {
		cf := *sbOpts.Experimental.CacheFile
		cf.Enabled = false
		exp := *sbOpts.Experimental
		exp.CacheFile = &cf
		sbOpts.Experimental = &exp
	}

	outboundTag := selectSingBoxTestOutboundTag(sbOpts)

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: sbOpts,
	})
	if err != nil {
		return nodeTestResult{LatencyMs: -1, Error: fmt.Sprintf("init sing-box instance: %v", err)}
	}
	defer func() {
		_ = instance.Close()
	}()

	if err := instance.Start(); err != nil {
		return nodeTestResult{LatencyMs: -1, Error: fmt.Sprintf("start sing-box instance: %v", err)}
	}

	var dialOutbound adapter.Outbound
	if outboundTag != "" {
		dialOutbound, _ = instance.Outbound().Outbound(outboundTag)
	}
	if dialOutbound == nil {
		dialOutbound = instance.Outbound().Default()
	}
	if dialOutbound == nil {
		return nodeTestResult{LatencyMs: -1, Error: "config has no testable sing-box outbound"}
	}

	parsed := parseProbeTargetURL(testURL)
	timeout := clampProbeTimeout(int(timeoutMs), 5500)
	parseTrace := strings.Contains(strings.ToLower(parsed.String()), "cdn-cgi/trace")

	reqCtx, cancelReq := context.WithTimeout(ctx, timeout)
	defer cancelReq()

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			return dialOutbound.DialContext(dialCtx, network, M.ParseSocksaddr(addr))
		},
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nodeTestResult{LatencyMs: -1, Error: fmt.Sprintf("build request: %v", err)}
	}
	req.Header.Set("User-Agent", "XenZVPN/2.2.0")
	req.Header.Set("Connection", "close")

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nodeTestResult{LatencyMs: -1, Error: err.Error()}
	}
	var bodyBytes []byte
	if parseTrace {
		bodyBytes, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	}
	_ = resp.Body.Close()

	if resp.StatusCode < 100 || resp.StatusCode >= 400 {
		return nodeTestResult{
			LatencyMs:  -1,
			StatusCode: resp.StatusCode,
			Error:      fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}

	elapsed := int(time.Since(start).Milliseconds())
	if elapsed < 1 {
		elapsed = 1
	}
	warpStatus := ""
	if parseTrace {
		warpStatus = parseWarpTraceStatus(string(bodyBytes))
	}
	return nodeTestResult{
		LatencyMs:  elapsed,
		StatusCode: resp.StatusCode,
		WarpStatus: warpStatus,
	}
}
