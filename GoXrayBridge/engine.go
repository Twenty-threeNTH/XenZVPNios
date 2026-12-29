package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
)

type parsedConfigMeta struct {
	outboundMeta     map[string]outboundMeta
	proxyTags        []string
	proxyTagSet      map[string]bool
	balancerTag      string
	initialMode      string
	initialSelected  string
	baseRouterConfig *conf.RouterConfig
}

type statusSnapshot struct {
	Running         bool           `json:"running"`
	Version         string         `json:"version"`
	GoVersion       string         `json:"goVersion"`
	MemoryBytes     int64          `json:"memoryBytes"`
	Goroutines      int32          `json:"goroutines"`
	UplinkBps       int64          `json:"uplinkBps"`
	DownlinkBps     int64          `json:"downlinkBps"`
	UplinkTotal     int64          `json:"uplinkTotal"`
	DownlinkTotal   int64          `json:"downlinkTotal"`
	ConnectionsIn   int32          `json:"connectionsIn"`
	ConnectionsOut  int32          `json:"connectionsOut"`
	ActiveMode      string         `json:"activeMode"`
	SelectedTag     string         `json:"selectedTag"`
	AutoSelectedTag string         `json:"autoSelectedTag"`
	GroupDelays     map[string]int `json:"groupDelays"`
}

type xrayEngine struct {
	mu              sync.Mutex
	opts            SetupOptions
	instance        *core.Instance
	activeInst      atomic.Pointer[core.Instance]
	connTable       *connectionTable
	meta            parsedConfigMeta
	activeMode      string
	selectedTag     string
	scavengerCancel context.CancelFunc

	lastSampleAt   time.Time
	lastUpTotal    int64
	lastDownTotal  int64
	lastUpBps      int64
	lastDownBps    int64
	measuredDelays map[string]int
}

var globalEngine = &xrayEngine{
	activeMode:     "rule",
	measuredDelays: make(map[string]int),
}

func (e *xrayEngine) setOptions(opts SetupOptions) {
	e.mu.Lock()
	e.opts = opts
	e.mu.Unlock()
}

func (e *xrayEngine) getOptions() SetupOptions {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.opts
}

func validateXrayConfig(configJSON string) error {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return fmt.Errorf("config JSON is empty")
	}
	pbConfig, err := serial.LoadJSONConfig(strings.NewReader(trimmed))
	if err != nil {
		return err
	}
	if pbConfig == nil {
		return fmt.Errorf("config built nil protobuf")
	}
	return nil
}

func parseConfigMetadata(configJSON string) (parsedConfigMeta, error) {
	meta := parsedConfigMeta{
		outboundMeta: make(map[string]outboundMeta),
		proxyTagSet:  make(map[string]bool),
		initialMode:  "rule",
	}

	var raw struct {
		Outbounds []struct {
			Tag            string `json:"tag"`
			Protocol       string `json:"protocol"`
			StreamSettings *struct {
				Sockopt *struct {
					DialerProxy string `json:"dialerProxy"`
				} `json:"sockopt"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
		Routing *conf.RouterConfig `json:"routing"`
	}
	if err := json.Unmarshal([]byte(configJSON), &raw); err != nil {
		return meta, err
	}

	for _, ob := range raw.Outbounds {
		if ob.Tag == "" {
			continue
		}
		dp := ""
		if ob.StreamSettings != nil && ob.StreamSettings.Sockopt != nil {
			dp = ob.StreamSettings.Sockopt.DialerProxy
		}
		meta.outboundMeta[ob.Tag] = outboundMeta{
			protocol:    strings.ToLower(ob.Protocol),
			dialerProxy: dp,
		}
		if !isReservedOutboundTag(ob.Tag, ob.Protocol) {
			meta.proxyTags = append(meta.proxyTags, ob.Tag)
			meta.proxyTagSet[ob.Tag] = true
		}
	}

	if raw.Routing != nil {
		meta.baseRouterConfig = raw.Routing
		if len(raw.Routing.Balancers) > 0 && raw.Routing.Balancers[0] != nil {
			meta.balancerTag = raw.Routing.Balancers[0].Tag
		}
		for _, ruleBytes := range raw.Routing.RuleList {
			var r map[string]any
			if err := json.Unmarshal(ruleBytes, &r); err != nil {
				continue
			}
			rt, _ := r["ruleTag"].(string)
			ot, _ := r["outboundTag"].(string)
			switch rt {
			case "direct-all":
				meta.initialMode = "direct"
			case "global-proxy":
				meta.initialMode = "global"
				if meta.proxyTagSet[ot] {
					meta.initialSelected = ot
				}
			case "default-proxy":
				if meta.proxyTagSet[ot] {
					meta.initialSelected = ot
				}
			}
		}
	}

	if meta.initialSelected == "" {
		if meta.balancerTag != "" {
			meta.initialSelected = meta.balancerTag
		} else if len(meta.proxyTags) > 0 {
			meta.initialSelected = meta.proxyTags[0]
		}
	}

	return meta, nil
}

func isReservedOutboundTag(tag, protocol string) bool {
	switch strings.ToLower(tag) {
	case "direct", "block", "dns-out", "dns":
		return true
	}
	switch strings.ToLower(protocol) {
	case "freedom", "blackhole", "dns":
		return true
	}
	return false
}

func (e *xrayEngine) start(configJSON string, tunFD int32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked(configJSON, tunFD)
}

func (e *xrayEngine) reload(configJSON string, tunFD int32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked(configJSON, tunFD)
}

func (e *xrayEngine) startLocked(configJSON string, tunFD int32) error {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return fmt.Errorf("xray start: config JSON is empty")
	}

	// Build and validate config BEFORE tearing down an active instance so bad
	// configs leave the running tunnel intact on Reload().
	pbConfig, err := serial.LoadJSONConfig(strings.NewReader(trimmed))
	if err != nil {
		return fmt.Errorf("xray start: load config: %w", err)
	}
	meta, err := parseConfigMetadata(trimmed)
	if err != nil {
		return fmt.Errorf("xray start: parse metadata: %w", err)
	}

	// Shut down any existing instance cleanly before starting the new one.
	e.stopInstanceLocked()

	if tunFD >= 0 {
		_ = os.Setenv("XRAY_TUN_FD", strconv.Itoa(int(tunFD)))
	} else {
		_ = os.Unsetenv("XRAY_TUN_FD")
	}

	// Detach inbounds so we can wrap server.Dispatcher with trackingDispatcher
	// before inbound handlers bind to it — zero Xray-core fork required.
	inbounds := pbConfig.Inbound
	pbConfig.Inbound = nil

	// Lock order: engine.mu -> ephemeralTestMu (never reversed).
	ephemeralTestMu.Lock()
	server, err := core.New(pbConfig)
	ephemeralTestMu.Unlock()
	if err != nil {
		return fmt.Errorf("xray start: core.New: %w", err)
	}

	table := newConnectionTable()
	if server.Dispatcher != nil {
		server.Dispatcher = newTrackingDispatcher(server.Dispatcher, table, server.Router, meta.outboundMeta)
	}

	for _, ib := range inbounds {
		if err := core.AddInboundHandler(server, ib); err != nil {
			_ = server.Close()
			ephemeralTestMu.Lock()
			internet.InitSystemDialer(nil, nil)
			ephemeralTestMu.Unlock()
			return fmt.Errorf("xray start: add inbound %q: %w", ib.Tag, err)
		}
	}

	if err := server.Start(); err != nil {
		_ = server.Close()
		ephemeralTestMu.Lock()
		internet.InitSystemDialer(nil, nil)
		ephemeralTestMu.Unlock()
		return fmt.Errorf("xray start: server.Start: %w", err)
	}

	e.instance = server
	e.activeInst.Store(server)
	e.connTable = table
	e.meta = meta
	e.activeMode = meta.initialMode
	e.selectedTag = meta.initialSelected
	e.lastSampleAt = time.Now()
	e.lastUpTotal = 0
	e.lastDownTotal = 0
	e.lastUpBps = 0
	e.lastDownBps = 0
	e.measuredDelays = make(map[string]int)

	if e.opts.MemoryLimitMB > 0 {
		e.scavengerCancel = startMemoryScavenger(server.Ctx, e.opts.MemoryLimitMB)
	}

	freeOSMemory()
	return nil
}

func (e *xrayEngine) stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.stopInstanceLocked()
	ephemeralTestMu.Lock()
	internet.InitSystemDialer(nil, nil)
	ephemeralTestMu.Unlock()
	freeOSMemory()
	return err
}

func (e *xrayEngine) stopInstanceLocked() error {
	e.activeInst.Store(nil)
	if e.scavengerCancel != nil {
		e.scavengerCancel()
		e.scavengerCancel = nil
	}
	if e.connTable != nil {
		e.connTable.closeAll()
	}
	var err error
	if e.instance != nil {
		err = e.instance.Close()
		e.instance = nil
	}
	e.connTable = nil
	e.lastUpBps = 0
	e.lastDownBps = 0
	return err
}

func (e *xrayEngine) isRunning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.instance != nil && e.instance.IsRunning()
}

func (e *xrayEngine) resetNetwork() error {
	e.mu.Lock()
	table := e.connTable
	e.mu.Unlock()

	if table != nil {
		table.closeAll()
	}
	closed := globalConnTracker.CloseAll()
	freeOSMemory()
	globalLogBuffer.Append(logLevelInfo, fmt.Sprintf("(XenZVPN) ResetNetwork closed %d tracked sockets", closed))
	return nil
}

func (e *xrayEngine) getInstanceAndProxyTags() (*core.Instance, []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	tags := make([]string, len(e.meta.proxyTags))
	copy(tags, e.meta.proxyTags)
	return e.instance, tags
}

func (e *xrayEngine) getActiveInstance() *core.Instance {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.instance != nil && e.instance.IsRunning() {
		return e.instance
	}
	return nil
}

func (e *xrayEngine) recordDelays(inst *core.Instance, delays map[string]int) {
	if len(delays) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if inst != nil && e.instance != inst {
		return
	}
	if e.measuredDelays == nil {
		e.measuredDelays = make(map[string]int, len(delays))
	}
	for tag, ms := range delays {
		e.measuredDelays[tag] = ms
	}
}

func (e *xrayEngine) status() statusSnapshot {
	e.mu.Lock()
	inst := e.instance
	table := e.connTable
	activeMode := e.activeMode
	selectedTag := e.selectedTag
	balancerTag := e.balancerTagLocked()
	delaysCopy := make(map[string]int, len(e.measuredDelays))
	for k, v := range e.measuredDelays {
		delaysCopy[k] = v
	}
	e.mu.Unlock()

	running := inst != nil && inst.IsRunning()
	var upTotal, downTotal int64
	var activeConns int

	if table != nil {
		upTotal, downTotal = table.totals()
		activeConns = table.activeCount()
	}
	if inst != nil && inst.Stats != nil {
		if c := inst.Stats.GetCounter("inbound>>>tun-in>>>traffic>>>uplink"); c != nil && c.Value() > upTotal {
			upTotal = c.Value()
		}
		if c := inst.Stats.GetCounter("inbound>>>tun-in>>>traffic>>>downlink"); c != nil && c.Value() > downTotal {
			downTotal = c.Value()
		}
	}

	autoSelected := ""
	if running && inst.Observatory != nil {
		obsCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		if msg, err := inst.Observatory.GetObservation(obsCtx); err == nil {
			if res, ok := msg.(*observatory.ObservationResult); ok && res != nil {
				for _, st := range res.Status {
					if st == nil || st.OutboundTag == "" {
						continue
					}
					if _, exists := delaysCopy[st.OutboundTag]; !exists {
						if st.Alive && st.Delay > 0 {
							delaysCopy[st.OutboundTag] = int(st.Delay)
						} else if !st.Alive {
							delaysCopy[st.OutboundTag] = -1
						}
					}
				}
			}
		}
		cancel()
	}
	if running && inst.Router != nil && balancerTag != "" {
		if targets, err := inst.Router.GetPrincipleTarget(balancerTag); err == nil && len(targets) > 0 {
			autoSelected = targets[0]
		}
	}

	now := time.Now()
	e.mu.Lock()
	if running && e.instance == inst {
		if !e.lastSampleAt.IsZero() {
			dt := now.Sub(e.lastSampleAt).Seconds()
			if dt >= 0.1 {
				dUp := upTotal - e.lastUpTotal
				dDown := downTotal - e.lastDownTotal
				if dUp < 0 {
					dUp = 0
				}
				if dDown < 0 {
					dDown = 0
				}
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

	return statusSnapshot{
		Running:         running,
		Version:         core.Version(),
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
		AutoSelectedTag: autoSelected,
		GroupDelays:     delaysCopy,
	}
}

func (e *xrayEngine) balancerTagLocked() string {
	return e.meta.balancerTag
}

func (e *xrayEngine) connections() ([]connectionDTO, int) {
	e.mu.Lock()
	table := e.connTable
	e.mu.Unlock()
	if table == nil {
		return []connectionDTO{}, 0
	}
	return table.snapshot()
}

func (e *xrayEngine) closeConnection(id string) bool {
	e.mu.Lock()
	table := e.connTable
	e.mu.Unlock()
	if table == nil {
		return false
	}
	return table.closeByID(id)
}

func (e *xrayEngine) closeAllConnections() (int, int) {
	e.mu.Lock()
	table := e.connTable
	e.mu.Unlock()
	if table == nil {
		return 0, 0
	}
	return table.closeAll()
}

func (e *xrayEngine) selectOutbound(tag string) (string, error) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return "", fmt.Errorf("tag is required")
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.instance == nil || !e.instance.IsRunning() || e.instance.Router == nil {
		return "", fmt.Errorf("xray instance is not running")
	}

	isAuto := strings.EqualFold(tag, "auto") || (e.meta.balancerTag != "" && tag == e.meta.balancerTag)
	if !isAuto && e.instance.Outbound.GetHandler(tag) == nil {
		return "", fmt.Errorf("outbound tag %q not found", tag)
	}

	if e.meta.balancerTag != "" {
		override := tag
		if isAuto {
			override = ""
		}
		if err := e.instance.Router.SetOverrideTarget(e.meta.balancerTag, override); err != nil {
			return "", err
		}
		if isAuto {
			e.selectedTag = e.meta.balancerTag
		} else {
			e.selectedTag = tag
		}
		return e.selectedTag, nil
	}

	// Manual mode (no balancer): atomically rewrite proxy target via Router.ReloadRules (<1ms, 0 dropped sockets).
	if isAuto {
		if len(e.meta.proxyTags) == 0 {
			return "", fmt.Errorf("no proxy outbound available")
		}
		tag = e.meta.proxyTags[0]
	}
	if err := e.applyRoutingLocked(e.activeMode, tag); err != nil {
		return "", err
	}
	e.selectedTag = tag
	return e.selectedTag, nil
}

func (e *xrayEngine) setMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "rule", "global", "direct":
	default:
		return "", fmt.Errorf("unsupported mode %q (expected rule, global, or direct)", mode)
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.instance == nil || !e.instance.IsRunning() || e.instance.Router == nil {
		return "", fmt.Errorf("xray instance is not running")
	}

	if err := e.applyRoutingLocked(mode, e.selectedTag); err != nil {
		return "", err
	}
	e.activeMode = mode
	return e.activeMode, nil
}

func (e *xrayEngine) applyRoutingLocked(mode, selectedTag string) error {
	base := e.meta.baseRouterConfig
	if base == nil {
		return fmt.Errorf("routing configuration unavailable for live reload")
	}

	cloned := &conf.RouterConfig{
		DomainStrategy: base.DomainStrategy,
		Balancers:      base.Balancers,
		Script:         base.Script,
	}

	hasBalancer := e.meta.balancerTag != ""
	useAutoBalancer := hasBalancer && (selectedTag == "" || selectedTag == e.meta.balancerTag || strings.EqualFold(selectedTag, "auto"))
	targetTag := selectedTag
	if !hasBalancer && targetTag == "" && len(e.meta.proxyTags) > 0 {
		targetTag = e.meta.proxyTags[0]
	}

	applyProxyTarget := func(ruleMap map[string]any) {
		if hasBalancer {
			delete(ruleMap, "outboundTag")
			ruleMap["balancerTag"] = e.meta.balancerTag
		} else if targetTag != "" {
			delete(ruleMap, "balancerTag")
			ruleMap["outboundTag"] = targetTag
		}
	}

	makeCatchAll := func(ruleTag, outTag, balTag string) (json.RawMessage, error) {
		m := map[string]any{
			"network": "tcp,udp",
			"ruleTag": ruleTag,
		}
		if balTag != "" {
			m["balancerTag"] = balTag
		} else {
			m["outboundTag"] = outTag
		}
		b, err := json.Marshal(m)
		return json.RawMessage(b), err
	}

	switch mode {
	case "rule":
		cloned.RuleList = make([]json.RawMessage, 0, len(base.RuleList))
		for _, rawRule := range base.RuleList {
			var ruleMap map[string]any
			if err := json.Unmarshal(rawRule, &ruleMap); err != nil {
				cloned.RuleList = append(cloned.RuleList, rawRule)
				continue
			}
			rt, _ := ruleMap["ruleTag"].(string)
			ot, _ := ruleMap["outboundTag"].(string)
			_, hasBalRef := ruleMap["balancerTag"]
			if rt == "direct-all" || rt == "global-proxy" {
				// Convert initial direct-all / global-proxy config back to rule-mode proxy default.
				ruleMap["ruleTag"] = "default-proxy"
				applyProxyTarget(ruleMap)
			} else if rt == "default-proxy" || rt == "dns-remote-proxy" || rt == "speedtest-allow" || hasBalRef || e.meta.proxyTagSet[ot] {
				applyProxyTarget(ruleMap)
			}
			b, err := json.Marshal(ruleMap)
			if err != nil {
				return err
			}
			cloned.RuleList = append(cloned.RuleList, json.RawMessage(b))
		}

	case "global":
		cloned.RuleList = make([]json.RawMessage, 0, len(base.RuleList))
		for _, rawRule := range base.RuleList {
			var ruleMap map[string]any
			if err := json.Unmarshal(rawRule, &ruleMap); err != nil {
				continue
			}
			rt, _ := ruleMap["ruleTag"].(string)
			ot, _ := ruleMap["outboundTag"].(string)
			_, hasBalRef := ruleMap["balancerTag"]
			if shouldPreserveRuleInGlobalMode(rt, ot) {
				if rt == "speedtest-allow" || (rt == "allowlist-bypass" && (hasBalRef || e.meta.proxyTagSet[ot])) {
					applyProxyTarget(ruleMap)
					if b, err := json.Marshal(ruleMap); err == nil {
						cloned.RuleList = append(cloned.RuleList, json.RawMessage(b))
					}
					continue
				}
				cloned.RuleList = append(cloned.RuleList, rawRule)
			} else if rt == "dns-remote-proxy" {
				applyProxyTarget(ruleMap)
				if b, err := json.Marshal(ruleMap); err == nil {
					cloned.RuleList = append(cloned.RuleList, json.RawMessage(b))
				}
			}
		}
		var catchAll json.RawMessage
		var err error
		if hasBalancer {
			catchAll, err = makeCatchAll("global-proxy", "", e.meta.balancerTag)
		} else {
			if targetTag == "" {
				targetTag = "direct"
			}
			catchAll, err = makeCatchAll("global-proxy", targetTag, "")
		}
		if err != nil {
			return err
		}
		cloned.RuleList = append(cloned.RuleList, catchAll)

	case "direct":
		cloned.RuleList = make([]json.RawMessage, 0, len(base.RuleList))
		for _, rawRule := range base.RuleList {
			var ruleMap map[string]any
			if err := json.Unmarshal(rawRule, &ruleMap); err != nil {
				continue
			}
			rt, _ := ruleMap["ruleTag"].(string)
			ot, _ := ruleMap["outboundTag"].(string)
			if rt == "dns-hijack" || rt == "ntp-direct" || ot == "dns-out" {
				cloned.RuleList = append(cloned.RuleList, rawRule)
			}
		}
		catchAll, err := makeCatchAll("direct-all", "direct", "")
		if err != nil {
			return err
		}
		cloned.RuleList = append(cloned.RuleList, catchAll)
	}

	built, err := cloned.Build()
	if err != nil {
		return fmt.Errorf("build routing config: %w", err)
	}
	if err := e.instance.Router.ReloadRules(built, false); err != nil {
		return fmt.Errorf("reload router rules: %w", err)
	}
	if hasBalancer {
		override := ""
		if !useAutoBalancer && targetTag != "" {
			override = targetTag
		}
		_ = e.instance.Router.SetOverrideTarget(e.meta.balancerTag, override)
	}
	if e.connTable != nil {
		e.connTable.bumpRouterEpoch()
	}
	return nil
}

func shouldPreserveRuleInGlobalMode(ruleTag, outboundTag string) bool {
	switch ruleTag {
	case "dns-hijack", "ntp-direct", "block-quic", "block-ipv6-leak",
		"apple-ota-apns", "apns-5223", "apns-ports", "apns-ip",
		"lan-bypass", "allowlist-bypass",
		"adblock", "speedtest-allow":
		return true
	}
	if outboundTag == "dns-out" || outboundTag == "block" {
		return true
	}
	if strings.HasPrefix(ruleTag, "apns-") ||
		strings.HasPrefix(ruleTag, "apple-ota") ||
		strings.HasPrefix(ruleTag, "custom-block-") ||
		(strings.HasPrefix(ruleTag, "service-") && strings.HasSuffix(ruleTag, "-block")) ||
		(strings.HasPrefix(ruleTag, "ruleset-") && strings.HasSuffix(ruleTag, "-block")) {
		return true
	}
	return false
}
