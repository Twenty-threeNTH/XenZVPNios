package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
)

type parsedConfigMeta struct {
	outboundMeta            map[string]outboundMeta
	outboundJSON            map[string]string
	hasUntaggedOutbound     bool
	hasDuplicateOutboundTag bool
	proxyTags               []string
	proxyTagSet             map[string]bool
	balancerTag             string
	initialMode             string
	initialSelected         string
	baseRouterConfig        *conf.RouterConfig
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
	ActiveCore      string         `json:"activeCore"`
	SingBoxVersion  string         `json:"singBoxVersion"`
	SidecarActive   bool           `json:"sidecarActive"`
	SidecarPort     int            `json:"sidecarPort"`
}

const (
	lastXrayErrorFilename = "last_xray_error.txt"
	maxLastXrayErrorBytes = 2048
)

type xrayEngine struct {
	mu                sync.Mutex
	opts              SetupOptions
	instance          *core.Instance
	activeInst        atomic.Pointer[core.Instance]
	connTable         *connectionTable
	dispatcher        *trackingDispatcher
	meta              parsedConfigMeta
	activeMode        string
	selectedTag       string
	lastConfigJSON    string
	lastTunFD         int32
	lastStructuralSig string
	scavengerCancel   context.CancelFunc

	lastSampleAt   time.Time
	lastUpTotal    int64
	lastDownTotal  int64
	lastUpBps      int64
	lastDownBps    int64
	measuredDelays map[string]int

	// lastErrorMu is a leaf lock (never acquires e.mu) so LastError() and
	// CheckConfig() never contend with long-running Start/Reload operations.
	lastErrorMu  sync.Mutex
	lastError    string
	lastErrorDir string
}

var globalEngine = &xrayEngine{
	activeMode:     "rule",
	lastTunFD:      -1,
	measuredDelays: make(map[string]int),
}

func (e *xrayEngine) setOptions(opts SetupOptions) {
	configuredMemoryLimitMB.Store(opts.MemoryLimitMB)
	e.mu.Lock()
	e.opts = opts
	e.lastErrorMu.Lock()
	e.lastErrorDir = strings.TrimSpace(opts.WorkingPath)
	e.lastErrorMu.Unlock()
	e.mu.Unlock()
}

func (e *xrayEngine) getOptions() SetupOptions {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.opts
}

func truncateXrayError(msg string, maxBytes int) string {
	if maxBytes <= 0 || len(msg) <= maxBytes {
		return msg
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		return ellipsis[:maxBytes]
	}
	limit := maxBytes - len(ellipsis)
	for limit > 0 && !utf8.RuneStart(msg[limit]) {
		limit--
	}
	return strings.TrimRight(msg[:limit], " ") + ellipsis
}

func formatXrayError(stage string, err error) string {
	if err == nil {
		return ""
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if msg == "" {
		msg = "unknown error"
	}
	stage = strings.TrimSpace(stage)
	if stage != "" {
		prefix := stage + ": "
		if !strings.HasPrefix(msg, prefix) {
			msg = prefix + msg
		}
	}
	return truncateXrayError(msg, maxLastXrayErrorBytes)
}

func (e *xrayEngine) lastErrorFilePathLocked() string {
	if e.lastErrorDir == "" {
		return ""
	}
	return filepath.Join(e.lastErrorDir, lastXrayErrorFilename)
}

func (e *xrayEngine) lastErrorFilePath() string {
	e.lastErrorMu.Lock()
	defer e.lastErrorMu.Unlock()
	return e.lastErrorFilePathLocked()
}

func (e *xrayEngine) recordError(stage string, err error) error {
	if err == nil {
		return nil
	}
	formatted := formatXrayError(stage, err)

	e.lastErrorMu.Lock()
	e.lastError = formatted
	if path := e.lastErrorFilePathLocked(); path != "" {
		tmpPath := path + ".tmp"
		if writeErr := os.WriteFile(tmpPath, []byte(formatted), 0o600); writeErr == nil {
			if renameErr := os.Rename(tmpPath, path); renameErr != nil {
				_ = os.Remove(tmpPath)
			}
		} else {
			_ = os.Remove(tmpPath)
		}
	}
	e.lastErrorMu.Unlock()

	globalLogBuffer.Append(logLevelError, "(Xray) "+formatted)
	return fmt.Errorf("%s", formatted)
}

func (e *xrayEngine) clearLastError() {
	e.lastErrorMu.Lock()
	e.lastError = ""
	if path := e.lastErrorFilePathLocked(); path != "" {
		_ = os.Remove(path)
	}
	e.lastErrorMu.Unlock()
}

func (e *xrayEngine) getLastError() string {
	e.lastErrorMu.Lock()
	defer e.lastErrorMu.Unlock()
	if e.lastError != "" {
		return e.lastError
	}
	if path := e.lastErrorFilePathLocked(); path != "" {
		if data, err := os.ReadFile(path); err == nil {
			return truncateXrayError(strings.TrimSpace(string(data)), maxLastXrayErrorBytes)
		}
	}
	return ""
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

type outboundRawSpec struct {
	Tag            string          `json:"tag"`
	Protocol       string          `json:"protocol"`
	Settings       json.RawMessage `json:"settings"`
	StreamSettings json.RawMessage `json:"streamSettings"`
}

type outboundStreamMeta struct {
	wsHeaderHost    string
	wsHost          string
	xhttpHost       string
	httpUpgradeHost string
	tlsServerName   string
	realitySNI      string
	grpcAuthority   string
	dialerProxy     string
}

func unmarshalJSONString(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal([]byte(trimmed), &s); err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func extractFirstJSONString(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal([]byte(trimmed), &s); err == nil {
		return strings.TrimSpace(s)
	}
	var list []string
	if err := json.Unmarshal([]byte(trimmed), &list); err == nil {
		for _, item := range list {
			if v := strings.TrimSpace(item); v != "" {
				return v
			}
		}
	}
	return ""
}

func parseOutboundStreamSettings(raw json.RawMessage) outboundStreamMeta {
	var out outboundStreamMeta
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return out
	}
	var rawStream struct {
		WSSettings          json.RawMessage `json:"wsSettings"`
		XHTTPSettings       json.RawMessage `json:"xhttpSettings"`
		HTTPUpgradeSettings json.RawMessage `json:"httpupgradeSettings"`
		GRPCSettings        json.RawMessage `json:"grpcSettings"`
		TLSSettings         json.RawMessage `json:"tlsSettings"`
		RealitySettings     json.RawMessage `json:"realitySettings"`
		Sockopt             json.RawMessage `json:"sockopt"`
	}
	if err := json.Unmarshal([]byte(trimmed), &rawStream); err != nil {
		return out
	}
	if len(rawStream.WSSettings) > 0 {
		var ws struct {
			Host    json.RawMessage `json:"host"`
			Headers json.RawMessage `json:"headers"`
		}
		if err := json.Unmarshal(rawStream.WSSettings, &ws); err == nil {
			out.wsHost = unmarshalJSONString(ws.Host)
			var headers map[string]json.RawMessage
			if err := json.Unmarshal(ws.Headers, &headers); err == nil {
				for k, v := range headers {
					if strings.EqualFold(k, "host") {
						if h := normalizeHostKey(extractFirstJSONString(v)); h != "" {
							out.wsHeaderHost = h
							break
						}
					}
				}
			}
		}
	}
	if len(rawStream.XHTTPSettings) > 0 {
		var s struct {
			Host json.RawMessage `json:"host"`
		}
		if err := json.Unmarshal(rawStream.XHTTPSettings, &s); err == nil {
			out.xhttpHost = unmarshalJSONString(s.Host)
		}
	}
	if len(rawStream.HTTPUpgradeSettings) > 0 {
		var s struct {
			Host json.RawMessage `json:"host"`
		}
		if err := json.Unmarshal(rawStream.HTTPUpgradeSettings, &s); err == nil {
			out.httpUpgradeHost = unmarshalJSONString(s.Host)
		}
	}
	if len(rawStream.TLSSettings) > 0 {
		var s struct {
			ServerName json.RawMessage `json:"serverName"`
		}
		if err := json.Unmarshal(rawStream.TLSSettings, &s); err == nil {
			out.tlsServerName = unmarshalJSONString(s.ServerName)
		}
	}
	if len(rawStream.RealitySettings) > 0 {
		var s struct {
			ServerName json.RawMessage `json:"serverName"`
		}
		if err := json.Unmarshal(rawStream.RealitySettings, &s); err == nil {
			out.realitySNI = unmarshalJSONString(s.ServerName)
		}
	}
	if len(rawStream.GRPCSettings) > 0 {
		var s struct {
			Authority json.RawMessage `json:"authority"`
		}
		if err := json.Unmarshal(rawStream.GRPCSettings, &s); err == nil {
			out.grpcAuthority = unmarshalJSONString(s.Authority)
		}
	}
	if len(rawStream.Sockopt) > 0 {
		var s struct {
			DialerProxy json.RawMessage `json:"dialerProxy"`
		}
		if err := json.Unmarshal(rawStream.Sockopt, &s); err == nil {
			out.dialerProxy = unmarshalJSONString(s.DialerProxy)
		}
	}
	return out
}

func extractSettingsProxyHost(protocol string, rawSettings json.RawMessage) string {
	trimmed := strings.TrimSpace(string(rawSettings))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "freedom", "blackhole", "dns", "loopback":
		return ""
	case "wireguard", "wg":
		var st struct {
			Address json.RawMessage `json:"address"`
			Peers   []struct {
				Endpoint string `json:"endpoint"`
			} `json:"peers"`
		}
		if err := json.Unmarshal([]byte(trimmed), &st); err != nil {
			return ""
		}
		for _, p := range st.Peers {
			if h := normalizeHostKey(p.Endpoint); h != "" {
				return h
			}
		}
		return ""
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "hysteria2":
		fallthrough
	default:
		var st struct {
			Address json.RawMessage `json:"address"`
			Vnext   []struct {
				Address string `json:"address"`
			} `json:"vnext"`
			Servers []struct {
				Address string `json:"address"`
			} `json:"servers"`
			Peers []struct {
				Endpoint string `json:"endpoint"`
			} `json:"peers"`
		}
		if err := json.Unmarshal([]byte(trimmed), &st); err != nil {
			return ""
		}
		for _, v := range st.Vnext {
			if h := normalizeHostKey(v.Address); h != "" {
				return h
			}
		}
		for _, s := range st.Servers {
			if h := normalizeHostKey(s.Address); h != "" {
				return h
			}
		}
		if h := normalizeHostKey(unmarshalJSONString(st.Address)); h != "" {
			return h
		}
		for _, p := range st.Peers {
			if h := normalizeHostKey(p.Endpoint); h != "" {
				return h
			}
		}
		return ""
	}
}

func normalizeHostKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Hostname()
		}
	} else if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	return s
}

func extractProxyHost(ob outboundRawSpec) string {
	return extractProxyHostWithStream(ob, parseOutboundStreamSettings(ob.StreamSettings))
}

func extractProxyHostWithStream(ob outboundRawSpec, ss outboundStreamMeta) string {
	if ss.wsHeaderHost != "" {
		return ss.wsHeaderHost
	}
	if h := normalizeHostKey(ss.wsHost); h != "" {
		return h
	}
	if h := normalizeHostKey(ss.xhttpHost); h != "" {
		return h
	}
	if h := normalizeHostKey(ss.httpUpgradeHost); h != "" {
		return h
	}
	if h := normalizeHostKey(ss.tlsServerName); h != "" {
		return h
	}
	if h := normalizeHostKey(ss.realitySNI); h != "" {
		return h
	}
	if h := normalizeHostKey(ss.grpcAuthority); h != "" {
		return h
	}
	return extractSettingsProxyHost(ob.Protocol, ob.Settings)
}

func canonicalJSONString(raw []byte) (string, error) {
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return "", err
	}
	canon, err := json.Marshal(decoded)
	if err != nil {
		return "", err
	}
	return string(canon), nil
}

func computeStructuralSignature(configJSON string) (string, error) {
	var root map[string]any
	if err := json.Unmarshal([]byte(configJSON), &root); err != nil {
		return "", err
	}
	structural := make(map[string]any)
	for k, v := range root {
		if v == nil {
			continue
		}
		lk := strings.ToLower(k)
		switch lk {
		case "inbounds", "dns", "fakedns", "policy", "observatory", "burstobservatory", "log", "api", "stats", "env", "metrics", "geodata", "version", "reverse":
			structural[lk] = v
		case "routing":
			rm, ok := v.(map[string]any)
			if !ok {
				continue
			}
			for rk, rv := range rm {
				if rv == nil {
					continue
				}
				switch strings.ToLower(rk) {
				case "domainstrategy":
					if s, ok := rv.(string); ok {
						ds := strings.ToLower(strings.TrimSpace(s))
						if ds != "" && ds != "asis" {
							structural["routing.domainStrategy"] = ds
						}
					}
				case "script":
					structural["routing.script"] = rv
				}
			}
		}
	}
	canon, err := json.Marshal(structural)
	if err != nil {
		return "", err
	}
	return string(canon), nil
}

func parseConfigMetadata(configJSON string) (parsedConfigMeta, error) {
	meta := parsedConfigMeta{
		outboundMeta: make(map[string]outboundMeta),
		outboundJSON: make(map[string]string),
		proxyTagSet:  make(map[string]bool),
		initialMode:  "rule",
	}

	var raw struct {
		Outbounds []json.RawMessage  `json:"outbounds"`
		Routing   *conf.RouterConfig `json:"routing"`
	}
	if err := json.Unmarshal([]byte(configJSON), &raw); err != nil {
		return meta, err
	}

	for _, obRaw := range raw.Outbounds {
		var ob outboundRawSpec
		if err := json.Unmarshal(obRaw, &ob); err != nil {
			return meta, err
		}
		if ob.Tag == "" {
			meta.hasUntaggedOutbound = true
			continue
		}
		if _, exists := meta.outboundJSON[ob.Tag]; exists {
			meta.hasDuplicateOutboundTag = true
		}
		if canon, err := canonicalJSONString(obRaw); err == nil {
			meta.outboundJSON[ob.Tag] = canon
		} else {
			meta.outboundJSON[ob.Tag] = string(obRaw)
		}
		streamMeta := parseOutboundStreamSettings(ob.StreamSettings)
		meta.outboundMeta[ob.Tag] = outboundMeta{
			protocol:    strings.ToLower(ob.Protocol),
			dialerProxy: streamMeta.dialerProxy,
			proxyHost:   extractProxyHostWithStream(ob, streamMeta),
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
	case "freedom", "blackhole", "dns", "loopback":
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

	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return e.recordError("xray start", fmt.Errorf("config JSON is empty"))
	}

	// Build and validate config BEFORE mutating or tearing down an active instance.
	pbConfig, err := serial.LoadJSONConfig(strings.NewReader(trimmed))
	if err != nil {
		return e.recordError("xray start", fmt.Errorf("load config: %w", err))
	}
	meta, err := parseConfigMetadata(trimmed)
	if err != nil {
		return e.recordError("xray start", fmt.Errorf("parse metadata: %w", err))
	}
	newSig, sigErr := computeStructuralSignature(trimmed)
	if sigErr != nil {
		newSig = ""
	}

	prevConfigJSON := e.lastConfigJSON
	prevTunFD := e.lastTunFD
	hadRunning := e.instance != nil && e.instance.IsRunning()

	if hadRunning && sigErr == nil && e.canReloadInPlaceLocked(meta, tunFD, newSig) {
		mutated, err := e.reloadInPlaceLocked(trimmed, tunFD, pbConfig, meta, newSig)
		if err == nil {
			return nil
		}
		if !mutated {
			return e.recordError("xray reload", err)
		}
		globalLogBuffer.Append(logLevelWarning, fmt.Sprintf("(XenZVPN) in-place reload failed mid-mutation (%v); falling back to full reload", err))
	}

	if !hadRunning {
		prevConfigJSON = ""
	}
	return e.startPreparedLocked(trimmed, tunFD, pbConfig, meta, newSig, prevConfigJSON, prevTunFD)
}

func (e *xrayEngine) canReloadInPlaceLocked(meta parsedConfigMeta, tunFD int32, newSig string) bool {
	if e.instance == nil ||
		!e.instance.IsRunning() ||
		e.instance.Router == nil ||
		!e.instance.Router.Enabled() ||
		e.instance.Outbound == nil ||
		tunFD != e.lastTunFD ||
		e.lastStructuralSig == "" ||
		newSig == "" ||
		newSig != e.lastStructuralSig ||
		e.meta.hasUntaggedOutbound ||
		meta.hasUntaggedOutbound ||
		meta.baseRouterConfig == nil {
		return false
	}
	if def := e.instance.Outbound.GetDefaultHandler(); def != nil && def.Tag() != "" {
		if _, keepsDefault := meta.outboundJSON[def.Tag()]; !keepsDefault && !hasCatchAllRoutingRule(meta) {
			return false
		}
	}
	return true
}

func hasCatchAllRoutingRule(meta parsedConfigMeta) bool {
	rc := meta.baseRouterConfig
	if rc == nil {
		return false
	}
	balancers := make(map[string]bool, len(rc.Balancers))
	for _, b := range rc.Balancers {
		if b != nil && strings.TrimSpace(b.Tag) != "" {
			balancers[b.Tag] = true
		}
	}
	for _, rawRule := range rc.RuleList {
		var m map[string]any
		if err := json.Unmarshal(rawRule, &m); err != nil {
			continue
		}
		isCatchAll := true
		hasTarget := false
		for k, v := range m {
			switch strings.ToLower(k) {
			case "ruletag":
			case "type":
				if s, ok := v.(string); !ok || !strings.EqualFold(strings.TrimSpace(s), "field") {
					isCatchAll = false
				}
			case "network":
				s, ok := v.(string)
				if !ok {
					isCatchAll = false
					break
				}
				var hasTCP, hasUDP bool
				for _, tok := range strings.Split(s, ",") {
					switch strings.ToLower(strings.TrimSpace(tok)) {
					case "tcp":
						hasTCP = true
					case "udp":
						hasUDP = true
					}
				}
				if !hasTCP || !hasUDP {
					isCatchAll = false
				}
			case "outboundtag":
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					if _, exists := meta.outboundJSON[s]; exists {
						hasTarget = true
					}
				} else {
					isCatchAll = false
				}
			case "balancertag":
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					if balancers[s] {
						hasTarget = true
					}
				} else {
					isCatchAll = false
				}
			default:
				isCatchAll = false
			}
			if !isCatchAll {
				break
			}
		}
		if isCatchAll && hasTarget {
			return true
		}
	}
	return false
}

func (e *xrayEngine) reloadInPlaceLocked(trimmed string, tunFD int32, pbConfig *core.Config, meta parsedConfigMeta, newSig string) (bool, error) {
	if meta.hasDuplicateOutboundTag {
		return false, fmt.Errorf("xray reload: duplicate outbound tag in config")
	}

	// Build routing protobuf BEFORE mutating the running instance so invalid rules
	// leave the live tunnel completely untouched.
	builtRouter, err := meta.baseRouterConfig.Build()
	if err != nil {
		return false, fmt.Errorf("xray reload: build routing config: %w", err)
	}

	var toAdd []*core.OutboundHandlerConfig
	var toUpdate []*core.OutboundHandlerConfig
	var toRemove []string
	newTags := make(map[string]bool, len(pbConfig.Outbound))
	for _, obCfg := range pbConfig.Outbound {
		if obCfg == nil || obCfg.Tag == "" {
			return false, fmt.Errorf("xray reload: untagged outbound in config")
		}
		tag := obCfg.Tag
		newTags[tag] = true
		oldJSON, existed := e.meta.outboundJSON[tag]
		if !existed {
			toAdd = append(toAdd, obCfg)
		} else if oldJSON != meta.outboundJSON[tag] {
			toUpdate = append(toUpdate, obCfg)
		}
	}
	for oldTag := range e.meta.outboundJSON {
		if !newTags[oldTag] {
			toRemove = append(toRemove, oldTag)
		}
	}

	mutated := false
	// 1. Add brand-new outbounds first so updated routing rules never reference missing tags.
	for _, obCfg := range toAdd {
		if e.instance.Outbound.GetHandler(obCfg.Tag) != nil {
			mutated = true
			if err := e.instance.Outbound.RemoveHandler(e.instance.Ctx, obCfg.Tag); err != nil {
				return mutated, fmt.Errorf("xray reload: remove existing outbound %q: %w", obCfg.Tag, err)
			}
		}
		mutated = true
		if err := core.AddOutboundHandler(e.instance, obCfg); err != nil {
			return mutated, fmt.Errorf("xray reload: add outbound %q: %w", obCfg.Tag, err)
		}
	}

	// 2. Replace changed outbounds (including dns-out when DNS rules change).
	// Xray's outbound.Manager.AddHandler rejects duplicate tags, so remove before add.
	for _, obCfg := range toUpdate {
		mutated = true
		if err := e.instance.Outbound.RemoveHandler(e.instance.Ctx, obCfg.Tag); err != nil {
			return mutated, fmt.Errorf("xray reload: remove changed outbound %q: %w", obCfg.Tag, err)
		}
		if err := core.AddOutboundHandler(e.instance, obCfg); err != nil {
			return mutated, fmt.Errorf("xray reload: re-add changed outbound %q: %w", obCfg.Tag, err)
		}
	}

	// 3. Atomically swap routing rules and balancers.
	if err := e.instance.Router.ReloadRules(builtRouter, false); err != nil {
		return mutated, fmt.Errorf("xray reload: reload router rules: %w", err)
	}
	mutated = true

	// 4. Remove obsolete outbounds no longer referenced by the new routing table.
	for _, oldTag := range toRemove {
		if err := e.instance.Outbound.RemoveHandler(e.instance.Ctx, oldTag); err != nil {
			return mutated, fmt.Errorf("xray reload: remove obsolete outbound %q: %w", oldTag, err)
		}
	}
	if len(pbConfig.Outbound) > 0 && e.instance.Outbound.GetDefaultHandler() == nil && !hasCatchAllRoutingRule(meta) {
		return mutated, fmt.Errorf("xray reload: default outbound became nil without catch-all routing rule")
	}

	if e.dispatcher != nil {
		e.dispatcher.setOutboundMeta(meta.outboundMeta)
	}
	if e.connTable != nil {
		e.connTable.bumpRouterEpoch()
	}
	if e.measuredDelays != nil {
		for _, oldTag := range toRemove {
			delete(e.measuredDelays, oldTag)
		}
		for _, obCfg := range toUpdate {
			delete(e.measuredDelays, obCfg.Tag)
		}
	}

	e.meta = meta
	e.activeMode = meta.initialMode
	e.selectedTag = meta.initialSelected
	e.lastConfigJSON = trimmed
	e.lastTunFD = tunFD
	e.lastStructuralSig = newSig
	e.clearLastError()
	return true, nil
}

func (e *xrayEngine) startLocked(configJSON string, tunFD int32) error {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return e.recordError("xray start", fmt.Errorf("config JSON is empty"))
	}

	// Build and validate config BEFORE tearing down an active instance so bad
	// configs leave the running tunnel intact on Reload().
	pbConfig, err := serial.LoadJSONConfig(strings.NewReader(trimmed))
	if err != nil {
		return e.recordError("xray start", fmt.Errorf("load config: %w", err))
	}
	meta, err := parseConfigMetadata(trimmed)
	if err != nil {
		return e.recordError("xray start", fmt.Errorf("parse metadata: %w", err))
	}
	newSig, sigErr := computeStructuralSignature(trimmed)
	if sigErr != nil {
		newSig = ""
	}

	prevConfigJSON := ""
	prevTunFD := e.lastTunFD
	if e.instance != nil && e.instance.IsRunning() {
		prevConfigJSON = e.lastConfigJSON
	}
	return e.startPreparedLocked(trimmed, tunFD, pbConfig, meta, newSig, prevConfigJSON, prevTunFD)
}

func (e *xrayEngine) startPreparedLocked(trimmed string, tunFD int32, pbConfig *core.Config, meta parsedConfigMeta, newSig, prevConfigJSON string, prevTunFD int32) error {
	// Shut down any existing instance cleanly before starting the new one.
	e.stopInstanceLocked()

	origErr := e.bootInstanceLocked(trimmed, tunFD, pbConfig, meta, newSig)
	if origErr == nil {
		// Clear only on a requested Start/Reload success (not inside
		// bootInstanceLocked, which also runs during rollback).
		e.clearLastError()
		return nil
	}

	if prevConfigJSON != "" {
		rollbackTunFD := prevTunFD
		if tunFD >= 0 && prevTunFD >= 0 && tunFD != prevTunFD {
			rollbackTunFD = tunFD
		}
		globalLogBuffer.Append(logLevelWarning, fmt.Sprintf("(XenZVPN) start/reload failed (%v); rolling back to previous config", origErr))
		if rbErr := e.restoreConfigLocked(prevConfigJSON, rollbackTunFD); rbErr != nil {
			globalLogBuffer.Append(logLevelError, fmt.Sprintf("(XenZVPN) rollback failed: %v", rbErr))
			return e.recordError("xray start", fmt.Errorf("%s (rollback failed: %v)", origErr.Error(), rbErr))
		}
	}
	return e.recordError("xray start", origErr)
}

func (e *xrayEngine) restoreConfigLocked(configJSON string, tunFD int32) error {
	pbConfig, err := serial.LoadJSONConfig(strings.NewReader(configJSON))
	if err != nil {
		return fmt.Errorf("load previous config: %w", err)
	}
	meta, err := parseConfigMetadata(configJSON)
	if err != nil {
		return fmt.Errorf("parse previous metadata: %w", err)
	}
	sig, sigErr := computeStructuralSignature(configJSON)
	if sigErr != nil {
		sig = ""
	}
	return e.bootInstanceLocked(configJSON, tunFD, pbConfig, meta, sig)
}

func (e *xrayEngine) bootInstanceLocked(trimmed string, tunFD int32, pbConfig *core.Config, meta parsedConfigMeta, newSig string) error {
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
	var td *trackingDispatcher
	if server.Dispatcher != nil {
		td = newTrackingDispatcher(server.Dispatcher, table, server.Router, meta.outboundMeta)
		server.Dispatcher = td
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
	e.dispatcher = td
	e.meta = meta
	e.activeMode = meta.initialMode
	e.selectedTag = meta.initialSelected
	e.lastConfigJSON = trimmed
	e.lastTunFD = tunFD
	e.lastStructuralSig = newSig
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
	e.lastConfigJSON = ""
	e.lastStructuralSig = ""
	e.lastTunFD = -1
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
	e.dispatcher = nil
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

func (e *xrayEngine) getProxyHost(inst *core.Instance, tag string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if inst != nil && e.instance != inst {
		return ""
	}
	return e.meta.outboundMeta[tag].proxyHost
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

	sidecarActive, sidecarPort := globalSidecar.snapshotActivePort()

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
		ActiveCore:      ActiveCore(),
		SingBoxVersion:  SingBoxVersion(),
		SidecarActive:   sidecarActive,
		SidecarPort:     sidecarPort,
	}
}

func (e *xrayEngine) activeSidecarConnections() int {
	e.mu.Lock()
	table := e.connTable
	e.mu.Unlock()
	if table == nil {
		return 0
	}
	return table.activeCountMatching(func(outbound string, chain []string) bool {
		if outbound != "" && isSidecarBridgeTag(outbound) {
			return true
		}
		for _, hop := range chain {
			if hop == "sing-box" {
				return true
			}
		}
		return false
	})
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
			} else if rt == "selective-warp" {
				// Preserve dedicated WARP outbound target across regular node switches.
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
		"adblock", "speedtest-allow", "selective-warp":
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
