package xray

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	applog "github.com/xtls/xray-core/app/log"
	xnet "github.com/xtls/xray-core/common/net"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	defaultURLTestTarget      = "http://cp.cloudflare.com/generate_204"
	urlTestMaxConcurrent      = 4
	urlTestMaxPerHost         = 2
	defaultQualityProbeCount  = 4
	qualityProbeInterInterval = 100 * time.Millisecond
)

var (
	ephemeralTestMu    sync.Mutex
	globalHostLimiter  = newHostConcurrencyLimiter(urlTestMaxPerHost)
)

type hostSlot struct {
	ch   chan struct{}
	refs int
}

type hostConcurrencyLimiter struct {
	mu      sync.Mutex
	perHost int
	slots   map[string]*hostSlot
}

func newHostConcurrencyLimiter(perHost int) *hostConcurrencyLimiter {
	if perHost <= 0 {
		perHost = urlTestMaxPerHost
	}
	return &hostConcurrencyLimiter{
		perHost: perHost,
		slots:   make(map[string]*hostSlot),
	}
}

func (l *hostConcurrencyLimiter) acquire(ctx context.Context, host string) (func(), error) {
	key := strings.ToLower(strings.TrimSpace(host))
	if key == "" {
		return func() {}, nil
	}
	l.mu.Lock()
	slot := l.slots[key]
	if slot == nil {
		slot = &hostSlot{ch: make(chan struct{}, l.perHost)}
		l.slots[key] = slot
	}
	slot.refs++
	l.mu.Unlock()

	releaseRef := func() {
		l.mu.Lock()
		slot.refs--
		if slot.refs == 0 {
			delete(l.slots, key)
		}
		l.mu.Unlock()
	}

	select {
	case slot.ch <- struct{}{}:
		return func() {
			<-slot.ch
			releaseRef()
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	}
}

type nodeTestResult struct {
	LatencyMs  int    `json:"latencyMs"`
	StatusCode int    `json:"statusCode"`
	WarpStatus string `json:"warpStatus"`
	Error      string `json:"error"`
}

func runInTunnelURLTest(parentCtx context.Context, rawURL string, timeoutMs int, requestedTags []string) (map[string]int, error) {
	inst, defaultTags := globalEngine.getInstanceAndProxyTags()
	if inst == nil || !inst.IsRunning() {
		return nil, fmt.Errorf("xray instance is not running")
	}

	parsed := parseProbeTargetURL(rawURL)
	timeout := clampProbeTimeout(timeoutMs, 5000)

	tags := requestedTags
	if len(tags) == 0 {
		tags = defaultTags
	}
	if len(tags) == 0 {
		return map[string]int{}, nil
	}

	// Deduplicate and verify tags exist on the running instance.
	seen := make(map[string]bool, len(tags))
	validTags := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		if inst.Outbound != nil && inst.Outbound.GetHandler(t) != nil {
			validTags = append(validTags, t)
		}
	}
	if len(validTags) == 0 {
		return map[string]int{}, nil
	}

	results := make(map[string]int, len(validTags))
	tagCh := make(chan string, len(validTags))
	for _, tag := range validTags {
		tagCh <- tag
	}
	close(tagCh)

	workers := min(len(validTags), urlTestMaxConcurrent)
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for outTag := range tagCh {
				if parentCtx.Err() != nil {
					mu.Lock()
					results[outTag] = -1
					mu.Unlock()
					continue
				}
				ms := probeOutboundHTTP(parentCtx, inst, outTag, parsed, timeout)
				mu.Lock()
				results[outTag] = ms
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	globalEngine.recordDelays(inst, results)
	return results, nil
}

func runEphemeralNodeTestJSON(configJSON, testURL string, timeoutMs int32) ([]byte, error) {
	res := runEphemeralNodeTest(configJSON, testURL, timeoutMs)
	return json.Marshal(res)
}

func runEphemeralNodeTest(configJSON, testURL string, timeoutMs int32) nodeTestResult {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		return nodeTestResult{LatencyMs: -1, Error: "config JSON is empty"}
	}

	pbConfig, err := confserial.LoadJSONConfig(strings.NewReader(trimmed))
	if err != nil {
		return nodeTestResult{LatencyMs: -1, Error: fmt.Sprintf("load config: %v", err)}
	}
	if pbConfig == nil {
		return nodeTestResult{LatencyMs: -1, Error: "config built nil protobuf"}
	}

	// Neutralize global side-effects: never replace global commonlog handler and never bind TUN/inbounds.
	pbConfig.App = stripLogApps(pbConfig.App)
	pbConfig.Inbound = nil

	outboundTag, proxyHost := selectTestOutboundTagAndHost(trimmed, pbConfig)
	if outboundTag == "" {
		return nodeTestResult{LatencyMs: -1, Error: "config has no testable outbound"}
	}

	parsed := parseProbeTargetURL(testURL)
	timeout := clampProbeTimeout(int(timeoutMs), 5500)
	parseTrace := strings.Contains(strings.ToLower(parsed.String()), "cdn-cgi/trace")

	// Serialize ephemeral core.New + internet.InitSystemDialer mutations and restore
	// any running tunnel instance's system dialer upon exit without acquiring engine.mu
	// (lock order: engine.mu -> ephemeralTestMu, never reversed).
	ephemeralTestMu.Lock()
	defer ephemeralTestMu.Unlock()
	defer func() {
		if active := globalEngine.activeInst.Load(); active != nil && active.IsRunning() {
			internet.InitSystemDialer(active.DNS, active.Outbound)
		} else {
			internet.InitSystemDialer(nil, nil)
		}
	}()

	inst, err := core.New(pbConfig)
	if err != nil {
		return nodeTestResult{LatencyMs: -1, Error: fmt.Sprintf("init xray instance: %v", err)}
	}
	defer func() {
		_ = inst.Close()
	}()

	if err := inst.Start(); err != nil {
		return nodeTestResult{LatencyMs: -1, Error: fmt.Sprintf("start xray instance: %v", err)}
	}

	if inst.Outbound == nil || inst.Outbound.GetHandler(outboundTag) == nil {
		return nodeTestResult{LatencyMs: -1, Error: fmt.Sprintf("outbound tag %q not found", outboundTag)}
	}

	return probeOutboundHTTPDetailedWithHost(context.Background(), inst, outboundTag, proxyHost, parsed, timeout, parseTrace)
}

func stripLogApps(apps []*xserial.TypedMessage) []*xserial.TypedMessage {
	if len(apps) == 0 {
		return nil
	}
	filtered := make([]*xserial.TypedMessage, 0, len(apps))
	for _, msg := range apps {
		if msg == nil {
			continue
		}
		if inst, err := msg.GetInstance(); err == nil {
			if _, isLog := inst.(*applog.Config); isLog {
				continue
			}
		}
		filtered = append(filtered, msg)
	}
	return filtered
}

func selectTestOutboundTag(configJSON string, pbConfig *core.Config) string {
	tag, _ := selectTestOutboundTagAndHost(configJSON, pbConfig)
	return tag
}

func selectTestOutboundTagAndHost(configJSON string, pbConfig *core.Config) (string, string) {
	meta, err := parseConfigMetadata(configJSON)
	if err == nil && len(meta.proxyTags) > 0 {
		for _, tag := range meta.proxyTags {
			if tag == "test-proxy" || tag == "proxy" {
				return tag, meta.outboundMeta[tag].proxyHost
			}
		}
		referencedAsDetour := make(map[string]bool, len(meta.outboundMeta))
		for _, om := range meta.outboundMeta {
			if om.dialerProxy != "" {
				referencedAsDetour[om.dialerProxy] = true
			}
		}
		for _, tag := range meta.proxyTags {
			if !referencedAsDetour[tag] {
				return tag, meta.outboundMeta[tag].proxyHost
			}
		}
		first := meta.proxyTags[0]
		return first, meta.outboundMeta[first].proxyHost
	}

	if pbConfig != nil {
		for _, ob := range pbConfig.Outbound {
			if ob != nil && strings.TrimSpace(ob.Tag) != "" {
				return ob.Tag, ""
			}
		}
	}
	return "", ""
}

func parseProbeTargetURL(rawURL string) *url.URL {
	targetURL := strings.TrimSpace(rawURL)
	if targetURL == "" {
		targetURL = defaultURLTestTarget
	}
	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		parsed, _ = url.Parse(defaultURLTestTarget)
	}
	return parsed
}

func clampProbeTimeout(timeoutMs, defaultMs int) time.Duration {
	if timeoutMs <= 0 {
		timeoutMs = defaultMs
	}
	if timeoutMs < 500 {
		timeoutMs = 500
	}
	if timeoutMs > 15000 {
		timeoutMs = 15000
	}
	return time.Duration(timeoutMs) * time.Millisecond
}

func parseWarpTraceStatus(body string) string {
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "warp=") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "warp="))
		}
	}
	return ""
}

func resolveProbeHostKey(inst *core.Instance, outboundTag, proxyHost string, target *url.URL) string {
	if h := normalizeHostKey(proxyHost); h != "" {
		return h
	}
	if inst != nil && globalEngine.activeInst.Load() == inst {
		if h := normalizeHostKey(globalEngine.getProxyHost(inst, outboundTag)); h != "" {
			return h
		}
	}
	if target != nil {
		return normalizeHostKey(target.Hostname())
	}
	return ""
}

type probeQualityScore struct {
	MedianMs    int     `json:"medianMs"`
	JitterMs    int     `json:"jitterMs"`
	LossPercent float64 `json:"lossPercent"`
	Score       float64 `json:"score"`
}

func computeJitterWeightedScore(samplesMs []int, totalProbes int) probeQualityScore {
	safeTotal := totalProbes
	if safeTotal < 1 {
		safeTotal = 1
	}
	valid := make([]int, 0, len(samplesMs))
	for _, ms := range samplesMs {
		if ms > 0 {
			valid = append(valid, ms)
		}
	}
	rawLossPct := (float64(max(0, safeTotal-len(valid))) / float64(safeTotal)) * 100.0
	if rawLossPct > 100.0 {
		rawLossPct = 100.0
	}
	roundedLossPct := math.Round(rawLossPct*10.0) / 10.0

	if len(valid) == 0 {
		return probeQualityScore{
			MedianMs:    -1,
			JitterMs:    0,
			LossPercent: roundedLossPct,
			Score:       -1,
		}
	}

	sorted := make([]int, len(valid))
	copy(sorted, valid)
	sort.Ints(sorted)
	var median int
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		median = sorted[mid]
	} else {
		median = (sorted[mid-1] + sorted[mid]) / 2
	}

	jitter := 0
	if len(valid) >= 2 {
		totalDiff := 0
		for i := 1; i < len(valid); i++ {
			diff := valid[i] - valid[i-1]
			if diff < 0 {
				diff = -diff
			}
			totalDiff += diff
		}
		jitter = int(math.Round(float64(totalDiff) / float64(len(valid)-1)))
	}

	// Lower is better: Median RTT + 2 * Jitter + 5 * Loss%.
	score := float64(median) + 2.0*float64(jitter) + 5.0*rawLossPct
	return probeQualityScore{
		MedianMs:    median,
		JitterMs:    jitter,
		LossPercent: roundedLossPct,
		Score:       score,
	}
}

func probeOutboundQuality(parentCtx context.Context, inst *core.Instance, outboundTag, rawURL string, probes int) probeQualityScore {
	if probes <= 0 {
		probes = defaultQualityProbeCount
	}
	target := parseProbeTargetURL(rawURL)
	timeout := clampProbeTimeout(5000, 5000)

	samples := make([]int, 0, probes)
	for i := 0; i < probes; i++ {
		if parentCtx.Err() != nil {
			break
		}
		res := probeOutboundHTTPDetailed(parentCtx, inst, outboundTag, target, timeout, false)
		if res.LatencyMs > 0 {
			samples = append(samples, res.LatencyMs)
		}
		if i+1 < probes && parentCtx.Err() == nil {
			timer := time.NewTimer(qualityProbeInterInterval)
			select {
			case <-timer.C:
			case <-parentCtx.Done():
				timer.Stop()
				return computeJitterWeightedScore(samples, probes)
			}
		}
	}
	return computeJitterWeightedScore(samples, probes)
}

func probeOutboundHTTP(parentCtx context.Context, inst *core.Instance, outboundTag string, target *url.URL, timeout time.Duration) int {
	return probeOutboundHTTPDetailed(parentCtx, inst, outboundTag, target, timeout, false).LatencyMs
}

func probeOutboundHTTPDetailed(parentCtx context.Context, inst *core.Instance, outboundTag string, target *url.URL, timeout time.Duration, parseTrace bool) nodeTestResult {
	return probeOutboundHTTPDetailedWithHost(parentCtx, inst, outboundTag, "", target, timeout, parseTrace)
}

func probeOutboundHTTPDetailedWithHost(parentCtx context.Context, inst *core.Instance, outboundTag, proxyHost string, target *url.URL, timeout time.Duration, parseTrace bool) nodeTestResult {
	hostKey := resolveProbeHostKey(inst, outboundTag, proxyHost, target)
	releaseHost, err := globalHostLimiter.acquire(parentCtx, hostKey)
	if err != nil {
		return nodeTestResult{LatencyMs: -1, Error: err.Error()}
	}
	defer releaseHost()

	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			portNum, err := strconv.Atoi(portStr)
			if err != nil || portNum <= 0 || portNum > 65535 {
				return nil, fmt.Errorf("invalid port %q", portStr)
			}
			forcedCtx := session.SetForcedOutboundTagToContext(dialCtx, outboundTag)
			dest := xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(portNum))
			return core.Dial(forcedCtx, inst, dest)
		},
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nodeTestResult{LatencyMs: -1, Error: fmt.Sprintf("build request: %v", err)}
	}
	req.Header.Set("User-Agent", "XenZVPN/2.1.1")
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
