package xray

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

const (
	defaultURLTestTarget = "http://cp.cloudflare.com/generate_204"
	urlTestMaxConcurrent = 4
)

func runInTunnelURLTest(parentCtx context.Context, rawURL string, timeoutMs int, requestedTags []string) (map[string]int, error) {
	inst, defaultTags := globalEngine.getInstanceAndProxyTags()
	if inst == nil || !inst.IsRunning() {
		return nil, fmt.Errorf("xray instance is not running")
	}

	targetURL := strings.TrimSpace(rawURL)
	if targetURL == "" {
		targetURL = defaultURLTestTarget
	}
	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		targetURL = defaultURLTestTarget
		parsed, _ = url.Parse(targetURL)
	}

	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if timeoutMs < 500 {
		timeoutMs = 500
	}
	if timeoutMs > 15000 {
		timeoutMs = 15000
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond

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

	results := make(map[string]int, len(validTags))
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, urlTestMaxConcurrent)
	)

	for _, tag := range validTags {
		wg.Add(1)
		go func(outTag string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-parentCtx.Done():
				mu.Lock()
				results[outTag] = -1
				mu.Unlock()
				return
			}

			ms := probeOutboundHTTP(parentCtx, inst, outTag, parsed, timeout)
			mu.Lock()
			results[outTag] = ms
			mu.Unlock()
		}(tag)
	}
	wg.Wait()

	globalEngine.recordDelays(results)
	return results, nil
}

func probeOutboundHTTP(parentCtx context.Context, inst *core.Instance, outboundTag string, target *url.URL, timeout time.Duration) int {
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
		return -1
	}
	req.Header.Set("User-Agent", "XenZVPN/2.0.0")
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
		return -1
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode < 100 || resp.StatusCode >= 600 {
		return -1
	}
	elapsed := int(time.Since(start).Milliseconds())
	if elapsed < 1 {
		elapsed = 1
	}
	return elapsed
}
