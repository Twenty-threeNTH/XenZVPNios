package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/xtls/xray-core/common/buf"
	commonlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func TestVersionAndGoVersion(t *testing.T) {
	if got := Version(); got != "26.12.22" {
		t.Fatalf("Version() = %q, want %q", got, "26.12.22")
	}
	if got := GoVersion(); !strings.HasPrefix(got, "go1.") {
		t.Fatalf("GoVersion() = %q, expected go1.*", got)
	}
}

func TestCheckConfigValidAndInvalid(t *testing.T) {
	validConfig := `{
		"log": {"loglevel": "warning", "access": "none"},
		"stats": {},
		"policy": {
			"levels": {"0": {"handshake": 5, "connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 128}},
			"system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}
		},
		"inbounds": [
			{"tag": "socks-in", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {"udp": true}}
		],
		"outbounds": [
			{
				"tag": "proxy-0",
				"protocol": "vless",
				"settings": {
					"address": "example.com",
					"port": 443,
					"id": "11111111-2222-3333-4444-555555555555",
					"encryption": "none"
				},
				"streamSettings": {
					"network": "xhttp",
					"security": "tls",
					"tlsSettings": {"serverName": "example.com"},
					"xhttpSettings": {"path": "/xhttp", "mode": "auto"}
				}
			},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "freedom", "settings": {"firewall": [{"action": "block"}]}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "proxy-0"}
			]
		}
	}`
	if err := CheckConfig(validConfig); err != nil {
		t.Fatalf("CheckConfig(validConfig) failed: %v", err)
	}

	invalidCases := []struct {
		name string
		cfg  string
	}{
		{"empty", ""},
		{"malformed", "{bad json"},
		{
			"removed_vnext",
			`{"outbounds":[{"tag":"p","protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]}]}}]}`,
		},
		{
			"removed_allowInsecure",
			`{"outbounds":[{"tag":"p","protocol":"vless","settings":{"address":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","encryption":"none"},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"allowInsecure":true}}}]}`,
		},
		{
			"removed_proxySettings",
			`{"outbounds":[{"tag":"p","protocol":"freedom","proxySettings":{"tag":"direct"}}]}`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckConfig(tc.cfg); err == nil {
				t.Fatalf("CheckConfig(%s) expected error, got nil", tc.name)
			}
		})
	}
}

func TestLogRingBufferAndClassification(t *testing.T) {
	rb := newLogRingBuffer(50)
	rb.SetMaxLines(50)

	for i := 1; i <= 70; i++ {
		rb.Append(logLevelInfo, fmt.Sprintf("msg-%d", i))
	}

	entries, lastSeq := rb.Since(0)
	if lastSeq != 70 {
		t.Fatalf("lastSeq = %d, want 70", lastSeq)
	}
	if len(entries) != 50 {
		t.Fatalf("len(entries) = %d, want 50", len(entries))
	}
	if entries[0].Message != "msg-21" || entries[49].Message != "msg-70" {
		t.Fatalf("unexpected ring bounds: first=%q last=%q", entries[0].Message, entries[49].Message)
	}

	delta, deltaLast := rb.Since(68)
	if deltaLast != 70 || len(delta) != 2 || delta[0].Seq != 69 || delta[1].Seq != 70 {
		t.Fatalf("unexpected delta since=68: %+v (last=%d)", delta, deltaLast)
	}

	rb.Clear()
	afterClear, seqAfterClear := rb.Since(0)
	if len(afterClear) != 0 || seqAfterClear != 70 {
		t.Fatalf("after Clear expected 0 entries and monotonic seq 70, got %d / %d", len(afterClear), seqAfterClear)
	}

	lvlErr, _ := classifyLogMessage(&commonlog.GeneralMessage{Severity: commonlog.Severity_Error, Content: "boom"})
	lvlWarn, _ := classifyLogMessage(&commonlog.GeneralMessage{Severity: commonlog.Severity_Warning, Content: "warn"})
	lvlInfo, _ := classifyLogMessage(&commonlog.AccessMessage{From: "a", To: "b", Status: commonlog.AccessAccepted})
	lvlDbg, _ := classifyLogMessage(&commonlog.GeneralMessage{Severity: commonlog.Severity_Debug, Content: "dbg"})
	if lvlErr != logLevelError || lvlWarn != logLevelWarning || lvlInfo != logLevelInfo || lvlDbg != logLevelDebug {
		t.Fatalf("unexpected severity mapping: err=%d warn=%d info=%d dbg=%d", lvlErr, lvlWarn, lvlInfo, lvlDbg)
	}
}

func TestConnTrackerWeakPointerCloseAll(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	tracker := &connTracker{}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	dest := xnet.TCPDestination(xnet.IPAddress(tcpAddr.IP), xnet.Port(tcpAddr.Port))
	conn, err := tracker.Dial(context.Background(), nil, dest, nil)
	if err != nil {
		t.Fatalf("tracker.Dial: %v", err)
	}
	defer conn.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	if count := tracker.TrackedCount(); count != 1 {
		t.Fatalf("TrackedCount() = %d, want 1", count)
	}

	closed := tracker.CloseAll()
	if closed != 1 {
		t.Fatalf("CloseAll() closed %d, want 1", closed)
	}
	if count := tracker.TrackedCount(); count != 0 {
		t.Fatalf("TrackedCount() after CloseAll = %d, want 0", count)
	}

	one := make([]byte, 1)
	if _, err := conn.Read(one); err == nil {
		t.Fatalf("expected error reading closed TCP conn")
	}
}

type mockInnerDispatcher struct {
	lastSniffEnabled bool
	blockCh          chan struct{}
	sendDownlink     []byte
}

func (m *mockInnerDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*buf.Link, error) {
	if c := session.ContentFromContext(ctx); c != nil {
		m.lastSniffEnabled = c.SniffingRequest.Enabled
	}
	return &buf.Link{}, nil
}

func (m *mockInnerDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *buf.Link) error {
	if c := session.ContentFromContext(ctx); c != nil {
		m.lastSniffEnabled = c.SniffingRequest.Enabled
		c.Protocol = "tls"
	}
	if obs := session.OutboundsFromContext(ctx); len(obs) > 0 {
		obs[len(obs)-1].Tag = "proxy-exit"
		obs[len(obs)-1].Target = xnet.TCPDestination(xnet.DomainAddress("example.com"), dest.Port)
	}
	if link != nil && link.Reader != nil {
		_, _ = link.Reader.ReadMultiBuffer()
	}
	if link != nil && link.Writer != nil && len(m.sendDownlink) > 0 {
		b := buf.New()
		_, _ = b.Write(m.sendDownlink)
		_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
	}
	if m.blockCh != nil {
		select {
		case <-m.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type sliceReader struct {
	data []byte
	read bool
}

func (r *sliceReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.read {
		return nil, errors.New("eof")
	}
	r.read = true
	b := buf.New()
	_, _ = b.Write(r.data)
	return buf.MultiBuffer{b}, nil
}

type discardWriter struct{}

func (discardWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func TestTrackingDispatcherDNSBypassCountersAndCancel(t *testing.T) {
	table := newConnectionTable()
	meta := map[string]outboundMeta{
		"proxy-exit":  {protocol: "vless", dialerProxy: "proxy-entry"},
		"proxy-entry": {protocol: "wireguard"},
	}

	// 1. Verify DNS (53) and NTP (123) disable sniffing, while HTTPS (443) keeps it.
	for _, tc := range []struct {
		port       xnet.Port
		wantSniff  bool
	}{
		{53, false},
		{123, false},
		{443, true},
	} {
		inner := &mockInnerDispatcher{}
		td := newTrackingDispatcher(inner, table, nil, meta)

		ctx := session.ContextWithContent(context.Background(), &session.Content{
			SniffingRequest: session.SniffingRequest{Enabled: true},
		})
		dest := xnet.UDPDestination(xnet.ParseAddress("1.1.1.1"), tc.port)
		if err := td.DispatchLink(ctx, dest, &buf.Link{Reader: &sliceReader{}, Writer: discardWriter{}}); err != nil {
			t.Fatalf("DispatchLink(port %d): %v", tc.port, err)
		}
		if inner.lastSniffEnabled != tc.wantSniff {
			t.Fatalf("port %d sniff enabled = %v, want %v", tc.port, inner.lastSniffEnabled, tc.wantSniff)
		}
	}

	// 2. Verify live tracking, byte counts, chain resolution, and closeByID cancellation.
	blockCh := make(chan struct{})
	inner := &mockInnerDispatcher{
		blockCh:      blockCh,
		sendDownlink: []byte("downlink-response-bytes"),
	}
	td := newTrackingDispatcher(inner, table, nil, meta)

	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag:    "tun-in",
		Source: xnet.TCPDestination(xnet.ParseAddress("172.19.0.1"), 54321),
	})
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: session.SniffingRequest{Enabled: true},
	})
	dest := xnet.TCPDestination(xnet.ParseAddress("93.184.216.34"), 443)
	link := &buf.Link{
		Reader: &sliceReader{data: []byte("uplink-hello")},
		Writer: discardWriter{},
	}

	done := make(chan error, 1)
	go func() {
		done <- td.DispatchLink(ctx, dest, link)
	}()

	var activeID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conns, active := table.snapshot()
		if active == 1 && len(conns) == 1 && conns[0].DownlinkTotal > 0 {
			activeID = conns[0].ID
			if conns[0].Outbound != "proxy-exit" || conns[0].OutboundType != "vless" {
				t.Fatalf("unexpected outbound metadata: %+v", conns[0])
			}
			if len(conns[0].Chain) != 2 || conns[0].Chain[0] != "proxy-exit" || conns[0].Chain[1] != "proxy-entry" {
				t.Fatalf("unexpected chain: %+v", conns[0].Chain)
			}
			if conns[0].Domain != "example.com" || conns[0].ProtocolName != "tls" {
				t.Fatalf("unexpected sniffed metadata: %+v", conns[0])
			}
			if conns[0].UplinkTotal != int64(len("uplink-hello")) {
				t.Fatalf("UplinkTotal = %d, want %d", conns[0].UplinkTotal, len("uplink-hello"))
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if activeID == "" {
		t.Fatalf("timed out waiting for active tracked connection")
	}

	if ok := table.closeByID(activeID); !ok {
		t.Fatalf("closeByID(%q) returned false", activeID)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled after closeByID, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for DispatchLink to cancel")
	}

	conns, active := table.snapshot()
	if active != 0 || len(conns) != 1 || conns[0].ClosedAtMs == 0 {
		t.Fatalf("expected 1 closed connection after cancel, got active=%d conns=%+v", active, conns)
	}
}

func testEngineConfigJSON() string {
	return `{
		"log": {"loglevel": "warning", "access": "none"},
		"stats": {},
		"policy": {
			"levels": {"0": {"handshake": 5, "connIdle": 60, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64}},
			"system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}
		},
		"inbounds": [],
		"outbounds": [
			{"tag": "proxy-a", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1}},
			{"tag": "proxy-b", "protocol": "freedom", "settings": {}},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "freedom", "settings": {"firewall": [{"action": "block"}]}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"port": "123", "ruleTag": "ntp-direct", "outboundTag": "direct"},
				{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "proxy-b"}
			]
		}
	}`
}

func TestEngineLifecycleIPCUnixAndLoopbackAuth(t *testing.T) {
	tmpDir := t.TempDir()
	// macOS sockaddr_un.sun_path is limited to 104 bytes; t.TempDir() under
	// /var/folders/.../<long test name> exceeds that limit.
	sockDir, err := os.MkdirTemp("/tmp", "xz-")
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "c.sock")

	opts := &SetupOptions{
		BasePath:          tmpDir,
		WorkingPath:       filepath.Join(tmpDir, "working"),
		TempPath:          filepath.Join(tmpDir, "temp"),
		AssetPath:         filepath.Join(tmpDir, "working"),
		IPCSocketPath:     sockPath,
		IPCListenPort:     0,
		IPCSecret:         "",
		LogMaxLines:       100,
		MemoryLimitMB:     0,
		GCPercent:         50,
		CrashReportSource: "test",
	}
	if err := Setup(opts); err != nil {
		t.Fatalf("Setup(unix): %v", err)
	}
	if err := StartIPCServer(); err != nil {
		t.Fatalf("StartIPCServer(unix): %v", err)
	}
	defer StopIPCServer()

	// Verify 0600 permissions on Unix socket.
	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat unix socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("unix socket mode = %o, want 0600", fi.Mode().Perm())
	}

	// Start Xray engine without TUN (tunFD = -1).
	cfg := testEngineConfigJSON()
	if err := Start(cfg, -1); err != nil {
		t.Fatalf("Start(): %v", err)
	}
	defer func() { _ = Stop() }()

	if !IsRunning() {
		t.Fatalf("IsRunning() = false after Start()")
	}

	// CheckConfig must work while an instance is running.
	if err := CheckConfig(cfg); err != nil {
		t.Fatalf("CheckConfig while running failed: %v", err)
	}

	// Reload with invalid config must fail WITHOUT stopping the active instance.
	if err := Reload("{invalid", -1); err == nil {
		t.Fatalf("Reload(invalid) expected error")
	}
	if !IsRunning() {
		t.Fatalf("IsRunning() became false after failed Reload")
	}

	// Reload with valid config succeeds.
	if err := Reload(cfg, -1); err != nil {
		t.Fatalf("Reload(valid): %v", err)
	}

	// Exercise all IPC endpoints over Unix socket.
	// 1. GET /v1/status
	statusBytes, err := IPCRequest("GET", "/v1/status", "")
	if err != nil {
		t.Fatalf("IPC GET /v1/status: %v", err)
	}
	var st statusSnapshot
	if err := json.Unmarshal(statusBytes, &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !st.Running || st.Version != "26.12.22" || st.ActiveMode != "rule" {
		t.Fatalf("unexpected status snapshot: %+v", st)
	}

	// 2. WriteLog + GET /v1/logs + POST /v1/logs/clear
	WriteLog(logLevelInfo, "bridge-ci-test-line")
	logsBytes, err := IPCRequest("GET", "/v1/logs?since=0", "")
	if err != nil {
		t.Fatalf("IPC GET /v1/logs: %v", err)
	}
	var logsResp struct {
		Entries []logEntry `json:"entries"`
		LastSeq int64      `json:"lastSeq"`
	}
	if err := json.Unmarshal(logsBytes, &logsResp); err != nil {
		t.Fatalf("unmarshal logs: %v", err)
	}
	foundLog := false
	for _, e := range logsResp.Entries {
		if e.Message == "bridge-ci-test-line" {
			foundLog = true
		}
	}
	if !foundLog {
		t.Fatalf("expected written log entry in /v1/logs, got %+v", logsResp.Entries)
	}
	if _, err := IPCRequest("POST", "/v1/logs/clear", "{}"); err != nil {
		t.Fatalf("IPC POST /v1/logs/clear: %v", err)
	}

	// 3. GET /v1/connections + close + close-all
	if _, err := IPCRequest("GET", "/v1/connections", ""); err != nil {
		t.Fatalf("IPC GET /v1/connections: %v", err)
	}
	if _, err := IPCRequest("POST", "/v1/connections/close", `{"id":"nonexistent"}`); err != nil {
		t.Fatalf("IPC POST /v1/connections/close: %v", err)
	}
	if _, err := IPCRequest("POST", "/v1/connections/close-all", `{}`); err != nil {
		t.Fatalf("IPC POST /v1/connections/close-all: %v", err)
	}

	// 4. POST /v1/select
	selBytes, err := IPCRequest("POST", "/v1/select", `{"tag":"proxy-b"}`)
	if err != nil {
		t.Fatalf("IPC POST /v1/select: %v", err)
	}
	var selResp struct {
		OK          bool   `json:"ok"`
		SelectedTag string `json:"selectedTag"`
	}
	if err := json.Unmarshal(selBytes, &selResp); err != nil || !selResp.OK || selResp.SelectedTag != "proxy-b" {
		t.Fatalf("unexpected select response: %s (%v)", string(selBytes), err)
	}

	// 5. POST /v1/mode (global -> direct -> rule)
	for _, m := range []string{"global", "direct", "rule"} {
		modeBytes, err := IPCRequest("POST", "/v1/mode", fmt.Sprintf(`{"mode":%q}`, m))
		if err != nil {
			t.Fatalf("IPC POST /v1/mode %s: %v", m, err)
		}
		var modeResp struct {
			OK         bool   `json:"ok"`
			ActiveMode string `json:"activeMode"`
		}
		if err := json.Unmarshal(modeBytes, &modeResp); err != nil || !modeResp.OK || modeResp.ActiveMode != m {
			t.Fatalf("unexpected mode response for %s: %s", m, string(modeBytes))
		}
	}

	// 6. POST /v1/urltest against local HTTP 204 test server via freedom outbound ("proxy-b")
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()

	urlTestBody := fmt.Sprintf(`{"url":%q,"timeoutMs":3000,"tags":["proxy-b","proxy-a"]}`, probeSrv.URL)
	utBytes, err := IPCRequest("POST", "/v1/urltest", urlTestBody)
	if err != nil {
		t.Fatalf("IPC POST /v1/urltest: %v", err)
	}
	var utResp struct {
		Delays     map[string]int `json:"delays"`
		TestedAtMs int64          `json:"testedAtMs"`
	}
	if err := json.Unmarshal(utBytes, &utResp); err != nil {
		t.Fatalf("unmarshal urltest: %v", err)
	}
	if utResp.Delays["proxy-b"] < 1 {
		t.Fatalf("expected positive latency for proxy-b, got %+v", utResp.Delays)
	}
	if utResp.Delays["proxy-a"] != -1 {
		t.Fatalf("expected unreachable proxy-a delay=-1, got %+v", utResp.Delays)
	}

	// 7. POST /v1/stun against local mock STUN server through Xray instance
	stunAddr, closeSTUN := startMockRFC5780STUNServer(t)
	defer closeSTUN()

	stunReq := fmt.Sprintf(`{"server":%q,"outboundTag":"direct"}`, stunAddr)
	stunBytes, err := IPCRequest("POST", "/v1/stun", stunReq)
	if err != nil {
		t.Fatalf("IPC POST /v1/stun: %v", err)
	}
	var stunResp stunResult
	if err := json.Unmarshal(stunBytes, &stunResp); err != nil {
		t.Fatalf("unmarshal in-tunnel stun: %v", err)
	}
	if stunResp.Error != "" || stunResp.ExternalAddr == "" || stunResp.LatencyMs < 1 {
		t.Fatalf("unexpected in-tunnel STUN response: %+v", stunResp)
	}

	// 8. Switch IPC to loopback TCP with Bearer auth and verify constant-time rejection.
	StopIPCServer()
	freePort := pickFreeTCPPort(t)
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	loopOpts := *opts
	loopOpts.IPCSocketPath = ""
	loopOpts.IPCListenPort = int32(freePort)
	loopOpts.IPCSecret = secret
	if err := Setup(&loopOpts); err != nil {
		t.Fatalf("Setup(loopback): %v", err)
	}
	if err := StartIPCServer(); err != nil {
		t.Fatalf("StartIPCServer(loopback): %v", err)
	}
	defer StopIPCServer()

	// Unauthenticated request -> 401
	rawClient := &http.Client{Timeout: 3 * time.Second}
	respNoAuth, err := rawClient.Get(fmt.Sprintf("http://127.0.0.1:%d/v1/status", freePort))
	if err != nil {
		t.Fatalf("GET without auth: %v", err)
	}
	_ = respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status without auth = %d, want 401", respNoAuth.StatusCode)
	}

	// Wrong Bearer token -> 401
	badReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/v1/status", freePort), nil)
	badReq.Header.Set("Authorization", "Bearer wrong-secret")
	respBadAuth, err := rawClient.Do(badReq)
	if err != nil {
		t.Fatalf("GET wrong auth: %v", err)
	}
	_ = respBadAuth.Body.Close()
	if respBadAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status with wrong auth = %d, want 401", respBadAuth.StatusCode)
	}

	// Valid Bearer token via IPCRequest -> 200
	if _, err := IPCRequest("GET", "/v1/status", ""); err != nil {
		t.Fatalf("IPCRequest with valid Bearer token failed: %v", err)
	}

	if err := ResetNetwork(); err != nil {
		t.Fatalf("ResetNetwork(): %v", err)
	}
	FreeMemory()

	if err := Stop(); err != nil {
		t.Fatalf("Stop(): %v", err)
	}
	if IsRunning() {
		t.Fatalf("IsRunning() = true after Stop()")
	}
}

func TestRunSTUNTestDirectMockRFC5780(t *testing.T) {
	primaryAddr, cleanup := startMockRFC5780STUNServer(t)
	defer cleanup()

	raw, err := RunSTUNTest(primaryAddr)
	if err != nil {
		t.Fatalf("RunSTUNTest: %v", err)
	}
	var res stunResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal STUN JSON: %v (raw=%s)", err, string(raw))
	}
	if res.Error != "" {
		t.Fatalf("STUN returned error: %s", res.Error)
	}
	if res.ExternalAddr == "" || res.LatencyMs < 1 {
		t.Fatalf("unexpected STUN externalAddr/latency: %+v", res)
	}
	if !res.NATTypeSupported {
		t.Fatalf("expected NATTypeSupported=true, got %+v", res)
	}
	if res.NATMapping != "Endpoint-Independent" {
		t.Fatalf("NATMapping = %q, want Endpoint-Independent", res.NATMapping)
	}
	if res.NATFiltering != "Endpoint-Independent" {
		t.Fatalf("NATFiltering = %q, want Endpoint-Independent", res.NATFiltering)
	}
}

func startMockRFC5780STUNServer(t *testing.T) (string, func()) {
	t.Helper()

	primaryConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen primary STUN UDP: %v", err)
	}
	altPortConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		_ = primaryConn.Close()
		t.Fatalf("listen alt-port STUN UDP: %v", err)
	}
	// Use a distinct loopback address (127.0.0.2) for OTHER-ADDRESS so primary.IP != other.IP.
	altIP := net.ParseIP("127.0.0.2")
	altAddr := &net.UDPAddr{IP: altIP, Port: altPortConn.LocalAddr().(*net.UDPAddr).Port}

	serve := func(conn *net.UDPConn, replyConn *net.UDPConn) {
		bufBytes := make([]byte, 1500)
		for {
			n, raddr, err := conn.ReadFromUDP(bufBytes)
			if err != nil {
				return
			}
			req := new(stun.Message)
			req.Raw = append([]byte(nil), bufBytes[:n]...)
			if err := req.Decode(); err != nil {
				continue
			}

			sender := conn
			if val, ok := req.Attributes.Get(stun.AttrChangeRequest); ok && len(val.Value) == 4 && val.Value[3] != 0 {
				sender = replyConn
			}

			resp, err := stun.Build(
				req,
				stun.BindingSuccess,
				&stun.XORMappedAddress{IP: raddr.IP, Port: raddr.Port},
				&stun.OtherAddress{IP: altAddr.IP, Port: altAddr.Port},
			)
			if err != nil {
				continue
			}
			_, _ = sender.WriteToUDP(resp.Raw, raddr)
		}
	}

	go serve(primaryConn, altPortConn)
	go serve(altPortConn, altPortConn)

	cleanup := func() {
		_ = primaryConn.Close()
		_ = altPortConn.Close()
	}
	return primaryConn.LocalAddr().String(), cleanup
}

func pickFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}
