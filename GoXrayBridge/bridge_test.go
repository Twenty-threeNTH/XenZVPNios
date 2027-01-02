package xray

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/router"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/common/buf"
	commonlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	confserial "github.com/xtls/xray-core/infra/conf/serial"
	"golang.org/x/net/dns/dnsmessage"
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

	// Simulate extension restart where client holds a stale cursor (since > lastSeq).
	restarted, restartLast := rb.Since(999)
	if restartLast != 70 || len(restarted) != 50 || restarted[0].Seq != 21 || restarted[49].Seq != 70 {
		t.Fatalf("expected restart cursor reset to return all 50 buffered entries, got len=%d last=%d", len(restarted), restartLast)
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

func TestLogRingBufferSuppressesGRPCTransportWarning(t *testing.T) {
	rb := newLogRingBuffer(50)

	const grpcMsg = "The feature gRPC transport has been deprecated and may be removed."
	rb.Append(logLevelWarning, grpcMsg)
	rb.Append(logLevelWarning, "regular warning message")
	rb.Append(logLevelError, grpcMsg)

	entries, lastSeq := rb.Since(0)
	if lastSeq != 2 {
		t.Fatalf("lastSeq = %d, want 2", lastSeq)
	}
	if len(entries) != 2 {
		t.Fatalf("len(entries) = %d, want 2: %+v", len(entries), entries)
	}
	if entries[0].Level != logLevelWarning || entries[0].Message != "regular warning message" {
		t.Fatalf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[1].Level != logLevelError || entries[1].Message != grpcMsg {
		t.Fatalf("unexpected entry[1]: %+v", entries[1])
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

	const unixSecret = "unix-ipc-secret-0123456789abcdef0123456789abcdef"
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
		t.Fatalf("Setup(unix empty secret): %v", err)
	}
	if err := StartIPCServer(); err == nil {
		t.Fatalf("StartIPCServer(unix) with empty ipcSecret expected error, got nil")
	}

	opts.IPCSecret = unixSecret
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

	// Verify Unix domain socket enforces Bearer authentication.
	unixRawClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	respUnixNoAuth, err := unixRawClient.Get("http://unix/v1/status")
	if err != nil {
		t.Fatalf("Unix GET without auth: %v", err)
	}
	_ = respUnixNoAuth.Body.Close()
	if respUnixNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Unix status without auth = %d, want 401", respUnixNoAuth.StatusCode)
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

	// 7b. GET /v1/dns-queries + POST /v1/dns-queries/clear
	globalDNSQueryBuffer.Clear()
	globalDNSQueryBuffer.Append(dnsQueryRecord{
		Domain:    "apple.com",
		QType:     "A",
		Action:    "resolved",
		Resolver:  "172.19.0.2:53",
		Outbound:  "dns-out",
		Answer:    "17.253.144.10",
		RCode:     "NOERROR",
		LatencyMs: 9,
	})
	dnsBytes, err := IPCRequest("GET", "/v1/dns-queries?since=0", "")
	if err != nil {
		t.Fatalf("IPC GET /v1/dns-queries: %v", err)
	}
	var dnsResp struct {
		Queries []dnsQueryRecord `json:"queries"`
		LastSeq int64            `json:"lastSeq"`
	}
	if err := json.Unmarshal(dnsBytes, &dnsResp); err != nil {
		t.Fatalf("unmarshal dns-queries: %v", err)
	}
	if len(dnsResp.Queries) != 1 || dnsResp.Queries[0].Domain != "apple.com" || dnsResp.Queries[0].Action != "resolved" || dnsResp.LastSeq < 1 {
		t.Fatalf("unexpected /v1/dns-queries response: %+v", dnsResp)
	}
	if _, err := IPCRequest("POST", "/v1/dns-queries/clear", `{}`); err != nil {
		t.Fatalf("IPC POST /v1/dns-queries/clear: %v", err)
	}
	dnsAfterClearBytes, err := IPCRequest("GET", "/v1/dns-queries?since=0", "")
	if err != nil {
		t.Fatalf("IPC GET /v1/dns-queries after clear: %v", err)
	}
	var dnsAfterClear struct {
		Queries []dnsQueryRecord `json:"queries"`
		LastSeq int64            `json:"lastSeq"`
	}
	if err := json.Unmarshal(dnsAfterClearBytes, &dnsAfterClear); err != nil {
		t.Fatalf("unmarshal dns-queries after clear: %v", err)
	}
	if len(dnsAfterClear.Queries) != 0 || dnsAfterClear.LastSeq != dnsResp.LastSeq {
		t.Fatalf("expected 0 queries and preserved monotonic lastSeq=%d after clear, got %+v", dnsResp.LastSeq, dnsAfterClear)
	}

	// 8. Switch IPC to loopback TCP with Bearer auth, Host validation, and 401 rate-limiting.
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

	rawClient := &http.Client{Timeout: 3 * time.Second}

	// DNS-rebinding Host header probe -> 403 Forbidden (even with valid Bearer token).
	rebindReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/v1/status", freePort), nil)
	rebindReq.Host = fmt.Sprintf("evil.example:%d", freePort)
	rebindReq.Header.Set("Authorization", "Bearer "+secret)
	respRebind, err := rawClient.Do(rebindReq)
	if err != nil {
		t.Fatalf("GET rebinding host: %v", err)
	}
	_ = respRebind.Body.Close()
	if respRebind.StatusCode != http.StatusForbidden {
		t.Fatalf("status with rebinding Host = %d, want 403", respRebind.StatusCode)
	}

	// Valid localhost:<port> Host + valid Bearer -> 200 OK.
	localhostReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/v1/status", freePort), nil)
	localhostReq.Host = fmt.Sprintf("localhost:%d", freePort)
	localhostReq.Header.Set("Authorization", "Bearer "+secret)
	respLocalhost, err := rawClient.Do(localhostReq)
	if err != nil {
		t.Fatalf("GET localhost host: %v", err)
	}
	_ = respLocalhost.Body.Close()
	if respLocalhost.StatusCode != http.StatusOK {
		t.Fatalf("status with localhost Host = %d, want 200", respLocalhost.StatusCode)
	}

	// Unauthenticated request -> 401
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

	// Valid Bearer token via IPCRequest -> 200 (resets consecutive 401 counter)
	if _, err := IPCRequest("GET", "/v1/status", ""); err != nil {
		t.Fatalf("IPCRequest with valid Bearer token failed: %v", err)
	}

	// 5 consecutive 401 failures within 30s -> 6th returns 429 Too Many Requests with Retry-After: 5.
	for i := 1; i <= 5; i++ {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/v1/status", freePort), nil)
		req.Header.Set("Authorization", "Bearer bad-attempt")
		resp, err := rawClient.Do(req)
		if err != nil {
			t.Fatalf("401 attempt %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i, resp.StatusCode)
		}
	}
	rateLimitReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/v1/status", freePort), nil)
	rateLimitReq.Header.Set("Authorization", "Bearer "+secret)
	respLimited, err := rawClient.Do(rateLimitReq)
	if err != nil {
		t.Fatalf("rate-limited request: %v", err)
	}
	_ = respLimited.Body.Close()
	if respLimited.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status after 5 consecutive 401s = %d, want 429", respLimited.StatusCode)
	}
	if got := respLimited.Header.Get("Retry-After"); got != "5" {
		t.Fatalf("Retry-After header = %q, want %q", got, "5")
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

func TestMemoryMetricsLockFreeAndScavengerThreshold(t *testing.T) {
	snap := readMemoryMetrics()
	if snap.inUseBytes == 0 {
		t.Fatalf("expected non-zero inUseBytes from runtime/metrics, got 0")
	}
	if snap.physicalBytes == 0 {
		t.Fatalf("expected non-zero physicalBytes from runtime/metrics, got 0")
	}
	if cur := currentMemoryBytes(); cur <= 0 {
		t.Fatalf("currentMemoryBytes() = %d, want > 0", cur)
	}

	limit := uint64(30 * 1024 * 1024)
	if shouldScavengeMemory(1*1024*1024, 20*1024*1024, limit) {
		t.Fatalf("expected no scavenge below idle threshold and limit")
	}
	if !shouldScavengeMemory(idleHeapThresholdByte+1, 20*1024*1024, limit) {
		t.Fatalf("expected scavenge when heapFreeBytes exceeds idleHeapThresholdByte")
	}
	if !shouldScavengeMemory(0, limit, limit) {
		t.Fatalf("expected scavenge when physicalBytes >= limitBytes")
	}
}

func TestGlobalModeRulePreservation(t *testing.T) {
	preserved := []struct {
		ruleTag     string
		outboundTag string
	}{
		{"block-ipv6-leak", ""},
		{"apple-ota-apns", "direct"},
		{"apns-5223", "direct"},
		{"apns-ports", "direct"},
		{"apns-ip", "direct"},
		{"adblock", "block"},
		{"speedtest-allow", "direct"},
		{"custom-block-1", ""},
		{"service-ai-block", ""},
		{"service-streaming-block", ""},
		{"ruleset-0-block", ""},
		{"dns-hijack", "dns-out"},
		{"ntp-direct", "direct"},
		{"block-quic", "block"},
		{"any-custom-rule", "block"},
	}
	for _, tc := range preserved {
		if !shouldPreserveRuleInGlobalMode(tc.ruleTag, tc.outboundTag) {
			t.Errorf("shouldPreserveRuleInGlobalMode(%q, %q) = false, want true", tc.ruleTag, tc.outboundTag)
		}
	}

	dropped := []struct {
		ruleTag     string
		outboundTag string
	}{
		{"geoip-cn", "direct"},
		{"service-ai-direct", "direct"},
		{"service-streaming-proxy", "proxy-0"},
		{"ruleset-0-direct", "direct"},
		{"default-proxy", "proxy-0"},
		{"direct-all", "direct"},
	}
	for _, tc := range dropped {
		if shouldPreserveRuleInGlobalMode(tc.ruleTag, tc.outboundTag) {
			t.Errorf("shouldPreserveRuleInGlobalMode(%q, %q) = true, want false", tc.ruleTag, tc.outboundTag)
		}
	}
}

func TestLazyRuleTagMemoization(t *testing.T) {
	rawRouter := `{
		"domainStrategy": "AsIs",
		"rules": [
			{"domain": ["full:apple.com"], "ruleTag": "apple-ota-apns", "outboundTag": "direct"},
			{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "proxy-0"}
		]
	}`
	var rc conf.RouterConfig
	if err := json.Unmarshal([]byte(rawRouter), &rc); err != nil {
		t.Fatalf("unmarshal RouterConfig: %v", err)
	}
	pbRouter, err := rc.Build()
	if err != nil {
		t.Fatalf("build RouterConfig: %v", err)
	}
	r := new(router.Router)
	if err := r.Init(context.Background(), pbRouter, nil, nil, nil); err != nil {
		t.Fatalf("router.Init: %v", err)
	}

	table := newConnectionTable()
	table.setRouter(r)

	entry := &trackedConnection{
		id:          "lazy-1",
		inbound:     "tun-in",
		network:     "tcp",
		destination: "apple.com:443",
		domain:      "apple.com",
		createdAtMs: time.Now().UnixMilli(),
		routerEpoch: table.currentRouterEpoch(),
		routeSnap: routingSnapshot{
			inboundTag: "tun-in",
			target:     xnet.TCPDestination(xnet.DomainAddress("apple.com"), 443),
		},
	}
	table.add(entry)

	// Before snapshot(), ruleTag is not yet resolved (zero hot-path PickRoute cost).
	entry.mu.Lock()
	if entry.ruleResolved || entry.rule != "" {
		entry.mu.Unlock()
		t.Fatalf("expected unresolved rule before snapshot(), got resolved=%v rule=%q", entry.ruleResolved, entry.rule)
	}
	entry.mu.Unlock()

	conns, active := table.snapshot()
	if active != 1 || len(conns) != 1 || conns[0].Rule != "apple-ota-apns" {
		t.Fatalf("expected lazy ruleTag 'apple-ota-apns', got active=%d conns=%+v", active, conns)
	}

	entry.mu.Lock()
	if !entry.ruleResolved {
		entry.mu.Unlock()
		t.Fatalf("expected ruleResolved=true after first snapshot()")
	}
	entry.mu.Unlock()

	// Memoized: even after router is cleared, subsequent snapshot keeps memoized ruleTag.
	table.setRouter(nil)
	conns2, _ := table.snapshot()
	if len(conns2) != 1 || conns2[0].Rule != "apple-ota-apns" {
		t.Fatalf("expected memoized ruleTag to persist, got %+v", conns2)
	}

	// Stale router epoch marks ruleResolved without calling stale rules.
	entryStale := &trackedConnection{
		id:          "lazy-stale",
		inbound:     "tun-in",
		network:     "tcp",
		destination: "apple.com:443",
		createdAtMs: time.Now().UnixMilli(),
		routerEpoch: table.currentRouterEpoch(),
		routeSnap: routingSnapshot{
			inboundTag: "tun-in",
			target:     xnet.TCPDestination(xnet.DomainAddress("apple.com"), 443),
		},
	}
	table.setRouter(r)
	table.bumpRouterEpoch()
	table.add(entryStale)
	conns3, _ := table.snapshot()
	for _, c := range conns3 {
		if c.ID == "lazy-stale" && c.Rule != "" {
			t.Fatalf("expected stale-epoch entry to skip mismatched router rule lookup, got %q", c.Rule)
		}
	}
}

func TestEphemeralTestNodeProbeAndWarpTrace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "cdn-cgi/trace") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fl=123f\nh=1.1.1.1\nwarp=plus\nloc=SG\n"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	cfg := `{
		"log": {"loglevel": "error"},
		"policy": {"levels": {"0": {"handshake": 5}}},
		"inbounds": [{"tag": "should-be-stripped", "listen": "127.0.0.1", "port": 1, "protocol": "socks"}],
		"outbounds": [
			{"tag": "test-proxy", "protocol": "freedom", "settings": {}}
		]
	}`

	raw204, err := TestNode(cfg, srv.URL+"/generate_204", 3000)
	if err != nil {
		t.Fatalf("TestNode(204): %v", err)
	}
	var res204 nodeTestResult
	if err := json.Unmarshal(raw204, &res204); err != nil {
		t.Fatalf("unmarshal 204 result: %v", err)
	}
	if res204.Error != "" || res204.StatusCode != http.StatusNoContent || res204.LatencyMs < 1 || res204.WarpStatus != "" {
		t.Fatalf("unexpected 204 TestNode result: %+v", res204)
	}

	rawTrace, err := TestNode(cfg, srv.URL+"/cdn-cgi/trace", 3000)
	if err != nil {
		t.Fatalf("TestNode(trace): %v", err)
	}
	var resTrace nodeTestResult
	if err := json.Unmarshal(rawTrace, &resTrace); err != nil {
		t.Fatalf("unmarshal trace result: %v", err)
	}
	if resTrace.Error != "" || resTrace.StatusCode != http.StatusOK || resTrace.LatencyMs < 1 || resTrace.WarpStatus != "plus" {
		t.Fatalf("unexpected trace TestNode result: %+v", resTrace)
	}

	rawErr, err := TestNode("", srv.URL, 1000)
	if err != nil {
		t.Fatalf("TestNode(empty) json error: %v", err)
	}
	var resErr nodeTestResult
	if err := json.Unmarshal(rawErr, &resErr); err != nil {
		t.Fatalf("unmarshal error result: %v", err)
	}
	if resErr.LatencyMs != -1 || resErr.Error == "" {
		t.Fatalf("expected failure result for empty config, got %+v", resErr)
	}
}

func buildTestDNSQuery(t *testing.T, id uint16, domain string, qType dnsmessage.Type) []byte {
	t.Helper()
	name := dnsmessage.MustNewName(strings.TrimSuffix(domain, ".") + ".")
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{Name: name, Type: qType, Class: dnsmessage.ClassINET},
		},
	}
	packed, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack DNS query: %v", err)
	}
	return packed
}

func buildTestDNSResponse(t *testing.T, id uint16, domain string, qType dnsmessage.Type, rcode dnsmessage.RCode, answers []dnsmessage.Resource) []byte {
	t.Helper()
	name := dnsmessage.MustNewName(strings.TrimSuffix(domain, ".") + ".")
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, Response: true, RecursionDesired: true, RecursionAvailable: true, RCode: rcode},
		Questions: []dnsmessage.Question{
			{Name: name, Type: qType, Class: dnsmessage.ClassINET},
		},
		Answers: answers,
	}
	packed, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack DNS response: %v", err)
	}
	return packed
}

type mockDNSInnerDispatcher struct {
	outboundTag string
	response    []byte
	dispatchErr error
}

func (m *mockDNSInnerDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*buf.Link, error) {
	return &buf.Link{}, nil
}

func (m *mockDNSInnerDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *buf.Link) error {
	if obs := session.OutboundsFromContext(ctx); len(obs) > 0 {
		obs[len(obs)-1].Tag = m.outboundTag
	}
	if link != nil && link.Reader != nil {
		mb, _ := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
	}
	if link != nil && link.Writer != nil && len(m.response) > 0 {
		b := buf.New()
		_, _ = b.Write(m.response)
		_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
	}
	return m.dispatchErr
}

func TestDNSQueryBufferAndDispatcherInspection(t *testing.T) {
	// 1. Ring buffer wraparound, restart cursor reset, and Clear monotonicity.
	qbuf := newDNSQueryBuffer(3)
	for i := 1; i <= 5; i++ {
		qbuf.Append(dnsQueryRecord{Domain: fmt.Sprintf("d%d.example", i), QType: "A", Action: "resolved"})
	}
	all, last := qbuf.Since(0)
	if last != 5 || len(all) != 3 || all[0].Domain != "d3.example" || all[2].Domain != "d5.example" {
		t.Fatalf("unexpected ring buffer contents: last=%d entries=%+v", last, all)
	}
	delta, _ := qbuf.Since(4)
	if len(delta) != 1 || delta[0].Seq != 5 {
		t.Fatalf("unexpected delta since=4: %+v", delta)
	}
	reset, resetLast := qbuf.Since(999)
	if resetLast != 5 || len(reset) != 3 {
		t.Fatalf("expected restart cursor reset on since>lastSeq, got last=%d len=%d", resetLast, len(reset))
	}
	qbuf.Clear()
	empty, afterClear := qbuf.Since(0)
	if len(empty) != 0 || afterClear != 5 {
		t.Fatalf("expected empty buffer with monotonic lastSeq=5, got len=%d last=%d", len(empty), afterClear)
	}

	// 2. End-to-end trackingDispatcher port-53 UDP + TCP inspection (resolved, fakedns v4/v6, blocked, dropped).
	inspBuf := newDNSQueryBuffer(500)
	table := newConnectionTable()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{
		Tag:    "tun-in",
		Source: xnet.UDPDestination(xnet.ParseAddress("172.19.0.1"), 55555),
	})

	runDNSFlow := func(dest xnet.Destination, queryBytes, respBytes []byte, outTag string, dispErr error) {
		inner := &mockDNSInnerDispatcher{outboundTag: outTag, response: respBytes, dispatchErr: dispErr}
		td := newTrackingDispatcher(inner, table, nil, map[string]outboundMeta{outTag: {protocol: "dns"}})
		td.dnsBuf = inspBuf
		link := &buf.Link{Reader: &sliceReader{data: queryBytes}, Writer: discardWriter{}}
		_ = td.DispatchLink(ctx, dest, link)
	}

	// Resolved A record
	q1 := buildTestDNSQuery(t, 1001, "example.com", dnsmessage.TypeA)
	r1 := buildTestDNSResponse(t, 1001, "example.com", dnsmessage.TypeA, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
		{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
		},
	})
	runDNSFlow(xnet.UDPDestination(xnet.ParseAddress("172.19.0.2"), 53), q1, r1, "dns-out", nil)

	// FakeDNS IPv4 (198.18.0.0/15)
	q2 := buildTestDNSQuery(t, 1002, "fake-v4.test", dnsmessage.TypeA)
	r2 := buildTestDNSResponse(t, 1002, "fake-v4.test", dnsmessage.TypeA, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
		{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("fake-v4.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1},
			Body:   &dnsmessage.AResource{A: [4]byte{198, 18, 0, 42}},
		},
	})
	runDNSFlow(xnet.UDPDestination(xnet.ParseAddress("172.19.0.2"), 53), q2, r2, "dns-out", nil)

	// FakeDNS IPv6 (fc00::/18) over TCP port 53 (2-byte length framed)
	q3Raw := buildTestDNSQuery(t, 1003, "fake-v6.test", dnsmessage.TypeAAAA)
	r3Raw := buildTestDNSResponse(t, 1003, "fake-v6.test", dnsmessage.TypeAAAA, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
		{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("fake-v6.test."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 1},
			Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0xfc, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}},
		},
	})
	frameTCP := func(b []byte) []byte {
		out := make([]byte, 2+len(b))
		binary.BigEndian.PutUint16(out[:2], uint16(len(b)))
		copy(out[2:], b)
		return out
	}
	runDNSFlow(xnet.TCPDestination(xnet.ParseAddress("172.19.0.2"), 53), frameTCP(q3Raw), frameTCP(r3Raw), "dns-out", nil)

	// Blocked outbound (no response written, outbound == "block")
	q4 := buildTestDNSQuery(t, 1004, "ads.tracker.example", dnsmessage.Type(65))
	runDNSFlow(xnet.UDPDestination(xnet.ParseAddress("172.19.0.2"), 53), q4, nil, "block", nil)

	// Dropped flow (no response, non-block outbound, nil error)
	q5 := buildTestDNSQuery(t, 1005, "timeout.example", dnsmessage.TypeA)
	runDNSFlow(xnet.UDPDestination(xnet.ParseAddress("172.19.0.2"), 53), q5, nil, "dns-out", nil)

	// Non-port-53 flow must NOT record anything in dnsQueryBuffer.
	runDNSFlow(xnet.UDPDestination(xnet.ParseAddress("1.1.1.1"), 443), q1, r1, "proxy-0", nil)

	got, lastSeq := inspBuf.Since(0)
	if lastSeq != 5 || len(got) != 5 {
		t.Fatalf("expected 5 recorded DNS queries, got lastSeq=%d len=%d (%+v)", lastSeq, len(got), got)
	}
	if got[0].Domain != "example.com" || got[0].Action != "resolved" || got[0].Answer != "93.184.216.34" || got[0].RCode != "NOERROR" {
		t.Fatalf("unexpected record[0]: %+v", got[0])
	}
	if got[1].Domain != "fake-v4.test" || got[1].Action != "fakedns" || got[1].Answer != "198.18.0.42" {
		t.Fatalf("unexpected record[1]: %+v", got[1])
	}
	if got[2].Domain != "fake-v6.test" || got[2].QType != "AAAA" || got[2].Action != "fakedns" {
		t.Fatalf("unexpected record[2]: %+v", got[2])
	}
	if got[3].Domain != "ads.tracker.example" || got[3].QType != "HTTPS" || got[3].Action != "blocked" {
		t.Fatalf("unexpected record[3]: %+v", got[3])
	}
	if got[4].Domain != "timeout.example" || got[4].Action != "dropped" {
		t.Fatalf("unexpected record[4]: %+v", got[4])
	}
}

func TestIPCSecurityMiddlewareHostAndRateLimit(t *testing.T) {
	now := time.Unix(1700000000, 0)
	limiter := &ipcAuthLimiter{
		clients: make(map[string]*ipcAuthFailureState),
		nowFn:   func() time.Time { return now },
	}
	const secret = "super-secret-ipc-token"
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	h := wrapIPCSecurityMiddleware(okHandler, secret, true, 18976, limiter)

	doReq := func(host, auth, remoteAddr string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18976/v1/status", nil)
		req.Host = host
		req.RemoteAddr = remoteAddr
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Host validation checks (accept IPv4, localhost, and IPv6 [::1] on exact port)
	for _, badHost := range []string{"evil.com:18976", "127.0.0.1", "127.0.0.1:9999", "[::1]", "[::1]:9999", "localhost.evil:18976", ""} {
		if rr := doReq(badHost, "Bearer "+secret, "127.0.0.1:40001"); rr.Code != http.StatusForbidden {
			t.Fatalf("Host %q status = %d, want 403", badHost, rr.Code)
		}
	}
	for _, goodHost := range []string{"127.0.0.1:18976", "[::1]:18976", "localhost:18976"} {
		if rr := doReq(goodHost, "Bearer "+secret, "127.0.0.1:40002"); rr.Code != http.StatusOK {
			t.Fatalf("Host %q status = %d, want 200", goodHost, rr.Code)
		}
	}

	// 5 consecutive 401 failures from different client ports on 127.0.0.1 trigger 5s lockout (429 + Retry-After: 5).
	for i := 0; i < 5; i++ {
		rr := doReq("127.0.0.1:18976", "Bearer wrong", fmt.Sprintf("127.0.0.1:%d", 41000+i))
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d status = %d, want 401", i+1, rr.Code)
		}
	}
	rrLocked := doReq("127.0.0.1:18976", "Bearer "+secret, "127.0.0.1:41999")
	if rrLocked.Code != http.StatusTooManyRequests || rrLocked.Header().Get("Retry-After") != "5" {
		t.Fatalf("expected 429 + Retry-After: 5, got code=%d retry-after=%q", rrLocked.Code, rrLocked.Header().Get("Retry-After"))
	}

	// After 5s lockout expires, valid auth succeeds and resets counter.
	now = now.Add(6 * time.Second)
	if rr := doReq("127.0.0.1:18976", "Bearer "+secret, "127.0.0.1:42000"); rr.Code != http.StatusOK {
		t.Fatalf("expected 200 after lockout expires, got %d", rr.Code)
	}
}

func TestIPCLimiterHardBoundAndBodySizeLimit(t *testing.T) {
	now := time.Unix(1700001000, 0)
	limiter := &ipcAuthLimiter{
		clients: make(map[string]*ipcAuthFailureState),
		nowFn:   func() time.Time { return now },
	}
	// Exceed ipcAuthMaxTrackedIPs inside a single active window: map size must remain capped.
	for i := 0; i < ipcAuthMaxTrackedIPs+50; i++ {
		limiter.recordFailure(fmt.Sprintf("127.0.0.%d", i))
		if len(limiter.clients) > ipcAuthMaxTrackedIPs {
			t.Fatalf("limiter map exceeded hard bound: len=%d max=%d", len(limiter.clients), ipcAuthMaxTrackedIPs)
		}
	}

	// Oversized POST body (> 1 MiB) must return 413 Request Entity Too Large via http.MaxBytesReader.
	srv := &ipcServer{}
	oversized := append([]byte(`{"mode":"`), bytes.Repeat([]byte("a"), ipcMaxRequestBodyBytes+64)...)
	oversized = append(oversized, []byte(`"}`)...)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18976/v1/mode", bytes.NewReader(oversized))
	rr := httptest.NewRecorder()
	srv.handleMode(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST /v1/mode status = %d, want 413 (body=%s)", rr.Code, rr.Body.String())
	}
}

func TestHostConcurrencyLimiterCap(t *testing.T) {
	lim := newHostConcurrencyLimiter(2)
	var current, maxSeen atomic.Int32
	var wg sync.WaitGroup

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := lim.acquire(context.Background(), "Example.COM")
			if err != nil {
				t.Errorf("acquire failed: %v", err)
				return
			}
			n := current.Add(1)
			for {
				prev := maxSeen.Load()
				if n <= prev || maxSeen.CompareAndSwap(prev, n) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			current.Add(-1)
			release()
		}()
	}
	wg.Wait()

	if got := maxSeen.Load(); got > 2 {
		t.Fatalf("max concurrent probes per host = %d, want <= 2", got)
	}
	lim.mu.Lock()
	remaining := len(lim.slots)
	lim.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected host limiter map to be empty after release, got %d", remaining)
	}

	// Verify canceled context releases ref cleanly without blocking.
	r1, _ := lim.acquire(context.Background(), "slow.example")
	r2, _ := lim.acquire(context.Background(), "slow.example")
	cancelCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := lim.acquire(cancelCtx, "slow.example"); err == nil {
		t.Fatalf("expected timeout error when host slots saturated")
	}
	r1()
	r2()
	lim.mu.Lock()
	remaining = len(lim.slots)
	lim.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected host limiter cleanup after canceled acquire, got %d", remaining)
	}
}

func TestTestNodeRejects4xxAnd5xx(t *testing.T) {
	cfg := `{
		"log": {"loglevel": "error"},
		"policy": {"levels": {"0": {"handshake": 5}}},
		"inbounds": [],
		"outbounds": [
			{"tag": "test-proxy", "protocol": "freedom", "settings": {}}
		]
	}`

	for _, code := range []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable} {
		code := code
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		raw, err := TestNode(cfg, srv.URL, 3000)
		srv.Close()
		if err != nil {
			t.Fatalf("TestNode(%d) returned Go error: %v", code, err)
		}
		var res nodeTestResult
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal TestNode(%d): %v", code, err)
		}
		if res.LatencyMs != -1 || res.StatusCode != code || res.Error == "" {
			t.Fatalf("TestNode(%d) = %+v, want LatencyMs=-1, StatusCode=%d, non-empty Error", code, res, code)
		}
	}
}

func TestXraySchemaFreedomFirewallAndUDPDNSHijack(t *testing.T) {
	cfg := `{
		"log": {"loglevel": "warning", "access": "none"},
		"policy": {
			"levels": {
				"0": {"handshake": 4, "connIdle": 90, "uplinkOnly": 1, "downlinkOnly": 2, "bufferSize": 64},
				"1": {"handshake": 4, "connIdle": 180, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64}
			},
			"system": {"statsInboundUplink": false, "statsInboundDownlink": false, "statsOutboundUplink": true, "statsOutboundDownlink": true}
		},
		"fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 4096}],
		"inbounds": [
			{"tag": "tun-in", "protocol": "tun", "settings": {"name": "utun99", "MTU": 1400, "userLevel": 1}}
		],
		"outbounds": [
			{"tag": "proxy-0", "protocol": "freedom", "settings": {}},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "freedom", "settings": {"firewall": [{"action": "block", "delay": "0", "logLevel": "none"}]}},
			{"tag": "dns-out", "protocol": "dns", "settings": {"rules": [{"action": "hijack", "qType": "1,28"}, {"action": "direct"}]}}
		],
		"routing": {
			"domainStrategy": "IPIfNonMatch",
			"rules": [
				{"ruleTag": "dns-hijack", "inboundTag": ["tun-in"], "network": "udp", "port": "53", "outboundTag": "dns-out"},
				{"ruleTag": "lan-bypass", "ip": ["192.168.0.0/16", "fc00::/7", "fe80::/10"], "outboundTag": "direct"},
				{"ruleTag": "apple-ota-apns", "domain": ["domain:push.apple.com", "domain:time.apple.com"], "outboundTag": "direct"},
				{"ruleTag": "apns-ports", "network": "tcp", "port": "2197,5223", "outboundTag": "direct"},
				{"ruleTag": "apns-ip", "ip": ["17.0.0.0/8"], "outboundTag": "direct"},
				{"ruleTag": "allowlist-bypass", "domain": ["domain:example.org"], "outboundTag": "proxy-0"},
				{"ruleTag": "speedtest-allow", "domain": ["domain:speedtest.net"], "outboundTag": "proxy-0"},
				{"ruleTag": "adblock", "domain": ["domain:doubleclick.net"], "outboundTag": "block"},
				{"ruleTag": "custom-block-0", "domain": ["domain:ads.invalid"], "outboundTag": "block"},
				{"ruleTag": "default-proxy", "network": "tcp,udp", "outboundTag": "proxy-0"}
			]
		}
	}`
	if err := CheckConfig(cfg); err != nil {
		t.Fatalf("CheckConfig(v26 freedom firewall + UDP dns-hijack) failed: %v", err)
	}
}

func TestLiveModePreservesRulesAndKeepsBalancerWired(t *testing.T) {
	// 1. Verify global mode preserves all required safety/bypass/block rules.
	for _, tc := range []struct {
		ruleTag     string
		outboundTag string
	}{
		{"apple-ota-apns", "direct"},
		{"apns-ports", "direct"},
		{"apns-ip", "direct"},
		{"lan-bypass", "direct"},
		{"allowlist-bypass", "proxy-a"},
		{"speedtest-allow", "proxy-a"},
		{"adblock", "block"},
		{"custom-block-0", "block"},
	} {
		if !shouldPreserveRuleInGlobalMode(tc.ruleTag, tc.outboundTag) {
			t.Fatalf("shouldPreserveRuleInGlobalMode(%q, %q) = false, want true", tc.ruleTag, tc.outboundTag)
		}
	}

	// 2. Start engine with leastPing balancer and verify pinning + mode transitions keep balancer wired.
	cfg := `{
		"log": {"loglevel": "error"},
		"burstObservatory": {
			"subjectSelector": ["proxy-a", "proxy-b"],
			"pingConfig": {
				"destination": "https://www.gstatic.com/generate_204",
				"interval": "10m",
				"sampling": 1,
				"timeout": "1s"
			}
		},
		"inbounds": [],
		"outbounds": [
			{"tag": "proxy-a", "protocol": "freedom", "settings": {}},
			{"tag": "proxy-b", "protocol": "freedom", "settings": {}},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "freedom", "settings": {"firewall": [{"action": "block", "delay": "0", "logLevel": "none"}]}}
		],
		"routing": {
			"domainStrategy": "IPIfNonMatch",
			"balancers": [
				{"tag": "proxy", "selector": ["proxy-a", "proxy-b"], "strategy": {"type": "leastPing"}, "fallbackTag": "proxy-a"}
			],
			"rules": [
				{"ruleTag": "lan-bypass", "ip": ["192.168.0.0/16"], "outboundTag": "direct"},
				{"ruleTag": "apple-ota-apns", "domain": ["domain:push.apple.com"], "outboundTag": "direct"},
				{"ruleTag": "apns-ports", "network": "tcp", "port": "2197,5223", "outboundTag": "direct"},
				{"ruleTag": "apns-ip", "ip": ["17.0.0.0/8"], "outboundTag": "direct"},
				{"ruleTag": "allowlist-bypass", "domain": ["domain:allow.example"], "balancerTag": "proxy"},
				{"ruleTag": "speedtest-allow", "domain": ["domain:speedtest.net"], "balancerTag": "proxy"},
				{"ruleTag": "adblock", "domain": ["domain:ads.example"], "outboundTag": "block"},
				{"ruleTag": "custom-block-0", "domain": ["domain:block.example"], "outboundTag": "block"},
				{"ruleTag": "default-proxy", "network": "tcp,udp", "balancerTag": "proxy"}
			]
		}
	}`
	if err := Start(cfg, -1); err != nil {
		t.Fatalf("Start(): %v", err)
	}
	defer func() { _ = Stop() }()

	if sel, err := globalEngine.selectOutbound("proxy-b"); err != nil || sel != "proxy-b" {
		t.Fatalf("selectOutbound(proxy-b) = %q, %v", sel, err)
	}

	if mode, err := globalEngine.setMode("global"); err != nil || mode != "global" {
		t.Fatalf("setMode(global) = %q, %v", mode, err)
	}
	globalEngine.mu.Lock()
	rGlobal := globalEngine.instance.Router
	globalEngine.mu.Unlock()
	if ov, err := rGlobal.GetOverrideTarget("proxy"); err != nil || ov != "proxy-b" {
		t.Fatalf("expected balancer override proxy-b after global switch, got %q (%v)", ov, err)
	}
	globalRules := map[string]bool{}
	for _, r := range rGlobal.ListRule() {
		globalRules[r.GetRuleTag()] = true
	}
	for _, want := range []string{"lan-bypass", "apple-ota-apns", "apns-ports", "apns-ip", "allowlist-bypass", "speedtest-allow", "adblock", "custom-block-0", "global-proxy"} {
		if !globalRules[want] {
			t.Fatalf("global mode missing rule %q (got %v)", want, globalRules)
		}
	}

	if mode, err := globalEngine.setMode("direct"); err != nil || mode != "direct" {
		t.Fatalf("setMode(direct) = %q, %v", mode, err)
	}
	if mode, err := globalEngine.setMode("rule"); err != nil || mode != "rule" {
		t.Fatalf("setMode(rule) = %q, %v", mode, err)
	}
	// Switching back to auto MUST clear the balancer override cleanly.
	if sel, err := globalEngine.selectOutbound("auto"); err != nil || sel != "proxy" {
		t.Fatalf("selectOutbound(auto) = %q, %v", sel, err)
	}
	globalEngine.mu.Lock()
	rRule := globalEngine.instance.Router
	globalEngine.mu.Unlock()
	if ov, err := rRule.GetOverrideTarget("proxy"); err != nil || ov != "" {
		t.Fatalf("expected cleared balancer override after auto, got %q (%v)", ov, err)
	}
	ruleTags := map[string]bool{}
	for _, r := range rRule.ListRule() {
		ruleTags[r.GetRuleTag()] = true
	}
	for _, want := range []string{"lan-bypass", "apple-ota-apns", "apns-ports", "apns-ip", "allowlist-bypass", "speedtest-allow", "adblock", "custom-block-0", "default-proxy"} {
		if !ruleTags[want] {
			t.Fatalf("rule mode failed to restore %q (got %v)", want, ruleTags)
		}
	}
}

func TestMemoryPolicyDefaultsAndCircularRingBuffers(t *testing.T) {
	prevLimit := debug.SetMemoryLimit(-1)
	prevGC := debug.SetGCPercent(-1)
	defer func() {
		debug.SetMemoryLimit(prevLimit)
		debug.SetGCPercent(prevGC)
	}()

	applyMemoryPolicy(0, 0)
	if got := debug.SetMemoryLimit(-1); got != int64(28<<20) {
		t.Fatalf("default memory limit = %d, want %d", got, int64(28<<20))
	}
	if got := debug.SetGCPercent(-1); got != 25 {
		t.Fatalf("default GOGC = %d, want 25", got)
	}

	applyMemoryPolicy(128, 50)
	if got := debug.SetMemoryLimit(-1); got != int64(128<<20) {
		t.Fatalf("TrollStore memory limit = %d, want %d", got, int64(128<<20))
	}
	if got := debug.SetGCPercent(-1); got != 50 {
		t.Fatalf("TrollStore GOGC = %d, want 50", got)
	}

	// Verify circular log ring handles resize down/up, clear, and exact Since() deltas.
	rb := newLogRingBuffer(50)
	for i := 1; i <= 120; i++ {
		rb.Append(logLevelInfo, fmt.Sprintf("line-%d", i))
	}
	rb.SetMaxLines(60)
	entries, lastSeq := rb.Since(0)
	if lastSeq != 120 || len(entries) != 50 || entries[0].Message != "line-71" || entries[49].Message != "line-120" {
		t.Fatalf("unexpected resized ring: last=%d len=%d", lastSeq, len(entries))
	}
	empty, eqSeq := rb.Since(120)
	if len(empty) != 0 || eqSeq != 120 || empty == nil {
		t.Fatalf("expected non-nil empty delta at cursor=lastSeq, got %v %d", empty, eqSeq)
	}
	rb.Clear()
	cleared, clrSeq := rb.Since(0)
	if len(cleared) != 0 || clrSeq != 120 || cleared == nil {
		t.Fatalf("expected cleared ring with preserved seq 120, got len=%d seq=%d", len(cleared), clrSeq)
	}
}

func TestLayer3MemoryScavengerFootprintAndDefaults(t *testing.T) {
	prevLimit := debug.SetMemoryLimit(-1)
	prevGC := debug.SetGCPercent(-1)
	defer func() {
		debug.SetMemoryLimit(prevLimit)
		debug.SetGCPercent(prevGC)
	}()

	applyMemoryPolicy(-1, -1)
	if got := debug.SetMemoryLimit(-1); got != int64(28<<20) {
		t.Fatalf("default memory limit for negative input = %d, want %d", got, int64(28<<20))
	}
	if got := debug.SetGCPercent(-1); got != 25 {
		t.Fatalf("default GOGC for negative input = %d, want 25", got)
	}

	if cur := currentMemoryBytes(); cur <= 0 {
		t.Fatalf("currentMemoryBytes() = %d, want > 0", cur)
	}

	const limit = uint64(28 << 20)
	// Below both idle heap threshold and footprint limit: no scavenge.
	if shouldScavengeMemory(256<<10, limit-1, limit) {
		t.Fatalf("expected no scavenge when heapFree=256KiB and physical=limit-1")
	}
	// At or above footprint limit with small heapFree: must trigger scavenge.
	if !shouldScavengeMemory(256<<10, limit, limit) {
		t.Fatalf("expected scavenge when physical == limit even with small heapFree")
	}
	if !shouldScavengeMemory(1<<10, limit+1, limit) {
		t.Fatalf("expected scavenge when physical > limit even with small heapFree")
	}
	// Disabled limit relies solely on idle heap threshold.
	if shouldScavengeMemory(256<<10, limit*2, 0) {
		t.Fatalf("expected no scavenge when limitBytes == 0 and heapFree is small")
	}
	if !shouldScavengeMemory(idleHeapThresholdByte+1, 0, 0) {
		t.Fatalf("expected scavenge when limitBytes == 0 and heapFree exceeds idle threshold")
	}

	// Non-Darwin/non-cgo stub reports unavailable; Darwin reports a positive footprint.
	if phys, ok := darwinPhysFootprintBytes(); ok {
		if phys == 0 {
			t.Fatalf("darwinPhysFootprintBytes() returned ok=true with 0 bytes")
		}
	} else if phys != 0 {
		t.Fatalf("darwinPhysFootprintBytes() returned ok=false with non-zero bytes=%d", phys)
	}

	// Scavenger lifecycle guards.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopDisabled := startMemoryScavenger(ctx, 0)
	stopDisabled()
	stopActive := startMemoryScavenger(ctx, 28)
	stopActive()
}

func TestLayer4InPlaceHotReloadPreservesInstanceAndFakeDNS(t *testing.T) {
	cfgA := `{
		"log": {"loglevel": "warning", "access": "none"},
		"stats": {},
		"policy": {
			"levels": {
				"0": {"handshake": 5, "connIdle": 90, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64},
				"1": {"handshake": 5, "connIdle": 180, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64}
			}
		},
		"fakeDns": {"ipPool": "198.18.0.0/15", "poolSize": 65535},
		"dns": {"servers": ["fakedns"]},
		"inbounds": [],
		"outbounds": [
			{"tag": "proxy-a", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1081}},
			{"tag": "proxy-b", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1082}},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "blackhole", "settings": {}},
			{"tag": "dns-out", "protocol": "dns", "settings": {"userLevel": 0}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"port": "53", "ruleTag": "dns-hijack", "outboundTag": "dns-out"},
				{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "proxy-a"}
			]
		}
	}`
	if err := Start(cfgA, -1); err != nil {
		t.Fatalf("Start(cfgA): %v", err)
	}
	defer func() { _ = Stop() }()

	instBefore := globalEngine.getActiveInstance()
	if instBefore == nil {
		t.Fatalf("expected active instance after Start(cfgA)")
	}
	if instBefore.FakeDNS == nil {
		t.Fatalf("expected FakeDNS engine to be initialized")
	}
	fakeIPs := instBefore.FakeDNS.GetFakeIPForDomain("example.org")
	if len(fakeIPs) == 0 {
		t.Fatalf("expected FakeDNS to allocate at least one IP for example.org")
	}
	fakeIP := fakeIPs[0]
	if got := instBefore.FakeDNS.GetDomainFromFakeDNS(fakeIP); got != "example.org" {
		t.Fatalf("FakeDNS reverse lookup before reload = %q, want example.org", got)
	}

	// Same structural fields (with lowercase "fakedns" and reordered policy keys),
	// but replaces proxy-a with proxy-c, updates proxy-b port, and updates dns-out userLevel.
	cfgB := `{
		"stats": {},
		"log": {"access": "none", "loglevel": "warning"},
		"fakedns": {"poolSize": 65535, "ipPool": "198.18.0.0/15"},
		"dns": {"servers": ["fakedns"]},
		"policy": {
			"levels": {
				"1": {"bufferSize": 64, "downlinkOnly": 5, "uplinkOnly": 2, "connIdle": 180, "handshake": 5},
				"0": {"bufferSize": 64, "downlinkOnly": 5, "uplinkOnly": 2, "connIdle": 90, "handshake": 5}
			}
		},
		"inbounds": [],
		"outbounds": [
			{"tag": "proxy-c", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1083}},
			{"tag": "proxy-b", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1099}},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "blackhole", "settings": {}},
			{"tag": "dns-out", "protocol": "dns", "settings": {"userLevel": 1}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"port": "53", "ruleTag": "dns-hijack", "outboundTag": "dns-out"},
				{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "proxy-c"}
			]
		}
	}`
	if err := Reload(cfgB, -1); err != nil {
		t.Fatalf("Reload(cfgB): %v", err)
	}

	instAfter := globalEngine.getActiveInstance()
	if instAfter != instBefore {
		t.Fatalf("expected in-place reload to preserve *core.Instance pointer: before=%p after=%p", instBefore, instAfter)
	}
	if got := instAfter.FakeDNS.GetDomainFromFakeDNS(fakeIP); got != "example.org" {
		t.Fatalf("FakeDNS mapping lost across in-place reload: got %q, want example.org", got)
	}
	if instAfter.Outbound.GetHandler("proxy-c") == nil {
		t.Fatalf("expected proxy-c outbound after in-place reload")
	}
	if instAfter.Outbound.GetHandler("proxy-a") != nil {
		t.Fatalf("expected obsolete proxy-a outbound to be removed after in-place reload")
	}
	if instAfter.Outbound.GetHandler("dns-out") == nil {
		t.Fatalf("expected updated dns-out outbound to remain present after in-place reload")
	}
	if got := globalEngine.status().SelectedTag; got != "proxy-c" {
		t.Fatalf("SelectedTag after in-place reload = %q, want proxy-c", got)
	}

	globalEngine.mu.Lock()
	td := globalEngine.dispatcher
	globalEngine.mu.Unlock()
	if td != nil {
		if _, ok := td.getOutboundMeta("proxy-c"); !ok {
			t.Fatalf("expected trackingDispatcher metadata to contain proxy-c")
		}
		if _, ok := td.getOutboundMeta("proxy-a"); ok {
			t.Fatalf("expected trackingDispatcher metadata to drop proxy-a")
		}
	}

	// Pre-mutation failure (duplicate ruleTag) must fail cleanly without disturbing the live instance.
	cfgBadRule := strings.Replace(cfgB, `"default-proxy"`, `"dns-hijack"`, 1)
	if err := Reload(cfgBadRule, -1); err == nil {
		t.Fatalf("expected error reloading config with duplicate ruleTag")
	}
	if globalEngine.getActiveInstance() != instBefore {
		t.Fatalf("expected live instance pointer unchanged after pre-mutation reload failure")
	}
	if got := instBefore.FakeDNS.GetDomainFromFakeDNS(fakeIP); got != "example.org" {
		t.Fatalf("expected FakeDNS mapping unchanged after pre-mutation reload failure, got %q", got)
	}
}

func TestLayer4FullReloadRuntimeRollback(t *testing.T) {
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied port: %v", err)
	}
	defer occupiedLn.Close()
	occupiedPort := occupiedLn.Addr().(*net.TCPAddr).Port

	cfgA := testEngineConfigJSON()
	if err := Start(cfgA, -1); err != nil {
		t.Fatalf("Start(cfgA): %v", err)
	}
	defer func() { _ = Stop() }()

	if got := globalEngine.status().SelectedTag; got != "proxy-a" {
		t.Fatalf("initial SelectedTag = %q, want proxy-a", got)
	}

	// Structural change (new inbound) bound to an already-occupied port passes
	// serial.LoadJSONConfig and core.New, then fails at server.Start().
	cfgBadBind := fmt.Sprintf(`{
		"log": {"loglevel": "warning", "access": "none"},
		"stats": {},
		"policy": {
			"levels": {"0": {"handshake": 5, "connIdle": 60, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64}}
		},
		"inbounds": [
			{"tag": "conflict-in", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"udp": false}}
		],
		"outbounds": [
			{"tag": "proxy-x", "protocol": "freedom", "settings": {}},
			{"tag": "direct", "protocol": "freedom", "settings": {}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "proxy-x"}
			]
		}
	}`, occupiedPort)

	if err := Reload(cfgBadBind, -1); err == nil {
		t.Fatalf("Reload(cfgBadBind) expected bind failure error, got nil")
	}
	if !IsRunning() || globalEngine.getActiveInstance() == nil {
		t.Fatalf("expected engine to roll back to previous healthy instance after server.Start failure")
	}
	if got := globalEngine.status().SelectedTag; got != "proxy-a" {
		t.Fatalf("SelectedTag after rollback = %q, want proxy-a", got)
	}
	if inst := globalEngine.getActiveInstance(); inst.Outbound.GetHandler("proxy-a") == nil || inst.Outbound.GetHandler("proxy-x") != nil {
		t.Fatalf("expected rolled-back instance outbounds to match cfgA")
	}
}

func TestLayer4SelectiveWARPPreservedAcrossSelectAndGlobalMode(t *testing.T) {
	cfg := `{
		"log": {"loglevel": "warning", "access": "none"},
		"stats": {},
		"policy": {
			"levels": {"0": {"handshake": 5, "connIdle": 60, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64}}
		},
		"inbounds": [],
		"outbounds": [
			{"tag": "proxy-a", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1081}},
			{"tag": "proxy-b", "protocol": "freedom", "settings": {}},
			{"tag": "warp-proxy", "protocol": "freedom", "settings": {}},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "blackhole", "settings": {}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"domain": ["domain:openai.com"], "ruleTag": "selective-warp", "outboundTag": "warp-proxy"},
				{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "proxy-a"}
			]
		}
	}`
	if err := Start(cfg, -1); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = Stop() }()

	if _, err := globalEngine.selectOutbound("proxy-b"); err != nil {
		t.Fatalf("selectOutbound(proxy-b): %v", err)
	}

	pickDomain := func(domain string) (ruleTag, outboundTag string) {
		t.Helper()
		inst := globalEngine.getActiveInstance()
		rc := &routing_session.Context{
			Ctx: context.Background(),
			Outbound: &session.Outbound{
				Target: xnet.TCPDestination(xnet.DomainAddress(domain), 443),
			},
			Content: &session.Content{SkipDNSResolve: true},
		}
		r, err := inst.Router.PickRoute(rc)
		if err != nil {
			t.Fatalf("PickRoute(%s): %v", domain, err)
		}
		return r.GetRuleTag(), r.GetOutboundTag()
	}

	if rt, ot := pickDomain("api.openai.com"); rt != "selective-warp" || ot != "warp-proxy" {
		t.Fatalf("after selectOutbound: openai route = (%q, %q), want (selective-warp, warp-proxy)", rt, ot)
	}
	if rt, ot := pickDomain("example.com"); rt != "default-proxy" || ot != "proxy-b" {
		t.Fatalf("after selectOutbound: example route = (%q, %q), want (default-proxy, proxy-b)", rt, ot)
	}

	if !shouldPreserveRuleInGlobalMode("selective-warp", "warp-proxy") {
		t.Fatalf("expected shouldPreserveRuleInGlobalMode(selective-warp, warp-proxy) == true")
	}
	if _, err := globalEngine.setMode("global"); err != nil {
		t.Fatalf("setMode(global): %v", err)
	}
	if rt, ot := pickDomain("api.openai.com"); rt != "selective-warp" || ot != "warp-proxy" {
		t.Fatalf("in global mode: openai route = (%q, %q), want (selective-warp, warp-proxy)", rt, ot)
	}
	if rt, ot := pickDomain("example.com"); rt != "global-proxy" || ot != "proxy-b" {
		t.Fatalf("in global mode: example route = (%q, %q), want (global-proxy, proxy-b)", rt, ot)
	}
}

func TestLayer4IPCNetworkReset(t *testing.T) {
	prevTmpDir := os.Getenv("TMPDIR")
	prevAsset := os.Getenv("XRAY_LOCATION_ASSET")
	t.Cleanup(func() {
		_ = os.Setenv("TMPDIR", prevTmpDir)
		_ = os.Setenv("XRAY_LOCATION_ASSET", prevAsset)
	})

	// Earlier tests may leave TMPDIR pointing at a cleaned-up t.TempDir(); allocate directly under /tmp.
	tmpDir, err := os.MkdirTemp("/tmp", "xz-l4-base-")
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	sockDir, err := os.MkdirTemp("/tmp", "xz-l4-")
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "c.sock")

	const secret = "layer4-ipc-secret-0123456789abcdef0123456789abcdef"
	opts := &SetupOptions{
		BasePath:          tmpDir,
		WorkingPath:       filepath.Join(tmpDir, "working"),
		TempPath:          filepath.Join(tmpDir, "temp"),
		AssetPath:         filepath.Join(tmpDir, "working"),
		IPCSocketPath:     sockPath,
		IPCSecret:         secret,
		LogMaxLines:       100,
		GCPercent:         50,
		CrashReportSource: "test-l4",
	}
	if err := Setup(opts); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if err := StartIPCServer(); err != nil {
		t.Fatalf("StartIPCServer: %v", err)
	}
	defer StopIPCServer()

	respBytes, err := IPCRequest("POST", "/v1/network/reset", "{}")
	if err != nil {
		t.Fatalf("IPC POST /v1/network/reset: %v", err)
	}
	var resp struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(respBytes, &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected /v1/network/reset response: %s (%v)", string(respBytes), err)
	}

	rawClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	getReq, _ := http.NewRequest(http.MethodGet, "http://unix/v1/network/reset", nil)
	getReq.Header.Set("Authorization", "Bearer "+secret)
	getResp, err := rawClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET /v1/network/reset: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/network/reset status = %d, want 405", getResp.StatusCode)
	}
}

func TestLayer4ProxyHostLimiterAndJitterWeightedScore(t *testing.T) {
	// 1. Verify proxyHost extraction precedence and normalization.
	cfg := `{
		"outbounds": [
			{
				"tag": "ws-hdr",
				"protocol": "vless",
				"settings": {"address": "addr.example.com", "port": 443},
				"streamSettings": {
					"wsSettings": {"host": "ws-host.example.com", "headers": {"host": "WS-Header.Workers.Dev:443"}},
					"xhttpSettings": {"host": "xhttp.example.com"},
					"tlsSettings": {"serverName": "tls.example.com"}
				}
			},
			{
				"tag": "ws-host",
				"protocol": "vless",
				"settings": {"address": "addr.example.com"},
				"streamSettings": {
					"wsSettings": {"host": "ws-only.workers.dev."},
					"tlsSettings": {"serverName": "tls.example.com"}
				}
			},
			{
				"tag": "xhttp-host",
				"protocol": "vless",
				"settings": {"address": "addr.example.com"},
				"streamSettings": {
					"xhttpSettings": {"host": "xhttp.workers.dev"},
					"httpupgradeSettings": {"host": "hup.workers.dev"}
				}
			},
			{
				"tag": "hup-host",
				"protocol": "vless",
				"settings": {"address": "addr.example.com"},
				"streamSettings": {
					"httpupgradeSettings": {"host": "hup.workers.dev"},
					"tlsSettings": {"serverName": "tls.example.com"}
				}
			},
			{
				"tag": "tls-sni",
				"protocol": "vless",
				"settings": {"address": "addr.example.com"},
				"streamSettings": {
					"tlsSettings": {"serverName": "TLS.Example.Com"},
					"realitySettings": {"serverName": "reality.example.com"}
				}
			},
			{
				"tag": "reality-sni",
				"protocol": "vless",
				"settings": {"address": "addr.example.com"},
				"streamSettings": {
					"realitySettings": {"serverName": "Reality.Example.Com"}
				}
			},
			{
				"tag": "wg-endpoint",
				"protocol": "wireguard",
				"settings": {"peers": [{"endpoint": "[2606:4700:d0::a29f:c001]:2408"}]}
			},
			{
				"tag": "vnext-addr",
				"protocol": "vmess",
				"settings": {"vnext": [{"address": "vnext.example.com"}]}
			},
			{
				"tag": "servers-addr",
				"protocol": "trojan",
				"settings": {"servers": [{"address": "srv.example.com"}]}
			}
		]
	}`
	meta, err := parseConfigMetadata(cfg)
	if err != nil {
		t.Fatalf("parseConfigMetadata: %v", err)
	}
	wantHosts := map[string]string{
		"ws-hdr":       "ws-header.workers.dev",
		"ws-host":      "ws-only.workers.dev",
		"xhttp-host":   "xhttp.workers.dev",
		"hup-host":     "hup.workers.dev",
		"tls-sni":      "tls.example.com",
		"reality-sni":  "reality.example.com",
		"wg-endpoint":  "2606:4700:d0::a29f:c001",
		"vnext-addr":   "vnext.example.com",
		"servers-addr": "srv.example.com",
	}
	for tag, want := range wantHosts {
		if got := meta.outboundMeta[tag].proxyHost; got != want {
			t.Fatalf("proxyHost[%s] = %q, want %q", tag, got, want)
		}
	}

	// 2. Verify globalHostLimiter keys on proxyHost rather than target.Hostname().
	const workerHost = "worker-cap.example.workers.dev"
	targetURL, _ := url.Parse("http://cp.cloudflare.com/generate_204")
	rel1, err := globalHostLimiter.acquire(context.Background(), workerHost)
	if err != nil {
		t.Fatalf("acquire slot 1: %v", err)
	}
	rel2, err := globalHostLimiter.acquire(context.Background(), workerHost)
	if err != nil {
		rel1()
		t.Fatalf("acquire slot 2: %v", err)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	res := probeOutboundHTTPDetailedWithHost(shortCtx, nil, "proxy-worker", workerHost, targetURL, 200*time.Millisecond, false)
	rel2()
	rel1()
	if res.LatencyMs != -1 || !strings.Contains(res.Error, context.DeadlineExceeded.Error()) {
		t.Fatalf("expected probe to block on proxyHost limiter (%q), got %+v", workerHost, res)
	}

	// Fallback to target hostname when proxyHost is absent.
	if got := resolveProbeHostKey(nil, "unknown-tag", "", targetURL); got != "cp.cloudflare.com" {
		t.Fatalf("fallback resolveProbeHostKey = %q, want cp.cloudflare.com", got)
	}

	// 3. Verify unsorted consecutive jitter & Median + 2*Jitter + 5*Loss%.
	scoreAll := computeJitterWeightedScore([]int{100, 20, 100, 20}, 4)
	if scoreAll.MedianMs != 60 || scoreAll.JitterMs != 80 || scoreAll.LossPercent != 0 || scoreAll.Score != 220 {
		t.Fatalf("computeJitterWeightedScore([100,20,100,20], 4) = %+v, want median=60 jitter=80 loss=0 score=220", scoreAll)
	}
	scoreLoss := computeJitterWeightedScore([]int{100, 20, -1, 100}, 4)
	if scoreLoss.MedianMs != 100 || scoreLoss.JitterMs != 80 || scoreLoss.LossPercent != 25 || scoreLoss.Score != 385 {
		t.Fatalf("computeJitterWeightedScore([100,20,-1,100], 4) = %+v, want median=100 jitter=80 loss=25 score=385", scoreLoss)
	}
	scoreEmpty := computeJitterWeightedScore(nil, 4)
	if scoreEmpty.MedianMs != -1 || scoreEmpty.LossPercent != 100 || scoreEmpty.Score != -1 {
		t.Fatalf("computeJitterWeightedScore(nil, 4) = %+v, want median=-1 loss=100 score=-1", scoreEmpty)
	}

	// 4. Verify live 4-probe helper against local HTTP 204 server.
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()

	if err := Start(testEngineConfigJSON(), -1); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = Stop() }()

	inst := globalEngine.getActiveInstance()
	liveScore := probeOutboundQuality(context.Background(), inst, "proxy-b", probeSrv.URL, 0)
	if liveScore.MedianMs < 1 || liveScore.LossPercent != 0 || liveScore.Score < float64(liveScore.MedianMs) {
		t.Fatalf("unexpected live probeOutboundQuality score: %+v", liveScore)
	}
}

func startCountingUDPServer(t *testing.T, answerIP net.IP, hits *atomic.Int32) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket udp4: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pkt := make([]byte, 2048)
		for {
			n, addr, rErr := pc.ReadFrom(pkt)
			if rErr != nil {
				return
			}
			hits.Add(1)
			var req dnsmessage.Message
			if uErr := req.Unpack(pkt[:n]); uErr != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			var answers []dnsmessage.Resource
			if q.Type == dnsmessage.TypeA && answerIP.To4() != nil {
				var ip4 [4]byte
				copy(ip4[:], answerIP.To4())
				answers = append(answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Name,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AResource{A: ip4},
				})
			}
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 req.ID,
					Response:           true,
					RecursionDesired:   true,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeSuccess,
				},
				Questions: []dnsmessage.Question{q},
				Answers:   answers,
			}
			if packed, pErr := resp.Pack(); pErr == nil {
				_, _ = pc.WriteTo(packed, addr)
			}
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	return port, func() {
		_ = pc.Close()
		<-done
	}
}

func TestFakeDNSPriorityWithSkipFallbackSpeedtest(t *testing.T) {
	var speedtestHits atomic.Int32
	var remoteHits atomic.Int32
	speedtestPort, closeSpeedtest := startCountingUDPServer(t, net.ParseIP("203.0.113.42"), &speedtestHits)
	defer closeSpeedtest()
	remotePort, closeRemote := startCountingUDPServer(t, net.ParseIP("198.51.100.99"), &remoteHits)
	defer closeRemote()

	cfg := fmt.Sprintf(`{
		"log": {"loglevel": "warning", "access": "none"},
		"fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 4096}],
		"dns": {
			"tag": "dns-internal",
			"queryStrategy": "UseIPv4",
			"serveStale": true,
			"serveExpiredTTL": 300,
			"disableFallbackIfMatch": true,
			"servers": [
				{
					"address": "udp+local://127.0.0.1:%d",
					"tag": "dns-speedtest",
					"domains": ["domain:ipwho.is", "domain:speedtest.net"],
					"skipFallback": true
				},
				"fakedns",
				{
					"address": "udp+local://127.0.0.1:%d",
					"tag": "dns-remote"
				}
			]
		},
		"inbounds": [],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom", "settings": {}}
		]
	}`, speedtestPort, remotePort)

	if err := CheckConfig(cfg); err != nil {
		t.Fatalf("CheckConfig: %v", err)
	}
	pbConfig, err := confserial.LoadJSONConfig(strings.NewReader(cfg))
	if err != nil {
		t.Fatalf("LoadJSONConfig: %v", err)
	}
	server, err := core.New(pbConfig)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	defer func() { _ = server.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Unmatched domain must bypass dns-speedtest and resolve immediately from FakeDNS (198.18.0.0/15).
	_, fakePool, err := net.ParseCIDR("198.18.0.0/15")
	if err != nil {
		t.Fatalf("ParseCIDR: %v", err)
	}
	ips, _, err := server.DNS.LookupIP(ctx, "videotolink.net", dnstypes.IPOption{
		IPv4Enable: true,
		IPv6Enable: false,
		FakeEnable: true,
	})
	if err != nil {
		t.Fatalf("LookupIP(videotolink.net): %v", err)
	}
	if len(ips) == 0 || !fakePool.Contains(ips[0]) {
		t.Fatalf("LookupIP(videotolink.net) = %v, want FakeDNS IP in 198.18.0.0/15", ips)
	}
	if got := speedtestHits.Load(); got != 0 {
		t.Fatalf("dns-speedtest was unexpectedly queried %d time(s) for unmatched domain videotolink.net", got)
	}
	if got := remoteHits.Load(); got != 0 {
		t.Fatalf("dns-remote was unexpectedly queried %d time(s) for videotolink.net with FakeEnable=true", got)
	}

	// 2. Protected domain (ipwho.is) must match dns-speedtest and must not hit FakeDNS or dns-remote.
	probeIPs, _, err := server.DNS.LookupIP(ctx, "ipwho.is", dnstypes.IPOption{
		IPv4Enable: true,
		IPv6Enable: false,
		FakeEnable: true,
	})
	if err != nil {
		t.Fatalf("LookupIP(ipwho.is): %v", err)
	}
	if len(probeIPs) == 0 || !probeIPs[0].Equal(net.ParseIP("203.0.113.42")) {
		t.Fatalf("LookupIP(ipwho.is) = %v, want [203.0.113.42] from dns-speedtest", probeIPs)
	}
	if got := speedtestHits.Load(); got == 0 {
		t.Fatalf("expected dns-speedtest to be queried for ipwho.is, got 0 hits")
	}
	if got := remoteHits.Load(); got != 0 {
		t.Fatalf("dns-remote was unexpectedly queried %d time(s) for ipwho.is (disableFallbackIfMatch=true)", got)
	}
}

func TestConcurrentTestNodeAndReloadNoDeadlock(t *testing.T) {
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()

	cfg := testEngineConfigJSON()
	if err := Start(cfg, -1); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = Stop() }()

	// Verify resolveProbeHostKey skips globalEngine.getProxyHost for non-active instances.
	active := globalEngine.getActiveInstance()
	targetURL, _ := url.Parse("http://cp.cloudflare.com/generate_204")
	if got := resolveProbeHostKey(active, "proxy-a", "", targetURL); got != "127.0.0.1" {
		t.Fatalf("resolveProbeHostKey(active) = %q, want 127.0.0.1", got)
	}
	if got := resolveProbeHostKey(&core.Instance{}, "proxy-a", "", targetURL); got != "cp.cloudflare.com" {
		t.Fatalf("resolveProbeHostKey(ephemeral) = %q, want cp.cloudflare.com", got)
	}

	// Freedom outbound has empty proxyHost so it exercises resolveProbeHostKey under ephemeralTestMu.
	ephemeralCfg := `{
		"log": {"loglevel": "warning", "access": "none"},
		"outbounds": [{"tag": "test-proxy", "protocol": "freedom", "settings": {}}]
	}`

	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 15; i++ {
			raw, err := TestNode(ephemeralCfg, probeSrv.URL, 2000)
			if err != nil {
				errCh <- fmt.Errorf("TestNode iter %d: %w", i, err)
				return
			}
			var res nodeTestResult
			if err := json.Unmarshal(raw, &res); err != nil {
				errCh <- fmt.Errorf("unmarshal TestNode iter %d: %w", i, err)
				return
			}
			if res.LatencyMs < 1 || res.Error != "" {
				errCh <- fmt.Errorf("TestNode iter %d unexpected result: %+v", i, res)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 15; i++ {
			var err error
			if i%2 == 0 {
				err = Reload(cfg, -1)
			} else {
				err = Start(cfg, -1)
			}
			if err != nil {
				errCh <- fmt.Errorf("Reload/Start iter %d: %w", i, err)
				return
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for concurrent TestNode and Reload/Start (possible AB-BA deadlock)")
	}
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent error: %v", err)
	}
}

func TestComputeStructuralSignatureIncludesExtendedKeys(t *testing.T) {
	base := testEngineConfigJSON()
	baseSig, err := computeStructuralSignature(base)
	if err != nil {
		t.Fatalf("computeStructuralSignature(base): %v", err)
	}

	cases := map[string]any{
		"env":     map[string]any{"XRAY_TEST_ENV": "1"},
		"metrics": map[string]any{"tag": "metrics-out"},
		"geodata": map[string]any{"autoUpdate": true},
		"version": map[string]any{"min": "26.0.0"},
		"reverse": map[string]any{"bridges": []any{map[string]any{"tag": "bridge", "domain": "full:example.com"}}},
	}

	for key, val := range cases {
		t.Run(key, func(t *testing.T) {
			var root map[string]any
			if err := json.Unmarshal([]byte(base), &root); err != nil {
				t.Fatalf("unmarshal base: %v", err)
			}
			root[key] = val
			modified, err := json.Marshal(root)
			if err != nil {
				t.Fatalf("marshal modified: %v", err)
			}
			sig, err := computeStructuralSignature(string(modified))
			if err != nil {
				t.Fatalf("computeStructuralSignature(%s): %v", key, err)
			}
			if sig == baseSig {
				t.Fatalf("expected structural signature to change when %q is added (both %s)", key, sig)
			}
		})
	}
}

func TestReloadReplacingOrRemovingFirstOutboundKeepsDefaultHandler(t *testing.T) {
	cfgInitial := testEngineConfigJSON()
	if err := Start(cfgInitial, -1); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = Stop() }()

	instInitial := globalEngine.getActiveInstance()
	if def := instInitial.Outbound.GetDefaultHandler(); def == nil || def.Tag() != "proxy-a" {
		t.Fatalf("initial default outbound = %v, want proxy-a", def)
	}

	// 1. Replace (modify) the original first outbound in place; instance stays alive with non-nil default.
	cfgReplaced := strings.Replace(cfgInitial, `"port": 1`, `"port": 2`, 1)
	if err := Reload(cfgReplaced, -1); err != nil {
		t.Fatalf("Reload(replaced first outbound): %v", err)
	}
	instReplaced := globalEngine.getActiveInstance()
	if instReplaced != instInitial {
		t.Fatalf("expected in-place reload when updating proxy-a settings")
	}
	if def := instReplaced.Outbound.GetDefaultHandler(); def == nil || def.Tag() != "proxy-a" {
		t.Fatalf("default outbound after in-place replace = %v, want proxy-a", def)
	}

	// 2. Remove the original first outbound with NO catch-all rule via Reload;
	// must trigger full reload with non-nil default.
	cfgRemovedNoCatchAll := `{
		"log": {"loglevel": "warning", "access": "none"},
		"stats": {},
		"policy": {
			"levels": {"0": {"handshake": 5, "connIdle": 60, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64}},
			"system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}
		},
		"inbounds": [],
		"outbounds": [
			{"tag": "proxy-b", "protocol": "freedom", "settings": {}},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "freedom", "settings": {"firewall": [{"action": "block"}]}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"port": "123", "ruleTag": "ntp-direct", "outboundTag": "direct"},
				{"domain": ["full:example.com"], "ruleTag": "example-proxy", "outboundTag": "proxy-b"}
			]
		}
	}`
	if err := Reload(cfgRemovedNoCatchAll, -1); err != nil {
		t.Fatalf("Reload(removed first outbound without catch-all): %v", err)
	}
	instRemoved := globalEngine.getActiveInstance()
	if instRemoved == instInitial {
		t.Fatalf("expected full reload when original default outbound proxy-a was removed without catch-all rule")
	}
	if def := instRemoved.Outbound.GetDefaultHandler(); def == nil || def.Tag() != "proxy-b" {
		t.Fatalf("default outbound after removing proxy-a = %v, want proxy-b", def)
	}

	// 3. Direct guard check: reloadInPlaceLocked returns mutated=true + error if toRemove leaves default nil without catch-all.
	cfgDropProxyB := `{
		"log": {"loglevel": "warning", "access": "none"},
		"stats": {},
		"policy": {
			"levels": {"0": {"handshake": 5, "connIdle": 60, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64}},
			"system": {"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}
		},
		"inbounds": [],
		"outbounds": [
			{"tag": "proxy-c", "protocol": "freedom", "settings": {}},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "freedom", "settings": {"firewall": [{"action": "block"}]}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"port": "123", "ruleTag": "ntp-direct", "outboundTag": "direct"},
				{"domain": ["full:example.com"], "ruleTag": "example-proxy", "outboundTag": "proxy-c"}
			]
		}
	}`
	pbDrop, err := confserial.LoadJSONConfig(strings.NewReader(cfgDropProxyB))
	if err != nil {
		t.Fatalf("LoadJSONConfig(cfgDropProxyB): %v", err)
	}
	metaDrop, err := parseConfigMetadata(cfgDropProxyB)
	if err != nil {
		t.Fatalf("parseConfigMetadata(cfgDropProxyB): %v", err)
	}
	sigDrop, err := computeStructuralSignature(cfgDropProxyB)
	if err != nil {
		t.Fatalf("computeStructuralSignature(cfgDropProxyB): %v", err)
	}
	globalEngine.mu.Lock()
	mutated, guardErr := globalEngine.reloadInPlaceLocked(cfgDropProxyB, -1, pbDrop, metaDrop, sigDrop)
	globalEngine.mu.Unlock()
	if !mutated || guardErr == nil || !strings.Contains(guardErr.Error(), "default outbound became nil") {
		t.Fatalf("reloadInPlaceLocked(drop default) = (mutated=%v, err=%v), want (true, default outbound became nil)", mutated, guardErr)
	}
}

func TestQueuedProbesWaitInHostLimiterWithoutBurningTimeout(t *testing.T) {
	var (
		reqCount    atomic.Int32
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
	)
	bothInFlight := make(chan struct{})
	releaseSlow := make(chan struct{})
	var closeBothOnce sync.Once

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		if n <= urlTestMaxPerHost {
			if cur == urlTestMaxPerHost {
				closeBothOnce.Do(func() { close(bothInFlight) })
			}
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()

	if err := Start(testEngineConfigJSON(), -1); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = Stop() }()

	inst := globalEngine.getActiveInstance()
	targetURL, err := url.Parse(probeSrv.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	const sharedHost = "queued-wait.example.workers.dev"

	slowResCh := make(chan nodeTestResult, urlTestMaxPerHost)
	for i := 0; i < urlTestMaxPerHost; i++ {
		go func() {
			slowResCh <- probeOutboundHTTPDetailedWithHost(context.Background(), inst, "proxy-b", sharedHost, targetURL, 3*time.Second, false)
		}()
	}

	select {
	case <-bothInFlight:
	case <-time.After(3 * time.Second):
		close(releaseSlow)
		t.Fatalf("timed out waiting for %d slow probes to occupy host limiter", urlTestMaxPerHost)
	}

	const queuedProbeTimeout = 300 * time.Millisecond
	queuedResCh := make(chan nodeTestResult, 2)
	for i := 0; i < 2; i++ {
		go func() {
			queuedResCh <- probeOutboundHTTPDetailedWithHost(context.Background(), inst, "proxy-b", sharedHost, targetURL, queuedProbeTimeout, false)
		}()
	}

	// Wait longer than queuedProbeTimeout while both host limiter slots remain occupied.
	time.Sleep(450 * time.Millisecond)
	select {
	case res := <-queuedResCh:
		close(releaseSlow)
		t.Fatalf("queued probe returned early while slots were occupied: %+v", res)
	default:
	}

	close(releaseSlow)

	for i := 0; i < urlTestMaxPerHost; i++ {
		res := <-slowResCh
		if res.LatencyMs < 1 || res.Error != "" {
			t.Fatalf("slow probe %d failed: %+v", i, res)
		}
	}
	for i := 0; i < 2; i++ {
		res := <-queuedResCh
		if res.LatencyMs < 1 || res.Error != "" {
			t.Fatalf("queued probe %d failed after waiting in host limiter: %+v", i, res)
		}
	}
	if got := maxInFlight.Load(); got > urlTestMaxPerHost {
		t.Fatalf("max concurrent in-flight probes on shared host = %d, want <= %d", got, urlTestMaxPerHost)
	}
}

func TestExtractProxyHostGRPCAndAdditionalProtocols(t *testing.T) {
	cfg := `{
		"outbounds": [
			{
				"tag": "grpc-authority",
				"protocol": "vless",
				"settings": {"address": "addr.example.com", "port": 443},
				"streamSettings": {
					"grpcSettings": {"authority": "GRPC-Auth.Example.Com:443"}
				}
			},
			{
				"tag": "grpc-with-tls",
				"protocol": "vless",
				"settings": {"address": "addr.example.com", "port": 443},
				"streamSettings": {
					"tlsSettings": {"serverName": "TLS-Wins.Example.Com"},
					"grpcSettings": {"authority": "grpc-fallback.example.com"}
				}
			},
			{
				"tag": "grpc-with-reality",
				"protocol": "vless",
				"settings": {"address": "addr.example.com", "port": 443},
				"streamSettings": {
					"realitySettings": {"serverName": "Reality-Wins.Example.Com"},
					"grpcSettings": {"authority": "grpc-fallback.example.com"}
				}
			},
			{
				"tag": "hysteria-addr",
				"protocol": "hysteria",
				"settings": {"address": "HY2.Example.Com", "port": 8443}
			},
			{
				"tag": "shadowsocks-flat",
				"protocol": "shadowsocks",
				"settings": {"address": "SS-Flat.Example.Com", "port": 8388}
			},
			{
				"tag": "shadowsocks-servers",
				"protocol": "shadowsocks",
				"settings": {"servers": [{"address": "SS-Servers.Example.Com", "port": 8388}]}
			},
			{
				"tag": "socks-flat",
				"protocol": "socks",
				"settings": {"address": "Socks-Flat.Example.Com", "port": 1080}
			},
			{
				"tag": "http-flat",
				"protocol": "http",
				"settings": {"address": "HTTP-Flat.Example.Com", "port": 8080}
			}
		]
	}`

	meta, err := parseConfigMetadata(cfg)
	if err != nil {
		t.Fatalf("parseConfigMetadata: %v", err)
	}
	want := map[string]string{
		"grpc-authority":      "grpc-auth.example.com",
		"grpc-with-tls":       "tls-wins.example.com",
		"grpc-with-reality":   "reality-wins.example.com",
		"hysteria-addr":       "hy2.example.com",
		"shadowsocks-flat":    "ss-flat.example.com",
		"shadowsocks-servers": "ss-servers.example.com",
		"socks-flat":          "socks-flat.example.com",
		"http-flat":           "http-flat.example.com",
	}
	for tag, wantHost := range want {
		if got := meta.outboundMeta[tag].proxyHost; got != wantHost {
			t.Fatalf("proxyHost[%s] = %q, want %q", tag, got, wantHost)
		}
	}
}

func TestNestedXHTTPDownloadSettingsAllowInsecureRejected(t *testing.T) {
	const insecureCfg = `{
		"log": {"loglevel": "warning", "access": "none"},
		"outbounds": [
			{
				"tag": "test-proxy",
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
					"xhttpSettings": {
						"path": "/xhttp",
						"mode": "auto",
						"extra": {
							"downloadSettings": {
								"address": "example.com",
								"port": 443,
								"network": "xhttp",
								"security": "tls",
								"tlsSettings": {
									"serverName": "example.com",
									"allowInsecure": true
								},
								"xhttpSettings": {"path": "/xhttp", "mode": "auto"}
							}
						}
					}
				}
			}
		]
	}`

	const sanitizedCfg = `{
		"log": {"loglevel": "warning", "access": "none"},
		"outbounds": [
			{
				"tag": "test-proxy",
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
					"xhttpSettings": {
						"path": "/xhttp",
						"mode": "auto",
						"extra": {
							"downloadSettings": {
								"address": "example.com",
								"port": 443,
								"network": "xhttp",
								"security": "tls",
								"tlsSettings": {
									"serverName": "example.com"
								},
								"xhttpSettings": {"path": "/xhttp", "mode": "auto"}
							}
						}
					}
				}
			}
		]
	}`

	if err := CheckConfig(insecureCfg); err == nil {
		t.Fatalf("CheckConfig(insecureCfg) expected error for nested xhttpSettings.extra.downloadSettings.tlsSettings.allowInsecure, got nil")
	}

	rawInsecure, err := TestNode(insecureCfg, "http://127.0.0.1:1/generate_204", 500)
	if err != nil {
		t.Fatalf("TestNode(insecureCfg) marshal error: %v", err)
	}
	var insecureRes nodeTestResult
	if err := json.Unmarshal(rawInsecure, &insecureRes); err != nil {
		t.Fatalf("unmarshal TestNode(insecureCfg): %v", err)
	}
	if insecureRes.LatencyMs != -1 || !strings.Contains(insecureRes.Error, "load config:") {
		t.Fatalf("TestNode(insecureCfg) = %+v, want LatencyMs=-1 with load config error", insecureRes)
	}

	if err := CheckConfig(sanitizedCfg); err != nil {
		t.Fatalf("CheckConfig(sanitizedCfg) failed: %v", err)
	}

	// TestNode must accept the sanitized config past load/init/start stages (even when offline dial fails).
	rawSanitized, err := TestNode(sanitizedCfg, "http://127.0.0.1:1/generate_204", 500)
	if err != nil {
		t.Fatalf("TestNode(sanitizedCfg) marshal error: %v", err)
	}
	var sanitizedRes nodeTestResult
	if err := json.Unmarshal(rawSanitized, &sanitizedRes); err != nil {
		t.Fatalf("unmarshal TestNode(sanitizedCfg): %v", err)
	}
	if strings.HasPrefix(sanitizedRes.Error, "load config:") ||
		strings.HasPrefix(sanitizedRes.Error, "init xray instance:") ||
		strings.HasPrefix(sanitizedRes.Error, "start xray instance:") {
		t.Fatalf("TestNode(sanitizedCfg) unexpectedly failed config/startup validation: %+v", sanitizedRes)
	}
}

func TestFormatXrayErrorHelpers(t *testing.T) {
	multi := errors.New("xray config validation:\n  line1\t\tline2\n   line3")
	if got := formatXrayError("xray config validation", multi); got != "xray config validation: line1 line2 line3" {
		t.Fatalf("formatXrayError(already prefixed) = %q", got)
	}

	unprefixed := errors.New("  bad\n\tfield   value ")
	if got := formatXrayError("xray start", unprefixed); got != "xray start: bad field value" {
		t.Fatalf("formatXrayError(unprefixed) = %q", got)
	}

	longMsg := "prefix " + strings.Repeat("é", maxLastXrayErrorBytes)
	got := formatXrayError("xray start", errors.New(longMsg))
	if len(got) > maxLastXrayErrorBytes {
		t.Fatalf("len(formatXrayError(long)) = %d, want <= %d", len(got), maxLastXrayErrorBytes)
	}
	if !strings.HasSuffix(got, "...") {
		t.Fatalf("truncated error missing ellipsis suffix: %q", got[len(got)-10:])
	}
	if len(got) == 0 || !strings.HasPrefix(got, "xray start: prefix ") {
		t.Fatalf("truncated error lost prefix: %q", got[:min(30, len(got))])
	}
}

func TestLastErrorPersistenceAndLegacyRejection(t *testing.T) {
	tmpDir, err := os.MkdirTemp("/tmp", "xz-err-")
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp): %v", err)
	}
	workDir := filepath.Join(tmpDir, "working")
	prevOpts := globalEngine.getOptions()
	prevTmpDir, hadTmpDir := os.LookupEnv("TMPDIR")
	prevAsset, hadAsset := os.LookupEnv("XRAY_LOCATION_ASSET")
	t.Cleanup(func() {
		_ = Stop()
		globalEngine.clearLastError()
		globalEngine.setOptions(prevOpts)
		if hadTmpDir {
			_ = os.Setenv("TMPDIR", prevTmpDir)
		} else {
			_ = os.Unsetenv("TMPDIR")
		}
		if hadAsset {
			_ = os.Setenv("XRAY_LOCATION_ASSET", prevAsset)
		} else {
			_ = os.Unsetenv("XRAY_LOCATION_ASSET")
		}
		_ = os.RemoveAll(tmpDir)
	})

	if err := Setup(&SetupOptions{
		BasePath:    tmpDir,
		WorkingPath: workDir,
		TempPath:    filepath.Join(tmpDir, "temp"),
		AssetPath:   workDir,
		LogMaxLines: 100,
	}); err != nil {
		t.Fatalf("Setup(): %v", err)
	}
	globalEngine.clearLastError()

	errFile := filepath.Join(workDir, lastXrayErrorFilename)
	if got := LastError(); got != "" {
		t.Fatalf("initial LastError() = %q, want empty", got)
	}

	legacyCases := []struct {
		name     string
		cfg      string
		wantSub  []string
	}{
		{
			name:    "vless_vnext",
			cfg:     `{"outbounds":[{"tag":"vless-legacy","protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none"}]}]}}]}`,
			wantSub: []string{"xray config validation:", "vnext"},
		},
		{
			name:    "vmess_vnext",
			cfg:     `{"outbounds":[{"tag":"vmess-legacy","protocol":"vmess","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","security":"auto"}]}]}}]}`,
			wantSub: []string{"xray config validation:", "vnext"},
		},
		{
			name:    "trojan_servers",
			cfg:     `{"outbounds":[{"tag":"trojan-legacy","protocol":"trojan","settings":{"servers":[{"address":"example.com","port":443,"password":"secret"}]}}]}`,
			wantSub: []string{"xray config validation:", "servers"},
		},
		{
			name:    "shadowsocks_servers",
			cfg:     `{"outbounds":[{"tag":"ss-legacy","protocol":"shadowsocks","settings":{"servers":[{"address":"example.com","port":8388,"method":"aes-256-gcm","password":"secret"}]}}]}`,
			wantSub: []string{"xray config validation:", "servers"},
		},
		{
			name:    "allowInsecure_top_level",
			cfg:     `{"outbounds":[{"tag":"tls-insecure","protocol":"vless","settings":{"address":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","encryption":"none"},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"example.com","allowInsecure":true}}}]}`,
			wantSub: []string{"xray config validation:", "allowInsecure"},
		},
		{
			name:    "allowInsecure_xhttp_downloadSettings",
			cfg:     `{"outbounds":[{"tag":"xhttp-insecure","protocol":"vless","settings":{"address":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","encryption":"none"},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.com"},"xhttpSettings":{"path":"/xhttp","mode":"auto","extra":{"downloadSettings":{"address":"example.com","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.com","allowInsecure":true},"xhttpSettings":{"path":"/xhttp","mode":"auto"}}}}}}]}`,
			wantSub: []string{"xray config validation:", "allowInsecure"},
		},
		{
			name:    "allowInsecure_xhttp_direct_downloadSettings",
			cfg:     `{"outbounds":[{"tag":"xhttp-direct-insecure","protocol":"vless","settings":{"address":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","encryption":"none"},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.com"},"xhttpSettings":{"path":"/xhttp","mode":"auto","downloadSettings":{"address":"example.com","port":443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.com","allowInsecure":true},"xhttpSettings":{"path":"/xhttp","mode":"auto"}}}}}]}`,
			wantSub: []string{"xray config validation:", "allowInsecure"},
		},
		{
			name:    "network_h2",
			cfg:     `{"outbounds":[{"tag":"h2-legacy","protocol":"vless","settings":{"address":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","encryption":"none"},"streamSettings":{"network":"h2","security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`,
			wantSub: []string{"xray config validation:", "h2"},
		},
		{
			name:    "network_quic",
			cfg:     `{"outbounds":[{"tag":"quic-legacy","protocol":"vless","settings":{"address":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","encryption":"none"},"streamSettings":{"network":"quic","security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`,
			wantSub: []string{"xray config validation:", "quic"},
		},
	}

	for _, tc := range legacyCases {
		t.Run(tc.name, func(t *testing.T) {
			_, cursorBefore := globalLogBuffer.Since(0)
			err := CheckConfig(tc.cfg)
			if err == nil {
				t.Fatalf("CheckConfig(%s) expected error, got nil", tc.name)
			}
			t.Logf("%s => %s", tc.name, err.Error())

			gotErr := err.Error()
			for _, sub := range tc.wantSub {
				if !strings.Contains(strings.ToLower(gotErr), strings.ToLower(sub)) {
					t.Errorf("CheckConfig(%s) error %q missing substring %q", tc.name, gotErr, sub)
				}
			}

			if last := LastError(); last != gotErr {
				t.Fatalf("LastError() = %q, want %q", last, gotErr)
			}

			diskBytes, readErr := os.ReadFile(errFile)
			if readErr != nil {
				t.Fatalf("read %s: %v", errFile, readErr)
			}
			if string(diskBytes) != gotErr {
				t.Fatalf("%s content = %q, want %q", errFile, string(diskBytes), gotErr)
			}
			if fi, statErr := os.Stat(errFile); statErr != nil {
				t.Fatalf("stat %s: %v", errFile, statErr)
			} else if fi.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode = %o, want 0600", errFile, fi.Mode().Perm())
			}

			entries, _ := globalLogBuffer.Since(cursorBefore)
			found := false
			for _, e := range entries {
				if e.Level == logLevelError && e.Message == "(Xray) "+gotErr {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("globalLogBuffer missing error entry %q (got %+v)", "(Xray) "+gotErr, entries)
			}
		})
	}

	lastBeforePassingCheck := LastError()
	if lastBeforePassingCheck == "" {
		t.Fatalf("expected non-empty LastError() before passing CheckConfig")
	}

	// Simulate fresh process restart: clear only in-memory string and ensure LastError() reads disk.
	globalEngine.lastErrorMu.Lock()
	globalEngine.lastError = ""
	globalEngine.lastErrorMu.Unlock()
	if fromDisk := LastError(); fromDisk != lastBeforePassingCheck {
		t.Fatalf("LastError() from disk = %q, want %q", fromDisk, lastBeforePassingCheck)
	}

	// Passing CheckConfig MUST NOT erase LastError() or remove last_xray_error.txt.
	validEngineCfg := testEngineConfigJSON()
	if err := CheckConfig(validEngineCfg); err != nil {
		t.Fatalf("CheckConfig(validEngineCfg): %v", err)
	}
	if still := LastError(); still != lastBeforePassingCheck {
		t.Fatalf("passing CheckConfig erased LastError(): got %q, want %q", still, lastBeforePassingCheck)
	}
	if _, statErr := os.Stat(errFile); statErr != nil {
		t.Fatalf("passing CheckConfig unexpectedly removed %s: %v", errFile, statErr)
	}

	// Successful Start MUST clear LastError() and remove last_xray_error.txt.
	if err := Start(validEngineCfg, -1); err != nil {
		t.Fatalf("Start(validEngineCfg): %v", err)
	}
	if got := LastError(); got != "" {
		t.Fatalf("LastError() after Start = %q, want empty", got)
	}
	if _, statErr := os.Stat(errFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected %s removed after Start, statErr = %v", errFile, statErr)
	}

	// Failed Reload records exact error without stopping active instance, then successful Reload clears it.
	_, cursorReload := globalLogBuffer.Since(0)
	if err := Reload("{bad-reload-json", -1); err == nil {
		t.Fatalf("Reload(invalid) expected error, got nil")
	} else {
		if LastError() != err.Error() {
			t.Fatalf("LastError() after failed Reload = %q, want %q", LastError(), err.Error())
		}
		reloadLogs, _ := globalLogBuffer.Since(cursorReload)
		errLogCount := 0
		for _, e := range reloadLogs {
			if e.Level == logLevelError && strings.HasPrefix(e.Message, "(Xray) ") {
				errLogCount++
			}
		}
		if errLogCount != 1 {
			t.Fatalf("expected exactly 1 (Xray) error log line on failed Reload, got %d (%+v)", errLogCount, reloadLogs)
		}
	}
	if !IsRunning() {
		t.Fatalf("expected engine still running after failed Reload")
	}
	if err := Reload(validEngineCfg, -1); err != nil {
		t.Fatalf("Reload(valid): %v", err)
	}
	if got := LastError(); got != "" {
		t.Fatalf("LastError() after successful Reload = %q, want empty", got)
	}
	if _, statErr := os.Stat(errFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected %s removed after successful Reload, statErr = %v", errFile, statErr)
	}
}

func TestCheckConfigAcceptsFlatOutbounds(t *testing.T) {
	flatCases := []struct {
		name string
		cfg  string
	}{
		{
			name: "vless_flat",
			cfg:  `{"outbounds":[{"tag":"vless-flat","protocol":"vless","settings":{"address":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","encryption":"none"},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`,
		},
		{
			name: "vmess_flat",
			cfg:  `{"outbounds":[{"tag":"vmess-flat","protocol":"vmess","settings":{"address":"example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","security":"auto"},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"example.com"},"wsSettings":{"path":"/vmess"}}}]}`,
		},
		{
			name: "trojan_flat",
			cfg:  `{"outbounds":[{"tag":"trojan-flat","protocol":"trojan","settings":{"address":"example.com","port":443,"password":"secret"},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`,
		},
		{
			name: "shadowsocks_flat",
			cfg:  `{"outbounds":[{"tag":"ss-flat","protocol":"shadowsocks","settings":{"address":"example.com","port":8388,"method":"aes-256-gcm","password":"secret"}}]}`,
		},
		{
			name: "socks_flat",
			cfg:  `{"outbounds":[{"tag":"socks-flat","protocol":"socks","settings":{"address":"127.0.0.1","port":1080,"user":"u","pass":"p"}}]}`,
		},
		{
			name: "http_flat",
			cfg:  `{"outbounds":[{"tag":"http-flat","protocol":"http","settings":{"address":"127.0.0.1","port":8080,"user":"u","pass":"p"}}]}`,
		},
		{
			name: "wireguard_noKernelTun",
			cfg:  `{"outbounds":[{"tag":"wg-flat","protocol":"wireguard","settings":{"noKernelTun":true,"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","address":["172.16.0.2/32"],"mtu":1280,"peers":[{"publicKey":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":"162.159.192.1:2408","allowedIPs":["0.0.0.0/0"],"keepAlive":25}]}}]}`,
		},
	}

	for _, tc := range flatCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckConfig(tc.cfg); err != nil {
				t.Fatalf("CheckConfig(%s) failed: %v", tc.name, err)
			}
		})
	}
}

func TestParseConfigMetadataFlatVLESSAndWireGuardWARP(t *testing.T) {
	cfg := `{
		"log": {"loglevel": "warning", "access": "none"},
		"inbounds": [],
		"outbounds": [
			{
				"tag": "PN-CAM",
				"protocol": "vless",
				"settings": {
					"address": "104.18.36.89",
					"port": 443,
					"id": "11111111-1111-1111-1111-111111111111",
					"encryption": "none"
				}
			},
			{
				"tag": "Cloudflare WARP+",
				"protocol": "wireguard",
				"settings": {
					"secretKey": "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
					"address": ["172.16.0.2/32", "2606:4700:110:8a36::1/128"],
					"mtu": 1280,
					"noKernelTun": true,
					"reserved": [1, 2, 3],
					"peers": [
						{
							"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
							"endpoint": "162.159.192.1:2408",
							"allowedIPs": ["0.0.0.0/0"],
							"keepAlive": 25
						}
					]
				},
				"streamSettings": {
					"sockopt": {
						"domainStrategy": "ForceIPv4",
						"dialerProxy": "PN-CAM"
					}
				}
			},
			{
				"tag": "warp-v6",
				"protocol": "wireguard",
				"settings": {
					"secretKey": "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
					"address": ["172.16.0.2/32"],
					"noKernelTun": true,
					"peers": [
						{
							"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
							"endpoint": "[2606:4700:d0::a29f:c001]:2408"
						}
					]
				}
			},
			{
				"tag": "vm",
				"protocol": "vmess",
				"settings": {
					"address": "vm.example.com",
					"port": 443,
					"id": "11111111-1111-1111-1111-111111111111",
					"security": "auto"
				}
			},
			{
				"tag": "tr",
				"protocol": "trojan",
				"settings": {
					"address": "tr.example.com",
					"port": 443,
					"password": "secret"
				}
			},
			{
				"tag": "ss",
				"protocol": "shadowsocks",
				"settings": {
					"address": "ss.example.com",
					"port": 8388,
					"method": "aes-256-gcm",
					"password": "secret"
				}
			},
			{
				"tag": "ws-arr",
				"protocol": "vless",
				"settings": {
					"address": "fallback.example.com",
					"port": 443,
					"id": "11111111-1111-1111-1111-111111111111",
					"encryption": "none"
				},
				"streamSettings": {
					"network": "ws",
					"wsSettings": {
						"path": "/ws",
						"headers": {
							"Host": ["ws-arr.example.com"]
						}
					}
				}
			},
			{
				"tag": "direct",
				"protocol": "freedom",
				"settings": {}
			},
			{
				"tag": "block",
				"protocol": "blackhole",
				"settings": {}
			},
			{
				"tag": "dns-out",
				"protocol": "dns",
				"settings": {
					"address": "1.1.1.1"
				}
			},
			{
				"tag": "loop",
				"protocol": "loopback",
				"settings": {
					"inboundTag": "in"
				}
			},
			{
				"tag": "future",
				"protocol": "futureproto",
				"settings": {
					"address": ["198.51.100.1/32"],
					"peers": [
						{
							"endpoint": "peer.example.com:443"
						}
					]
				}
			}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "Cloudflare WARP+"}
			]
		}
	}`

	meta, err := parseConfigMetadata(cfg)
	if err != nil {
		t.Fatalf("parseConfigMetadata failed: %v", err)
	}

	wantMeta := []struct {
		tag         string
		protocol    string
		proxyHost   string
		dialerProxy string
	}{
		{tag: "PN-CAM", protocol: "vless", proxyHost: "104.18.36.89", dialerProxy: ""},
		{tag: "Cloudflare WARP+", protocol: "wireguard", proxyHost: "162.159.192.1", dialerProxy: "PN-CAM"},
		{tag: "warp-v6", protocol: "wireguard", proxyHost: "2606:4700:d0::a29f:c001", dialerProxy: ""},
		{tag: "vm", protocol: "vmess", proxyHost: "vm.example.com", dialerProxy: ""},
		{tag: "tr", protocol: "trojan", proxyHost: "tr.example.com", dialerProxy: ""},
		{tag: "ss", protocol: "shadowsocks", proxyHost: "ss.example.com", dialerProxy: ""},
		{tag: "ws-arr", protocol: "vless", proxyHost: "ws-arr.example.com", dialerProxy: ""},
		{tag: "future", protocol: "futureproto", proxyHost: "peer.example.com", dialerProxy: ""},
	}
	for _, tc := range wantMeta {
		got, ok := meta.outboundMeta[tc.tag]
		if !ok {
			t.Fatalf("missing outboundMeta for %q", tc.tag)
		}
		if got.protocol != tc.protocol || got.proxyHost != tc.proxyHost || got.dialerProxy != tc.dialerProxy {
			t.Fatalf("outboundMeta[%q] = %+v, want {protocol:%q proxyHost:%q dialerProxy:%q}",
				tc.tag, got, tc.protocol, tc.proxyHost, tc.dialerProxy)
		}
	}
	if meta.outboundMeta["Cloudflare WARP+"].proxyHost == "172.16.0.2/32" {
		t.Fatalf("Cloudflare WARP+ proxyHost leaked tunnel interface CIDR 172.16.0.2/32")
	}

	builtins := []string{"direct", "block", "dns-out", "loop"}
	for _, tag := range builtins {
		got, ok := meta.outboundMeta[tag]
		if !ok {
			t.Fatalf("missing outboundMeta for built-in %q", tag)
		}
		if got.proxyHost != "" {
			t.Fatalf("built-in %q proxyHost = %q, want empty", tag, got.proxyHost)
		}
		if meta.proxyTagSet[tag] {
			t.Fatalf("built-in %q unexpectedly present in proxyTagSet", tag)
		}
		for _, pt := range meta.proxyTags {
			if pt == tag {
				t.Fatalf("built-in %q unexpectedly present in proxyTags: %v", tag, meta.proxyTags)
			}
		}
	}

	// selectTestOutboundTagAndHost takes (configJSON, pbConfig) and returns (tag, proxyHost).
	// In cfg, "PN-CAM" is referenced as dialerProxy by "Cloudflare WARP+", so the detour-aware
	// selector skips "PN-CAM" and selects "Cloudflare WARP+".
	gotTag, gotHost := selectTestOutboundTagAndHost(cfg, nil)
	if gotTag != "Cloudflare WARP+" || gotHost != "162.159.192.1" {
		t.Fatalf("selectTestOutboundTagAndHost(cfg, nil) = (%q, %q), want (%q, %q)",
			gotTag, gotHost, "Cloudflare WARP+", "162.159.192.1")
	}

	pnOnlyCfg := `{
		"outbounds": [
			{
				"tag": "PN-CAM",
				"protocol": "vless",
				"settings": {
					"address": "104.18.36.89",
					"port": 443,
					"id": "11111111-1111-1111-1111-111111111111",
					"encryption": "none"
				},
				"streamSettings": {
					"network": "raw",
					"security": "tls",
					"tlsSettings": {}
				}
			},
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "blackhole", "settings": {}}
		]
	}`
	pnPB, err := confserial.LoadJSONConfig(strings.NewReader(pnOnlyCfg))
	if err != nil {
		t.Fatalf("LoadJSONConfig(pnOnlyCfg): %v", err)
	}
	pnTag, pnHost := selectTestOutboundTagAndHost(pnOnlyCfg, pnPB)
	if pnTag != "PN-CAM" || pnHost != "104.18.36.89" {
		t.Fatalf("selectTestOutboundTagAndHost(pnOnlyCfg, pnPB) = (%q, %q), want (%q, %q)",
			pnTag, pnHost, "PN-CAM", "104.18.36.89")
	}
}

func TestEngineStartAndReloadFlatVLESSWithWireGuardWARP(t *testing.T) {
	prevOpts := globalEngine.getOptions()
	t.Cleanup(func() {
		_ = Stop()
		globalEngine.clearLastError()
		globalEngine.setOptions(prevOpts)
	})

	makeConfig := func(mtu int) string {
		return fmt.Sprintf(`{
			"log": {"loglevel": "warning", "access": "none"},
			"stats": {},
			"policy": {
				"levels": {"0": {"handshake": 5, "connIdle": 60, "uplinkOnly": 2, "downlinkOnly": 5, "bufferSize": 64}}
			},
			"inbounds": [],
			"outbounds": [
				{
					"tag": "PN-CAM",
					"protocol": "vless",
					"settings": {
						"address": "104.18.36.89",
						"port": 443,
						"id": "11111111-1111-1111-1111-111111111111",
						"encryption": "none"
					},
					"streamSettings": {
						"network": "raw",
						"security": "tls",
						"tlsSettings": {"serverName": "104.18.36.89"}
					}
				},
				{
					"tag": "Cloudflare WARP+",
					"protocol": "wireguard",
					"settings": {
						"secretKey": "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
						"address": ["172.16.0.2/32", "2606:4700:110:8a36::1/128"],
						"mtu": %d,
						"noKernelTun": true,
						"reserved": [1, 2, 3],
						"peers": [
							{
								"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
								"endpoint": "162.159.192.1:2408",
								"allowedIPs": ["0.0.0.0/0"],
								"keepAlive": 25
							}
						]
					},
					"streamSettings": {
						"sockopt": {
							"domainStrategy": "ForceIPv4",
							"dialerProxy": "PN-CAM"
						}
					}
				},
				{"tag": "direct", "protocol": "freedom", "settings": {}},
				{"tag": "block", "protocol": "blackhole", "settings": {}}
			],
			"routing": {
				"domainStrategy": "AsIs",
				"rules": [
					{"network": "tcp,udp", "ruleTag": "default-proxy", "outboundTag": "Cloudflare WARP+"}
				]
			}
		}`, mtu)
	}

	cfgStart := makeConfig(1280)
	pbStart, err := confserial.LoadJSONConfig(strings.NewReader(cfgStart))
	if err != nil {
		t.Fatalf("LoadJSONConfig(cfgStart): %v", err)
	}
	if tag, host := selectTestOutboundTagAndHost(cfgStart, pbStart); tag != "Cloudflare WARP+" || host != "162.159.192.1" {
		t.Fatalf("selectTestOutboundTagAndHost(cfgStart, pbStart) = (%q, %q), want (%q, %q)",
			tag, host, "Cloudflare WARP+", "162.159.192.1")
	}

	if err := Start(cfgStart, -1); err != nil {
		t.Fatalf("Start(cfgStart): %v", err)
	}
	if !IsRunning() {
		t.Fatalf("IsRunning() = false after Start(cfgStart)")
	}
	if got := LastError(); got != "" {
		t.Fatalf("LastError() after Start(cfgStart) = %q, want empty", got)
	}

	cfgReload := makeConfig(1300)
	if err := Reload(cfgReload, -1); err != nil {
		t.Fatalf("Reload(cfgReload): %v", err)
	}
	if !IsRunning() {
		t.Fatalf("IsRunning() = false after Reload(cfgReload)")
	}
	if got := LastError(); got != "" {
		t.Fatalf("LastError() after Reload(cfgReload) = %q, want empty", got)
	}

	if err := Stop(); err != nil {
		t.Fatalf("Stop(): %v", err)
	}
	if IsRunning() {
		t.Fatalf("IsRunning() = true after Stop()")
	}
}
