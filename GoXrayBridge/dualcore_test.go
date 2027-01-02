package xray

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

func saveDualCoreTestState(t *testing.T) {
	t.Helper()
	_ = Stop()
	StopSidecar()
	StopIPCServer()

	prevOpts := globalEngine.getOptions()
	globalIPC.mu.Lock()
	prevIPCOpts := globalIPC.opts
	globalIPC.mu.Unlock()
	prevGC := debug.SetGCPercent(100)
	debug.SetGCPercent(prevGC)
	prevMemLimit := debug.SetMemoryLimit(-1)

	prevTmpDir, hadTmpDir := os.LookupEnv("TMPDIR")
	prevAsset, hadAsset := os.LookupEnv("XRAY_LOCATION_ASSET")
	if prevTmpDir != "" {
		if _, err := os.Stat(prevTmpDir); err != nil {
			_ = os.Setenv("TMPDIR", "/tmp")
		}
	}

	t.Cleanup(func() {
		_ = Stop()
		StopSidecar()
		StopIPCServer()
		globalEngine.setOptions(prevOpts)
		globalIPC.configure(prevIPCOpts)
		debug.SetGCPercent(prevGC)
		debug.SetMemoryLimit(prevMemLimit)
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
	})
}

func minimalXrayConfigJSON() string {
	return `{
		"log": {"loglevel": "none", "access": "none"},
		"inbounds": [
			{"tag": "socks-in", "listen": "127.0.0.1", "port": 0, "protocol": "socks", "settings": {"udp": true}}
		],
		"outbounds": [
			{"tag": "direct", "protocol": "freedom", "settings": {}},
			{"tag": "block", "protocol": "freedom", "settings": {"firewall": [{"action": "block"}]}}
		],
		"routing": {
			"domainStrategy": "AsIs",
			"rules": [
				{"network": "tcp,udp", "ruleTag": "default-direct", "outboundTag": "direct"}
			]
		}
	}`
}

func minimalSingBoxConfigJSON() string {
	return `{
		"log": {"disabled": true},
		"dns": {
			"servers": [
				{"type": "local", "tag": "local"}
			],
			"independent_cache": true
		},
		"inbounds": [],
		"outbounds": [
			{"type": "direct", "tag": "direct"}
		],
		"route": {
			"auto_detect_interface": false,
			"default_domain_resolver": "local",
			"final": "direct",
			"rules": []
		}
	}`
}

func validSingBox114RichConfigJSON() string {
	privKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	pubKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	cfg := map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "local", "tag": "local"},
				{
					"type":        "https",
					"tag":         "remote",
					"server":      "dns.google",
					"server_port": 443,
					"path":        "/dns-query",
					"detour":      "tuic-node",
				},
				{
					"type":        "fakeip",
					"tag":         "fakeip",
					"inet4_range": "198.18.0.0/15",
					"inet6_range": "fc00::/18",
				},
			},
			"rules": []map[string]any{
				{"query_type": []string{"HTTPS", "SVCB"}, "action": "predefined", "rcode": "NOERROR"},
				{"query_type": []string{"A", "AAAA"}, "action": "route", "server": "fakeip"},
			},
			"final":             "remote",
			"strategy":          "prefer_ipv4",
			"independent_cache": true,
		},
		"inbounds": []map[string]any{},
		"endpoints": []map[string]any{
			{
				"type":        "wireguard",
				"tag":         "wg-endpoint",
				"address":     []string{"10.0.0.2/32"},
				"private_key": privKey,
				"mtu":         1280,
				"peers": []map[string]any{
					{
						"address":                     "162.159.192.1",
						"port":                        2408,
						"public_key":                  pubKey,
						"allowed_ips":                 []string{"0.0.0.0/0"},
						"persistent_keepalive_interval": 25,
					},
				},
			},
		},
		"outbounds": []map[string]any{
			{
				"type":               "tuic",
				"tag":                "tuic-node",
				"server":             "tuic.example.com",
				"server_port":        443,
				"uuid":               "11111111-2222-3333-4444-555555555555",
				"password":           "tuic-pass",
				"congestion_control": "bbr",
				"udp_relay_mode":     "native",
				"zero_rtt_handshake": false,
				"heartbeat":          "10s",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "tuic.example.com",
					"alpn":        []string{"h3"},
					"insecure":    false,
				},
			},
			{
				"type":                        "anytls",
				"tag":                         "anytls-node",
				"server":                      "anytls.example.com",
				"server_port":                 443,
				"password":                    "anytls-pass",
				"idle_session_check_interval": "30s",
				"idle_session_timeout":        "30s",
				"min_idle_session":            1,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "anytls.example.com",
					"insecure":    false,
				},
			},
			{
				"type":        "shadowtls",
				"tag":         "shadowtls-node",
				"server":      "stls.example.com",
				"server_port": 443,
				"version":     3,
				"password":    "stls-pass",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "www.apple.com",
					"insecure":    false,
				},
			},
			{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"auto_detect_interface":   false,
			"default_domain_resolver": "local",
			"final":                   "tuic-node",
			"rules": []map[string]any{
				{"action": "sniff", "timeout": "100ms"},
				{"protocol": "dns", "action": "hijack-dns"},
				{"domain_suffix": []string{"ads.example.com"}, "action": "reject"},
				{"ip_cidr": []string{"17.0.0.0/8"}, "action": "route", "outbound": "direct"},
			},
		},
	}
	b, _ := json.Marshal(cfg)
	return string(b)
}

func TestSingBoxVersionAndCheckConfig(t *testing.T) {
	saveDualCoreTestState(t)

	ver := SingBoxVersion()
	t.Logf("SingBoxVersion() = %q", ver)
	if strings.TrimSpace(ver) == "" {
		t.Fatalf("SingBoxVersion() returned empty string")
	}

	if err := CheckSingBoxConfig(validSingBox114RichConfigJSON()); err != nil {
		t.Fatalf("CheckSingBoxConfig(valid 1.14.13 rich config) failed: %v", err)
	}

	privKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	pubKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))

	invalidCases := []struct {
		name string
		cfg  string
	}{
		{"empty", ""},
		{"malformed_json", "{not valid json"},
		{
			"removed_wireguard_outbound",
			`{
				"outbounds": [
					{
						"type": "wireguard",
						"tag": "wg-legacy",
						"local_address": ["10.0.0.2/32"],
						"private_key": "` + privKey + `",
						"server": "162.159.192.1",
						"server_port": 2408,
						"peer_public_key": "` + pubKey + `"
					}
				],
				"route": {"final": "wg-legacy"}
			}`,
		},
		{
			"legacy_top_level_fakeip",
			`{
				"dns": {
					"servers": [{"type": "local", "tag": "local"}],
					"fakeip": {"enabled": true, "inet4_range": "198.18.0.0/15"}
				},
				"outbounds": [{"type": "direct", "tag": "direct"}],
				"route": {"final": "direct"}
			}`,
		},
		{
			"legacy_dns_address",
			`{
				"dns": {
					"servers": [{"tag": "remote", "address": "https://dns.google/dns-query"}]
				},
				"outbounds": [{"type": "direct", "tag": "direct"}],
				"route": {"final": "direct"}
			}`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckSingBoxConfig(tc.cfg); err == nil {
				t.Fatalf("CheckSingBoxConfig(%s) expected error, got nil", tc.name)
			}
		})
	}
}

func TestDualCoreStartReloadAndSwitch(t *testing.T) {
	saveDualCoreTestState(t)

	tmpDir := t.TempDir()
	if err := Setup(&SetupOptions{
		BasePath:          tmpDir,
		WorkingPath:       filepath.Join(tmpDir, "working"),
		TempPath:          filepath.Join(tmpDir, "temp"),
		AssetPath:         filepath.Join(tmpDir, "working"),
		LogMaxLines:       100,
		MemoryLimitMB:     28,
		GCPercent:         25,
		CrashReportSource: "dualcore-switch",
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	if got := ActiveCore(); got != "" {
		t.Fatalf("initial ActiveCore() = %q, want empty", got)
	}

	if err := StartWithCore("xray", minimalXrayConfigJSON(), -1); err != nil {
		t.Fatalf("StartWithCore(xray): %v", err)
	}
	if got := ActiveCore(); got != "xray" {
		t.Fatalf("ActiveCore() after xray start = %q, want %q", got, "xray")
	}

	if err := ReloadWithCore("singbox", minimalSingBoxConfigJSON(), -1); err != nil {
		t.Fatalf("ReloadWithCore(singbox): %v", err)
	}
	if got := ActiveCore(); got != "singbox" {
		t.Fatalf("ActiveCore() after switch to singbox = %q, want %q", got, "singbox")
	}

	if err := ReloadWithCore("xray", minimalXrayConfigJSON(), -1); err != nil {
		t.Fatalf("ReloadWithCore(xray): %v", err)
	}
	if got := ActiveCore(); got != "xray" {
		t.Fatalf("ActiveCore() after switch back to xray = %q, want %q", got, "xray")
	}

	// Invalid target config must fail without stopping the active Xray primary core.
	if err := ReloadWithCore("singbox", "{invalid json", -1); err == nil {
		t.Fatalf("expected error reloading invalid sing-box config")
	}
	if got := ActiveCore(); got != "xray" {
		t.Fatalf("ActiveCore() after failed singbox reload = %q, want %q", got, "xray")
	}

	if err := Stop(); err != nil {
		t.Fatalf("Stop(): %v", err)
	}
	if got := ActiveCore(); got != "" {
		t.Fatalf("ActiveCore() after Stop() = %q, want empty", got)
	}
}

func TestDualCoreTenCycleStressAndMemoryBudget(t *testing.T) {
	saveDualCoreTestState(t)

	tmpDir := t.TempDir()
	if err := Setup(&SetupOptions{
		BasePath:          tmpDir,
		WorkingPath:       filepath.Join(tmpDir, "working"),
		TempPath:          filepath.Join(tmpDir, "temp"),
		AssetPath:         filepath.Join(tmpDir, "working"),
		LogMaxLines:       100,
		MemoryLimitMB:     28,
		GCPercent:         25,
		CrashReportSource: "dualcore-stress",
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	xrayCfg := minimalXrayConfigJSON()
	sbCfg := minimalSingBoxConfigJSON()

	// Prime one-time runtime/registry allocations before capturing baseline.
	if err := StartWithCore("xray", xrayCfg, -1); err != nil {
		t.Fatalf("warmup StartWithCore(xray): %v", err)
	}
	if err := StartWithCore("singbox", sbCfg, -1); err != nil {
		t.Fatalf("warmup StartWithCore(singbox): %v", err)
	}
	if err := Stop(); err != nil {
		t.Fatalf("warmup Stop: %v", err)
	}
	runtime.GC()
	debug.FreeOSMemory()
	time.Sleep(150 * time.Millisecond)

	baselineGoroutines := runtime.NumGoroutine()
	baselineMem := readMemoryMetrics()

	const cycles = 10
	for i := 0; i < cycles; i++ {
		if err := StartWithCore("xray", xrayCfg, -1); err != nil {
			t.Fatalf("cycle %d StartWithCore(xray): %v", i+1, err)
		}
		if got := ActiveCore(); got != "xray" {
			t.Fatalf("cycle %d ActiveCore() = %q, want %q", i+1, got, "xray")
		}
		if err := StartWithCore("singbox", sbCfg, -1); err != nil {
			t.Fatalf("cycle %d StartWithCore(singbox): %v", i+1, err)
		}
		if got := ActiveCore(); got != "singbox" {
			t.Fatalf("cycle %d ActiveCore() = %q, want %q", i+1, got, "singbox")
		}
	}

	if err := Stop(); err != nil {
		t.Fatalf("final Stop(): %v", err)
	}
	if got := ActiveCore(); got != "" {
		t.Fatalf("ActiveCore() after final Stop() = %q, want empty", got)
	}

	runtime.GC()
	debug.FreeOSMemory()
	time.Sleep(250 * time.Millisecond)
	runtime.GC()
	debug.FreeOSMemory()

	afterGoroutines := runtime.NumGoroutine()
	afterMem := readMemoryMetrics()
	goroutineDelta := afterGoroutines - baselineGoroutines

	t.Logf(
		"10-cycle stress: goroutines baseline=%d after=%d delta=%d | baseline inUse=%.2f MiB physical=%.2f MiB | after inUse=%.2f MiB physical=%.2f MiB",
		baselineGoroutines,
		afterGoroutines,
		goroutineDelta,
		float64(baselineMem.inUseBytes)/(1<<20),
		float64(baselineMem.physicalBytes)/(1<<20),
		float64(afterMem.inUseBytes)/(1<<20),
		float64(afterMem.physicalBytes)/(1<<20),
	)

	if afterGoroutines > baselineGoroutines+12 {
		t.Fatalf("goroutine leak after %d cycles: baseline=%d after=%d (delta=%d > 12)", cycles, baselineGoroutines, afterGoroutines, goroutineDelta)
	}
	const maxInUseBytes uint64 = 38 << 20 // 38 MiB
	if afterMem.inUseBytes >= maxInUseBytes {
		t.Fatalf("inUse memory %.2f MiB exceeds 38 MiB budget (physical=%.2f MiB)", float64(afterMem.inUseBytes)/(1<<20), float64(afterMem.physicalBytes)/(1<<20))
	}
}

func socks5HandshakeAuth(t *testing.T, addr, username, password string, sendAuth bool) (selectedMethod byte, authStatus byte, err error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	var greeting []byte
	if sendAuth {
		greeting = []byte{0x05, 0x01, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return 0, 0, err
	}
	methodReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, methodReply); err != nil {
		return 0, 0, err
	}
	if methodReply[0] != 0x05 {
		return methodReply[1], 0xFF, nil
	}
	if !sendAuth || methodReply[1] != 0x02 {
		return methodReply[1], 0xFF, nil
	}

	req := make([]byte, 0, 3+len(username)+len(password))
	req = append(req, 0x01, byte(len(username)))
	req = append(req, []byte(username)...)
	req = append(req, byte(len(password)))
	req = append(req, []byte(password)...)
	if _, err := conn.Write(req); err != nil {
		return methodReply[1], 0xFF, err
	}
	authReply := make([]byte, 2)
	if _, err := io.ReadFull(conn, authReply); err != nil {
		return methodReply[1], 0xFF, err
	}
	return methodReply[1], authReply[1], nil
}

func TestSidecarSafeguardsAndIPCStatus(t *testing.T) {
	saveDualCoreTestState(t)

	const (
		bridgeTag = "__xenz_sidecar_tuic_sg"
		nodeName  = "TUIC-SG"
		ipcSecret = "dualcore-ipc-secret-0123456789abcdef0123456789abcdef"
	)
	t.Cleanup(func() {
		SetSidecarAttribution(bridgeTag, "")
	})

	tmpDir := t.TempDir()
	sockDir, err := os.MkdirTemp("/tmp", "xzdc-")
	if err != nil {
		t.Fatalf("MkdirTemp(/tmp): %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "c.sock")

	if err := Setup(&SetupOptions{
		BasePath:          tmpDir,
		WorkingPath:       filepath.Join(tmpDir, "working"),
		TempPath:          filepath.Join(tmpDir, "temp"),
		AssetPath:         filepath.Join(tmpDir, "working"),
		IPCSocketPath:     sockPath,
		IPCSecret:         ipcSecret,
		LogMaxLines:       100,
		MemoryLimitMB:     28,
		GCPercent:         25,
		CrashReportSource: "dualcore-sidecar",
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	if err := StartWithCore("xray", minimalXrayConfigJSON(), -1); err != nil {
		t.Fatalf("StartWithCore(xray): %v", err)
	}

	sidecarCfg := `{
		"log": {"disabled": true},
		"inbounds": [
			{"type": "socks", "tag": "sidecar-in", "listen": "127.0.0.1", "listen_port": 1}
		],
		"outbounds": [
			{"type": "direct", "tag": "direct"}
		],
		"route": {
			"auto_detect_interface": false,
			"final": "direct",
			"rules": []
		}
	}`
	startPayload, err := StartSidecar(sidecarCfg)
	if err != nil {
		t.Fatalf("StartSidecar failed: %v (payload=%s)", err, string(startPayload))
	}
	var startRes sidecarStartResult
	if err := json.Unmarshal(startPayload, &startRes); err != nil {
		t.Fatalf("unmarshal StartSidecar payload: %v", err)
	}
	if !startRes.Active || startRes.Host != "127.0.0.1" || startRes.Port <= 0 || startRes.Error != "" {
		t.Fatalf("unexpected StartSidecar result: %+v", startRes)
	}
	if len(startRes.Username) != 64 || len(startRes.Password) != 64 {
		t.Fatalf("expected 64-hex (256-bit) sidecar creds, got userLen=%d passLen=%d", len(startRes.Username), len(startRes.Password))
	}
	if _, err := hex.DecodeString(startRes.Username); err != nil {
		t.Fatalf("sidecar username is not valid hex: %v", err)
	}
	if _, err := hex.DecodeString(startRes.Password); err != nil {
		t.Fatalf("sidecar password is not valid hex: %v", err)
	}
	if got := ActiveCore(); got != "dual" {
		t.Fatalf("ActiveCore() with xray + sidecar = %q, want %q", got, "dual")
	}

	sidecarAddr := (&net.TCPAddr{IP: net.ParseIP(startRes.Host), Port: startRes.Port}).String()

	// 1. Unauthenticated client must be rejected (method 0xFF).
	method, _, err := socks5HandshakeAuth(t, sidecarAddr, "", "", false)
	if err == nil && method != 0xFF {
		t.Fatalf("unauthenticated SOCKS5 client accepted with method 0x%02x, want 0xFF", method)
	}

	// 2. Wrong password must be rejected (authStatus != 0x00).
	method, authStatus, err := socks5HandshakeAuth(t, sidecarAddr, startRes.Username, strings.Repeat("0", 64), true)
	if err == nil && (method != 0x02 || authStatus == 0x00) {
		t.Fatalf("wrong password SOCKS5 client unexpectedly accepted (method=0x%02x status=0x%02x)", method, authStatus)
	}

	// 3. Valid 256-bit credentials must be accepted.
	method, authStatus, err = socks5HandshakeAuth(t, sidecarAddr, startRes.Username, startRes.Password, true)
	if err != nil {
		t.Fatalf("valid SOCKS5 handshake failed: %v", err)
	}
	if method != 0x02 || authStatus != 0x00 {
		t.Fatalf("valid SOCKS5 creds rejected: method=0x%02x authStatus=0x%02x", method, authStatus)
	}

	// 4. Sidecar attribution enriches dispatcher chain to ["xray", "sing-box", "<NodeName>"].
	SetSidecarAttribution(bridgeTag, nodeName)
	table := newConnectionTable()
	disp := newTrackingDispatcher(nil, table, nil, map[string]outboundMeta{
		bridgeTag: {protocol: "socks"},
		"exit-hop": {protocol: "vless", dialerProxy: bridgeTag},
	})
	wantChain := []string{"xray", "sing-box", nodeName}
	gotChain := disp.buildChain(bridgeTag)
	if strings.Join(gotChain, "|") != strings.Join(wantChain, "|") {
		t.Fatalf("buildChain(%q) = %v, want %v", bridgeTag, gotChain, wantChain)
	}
	wantHopChain := []string{"exit-hop", "xray", "sing-box", nodeName}
	gotHopChain := disp.buildChain("exit-hop")
	if strings.Join(gotHopChain, "|") != strings.Join(wantHopChain, "|") {
		t.Fatalf("buildChain(exit-hop) = %v, want %v", gotHopChain, wantHopChain)
	}

	entry := disp.newEntry(context.Background(), xnet.TCPDestination(xnet.DomainAddress("example.com"), 443), nil)
	disp.syncEntryMetadata(entry, &session.Outbound{Tag: bridgeTag}, &session.Content{Protocol: "tls"})
	dto := entry.snapshot(time.Now(), nil, table.currentRouterEpoch())
	if strings.Join(dto.Chain, "|") != strings.Join(wantChain, "|") {
		t.Fatalf("synced entry chain = %v, want %v", dto.Chain, wantChain)
	}

	// 5. ResetNetwork succeeds with both Xray and sidecar active.
	if err := ResetNetwork(); err != nil {
		t.Fatalf("ResetNetwork() with xray + sidecar active failed: %v", err)
	}

	// 6. Pooled IPC /v1/status reports activeCore, singBoxVersion, sidecarActive, sidecarPort.
	if err := StartIPCServer(); err != nil {
		t.Fatalf("StartIPCServer: %v", err)
	}
	statusBytes, err := IPCRequest("GET", "/v1/status", "")
	if err != nil {
		t.Fatalf("IPC GET /v1/status: %v", err)
	}
	var st statusSnapshot
	if err := json.Unmarshal(statusBytes, &st); err != nil {
		t.Fatalf("unmarshal /v1/status: %v", err)
	}
	if st.ActiveCore != "dual" {
		t.Fatalf("/v1/status activeCore = %q, want %q", st.ActiveCore, "dual")
	}
	if st.SingBoxVersion == "" || st.SingBoxVersion != SingBoxVersion() {
		t.Fatalf("/v1/status singBoxVersion = %q, want %q", st.SingBoxVersion, SingBoxVersion())
	}
	if !st.SidecarActive {
		t.Fatalf("/v1/status sidecarActive = false, want true")
	}
	if st.SidecarPort != startRes.Port {
		t.Fatalf("/v1/status sidecarPort = %d, want %d", st.SidecarPort, startRes.Port)
	}

	// 7. ShedSidecar drops active == false and sets shedReason == "memory-pressure".
	ShedSidecar()
	sidecarStatusBytes, err := SidecarStatus()
	if err != nil {
		t.Fatalf("SidecarStatus(): %v", err)
	}
	var sidecarSt sidecarStatusDTO
	if err := json.Unmarshal(sidecarStatusBytes, &sidecarSt); err != nil {
		t.Fatalf("unmarshal SidecarStatus: %v", err)
	}
	if sidecarSt.Active {
		t.Fatalf("SidecarStatus().active = true after ShedSidecar(), want false")
	}
	if sidecarSt.Port != 0 {
		t.Fatalf("SidecarStatus().port = %d after ShedSidecar(), want 0", sidecarSt.Port)
	}
	if sidecarSt.ShedReason != "memory-pressure" {
		t.Fatalf("SidecarStatus().shedReason = %q, want %q", sidecarSt.ShedReason, "memory-pressure")
	}

	// IPC status reflects shed sidecar while keeping Xray primary alive.
	afterShedBytes, err := IPCRequest("GET", "/v1/status", "")
	if err != nil {
		t.Fatalf("IPC GET /v1/status after shed: %v", err)
	}
	var stAfter statusSnapshot
	if err := json.Unmarshal(afterShedBytes, &stAfter); err != nil {
		t.Fatalf("unmarshal /v1/status after shed: %v", err)
	}
	if stAfter.ActiveCore != "xray" || stAfter.SidecarActive || stAfter.SidecarPort != 0 {
		t.Fatalf("unexpected /v1/status after ShedSidecar(): activeCore=%q sidecarActive=%v sidecarPort=%d",
			stAfter.ActiveCore, stAfter.SidecarActive, stAfter.SidecarPort)
	}
}

func TestSingBoxMonitorDefaultInterfaceAndGroupStatus(t *testing.T) {
	saveDualCoreTestState(t)

	tmpDir := t.TempDir()
	if err := Setup(&SetupOptions{
		BasePath:          tmpDir,
		WorkingPath:       filepath.Join(tmpDir, "working"),
		TempPath:          filepath.Join(tmpDir, "temp"),
		AssetPath:         filepath.Join(tmpDir, "working"),
		LogMaxLines:       100,
		CrashReportSource: "singbox-monitor-status",
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	monitor := &singBoxInterfaceMonitor{}
	iface := monitor.DefaultInterface()
	if iface != nil && (iface.Index <= 0 || iface.Name == "") {
		t.Fatalf("DefaultInterface() returned invalid interface: %+v", iface)
	}

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()

	cfgObj := map[string]any{
		"log":      map[string]any{"disabled": true},
		"inbounds": []map[string]any{},
		"outbounds": []map[string]any{
			{"type": "direct", "tag": "direct-a"},
			{"type": "direct", "tag": "direct-b"},
			{
				"type":      "urltest",
				"tag":       "auto",
				"outbounds": []string{"direct-a", "direct-b"},
				"url":       probeSrv.URL,
				"interval":  "10m",
			},
			{
				"type":      "selector",
				"tag":       "proxy",
				"outbounds": []string{"auto", "direct-a", "direct-b"},
				"default":   "direct-b",
			},
		},
		"route": map[string]any{
			"auto_detect_interface": false,
			"final":                 "proxy",
			"rules":                 []map[string]any{},
		},
	}
	cfgBytes, err := json.Marshal(cfgObj)
	if err != nil {
		t.Fatalf("marshal sing-box config: %v", err)
	}

	eng := &singBoxEngine{
		activeMode: "rule",
		lastTunFD:  -1,
	}
	if err := eng.start(string(cfgBytes), -1); err != nil {
		t.Fatalf("eng.start(): %v", err)
	}
	defer func() { _ = eng.stop() }()

	// Clear cached selectedTag to verify status() reads the live selector outbound.
	eng.mu.Lock()
	eng.selectedTag = ""
	eng.mu.Unlock()

	st := eng.status()
	if !st.Running {
		t.Fatalf("status().Running = false, want true")
	}
	if st.SelectedTag != "direct-b" {
		t.Fatalf("status().SelectedTag = %q, want %q", st.SelectedTag, "direct-b")
	}
	if st.AutoSelectedTag != "direct-a" && st.AutoSelectedTag != "direct-b" {
		t.Fatalf("status().AutoSelectedTag = %q, want direct-a or direct-b", st.AutoSelectedTag)
	}

	if got, err := eng.selectOutbound("auto"); err != nil || got != "auto" {
		t.Fatalf("eng.selectOutbound(auto) = (%q, %v), want (%q, nil)", got, err, "auto")
	}
	stAfter := eng.status()
	if stAfter.SelectedTag != "auto" {
		t.Fatalf("status().SelectedTag after select = %q, want %q", stAfter.SelectedTag, "auto")
	}
	if stAfter.AutoSelectedTag != "direct-a" && stAfter.AutoSelectedTag != "direct-b" {
		t.Fatalf("status().AutoSelectedTag after select = %q, want direct-a or direct-b", stAfter.AutoSelectedTag)
	}
}
