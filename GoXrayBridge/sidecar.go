package xray

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
)

const (
	sidecarBindRetries    = 3
	sidecarReadyTimeout   = 2 * time.Second
	sidecarIdleTimeout    = 5 * time.Minute
	sidecarCredentialSize = 32 // 256-bit random username & password
)

type sidecarStartResult struct {
	Active   bool   `json:"active"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	Error    string `json:"error"`
}

type sidecarStatusDTO struct {
	Active      bool   `json:"active"`
	Port        int    `json:"port"`
	ShedReason  string `json:"shedReason"`
	Connections int    `json:"connections"`
}

type sidecarManager struct {
	mu           sync.Mutex
	instance     *box.Box
	cancel       context.CancelFunc
	port         int
	username     string
	password     string
	shedReason   string
	idleTimer    *time.Timer
	idleGen      uint64
	lastActivity time.Time
	idleTimeout  time.Duration
}

var globalSidecar = &sidecarManager{
	idleTimeout: sidecarIdleTimeout,
}

func generateSidecarCredential() (string, error) {
	buf := make([]byte, sidecarCredentialSize)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate sidecar credential: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

func reserveLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("reserve loopback port: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		_ = ln.Close()
		return 0, fmt.Errorf("reserve loopback port: unexpected addr %v", ln.Addr())
	}
	port := tcpAddr.Port
	if err := ln.Close(); err != nil {
		return 0, fmt.Errorf("release reservation listener: %w", err)
	}
	return port, nil
}

func injectSidecarSocksInbound(rawJSON string, port int, username, password string) (string, error) {
	var root map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &root); err != nil {
		return "", fmt.Errorf("decode sidecar config JSON: %w", err)
	}
	if root == nil {
		return "", fmt.Errorf("sidecar config JSON must be an object")
	}

	// Safeguard #1 & #6: headless authenticated loopback SOCKS5 inbound only;
	// strip any caller-supplied TUN, DNS, or experimental clash/v2ray/cachefile blocks.
	root["inbounds"] = []map[string]any{
		{
			"type":        "socks",
			"tag":         "sidecar-in",
			"listen":      "127.0.0.1",
			"listen_port": port,
			"users": []map[string]string{
				{
					"username": username,
					"password": password,
				},
			},
		},
	}
	delete(root, "experimental")
	root["log"] = map[string]any{"disabled": true}

	// Safeguard #2: ensure outbound sockets pass through AutoDetectInterfaceControl
	// (binding to the physical interface on Darwin so traffic never loops into utun).
	var routeMap map[string]any
	if existing, ok := root["route"].(map[string]any); ok && existing != nil {
		routeMap = existing
	} else {
		routeMap = make(map[string]any)
	}
	if defIf, _ := routeMap["default_interface"].(string); strings.TrimSpace(defIf) == "" {
		routeMap["auto_detect_interface"] = true
	}
	root["route"] = routeMap

	encoded, err := json.Marshal(root)
	if err != nil {
		return "", fmt.Errorf("marshal sidecar config JSON: %w", err)
	}
	return string(encoded), nil
}

func isAddrInUseError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") || strings.Contains(msg, "eaddrinuse")
}

func waitForSidecarReady(port int, timeout time.Duration) error {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return fmt.Errorf("sidecar listener %s not ready: %w", addr, lastErr)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (m *sidecarManager) start(configJSON string) ([]byte, error) {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" {
		err := fmt.Errorf("sidecar config JSON is empty")
		return marshalSidecarError(err), err
	}

	username, err := generateSidecarCredential()
	if err != nil {
		return marshalSidecarError(err), err
	}
	password, err := generateSidecarCredential()
	if err != nil {
		return marshalSidecarError(err), err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Replace any previously active sidecar deterministically.
	m.stopLocked("")

	opts := globalEngine.getOptions()
	var (
		lastErr  error
		bound    int
		instance *box.Box
		cancel   context.CancelFunc
	)

	for attempt := 0; attempt < sidecarBindRetries; attempt++ {
		port, portErr := reserveLoopbackPort()
		if portErr != nil {
			lastErr = portErr
			break
		}
		injectedJSON, injErr := injectSidecarSocksInbound(trimmed, port, username, password)
		if injErr != nil {
			lastErr = injErr
			break
		}

		// Safeguard #2: headless platform interface with AutoDetectInterfaceControl.
		platform := &singBoxPlatformInterface{
			tunFD:     -1,
			isSidecar: true,
		}
		ctx, cancelCtx := buildSingBoxContext(opts, platform)
		sbOpts, parseErr := parseSingBoxOptions(ctx, injectedJSON)
		if parseErr != nil {
			cancelCtx()
			lastErr = parseErr
			break
		}
		// Safeguard #6: NO PlatformLogWriter (which would instantiate cachefile & trafficcontrol.Manager)
		// and NO Router.AppendTracker on the sidecar instance.
		sbOpts.Log = &option.LogOptions{Disabled: true}

		inst, newErr := box.New(box.Options{
			Context: ctx,
			Options: sbOpts,
		})
		if newErr != nil {
			cancelCtx()
			lastErr = fmt.Errorf("sidecar box.New: %w", newErr)
			break
		}

		if startErr := inst.Start(); startErr != nil {
			_ = inst.Close()
			cancelCtx()
			lastErr = fmt.Errorf("sidecar box.Start: %w", startErr)
			if isAddrInUseError(startErr) && attempt+1 < sidecarBindRetries {
				continue
			}
			break
		}

		// Safeguard #7: verify loopback listener is accepting TCP connections before returning.
		if readyErr := waitForSidecarReady(port, sidecarReadyTimeout); readyErr != nil {
			_ = inst.Close()
			cancelCtx()
			lastErr = readyErr
			break
		}

		bound = port
		instance = inst
		cancel = cancelCtx
		lastErr = nil
		break
	}

	if lastErr != nil {
		_ = globalEngine.recordError("sidecar start", lastErr)
		return marshalSidecarError(lastErr), lastErr
	}

	m.instance = instance
	m.cancel = cancel
	m.port = bound
	m.username = username
	m.password = password
	m.shedReason = ""
	m.lastActivity = time.Now()
	m.resetIdleTimerLocked()

	globalLogBuffer.Append(logLevelInfo, fmt.Sprintf("(sing-box sidecar) started on 127.0.0.1:%d", bound))

	res := sidecarStartResult{
		Active:   true,
		Host:     "127.0.0.1",
		Port:     bound,
		Username: username,
		Password: password,
		Error:    "",
	}
	payload, marshalErr := json.Marshal(res)
	return payload, marshalErr
}

func marshalSidecarError(err error) []byte {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	b, _ := json.Marshal(sidecarStartResult{
		Active: false,
		Host:   "127.0.0.1",
		Error:  msg,
	})
	return b
}

func (m *sidecarManager) stop() {
	m.mu.Lock()
	wasActive := m.instance != nil
	m.stopLocked("")
	m.mu.Unlock()
	if wasActive {
		freeOSMemory()
	}
}

func (m *sidecarManager) shed(reason string) {
	if strings.TrimSpace(reason) == "" {
		reason = "memory-pressure"
	}
	m.mu.Lock()
	wasActive := m.instance != nil
	m.stopLocked(reason)
	m.mu.Unlock()
	freeOSMemory()
	if wasActive {
		globalLogBuffer.Append(logLevelWarning, fmt.Sprintf("(sing-box sidecar) shed (%s) and freed OS memory", reason))
	} else {
		globalLogBuffer.Append(logLevelInfo, fmt.Sprintf("(sing-box sidecar) shed requested (%s); sidecar already stopped", reason))
	}
}

func (m *sidecarManager) stopLocked(shedReason string) {
	m.idleGen++
	if m.idleTimer != nil {
		m.idleTimer.Stop()
		m.idleTimer = nil
	}
	if m.instance != nil {
		_ = m.instance.Close()
		m.instance = nil
	}
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.port = 0
	m.username = ""
	m.password = ""
	if shedReason != "" {
		m.shedReason = shedReason
	}
}

func (m *sidecarManager) resetIdleTimerLocked() {
	m.idleGen++
	gen := m.idleGen
	if m.idleTimer != nil {
		m.idleTimer.Stop()
		m.idleTimer = nil
	}
	timeout := m.idleTimeout
	if timeout <= 0 {
		timeout = sidecarIdleTimeout
	}
	m.idleTimer = time.AfterFunc(timeout, func() {
		m.onIdleTimeout(gen)
	})
}

func (m *sidecarManager) onIdleTimeout(gen uint64) {
	m.mu.Lock()
	if m.idleGen != gen || m.instance == nil {
		m.mu.Unlock()
		return
	}
	if activeSidecarBridgeConns() > 0 {
		m.lastActivity = time.Now()
		m.resetIdleTimerLocked()
		m.mu.Unlock()
		return
	}
	m.stopLocked("idle-timeout")
	m.mu.Unlock()
	freeOSMemory()
	globalLogBuffer.Append(logLevelInfo, "(sing-box sidecar) auto-stopped after idle timeout and freed OS memory")
}

func (m *sidecarManager) touchActivity() {
	m.mu.Lock()
	if m.instance != nil {
		m.lastActivity = time.Now()
		m.resetIdleTimerLocked()
	}
	m.mu.Unlock()
}

func (m *sidecarManager) resetNetwork() {
	m.mu.Lock()
	inst := m.instance
	m.mu.Unlock()
	if inst != nil {
		resetSingBoxInstanceNetwork(inst)
	}
}

func (m *sidecarManager) isActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.instance != nil
}

func (m *sidecarManager) snapshotActivePort() (bool, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.instance != nil, m.port
}

func (m *sidecarManager) statusJSON() ([]byte, error) {
	m.mu.Lock()
	active := m.instance != nil
	port := m.port
	reason := m.shedReason
	m.mu.Unlock()

	conns := 0
	if active {
		conns = activeSidecarBridgeConns()
	}
	return json.Marshal(sidecarStatusDTO{
		Active:      active,
		Port:        port,
		ShedReason:  reason,
		Connections: conns,
	})
}

func activeSidecarBridgeConns() int {
	return globalEngine.activeSidecarConnections()
}
