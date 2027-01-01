package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ipcMaxRequestBodyBytes = 1 << 20 // 1 MiB
	ipcMaxHeaderBytes      = 64 << 10
	ipcDefaultClientTimout = 5 * time.Second
	ipcLongClientTimeout   = 30 * time.Second

	ipcAuthMaxFailures     = 5
	ipcAuthFailureWindow   = 30 * time.Second
	ipcAuthLockoutDuration = 5 * time.Second
	ipcAuthMaxTrackedIPs   = 64
)

type ipcAuthFailureState struct {
	count        int
	windowStart  time.Time
	blockedUntil time.Time
}

type ipcAuthLimiter struct {
	mu      sync.Mutex
	clients map[string]*ipcAuthFailureState
	nowFn   func() time.Time
}

func newIPCAuthLimiter() *ipcAuthLimiter {
	return &ipcAuthLimiter{
		clients: make(map[string]*ipcAuthFailureState),
		nowFn:   time.Now,
	}
}

func (l *ipcAuthLimiter) now() time.Time {
	if l != nil && l.nowFn != nil {
		return l.nowFn()
	}
	return time.Now()
}

func (l *ipcAuthLimiter) isBlocked(clientKey string) bool {
	if l == nil {
		return false
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.clients[clientKey]
	if st == nil {
		return false
	}
	if now.Before(st.blockedUntil) {
		return true
	}
	if !st.windowStart.IsZero() && now.Sub(st.windowStart) > ipcAuthFailureWindow {
		delete(l.clients, clientKey)
	}
	return false
}

func (l *ipcAuthLimiter) recordFailure(clientKey string) {
	if l == nil {
		return
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if existing := l.clients[clientKey]; existing != nil {
		if now.Sub(existing.windowStart) > ipcAuthFailureWindow {
			existing.count = 1
			existing.windowStart = now
			existing.blockedUntil = time.Time{}
			return
		}
		existing.count++
		if existing.count >= ipcAuthMaxFailures {
			existing.blockedUntil = now.Add(ipcAuthLockoutDuration)
		}
		return
	}

	if len(l.clients) >= ipcAuthMaxTrackedIPs {
		for k, st := range l.clients {
			if !now.Before(st.blockedUntil) && now.Sub(st.windowStart) > ipcAuthFailureWindow {
				delete(l.clients, k)
			}
		}
	}
	// Enforce hard cap even if all tracked keys are still inside their active window.
	for len(l.clients) >= ipcAuthMaxTrackedIPs {
		var oldestKey string
		var oldestAt time.Time
		first := true
		for k, st := range l.clients {
			if first || st.windowStart.Before(oldestAt) {
				oldestKey = k
				oldestAt = st.windowStart
				first = false
			}
		}
		if first {
			break
		}
		delete(l.clients, oldestKey)
	}

	l.clients[clientKey] = &ipcAuthFailureState{
		count:       1,
		windowStart: now,
	}
}

func (l *ipcAuthLimiter) recordSuccess(clientKey string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.clients, clientKey)
	l.mu.Unlock()
}

func ipcClientKey(r *http.Request, isLoopbackTCP bool) string {
	if !isLoopbackTCP {
		return "unix"
	}
	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil && host != "" {
		return host
	}
	if remote == "" {
		return "tcp-unknown"
	}
	return remote
}

func isAllowedLoopbackHost(hostHeader string, port int) bool {
	host := strings.TrimSpace(hostHeader)
	if host == "" || port <= 0 {
		return false
	}
	expectedIPv4 := fmt.Sprintf("127.0.0.1:%d", port)
	expectedIPv6 := fmt.Sprintf("[::1]:%d", port)
	expectedLocalhost := fmt.Sprintf("localhost:%d", port)
	return host == expectedIPv4 || host == expectedIPv6 || strings.EqualFold(host, expectedLocalhost)
}

type ipcServer struct {
	mu         sync.Mutex
	opts       SetupOptions
	listener   net.Listener
	server     *http.Server
	srvCancel  context.CancelFunc
	socketPath string

	clientMu         sync.Mutex
	cachedSocketPath string
	cachedPort       int32
	cachedTransport  *http.Transport
}

var globalIPC = &ipcServer{}

func (s *ipcServer) configure(opts SetupOptions) {
	s.mu.Lock()
	s.opts = opts
	s.mu.Unlock()

	s.clientMu.Lock()
	if s.cachedTransport != nil && (s.cachedSocketPath != opts.IPCSocketPath || s.cachedPort != opts.IPCListenPort) {
		s.cachedTransport.CloseIdleConnections()
		s.cachedTransport = nil
	}
	s.clientMu.Unlock()
}

func (s *ipcServer) start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.server != nil {
		s.stopLocked()
	}

	opts := s.opts
	secret := strings.TrimSpace(opts.IPCSecret)
	if secret == "" {
		return fmt.Errorf("ipc start: non-empty ipcSecret is required for both unix socket and loopback TCP")
	}

	var (
		ln            net.Listener
		err           error
		sockPath      string
		isLoopbackTCP bool
		boundPort     int
	)

	if strings.TrimSpace(opts.IPCSocketPath) != "" {
		sockPath = opts.IPCSocketPath
		if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
			return fmt.Errorf("ipc start: mkdir: %w", err)
		}
		_ = os.Remove(sockPath)
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			return fmt.Errorf("ipc start: listen unix %q: %w", sockPath, err)
		}
		if chmodErr := os.Chmod(sockPath, 0o600); chmodErr != nil {
			_ = ln.Close()
			_ = os.Remove(sockPath)
			return fmt.Errorf("ipc start: chmod socket: %w", chmodErr)
		}
	} else if opts.IPCListenPort > 0 {
		addr := fmt.Sprintf("127.0.0.1:%d", opts.IPCListenPort)
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("ipc start: listen tcp %s: %w", addr, err)
		}
		isLoopbackTCP = true
		if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
			boundPort = tcpAddr.Port
		} else {
			boundPort = int(opts.IPCListenPort)
		}
	} else {
		return fmt.Errorf("ipc start: neither ipcSocketPath nor ipcListenPort is configured")
	}

	mux := s.buildMux()
	limiter := newIPCAuthLimiter()
	handler := wrapIPCSecurityMiddleware(mux, secret, isLoopbackTCP, boundPort, limiter)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	srv := &http.Server{
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return srvCtx },
		MaxHeaderBytes:    ipcMaxHeaderBytes,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	s.listener = ln
	s.server = srv
	s.srvCancel = srvCancel
	s.socketPath = sockPath

	go func() {
		_ = srv.Serve(ln)
	}()

	return nil
}

func wrapIPCSecurityMiddleware(next http.Handler, secret string, isLoopbackTCP bool, boundPort int, limiter *ipcAuthLimiter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isLoopbackTCP && !isAllowedLoopbackHost(r.Host, boundPort) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden host"})
			return
		}

		clientKey := ipcClientKey(r, isLoopbackTCP)
		if limiter.isBlocked(clientKey) {
			w.Header().Set("Retry-After", strconv.Itoa(int(ipcAuthLockoutDuration/time.Second)))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "too many unauthorized requests"})
			return
		}

		if !authorizeBearer(r.Header.Get("Authorization"), secret) {
			limiter.recordFailure(clientKey)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}

		limiter.recordSuccess(clientKey)
		next.ServeHTTP(w, r)
	})
}

func (s *ipcServer) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *ipcServer) stopLocked() {
	if s.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := s.server.Shutdown(ctx)
		cancel()
		if s.srvCancel != nil {
			s.srvCancel()
			s.srvCancel = nil
		}
		if err != nil {
			_ = s.server.Close()
		}
		s.server = nil
	} else if s.srvCancel != nil {
		s.srvCancel()
		s.srvCancel = nil
	}
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	if s.socketPath != "" {
		_ = os.Remove(s.socketPath)
		s.socketPath = ""
	}
	s.clientMu.Lock()
	if s.cachedTransport != nil {
		s.cachedTransport.CloseIdleConnections()
	}
	s.clientMu.Unlock()
}

func (s *ipcServer) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/logs", s.handleLogs)
	mux.HandleFunc("/v1/logs/clear", s.handleLogsClear)
	mux.HandleFunc("/v1/dns-queries", s.handleDNSQueries)
	mux.HandleFunc("/v1/dns-queries/clear", s.handleDNSQueriesClear)
	mux.HandleFunc("/v1/connections", s.handleConnections)
	mux.HandleFunc("/v1/connections/close", s.handleConnectionsClose)
	mux.HandleFunc("/v1/connections/close-all", s.handleConnectionsCloseAll)
	mux.HandleFunc("/v1/select", s.handleSelect)
	mux.HandleFunc("/v1/mode", s.handleMode)
	mux.HandleFunc("/v1/urltest", s.handleURLTest)
	mux.HandleFunc("/v1/stun", s.handleSTUN)
	mux.HandleFunc("/v1/network/reset", s.handleNetworkReset)
	return mux
}

func (s *ipcServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	if globalSingBox.isRunning() {
		writeJSONPooled(w, http.StatusOK, globalSingBox.status())
		return
	}
	writeJSONPooled(w, http.StatusOK, globalEngine.status())
}

func (s *ipcServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	var since int64
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed >= 0 {
			since = parsed
		}
	}
	entries, lastSeq := globalLogBuffer.Since(since)
	writeJSONPooled(w, http.StatusOK, map[string]any{
		"entries": entries,
		"lastSeq": lastSeq,
	})
}

func (s *ipcServer) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	globalLogBuffer.Clear()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *ipcServer) handleDNSQueries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	var since int64
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed >= 0 {
			since = parsed
		}
	}
	queries, lastSeq := globalDNSQueryBuffer.Since(since)
	writeJSONPooled(w, http.StatusOK, map[string]any{
		"queries": queries,
		"lastSeq": lastSeq,
	})
}

func (s *ipcServer) handleDNSQueriesClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	globalDNSQueryBuffer.Clear()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *ipcServer) handleConnections(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	var (
		conns       []connectionDTO
		activeCount int
	)
	if globalSingBox.isRunning() {
		conns, activeCount = globalSingBox.connections()
	} else {
		conns, activeCount = globalEngine.connections()
	}
	writeJSONPooled(w, http.StatusOK, map[string]any{
		"connections": conns,
		"activeCount": activeCount,
	})
}

func (s *ipcServer) handleConnectionsClose(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "id is required"})
		return
	}
	ok := globalEngine.closeConnection(req.ID) || globalSingBox.closeConnection(req.ID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok})
}

func (s *ipcServer) handleConnectionsCloseAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	closedX, canceledX := globalEngine.closeAllConnections()
	closedS, canceledS := globalSingBox.closeAllConnections()
	writeJSON(w, http.StatusOK, map[string]any{
		"closed":   closedX + closedS,
		"canceled": canceledX + canceledS,
	})
}

func (s *ipcServer) handleSelect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	var req struct {
		Tag string `json:"tag"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	var (
		selected string
		err      error
	)
	if globalSingBox.isRunning() {
		selected, err = globalSingBox.selectOutbound(req.Tag)
	} else {
		selected, err = globalEngine.selectOutbound(req.Tag)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"selectedTag": selected,
	})
}

func (s *ipcServer) handleMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	active, err := globalEngine.setMode(req.Mode)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"activeMode": active,
	})
}

func (s *ipcServer) handleURLTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	var req struct {
		URL       string   `json:"url"`
		TimeoutMs int      `json:"timeoutMs"`
		Tags      []string `json:"tags"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil && err != io.EOF {
		writeDecodeError(w, err)
		return
	}
	delays, err := runInTunnelURLTest(r.Context(), req.URL, req.TimeoutMs, req.Tags)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"delays":     map[string]int{},
			"testedAtMs": time.Now().UnixMilli(),
			"error":      err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"delays":     delays,
		"testedAtMs": time.Now().UnixMilli(),
	})
}

func (s *ipcServer) handleSTUN(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	var req struct {
		Server      string `json:"server"`
		OutboundTag string `json:"outboundTag"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil && err != io.EOF {
		writeDecodeError(w, err)
		return
	}
	res := runInTunnelSTUNTest(r.Context(), req.Server, req.OutboundTag)
	writeJSON(w, http.StatusOK, res)
}

func (s *ipcServer) handleNetworkReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if err := ResetNetwork(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *ipcServer) getTransport(opts SetupOptions) (*http.Transport, string, error) {
	s.clientMu.Lock()
	defer s.clientMu.Unlock()

	sockPath := strings.TrimSpace(opts.IPCSocketPath)
	var baseURL string
	if sockPath != "" {
		baseURL = "http://unix"
	} else if opts.IPCListenPort > 0 {
		baseURL = fmt.Sprintf("http://127.0.0.1:%d", opts.IPCListenPort)
	} else {
		return nil, "", fmt.Errorf("ipc request: no IPC socket or loopback port configured")
	}

	if s.cachedTransport != nil && s.cachedSocketPath == sockPath && s.cachedPort == opts.IPCListenPort {
		return s.cachedTransport, baseURL, nil
	}

	var tr *http.Transport
	if sockPath != "" {
		capturedPath := sockPath
		tr = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(ctx, "unix", capturedPath)
			},
			MaxIdleConns:        4,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
		}
	} else {
		tr = &http.Transport{
			DialContext: (&net.Dialer{
				Timeout: 3 * time.Second,
			}).DialContext,
			MaxIdleConns:        4,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
		}
	}

	if s.cachedTransport != nil {
		s.cachedTransport.CloseIdleConnections()
	}
	s.cachedTransport = tr
	s.cachedSocketPath = sockPath
	s.cachedPort = opts.IPCListenPort
	return tr, baseURL, nil
}

func (s *ipcServer) request(method, path, bodyJSON string) ([]byte, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	path = strings.TrimSpace(path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	s.mu.Lock()
	opts := s.opts
	s.mu.Unlock()

	tr, baseURL, err := s.getTransport(opts)
	if err != nil {
		return nil, err
	}

	timeout := ipcDefaultClientTimout
	if strings.HasPrefix(path, "/v1/urltest") || strings.HasPrefix(path, "/v1/stun") {
		timeout = ipcLongClientTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var bodyReader io.Reader
	if bodyJSON != "" {
		bodyReader = bytes.NewBufferString(bodyJSON)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("ipc request: %w", err)
	}
	if bodyJSON != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret := strings.TrimSpace(opts.IPCSecret); secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}

	client := &http.Client{Transport: tr}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ipc %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("ipc %s %s: read body: %w", method, path, err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("ipc %s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, nil
}

func authorizeBearer(headerVal, expectedSecret string) bool {
	if expectedSecret == "" {
		return false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(headerVal, prefix) {
		return false
	}
	provided := headerVal[len(prefix):]
	// Compare fixed-length SHA-256 digests so neither content nor length leaks via timing.
	pSum := sha256.Sum256([]byte(provided))
	eSum := sha256.Sum256([]byte(expectedSecret))
	return subtle.ConstantTimeCompare(pSum[:], eSum[:]) == 1
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return io.EOF
	}
	r.Body = http.MaxBytesReader(w, r.Body, ipcMaxRequestBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return io.EOF
	}
	return json.Unmarshal(trimmed, dst)
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "request body too large"})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
}

const (
	ipcPooledBufferInitBytes = 8 << 10   // 8 KiB
	ipcPooledBufferMaxBytes  = 256 << 10 // 256 KiB
)

var ipcJSONBufferPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, ipcPooledBufferInitBytes))
	},
}

func writeJSONPooled(w http.ResponseWriter, status int, payload any) {
	buf := ipcJSONBufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	err := json.NewEncoder(buf).Encode(payload)
	if err != nil {
		if buf.Cap() <= ipcPooledBufferMaxBytes {
			buf.Reset()
			ipcJSONBufferPool.Put(buf)
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "json encode failed"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
	if buf.Cap() <= ipcPooledBufferMaxBytes {
		buf.Reset()
		ipcJSONBufferPool.Put(buf)
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
}
