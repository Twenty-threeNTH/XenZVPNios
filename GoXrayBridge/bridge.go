package xray

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// SetupOptions configures the Xray-core iOS bridge, filesystem locations,
// local IPC transport, bounded log ring buffer, and Jetsam memory budget.
// Exported via gomobile (-prefix Lib) as LibXraySetupOptions.
type SetupOptions struct {
	BasePath          string
	WorkingPath       string
	TempPath          string
	AssetPath         string
	IPCSocketPath     string
	IPCListenPort     int32
	IPCSecret         string
	LogMaxLines       int32
	MemoryLimitMB     int32
	GCPercent         int32
	CrashReportSource string
}

// Setup configures process-wide environment paths, crash reporting, memory limits,
// log interception, and socket tracking. Safe to call multiple times (e.g. when
// rotating loopback IPC secrets before reconnecting).
func Setup(options *SetupOptions) error {
	if options == nil {
		return fmt.Errorf("xray setup: options is nil")
	}
	opts := *options

	if opts.AssetPath == "" {
		opts.AssetPath = opts.WorkingPath
	}
	if opts.LogMaxLines <= 0 {
		opts.LogMaxLines = 350
	}
	if opts.MemoryLimitMB <= 0 {
		opts.MemoryLimitMB = defaultMemoryLimitMB
	}
	if opts.GCPercent <= 0 {
		opts.GCPercent = defaultGCPercent
	}

	for _, dir := range []string{opts.BasePath, opts.WorkingPath, opts.TempPath, opts.AssetPath} {
		if strings.TrimSpace(dir) != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("xray setup: create dir %q: %w", dir, err)
			}
		}
	}

	if opts.AssetPath != "" {
		_ = os.Setenv("XRAY_LOCATION_ASSET", opts.AssetPath)
	}
	if opts.TempPath != "" {
		_ = os.Setenv("TMPDIR", opts.TempPath)
	}

	globalLogBuffer.SetMaxLines(int(opts.LogMaxLines))
	registerXrayLogHandlersOnce()
	installConnTrackerOnce()
	applyMemoryPolicy(opts.MemoryLimitMB, opts.GCPercent)

	if opts.WorkingPath != "" {
		source := strings.TrimSpace(opts.CrashReportSource)
		if source == "" {
			source = "xray"
		}
		crashPath := filepath.Join(opts.WorkingPath, fmt.Sprintf("CrashReport-%s.log", sanitizeFileComponent(source)))
		setupCrashOutput(crashPath)
	}

	globalEngine.setOptions(opts)
	globalIPC.configure(opts)
	return nil
}

// Version returns the embedded Xray-core semantic version string (e.g. "26.12.22").
func Version() string {
	return core.Version()
}

// GoVersion returns the Go runtime version string (e.g. "go1.27.5").
func GoVersion() string {
	return runtime.Version()
}

// CheckConfig validates an Xray JSON configuration via Xray-core's loader and
// protobuf builder without starting or disturbing any running Xray instance.
func CheckConfig(configJSON string) error {
	if err := validateXrayConfig(configJSON); err != nil {
		return globalEngine.recordError("xray config validation", err)
	}
	return nil
}

// LastError returns the most recent Xray-core validation, startup, or reload
// error message (persisted in WorkingPath when configured).
func LastError() string {
	return globalEngine.getLastError()
}

// Start boots Xray-core with the supplied JSON configuration and iOS utun file
// descriptor (pass -1 for non-TUN configurations).
func Start(configJSON string, tunFD int32) error {
	return StartWithCore(coreTypeXray, configJSON, tunFD)
}

// Reload atomically validates configJSON and replaces the running Xray-core
// instance on tunFD (Xray duplicates tunFD via F_DUPFD_CLOEXEC so utun stays up).
func Reload(configJSON string, tunFD int32) error {
	return ReloadWithCore(coreTypeXray, configJSON, tunFD)
}

// Stop shuts down the active primary core (Xray or sing-box) before closing any
// active sing-box sidecar, then returns unused memory to the OS (Safeguard #7).
func Stop() error {
	dualCoreMu.Lock()
	defer dualCoreMu.Unlock()

	xrayErr := globalEngine.stop()
	sbErr := globalSingBox.stop()
	globalSidecar.stop()
	freeOSMemory()

	if xrayErr != nil {
		return xrayErr
	}
	return sbErr
}

// IsRunning reports whether a primary core instance (Xray-core or sing-box) is currently active.
func IsRunning() bool {
	return globalEngine.isRunning() || globalSingBox.isRunning()
}

// ResetNetwork closes tracked outbound TCP/UDP sockets and clears DNS cache on
// both Xray-core and any active sing-box instance (primary or sidecar) to recover
// cleanly across Wi-Fi/Cellular gateway changes or memory pressure (Safeguard #4).
func ResetNetwork() error {
	err := globalEngine.resetNetwork()
	globalSingBox.resetNetwork()
	globalSidecar.resetNetwork()
	freeOSMemory()
	return err
}

// FreeMemory triggers GC and releases unused heap pages back to the iOS kernel.
func FreeMemory() {
	freeOSMemory()
}

// WriteLog appends an entry directly into the shared bounded log ring buffer.
// Levels: 2=ERR, 3=WARN, 4=INFO, 5=DBG.
func WriteLog(level int32, message string) {
	globalLogBuffer.Append(level, message)
}

// StartIPCServer starts the local Unix domain socket or authenticated loopback
// TCP HTTP IPC server configured by Setup.
func StartIPCServer() error {
	return globalIPC.start()
}

// StopIPCServer gracefully shuts down the local IPC server and removes any Unix socket file.
func StopIPCServer() {
	globalIPC.stop()
}

// IPCRequest sends an HTTP request to the local tunnel IPC server configured by Setup
// and returns the raw JSON response bytes (imported as Data? in Swift to keep
// Objective-C/Swift nullability sound when an error occurs).
func IPCRequest(method, path, bodyJSON string) ([]byte, error) {
	return globalIPC.request(method, path, bodyJSON)
}

// GetTunnelFileDescriptor scans process file descriptors on Darwin/iOS for an open
// com.apple.net.utun_control socket and returns its fd, or -1 if none is found.
func GetTunnelFileDescriptor() int32 {
	return findTunnelFileDescriptor()
}

// RunSTUNTest performs a direct RFC 5389 / RFC 5780 STUN and NAT behavior test
// against server (default "stun.l.google.com:19302") and returns JSON bytes.
func RunSTUNTest(server string) ([]byte, error) {
	return runDirectSTUNTestJSON(server)
}

// TestNode runs an ephemeral zero-TUN Xray-core probe against testURL through the
// outbound configured in configJSON (supporting WireGuard/WARP+, obfs Hysteria2,
// mKCP, and multi-hop dialerProxy chains) without disturbing any running engine
// or global log handlers. Returns JSON bytes:
// {"latencyMs":int,"statusCode":int,"warpStatus":string,"error":string}.
func TestNode(configJSON, testURL string, timeoutMs int32) ([]byte, error) {
	return runEphemeralNodeTestJSON(configJSON, testURL, timeoutMs)
}

func sanitizeFileComponent(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "xray"
	}
	return b.String()
}
