package xray

import (
	"fmt"
	"strings"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

const (
	coreTypeXray     = "xray"
	coreTypeSingBox  = "singbox"
	coreTypeDual     = "dual"
	coreSwitchSettle = 150 * time.Millisecond
)

// dualCoreMu serializes all primary core lifecycle transitions (Start, Reload,
// Stop, StartWithCore, ReloadWithCore). Lock ordering:
//
//	dualCoreMu -> globalEngine.mu -> ephemeralTestMu
//	dualCoreMu -> globalSingBox.mu
//	dualCoreMu -> globalSidecar.mu
var dualCoreMu sync.Mutex

func normalizeCoreType(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case coreTypeXray:
		return coreTypeXray, nil
	case coreTypeSingBox, "sing-box":
		return coreTypeSingBox, nil
	default:
		return "", fmt.Errorf("unsupported core type %q (expected %q or %q)", raw, coreTypeXray, coreTypeSingBox)
	}
}

func activePrimaryCore() string {
	if globalEngine.isRunning() {
		return coreTypeXray
	}
	if globalSingBox.isRunning() {
		return coreTypeSingBox
	}
	return ""
}

func transitionToCoreLocked(target string, configJSON string, tunFD int32, isReload bool) error {
	current := activePrimaryCore()
	if current != "" && current != target {
		// Validate target config BEFORE stopping the active primary core so invalid
		// configs leave the running tunnel intact.
		switch target {
		case coreTypeXray:
			if err := validateXrayConfig(configJSON); err != nil {
				return globalEngine.recordError("xray start", err)
			}
		case coreTypeSingBox:
			if err := validateSingBoxConfig(configJSON); err != nil {
				return globalEngine.recordError("sing-box start", err)
			}
		}

		// Single-Active-Core transition: stop old primary, close tracked sockets,
		// release memory, settle 150ms, reapply configured memory policy, boot target core.
		switch current {
		case coreTypeXray:
			_ = globalEngine.stop()
		case coreTypeSingBox:
			_ = globalSingBox.stop()
		}
		globalConnTracker.CloseAll()
		freeOSMemory()
		time.Sleep(coreSwitchSettle)
		opts := globalEngine.getOptions()
		applyMemoryPolicy(opts.MemoryLimitMB, opts.GCPercent)
		globalLogBuffer.Append(logLevelInfo, fmt.Sprintf("(XenZVPN) core transition %s -> %s complete", current, target))
	}

	switch target {
	case coreTypeXray:
		if isReload {
			return globalEngine.reload(configJSON, tunFD)
		}
		return globalEngine.start(configJSON, tunFD)
	case coreTypeSingBox:
		if isReload {
			return globalSingBox.reload(configJSON, tunFD)
		}
		return globalSingBox.start(configJSON, tunFD)
	default:
		return fmt.Errorf("unsupported core type %q", target)
	}
}

// SingBoxVersion returns the embedded sing-box version string (C.Version).
func SingBoxVersion() string {
	return C.Version
}

// CheckSingBoxConfig validates a sing-box 1.14 JSON configuration via include.Context,
// sing JSON unmarshaling, and a dry box.New check without starting the instance.
func CheckSingBoxConfig(configJSON string) error {
	if err := validateSingBoxConfig(configJSON); err != nil {
		return globalEngine.recordError("sing-box config validation", err)
	}
	return nil
}

// StartWithCore boots either Xray-core ("xray") or sing-box ("singbox") on tunFD,
// enforcing Single-Active-Core primary transitions.
func StartWithCore(coreType, configJSON string, tunFD int32) error {
	target, err := normalizeCoreType(coreType)
	if err != nil {
		return globalEngine.recordError("start core", err)
	}
	dualCoreMu.Lock()
	defer dualCoreMu.Unlock()
	return transitionToCoreLocked(target, configJSON, tunFD, false)
}

// ReloadWithCore validates and reloads the specified core ("xray" or "singbox") on
// tunFD, performing a clean Single-Active-Core transition if switching cores.
func ReloadWithCore(coreType, configJSON string, tunFD int32) error {
	target, err := normalizeCoreType(coreType)
	if err != nil {
		return globalEngine.recordError("reload core", err)
	}
	dualCoreMu.Lock()
	defer dualCoreMu.Unlock()
	return transitionToCoreLocked(target, configJSON, tunFD, true)
}

// ActiveCore reports the currently active core mode: "xray", "singbox", "dual", or "".
func ActiveCore() string {
	primary := activePrimaryCore()
	sidecar := globalSidecar.isActive()
	if primary != "" && sidecar {
		return coreTypeDual
	}
	if primary != "" {
		return primary
	}
	if sidecar {
		return coreTypeSingBox
	}
	return ""
}

// StartSidecar starts the headless loopback-authenticated sing-box SOCKS5 sidecar.
func StartSidecar(configJSON string) ([]byte, error) {
	return globalSidecar.start(configJSON)
}

// StopSidecar stops the headless sing-box sidecar and frees OS memory.
func StopSidecar() {
	globalSidecar.stop()
}

// ShedSidecar stops the sidecar under memory pressure, frees OS memory, and records the shed reason.
func ShedSidecar() {
	globalSidecar.shed("memory-pressure")
}

// SidecarStatus returns JSON status: {"active":bool,"port":int,"shedReason":string,"connections":int}.
func SidecarStatus() ([]byte, error) {
	return globalSidecar.statusJSON()
}

// SetPhysicalInterface overrides the physical egress interface name used on Darwin
// to bind outbound sing-box sockets via IP_BOUND_IF/IPV6_BOUND_IF.
func SetPhysicalInterface(name string) {
	setPhysicalInterfaceName(name)
}

// SetSidecarAttribution records a mapping from an Xray bridge outbound tag to the
// human-readable sing-box node name for connection chain enrichment.
func SetSidecarAttribution(bridgeTag, nodeName string) {
	setSidecarAttribution(bridgeTag, nodeName)
}

// TestSingBoxNode runs an ephemeral zero-TUN sing-box probe against testURL and returns
// JSON bytes: {"latencyMs":int,"statusCode":int,"warpStatus":string,"error":string}.
func TestSingBoxNode(configJSON, testURL string, timeoutMs int32) ([]byte, error) {
	return runEphemeralSingBoxNodeTestJSON(configJSON, testURL, timeoutMs)
}
