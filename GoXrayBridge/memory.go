package xray

import (
	"context"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"time"
)

const (
	idleScavengeInterval  = 15 * time.Second
	idleHeapThresholdByte = 4 * 1024 * 1024 // 4 MiB
)

var (
	crashFileMu sync.Mutex
	crashFile   *os.File
)

func applyMemoryPolicy(memoryLimitMB int32, gcPercent int32) {
	if gcPercent <= 0 {
		gcPercent = 50
	}
	debug.SetGCPercent(int(gcPercent))

	if memoryLimitMB > 0 {
		debug.SetMemoryLimit(int64(memoryLimitMB) * 1024 * 1024)
	} else {
		debug.SetMemoryLimit(math.MaxInt64)
	}
}

func freeOSMemory() {
	debug.FreeOSMemory()
}

func setupCrashOutput(path string) {
	crashFileMu.Lock()
	defer crashFileMu.Unlock()

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		_ = f.Close()
		return
	}
	if crashFile != nil {
		_ = crashFile.Close()
	}
	crashFile = f
}

func startMemoryScavenger(parent context.Context, memoryLimitMB int32) context.CancelFunc {
	if memoryLimitMB <= 0 {
		return func() {}
	}
	limitBytes := uint64(memoryLimitMB) * 1024 * 1024
	ctx, cancel := context.WithCancel(parent)

	go func() {
		ticker := time.NewTicker(idleScavengeInterval)
		defer ticker.Stop()

		var ms runtime.MemStats
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runtime.ReadMemStats(&ms)
				if ms.HeapIdle > idleHeapThresholdByte || ms.HeapInuse >= limitBytes {
					debug.FreeOSMemory()
				}
			}
		}
	}()

	return cancel
}

func currentMemoryBytes() int64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.HeapInuse + ms.StackInuse + ms.MSpanInuse + ms.MCacheInuse)
}
