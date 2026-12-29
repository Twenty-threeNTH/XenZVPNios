package xray

import (
	"context"
	"math"
	"os"
	"runtime/debug"
	"runtime/metrics"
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

type memoryMetricsSnapshot struct {
	inUseBytes    uint64
	heapFreeBytes uint64
	physicalBytes uint64
}

func sampleUint64(s metrics.Sample) uint64 {
	if s.Value.Kind() == metrics.KindUint64 {
		return s.Value.Uint64()
	}
	return 0
}

func readMemoryMetrics() memoryMetricsSnapshot {
	samples := [...]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/memory/classes/metadata/mspan/inuse:bytes"},
		{Name: "/memory/classes/metadata/mcache/inuse:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/total:bytes"},
	}
	metrics.Read(samples[:])

	heapObjects := sampleUint64(samples[0])
	heapUnused := sampleUint64(samples[1])
	heapStacks := sampleUint64(samples[2])
	mspanInuse := sampleUint64(samples[3])
	mcacheInuse := sampleUint64(samples[4])
	heapFree := sampleUint64(samples[5])
	heapReleased := sampleUint64(samples[6])
	total := sampleUint64(samples[7])

	var physical uint64
	if total > heapReleased {
		physical = total - heapReleased
	}

	return memoryMetricsSnapshot{
		inUseBytes:    heapObjects + heapUnused + heapStacks + mspanInuse + mcacheInuse,
		heapFreeBytes: heapFree,
		physicalBytes: physical,
	}
}

func shouldScavengeMemory(heapFreeBytes, physicalBytes, limitBytes uint64) bool {
	return heapFreeBytes > idleHeapThresholdByte || (limitBytes > 0 && physicalBytes >= limitBytes)
}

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

		samples := [...]metrics.Sample{
			{Name: "/memory/classes/heap/free:bytes"},
			{Name: "/memory/classes/heap/released:bytes"},
			{Name: "/memory/classes/total:bytes"},
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				metrics.Read(samples[:])
				heapFree := sampleUint64(samples[0])
				heapReleased := sampleUint64(samples[1])
				total := sampleUint64(samples[2])
				var physical uint64
				if total > heapReleased {
					physical = total - heapReleased
				}
				if shouldScavengeMemory(heapFree, physical, limitBytes) {
					debug.FreeOSMemory()
				}
			}
		}
	}()

	return cancel
}

func currentMemoryBytes() int64 {
	return int64(readMemoryMetrics().inUseBytes)
}
