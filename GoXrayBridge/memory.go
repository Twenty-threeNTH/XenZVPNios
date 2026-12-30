package xray

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"time"
)

const (
	defaultMemoryLimitMB  int32 = 28
	defaultGCPercent      int32 = 25
	idleScavengeInterval        = 60 * time.Second
	idleHeapThresholdByte       = 4 * 1024 * 1024 // 4 MiB
	scavengeMinProgress         = 512 * 1024      // 512 KiB
)

var (
	crashFileMu sync.Mutex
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
	if phys, ok := darwinPhysFootprintBytes(); ok && phys > 0 {
		physical = phys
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
		gcPercent = defaultGCPercent
	}
	debug.SetGCPercent(int(gcPercent))

	if memoryLimitMB <= 0 {
		memoryLimitMB = defaultMemoryLimitMB
	}
	debug.SetMemoryLimit(int64(memoryLimitMB) * 1024 * 1024)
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
	// debug.SetCrashOutput duplicates f's fd internally (Go 1.23+), so closing f
	// immediately avoids retaining an extra descriptor inside the iOS NE process.
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	_ = f.Close()
}

// startMemoryScavenger watches Go free heap and process physical footprint
// (task_info phys_footprint on Darwin) and trims memory when idle free heap
// accumulates or footprint reaches memoryLimitMB, backing off when trims stop
// making meaningful progress to avoid battery-draining GC storms.
func startMemoryScavenger(parent context.Context, memoryLimitMB int32) context.CancelFunc {
	if memoryLimitMB <= 0 {
		return func() {}
	}
	limitBytes := uint64(memoryLimitMB) << 20
	ctx, cancel := context.WithCancel(parent)

	go func() {
		ticker := time.NewTicker(idleScavengeInterval)
		defer ticker.Stop()

		samples := [...]metrics.Sample{
			{Name: "/memory/classes/heap/free:bytes"},
			{Name: "/memory/classes/heap/released:bytes"},
			{Name: "/memory/classes/total:bytes"},
		}
		readSample := func() (heapFree, physical uint64) {
			metrics.Read(samples[:])
			heapFree = sampleUint64(samples[0])
			heapReleased := sampleUint64(samples[1])
			total := sampleUint64(samples[2])
			if total > heapReleased {
				physical = total - heapReleased
			}
			if phys, ok := darwinPhysFootprintBytes(); ok && phys > 0 {
				physical = phys
			}
			return heapFree, physical
		}

		var lastNoProgressHeapFree uint64
		var lastNoProgressPhysical uint64
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				heapFree, physical := readSample()
				pressure := limitBytes > 0 && physical >= limitBytes
				if !shouldScavengeMemory(heapFree, physical, limitBytes) {
					lastNoProgressHeapFree = 0
					lastNoProgressPhysical = 0
					continue
				}
				if pressure {
					if lastNoProgressPhysical > 0 && physical <= lastNoProgressPhysical+scavengeMinProgress {
						continue
					}
					runtime.GC()
					debug.FreeOSMemory()
				} else {
					lastNoProgressPhysical = 0
					if lastNoProgressHeapFree > 0 && heapFree <= lastNoProgressHeapFree+scavengeMinProgress {
						continue
					}
					debug.FreeOSMemory()
				}
				afterHeapFree, afterPhysical := readSample()
				if physical > afterPhysical && physical-afterPhysical >= scavengeMinProgress {
					lastNoProgressHeapFree = 0
					lastNoProgressPhysical = 0
				} else {
					lastNoProgressHeapFree = afterHeapFree
					if pressure {
						lastNoProgressPhysical = afterPhysical
					}
				}
			}
		}
	}()

	return cancel
}

func currentMemoryBytes() int64 {
	if phys, ok := darwinPhysFootprintBytes(); ok && phys > 0 {
		return int64(phys)
	}
	return int64(readMemoryMetrics().inUseBytes)
}
