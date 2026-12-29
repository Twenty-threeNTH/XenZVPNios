//go:build darwin

package xray

import (
	"strings"

	"golang.org/x/sys/unix"
)

const (
	darwinUtunControlName = "com.apple.net.utun_control"
	darwinSysprotoControl = 2
	darwinUtunOptIfname   = 2

	minTunnelScanFD = 256
	maxTunnelScanFD = 4096
)

func resolveUtunControlID() uint32 {
	ctlFD, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, darwinSysprotoControl)
	if err != nil {
		return 0
	}
	defer unix.Close(ctlFD)

	var ctlInfo unix.CtlInfo
	copy(ctlInfo.Name[:], darwinUtunControlName)
	if err := unix.IoctlCtlInfo(ctlFD, &ctlInfo); err != nil {
		return 0
	}
	return ctlInfo.Id
}

func tunnelScanFDLimit() int {
	var rlim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rlim); err != nil {
		return 1024
	}
	if rlim.Cur == unix.RLIM_INFINITY || rlim.Cur > uint64(maxTunnelScanFD) {
		return maxTunnelScanFD
	}
	if rlim.Cur < uint64(minTunnelScanFD) {
		return minTunnelScanFD
	}
	return int(rlim.Cur)
}

func findTunnelFileDescriptor() int32 {
	var ctlInfo unix.CtlInfo
	copy(ctlInfo.Name[:], darwinUtunControlName)
	ctlInfo.Id = resolveUtunControlID()

	maxFD := tunnelScanFDLimit()
	for fd := 0; fd < maxFD; fd++ {
		sa, err := unix.Getpeername(fd)
		if err != nil {
			continue
		}
		sc, ok := sa.(*unix.SockaddrCtl)
		if !ok {
			continue
		}
		if ctlInfo.Id == 0 {
			if err := unix.IoctlCtlInfo(fd, &ctlInfo); err != nil {
				continue
			}
		}
		if sc.ID != ctlInfo.Id {
			continue
		}
		if name, err := unix.GetsockoptString(fd, darwinSysprotoControl, darwinUtunOptIfname); err == nil {
			if strings.HasPrefix(name, "utun") {
				return int32(fd)
			}
		} else {
			return int32(fd)
		}
	}
	return -1
}
