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
)

func findTunnelFileDescriptor() int32 {
	var ctlInfo unix.CtlInfo
	copy(ctlInfo.Name[:], darwinUtunControlName)

	for fd := 0; fd < 1024; fd++ {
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
