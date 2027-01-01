//go:build !darwin

package xray

import (
	"fmt"
	"net"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const linuxTUNIfReqSize = unix.IFNAMSIZ + 64

func dupTUNFD(fd int) (int, error) {
	if fd < 0 {
		return -1, fmt.Errorf("invalid tun fd %d", fd)
	}
	dupFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("fcntl F_DUPFD_CLOEXEC(%d): %w", fd, err)
	}
	return dupFD, nil
}

func queryTunnelInterfaceName(fd int) (string, error) {
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("TUN interface name lookup unsupported on %s", runtime.GOOS)
	}
	var ifr [linuxTUNIfReqSize]byte
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.TUNGETIFF),
		uintptr(unsafe.Pointer(&ifr[0])),
	)
	if errno != 0 {
		return "", fmt.Errorf("ioctl TUNGETIFF: %w", errno)
	}
	name := unix.ByteSliceToString(ifr[:])
	if name == "" {
		return "", fmt.Errorf("empty TUN interface name for fd %d", fd)
	}
	return name, nil
}

func isExcludedPhysicalInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	for _, prefix := range []string{"utun", "tun", "tap", "lo", "awdl", "llw", "bridge", "docker", "br-", "veth"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func detectPhysicalInterfaceIndex(overrideName string) (int, string, error) {
	override := strings.TrimSpace(overrideName)
	if override != "" {
		iface, err := net.InterfaceByName(override)
		if err != nil {
			return 0, "", fmt.Errorf("lookup physical interface %q: %w", override, err)
		}
		if iface.Index <= 0 {
			return 0, "", fmt.Errorf("physical interface %q has invalid index %d", override, iface.Index)
		}
		return iface.Index, iface.Name, nil
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, "", fmt.Errorf("list network interfaces: %w", err)
	}
	for _, iface := range ifaces {
		if iface.Index <= 0 || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isExcludedPhysicalInterface(iface.Name) {
			continue
		}
		return iface.Index, iface.Name, nil
	}
	return 0, "", fmt.Errorf("no active physical interface found")
}

func bindSocketToInterface(_ int, _ int) error {
	// Non-Darwin environments (e.g. Linux CI tests against loopback mocks) do not
	// need IP_BOUND_IF/IPV6_BOUND_IF to avoid iOS NE utun loops.
	return nil
}

// Keep syscall referenced if future non-Darwin platforms use it.
var _ = syscall.EINVAL
