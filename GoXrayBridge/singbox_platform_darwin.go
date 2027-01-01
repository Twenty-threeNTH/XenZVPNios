//go:build darwin

package xray

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/sys/unix"
)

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
	name, err := unix.GetsockoptString(fd, darwinSysprotoControl, darwinUtunOptIfname)
	if err != nil {
		return "", fmt.Errorf("getsockopt UTUN_OPT_IFNAME: %w", err)
	}
	cleaned := strings.TrimRight(name, "\x00")
	if cleaned == "" {
		return "", fmt.Errorf("empty utun interface name for fd %d", fd)
	}
	return cleaned, nil
}

func isExcludedPhysicalInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return true
	}
	for _, prefix := range []string{"utun", "lo", "awdl", "llw", "bridge", "ipsec", "p2p", "anpi", "gif", "stf"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func interfaceHasRoutableAddr(iface net.Interface) bool {
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			continue
		}
		return true
	}
	return false
}

func interfacePriority(name string) int {
	lower := strings.ToLower(name)
	switch {
	case strings.HasPrefix(lower, "en"):
		return 3
	case strings.HasPrefix(lower, "pdp_ip"):
		return 2
	default:
		return 1
	}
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

	var bestIdx int
	var bestName string
	bestScore := -1

	for _, iface := range ifaces {
		if iface.Index <= 0 || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isExcludedPhysicalInterface(iface.Name) {
			continue
		}
		score := interfacePriority(iface.Name) * 10
		if interfaceHasRoutableAddr(iface) {
			score += 100
		}
		if score > bestScore {
			bestScore = score
			bestIdx = iface.Index
			bestName = iface.Name
		}
	}

	if bestIdx <= 0 {
		return 0, "", fmt.Errorf("no active physical interface found")
	}
	return bestIdx, bestName, nil
}

func bindSocketToInterface(fd int, ifaceIndex int) error {
	if ifaceIndex <= 0 {
		return nil
	}
	sa, err := unix.Getsockname(fd)
	if err == nil {
		switch sa.(type) {
		case *unix.SockaddrInet6:
			return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifaceIndex)
		case *unix.SockaddrInet4:
			return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, ifaceIndex)
		}
	}

	// Fallback when getsockname fails or returns an unexpected family on an unbound socket.
	if err4 := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_BOUND_IF, ifaceIndex); err4 == nil {
		return nil
	} else if !errors.Is(err4, unix.EINVAL) && !errors.Is(err4, unix.ENOPROTOOPT) && !errors.Is(err4, unix.EOPNOTSUPP) {
		return err4
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifaceIndex)
}
