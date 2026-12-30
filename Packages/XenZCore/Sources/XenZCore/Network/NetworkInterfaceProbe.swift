#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation

/// Probes active OS network interfaces to detect whether a usable non-loopback,
/// non-tunnel IPv4 address is currently assigned.
public enum NetworkInterfaceProbe {
    /// Returns `true` if at least one active, non-loopback, non-tunnel interface
    /// has a routable IPv4 address (excluding `0.0.0.0`, `127.0.0.0/8`,
    /// `169.254.0.0/16`, and the XenZVPN tunnel subnet `172.19.0.0/30`).
    ///
    /// Fails open (`true`) if `getifaddrs` fails, returns an empty list, or
    /// neither `Darwin` nor `Glibc` is available.
    public static func hasActiveIPv4() -> Bool {
        #if canImport(Darwin) || canImport(Glibc)
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsPtr) == 0, let head = ifaddrsPtr else {
            return true
        }
        defer { freeifaddrs(head) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = head
        while let current = cursor {
            let interface = current.pointee
            cursor = interface.ifa_next

            let flags = interface.ifa_flags
            guard (flags & UInt32(IFF_UP)) != 0,
                  (flags & UInt32(IFF_LOOPBACK)) == 0,
                  let namePtr = interface.ifa_name,
                  let addr = interface.ifa_addr
            else {
                continue
            }

            let name = String(cString: namePtr).lowercased()
            if name.hasPrefix("utun")
                || name.hasPrefix("lo")
                || name.hasPrefix("awdl")
                || name.hasPrefix("llw")
            {
                continue
            }

            guard Int32(addr.pointee.sa_family) == AF_INET else {
                continue
            }

            let hostOrderIP = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
                UInt32(bigEndian: sinPtr.pointee.sin_addr.s_addr)
            }

            // Ignore unspecified (0.0.0.0), loopback (127.0.0.0/8),
            // link-local (169.254.0.0/16), and tunnel subnet (172.19.0.0/30).
            if hostOrderIP == 0
                || (hostOrderIP & 0xFF00_0000) == 0x7F00_0000
                || (hostOrderIP & 0xFFFF_0000) == 0xA9FE_0000
                || (hostOrderIP & 0xFFFF_FFFC) == 0xAC13_0000
            {
                continue
            }

            return true
        }
        return false
        #else
        return true
        #endif
    }
}
