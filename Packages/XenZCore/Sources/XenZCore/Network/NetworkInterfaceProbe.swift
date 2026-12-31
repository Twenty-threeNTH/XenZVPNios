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

            guard let namePtr = interface.ifa_name,
                  let addr = interface.ifa_addr,
                  Int32(addr.pointee.sa_family) == AF_INET
            else {
                continue
            }

            #if canImport(Darwin)
            guard Int(addr.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size else {
                continue
            }
            #endif

            let sin = UnsafeRawPointer(addr).loadUnaligned(as: sockaddr_in.self)
            let hostOrderIP = UInt32(bigEndian: sin.sin_addr.s_addr)
            if isRoutableIPv4Candidate(
                interfaceName: String(cString: namePtr),
                flags: UInt32(interface.ifa_flags),
                ipv4HostOrder: hostOrderIP
            ) {
                return true
            }
        }
        return false
        #else
        return true
        #endif
    }

    internal static func isRoutableIPv4Candidate(
        interfaceName: String,
        flags: UInt32,
        ipv4HostOrder: UInt32
    ) -> Bool {
        #if canImport(Darwin) || canImport(Glibc)
        let requiredFlags = UInt32(IFF_UP) | UInt32(IFF_RUNNING)
        guard (flags & requiredFlags) == requiredFlags,
              (flags & UInt32(IFF_LOOPBACK)) == 0
        else {
            return false
        }
        #endif

        let name = interfaceName.lowercased()
        if name.hasPrefix("utun")
            || name.hasPrefix("lo")
            || name.hasPrefix("awdl")
            || name.hasPrefix("llw")
            || name.hasPrefix("ipsec")
            || name.hasPrefix("bridge")
            || name.hasPrefix("ap")
            || name.hasPrefix("anpi")
            || name.hasPrefix("ppp")
        {
            return false
        }

        // Ignore unspecified (0.0.0.0), loopback (127.0.0.0/8),
        // link-local (169.254.0.0/16), and tunnel subnet (172.19.0.0/30).
        if ipv4HostOrder == 0
            || (ipv4HostOrder & 0xFF00_0000) == 0x7F00_0000
            || (ipv4HostOrder & 0xFFFF_0000) == 0xA9FE_0000
            || (ipv4HostOrder & 0xFFFF_FFFC) == 0xAC13_0000
        {
            return false
        }

        return true
    }
}
