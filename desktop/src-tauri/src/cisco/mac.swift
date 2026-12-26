import AppKit
import Darwin
import Foundation
import Security
import SystemConfiguration

// Verify the command itself, including all architectures, rather than a
// containing app, installer receipt or the unrelated socket filter.
@_cdecl("wp_cisco_is_signed")
public func wpCiscoIsSigned(_ path: UnsafePointer<CChar>) -> Int32 {
    autoreleasepool {
        var code: SecStaticCode?
        var requirement: SecRequirement?
        let url = URL(fileURLWithPath: String(cString: path))
        let rule = #"anchor apple generic and identifier "vpn" and certificate leaf[subject.OU] = "DE8Y96K9QP""#
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate)
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
              let requirement,
              SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess else { return 0 }
        return 1
    }
}

// Avoid competing with the menu-bar client for ownership of a transition.
// The agent and socket filter must keep running.
@_cdecl("wp_cisco_gui_active")
public func wpCiscoGuiActive() -> Int32 {
    guard !Thread.isMainThread else { return 1 }
    return DispatchQueue.main.sync {
        NSWorkspace.shared.runningApplications.contains { app in
            let name = app.bundleURL?.lastPathComponent
            return name == "Cisco Secure Client.app" || name == "Cisco AnyConnect Secure Mobility Client.app"
        } ? 1 : 0
    }
}

// A change of tunnel interfaces or of Cisco's own DNS record invalidates
// the display cache. utun by itself never establishes Cisco connectivity.
@_cdecl("wp_cisco_network")
public func wpCiscoNetwork(_ fingerprint: UnsafeMutablePointer<UInt64>) -> Int32 {
    autoreleasepool {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let head = first else { return -1 }
        defer { freeifaddrs(head) }
        var hash = Hasher()
        var cursor = first
        while let current = cursor {
            let entry = current.pointee
            cursor = entry.ifa_next
            guard let name = entry.ifa_name, let addr = entry.ifa_addr else { continue }
            let family = Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            let interface = String(cString: name)
            guard interface.hasPrefix("utun") else { continue }
            hash.combine(interface)
            hash.combine(entry.ifa_flags)
            hash.combine(bytes: UnsafeRawBufferPointer(start: addr, count: Int(addr.pointee.sa_len)))
        }
        let key = "State:/Network/Service/com.cisco.anyconnect/DNS" as CFString
        let dns = SCDynamicStoreCopyValue(nil, key) as? [String: Any]
        let servers = dns?[kSCPropNetDNSServerAddresses as String] as? [String] ?? []
        hash.combine(servers)
        fingerprint.pointee = UInt64(bitPattern: Int64(hash.finalize()))
        return servers.contains(where: { !$0.isEmpty }) ? 1 : 0
    }
}

// Secure Client may publish supplemental resolvers instead of replacing
// the primary LAN resolver. Never infer Cisco DNS from an arbitrary utun.
@_cdecl("wp_cisco_servers")
public func wpCiscoServers(_ output: UnsafeMutablePointer<UInt32>, _ capacity: Int,
                           _ index: UnsafeMutablePointer<UInt32>) -> Int32 {
    autoreleasepool {
        let prefix = "State:/Network/Service/com.cisco.anyconnect/"
        guard let dns = SCDynamicStoreCopyValue(nil, (prefix + "DNS") as CFString) as? [String:Any],
              let servers = dns[kSCPropNetDNSServerAddresses as String] as? [String] else { return 0 }
        if let service = SCDynamicStoreCopyValue(nil, (prefix + "IPv4") as CFString) as? [String:Any],
           let name = service["InterfaceName"] as? String {
            guard name.hasPrefix("utun"), if_nametoindex(name) != 0 else { return -1 }
            index.pointee = if_nametoindex(name)
        }
        var count = 0
        for address in servers {
            var ip = in_addr()
            guard inet_pton(AF_INET, address, &ip) == 1 else { continue }
            guard count < capacity else { return -1 }
            output[count] = UInt32(bigEndian: ip.s_addr)
            count += 1
        }
        return Int32(count)
    }
}
