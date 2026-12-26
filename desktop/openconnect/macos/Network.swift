// OpenConnect 9.21 hook. Only split IPv4 on its verified utun.
// The CLI ignores the hook's exit code. The controller must also require
// a fresh readiness file and stop the CLI on timeout.
import Foundation
import Darwin
#if !NETWORK_TEST
import SystemConfiguration
#endif

enum NetworkError: Error { case rejected }
func require(_ value: Bool) throws {
    if !value { throw NetworkError.rejected }
}

// Only these immutable codes may cross the privileged boundary. Do not
// retain the underlying error: it can contain addresses or command output.
enum HookStage: String, Error, CaseIterable {
    case owner = "oc_hook_owner"
    case policy = "oc_hook_policy"
    case fd = "oc_hook_fd"
    case device = "oc_hook_device"
    case ifconfig = "oc_hook_ifconfig"
    case route = "oc_hook_route"
    case gateway = "oc_hook_gateway"
    case dns = "oc_hook_dns"
    case monitor = "oc_hook_monitor"
    case lease = "oc_hook_lease"
    case dnsStore = "oc_hook_dns_store"
    case dnsRoute = "oc_hook_dns_route"
    case routeCheck = "oc_hook_route_check"
    case routeDump = "oc_hook_route_dump"
    case routeMissing = "oc_hook_route_missing"
    case routeFlags = "oc_hook_route_flags"
    case routeConflict = "oc_hook_route_conflict"
    case routeDefault = "oc_hook_route_default"
    case routeScoped = "oc_hook_route_scoped"
    case routeDuplicate = "oc_hook_route_duplicate"
    case lanPresent = "oc_hook_existing_lan"
    case hostPresent = "oc_hook_existing_host"
    case scopedPresent = "oc_hook_existing_scope"
    case clonePresent = "oc_hook_existing_clone"
    case routeUnbound = "oc_hook_route_unbound"
    case routeVPN = "oc_hook_route_vpn"
    case routeLAN = "oc_hook_route_lan"
    case routeLocal = "oc_hook_route_local"
    case spawn = "oc_hook_spawn"
    case reconnect = "oc_hook_reconnect"
}

func checked<T>(_ stage: HookStage, _ work: () throws -> T) throws -> T {
    do { return try work() }
    catch let specific as HookStage { throw specific }
    catch { throw stage }
}

private func decimal(_ text: String?, _ range: ClosedRange<Int>) throws -> Int {
    guard let text, text.utf8.count <= 10, let number = Int(text),
          String(number) == text, range.contains(number) else { throw NetworkError.rejected }
    return number
}

private struct IPv4 {
    let value: UInt32

    init(_ text: String?, unicast: Bool = false) throws {
        guard let text, text.utf8.count <= 15 else { throw NetworkError.rejected }
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        try require(parts.count == 4)
        var result: UInt32 = 0
        for part in parts {
            result = (result << 8) | UInt32(try decimal(String(part), 0...255))
        }
        if unicast {
            let first = result >> 24
            try require(first > 0 && first != 127 && first < 224)
        }
        value = result
    }

    static func text(_ ip: UInt32) -> String {
        [24, 16, 8, 0].map { String((ip >> $0) & 255) }.joined(separator: ".")
    }

    var text: String { Self.text(value) }
}

struct Prefix: Hashable {
    let base: UInt32
    let bits: Int
    var mask: UInt32 { UInt32.max << (32 - bits) }
    var address: String { IPv4.text(base) }
    var command: [String] {
        bits == 32 ? ["-host", address] : ["-net", address, "-netmask", IPv4.text(mask)]
    }
    func contains(_ address: UInt32) -> Bool { address & mask == base }
}

enum Update: Equatable { case ignore, verify, lost }

// NET_RT_DUMP uses variable-length sockaddr records padded to 32 bits,
// even on arm64. Masks have no required family and may omit trailing zero
// bytes, including the entire sockaddr for the default route.
private struct RouteRow {
    let prefix: Prefix
    let index: UInt32
    let flags: Int32

    init(_ data: UnsafeRawBufferPointer, _ header: rt_msghdr) throws {
        var offset = MemoryLayout<rt_msghdr>.size
        var destination: UInt32?
        var mask: UInt32?
        for field in [RTA_DST, RTA_GATEWAY, RTA_NETMASK] where header.rtm_addrs & field != 0 {
            try require(offset < data.count)
            let size = Int(data[offset])
            let stride = size == 0 ? 4 : (size + 3) & ~3
            try require(offset + stride <= data.count)
            if field == RTA_DST {
                try require(size >= 8 && data[offset + 1] == AF_INET)
                destination = UInt32(bigEndian: data.loadUnaligned(fromByteOffset: offset + 4, as: UInt32.self))
            } else if field == RTA_NETMASK {
                var value: UInt32 = 0
                for i in 0..<4 where size > i + 4 {
                    value |= UInt32(data[offset + 4 + i]) << (24 - i * 8)
                }
                mask = value
            }
            offset += stride
        }
        if header.rtm_flags & RTF_HOST != 0 { mask = UInt32.max }
        guard let destination, let mask else { throw HookStage.routeDump }
        prefix = Prefix(base: destination, bits: mask.nonzeroBitCount)
        try require(prefix.mask == mask && prefix.contains(destination))
        index = UInt32(header.rtm_index)
        flags = header.rtm_flags
    }

    var usable: Bool {
        let invalid = RTF_REJECT | RTF_BLACKHOLE | RTF_LOCAL | RTF_MULTICAST | RTF_BROADCAST |
            RTF_DYNAMIC | RTF_MODIFIED | RTF_IFSCOPE | RTF_LLINFO | RTF_WASCLONED
        return flags & RTF_UP != 0 && flags & invalid == 0
    }
}

struct NetworkPlan {
    let device: String
    let mtu: Int
    let address: String
    let dns: [String]
    let routes: [Prefix]
    let gateway: String

    init(_ env: [String: String]) throws {
        let device = env["TUNDEV"] ?? ""
        try require(device.hasPrefix("utun"))
        _ = try decimal(String(device.dropFirst(4)), 0...254)
        for name in ["INTERNAL_IP6_ADDRESS", "INTERNAL_IP6_NETMASK", "INTERNAL_IP6_DNS",
                     "CISCO_SPLIT_EXC", "CISCO_IPV6_SPLIT_INC", "CISCO_IPV6_SPLIT_EXC"] {
            try require((env[name] ?? "").isEmpty)
        }
        let ip = try IPv4(env["INTERNAL_IP4_ADDRESS"], unicast: true)
        let remote = try IPv4(env["VPNGATEWAY"], unicast: true)
        let mask = try IPv4(env["INTERNAL_IP4_NETMASK"] ?? "255.255.255.255").value
        let local = Prefix(base: ip.value & mask, bits: mask.nonzeroBitCount)
        try require(local.bits >= 2 && mask == local.mask && !local.contains(remote.value))
        if let hint = env["INTERNAL_IP4_NETMASKLEN"] {
            try require(try decimal(hint, 2...32) == local.bits)
        }
        let count = try decimal(env["CISCO_SPLIT_INC"], 1...128)
        var routes: [Prefix] = []
        for i in 0..<count {
            let field = "CISCO_SPLIT_INC_\(i)_"
            let base = try IPv4(env[field + "ADDR"]).value
            let bits = try decimal(env[field + "MASKLEN"], 2...32)
            let prefix = Prefix(base: base, bits: bits)
            if let hint = env[field + "MASK"] {
                try require(try IPv4(hint).value == prefix.mask)
            }
            for key in ["PROTOCOL", "SPORT", "DPORT"] {
                if let restriction = env[field + key] { try require(restriction == "0") }
            }
            try require(prefix.contains(base) && !prefix.contains(remote.value))
            try require(!prefix.contains(0x7f000001) && base >> 24 != 127 && base >> 24 < 224 && base != 0)
            if !routes.contains(prefix) { routes.append(prefix) }
        }
        // utun is point-to-point. A /32 assignment alone does not provide
        // the IPv4 subnet route that Wintun creates on Windows.
        if local.bits < 32 && !routes.contains(where: { $0.bits <= local.bits && $0.contains(ip.value) }) {
            try require(!local.contains(0x7f000001) && local.base != 0)
            routes.append(local)
        }
        let servers = (env["INTERNAL_IP4_DNS"] ?? "").split(separator: " ")
        try require((1...3).contains(servers.count))
        let dns = try servers.map { text -> String in
            let resolver = try IPv4(String(text), unicast: true)
            try require(resolver.value != ip.value && routes.contains { $0.contains(resolver.value) })
            return resolver.text
        }
        self.device = device
        self.mtu = try decimal(env["INTERNAL_IP4_MTU"], 576...65535)
        self.address = ip.text
        self.gateway = remote.text
        self.dns = dns
        self.routes = routes
    }

    func configure(_ execute: (String, [String]) throws -> Void) throws {
        try execute("/sbin/ifconfig", [device, "inet", address, address, "netmask",
                                       "255.255.255.255", "mtu", String(mtu), "up"])
        for route in routes {
            try execute("/sbin/route", ["-n", "add"] + route.command + ["-interface", device, "-ifp", device])
        }
    }

    // A best-route lookup for the network's first address is not proof of
    // the prefix. It may return a host, a cached route or a broader route.
    func verifyTable(_ bytes: UnsafeRawBufferPointer, index: UInt32, preflight: Bool = false,
                     name: (UInt32) -> String?) throws {
        try checked(.routeDump) {
            try require(index != 0 && !bytes.isEmpty)
            var expected = Set(routes)
            var unusable = Set<Prefix>()
            var scopedDefault = false
            var ordinaryDefault = false
            let local = try IPv4(address).value
            var offset = 0
            let size = MemoryLayout<rt_msghdr>.size
            while offset < bytes.count {
                try require(bytes.count - offset >= size)
                let hdr = bytes.loadUnaligned(fromByteOffset: offset, as: rt_msghdr.self)
                let length = Int(hdr.rtm_msglen)
                // A sysctl dump isn't a response to an RTM_GET request. The
                // record layout and flags matter, not the change opcode.
                try require(hdr.rtm_version == RTM_VERSION && hdr.rtm_errno == 0 &&
                            length >= size && length <= bytes.count - offset)
                let record = UnsafeRawBufferPointer(rebasing: bytes[offset..<(offset + length)])
                let row = try RouteRow(record, hdr)
                offset += length
                let prefix = row.prefix
                if preflight {
                    if routes.contains(prefix), row.index != index {
                        if row.flags & RTF_WASCLONED != 0 { throw HookStage.clonePresent }
                        if row.flags & RTF_IFSCOPE != 0 { throw HookStage.scopedPresent }
                        if prefix.bits == 32 { throw HookStage.hostPresent }
                        throw HookStage.lanPresent
                    }
                    continue
                }
                // Darwin may add an interface-scoped default for sockets
                // bound to this utun. It cannot stand in for any split
                // route or for the ordinary, unscoped default. Verify
                // route("default") and the VPN peer independently as well.
                if prefix.bits == 0 && row.index != index && row.index != 0 && row.usable {
                    ordinaryDefault = true
                }
                if row.index == index && prefix.bits < 2 {
                    guard row.flags & RTF_IFSCOPE != 0 else { throw HookStage.routeDefault }
                    let invalid = RTF_REJECT | RTF_BLACKHOLE | RTF_DYNAMIC | RTF_MODIFIED
                    guard prefix.bits == 0 && row.flags & (RTF_UP | invalid) == RTF_UP
                    else { throw HookStage.routeScoped }
                    scopedDefault = true
                    continue
                }
                // An address assigned to this utun can have an automatic
                // local /32 on lo0. It proves no advertised route.
                if prefix.bits == 32 && prefix.base == local && row.flags & RTF_LOCAL != 0 {
                    continue
                }
                guard routes.contains(where: {
                    $0.bits <= prefix.bits && $0.contains(prefix.base)
                }) else { continue }
                // Another interface must not override even part of a protected
                // network. Never delete or change it to make this check pass.
                if row.index != index {
                    if let device = name(row.index) {
                        if device == "lo0" { throw HookStage.routeLocal }
                        if device.hasPrefix("en") && UInt32(device.dropFirst(2)) != nil {
                            throw routes.contains(prefix) ? HookStage.routeDuplicate : HookStage.routeLAN
                        }
                        if device.hasPrefix("utun") { throw HookStage.routeVPN }
                    } else { throw HookStage.routeUnbound }
                    throw HookStage.routeConflict
                }
                if row.flags & (RTF_REJECT | RTF_BLACKHOLE) != 0 { throw HookStage.routeFlags }
                if row.usable { expected.remove(prefix) }
                else if expected.contains(prefix) { unusable.insert(prefix) }
            }
            if preflight { return }
            if scopedDefault && !ordinaryDefault { throw HookStage.routeScoped }
            if !expected.isDisjoint(with: unusable) { throw HookStage.routeFlags }
            if !expected.isEmpty { throw HookStage.routeMissing }
        }
    }

    // The global resolver must be first. A scoped or per-domain entry
    // alone does not confirm ordinary system DNS.
    func resolverReady(_ text: String) -> Bool {
        var reading = false
        var servers: [String] = []
        for raw in text.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("DNS configuration (for scoped queries)") { break }
            if line.hasPrefix("resolver #") {
                if reading { break }
                reading = true
                continue
            }
            guard reading, let separator = line.firstIndex(of: ":") else { continue }
            let key = line[..<separator].trimmingCharacters(in: .whitespaces)
            let value = line[line.index(after: separator)...].trimmingCharacters(in: .whitespaces)
            if key.hasPrefix("nameserver[") { servers.append(value) }
            if key == "domain" && !value.isEmpty { return false }
            if key == "if_index" && !value.hasSuffix("(\(device))") { return false }
            if key == "reach" {
                guard let flags = value.split(separator: " ").first, flags.hasPrefix("0x"),
                      let bits = UInt32(flags.dropFirst(2), radix: 16), bits & 2 != 0,
                      !value.contains("Not Reachable") else { return false }
            }
        }
        return servers == dns
    }

    // Read-only route queries generate RTM_GET themselves. Ignore them,
    // cloned per-host entries, ARP churn and traffic on unrelated networks.
    func update(_ data: UnsafeRawBufferPointer, index: UInt32) throws -> Update {
        try require(data.count >= 4 && data.loadUnaligned(as: UInt16.self) == data.count)
        try require(data[2] == RTM_VERSION)
        let type = Int32(data[3])
        switch type {
        case RTM_DELADDR, RTM_NEWADDR:
            try require(data.count >= MemoryLayout<ifa_msghdr>.size)
            let header = data.loadUnaligned(as: ifa_msghdr.self)
            return header.ifam_index == index ? .verify : .ignore
        case RTM_IFINFO, RTM_IFINFO2:
            try require(data.count >= MemoryLayout<if_msghdr>.size)
            let header = data.loadUnaligned(as: if_msghdr.self)
            return header.ifm_index == index && header.ifm_flags & IFF_UP == 0 ? .lost : .ignore
        case RTM_ADD, RTM_DELETE, RTM_CHANGE, RTM_REDIRECT:
            let offset = MemoryLayout<rt_msghdr>.size
            try require(data.count >= offset)
            let header = data.loadUnaligned(as: rt_msghdr.self)
            if header.rtm_errno != 0 || header.rtm_flags & (RTF_LLINFO | RTF_WASCLONED) != 0 {
                return .ignore
            }
            try require(header.rtm_addrs & RTA_DST != 0 && data.count >= offset + 8)
            if data[offset + 1] != AF_INET { return .ignore }
            let dst = UInt32(bigEndian: data.loadUnaligned(fromByteOffset: offset + 4, as: UInt32.self))
            if dst == 0 { return .verify }
            if type == RTM_DELETE && (header.rtm_index == index || header.rtm_index == 0) &&
                routes.contains(where: { $0.base == dst }) { return .lost }
            if routes.contains(where: { $0.contains(dst) }) {
                if type != RTM_DELETE && header.rtm_index != index { return .lost }
                return type == RTM_ADD ? .ignore : .verify
            }
            return header.rtm_index == index || IPv4.text(dst) == gateway ? .verify : .ignore
        default: return .ignore
        }
    }
}

#if !NETWORK_TEST
private let install = "/Library/PrivilegedHelperTools/dev.wirepilot.vpn/"
private let script = install + "wp-network"
private let runtime = "/private/var/run/dev.wirepilot.vpn"
private let state = runtime + "/state"
private let cli = install + "openconnect"

private func image(_ pid: pid_t) -> String? {
    var bytes = [CChar](repeating: 0, count: 4096)
    guard pid > 1, proc_pidpath(pid, &bytes, UInt32(bytes.count)) > 0 else { return nil }
    return String(decoding: bytes.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
}

private struct Owner {
    let pid: pid_t
    let parent: pid_t
    let born: UInt64

    init(_ pid: pid_t) throws {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        try require(pid > 1 && proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size)
        try require(info.pbi_uid == 0 && info.pbi_pid == UInt32(pid))
        self.pid = pid
        self.parent = Int32(info.pbi_ppid)
        self.born = info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec
    }

    func live() -> Bool {
        guard let current = try? Owner(pid) else { return false }
        return born == current.born && image(pid) == cli
    }

    func stop() {
        // OpenConnect ignores a failed hook. Only terminate the same verified
        // process. Closing its utun removes this session's interface routes.
        if live() { _ = kill(pid, SIGKILL) }
    }
}

private func checkDirectory() throws {
    var dir = stat()
    try require(lstat(runtime, &dir) == 0 && dir.st_uid == 0 &&
                dir.st_mode & S_IFMT == S_IFDIR && dir.st_mode & 0o7777 == 0o700)
}

private func record(_ failure: HookStage, owner: Owner) {
    guard owner.live(), (try? checkDirectory()) != nil else { return }
    let bytes = Data(failure.rawValue.utf8)
    let temporary = runtime + "/failure-" + UUID().uuidString
    do {
        try bytes.write(to: URL(fileURLWithPath: temporary), options: .withoutOverwriting)
        defer { unlink(temporary) }
        // The controller clears the marker before starting this session.
        // Preserve the first failure if a later hook or the holder also fails.
        _ = link(temporary, runtime + "/hook-error")
    } catch { return }
}

// OpenConnect 9.21's Darwin backend binds utunN with sc_unit = N + 1.
// Check the control socket in the verified parent even if the script shell
// closes all inherited descriptors before exec.
private func verifyTunnel(_ owner: Owner, _ name: String) throws {
    let n = try decimal(String(name.dropFirst(4)), 0...254)
    try require(owner.live() && wp_owns_utun(owner.pid, UInt32(n + 1)) == 1 && owner.live())
}

private func addresses(_ device: String) throws -> [String] {
    var head: UnsafeMutablePointer<ifaddrs>?
    try require(getifaddrs(&head) == 0)
    defer { freeifaddrs(head) }
    var addresses: [String] = []
    var current = head
    while let row = current?.pointee {
        current = row.ifa_next
        guard String(cString: row.ifa_name) == device, let address = row.ifa_addr,
              address.pointee.sa_family == AF_INET else { continue }
        try require(row.ifa_flags & UInt32(IFF_POINTOPOINT) != 0 && row.ifa_flags & UInt32(IFF_UP) != 0)
        let ip = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
        addresses.append(IPv4.text(UInt32(bigEndian: ip)))
    }
    return addresses
}

@discardableResult
private func run(_ exe: String, _ args: [String]) throws -> String {
    let task = Process(), pipe = Pipe()
    task.executableURL = URL(fileURLWithPath: exe)
    task.arguments = args
    task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
    task.currentDirectoryURL = URL(fileURLWithPath: "/")
    task.standardInput = FileHandle.nullDevice
    task.standardOutput = pipe
    task.standardError = FileHandle.nullDevice
    try task.run()
    let timeout = DispatchWorkItem { if task.isRunning { task.terminate() } }
    DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(3), execute: timeout)
    defer { timeout.cancel() }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    try require(task.terminationStatus == 0 && data.count <= 1024 * 1024)
    return String(decoding: data, as: UTF8.self)
}

private func route(_ address: String) throws -> String {
    let result = try run("/sbin/route", ["-n", "get", address])
    for line in result.split(separator: "\n") {
        let parts = line.split(separator: ":", maxSplits: 1)
        if parts.count == 2 && parts[0].trimmingCharacters(in: .whitespaces) == "interface" {
            let name = parts[1].trimmingCharacters(in: .whitespaces)
            try require(!name.isEmpty)
            return name
        }
    }
    throw NetworkError.rejected
}

private func installDNS(_ plan: NetworkPlan) throws -> SCDynamicStore {
    guard let store = SCDynamicStoreCreate(nil, "WirePilot" as CFString, nil, nil) else {
        throw HookStage.dnsStore
    }
    // Neither entry replaces a service. Closing the store, including on
    // SIGKILL, removes both temporary values. No router or default route.
    let service = "State:/Network/Service/" + UUID().uuidString
    let ipv4: [String: Any] = [
        "InterfaceName": plan.device, "Addresses": [plan.address],
        "DestAddresses": [plan.address], "SubnetMasks": ["255.255.255.255"]
    ]
    let dns: [String: Any] = [
        "ServerAddresses": plan.dns, "SupplementalMatchDomains": [""],
        "SupplementalMatchOrders": [100000], "SearchOrder": 100000
    ]
    try checked(.dnsStore) {
        try require(SCDynamicStoreAddTemporaryValue(store, (service + "/IPv4") as CFString, ipv4 as CFDictionary))
        try require(SCDynamicStoreAddTemporaryValue(store, (service + "/DNS") as CFString, dns as CFDictionary))
    }
    for delay in [0, 100, 200, 400, 800, 1200, 1600] {
        if delay > 0 { usleep(useconds_t(delay * 1000)) }
        if plan.resolverReady(try run("/usr/sbin/scutil", ["--dns"])) { return store }
    }
    throw NetworkError.rejected
}

// SCDynamicStore and the route socket feed the same blocking kqueue as
// process death. EV_CLEAR coalesces notifications. The callbacks never
// run commands or change the store, even when configd reconnects.
private func observeDNS(_ queue: Int32, _ delivery: DispatchQueue,
                        _ plan: NetworkPlan) throws -> SCDynamicStore {
    var changed = kevent(ident: 1, filter: Int16(EVFILT_USER), flags: UInt16(EV_ADD | EV_CLEAR),
                         fflags: 0, data: 0, udata: nil)
    try require(kevent(queue, &changed, 1, nil, 0, nil) == 0)
    var context = SCDynamicStoreContext(version: 0, info: UnsafeMutableRawPointer(bitPattern: Int(queue)),
                                       retain: nil, release: nil, copyDescription: nil)
    let callback: SCDynamicStoreCallBack = { _, _, info in
        let fd = Int32(Int(bitPattern: info))
        var signal = kevent(ident: 1, filter: Int16(EVFILT_USER), flags: 0,
                            fflags: UInt32(NOTE_TRIGGER), data: 0, udata: nil)
        while kevent(fd, &signal, 1, nil, 0, nil) == -1 && errno == EINTR {}
    }
    guard let store = SCDynamicStoreCreate(nil, "WirePilot Monitor" as CFString, callback, &context)
    else { throw NetworkError.rejected }
    let keys = ["State:/Network/Global/DNS", "State:/Network/Global/IPv4",
                "State:/Network/Interface/\(plan.device)/IPv4"]
    let patterns = ["State:/Network/Service/[^/]+/DNS"]
    try require(SCDynamicStoreSetNotificationKeys(store, keys as CFArray, patterns as CFArray))
    try require(SCDynamicStoreSetDispatchQueue(store, delivery))
    return store
}

private func listen(_ queue: Int32) throws -> Int32 {
    let fd = socket(PF_ROUTE, SOCK_RAW, AF_INET)
    try require(fd >= 0)
    var event = kevent(ident: UInt(fd), filter: Int16(EVFILT_READ), flags: UInt16(EV_ADD),
                       fflags: 0, data: 0, udata: nil)
    if fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 || kevent(queue, &event, 1, nil, 0, nil) != 0 {
        close(fd)
        throw NetworkError.rejected
    }
    return fd
}

private func verifySplit(_ plan: NetworkPlan, _ index: UInt32, preflight: Bool = false) throws {
    var count = 0
    guard let table = wp_ipv4_table(&count) else { throw HookStage.routeDump }
    defer { free(table) }
    try plan.verifyTable(UnsafeRawBufferPointer(start: table, count: count), index: index, preflight: preflight) { id in
        var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        guard if_indextoname(id, &name) != nil else { return nil }
        return String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
    if preflight { return }
    try checked(.dnsRoute) {
        for server in plan.dns { try require(try route(server) == plan.device) }
    }
}

private func verify(_ owner: Owner, _ plan: NetworkPlan, _ index: UInt32) throws {
    try checked(.owner) { try require(owner.live()) }
    try checked(.fd) { try verifyTunnel(owner, plan.device) }
    try checked(.device) {
        try require(if_nametoindex(plan.device) == index)
        try require(try addresses(plan.device) == [plan.address])
    }
    try verifySplit(plan, index)
    try checked(.gateway) {
        try require(try route(plan.gateway) != plan.device)
        try require(try route("default") != plan.device)
    }
    try checked(.dns) { try require(try plan.resolverReady(run("/usr/sbin/scutil", ["--dns"]))) }
}

private func monitor(_ queue: Int32, _ fd: Int32, _ owner: Owner,
                     _ plan: NetworkPlan, _ index: UInt32) throws {
    var event = kevent()
    var bytes = [UInt8](repeating: 0, count: 65536)
    while true {
        let result = kevent(queue, nil, 0, &event, 1, nil)
        if result == -1 && errno == EINTR { continue }
        try require(result == 1 && event.flags & UInt16(EV_ERROR) == 0)
        if event.filter == EVFILT_PROC { return }
        try require(event.flags & UInt16(EV_EOF) == 0)
        if event.filter == EVFILT_READ {
            var check = false
            while true {
                let count = recv(fd, &bytes, bytes.count, MSG_DONTWAIT)
                if count < 0 && errno == EINTR { continue }
                if count < 0 && errno == EAGAIN { break }
                try require(count > 0)
                switch try bytes.withUnsafeBytes({ try plan.update(
                    UnsafeRawBufferPointer(rebasing: $0[..<count]), index: index) }) {
                case .ignore: continue
                case .lost: throw HookStage.routeCheck
                case .verify: check = true
                }
            }
            if !check { continue }
        } else {
            try require(event.filter == EVFILT_USER)
        }
        try verify(owner, plan, index)
    }
}

private func hold(_ owner: Owner, _ controller: pid_t, _ plan: NetworkPlan, _ index: UInt32) throws {
    let lock = open(runtime + "/network.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    try require(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0)
    defer { close(lock) }
    let queue = kqueue()
    try checked(.monitor) { try require(queue >= 0) }
    defer { close(queue) }
    for pid in [owner.pid, controller] {
        var event = kevent(ident: UInt(pid), filter: Int16(EVFILT_PROC),
                           flags: UInt16(EV_ADD | EV_ONESHOT), fflags: UInt32(NOTE_EXIT),
                           data: 0, udata: nil)
        try checked(.monitor) { try require(kevent(queue, &event, 1, nil, 0, nil) == 0) }
    }
    try checked(.owner) { try require(owner.live() && (try Owner(owner.pid)).parent == controller) }
    let store = try checked(.dns) { try installDNS(plan) }
    try withExtendedLifetime(store) {
        // Subscribe after installation to avoid observing our own writes.
        // Recheck the entire plan after arming both event sources.
        let fd = try checked(.monitor) { try listen(queue) }
        defer { close(fd) }
        let delivery = DispatchQueue(label: "dev.wirepilot.vpn.network")
        let notifications = try checked(.monitor) { try observeDNS(queue, delivery, plan) }
        defer {
            SCDynamicStoreSetDispatchQueue(notifications, nil)
            delivery.sync {}
        }
        try verify(owner, plan, index)
        let snapshot: [String: Any] = ["interface": plan.device, "routes": plan.routes.count, "dns": true]
        let data = try JSONSerialization.data(withJSONObject: snapshot)
        let temporary = runtime + "/ready-" + UUID().uuidString
        defer { unlink(temporary) }
        try data.write(to: URL(fileURLWithPath: temporary), options: .withoutOverwriting)
        try require(link(temporary, state) == 0)
        defer {
            var before = stat(), now = stat()
            if lstat(temporary, &before) == 0 && lstat(state, &now) == 0 &&
                now.st_ino == before.st_ino && now.st_dev == before.st_dev { unlink(state) }
        }
        try checked(.monitor) { try monitor(queue, fd, owner, plan, index) }
    }
}

// Spawn a distinct DNS lease holder. Neither the tunnel descriptor nor
// OpenConnect's pipes, cookie, options or banner can leak into this process.
private func launchHolder(_ owner: Owner, _ env: [String: String], _ index: UInt32) throws {
    var attrs: posix_spawnattr_t?
    var actions: posix_spawn_file_actions_t?
    try require(posix_spawnattr_init(&attrs) == 0)
    defer { posix_spawnattr_destroy(&attrs) }
    try require(posix_spawn_file_actions_init(&actions) == 0)
    defer { posix_spawn_file_actions_destroy(&actions) }
    try require(posix_spawnattr_setflags(&attrs, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0)
    for fd in Int32(0)...2 {
        try require(posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", O_RDWR, 0) == 0)
    }
    var keys = ["TUNDEV", "VPNGATEWAY", "WIREPILOT_CONTROLLER", "INTERNAL_IP4_ADDRESS",
                "INTERNAL_IP4_MTU", "INTERNAL_IP4_NETMASK", "INTERNAL_IP4_DNS", "CISCO_SPLIT_INC"]
    for i in 0..<(try decimal(env["CISCO_SPLIT_INC"], 1...128)) {
        keys += ["CISCO_SPLIT_INC_\(i)_ADDR", "CISCO_SPLIT_INC_\(i)_MASKLEN"]
    }
    let values = keys.compactMap { key in env[key].map { key + "=" + $0 } } +
        ["WP_OWNER=\(owner.pid)", "WP_BORN=\(owner.born)", "WP_IFINDEX=\(index)"]
    var argv = [strdup(script), strdup("--hold"), nil]
    var envp = values.map { strdup($0) } + [nil]
    defer {
        for p in argv { free(p) }
        for p in envp { free(p) }
    }
    var pid: pid_t = 0
    try require(posix_spawn(&pid, script, &actions, &attrs, &argv, &envp) == 0)
}

private func connect(_ owner: Owner, _ env: [String: String], _ plan: NetworkPlan) throws {
    try checked(.fd) { try verifyTunnel(owner, plan.device) }
    let index = if_nametoindex(plan.device)
    try checked(.device) { try require(index != 0 && (try addresses(plan.device)).isEmpty) }
    let (gateway, ordinary) = try checked(.gateway) {
        let gw = try route(plan.gateway), normal = try route("default")
        try require(gw != plan.device && normal != plan.device)
        return (gw, normal)
    }
    try verifySplit(plan, index, preflight: true)
    try plan.configure { exe, args in
        try checked(.owner) { try require(owner.live()) }
        try checked(.device) { try require(if_nametoindex(plan.device) == index) }
        _ = try checked(exe == "/sbin/ifconfig" ? .ifconfig : .route) { try run(exe, args) }
    }
    try checked(.device) { try require(try addresses(plan.device) == [plan.address]) }
    try verifySplit(plan, index)
    try checked(.gateway) { try require(try route(plan.gateway) == gateway && route("default") == ordinary) }
    try checked(.spawn) { try launchHolder(owner, env, index) }
}

@main
private enum Network {
    static func main() {
        umask(0o077)
        let env = ProcessInfo.processInfo.environment
        let holding = CommandLine.arguments == [CommandLine.arguments[0], "--hold"]
        guard geteuid() == 0, getuid() == 0, image(getpid()) == script,
              let pid = holding ? Int32(env["WP_OWNER"] ?? "") : getppid(),
              let owner = try? Owner(pid), owner.live(),
              let controller = Int32(env["WIREPILOT_CONTROLLER"] ?? ""), controller > 1,
              owner.parent == controller else { exit(1) }
        do {
            try checkDirectory()
            if holding {
                guard env["WP_BORN"] == String(owner.born) else { exit(1) }
                guard let index = UInt32(env["WP_IFINDEX"] ?? "") else { throw HookStage.device }
                let plan = try checked(.policy) { try NetworkPlan(env) }
                try checked(.lease) { try hold(owner, controller, plan, index) }
            } else {
                switch env["reason"] {
                case "pre-init", "disconnect": return
                case "connect":
                    let plan = try checked(.policy) { try NetworkPlan(env) }
                    try connect(owner, env, plan)
                    return
                default: throw HookStage.reconnect
                }
            }
        } catch {
            record(error as? HookStage ?? .owner, owner: owner)
            owner.stop()
            exit(1)
        }
        // If the controller died before OpenConnect, close our own session.
        owner.stop()
    }
}
#endif
