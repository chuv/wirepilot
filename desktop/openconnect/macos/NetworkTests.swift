// xcrun swiftc -DNETWORK_TEST -O -parse-as-library Network.swift NetworkTests.swift -o wp-network-test
// This build excludes the executable hook, SCDynamicStore and root operations.
#if NETWORK_TEST
import Foundation
import Darwin

@main
private enum NetworkTests {
    // Populate SDK structs in memory. Never open a routing socket.
    static func packet(_ type: Int32, _ target: UInt32, _ idx: UInt16,
                       flags: Int32 = 0, error: Int32 = 0) -> [UInt8] {
        var hdr = rt_msghdr()
        var addr = sockaddr_in()
        hdr.rtm_msglen = UInt16(MemoryLayout.size(ofValue: hdr) + MemoryLayout.size(ofValue: addr))
        hdr.rtm_version = UInt8(RTM_VERSION)
        hdr.rtm_type = UInt8(type)
        hdr.rtm_index = idx
        hdr.rtm_addrs = RTA_DST
        hdr.rtm_flags = flags
        hdr.rtm_errno = error
        addr.sin_len = UInt8(MemoryLayout.size(ofValue: addr))
        addr.sin_family = UInt8(AF_INET)
        addr.sin_addr.s_addr = target.bigEndian
        return withUnsafeBytes(of: &hdr) { Array($0) } + withUnsafeBytes(of: &addr) { Array($0) }
    }

    static func routeEvents(_ plan: NetworkPlan) throws {
        let target = plan.routes[0].base
        let cases: [([UInt8], Update)] = [
            (packet(RTM_GET, target, 8), .ignore),
            (packet(RTM_GET2, target, 8), .ignore),
            (packet(RTM_ADD, target, 8), .ignore),
            (packet(RTM_DELETE, target, 8), .lost),
            (packet(RTM_DELETE, target, 0), .lost),
            (packet(RTM_DELETE, target, 8, error: ESRCH), .ignore),
            (packet(RTM_DELETE, target, 8, flags: RTF_WASCLONED), .ignore),
            (packet(RTM_CHANGE, target, 8), .verify),
            (packet(RTM_ADD, target + 1, 4), .lost),
            (packet(RTM_CHANGE, target, 4), .lost),
            (packet(RTM_ADD, target + 1, 4, flags: RTF_LLINFO), .ignore),
            (packet(RTM_ADD, 0xc0000264, 4), .ignore),
            (packet(RTM_DELETE, 0, 4), .verify),
            (packet(RTM_CHANGE, 0xc633640b, 4), .verify)
        ]
        for (bytes, expected) in cases {
            let result = try bytes.withUnsafeBytes { try plan.update($0, index: 8) }
            try require(result == expected)
        }
        var change = if_msghdr()
        change.ifm_msglen = UInt16(MemoryLayout.size(ofValue: change))
        change.ifm_version = UInt8(RTM_VERSION)
        change.ifm_type = UInt8(RTM_IFINFO)
        change.ifm_index = 8
        try require(try withUnsafeBytes(of: &change) { try plan.update($0, index: 8) } == .lost)
        change.ifm_flags = IFF_UP
        try require(try withUnsafeBytes(of: &change) { try plan.update($0, index: 8) } == .ignore)
        do {
            _ = try packet(RTM_DELETE, target, 8).dropLast().withUnsafeBytes {
                try plan.update($0, index: 8)
            }
            fatalError("truncated packet accepted")
        } catch NetworkError.rejected {}
    }

    static func row(_ base: UInt32, _ bits: Int, index: UInt16 = 8, flags: Int32 = RTF_UP) -> [UInt8] {
        var hdr = rt_msghdr()
        var addr = sockaddr_in()
        hdr.rtm_version = UInt8(RTM_VERSION)
        hdr.rtm_type = UInt8(RTM_GET)
        hdr.rtm_index = index
        hdr.rtm_addrs = RTA_DST | RTA_GATEWAY
        hdr.rtm_flags = flags
        addr.sin_len = UInt8(MemoryLayout.size(ofValue: addr))
        addr.sin_family = UInt8(AF_INET)
        addr.sin_addr.s_addr = base.bigEndian
        var fields = withUnsafeBytes(of: &addr) { Array($0) }
        fields += [11, UInt8(AF_LINK)] + Array(repeating: 0, count: 10)
        if bits == 32 {
            hdr.rtm_flags |= RTF_HOST
        } else {
            hdr.rtm_addrs |= RTA_NETMASK
            let size = bits == 0 ? 0 : 4 + (bits + 7) / 8
            var mask = [UInt8](repeating: 0, count: max(4, (size + 3) & ~3))
            mask[0] = UInt8(size)
            for bit in 0..<bits { mask[4 + bit / 8] |= 128 >> (bit % 8) }
            fields += mask
        }
        hdr.rtm_msglen = UInt16(MemoryLayout.size(ofValue: hdr) + fields.count)
        return withUnsafeBytes(of: &hdr) { Array($0) } + fields
    }

    static func tables(_ plan: NetworkPlan, local: NetworkPlan) throws {
        let net = plan.routes[0].base
        let host = plan.routes[1].base
        let exact = row(net, 8) + row(host, 32)
        let base = row(0, 0, index: 4) + row(0xc0000200, 24, index: 4)
        func check(_ table: [UInt8], _ failure: HookStage? = nil, for input: NetworkPlan? = nil) throws {
            do {
                try table.withUnsafeBytes { bytes in
                    try (input ?? plan).verifyTable(bytes, index: 8) {
                        [1:"lo0", 4:"en0", 7:"utun2", 8:"utun3"][$0]
                    }
                }
                try require(failure == nil)
            } catch let reason as HookStage { try require(reason == failure) }
        }
        try check(base + exact)
        for (flags, code) in [(RTF_UP, HookStage.lanPresent), (RTF_UP | RTF_IFSCOPE, .scopedPresent),
                              (RTF_UP | RTF_WASCLONED, .clonePresent)] {
            do {
                try row(net, 8, index: 4, flags: flags).withUnsafeBytes {
                    try plan.verifyTable($0, index: 8, preflight: true) { _ in "en0" }
                }
                fatalError("accepted duplicate provider route")
            } catch let reason as HookStage { try require(reason == code) }
        }
        try check(base + exact + row(net + 128, 25))
        try check(base + row(net, 7) + row(host, 32), .routeMissing)
        try check(base + row(net, 32) + row(host, 32), .routeMissing)
        try check(base + row(net, 8) + row(host, 32, index: 7), .routeVPN)
        try check(base + exact + row(net + 128, 25, index: 7), .routeVPN)
        try check(base + exact + row(net + 2, 32, index: 7), .routeVPN)
        try check(base + exact + row(net + 128, 25, index: 4), .routeLAN)
        try check(base + exact + row(net + 2, 32, index: 1), .routeLocal)
        try check(base + row(net, 8, index: 4) + row(host, 32), .routeDuplicate)
        try check(base + exact + row(0, 0), .routeDefault)
        let scoped = row(0, 0, flags: RTF_UP | RTF_IFSCOPE)
        try check(base + exact + scoped)
        try check(exact + scoped, .routeScoped)
        try check(base + scoped, .routeMissing)
        try check(base + exact + scoped + row(0, 0), .routeDefault)
        try check(base + exact + row(0, 1, flags: RTF_UP | RTF_IFSCOPE), .routeScoped)
        try check(base + exact + row(0, 0, flags: RTF_UP | RTF_IFSCOPE | RTF_REJECT), .routeScoped)
        try check(base + exact + row(0, 0, flags: RTF_IFSCOPE), .routeScoped)
        try check(base + exact + row(host, 32, index: 0), .routeUnbound)
        try check(base + exact + row(net + 64, 26, flags: RTF_UP | RTF_REJECT), .routeFlags)
        for flag in [0, RTF_UP | RTF_IFSCOPE, RTF_UP | RTF_BLACKHOLE, RTF_UP | RTF_WASCLONED] {
            try check(base + row(net, 8) + row(host, 32, flags: flag), .routeFlags)
        }
        try check(exact + row(0xc0000200, 24) + row(0xc0000211, 32, index: 1, flags: RTF_UP | RTF_LOCAL),
                  for: local)
        try check(Array(exact.dropLast()), .routeDump)
        try check(exact + [0], .routeDump)
        var invalid = row(net, 8)
        invalid[invalid.count - 8] = 0xfe
        try check(invalid, .routeDump)
        invalid = row(net, 8)
        invalid[invalid.count - 4] = 0xa0
        try check(invalid, .routeDump)
        var alternate = exact
        alternate[3] = UInt8(RTM_ADD)
        try check(alternate)
    }

    static func main() throws {
        let valid = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz_")
        for stage in HookStage.allCases {
            try require(stage.rawValue.hasPrefix("oc_hook_") && stage.rawValue.utf8.count <= 40 &&
                        stage.rawValue.unicodeScalars.allSatisfy(valid.contains))
            do {
                try checked(.lease) {
                    try checked(stage) { throw NSError(domain: "not-for-output", code: 42) }
                }
            } catch let error as HookStage { try require(error == stage) }
        }
        let env = [
            "TUNDEV": "utun3",
            "VPNGATEWAY": "198.51.100.11",
            "INTERNAL_IP4_ADDRESS": "192.0.2.17",
            "INTERNAL_IP4_MTU": "1390",
            "INTERNAL_IP4_DNS": "10.1.1.53  10.2.2.53",
            "CISCO_SPLIT_INC": "2",
            "CISCO_SPLIT_INC_0_ADDR": "10.0.0.0",
            "CISCO_SPLIT_INC_0_MASKLEN": "8",
            "CISCO_SPLIT_INC_1_ADDR": "203.0.113.12",
            "CISCO_SPLIT_INC_1_MASKLEN": "32",
            "CISCO_BANNER": "outside of network policy"
        ]
        let plan = try NetworkPlan(env)
        try routeEvents(plan)
        var commands: [[String]] = []
        try plan.configure { commands.append([$0] + $1) }
        try require(commands == [
            ["/sbin/ifconfig", "utun3", "inet", "192.0.2.17", "192.0.2.17", "netmask",
             "255.255.255.255", "mtu", "1390", "up"],
            ["/sbin/route", "-n", "add", "-net", "10.0.0.0", "-netmask", "255.0.0.0", "-interface", "utun3", "-ifp", "utun3"],
            ["/sbin/route", "-n", "add", "-host", "203.0.113.12", "-interface", "utun3", "-ifp", "utun3"]
        ])
        for failAt in 1...commands.count {
            var called = 0
            do {
                try plan.configure { _, _ in
                    called += 1
                    if called == failAt { throw NetworkError.rejected }
                }
                fatalError("ignored command failure")
            } catch NetworkError.rejected { try require(called == failAt) }
        }
        let local = try NetworkPlan(env.merging([
            "INTERNAL_IP4_NETMASK": "255.255.255.0",
            "INTERNAL_IP4_NETMASKLEN": "24",
            "INTERNAL_IP4_DNS": "192.0.2.53 10.1.1.53 203.0.113.12",
            "CISCO_SPLIT_INC_1_MASK": "255.255.255.255"
        ]) { _, new in new })
        try require(local.routes.count == 3 && local.routes.last?.address == "192.0.2.0")
        try tables(plan, local: local)
        let invalid: [[String: String]] = [
            ["TUNDEV":"en0"], ["TUNDEV":"utun01"], ["TUNDEV":"utun-1"], ["TUNDEV":"utun255"],
            ["TUNDEV":"utun1\n"], ["TUNDEV":"utun3; exit"], ["INTERNAL_IP6_ADDRESS":"2001:db8::1"],
            ["INTERNAL_IP6_NETMASK":"64"], ["CISCO_SPLIT_EXC":"1"], ["CISCO_IPV6_SPLIT_INC":"1"],
            ["CISCO_IPV6_SPLIT_EXC":"1"], ["CISCO_SPLIT_INC":"0"], ["CISCO_SPLIT_INC":"3"],
            ["CISCO_SPLIT_INC":"129"], ["CISCO_SPLIT_INC_0_ADDR":"10.2.3.4"],
            ["CISCO_SPLIT_INC_0_ADDR":"0.0.0.0","CISCO_SPLIT_INC_0_MASKLEN":"0"],
            ["CISCO_SPLIT_INC_0_ADDR":"0.0.0.0","CISCO_SPLIT_INC_0_MASKLEN":"1"],
            ["CISCO_SPLIT_INC_0_MASK":"255.255.255.255"], ["CISCO_SPLIT_INC_0_DPORT":"443"],
            ["CISCO_SPLIT_INC_1_ADDR":"198.51.100.11"], ["CISCO_SPLIT_INC_1_MASKLEN":"33"],
            ["CISCO_SPLIT_INC_1_ADDR":"127.1.2.3"], ["CISCO_SPLIT_INC_1_ADDR":"224.0.0.1"],
            ["VPNGATEWAY":"edge.example.test"], ["VPNGATEWAY":"192.0.2.17"],
            ["VPNGATEWAY":"192.0.2.99","INTERNAL_IP4_NETMASK":"255.255.255.0"],
            ["INTERNAL_IP4_ADDRESS":"0.0.0.0"], ["INTERNAL_IP4_ADDRESS":"127.0.0.1"],
            ["INTERNAL_IP4_ADDRESS":"192.0.2.17 -alias"], ["INTERNAL_IP4_NETMASK":"255.0.255.0"],
            ["INTERNAL_IP4_NETMASK":"0.0.0.0"], ["INTERNAL_IP4_NETMASKLEN":"24"],
            ["INTERNAL_IP4_DNS":""], ["INTERNAL_IP4_DNS":"198.51.100.53"],
            ["INTERNAL_IP4_DNS":"10.1.1.53\nextra"], ["INTERNAL_IP4_DNS":"010.1.1.53"],
            ["INTERNAL_IP4_DNS":"10.1.1.256"], ["INTERNAL_IP4_DNS":"10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4"],
            ["INTERNAL_IP4_MTU":"575"], ["INTERNAL_IP4_MTU":"65536"], ["INTERNAL_IP4_MTU":"1390.0"]
        ]
        for changes in invalid {
            do {
                _ = try NetworkPlan(env.merging(changes) { _, new in new })
                fatalError("invalid policy accepted")
            } catch NetworkError.rejected {}
        }
        let active = """
        DNS configuration

        resolver #1
          nameserver[0] : 10.1.1.53
          nameserver[1] : 10.2.2.53
          if_index : 18 (utun3)
          reach : 0x00000002 (Reachable)

        resolver #2
          domain : local
        """
        try require(plan.resolverReady(active))
        for wrong in [
            active.replacingOccurrences(of: "utun3", with: "en0"),
            active.replacingOccurrences(of: "10.1.1.53", with: "10.1.1.1"),
            active.replacingOccurrences(of: "(Reachable)", with: "(Not Reachable)"),
            "DNS configuration (for scoped queries)\n" + active,
            "resolver #1\n  domain : corp.example.test\n" + active,
            "resolver #1\n  nameserver[0] : 203.0.113.11\n" + active
        ] {
            try require(!plan.resolverReady(wrong))
        }
        print("Network policy OK: \(invalid.count) rejected, \(commands.count) abort paths, 2 split plans, 7 DNS snapshots, 17 routing events, 33 routing tables, \(HookStage.allCases.count) safe error codes")
    }
}
#endif
