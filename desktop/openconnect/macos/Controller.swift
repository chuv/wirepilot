// launchd inetd handler. Only a signed, pinned native client belonging to
// the console user can own a session. No password dialog, shell or TCP IPC.
import Darwin
import Foundation
import Security
import SystemConfiguration

private let base = URL(fileURLWithPath: "/Library/PrivilegedHelperTools/dev.wirepilot.vpn")
private let run = "/private/var/run/dev.wirepilot.vpn"
private let marker = run + "/state"

private func allowed() -> Bool {
    var uid: uid_t = 0, gid: gid_t = 0, console: uid_t = 0
    var token = audit_token_t()
    var size = socklen_t(MemoryLayout.size(ofValue: token))
    guard geteuid() == 0, getpeereid(0, &uid, &gid) == 0, uid >= 501,
          SCDynamicStoreCopyConsoleUser(nil, &console, nil) != nil, console == uid,
          getsockopt(0, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0,
          size == MemoryLayout.size(ofValue: token), token.val.1 == uid else { return false }
    let audit = withUnsafeBytes(of: token) { Data($0) }
    var code: SecCode?, requirement: SecRequirement?
    let attributes = [kSecGuestAttributeAudit as String: audit] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
          SecRequirementCreateWithString(allowedClients as CFString, [], &requirement) == errSecSuccess,
          let requirement, SecCodeCheckValidity(code, [], requirement) == errSecSuccess else { return false }
    return true
}

private func trusted(_ path: String, directory: Bool) -> Bool {
    var info = stat()
    return lstat(path, &info) == 0 && info.st_uid == 0 && info.st_mode & 0o022 == 0 &&
        info.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG)
}

private struct Request: Decodable {
    let host: String
    let cookie: String
    let pin: String
    var valid: Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard host.utf8.count <= 253, labels.count > 1, labels.last?.first?.isLetter == true,
              labels.allSatisfy({ part in
                  (1...63).contains(part.count) && part.first != "-" && part.last != "-" &&
                  part.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") })
              }), cookie.hasPrefix("webvpn="), (8...4096).contains(cookie.utf8.count),
              cookie.utf8.allSatisfy({ 33...126 ~= $0 && ![34,44,59,92].contains($0) }),
              pin.hasPrefix("pin-sha256:"), pin.utf8.count == 55,
              Data(base64Encoded: String(pin.dropFirst(11)))?.count == 32 else { return false }
        return true
    }
}

private struct Network: Decodable {
    let interface: String
    let routes: UInt32
    let dns: Bool
    static func read() -> Network? {
        let lease = open(run + "/network.lock", O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard lease >= 0 else { return nil }
        defer { close(lease) }
        guard flock(lease, LOCK_SH | LOCK_NB) != 0, errno == EWOULDBLOCK,
              trusted(marker, directory: false),
              let data = FileManager.default.contents(atPath: marker), data.count < 8192,
              let n = try? JSONDecoder().decode(Network.self, from: data),
              n.interface.hasPrefix("utun"), UInt32(n.interface.dropFirst(4)) != nil,
              if_nametoindex(n.interface) != 0, n.routes > 0, n.dns else { return nil }
        return n
    }
}

private func line(max: Int) -> Data? {
    var result = Data(), byte: UInt8 = 0
    while result.count <= max {
        let n = Darwin.read(0, &byte, 1)
        if n == -1 && errno == EINTR { continue }
        if n != 1 { return nil }
        if byte == 10 { return result }
        result.append(byte)
    }
    return nil
}

private func reply(_ text: String) -> Bool {
    let bytes = Array((text + "\n").utf8)
    return bytes.withUnsafeBytes { write(1, $0.baseAddress, bytes.count) == bytes.count }
}

@main
private enum Controller {
    static func main() {
        umask(0o077)
        signal(SIGPIPE, SIG_IGN)
        guard allowed() else { _ = reply("oc_client"); return }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        let tvSize = socklen_t(MemoryLayout.size(ofValue: timeout))
        guard setsockopt(0, SOL_SOCKET, SO_RCVTIMEO, &timeout, tvSize) == 0,
              setsockopt(1, SOL_SOCKET, SO_SNDTIMEO, &timeout, tvSize) == 0,
              let data = line(max: 12288) else { _ = reply("oc_profile"); return }
        if data == Data("probe".utf8) { _ = reply("accepted"); return }
        guard let request = try? JSONDecoder().decode(Request.self, from: data),
              request.valid else { _ = reply("oc_profile"); return }
        let worker = base.appendingPathComponent("openconnect")
        let hook = base.appendingPathComponent("wp-network")
        guard trusted(base.path, directory: true), trusted(worker.path, directory: false),
              trusted(hook.path, directory: false), (mkdir(run, 0o700) == 0 || errno == EEXIST),
              trusted(run, directory: true), chmod(run, 0o700) == 0 else { _ = reply("oc_unavailable"); return }
        let lock = open(run + "/controller.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lock >= 0, flock(lock, LOCK_EX | LOCK_NB) == 0 else { _ = reply("oc_busy"); return }
        defer { close(lock) }
        guard unlink(marker) == 0 || errno == ENOENT else { _ = reply("oc_routes"); return }
        guard unlink(run + "/hook-error") == 0 || errno == ENOENT else { _ = reply("oc_routes"); return }
        let child = Process(), pipe = Pipe()
        child.executableURL = worker
        child.currentDirectoryURL = URL(fileURLWithPath: "/")
        child.environment = ["PATH":"/usr/bin:/bin:/usr/sbin:/sbin", "HOME":"/var/empty",
                             "OPENSSL_CONF":"/dev/null", "WIREPILOT_CONTROLLER":String(getpid())]
        child.arguments = ["--protocol=anyconnect", "--non-inter", "--no-system-trust",
                           "--servercert", request.pin, "--cookie-on-stdin", "--disable-ipv6",
                           "--reconnect-timeout=0", "--script", "exec " + hook.path, "https://" + request.host]
        child.standardOutput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        child.standardInput = pipe
        let exited = DispatchSemaphore(value: 0)
        child.terminationHandler = { _ in
            shutdown(0, SHUT_RD)
            exited.signal()
        }
        do { try child.run() } catch { _ = reply("oc_unavailable"); return }
        var activeInterface: String?
        defer {
            if child.isRunning {
                child.interrupt()
                if exited.wait(timeout: .now() + 6) == .timedOut && child.isRunning {
                    child.terminate()
                    if exited.wait(timeout: .now() + 2) == .timedOut && child.isRunning {
                        // Only the child of this verified session can be stopped.
                        let pid = child.processIdentifier
                        var info = proc_bsdinfo()
                        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
                        if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
                           info.pbi_ppid == UInt32(getpid()), child.isRunning {
                            _ = kill(pid, SIGKILL)
                            _ = exited.wait(timeout: .now() + 1)
                        }
                    }
                }
            }
            if !child.isRunning {
                _ = unlink(marker)
                let until = DispatchTime.now() + .seconds(2)
                let lease = open(run + "/network.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
                if lease >= 0 {
                    defer { close(lease) }
                    while DispatchTime.now() < until {
                        if flock(lease, LOCK_EX | LOCK_NB) == 0 &&
                            (activeInterface.map { if_nametoindex($0) == 0 } ?? true) {
                            _ = reply("stopped")
                            break
                        }
                        usleep(50_000)
                    }
                }
            }
        }
        do {
            try pipe.fileHandleForWriting.write(contentsOf: Data((request.cookie + "\n").utf8))
            try pipe.fileHandleForWriting.close()
        } catch { _ = reply("oc_failed"); return }
        let deadline = DispatchTime.now() + .seconds(35)
        while child.isRunning && Network.read() == nil && DispatchTime.now() < deadline {
            var client = pollfd(fd: 0, events: Int16(POLLIN), revents: 0)
            if poll(&client, 1, 150) > 0 { break }
        }
        guard child.isRunning, let initial = Network.read() else {
            _ = reply("oc_routes")
            return
        }
        activeInterface = initial.interface
        timeout.tv_sec = 0
        guard setsockopt(0, SOL_SOCKET, SO_RCVTIMEO, &timeout, tvSize) == 0 else { return }
        while child.isRunning {
            guard let state = Network.read(), state.interface == initial.interface,
                  state.routes == initial.routes else { _ = reply("oc_routes"); return }
            guard reply("ready \(state.interface) \(state.routes)"),
                  let op = line(max: 16), op == Data("status".utf8) else { return }
        }
    }
}
