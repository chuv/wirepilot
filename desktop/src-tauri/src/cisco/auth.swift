import AppKit
import CryptoKit
import Foundation
import Security

// Only opaque identities are used for TLS. Do not copy or export a private
// key, or ask for signing permission while merely listing certificates.
private struct ClientIdentity: Identifiable {
    let ref: SecIdentity
    let id: String
    let label: String

    init?(_ ref: SecIdentity) {
        var cert: SecCertificate?
        guard SecIdentityCopyCertificate(ref, &cert) == errSecSuccess, let cert else { return nil }
        let data = SecCertificateCopyData(cert) as Data
        self.ref = ref
        id = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        let name = (SecCertificateCopySubjectSummary(cert) as String?) ?? ""
        label = String(name.components(separatedBy: .controlCharacters).joined().prefix(128))
    }

    static func available() -> [ClientIdentity]? {
        let attributes: [String: Any] = [
            kSecClass as String: kSecClassIdentity,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecMatchPolicy as String: SecPolicyCreateSSL(false, nil),
            kSecMatchValidOnDate as String: Date()
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [SecIdentity],
              items.count <= 256 else { return nil }
        return items.compactMap { ClientIdentity($0) }.sorted { $0.id < $1.id }
    }
}

// Reopen only the saved leaf. Multiple Keychain references with that exact
// SHA-256 are interchangeable. Never retry with a different certificate.
func savedIdentity<T: Identifiable>(_ fingerprint: String, in candidates: [T]) -> T? where T.ID == String {
    candidates.first { $0.id == fingerprint }
}

@_cdecl("wp_oc_identities")
public func wpOCIdentities(_ out: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int32 {
    autoreleasepool {
        guard let available = ClientIdentity.available(),
              let data = try? JSONSerialization.data(withJSONObject: available.map { [$0.id, $0.label] }),
              data.count <= capacity else { return -1 }
        data.copyBytes(to: out, count: data.count)
        return Int32(data.count)
    }
}

@MainActor
private final class IdentityPicker: NSObject {
    private let alert = NSAlert()
    private let menu = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 440, height: 28), pullsDown: false)

    @objc private func selectionChanged(_ sender: NSPopUpButton) {
        alert.buttons[0].isEnabled = sender.indexOfSelectedItem > 0
    }

    func run(_ titles: [String], russian: Bool) -> Int32 {
        alert.messageText = russian ? "Сертификат для OpenConnect" : "OpenConnect certificate"
        alert.informativeText = russian
            ? "Выбери сертификат из Связки ключей. Перед именем указано начало отпечатка SHA-256."
            : "Choose a certificate from Keychain. Each name is preceded by the start of its SHA-256 fingerprint."
        alert.addButton(withTitle: russian ? "Выбрать" : "Select").isEnabled = false
        alert.addButton(withTitle: russian ? "Отмена" : "Cancel").keyEquivalent = "\u{1b}"
        menu.addItem(withTitle: russian ? "Выбери сертификат…" : "Choose a certificate…")
        menu.addItems(withTitles: titles)
        guard menu.numberOfItems == titles.count + 1 else { return -1 }
        menu.selectItem(at: 0)
        menu.target = self
        menu.action = #selector(selectionChanged(_:))
        alert.accessoryView = menu
        alert.window.initialFirstResponder = menu
        guard alert.runModal() == .alertFirstButtonReturn else { return 0 }
        let index = menu.indexOfSelectedItem
        return (1...titles.count).contains(index) ? Int32(index) : -1
    }
}

@_cdecl("wp_oc_pick_identity")
public func wpOCPickIdentity(_ bytes: UnsafePointer<UInt8>, _ count: Int, _ russian: Int32) -> Int32 {
    autoreleasepool {
        guard !Thread.isMainThread, (1...262144).contains(count),
              let titles = try? JSONDecoder().decode([String].self, from: Data(bytes: bytes, count: count)),
              (2...256).contains(titles.count) else { return -1 }
        return DispatchQueue.main.sync {
            // NSControl.target is weak. Keep it alive until the modal loop ends.
            withExtendedLifetime(IdentityPicker()) { $0.run(titles, russian: russian == 1) }
        }
    }
}

// One serial delegate queue per POST. Only its final callback releases the
// waiting worker. The delegate never retains any caller-owned pointers.
private final class GatewayRequest: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let host: String
    let credential: URLCredential
    let expectedLeaf: Data?
    let done = DispatchSemaphore(value: 0)
    var status: Int32 = 0
    var response = Data()
    var leaf: Data?
    var askedForIdentity = false
    var usedIdentity = false
    static let limit = 256 * 1024

    init(_ host: String, _ client: ClientIdentity, _ expectedLeaf: Data?) {
        self.host = host
        self.expectedLeaf = expectedLeaf
        credential = URLCredential(identity: client.ref,
                                   certificates: nil,
                                   persistence: .forSession)
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let space = challenge.protectionSpace
        let client = space.authenticationMethod == NSURLAuthenticationMethodClientCertificate
        if client { askedForIdentity = true }
        guard space.host.lowercased() == host, space.port == 443, space.proxyType == nil else {
            status = -15
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        guard challenge.previousFailureCount == 0 else {
            status = client ? -10 : -2
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        switch space.authenticationMethod {
        case NSURLAuthenticationMethodServerTrust:
            // Keep URLSession's HTTPS hostname and trust policy. A second
            // connection must present the identical, still-trusted leaf.
            guard let trust = space.serverTrust, SecTrustEvaluateWithError(trust, nil),
                  let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                  let cert = chain.first else {
                status = -2
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            let der = SecCertificateCopyData(cert) as Data
            guard (expectedLeaf == nil || expectedLeaf == der), (leaf == nil || leaf == der) else {
                status = -14
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            leaf = der
            completionHandler(.performDefaultHandling, nil)
        case NSURLAuthenticationMethodClientCertificate:
            guard leaf != nil, !usedIdentity else {
                status = leaf == nil ? -12 : -13
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            usedIdentity = true
            completionHandler(.useCredential, credential)
        default:
            status = -4
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        status = -16
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard status == 0, let http = response as? HTTPURLResponse,
              http.url?.host?.lowercased() == host, http.url?.scheme == "https" else {
            if status == 0 { status = -15 }
            completionHandler(.cancel)
            return
        }
        switch http.statusCode {
        case 200: status = http.expectedContentLength <= Int64(Self.limit) ? 0 : -17
        case 300..<400: status = -16
        case 400: status = -400
        case 401: status = -401
        case 403: status = -403
        case 404: status = -404
        case 429: status = -429
        case 500..<600: status = -500
        default: status = -22
        }
        guard status == 0 else {
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard status == 0, data.count <= Self.limit - response.count else {
            if status == 0 { status = -17 }
            dataTask.cancel()
            return
        }
        response.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error, status == 0 {
            // Never forward NSError, its URL, localized descriptions or
            // TLS diagnostics. Only allowlisted categories cross this ABI.
            switch (error as? URLError)?.code {
            case .timedOut: status = -5
            case .cannotFindHost, .dnsLookupFailed: status = -6
            case .cannotConnectToHost, .notConnectedToInternet: status = -7
            case .networkConnectionLost: status = -8
            case .secureConnectionFailed: status = -9
            case .clientCertificateRejected: status = -10
            case .clientCertificateRequired: status = -11
            case .serverCertificateHasBadDate, .serverCertificateUntrusted, .serverCertificateHasUnknownRoot,
                 .serverCertificateNotYetValid, .appTransportSecurityRequiresSecureConnection: status = -2
            case .badServerResponse, .cannotParseResponse: status = -23
            case .cancelled: status = -24
            default: status = -1
            }
        }
        done.signal()
    }
}

private final class Login {
    let host: String
    let identity: ClientIdentity
    let deadline = DispatchTime.now() + .seconds(25)
    let config = URLSessionConfiguration.ephemeral
    var leaf: Data?
    var usedIdentity = false

    init(_ host: String, _ identity: ClientIdentity) {
        self.host = host
        self.identity = identity
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.tlsMinimumSupportedProtocolVersion = .TLSv12
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 15
        config.httpCookieAcceptPolicy = .onlyFromMainDocumentDomain
        config.connectionProxyDictionary = [:]
    }

    func post(_ path: String, _ body: Data, _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int,
              _ flags: UnsafeMutablePointer<UInt32>) -> Int32 {
        guard path.hasPrefix("/"), !path.hasPrefix("//"),
              let url = URL(string: "https://\(host)\(path)"), url.host?.lowercased() == host,
              url.port == nil, url.user == nil, url.password == nil, url.fragment == nil else { return -2 }
        guard DispatchTime.now() < deadline else { return -5 }
        // A fresh TLS connection also handles gateways that first ask for
        // a client certificate in XML. Cookies remain in this login only.
        let delegate = GatewayRequest(host, identity, leaf)
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: url)
        request.mainDocumentURL = url
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/xml; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.setValue("AnyConnect-compatible OpenConnect VPN Agent v9.21", forHTTPHeaderField: "User-Agent")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        request.setValue("1", forHTTPHeaderField: "X-Aggregate-Auth")
        request.setValue("1", forHTTPHeaderField: "X-Transcend-Version")
        request.setValue(String(repeating: "0", count: 64 - body.count % 64), forHTTPHeaderField: "X-Pad")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        session.dataTask(with: request).resume()
        guard delegate.done.wait(timeout: deadline) == .success else { return -5 }
        // Only inspect the serial delegate after completion, never on a timeout.
        if delegate.leaf != nil { flags.pointee |= 1 }
        if delegate.askedForIdentity { flags.pointee |= 2 }
        if delegate.usedIdentity { flags.pointee |= 4 }
        if delegate.status != 0 { return delegate.status }
        guard let server = delegate.leaf else { return -18 }
        guard !delegate.response.isEmpty else { return -19 }
        guard delegate.response.count <= capacity else { return -17 }
        leaf = server
        usedIdentity = usedIdentity || delegate.usedIdentity
        delegate.response.copyBytes(to: out, count: delegate.response.count)
        return Int32(delegate.response.count)
    }
}

@_cdecl("wp_oc_login")
public func wpOCLogin(_ host: UnsafePointer<CChar>, _ id: UnsafePointer<CChar>) -> UnsafeMutableRawPointer? {
    autoreleasepool {
        let target = String(cString: id)
        guard let available = ClientIdentity.available(),
              let identity = savedIdentity(target, in: available) else { return nil }
        return Unmanaged.passRetained(Login(String(cString: host).lowercased(), identity)).toOpaque()
    }
}

@_cdecl("wp_oc_post")
public func wpOCPost(_ handle: UnsafeMutableRawPointer, _ path: UnsafePointer<CChar>,
                     _ body: UnsafePointer<UInt8>, _ count: Int,
                     _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int,
                     _ flags: UnsafeMutablePointer<UInt32>) -> Int32 {
    autoreleasepool {
        let login = Unmanaged<Login>.fromOpaque(handle).takeUnretainedValue()
        return login.post(String(cString: path), Data(bytes: body, count: count), out, capacity, flags)
    }
}

@_cdecl("wp_oc_result")
public func wpOCResult(_ handle: UnsafeMutableRawPointer, _ leaf: UnsafeMutablePointer<UInt8>,
                       _ capacity: Int, _ token: UnsafeMutablePointer<UInt8>, _ limit: Int) -> Int32 {
    autoreleasepool {
        let login = Unmanaged<Login>.fromOpaque(handle).takeUnretainedValue()
        guard login.usedIdentity else { return -3 }
        guard let server = login.leaf, server.count <= capacity else { return -2 }
        let cookies = login.config.httpCookieStorage?.cookies?.filter { $0.name == "webvpn" } ?? []
        guard cookies.count <= 1 else { return -20 }
        if let value = cookies.first?.value {
            let bytes = Data(value.utf8)
            guard bytes.count < limit else { return -21 }
            bytes.copyBytes(to: token, count: bytes.count)
        }
        server.copyBytes(to: leaf, count: server.count)
        return Int32(server.count)
    }
}

@_cdecl("wp_oc_close")
public func wpOCClose(_ handle: UnsafeMutableRawPointer) {
    Unmanaged<Login>.fromOpaque(handle).release()
}
