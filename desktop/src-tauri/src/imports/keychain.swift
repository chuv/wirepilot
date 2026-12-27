import AppKit
import CryptoKit
import Foundation
import Security

// Each version of each record has an independent, local-only key. Raw
// subscriptions can be several MiB, so only a 32-byte key goes into Keychain.
// The app does not need a shared keychain group or a provisioning profile.
private struct VaultItem {
    let service: String
    let account: String

    init?(_ kind: Int32, _ id: UnsafePointer<UInt8>) {
        switch kind {
        case 1: service = "dev.wirepilot.desktop.source.v1"
        case 2: service = "dev.wirepilot.desktop.work-vpn.v1"
        default: return nil
        }
        account = String(decoding: UnsafeBufferPointer(start: id, count: 36), as: UTF8.self)
        guard UUID(uuidString: account) != nil else { return nil }
    }

    private var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false
        ]
    }

    private var associatedData: Data { Data("\(service)/\(account)".utf8) }

    func seal(_ plain: Data, into output: UnsafeMutablePointer<UInt8>) -> Int32 {
        let key = SymmetricKey(size: .bits256)
        guard let box = try? AES.GCM.seal(plain, using: key, authenticating: associatedData),
              let data = box.combined, data.count == plain.count + 28 else { return 0 }
        var attributes = query
        attributes[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        // Never replace a key, even if a duplicate account already exists.
        guard SecItemAdd(attributes as CFDictionary, nil) == errSecSuccess else { return 0 }
        data.copyBytes(to: output, count: data.count)
        return 1
    }

    func open(_ data: Data, into output: UnsafeMutablePointer<UInt8>) -> Int32 {
        var attributes = query
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        attributes[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &result)
        if status == errSecUserCanceled || status == errSecAuthFailed || status == errSecInteractionNotAllowed {
            return -2
        }
        guard status == errSecSuccess, let key = result as? Data, key.count == 32,
              let box = try? AES.GCM.SealedBox(combined: data),
              var plain = try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: associatedData),
              plain.count == data.count - 28 else { return 0 }
        defer { plain.resetBytes(in: 0..<plain.count) }
        plain.copyBytes(to: output, count: plain.count)
        return 1
    }

    func remove() -> Int32 {
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound ? 1 : 0
    }
}

@_cdecl("wp_vault_transform")
public func wpVaultTransform(_ kind: Int32, _ id: UnsafePointer<UInt8>, _ input: UnsafeMutablePointer<UInt8>,
                      _ count: Int, _ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int32 {
    autoreleasepool {
        guard let item = VaultItem(kind, id), count > 0, capacity > 0 else { return 0 }
        let data = Data(bytesNoCopy: input, count: count, deallocator: .none)
        if capacity == count + 28 { return item.seal(data, into: output) }
        if capacity == count - 28 { return item.open(data, into: output) }
        return 0
    }
}

@_cdecl("wp_vault_forget")
public func wpVaultForget(_ kind: Int32, _ id: UnsafePointer<UInt8>) -> Int32 {
    autoreleasepool { VaultItem(kind, id)?.remove() ?? 0 }
}

// Called only by the explicit paste action, from Tauri's blocking pool.
@_cdecl("wp_paste_source")
public func wpPasteSource(_ output: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int32 {
    guard !Thread.isMainThread else { return -1 }
    return DispatchQueue.main.sync {
        guard let text = NSPasteboard.general.string(forType: .string) else { return -1 }
        let count = text.utf8.count
        guard count <= capacity else { return -2 }
        Data(text.utf8).copyBytes(to: output, count: count)
        return Int32(count)
    }
}
