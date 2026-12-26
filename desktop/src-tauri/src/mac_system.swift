import Foundation
import ServiceManagement
import SystemConfiguration

// Register only the running application, never a path from the WebView.
@_cdecl("wp_login")
public func wpLogin(_ request: Int32) -> Int32 {
    guard Bundle.main.bundleIdentifier == "dev.wirepilot.desktop",
          Bundle.main.bundleURL.pathExtension == "app" else { return -1 }
    let service = SMAppService.mainApp
    do {
        // On first launch of an ad hoc app macOS 26 can return .notFound
        // until its first registration. Only an explicit click may register.
        if request == 1 && (service.status == .notRegistered || service.status == .notFound) {
            try service.register()
        }
        if request == 0 && (service.status == .enabled || service.status == .requiresApproval) {
            try service.unregister()
        }
        switch service.status {
        case .enabled: return 1
        case .notRegistered, .notFound: return request == 1 ? -1 : 0
        case .requiresApproval: return 2
        default: return -1
        }
    } catch { return -1 }
}

@_cdecl("wp_network_ready")
public func wpNetworkReady() -> Int32 {
    guard let store = SCDynamicStoreCreate(nil, "WirePilot" as CFString, nil, nil) else { return 0 }
    for family in ["IPv4", "IPv6"] {
        let key = "State:/Network/Global/" + family
        if let status = SCDynamicStoreCopyValue(store, key as CFString) as? [String:Any],
           let device = status["PrimaryInterface"] as? String, !device.isEmpty, device != "lo0" {
            return 1
        }
    }
    return 0
}
