import Foundation
import UserNotifications

@_cdecl("wp_prefers_russian")
public func wpPrefersRussian() -> Int32 {
    guard let first = Locale.preferredLanguages.first else { return 0 }
    return Locale.Language(identifier: first).languageCode?.identifier == "ru" ? 1 : 0
}

private final class RouteNotifications: NSObject, UNUserNotificationCenterDelegate {
    static let shared = RouteNotifications()

    // Foreground delivery follows the same sound and banner preferences as
    // background delivery. No manual sound playback or volume changes.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completion: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completion([.banner, .sound])
    }
}

@_cdecl("wp_notify_route_change")
public func wpNotifyRouteChange(_ bytes: UnsafePointer<UInt8>, _ size: Int) {
    guard (1...1024).contains(size) else { return }
    let body = String(decoding: UnsafeBufferPointer(start: bytes, count: size), as: UTF8.self)
    DispatchQueue.main.async {
        // A command-line build without an app bundle has no notification
        // identity. Never call current() in that case.
        guard Bundle.main.bundleIdentifier == "dev.wirepilot.desktop",
              Bundle.main.bundleURL.pathExtension == "app" else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = RouteNotifications.shared
        // The system prompts once, only on the first automatic switch.
        // Subsequent calls honor the user's existing authorization decision.
        center.requestAuthorization(options: [.alert, .sound]) { granted, error in
            guard granted, error == nil else { return }
            let content = UNMutableNotificationContent()
            content.title = "WirePilot"
            content.body = body
            content.sound = .default
            let request = UNNotificationRequest(identifier: "provider-change", content: content, trigger: nil)
            center.add(request, withCompletionHandler: nil)
        }
    }
}
