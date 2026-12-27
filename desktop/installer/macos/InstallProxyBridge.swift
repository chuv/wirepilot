// The full installer runs this from /Applications. Build tests use a private directory.
// Never merge into an existing bundle, follow a destination link or replace a racing install.
import Darwin
import Foundation

private func install(_ source: URL) throws {
    let name = "ProxyBridge.app"
    var info = stat()
    if lstat(name, &info) == 0 { return }
    guard errno == ENOENT else { throw POSIXError(.EACCES) }

    let files = FileManager.default
    let scratch = URL(fileURLWithPath: files.currentDirectoryPath)
        .appendingPathComponent(".wirepilot-" + UUID().uuidString)
    try files.createDirectory(at: scratch, withIntermediateDirectories: false,
                              attributes: [.posixPermissions: 0o700])
    defer { try? files.removeItem(at: scratch) }
    let staged = scratch.appendingPathComponent(name)
    try files.copyItem(at: source, to: staged)
    if renamex_np(staged.path, name, UInt32(RENAME_EXCL)) != 0 && errno != EEXIST {
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
}

guard CommandLine.arguments.count == 2 else { exit(2) }
do {
    try install(URL(fileURLWithPath: CommandLine.arguments[1]))
} catch {
    fputs("Unable to install ProxyBridge.\n", stderr)
    exit(1)
}
