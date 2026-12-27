import Foundation

/// Files shared by the app and the packet tunnel extension. Everything lives in the app group
/// container; nothing leaves the device.
enum AppGroup {
    static let defaultIdentifier = "group.app.rawline.ios"
    static let defaultTunnelBundleIdentifier = "app.rawline.ios.tunnel"

    /// The host app's bundle identifier (strips the extension suffix when running inside an `.appex`).
    static var hostBundleIdentifier: String {
        guard let id = Bundle.main.bundleIdentifier, !id.isEmpty else { return "app.rawline.ios" }
        if Bundle.main.bundleURL.pathExtension == "appex",
           let dot = id.lastIndex(of: "."), dot != id.startIndex {
            return String(id[..<dot])
        }
        return id
    }

    /// Extracts explicit `com.apple.security.application-groups` entries from an `embedded.mobileprovision` payload.
    static func parseProvisionedAppGroups(from data: Data) -> [String] {
        guard let start = data.range(of: Data("<plist".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex) else {
            return []
        }
        let plistData = data[start.lowerBound..<end.upperBound]
        guard let plist = try? PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any],
              let entitlements = plist["Entitlements"] as? [String: Any],
              let groups = entitlements["com.apple.security.application-groups"] as? [String] else {
            return []
        }
        return groups.filter { !$0.isEmpty && !$0.contains("*") }
    }

    /// Candidate app group IDs in priority order, handling both official builds and re-signed/sideloaded IPAs
    /// whose bundle ID and app group ID were rewritten by a signing tool.
    static func orderedCandidateIdentifiers(hostBundleID: String, provisioned: [String]) -> [String] {
        let derived = hostBundleID.isEmpty ? "" : "group.\(hostBundleID)"
        var raw: [String] = []
        if !provisioned.isEmpty {
            if provisioned.contains(defaultIdentifier) { raw.append(defaultIdentifier) }
            if !derived.isEmpty, provisioned.contains(derived) { raw.append(derived) }
            raw.append(contentsOf: provisioned.filter { $0.localizedCaseInsensitiveContains("rawline") })
            raw.append(contentsOf: provisioned)
        }
        raw.append(defaultIdentifier)
        if !derived.isEmpty { raw.append(derived) }
        var seen = Set<String>()
        return raw.filter { !$0.isEmpty && seen.insert($0).inserted }
    }

    private static var provisionedIdentifiers: [String] {
        guard let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
              let data = try? Data(contentsOf: url) else {
            return []
        }
        return parseProvisionedAppGroups(from: data)
    }

    private static let resolved: (identifier: String, url: URL?) = {
        for id in orderedCandidateIdentifiers(hostBundleID: hostBundleIdentifier, provisioned: provisionedIdentifiers) {
            if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) {
                return (id, url)
            }
        }
        return (defaultIdentifier, nil)
    }()

    static var identifier: String { resolved.identifier }
    static var hasSharedContainer: Bool { resolved.url != nil }

    static var tunnelBundleIdentifier: String {
        if let plugIns = Bundle.main.builtInPlugInsURL,
           let items = try? FileManager.default.contentsOfDirectory(at: plugIns, includingPropertiesForKeys: nil) {
            for item in items where item.pathExtension == "appex" {
                if let bundle = Bundle(url: item),
                   let ext = bundle.infoDictionary?["NSExtension"] as? [String: Any],
                   ext["NSExtensionPointIdentifier"] as? String == "com.apple.networkextension.packet-tunnel",
                   let id = bundle.bundleIdentifier, !id.isEmpty {
                    return id
                }
            }
        }
        let host = hostBundleIdentifier
        return host == "app.rawline.ios" ? defaultTunnelBundleIdentifier : "\(host).tunnel"
    }

    static var container: URL {
        if let url = resolved.url {
            return url
        }
        // Unsigned CI, simulator, or re-signed builds without a shared App Group entitlement.
        let url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    static func directory(_ name: String) -> URL {
        let url = container.appendingPathComponent(name, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    static var basePath: URL { directory("core") }
    static var workingPath: URL { directory("work") }
    static var tempPath: URL { directory("tmp") }

    static var profilesFile: URL { container.appendingPathComponent("profiles.json") }
    /// Independent durable ledger of provider-managed subscription IDs and URLs.
    static var managedLedgerFile: URL { container.appendingPathComponent("managed_subscriptions.json") }
    static var settingsFile: URL { container.appendingPathComponent("settings.json") }
    /// The sing-box config the app built for the selected profile; the extension runs it.
    static var activeConfigFile: URL { container.appendingPathComponent("active-config.json") }
    /// Why the extension's last start failed, for the app to show (removed at the next start).
    static var startErrorFile: URL { container.appendingPathComponent("start-error.txt") }
    static var tunnelLogFile: URL { container.appendingPathComponent("tunnel.log") }
    /// Exists while a tunnel runs: found at a start, the extension before it did not stop by itself.
    static var tunnelRunningFile: URL { container.appendingPathComponent("tunnel.running") }
}
