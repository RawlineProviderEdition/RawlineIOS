import CryptoKit
import Foundation

/// Validation state of a persisted provider policy for a managed subscription.
enum ManagedPolicyState: String, Codable {
    case none = ""
    case pending = "pending"
    case valid = "valid"
    case invalid = "invalid"

    static func of(_ raw: String?) -> ManagedPolicyState {
        guard let raw, let value = ManagedPolicyState(rawValue: raw) else { return .none }
        return value
    }
}

/// Per-subscription provider-controlled managed policy helpers:
/// - Case-insensitive `hide-url: 1` header parsing.
/// - Sticky non-downgrading managed activation across refreshes and restarts.
/// - SHA-256 policy digests and safe error redaction.
enum ManagedSubscriptionPolicy {
    static let headerHideURL = "hide-url"
    static let defaultManagedName = "Подписка провайдера"

    /// Returns true if `name` is empty or exposes the managed subscription URL or hostname.
    static func nameLeaksManagedHost(_ name: String, managedURL: String) -> Bool {
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedName.isEmpty { return true }
        let trimmedURL = managedURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedURL.isEmpty else { return false }
        if trimmedName.range(of: trimmedURL, options: .caseInsensitive) != nil {
            return true
        }
        if let host = URL(string: trimmedURL)?.host?.trimmingCharacters(in: .whitespacesAndNewlines),
           !host.isEmpty,
           trimmedName.range(of: host, options: .caseInsensitive) != nil {
            return true
        }
        return false
    }

    /// Ensures a managed subscription's display name never exposes its domain or URL.
    /// Uses `preferredTitle` (from provider metadata) when non-empty and safe; otherwise falls back to `defaultManagedName`.
    static func sanitizeManagedName(for subscription: inout Subscription, preferredTitle: String? = nil) {
        let candidate = preferredTitle?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let current = subscription.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let currentLeaks = nameLeaksManagedHost(current, managedURL: subscription.url)
        let currentIsPlaceholder = current.isEmpty || current == defaultManagedName
        if !candidate.isEmpty && !nameLeaksManagedHost(candidate, managedURL: subscription.url) {
            if currentLeaks || currentIsPlaceholder {
                subscription.name = candidate
            }
            return
        }
        if currentLeaks {
            subscription.name = defaultManagedName
        }
    }

    /// Strictly accepts "1" (ignoring surrounding whitespace); rejects "0", "true", empty, etc.
    static func isHideURLEnabled(_ rawValue: String?) -> Bool {
        rawValue?.trimmingCharacters(in: .whitespacesAndNewlines) == "1"
    }

    /// Case-insensitive `hide-url` lookup over an HTTP header dictionary.
    static func parseHideURLHeader(_ headers: [String: String]) -> Bool {
        guard let entry = headers.first(where: { $0.key.caseInsensitiveCompare(headerHideURL) == .orderedSame }) else {
            return false
        }
        return isHideURLEnabled(entry.value)
    }

    /// Applies `hide-url: 1` activation without ever downgrading an already-managed subscription.
    @discardableResult
    static func applyHideURLHeader(
        to subscription: inout Subscription,
        hideURLEnabled: Bool,
        nowSeconds: Int64 = Int64(Date().timeIntervalSince1970)
    ) -> Bool {
        if hideURLEnabled {
            subscription.providerManaged = true
            subscription.hideUrlAccepted = true
            if (subscription.policyState ?? "").isEmpty {
                subscription.policyState = ManagedPolicyState.pending.rawValue
            }
            if (subscription.policyUpdatedAt ?? 0) <= 0 {
                subscription.policyUpdatedAt = nowSeconds
            }
        }
        if subscription.providerManaged == true {
            enforceManagedInvariants(on: &subscription)
        }
        return subscription.providerManaged == true
    }

    /// Enforces non-negotiable subscription invariants while managed mode is active.
    static func enforceManagedInvariants(on subscription: inout Subscription) {
        guard subscription.providerManaged == true else { return }
        subscription.hidden = true
        subscription.useRoute = true
        subscription.allowInsecureRequests = nil
        subscription.userAgent = nil
        sanitizeManagedName(for: &subscription)
    }

    /// Copies all provider-owned policy fields from `source` onto `target` when saving harmless user edits.
    static func preserveProviderPolicy(from source: Subscription, to target: inout Subscription) {
        target.providerManaged = source.providerManaged
        target.hideUrlAccepted = source.hideUrlAccepted
        target.policyHash = source.policyHash
        target.policyUpdatedAt = source.policyUpdatedAt
        target.policyState = source.policyState
        target.routingProvider = source.routingProvider
        target.serverAddressResolveEnabled = source.serverAddressResolveEnabled
        target.serverAddressResolveDNSDomain = source.serverAddressResolveDNSDomain
        target.serverAddressResolveDNSIP = source.serverAddressResolveDNSIP
        target.route = source.route
        if source.providerManaged == true {
            target.url = source.url
            enforceManagedInvariants(on: &target)
        }
    }

    /// Deterministic SHA-256 hex digest of the stored provider routing policy state.
    static func policyDigest(routingProvider: String, providerRouting: String) -> String {
        var data = Data()
        data.append(contentsOf: routingProvider.utf8)
        data.append(0)
        data.append(contentsOf: providerRouting.utf8)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// Removes raw URLs (especially a managed subscription URL) from user-facing or logged error strings.
    static func sanitizeErrorMessage(_ text: String, managedURL: String = "") -> String {
        var out = text
        let trimmed = managedURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            out = out.replacingOccurrences(of: trimmed, with: "[redacted]", options: .caseInsensitive)
            if let host = URL(string: trimmed)?.host, !host.isEmpty {
                out = out.replacingOccurrences(of: host, with: "[redacted-host]", options: .caseInsensitive)
            }
        }
        out = out.replacingOccurrences(
            of: #"[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>]+"#,
            with: "[redacted-url]",
            options: .regularExpression
        )
        return out
    }
}

/// Centralized access-control gates for provider-managed subscriptions and their member profiles.
enum SubscriptionAccessPolicy {
    static func isManaged(_ subscription: Subscription?) -> Bool {
        subscription?.isManaged == true
    }

    static func subscription(for profile: StoredProfile?, in subscriptions: [Subscription]) -> Subscription? {
        guard let group = profile?.group else { return nil }
        return subscriptions.first { $0.id.uuidString == group }
    }

    static func isManaged(_ profile: StoredProfile?, in subscriptions: [Subscription]) -> Bool {
        isManaged(subscription(for: profile, in: subscriptions))
    }

    static func canViewSubscriptionURL(_ subscription: Subscription?) -> Bool {
        guard let subscription else { return true }
        return !isManaged(subscription) && subscription.hidden != true
    }

    static func canEditSubscriptionURL(_ subscription: Subscription?) -> Bool {
        canViewSubscriptionURL(subscription)
    }

    static func canViewServerConfig(_ subscription: Subscription?) -> Bool {
        !isManaged(subscription)
    }

    static func canEditServerConfig(_ subscription: Subscription?) -> Bool {
        !isManaged(subscription)
    }

    static func canExportServerConfig(_ subscription: Subscription?) -> Bool {
        !isManaged(subscription)
    }

    static func canCopyOrShareServer(_ subscription: Subscription?) -> Bool {
        !isManaged(subscription)
    }

    static func canMoveProfileBetweenGroups(source: Subscription?, target: Subscription?) -> Bool {
        !isManaged(source) && !isManaged(target)
    }

    static func canModifyProviderRouting(_ subscription: Subscription?) -> Bool {
        !isManaged(subscription)
    }

    static func canIncludeInBackup(_ subscription: Subscription?) -> Bool {
        !isManaged(subscription)
    }

    static func canEditProfile(_ profile: StoredProfile?, in subscriptions: [Subscription]) -> Bool {
        canEditServerConfig(subscription(for: profile, in: subscriptions))
    }

    static func canShareOrExportProfile(_ profile: StoredProfile?, in subscriptions: [Subscription]) -> Bool {
        let sub = subscription(for: profile, in: subscriptions)
        return canCopyOrShareServer(sub) && canExportServerConfig(sub)
    }

    static func canMoveProfile(
        _ profile: StoredProfile?,
        toGroup targetGroupID: String?,
        in subscriptions: [Subscription]
    ) -> Bool {
        let source = subscription(for: profile, in: subscriptions)
        let target = targetGroupID.flatMap { gid in subscriptions.first { $0.id.uuidString == gid } }
        return canMoveProfileBetweenGroups(source: source, target: target)
    }

    static func shouldForceLogRedaction(subscriptions: [Subscription]) -> Bool {
        subscriptions.contains(where: \.isManaged)
    }
}

/// Unconditional Provider Edition and managed-mode runtime security locks.
enum ManagedRuntimePolicy {
    /// Unconditional Provider Edition runtime locks: Block QUIC, Bypass LAN, Strict Route, and HWID stay ON.
    static func enforceProviderSettings(_ settings: VPNSettings) -> VPNSettings {
        var out = settings
        out.blockQUIC = true
        out.bypassLAN = true
        out.strictRoute = true
        out.subscriptionHWID = true
        return out
    }

    /// Enforces mandatory managed VPN protections when connecting to a profile owned by a managed subscription.
    /// Landing proxy (Cloudflare WARP) remains allowed because traffic exits through the provider server first.
    static func enforceSettings(_ settings: VPNSettings, managed: Bool) -> VPNSettings {
        var out = enforceProviderSettings(settings)
        guard managed else { return out }
        out.lanShare = false
        out.dashboard = false
        out.dashboardPath = nil
        out.stats = false
        return out
    }

    static func requiresLockedSecurity(_ subscription: Subscription?) -> Bool {
        SubscriptionAccessPolicy.isManaged(subscription)
    }
}

/// One-time versioned migration applying Provider Edition secure defaults.
enum SecureDefaultsMigration {
    static let migrationMarker = "secure_defaults_v1_migrated"

    @discardableResult
    static func run(
        settings: inout VPNSettings,
        defaults: UserDefaults = .standard,
        isExistingInstall: Bool
    ) -> Bool {
        if defaults.bool(forKey: migrationMarker) {
            let locked = ManagedRuntimePolicy.enforceProviderSettings(settings)
            let changed = locked != settings
            settings = locked
            return changed
        }
        if !isExistingInstall {
            settings.updateOnOpen = true
        }
        settings = ManagedRuntimePolicy.enforceProviderSettings(settings)
        defaults.set(true, forKey: migrationMarker)
        return true
    }
}

/// Prevents duplicate subscription refresh bursts when the app is opened repeatedly in quick succession.
final class StartupRefreshDeduplicator {
    static let defaultCooldownSeconds: TimeInterval = 30

    private let cooldown: TimeInterval
    private let clock: () -> TimeInterval
    private let lock = NSLock()
    private var lastTriggered: [UUID: TimeInterval] = [:]

    init(
        cooldown: TimeInterval = defaultCooldownSeconds,
        clock: @escaping () -> TimeInterval = { Date().timeIntervalSince1970 }
    ) {
        self.cooldown = cooldown
        self.clock = clock
    }

    func filterEligible(_ ids: [UUID]) -> [UUID] {
        let now = clock()
        lock.lock()
        defer { lock.unlock() }
        var seen = Set<UUID>()
        var eligible: [UUID] = []
        for id in ids where seen.insert(id).inserted {
            if let prev = lastTriggered[id], now - prev < cooldown {
                continue
            }
            lastTriggered[id] = now
            eligible.append(id)
        }
        return eligible
    }

    func reset() {
        lock.lock()
        lastTriggered.removeAll()
        lock.unlock()
    }
}


/// Durable persistence of provider-managed subscription state independent of `profiles.json`.
/// Tampering with or stripping managed flags in `profiles.json` cannot downgrade a subscription
/// recorded here; a corrupted ledger fails closed so managed protections remain active.
struct ManagedLedger: Codable, Equatable {
    struct Entry: Codable, Equatable, Hashable {
        var id: UUID
        var url: String
    }

    var entries: [Entry] = []

    /// Normalized URL comparison key for matching managed subscriptions across restores or edits.
    static func normalizedURL(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func load(from file: URL = AppGroup.managedLedgerFile) -> (ledger: ManagedLedger, corrupted: Bool) {
        guard FileManager.default.fileExists(atPath: file.path) else {
            return (ManagedLedger(), false)
        }
        guard let data = try? Data(contentsOf: file) else {
            return (ManagedLedger(), true)
        }
        guard let decoded = try? JSONDecoder().decode(ManagedLedger.self, from: data) else {
            return (ManagedLedger(), true)
        }
        return (decoded, false)
    }

    func save(to file: URL = AppGroup.managedLedgerFile) {
        guard let data = try? JSONEncoder().encode(self) else { return }
        #if os(iOS)
        let options: Data.WritingOptions = [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
        #else
        let options: Data.WritingOptions = [.atomic]
        #endif
        try? data.write(to: file, options: options)
    }

    func contains(id: UUID, url: String) -> Bool {
        let normalized = Self.normalizedURL(url)
        return entries.contains {
            $0.id == id || (!normalized.isEmpty && Self.normalizedURL($0.url) == normalized)
        }
    }

    mutating func record(_ subscriptions: [Subscription]) {
        for sub in subscriptions where sub.providerManaged == true {
            let normalized = Self.normalizedURL(sub.url)
            if let idx = entries.firstIndex(where: { $0.id == sub.id }) {
                if !normalized.isEmpty { entries[idx].url = normalized }
            } else {
                entries.append(Entry(id: sub.id, url: normalized))
            }
        }
    }

    mutating func remove(_ subscription: Subscription) {
        let normalized = Self.normalizedURL(subscription.url)
        entries.removeAll {
            $0.id == subscription.id || (!normalized.isEmpty && Self.normalizedURL($0.url) == normalized)
        }
    }

    /// Reconciles loaded subscriptions against the independent ledger.
    /// If the ledger file is corrupted, every subscription fails closed (`parseCorrupted = true`).
    static func reconcile(
        database: inout ProfileDatabase,
        file: URL = AppGroup.managedLedgerFile
    ) {
        let (ledger, corrupted) = load(from: file)
        var changed = false
        for i in database.subscriptions.indices {
            if corrupted {
                database.subscriptions[i].parseCorrupted = true
                ManagedSubscriptionPolicy.enforceManagedInvariants(on: &database.subscriptions[i])
                continue
            }
            if database.subscriptions[i].providerManaged == true ||
                ledger.contains(id: database.subscriptions[i].id, url: database.subscriptions[i].url) {
                if database.subscriptions[i].providerManaged != true {
                    database.subscriptions[i].providerManaged = true
                    changed = true
                }
                ManagedSubscriptionPolicy.enforceManagedInvariants(on: &database.subscriptions[i])
            }
        }
        if !corrupted {
            var next = ledger
            next.record(database.subscriptions)
            if next != ledger || changed {
                next.save(to: file)
            }
        }
    }

    static func sync(
        subscriptions: [Subscription],
        file: URL = AppGroup.managedLedgerFile
    ) {
        let (existing, corrupted) = load(from: file)
        guard !corrupted else { return }
        var next = existing
        next.record(subscriptions)
        if next != existing {
            next.save(to: file)
        }
    }

    static func forget(
        _ subscription: Subscription,
        file: URL = AppGroup.managedLedgerFile
    ) {
        let (existing, corrupted) = load(from: file)
        guard !corrupted else { return }
        var next = existing
        next.remove(subscription)
        if next != existing {
            next.save(to: file)
        }
    }
}

/// Locked Provider Edition subscription request identity (User-Agent, HWID, strict TLS).
enum RequestIdentity {
    static let defaultUserAgentBase = "Happ/3.0/iOS RWPE-7XLESLA56TXZ44HQ92"
    static let sendHWID = true
    static let allowInsecureRequests = false

    static func formatDefaultUserAgent(commitHash: String?) -> String {
        let suffix = (commitHash ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if suffix.isEmpty || suffix.hasPrefix("$(") {
            return defaultUserAgentBase
        }
        return "\(defaultUserAgentBase)-\(suffix)"
    }

    static func defaultUserAgent() -> String {
        let hash = Bundle.main.object(forInfoDictionaryKey: "RAWLINE_BUILD_COMMIT_HASH") as? String
        return formatDefaultUserAgent(commitHash: hash)
    }
}

extension Subscription {
    /// Display name of the subscription's provider routing profile, reading `name`/`Name`
    /// from the stored provider route JSON and falling back to `routingProvider` (INCY / Happ).
    var providerRouteDisplayName: String? {
        if let raw = route, let data = raw.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            for key in ["name", "Name"] {
                if let n = (obj[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines), !n.isEmpty {
                    return n
                }
            }
        }
        if let provider = routingProvider?.trimmingCharacters(in: .whitespacesAndNewlines), !provider.isEmpty {
            switch provider.lowercased() {
            case "incy": return "INCY"
            case "happ": return "Happ"
            default: return provider
            }
        }
        return nil
    }
}
