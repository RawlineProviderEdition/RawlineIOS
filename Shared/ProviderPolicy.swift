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
    }

    /// Copies all provider-owned policy fields from `source` onto `target` when saving harmless user edits.
    static func preserveProviderPolicy(from source: Subscription, to target: inout Subscription) {
        target.providerManaged = source.providerManaged
        target.hideUrlAccepted = source.hideUrlAccepted
        target.policyHash = source.policyHash
        target.policyUpdatedAt = source.policyUpdatedAt
        target.policyState = source.policyState
        target.routingProvider = source.routingProvider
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
        if !managedURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            out = out.replacingOccurrences(of: managedURL, with: "[redacted]")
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

    static func shouldForceLogRedaction(subscriptions: [Subscription]) -> Bool {
        subscriptions.contains(where: \.isManaged)
    }
}

/// Unconditional Provider Edition and managed-mode runtime security locks.
enum ManagedRuntimePolicy {
    /// Unconditional Provider Edition runtime locks: Block QUIC, Bypass LAN, and HWID stay ON.
    static func enforceProviderSettings(_ settings: VPNSettings) -> VPNSettings {
        var out = settings
        out.blockQUIC = true
        out.bypassLAN = true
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
