import Foundation

/// Protects provider-managed subscriptions, their servers, and provider routing resources
/// during JSON and `.rwlbackup` backup export and restore.
enum ManagedBackupPolicy {
    /// Removes managed subscriptions and their member profiles before writing any backup file.
    static func filterForExport(database: ProfileDatabase) -> ProfileDatabase {
        let managedIDs = Set(database.subscriptions.filter(\.isManaged).map { $0.id.uuidString })
        let subscriptions = database.subscriptions.filter { !$0.isManaged }
        let profiles = database.profiles.filter { profile in
            guard let group = profile.group else { return true }
            return !managedIDs.contains(group)
        }
        let validIDs = Set(profiles.map(\.id))
        let selected: UUID?
        if let current = database.selected, validIDs.contains(current) {
            selected = current
        } else {
            selected = profiles.first(where: \.supported)?.id
        }
        return ProfileDatabase(profiles: profiles, subscriptions: subscriptions, selected: selected)
    }

    /// Strips managed-only runtime flags and enforces Provider Edition defaults before export.
    static func filterSettingsForExport(_ settings: VPNSettings) -> VPNSettings {
        ManagedRuntimePolicy.enforceProviderSettings(settings)
    }

    /// Merges a restored JSON backup with the live database while preserving every live
    /// managed subscription and its servers verbatim, and rejecting any incoming managed
    /// subscription or URL collision with a live managed subscription.
    static func mergeRestore(
        live: ProfileDatabase,
        incoming: ProfileDatabase,
        ledger: ManagedLedger = ManagedLedger()
    ) -> ProfileDatabase {
        let liveManagedSubs = live.subscriptions.filter(\.isManaged)
        let liveManagedIDs = Set(liveManagedSubs.map(\.id))
        let liveManagedIDStrings = Set(liveManagedIDs.map(\.uuidString))
        var protectedURLs = Set(
            liveManagedSubs
                .map { ManagedLedger.normalizedURL($0.url) }
                .filter { !$0.isEmpty }
        )
        for entry in ledger.entries {
            let norm = ManagedLedger.normalizedURL(entry.url)
            if !norm.isEmpty { protectedURLs.insert(norm) }
        }
        let ledgerIDs = Set(ledger.entries.map(\.id))

        let liveManagedProfiles = live.profiles.filter { profile in
            guard let group = profile.group else { return false }
            return liveManagedIDStrings.contains(group)
        }
        let liveManagedProfileIDs = Set(liveManagedProfiles.map(\.id))

        var rejectedIncomingSubIDs = Set<String>()
        var keptIncomingSubs: [Subscription] = []
        var seenSubIDs = liveManagedIDs

        for sub in incoming.subscriptions {
            let normURL = ManagedLedger.normalizedURL(sub.url)
            let isProtected = sub.isManaged
                || liveManagedIDs.contains(sub.id)
                || ledgerIDs.contains(sub.id)
                || (!normURL.isEmpty && protectedURLs.contains(normURL))
            if isProtected {
                rejectedIncomingSubIDs.insert(sub.id.uuidString)
                continue
            }
            if seenSubIDs.insert(sub.id).inserted {
                keptIncomingSubs.append(sub)
            }
        }

        let keptIncomingProfiles = incoming.profiles.filter { profile in
            if liveManagedProfileIDs.contains(profile.id) { return false }
            if let group = profile.group {
                if liveManagedIDStrings.contains(group) || rejectedIncomingSubIDs.contains(group) {
                    return false
                }
            }
            return true
        }

        let mergedSubs = liveManagedSubs + keptIncomingSubs
        let mergedProfiles = liveManagedProfiles + keptIncomingProfiles
        let mergedIDs = Set(mergedProfiles.map(\.id))

        let selected: UUID?
        if let incomingSelected = incoming.selected, mergedIDs.contains(incomingSelected) {
            selected = incomingSelected
        } else if let liveSelected = live.selected, mergedIDs.contains(liveSelected) {
            selected = liveSelected
        } else {
            selected = mergedProfiles.first(where: \.supported)?.id
        }

        return ProfileDatabase(
            profiles: mergedProfiles,
            subscriptions: mergedSubs,
            selected: selected
        )
    }

    /// Returns true if a group row in an imported `.rwlbackup` SQLite database carries
    /// managed-subscription markers or corrupted policy JSON (fail closed).
    static func isRwlGroupManaged(
        providerManagedFlag: Int64?,
        subOptionsJSON: String?,
        subMetadataJSON: String?
    ) -> Bool {
        if let flag = providerManagedFlag, flag != 0 {
            return true
        }
        if containsManagedMarkerOrCorruptJSON(subOptionsJSON) {
            return true
        }
        if containsManagedMarkerOrCorruptJSON(subMetadataJSON) {
            return true
        }
        return false
    }

    private static func containsManagedMarkerOrCorruptJSON(_ raw: String?) -> Bool {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              trimmed != "{}" else {
            return false
        }
        guard let data = trimmed.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            // Malformed JSON fails closed so tampered backup metadata cannot bypass protection.
            return true
        }
        for key in ["providerManaged", "provider_managed", "hideUrlAccepted", "hide_url_accepted", "hideUrl", "hide_url"] {
            if let boolVal = obj[key] as? Bool, boolVal { return true }
            if let intVal = obj[key] as? Int, intVal != 0 { return true }
            if let strVal = obj[key] as? String {
                let lower = strVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if lower == "1" || lower == "true" || lower == "yes" { return true }
            }
        }
        return false
    }
}
