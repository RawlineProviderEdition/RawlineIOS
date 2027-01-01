// Compiled with Shared/AppGroup.swift, Shared/Models.swift, Shared/ProviderPolicy.swift,
// and App/ManagedBackupPolicy.swift by ios.yml.
import Foundation

func check(_ ok: Bool, _ what: String) {
    if !ok {
        print("FAIL: \(what)")
        exit(1)
    }
}

func runTests() throws {
    // 1. hide-url header parsing & sticky activation
    check(ManagedSubscriptionPolicy.isHideURLEnabled("1"), "hide-url: 1 enables managed mode")
    check(ManagedSubscriptionPolicy.isHideURLEnabled(" 1 "), "hide-url trims whitespace")
    check(!ManagedSubscriptionPolicy.isHideURLEnabled("0"), "hide-url: 0 does not enable")
    check(!ManagedSubscriptionPolicy.isHideURLEnabled("true"), "hide-url: true does not enable")
    check(ManagedSubscriptionPolicy.parseHideURLHeader(["Hide-Url": "1"]), "case-insensitive hide-url lookup")

    var sub = Subscription(name: "Provider", url: "https://provider.example/sub/secret")
    check(!sub.isManaged, "fresh subscription starts unmanaged")
    check(ManagedSubscriptionPolicy.applyHideURLHeader(to: &sub, hideURLEnabled: true, nowSeconds: 1000), "hide-url activates managed")
    check(sub.isManaged && sub.hidden == true && sub.useRoute == true, "managed invariants applied")
    check(ManagedSubscriptionPolicy.applyHideURLHeader(to: &sub, hideURLEnabled: false, nowSeconds: 2000), "managed never downgrades")
    check(sub.isManaged, "remains managed when header absent")

    // 2. Policy digest & error sanitization
    let d1 = ManagedSubscriptionPolicy.policyDigest(routingProvider: "INCY", providerRouting: "{}")
    let d2 = ManagedSubscriptionPolicy.policyDigest(routingProvider: "INCY", providerRouting: "{}")
    check(d1.count == 64 && d1 == d2, "policy digest is deterministic SHA-256")
    let sanitized = ManagedSubscriptionPolicy.sanitizeErrorMessage(
        "Failed fetching https://provider.example/sub/secret on provider.example",
        managedURL: "https://provider.example/sub/secret"
    )
    check(!sanitized.contains("provider.example") && !sanitized.contains("secret"), "error redacts managed URL and host")

    // 3. Independent ManagedLedger persistence and fail-closed corruption detection
    let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempDir) }
    let ledgerFile = tempDir.appendingPathComponent("managed_subscriptions.json")

    ManagedLedger.sync(subscriptions: [sub], file: ledgerFile)
    var tamperedSub = Subscription(id: sub.id, name: "Provider", url: sub.url)
    tamperedSub.providerManaged = false
    var tamperedDB = ProfileDatabase(profiles: [], subscriptions: [tamperedSub], selected: nil)
    ManagedLedger.reconcile(database: &tamperedDB, file: ledgerFile)
    check(tamperedDB.subscriptions[0].isManaged, "ledger restores stripped providerManaged flag")

    try Data("{corrupt".utf8).write(to: ledgerFile)
    var anySub = Subscription(name: "Any", url: "https://any.example/sub")
    var corruptDB = ProfileDatabase(profiles: [], subscriptions: [anySub], selected: nil)
    ManagedLedger.reconcile(database: &corruptDB, file: ledgerFile)
    check(corruptDB.subscriptions[0].isManaged && corruptDB.subscriptions[0].parseCorrupted == true, "corrupted ledger fails closed")

    // 4. Access policy & disclosure prevention
    let managedProfile = StoredProfile(name: "M1", type: "vless", supported: true, native: false, group: sub.id.uuidString, link: "vless://secret", json: "{}")
    let freeSub = Subscription(name: "Free", url: "https://free.example/sub")
    let freeProfile = StoredProfile(name: "F1", type: "vless", supported: true, native: false, group: freeSub.id.uuidString, link: "vless://free", json: "{}")
    let subs = [sub, freeSub]
    check(!SubscriptionAccessPolicy.canEditProfile(managedProfile, in: subs), "cannot edit managed profile")
    check(!SubscriptionAccessPolicy.canShareOrExportProfile(managedProfile, in: subs), "cannot share managed profile")
    check(SubscriptionAccessPolicy.canEditProfile(freeProfile, in: subs), "can edit unmanaged profile")
    check(!SubscriptionAccessPolicy.canMoveProfile(managedProfile, toGroup: freeSub.id.uuidString, in: subs), "cannot move managed profile out")
    check(!SubscriptionAccessPolicy.canMoveProfile(freeProfile, toGroup: sub.id.uuidString, in: subs), "cannot move unmanaged profile into managed group")

    // 5. ManagedBackupPolicy export & restore isolation
    let liveDB = ProfileDatabase(profiles: [managedProfile, freeProfile], subscriptions: [sub, freeSub], selected: managedProfile.id)
    let exported = ManagedBackupPolicy.filterForExport(database: liveDB)
    check(exported.subscriptions.count == 1 && exported.subscriptions[0].id == freeSub.id, "export excludes managed subscription")
    check(exported.profiles.count == 1 && exported.profiles[0].id == freeProfile.id, "export excludes managed profiles")
    check(exported.selected == freeProfile.id, "export clears managed selection")

    let spoofedSub = Subscription(name: "Spoof", url: sub.url)
    let spoofedProfile = StoredProfile(name: "S1", type: "vless", supported: true, native: false, group: spoofedSub.id.uuidString, json: "{}")
    let newFreeSub = Subscription(name: "Restored", url: "https://restored.example/sub")
    let newFreeProfile = StoredProfile(name: "R1", type: "vless", supported: true, native: false, group: newFreeSub.id.uuidString, json: "{}")
    let incoming = ProfileDatabase(profiles: [spoofedProfile, newFreeProfile], subscriptions: [spoofedSub, newFreeSub], selected: newFreeProfile.id)
    let merged = ManagedBackupPolicy.mergeRestore(live: liveDB, incoming: incoming)
    check(merged.subscriptions.contains(where: { $0.id == sub.id && $0.isManaged }), "restore preserves live managed subscription")
    check(!merged.subscriptions.contains(where: { $0.id == spoofedSub.id }), "restore drops incoming URL collision with live managed sub")
    check(merged.profiles.contains(where: { $0.id == managedProfile.id }), "restore preserves live managed profile")
    check(!merged.profiles.contains(where: { $0.id == spoofedProfile.id }), "restore drops spoofed managed profile")
    check(merged.profiles.contains(where: { $0.id == newFreeProfile.id }), "restore imports valid unmanaged profile")
    check(ManagedBackupPolicy.isRwlGroupManaged(providerManagedFlag: 1, subOptionsJSON: nil, subMetadataJSON: nil), "rwl detects provider_managed column")
    check(ManagedBackupPolicy.isRwlGroupManaged(providerManagedFlag: 0, subOptionsJSON: "{broken", subMetadataJSON: nil), "rwl fails closed on corrupt JSON")

    // 6. ManagedRuntimePolicy & SecureDefaultsMigration
    var settings = VPNSettings()
    settings.blockQUIC = false
    settings.bypassLAN = false
    settings.strictRoute = false
    settings.lanShare = true
    settings.dashboard = true
    settings.stats = true
    settings.warpAll = true
    let enforcedManaged = ManagedRuntimePolicy.enforceSettings(settings, managed: true)
    check(enforcedManaged.blockQUIC && enforcedManaged.bypassLAN && enforcedManaged.strictRoute && enforcedManaged.subscriptionHWID, "provider locks enforced")
    check(!enforcedManaged.lanShare && !enforcedManaged.dashboard && !enforcedManaged.stats, "managed locks disable LAN share/dashboard/stats")
    check(enforcedManaged.warpAll, "landing proxy WARP remains allowed in managed mode")

    let defaults = UserDefaults(suiteName: "test.provider.migration.\(UUID().uuidString)")!
    var freshSettings = VPNSettings()
    freshSettings.updateOnOpen = false
    SecureDefaultsMigration.run(settings: &freshSettings, defaults: defaults, isExistingInstall: false)
    check(freshSettings.updateOnOpen && freshSettings.blockQUIC && freshSettings.bypassLAN && freshSettings.strictRoute && freshSettings.subscriptionHWID, "fresh install migration sets secure defaults")

    // 7. StartupRefreshDeduplicator & RequestIdentity
    var nowSec: TimeInterval = 100
    let dedup = StartupRefreshDeduplicator(cooldown: 30, clock: { nowSec })
    check(dedup.filterEligible([sub.id, sub.id]) == [sub.id], "deduplicator collapses duplicates")
    check(dedup.filterEligible([sub.id]).isEmpty, "deduplicator suppresses within cooldown")
    nowSec += 31
    check(dedup.filterEligible([sub.id]) == [sub.id], "deduplicator allows after cooldown")

    check(RequestIdentity.formatDefaultUserAgent(commitHash: nil) == "Happ/3.0/iOS RWPE-7XLESLA56TXZ44HQ92", "base UA without hash")
    check(RequestIdentity.formatDefaultUserAgent(commitHash: "abc1234") == "Happ/3.0/iOS RWPE-7XLESLA56TXZ44HQ92-abc1234", "UA appends commit hash")
    check(RequestIdentity.formatDefaultUserAgent(commitHash: "$(RAWLINE_BUILD_COMMIT_HASH)") == "Happ/3.0/iOS RWPE-7XLESLA56TXZ44HQ92", "UA ignores unexpanded Xcode var")

    // 8. Managed subscription name sanitization & provider route display name
    var domainSub = Subscription(name: "yslgod.onlyme.lol", url: "https://yslgod.onlyme.lol/sub/secret")
    ManagedSubscriptionPolicy.applyHideURLHeader(to: &domainSub, hideURLEnabled: true, nowSeconds: 3000)
    check(domainSub.name == ManagedSubscriptionPolicy.defaultManagedName, "managed activation replaces domain name with safe fallback")
    check(!domainSub.name.localizedCaseInsensitiveContains("yslgod.onlyme.lol"), "managed name never leaks host")

    ManagedSubscriptionPolicy.sanitizeManagedName(for: &domainSub, preferredTitle: "My VPN")
    check(domainSub.name == "My VPN", "safe provider title replaces default managed placeholder")

    ManagedSubscriptionPolicy.sanitizeManagedName(for: &domainSub, preferredTitle: "Renamed VPN")
    check(domainSub.name == "Renamed VPN", "updated safe provider title replaces previous managed title")

    ManagedSubscriptionPolicy.sanitizeManagedName(for: &domainSub, preferredTitle: nil)
    check(domainSub.name == "Renamed VPN", "missing preferred title keeps existing safe managed title")

    var leakyTitleSub = Subscription(name: "yslgod.onlyme.lol", url: "https://yslgod.onlyme.lol/sub/secret")
    ManagedSubscriptionPolicy.sanitizeManagedName(for: &leakyTitleSub, preferredTitle: "https://yslgod.onlyme.lol")
    check(leakyTitleSub.name == ManagedSubscriptionPolicy.defaultManagedName, "leaky preferred title falls back to default managed name")

    let redactedUpper = ManagedSubscriptionPolicy.sanitizeErrorMessage("YSLGOD.ONLYME.LOL: failed", managedURL: "https://yslgod.onlyme.lol/sub")
    check(!redactedUpper.localizedCaseInsensitiveContains("yslgod.onlyme.lol"), "error sanitization redacts host case-insensitively")

    var routeNamedSub = Subscription(name: "My VPN", url: "https://example.com/sub")
    routeNamedSub.route = #"{"name":"Incy RU Direct","global_proxy":true,"rules":[]}"#
    routeNamedSub.routingProvider = "Incy"
    check(routeNamedSub.providerRouteDisplayName == "Incy RU Direct", "providerRouteDisplayName reads JSON route name")
    routeNamedSub.route = #"{"global_proxy":true,"rules":[]}"#
    check(routeNamedSub.providerRouteDisplayName == "INCY", "providerRouteDisplayName falls back to provider name")


    // 9. AppGroup dynamic identifier resolution for official and re-signed IPAs
    let sampleProvision = Data("""
    CMS-PREFIX<?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
        <key>Entitlements</key>
        <dict>
            <key>com.apple.security.application-groups</key>
            <array>
                <string>group.other.unrelated</string>
                <string>group.com.user.rawline.sideload</string>
                <string>group.*</string>
            </array>
        </dict>
    </dict>
    </plist>CMS-SUFFIX
    """.utf8)
    let parsedGroups = AppGroup.parseProvisionedAppGroups(from: sampleProvision)
    check(parsedGroups == ["group.other.unrelated", "group.com.user.rawline.sideload"], "parses provisioned app groups and filters wildcards")
    let orderedSideload = AppGroup.orderedCandidateIdentifiers(hostBundleID: "com.user.rawline.sideload", provisioned: parsedGroups)
    check(orderedSideload.first == "group.com.user.rawline.sideload", "prioritizes derived re-signed group present in profile")
    let orderedWildcard = AppGroup.orderedCandidateIdentifiers(hostBundleID: "com.custom.app", provisioned: ["group.other", "group.my.rawline"])
    check(orderedWildcard.first == "group.my.rawline", "prioritizes rawline group over unrelated groups in multi-group profile")
    let orderedNoProfile = AppGroup.orderedCandidateIdentifiers(hostBundleID: "com.user.rawline", provisioned: [])
    check(orderedNoProfile == ["group.app.rawline.ios", "group.com.user.rawline"], "falls back to default then derived group without mobileprovision")
}

try runTests()
print("ok")
