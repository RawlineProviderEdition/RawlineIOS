import Foundation

/// One-target rules added from the connections screen (RawlineMobile's SimpleRules, the desktop's connection menu).
/// A line is "suffix:example.com", "keyword:example" or "ip:192.0.2.1".
enum SimpleRules {
    /// Where a rule sends what it matches; `server` only with "proxy".
    struct Way: Hashable {
        var action: String
        var server: UUID?

        static let direct = Way(action: "direct"), proxy = Way(action: "proxy"), block = Way(action: "block")
        static let warpBypass = Way(action: "warp_bypass")
        static let fixed = [direct, proxy, block, warpBypass]
    }

    private static func field(_ line: String) -> WritableKeyPath<RouteRuleModel, [String]> {
        line.hasPrefix("suffix:") ? \.domainSuffix : line.hasPrefix("keyword:") ? \.domainKeyword : \.ipCIDR
    }

    private static func value(_ line: String) -> String { String(line[line.index(after: line.firstIndex(of: ":")!)...]).lowercased() }

    private static func same(_ stored: String, _ line: String) -> Bool {
        let stored = stored.trimmingCharacters(in: .whitespaces).lowercased(), value = value(line)
        // One address may be written as a network of itself.
        return stored == value || line.hasPrefix("ip:") && stored == value + (value.contains(":") ? "/128" : "/32")
    }

    static func way(_ rule: RouteRuleModel) -> Way { Way(action: rule.action, server: rule.action == "proxy" ? rule.server : nil) }

    /// A rule of addresses alone. One with another condition is the user's own: it is neither read as the target's nor changed.
    private static func isPlain(_ rule: RouteRuleModel) -> Bool {
        guard !rule.disabled, !rule.hasNoConditions else { return false }
        var plain = RouteRuleModel()
        (plain.id, plain.name, plain.action, plain.server) = (rule.id, rule.name, rule.action, rule.server)
        (plain.domain, plain.domainSuffix, plain.domainKeyword, plain.domainRegex) = (rule.domain, rule.domainSuffix, rule.domainKeyword, rule.domainRegex)
        (plain.ipCIDR, plain.ruleSet) = (rule.ipCIDR, rule.ruleSet)
        return plain == rule
    }

    private static func rules(_ profile: RouteProfileModel, _ way: Way) -> [Int] {
        profile.rules.indices.filter { isPlain(profile.rules[$0]) && Self.way(profile.rules[$0]) == way }
    }

    static func has(_ profile: RouteProfileModel, _ line: String, _ way: Way) -> Bool {
        rules(profile, way).contains { profile.rules[$0][keyPath: field(line)].contains { same($0, line) } }
    }

    /// Everywhere but `except` the line already sits.
    static func holders(_ profile: RouteProfileModel, _ line: String, except: Way? = nil) -> [Way] {
        var ways = Way.fixed
        for rule in profile.rules where !ways.contains(way(rule)) { ways.append(way(rule)) }
        return ways.filter { $0 != except && has(profile, line, $0) }
    }

    /// Adds the line to the rules of `way`, taking it out of all others: with one target in two the earlier rule wins silently.
    static func add(_ profile: inout RouteProfileModel, _ line: String, _ way: Way, name: String) {
        if !has(profile, line, way) {
            if let i = rules(profile, way).first {
                profile.rules[i][keyPath: field(line)].append(value(line))
            } else {
                var rule = RouteRuleModel(name: unique(name, among: profile.rules.map(\.name)))
                (rule.action, rule.server) = (way.action, way.server)
                rule[keyPath: field(line)] = [value(line)]
                profile.rules.append(rule)
            }
        }
        for other in holders(profile, line, except: way) { remove(&profile, line, other) }
    }

    static func remove(_ profile: inout RouteProfileModel, _ line: String, _ way: Way) {
        // From the end: a rule without a condition left would catch all traffic, and goes.
        for i in rules(profile, way).reversed() {
            let left = profile.rules[i][keyPath: field(line)].filter { !same($0, line) }
            guard left.count != profile.rules[i][keyPath: field(line)].count else { continue }
            profile.rules[i][keyPath: field(line)] = left
            if profile.rules[i].hasNoConditions { profile.rules.remove(at: i) }
        }
    }

    /// A broader address of another way that is matched before the line would be.
    static func covering(_ profile: RouteProfileModel, _ line: String, _ way: Way) -> (line: String, way: Way)? {
        guard !line.hasPrefix("ip:") else { return nil }
        let value = value(line), suffix = line.hasPrefix("suffix:"), own = rules(profile, way).first
        for i in profile.rules.indices {
            if i == own { break }
            let rule = profile.rules[i], other = Self.way(rule)
            guard other != way, isPlain(rule) else { continue }
            if let word = rule.domainKeyword.first(where: { !$0.isEmpty && value.contains($0.lowercased()) && (suffix || $0.lowercased() != value) }) {
                return ("keyword:" + word, other)
            }
            if suffix, let zone = rule.domainSuffix.first(where: { !$0.isEmpty && value.hasSuffix("." + $0.lowercased()) }) {
                return ("suffix:" + zone, other)
            }
        }
        return nil
    }

    /// What a connection to `host` can be ruled by, the desktop's list: every level of the name, its keyword, or the address.
    static func lines(_ host: String) -> [String] {
        guard !host.isEmpty, host != "?" else { return [] }
        if isAddress(host) { return ["ip:" + host] }
        let labels = host.lowercased().split(separator: ".")
        var lines = labels.indices.map { "suffix:" + labels[$0...].joined(separator: ".") }
        // Names under 4 letters are left out: they would catch far too much.
        if labels.count > 1, labels[labels.count - 2].count >= 4 { lines.insert("keyword:\(labels[labels.count - 2])", at: lines.count - 1) }
        return lines
    }

    static func label(_ line: String) -> String {
        line.hasPrefix("suffix:") ? "*." + value(line) : line.hasPrefix("keyword:") ? "*" + value(line) + "*" : value(line)
    }

    private static func isAddress(_ host: String) -> Bool {
        if host.contains(":") { return true }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { UInt8($0) != nil }
    }

    static func unique(_ base: String, among names: [String]) -> String {
        var name = base, n = 2
        while names.contains(name) { name = "\(base) \(n)"; n += 1 }
        return name
    }
}
