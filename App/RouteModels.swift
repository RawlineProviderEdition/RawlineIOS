import Foundation

/// One rule of a route profile: rlios.RouteRule (RawlineMobile's RouteRule, the fields sing-box can do on iOS).
struct RouteRuleModel: Codable, Identifiable, Hashable {
    var id = UUID()
    var name = ""
    /// "proxy", "direct", "block" or "warp_bypass" (the selected server without the WARP behind it).
    var action = "direct"
    var disabled = false
    var domain: [String] = []
    var domainSuffix: [String] = []
    var domainKeyword: [String] = []
    var domainRegex: [String] = []
    var ipCIDR: [String] = []
    var ipIsPrivate = false
    var ruleSet: [String] = []
    var port: [String] = []
    var network = ""
    var proto: [String] = []
    var invert = false
    /// The server a "proxy" rule goes through instead of the selected one (RawlineMobile's rule outbound).
    var server: UUID?
    /// 4, 6 or 0 for both.
    var ipVersion = 0
    /// wifi, cellular, ethernet, other.
    var networkType: [String] = []
    var expensive = false
    /// How "block" refuses: "" (an answer), drop or reply.
    var rejectMethod = ""
    var noDrop = false
    var overrideAddress = ""
    var overridePort = 0
    var tlsFragment = false
    var tlsRecordFragment = false

    enum CodingKeys: String, CodingKey {
        case id, name, action, disabled, domain, invert, network, port, server
        case ipVersion = "ip_version", networkType = "network_type", expensive = "network_is_expensive"
        case rejectMethod = "reject_method", noDrop = "no_drop", overrideAddress = "override_address"
        case overridePort = "override_port", tlsFragment = "tls_fragment", tlsRecordFragment = "tls_record_fragment"
        case domainSuffix = "domain_suffix", domainKeyword = "domain_keyword", domainRegex = "domain_regex"
        case ipCIDR = "ip_cidr", ipIsPrivate = "ip_is_private", ruleSet = "rule_set", proto = "protocol"
    }

    init() {}

    init(name: String) { self.name = name }

    /// Matches every connection: no condition set (RawlineMobile's "Без условий" question).
    var hasNoConditions: Bool {
        domain.isEmpty && domainSuffix.isEmpty && domainKeyword.isEmpty && domainRegex.isEmpty && ipCIDR.isEmpty &&
            ruleSet.isEmpty && port.isEmpty && proto.isEmpty && network.isEmpty && !ipIsPrivate &&
            ipVersion == 0 && networkType.isEmpty && !expensive
    }

    /// RouteTexts.ruleConditions: "suffix: google.com +2 · ip: 10.0.0.0/8 · инвертировано".
    var conditions: String {
        var parts: [String] = []
        func list(_ label: String, _ values: [String]) {
            let items = values.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            guard let first = items.first else { return }
            parts.append(label + ": " + first + (items.count > 1 ? " +\(items.count - 1)" : ""))
        }
        list("suffix", domainSuffix)
        list("domain", domain)
        list("keyword", domainKeyword)
        list("regex", domainRegex)
        list("rule-set", ruleSet)
        list("ip", ipCIDR)
        if ipIsPrivate { parts.append(String(localized: "частный IP")) }
        list("port", port.filter { !$0.contains(":") })
        list("port range", port.filter { $0.contains(":") })
        if !proto.isEmpty { parts.append("protocol: " + proto.joined(separator: ",")) }
        if !network.isEmpty { parts.append("network: " + network) }
        if ipVersion != 0 { parts.append("IPv\(ipVersion)") }
        if !networkType.isEmpty { parts.append(networkType.map(Self.networkTitle).joined(separator: ", ")) }
        if expensive { parts.append(String(localized: "платная сеть")) }
        if parts.isEmpty { parts.append(String(localized: "все соединения")) }
        if invert { parts.append(String(localized: "инвертировано")) }
        return parts.joined(separator: " · ")
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = (try? c.decode(UUID.self, forKey: .id)) ?? UUID()
        name = (try? c.decode(String.self, forKey: .name)) ?? ""
        action = (try? c.decode(String.self, forKey: .action)) ?? "direct"
        disabled = (try? c.decode(Bool.self, forKey: .disabled)) ?? false
        domain = (try? c.decode([String].self, forKey: .domain)) ?? []
        domainSuffix = (try? c.decode([String].self, forKey: .domainSuffix)) ?? []
        domainKeyword = (try? c.decode([String].self, forKey: .domainKeyword)) ?? []
        domainRegex = (try? c.decode([String].self, forKey: .domainRegex)) ?? []
        ipCIDR = (try? c.decode([String].self, forKey: .ipCIDR)) ?? []
        ipIsPrivate = (try? c.decode(Bool.self, forKey: .ipIsPrivate)) ?? false
        ruleSet = (try? c.decode([String].self, forKey: .ruleSet)) ?? []
        port = (try? c.decode([String].self, forKey: .port)) ?? []
        network = (try? c.decode(String.self, forKey: .network)) ?? ""
        proto = (try? c.decode([String].self, forKey: .proto)) ?? []
        invert = (try? c.decode(Bool.self, forKey: .invert)) ?? false
        server = try? c.decode(UUID.self, forKey: .server)
        ipVersion = (try? c.decode(Int.self, forKey: .ipVersion)) ?? 0
        networkType = (try? c.decode([String].self, forKey: .networkType)) ?? []
        expensive = (try? c.decode(Bool.self, forKey: .expensive)) ?? false
        rejectMethod = (try? c.decode(String.self, forKey: .rejectMethod)) ?? ""
        noDrop = (try? c.decode(Bool.self, forKey: .noDrop)) ?? false
        overrideAddress = (try? c.decode(String.self, forKey: .overrideAddress)) ?? ""
        overridePort = (try? c.decode(Int.self, forKey: .overridePort)) ?? 0
        tlsFragment = (try? c.decode(Bool.self, forKey: .tlsFragment)) ?? false
        tlsRecordFragment = (try? c.decode(Bool.self, forKey: .tlsRecordFragment)) ?? false
    }

    static func networkTitle(_ type: String) -> String {
        switch type {
        case "wifi": return "Wi-Fi"
        case "cellular": return String(localized: "Мобильная сеть")
        case "ethernet": return "Ethernet"
        default: return String(localized: "Другая")
        }
    }

    /// What the rule matches, for its row.
    var summary: String {
        var parts: [String] = []
        let lists: [(String, [String])] = [("", domain), ("*.", domainSuffix), ("~", domainKeyword), ("re:", domainRegex),
                                           ("", ipCIDR), ("", ruleSet), ("port ", port), ("", proto)]
        for (prefix, values) in lists where !values.isEmpty {
            parts.append(values.prefix(3).map { prefix + $0 }.joined(separator: ", ") + (values.count > 3 ? " +\(values.count - 3)" : ""))
        }
        if ipIsPrivate { parts.append(String(localized: "частные адреса")) }
        if !network.isEmpty { parts.append(network.uppercased()) }
        if parts.isEmpty { return String(localized: "без условий") }
        return (invert ? "НЕ " : "") + parts.joined(separator: " · ")
    }
}

/// A route profile (RawlineMobile's RouteProfile): ordered rules and where the rest goes.
struct RouteProfileModel: Codable, Identifiable, Hashable {
    var id = UUID()
    var name = ""
    /// The route's final: through the server (true) or direct.
    var proxyByDefault = true
    /// The default outbound "block" (RawlineMobile's chip): what no rule matched is refused.
    var defaultBlock: Bool?
    var rules: [RouteRuleModel] = []
    /// A remote profile (RawlineMobile's is_remote): its rules come from this address.
    var remoteURL: String?
    var autoUpdate: Bool?
    var updated: Date?
    /// DNS servers of its own, instead of the settings'.
    var remoteDNS: String?
    var directDNS: String?

    enum CodingKeys: String, CodingKey {
        case id, name, rules, proxyByDefault = "global_proxy", defaultBlock = "default_block"
        case remoteURL = "remote_url", autoUpdate = "auto_update", updated, remoteDNS = "remote_dns", directDNS = "direct_dns"
    }

    /// RawlineMobile's default outbound chips: proxy, direct or block.
    var defaultOutbound: String {
        get { defaultBlock == true ? "block" : proxyByDefault ? "proxy" : "direct" }
        set {
            defaultBlock = newValue == "block" ? true : nil
            proxyByDefault = newValue != "direct"
        }
    }

    /// rlios.ProviderRoute, what VPNSettings.route_profile takes.
    var coreObject: Any? {
        var plain = self
        (plain.remoteURL, plain.autoUpdate, plain.updated) = (nil, nil, nil)
        guard let data = try? JSONEncoder().encode(plain) else { return nil }
        return try? JSONSerialization.jsonObject(with: data)
    }
}
