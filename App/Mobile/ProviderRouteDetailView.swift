import SwiftUI

/// Read-only inspection view for provider-supplied routing rules (Happ / INCY autorouting).
/// Displays rule actions and matchers without exposing managed subscription URLs or allowing edits.
struct ProviderRouteDetailView: View {
    let subscription: Subscription

    private struct Snapshot: Decodable {
        var name: String?
        var globalProxy: Bool
        var defaultBlock: Bool?
        var rules: [Rule]

        enum CodingKeys: String, CodingKey {
            case name
            case globalProxy = "global_proxy"
            case defaultBlock = "default_block"
            case rules
        }
    }

    private struct Rule: Decodable, Identifiable {
        let id = UUID()
        var action: String
        var name: String?
        var domain: [String]?
        var domainSuffix: [String]?
        var domainKeyword: [String]?
        var domainRegex: [String]?
        var ipCIDR: [String]?
        var ipIsPrivate: Bool?
        var ruleSet: [String]?

        enum CodingKeys: String, CodingKey {
            case action, name, domain
            case domainSuffix = "domain_suffix"
            case domainKeyword = "domain_keyword"
            case domainRegex = "domain_regex"
            case ipCIDR = "ip_cidr"
            case ipIsPrivate = "ip_is_private"
            case ruleSet = "rule_set"
        }

        struct SummaryLine: Identifiable {
            var id: String { label }
            let label: String
            let items: [String]
        }

        var summaryLines: [SummaryLine] {
            var out: [SummaryLine] = []
            if let v = ruleSet, !v.isEmpty { out.append(SummaryLine(label: String(localized: "Списки"), items: v)) }
            if let v = domain, !v.isEmpty { out.append(SummaryLine(label: String(localized: "Домены"), items: v)) }
            if let v = domainSuffix, !v.isEmpty { out.append(SummaryLine(label: String(localized: "Суффиксы"), items: v)) }
            if let v = domainKeyword, !v.isEmpty { out.append(SummaryLine(label: String(localized: "Ключевые слова"), items: v)) }
            if let v = domainRegex, !v.isEmpty { out.append(SummaryLine(label: String(localized: "Регулярные выражения"), items: v)) }
            if let v = ipCIDR, !v.isEmpty { out.append(SummaryLine(label: String(localized: "IP / подсети"), items: v)) }
            if ipIsPrivate == true { out.append(SummaryLine(label: String(localized: "IP"), items: [String(localized: "Локальные адреса")])) }
            return out
        }
    }

    private var snapshot: Snapshot? {
        guard let raw = subscription.route, let data = raw.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(Snapshot.self, from: data)
    }

    private var providerLabel: String {
        switch subscription.routingProvider?.lowercased() {
        case "incy": return "INCY"
        case "happ": return "Happ"
        default: return String(localized: "Провайдер")
        }
    }

    private func actionTitle(_ action: String) -> String {
        switch action.lowercased() {
        case "proxy": return String(localized: "Через прокси")
        case "direct": return String(localized: "Напрямую")
        case "block", "reject": return String(localized: "Блокировать")
        default: return action
        }
    }

    var body: some View {
        Form {
            Section {
                if let name = snapshot?.name, !name.isEmpty {
                    LabeledContent("Профиль", value: name)
                }
                LabeledContent("Источник", value: providerLabel)
                if let snapshot {
                    let fallback = snapshot.defaultBlock == true
                        ? String(localized: "Блокировать")
                        : (snapshot.globalProxy ? String(localized: "Через прокси") : String(localized: "Напрямую"))
                    LabeledContent("По умолчанию", value: fallback)
                    LabeledContent("Правил", value: "\(snapshot.rules.count)")
                }
                if subscription.isManaged {
                    Label("Только чтение · управляется провайдером", systemImage: "lock.fill")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Маршрутизация провайдера")
            }.mobileRow()

            if let snapshot {
                if snapshot.rules.isEmpty {
                    Section {
                        Text("Дополнительные правила не заданы; используется действие по умолчанию.")
                            .foregroundStyle(.secondary)
                    }.mobileRow()
                } else {
                    Section("Правила") {
                        ForEach(Array(snapshot.rules.enumerated()), id: \.element.id) { index, rule in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(rule.name?.isEmpty == false ? rule.name! : String(localized: "Правило \(index + 1)"))
                                        .font(.headline)
                                    Spacer()
                                    Text(actionTitle(rule.action))
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                }
                                ForEach(rule.summaryLines) { entry in
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(entry.label)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                        Text(entry.items.prefix(12).joined(separator: ", ") + (entry.items.count > 12 ? " (+\(entry.items.count - 12))" : ""))
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.primary)
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }.mobileRow()
                }
            } else {
                Section {
                    Text("Правила маршрутизации провайдера отсутствуют или не загружены. Обновите подписку.")
                        .foregroundStyle(.secondary)
                }.mobileRow()
            }
        }
        .mobileForm()
        .navigationTitle(subscription.providerRouteDisplayName ?? String(localized: "Маршрутизация провайдера"))
        .navigationBarTitleDisplayMode(.inline)
    }
}
