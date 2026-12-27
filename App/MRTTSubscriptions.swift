import RawlineCore
import SwiftUI

/// MRTT subscriptions (RawlineMobile's QwdttAdmin.createSubscription / mrttSubscriptions): accesses of one or more
/// of your MRTT servers sold as one subscription with a shared expiry and device limit.
struct MRTTSubscriptionsView: View {
    let server: [String: String]
    @StateObject private var page: ServerPage<[[String: Any]]>
    @State private var creating = false

    init(server: [String: String]) {
        self.server = server
        _page = StateObject(wrappedValue: ServerPage("subscriptions", server))
    }

    private var subscriptions: [[String: Any]] { page.answer ?? [] }

    var body: some View {
        List {
            Section {
                if page.answer != nil, subscriptions.isEmpty { Text("Подписок нет").foregroundStyle(.secondary) }
                ForEach(subscriptions.indices, id: \.self) { i in
                    let s = subscriptions[i]
                    let expires = (s["expires_at"] as? NSNumber)?.int64Value ?? 0
                    VStack(alignment: .leading, spacing: 2) {
                        Text(s["name"] as? String ?? "").strikethrough(!(s["enabled"] as? Bool ?? false))
                        Text("Узлов \((s["nodes"] as? [String])?.count ?? 1) · устройств \(s["devices"] as? Int ?? 0)/\(s["max_devices"] as? Int ?? 0)"
                             + (expires > 0 ? " · до " + Date(timeIntervalSince1970: TimeInterval(expires)).formatted(date: .abbreviated, time: .omitted) : ""))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            } footer: {
                if let message = page.message { Text(message) }
            }
            Section { Button("Новая подписка") { creating = true } }
        }
        .serverPage(ready: page.ready, loading: page.loading)
        .mobileForm()
        .navigationTitle("Подписки MRTT")
        .refreshable { await load() }
        .task { await load() }
        .sheet(isPresented: $creating) {
            NavigationStack { MRTTSubscriptionCreateView(main: server) { creating = false; Task { await load() } } }.mobileThemed()
        }
    }

    private func load() async {
        let json = DeployStore.json(server)
        await page.refresh {
            var error: NSError?
            let raw = RliosAdminSubscriptions(json, &error)
            if let error { throw error }
            return (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [[String: Any]] ?? []
        }
    }
}

struct MRTTSubscriptionCreateView: View {
    let main: [String: String]
    let done: () -> Void
    @State private var name = ""
    @State private var provider = "vk"
    @State private var days = 30
    @State private var limit = 3
    /// Installed MRTT servers with an admin pin; the main one first.
    @State private var nodes: [[String: String]]
    @State private var chosen: Set<String> = []
    @State private var accesses: [String: [String]]
    @State private var loading = true
    @State private var picked: [String: Set<String>] = [:]
    @State private var working = false
    @State private var error: String?

    init(main: [String: String], done: @escaping () -> Void) {
        self.main = main
        self.done = done
        let all = DeployStore.all().filter {
            $0["kind"] == "mrtt" && $0["installed"] == "true" && ($0["adminPin"] ?? "").hasPrefix("sha256/")
        }
        let nodes = all.filter { $0["id"] == main["id"] } + all.filter { $0["id"] != main["id"] }
        _nodes = State(initialValue: nodes)
        // Those that "Доступы и устройства" has shown are known already.
        var known: [String: [String]] = [:]
        for node in nodes {
            if let rows: [[String: Any]] = ServerAnswers.last(ServerAnswers.key("accesses", node)) { known[node["id"] ?? ""] = Self.passwords(rows) }
        }
        _accesses = State(initialValue: known)
    }

    private static func passwords(_ rows: [[String: Any]]) -> [String] { rows.compactMap { $0["password"] as? String } }

    var body: some View {
        Form {
            Section("Подписка") {
                TextField("Название", text: $name)
                ChoiceRow("Звонки", selection: $provider, options: [(Text("VK"), "vk"), (Text("MAX"), "max")])
                Stepper("Дней: \(days == 0 ? "без срока" : "\(days)")", value: $days, in: 0...3650, step: days < 30 ? 1 : 30)
                Stepper("Устройств: \(limit)", value: $limit, in: 1...50)
            }
            ForEach(nodes, id: \.["id"]) { node in
                let id = node["id"] ?? ""
                let isMain = id == main["id"]
                Section {
                    if !isMain {
                        Toggle("Включить этот сервер", isOn: Binding(get: { chosen.contains(id) },
                                                                    set: { if $0 { chosen.insert(id) } else { chosen.remove(id) } }))
                    }
                    if isMain || chosen.contains(id) {
                        let list = accesses[id] ?? []
                        if accesses[id] == nil { MobileSpinner(size: 20) } else if list.isEmpty { Text("Нет доступов: создайте их в «Доступы и устройства»").font(.caption).foregroundStyle(.secondary) }
                        ForEach(list, id: \.self) { password in
                            Toggle(password, isOn: Binding(get: { picked[id]?.contains(password) ?? false },
                                                           set: { on in
                                                               var set = picked[id] ?? []
                                                               if on { set.insert(password) } else { set.remove(password) }
                                                               picked[id] = set
                                                           }))
                            .font(.caption.monospaced())
                        }
                    }
                } header: {
                    Text((isMain ? "Главный · " : "") + (node["name"].flatMap { $0.isEmpty ? nil : $0 } ?? node["host"] ?? ""))
                } footer: {
                    if isMain { Text("Главный сервер задаёт срок; остальные получают тот же срок и одноразовый токен допуска.") }
                }
            }
            if let error { Section { Text(error).foregroundStyle(.red) } }
        }
        .serverPage(ready: accesses[main["id"] ?? ""] != nil || !loading, loading: loading || working)
        .mobileForm()
        .navigationTitle("Новая подписка")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button("Отмена") { done() } }
            ToolbarItem(placement: .confirmationAction) {
                Button("Создать") { Task { await create() } }.disabled(working || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .task { await loadNodes() }
    }

    /// All at once: a server that does not answer does not hold up the rest.
    private func loadNodes() async {
        await withTaskGroup(of: Void.self) { group in
            for node in nodes { group.addTask { await load(node) } }
        }
        loading = false
    }

    private func load(_ node: [String: String]) async {
        let json = DeployStore.json(node), id = node["id"] ?? ""
        let (rows, failure): ([[String: Any]], String?) = await Task.detached {
            do { return (try AdminAccessView.list(json), nil) } catch { return ([], error.localizedDescription) }
        }.value
        if let failure {
            error = "\(node["host"] ?? ""): \(failure)"
            if accesses[id] == nil { accesses[id] = [] }
        } else {
            accesses[id] = Self.passwords(rows)
            ServerAnswers.keep(rows, ServerAnswers.key("accesses", node))
        }
    }

    private func create() async {
        working = true
        error = nil
        let ids = nodes.compactMap { $0["id"] }.filter { $0 == main["id"] || chosen.contains($0) }
        let sources: [[String: Any]] = ids.compactMap { id in
            guard let node = nodes.first(where: { $0["id"] == id }),
                  let server = try? JSONSerialization.jsonObject(with: Data(DeployStore.json(node).utf8)) else { return nil }
            return ["server": server, "passwords": Array(picked[id] ?? []).sorted()]
        }
        let sourcesJSON = String(decoding: (try? JSONSerialization.data(withJSONObject: sources)) ?? Data("[]".utf8), as: UTF8.self)
        let (n, p, d, l) = (name, provider, days, limit)
        let failure: String? = await Task.detached {
            var error: NSError?
            _ = RliosAdminCreateSubscription(n, p, d, l, sourcesJSON, &error)
            return error?.localizedDescription
        }.value
        working = false
        if let failure { error = failure } else { done() }
    }
}
