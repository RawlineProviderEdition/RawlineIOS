import RawlineCore
import SwiftUI

/// WDTT Plus server admin (RawlineMobile's WdttPlusAdmin screens): accesses with their links, device reset,
/// expiry, label, VK hashes, server settings and backups, through `wdtt-server admin` over SSH.
struct WdttPlusAdminView: View {
    let server: [String: String]
    @EnvironmentObject private var store: ProfileStore
    /// "passwords": the accesses, "server": its settings.
    @StateObject private var page: ServerPage<[String: Any]>
    @State private var label = ""
    @State private var hashes = ""
    @State private var days = 30
    @State private var editing: Edit?
    @State private var qr: String?

    struct Edit: Identifiable {
        let password: String
        let field: String
        let title: String
        var value: String
        var id: String { password + field }
    }

    struct QRItem: Identifiable { let text: String; var id: String { text } }

    init(server: [String: String]) {
        self.server = server
        _page = StateObject(wrappedValue: ServerPage("wdttplus", server))
    }

    private var json: String { DeployStore.json(server) }
    private var accesses: [[String: Any]] { page.answer?["passwords"] as? [[String: Any]] ?? [] }
    private var info: [String: Any] { page.answer?["server"] as? [String: Any] ?? [:] }

    var body: some View {
        List {
            accessSection
            createSection
            Section {
                NavigationLink("Настройки сервера") { WdttPlusSettingsView(server: server, info: info) }
                    .disabled(info.isEmpty) // or saving there would write defaults over what the server has
                NavigationLink("Резервные копии") { WdttPlusBackupsView(server: server) }
            }
        }
        .serverPage(ready: page.ready, loading: page.loading)
        .mobileForm()
        .navigationTitle("WDTT Plus")
        .refreshable { await refresh() }
        .task { await refresh() }
        .sheet(item: Binding(get: { qr.map { QRItem(text: $0) } }, set: { qr = $0?.text })) { item in
            if let image = QRCodes.make(item.text) {
                Image(uiImage: image).interpolation(.none).resizable().scaledToFit().padding(32)
                    .presentationDetents([.medium])
            }
        }
        .alert(editing?.title ?? "", isPresented: Binding(get: { editing != nil }, set: { if !$0 { editing = nil } })) {
            TextField("", text: Binding(get: { editing?.value ?? "" }, set: { editing?.value = $0 }))
            Button("Сохранить") {
                if let e = editing {
                    call { json in var err: NSError?; _ = RliosWdttPlusAdminSet(json, e.password, e.field, e.value, &err); if let err { throw err } }
                }
                editing = nil
            }
            Button("Отмена", role: .cancel) { editing = nil }
        }
    }

    private var accessSection: some View {
        Section {
            if page.answer != nil, accesses.isEmpty { Text("Доступов нет").foregroundStyle(.secondary) }
            ForEach(accesses.indices, id: \.self) { i in row(accesses[i]) }
        } footer: {
            if let message = page.message { Text(message) }
        }
    }

    private var createSection: some View {
        Section("Новый доступ") {
            TextField("Имя", text: $label)
            TextField("Хеши VK через запятую", text: $hashes).textInputAutocapitalization(.never).autocorrectionDisabled()
            Stepper("Дней: \(days == 0 ? "без срока" : "\(days)")", value: $days, in: 0...365, step: days < 30 ? 1 : 30)
            Button("Создать") { create() }.disabled(page.busy)
        }
    }

    private func create() {
        let (l, h, d) = (label, hashes, days)
        call { json in var e: NSError?; _ = RliosWdttPlusAdminCreate(json, l, h, d, "", &e); if let e { throw e } }
        label = ""
    }

    @ViewBuilder private func row(_ a: [String: Any]) -> some View {
        let password = a["password"] as? String ?? ""
        let title = (a["label"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? password
        let status = a["status"] as? String ?? ""
        let expires = (a["expires_at"] as? NSNumber)?.int64Value ?? 0
        let device = (a["device_name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? (a["device_id"] as? String ?? "")
        let traffic = ((a["down_bytes"] as? NSNumber)?.int64Value ?? 0) + ((a["up_bytes"] as? NSNumber)?.int64Value ?? 0)
        let link = a["link"] as? String
        VStack(alignment: .leading, spacing: 2) {
            Text(title).strikethrough(status != "active")
            Text([Self.statusTitle(status), device.isEmpty ? "без устройства" : "устройство \(device.prefix(12))",
                  ByteCountFormatter.string(fromByteCount: traffic, countStyle: .binary),
                  expires > 0 ? "до " + Date(timeIntervalSince1970: TimeInterval(expires)).formatted(date: .abbreviated, time: .omitted) : "без срока"]
                .joined(separator: " · "))
                .font(.caption).foregroundStyle(.secondary)
        }
        .contextMenu {
            if let link {
                Button("Скопировать ссылку") { UIPasteboard.general.string = link }
                Button("Добавить профиль") { Task { await store.importText(link) } }
                Button("QR-код") { qr = link }
            }
            Button(status == "deactivated" ? "Включить" : "Отключить") {
                let command = status == "deactivated" ? "activate" : "deactivate"
                call { json in var e: NSError?; _ = RliosWdttPlusAdminAction(json, command, password, &e); if let e { throw e } }
            }
            if !device.isEmpty {
                Button("Отвязать устройство") {
                    call { json in var e: NSError?; _ = RliosWdttPlusAdminAction(json, "reset-device", password, &e); if let e { throw e } }
                }
            }
            Button("Имя…") { editing = Edit(password: password, field: "label", title: "Имя доступа", value: a["label"] as? String ?? "") }
            Button("Хеши VK…") { editing = Edit(password: password, field: "hash", title: "Хеши VK через запятую", value: a["vk_hash"] as? String ?? "") }
            Button("Срок…") { editing = Edit(password: password, field: "expiry", title: "Дней с сегодня (0 — без срока)", value: "30") }
            Button("Пароль…") { editing = Edit(password: password, field: "password", title: "Новый пароль доступа", value: "") }
            Button("Удалить", role: .destructive) {
                call { json in var e: NSError?; _ = RliosWdttPlusAdminAction(json, "delete", password, &e); if let e { throw e } }
            }
        }
    }

    static func statusTitle(_ status: String) -> String {
        switch status {
        case "active": return "активен"
        case "deactivated": return "отключён"
        case "broken": return "повреждён"
        default: return status.hasPrefix("expired") ? "истёк" : status
        }
    }

    nonisolated private static func list(_ json: String) throws -> [String: Any] {
        var error: NSError?
        let raw = RliosWdttPlusAdminList(json, &error)
        if let error { throw error }
        return (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any] ?? [:]
    }

    private func refresh() async {
        let json = self.json
        await page.refresh { try Self.list(json) }
    }

    private func call(_ action: @escaping @Sendable (String) async throws -> Void) {
        let json = self.json
        Task { await page.act { try await action(json); return try Self.list(json) } }
    }
}

struct WdttPlusSettingsView: View {
    let server: [String: String]
    let info: [String: Any]
    @State private var dns: String
    @State private var limit: Int
    @State private var ports: String
    @State private var host: String
    @State private var working = false
    @State private var message: String?

    var body: some View {
        Form {
            TextField("DNS через запятую", text: $dns).textInputAutocapitalization(.never).autocorrectionDisabled()
            Stepper("Лимит клиентов: \(limit)", value: $limit, in: 1...500)
            TextField("Порты по умолчанию (DTLS,WG,локальный)", text: $ports).keyboardType(.numbersAndPunctuation)
            TextField("Публичный адрес (пусто — авто)", text: $host).textInputAutocapitalization(.never).autocorrectionDisabled()
            Section {
                Button("Сохранить") {
                    working = true
                    let (j, d, l, p, h) = (DeployStore.json(server), dns, limit, ports, host)
                    Task.detached {
                        var e: NSError?
                        _ = RliosWdttPlusAdminSettings(j, d, l, p, h, &e)
                        let text = e?.localizedDescription ?? "Сохранено"
                        await MainActor.run { message = text; working = false }
                    }
                }.disabled(working)
            } footer: { if let message { Text(message) } }
        }
        .mobileForm()
        .navigationTitle("Настройки сервера")
    }

    init(server: [String: String], info: [String: Any]) {
        self.server = server
        self.info = info
        _dns = State(initialValue: (info["dns"] as? String) ?? ((info["dns"] as? [String])?.joined(separator: ",") ?? ""))
        _limit = State(initialValue: (info["limit"] as? Int) ?? (info["max_clients"] as? Int) ?? 10)
        _ports = State(initialValue: info["default_ports"] as? String ?? "56000,56001,9000")
        let ip = info["public_ip"] as? String ?? ""
        _host = State(initialValue: ip == "auto" ? "" : ip)
    }
}

struct WdttPlusBackupsView: View {
    let server: [String: String]
    @StateObject private var page: ServerPage<[String: Any]>
    @State private var plan: Plan

    private struct Plan: Equatable {
        var enabled = true
        var interval = 24
        var retention = 7

        init(_ status: [String: Any]?) {
            if let v = status?["enabled"] as? Bool { enabled = v }
            if let v = status?["interval_hours"] as? Int { interval = v }
            if let v = status?["retention"] as? Int { retention = v }
        }
    }

    init(server: [String: String]) {
        self.server = server
        _page = StateObject(wrappedValue: ServerPage("backups", server))
        _plan = State(initialValue: Plan(ServerAnswers.last(ServerAnswers.key("backups", server))))
    }

    var body: some View {
        List {
            Section("Автоматически") {
                Toggle("Включены", isOn: $plan.enabled)
                Stepper("Каждые \(plan.interval) ч", value: $plan.interval, in: 6...168, step: 6)
                Stepper("Хранить: \(plan.retention)", value: $plan.retention, in: 2...90)
                Button("Применить") { run("configure") }
            }
            Section {
                ForEach(backups.indices, id: \.self) { i in
                    let b = backups[i]
                    let id = b["id"] as? String ?? ""
                    VStack(alignment: .leading) {
                        Text(id).font(.caption.monospaced())
                        Text(Self.details(b)).font(.caption2).foregroundStyle(.secondary)
                    }
                    .contextMenu {
                        Button("Проверить") { run("verify", id: id) }
                        Button("Удалить", role: .destructive) { run("delete", id: id) }
                    }
                }
                Button("Создать копию сейчас") { run("create") }
            } header: {
                Text("Копии")
            } footer: {
                if let message = page.message { Text(message) }
            }
        }
        .disabled(page.busy)
        .serverPage(ready: page.ready, loading: page.loading)
        .mobileForm()
        .navigationTitle("Резервные копии")
        .task {
            let (json, before) = (DeployStore.json(server), plan)
            // What the person has set meanwhile stays.
            if await page.refresh({ try Self.ask(json, "status", "", before) }), plan == before { plan = Plan(page.answer) }
        }
    }

    static func details(_ b: [String: Any]) -> String {
        var parts: [String] = []
        if let reason = b["reason"] as? String { parts.append(reason) }
        if let created = b["created_at"] { parts.append("\(created)") }
        if b["verified"] as? Bool == true { parts.append("проверена") }
        return parts.joined(separator: " · ")
    }

    private var backups: [[String: Any]] { page.answer?["backups"] as? [[String: Any]] ?? [] }

    nonisolated private static func ask(_ json: String, _ op: String, _ id: String, _ plan: Plan) throws -> [String: Any] {
        var error: NSError?
        let raw = RliosWdttPlusAdminBackups(json, op, id, plan.enabled, plan.interval, plan.retention, &error)
        if let error { throw error }
        return (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any] ?? [:]
    }

    private func run(_ op: String, id: String = "") {
        let (json, plan) = (DeployStore.json(server), plan)
        Task {
            let done = await page.act(note: op == "verify" ? String(localized: "Копия проверена") : nil) {
                let answer = try Self.ask(json, op, id, plan)
                return try op == "verify" ? Self.ask(json, "status", "", plan) : answer
            }
            if done { self.plan = Plan(page.answer) }
        }
    }
}
