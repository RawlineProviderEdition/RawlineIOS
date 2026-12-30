import RawlineCore
import SwiftUI

/// How an MRTT 2.7 server is doing, asked every three seconds while the screen is seen, and its log on request.
struct MRTTMonitoringView: View {
    let server: [String: String]
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var phase
    @State private var monitor: RliosAdminMonitor?
    @State private var state: [String: Any]?
    @State private var error: String?
    /// A server before 2.7: there is nothing to ask it for.
    @State private var old = false
    /// The server refused the login or the token: nothing is asked again until "Обновить" or a new visit.
    @State private var refused = false
    @State private var log: [String]?
    @State private var logError: String?
    @State private var logBusy = false
    /// The server has answered since the screen opened; until then the figures are the last visit's.
    @State private var asked = false

    init(server: [String: String]) {
        self.server = server
        _state = State(initialValue: ServerAnswers.last(ServerAnswers.key("monitoring", server)))
    }

    var body: some View {
        List {
            if old {
                Section { Text("Мониторинг есть на сервере MRTT 2.7 и новее. Обновите сервер.") }
            } else {
                if let error {
                    Section {
                        Text(verbatim: error).font(.footnote).foregroundStyle(palette.bad).textSelection(.enabled)
                        if refused { Button("Обновить") { self.error = nil; refused = false } }
                    }
                }
                if let state { figures(state) }
                if state != nil { logSection }
            }
        }
        .serverPage(ready: state != nil || error != nil || old, loading: !asked)
        .mobileForm()
        .navigationTitle("Мониторинг и журнал")
        // Off the screen or in the background the task is cancelled, and the connection closed with it.
        .task(id: phase == .background || refused) { if phase != .background, !refused { await poll() } }
    }

    private func poll() async {
        guard !old, let monitor = RliosNewAdminMonitor(DeployStore.json(server)) else { return }
        self.monitor = monitor
        defer {
            if self.monitor === monitor { self.monitor = nil }
            Task.detached { monitor.close() }
        }
        // Leaving breaks off a connection that is still being made, too.
        await withTaskCancellationHandler { await follow(monitor) } onCancel: { Task.detached { monitor.close() } }
    }

    private func follow(_ monitor: RliosAdminMonitor) async {
        // A server that does not answer is asked less and less often.
        var pause = 3
        while !Task.isCancelled {
            let answer = await Self.ask { monitor.state() }
            if answer["closed"] == nil { asked = true }
            // Kept even when the screen has just gone to the background: coming back must not log in again.
            if answer["refused"] != nil { error = answer["error"] as? String; refused = true; return }
            if Task.isCancelled { return }
            if answer["old"] != nil { old = true; return }
            if let text = answer["error"] as? String {
                error = text
                pause = min(pause * 2, 60)
            } else {
                // The server counts the speeds between two requests: until the second the last ones stay.
                var new = answer
                if answer["rates"] as? Bool != true, let state, state["rates"] as? Bool == true {
                    for key in ["rates", "cpu_percent", "tunnel_down_bps", "tunnel_up_bps", "net_in_bps", "net_out_bps"] { new[key] = state[key] }
                }
                state = new
                ServerAnswers.keep(new, ServerAnswers.key("monitoring", server))
                error = nil
                pause = 3
            }
            try? await Task.sleep(nanoseconds: UInt64(pause) * 1_000_000_000)
        }
    }

    private static func ask(_ request: @escaping () -> String) async -> [String: Any] {
        await Task.detached {
            (try? JSONSerialization.jsonObject(with: Data(request().utf8))) as? [String: Any] ?? [:]
        }.value
    }

    @ViewBuilder private func figures(_ s: [String: Any]) -> some View {
        // The server counts these between two requests: the first answer has none.
        let counted = s["rates"] as? Bool ?? false
        let cpu = number(s, "cpu_percent")
        let busy = counted ? String(format: "%.0f%%", cpu) : "…"
        let cores = whole(s, "cpu_cores"), load = s["load"] as? String ?? ""
        let memory = whole(s, "mem_total"), memoryUsed = memory - whole(s, "mem_available")
        let disk = whole(s, "disk_total"), diskUsed = disk - whole(s, "disk_free")
        Section("Сервер") {
            usage("Процессор", String(localized: "\(busy) · ядер: \(cores) · нагрузка \(load)"), counted ? cpu / 100 : 0)
            usage("Память", String(localized: "\(Self.size(memoryUsed)) из \(Self.size(memory))"), share(memoryUsed, memory))
            usage("Диск", String(localized: "\(Self.size(diskUsed)) из \(Self.size(disk))"), share(diskUsed, disk))
            row("VPS работает", Self.uptime(whole(s, "host_uptime")))
            row("MRTT работает", Self.uptime(whole(s, "uptime")))
        }
        Section("Подключения") {
            row("Устройства в сети", String(whole(s, "devices")))
            row("Потоки", String(whole(s, "connections")))
            row("Действующие конфиги", String(localized: "\(whole(s, "active_configs")) из \(whole(s, "configs"))"))
            row("Память MRTT", Self.size(whole(s, "server_memory")))
        }
        Section("Трафик") {
            row("Клиентам", counted ? Self.rate(number(s, "tunnel_down_bps")) : "…")
            row("От клиентов", counted ? Self.rate(number(s, "tunnel_up_bps")) : "…")
            row("VPS принимает", counted ? Self.rate(number(s, "net_in_bps")) : "…")
            row("VPS отправляет", counted ? Self.rate(number(s, "net_out_bps")) : "…")
            row("Клиентам с запуска", Self.size(whole(s, "tunnel_down")))
            row("От клиентов с запуска", Self.size(whole(s, "tunnel_up")))
        }
    }

    private var logSection: some View {
        Section {
            Button(log == nil ? LocalizedStringKey("Показать журнал") : LocalizedStringKey("Обновить журнал")) { loadLog() }
                .disabled(logBusy || refused)
            if let logError { Text(verbatim: logError).font(.footnote).foregroundStyle(palette.bad) }
            if let log {
                if log.isEmpty {
                    Text("Журнал пуст").foregroundStyle(palette.muted)
                } else {
                    Button("Скопировать журнал") { UIPasteboard.general.string = log.joined(separator: "\n") }
                    ForEach(log.indices, id: \.self) { i in
                        Text(verbatim: log[i]).font(.caption2.monospaced()).textSelection(.enabled)
                            .listRowSeparator(.hidden)
                            .listRowInsets(EdgeInsets(top: 2, leading: 16, bottom: 2, trailing: 16))
                    }
                }
            }
        } header: {
            Text("Журнал сервера")
        } footer: {
            if log?.isEmpty == false { Text("Последние строки, новые сверху. В журнале бывают адреса клиентов.") }
        }
    }

    private func loadLog() {
        guard let monitor else { return }
        logBusy = true
        Task {
            let answer = await Self.ask { monitor.log() }
            if let lines = answer["lines"] as? [String] {
                log = lines.reversed()
                logError = nil
            } else if answer["old"] != nil {
                old = true
            } else if answer["closed"] == nil { // else the screen was left meanwhile
                logError = answer["error"] as? String
                if answer["refused"] != nil { error = logError; logError = nil; refused = true }
            }
            logBusy = false
        }
    }

    private func usage(_ title: LocalizedStringKey, _ value: String, _ share: Double) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            row(title, value)
            GeometryReader { box in
                Capsule().fill(palette.well)
                    .overlay(alignment: .leading) {
                        Capsule().fill(share >= 0.9 ? palette.bad : palette.accent)
                            .frame(width: box.size.width * min(max(share, 0), 1))
                    }
            }
            .frame(height: 6)
            .accessibilityHidden(true)
        }
        .padding(.vertical, 2)
    }

    private func row(_ title: LocalizedStringKey, _ value: String) -> some View {
        LabeledContent(title) { Text(verbatim: value).monospacedDigit().foregroundStyle(palette.muted) }
    }

    private func number(_ s: [String: Any], _ key: String) -> Double { (s[key] as? NSNumber)?.doubleValue ?? 0 }
    private func whole(_ s: [String: Any], _ key: String) -> Int64 { (s[key] as? NSNumber)?.int64Value ?? 0 }
    private func share(_ used: Int64, _ total: Int64) -> Double { total > 0 ? Double(used) / Double(total) : 0 }

    private static func size(_ bytes: Int64) -> String { ByteCountFormatter.string(fromByteCount: bytes, countStyle: .binary) }

    private static func rate(_ bytesPerSecond: Double) -> String {
        String(localized: "\(String(format: "%.1f", bytesPerSecond * 8 / 1_000_000)) Мбит/с")
    }

    private static func uptime(_ seconds: Int64) -> String {
        let minutes = seconds / 60, hours = minutes / 60, days = hours / 24
        if days > 0 { return String(localized: "\(days) д \(hours % 24) ч") }
        if hours > 0 { return String(localized: "\(hours) ч \(minutes % 60) мин") }
        return String(localized: "\(minutes) мин")
    }
}
