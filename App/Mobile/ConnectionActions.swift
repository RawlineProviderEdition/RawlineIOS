import SwiftUI
import UIKit

/// What was held on the connections screen: one connection, or a site with all of its own.
struct HeldConnections: Identifiable {
    let id = UUID()
    let host: String
    /// The rule that took the one connection; empty for a site.
    let rule: String
    /// The connections still open.
    let open: [String]
    let whole: Bool
}

/// A row that is tapped and held on its own, lit while a finger is on it.
struct HoldRow<Content: View>: View {
    @Environment(\.palette) private var palette
    @State private var pressed = false
    let tap: () -> Void
    let hold: () -> Void
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(palette.accent.opacity(pressed ? 0.16 : 0))
            .contentShape(Rectangle())
            // The tap first: a long press alone would keep the list from scrolling.
            .onTapGesture(perform: tap)
            .onLongPressGesture(minimumDuration: 0.4) {
                UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                hold()
            } onPressingChanged: { pressed = $0 }
            .animation(.easeOut(duration: 0.12), value: pressed)
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isButton)
            .accessibilityAction(named: Text("Действия"), hold)
    }
}

/// The menu of a held connection or site, the desktop's connection menu: its rules, the address, closing, all groups.
/// iOS tells a VPN no app names, so there is nothing here about the app.
@MainActor
struct ConnectionMenu: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var routes = RouteProfileStore.shared
    let held: HeldConnections
    let close: ([String]) -> Void
    let expandAll: (Bool) -> Void

    /// What the rules window is open for; `way` nil: a server chosen there.
    private struct Pick: Equatable { let way: SimpleRules.Way? }
    @State private var pick: Pick?

    /// Why the routing in effect cannot be changed here.
    private var blocker: LocalizedStringKey? {
        if let group = store.selected?.group, let sub = store.db.subscriptions.first(where: { $0.id.uuidString == group }),
           sub.isManaged || (sub.route != nil && sub.useRoute != false) {
            return "Сейчас действует маршрутизация подписки, правила клиента не применяются."
        }
        if let current = routes.current, current.remoteURL != nil, current.autoUpdate != false {
            return "Этот профиль маршрутизации обновляется по ссылке."
        }
        return nil
    }

    private var warpOn: Bool {
        store.settings.warpAll && GlobalWarp.profile(store.settings.warpProfile, in: store.db.profiles) != nil
    }

    var body: some View {
        if let pick {
            ConnectionRules(host: held.host, fixed: pick.way) { self.pick = nil }
        } else {
            FittedSheet { menu }
        }
    }

    private var menu: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(held.host).font(.geologica(20, .bold)).lineLimit(2).padding(.horizontal, 6).padding(.top, 28)
            if !held.rule.isEmpty { note(Text("Сработало правило: \(held.rule)")).lineLimit(3) }
            if !SimpleRules.lines(held.host).isEmpty {
                note(Text("Изменить правила в «\(routes.currentName)»")).padding(.top, 6)
                if let blocker { note(Text(blocker)) }
                Group {
                    ForEach(SimpleRules.Way.fixed.filter { $0 != .warpBypass || warpOn }, id: \.self) { way in
                        Button { pick = Pick(way: way) } label: { Text(ConnectionRules.title(way)) }
                    }
                    Button("Другой сервер") { pick = Pick(way: nil) }
                }
                .disabled(blocker != nil)
                Button("Копировать адрес") {
                    UIPasteboard.general.string = held.host
                    store.message = String(localized: "Скопировано: \(held.host)")
                    dismiss()
                }
                .padding(.top, 10)
            }
            if !held.open.isEmpty {
                Button(role: .destructive) { dismiss(); close(held.open) } label: {
                    held.whole ? Text("Закрыть все соединения (\(held.open.count))") : Text("Закрыть соединение")
                }
            }
            Button("Развернуть всё") { dismiss(); expandAll(true) }.padding(.top, 10)
            Button("Свернуть всё") { dismiss(); expandAll(false) }
        }
        .buttonStyle(SheetRowStyle())
        .foregroundStyle(palette.text)
        .padding(.horizontal, 14).padding(.bottom, 16)
    }

    private func note(_ text: Text) -> some View {
        text.font(.geologica(13)).foregroundStyle(palette.muted).padding(.horizontal, 6)
    }
}

/// One box per target, ticked where it already sits; only the boxes that were changed are applied.
@MainActor
struct ConnectionRules: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss
    @ObservedObject private var routes = RouteProfileStore.shared
    let host: String
    /// Nil: a server picked here.
    let fixed: SimpleRules.Way?
    let back: () -> Void
    @State private var server: UUID?
    /// The boxes the user turned from what they were.
    @State private var turned: Set<String> = []
    @State private var choosing = false

    private var profile: RouteProfileModel { routes.current ?? RouteProfileModel() }
    private var way: SimpleRules.Way? { fixed ?? server.map { SimpleRules.Way(action: "proxy", server: $0) } }

    static func title(_ way: SimpleRules.Way) -> String {
        switch way.action {
        case "direct": return String(localized: "Напрямую")
        case "block": return String(localized: "Блокировать")
        case "warp_bypass": return String(localized: "В обход WARP")
        default: return way.server == nil ? String(localized: "Прокси") : RouteServers.title(way.server)
        }
    }

    var body: some View {
        let lines = SimpleRules.lines(host), profile = profile, way = way
        FittedSheet {
            VStack(alignment: .leading, spacing: 6) {
                Group {
                    (fixed.map { Text("Правила «\(Self.title($0))»") } ?? Text("Правила сервера")).font(.geologica(20, .bold)).padding(.top, 28)
                    (fixed != nil ? Text("Отмеченное попадает в эти правила; снятая галка удаляет правило.")
                                  : Text("Отмеченное идёт через выбранный сервер; снятая галка удаляет правило."))
                        .font(.geologica(13)).foregroundStyle(palette.muted)
                    (routes.current == nil ? Text("Правила сохранятся в новом маршрутном профиле «\(Self.newProfile)», и он станет текущим.")
                                           : Text("Профиль маршрутизации «\(profile.name)»."))
                        .font(.geologica(13)).foregroundStyle(palette.muted)
                }
                .padding(.horizontal, 6)
                if fixed == nil {
                    Button { choosing = true } label: {
                        HStack {
                            server == nil ? Text("Выберите сервер") : Text(RouteServers.title(server))
                            Spacer(minLength: 8)
                            Image(systemName: "chevron.right").font(.system(size: 13, weight: .medium)).foregroundStyle(palette.muted)
                        }
                    }
                    .padding(.top, 8)
                }
                ForEach(Array(lines.enumerated()), id: \.element) { index, line in
                    // The last level alone reroutes a whole zone, so it sits apart.
                    box(line, profile, way).padding(.top, index > 0 && index == lines.count - 1 ? 14 : 0)
                }
                .disabled(way == nil)
                HStack(spacing: 8) {
                    Button { back() } label: { Text("Назад").frame(maxWidth: .infinity) }
                    Button { save(lines) } label: { Text("Сохранить").frame(maxWidth: .infinity) }.disabled(way == nil || turned.isEmpty)
                }
                .padding(.top, 14)
            }
            .buttonStyle(SheetRowStyle())
            .foregroundStyle(palette.text)
            .padding(.horizontal, 14).padding(.bottom, 16)
        }
        .onAppear {
            // The server that has one of the targets already.
            guard fixed == nil, server == nil else { return }
            server = lines.lazy.flatMap { SimpleRules.holders(profile, $0) }.compactMap(\.server).first { id in
                store.db.profiles.contains { $0.id == id && RouteServers.fits($0) }
            }
        }
        .sheet(isPresented: $choosing) {
            NavigationStack { RouteServerPicker(chosen: server) { server = $0; turned = [] } }.mobileThemed()
        }
    }

    private func box(_ line: String, _ profile: RouteProfileModel, _ way: SimpleRules.Way?) -> some View {
        let on = (way.map { SimpleRules.has(profile, line, $0) } ?? false) != turned.contains(line)
        return Button {
            if turned.contains(line) { turned.remove(line) } else { turned.insert(line) }
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(SimpleRules.label(line)).lineLimit(2)
                    if let note = Self.note(line, profile, way) {
                        Text(note).font(.geologica(12)).foregroundStyle(palette.muted)
                    }
                }
                .multilineTextAlignment(.leading)
                Spacer(minLength: 8)
                ChoiceMark(on, many: true)
            }
            .padding(.vertical, 8)
        }
    }

    /// Where the target sits now and what is matched before it.
    private static func note(_ line: String, _ profile: RouteProfileModel, _ way: SimpleRules.Way?) -> String? {
        var parts: [String] = []
        let held = SimpleRules.holders(profile, line, except: way)
        if !held.isEmpty { parts.append(String(localized: "сейчас в «\(held.map(title).joined(separator: ", "))»")) }
        if let way, let broad = SimpleRules.covering(profile, line, way) {
            parts.append(String(localized: "раньше сработает \(SimpleRules.label(broad.line)) в «\(title(broad.way))»"))
        }
        return parts.isEmpty ? nil : parts.joined(separator: "; ")
    }

    private static var newProfile: String {
        SimpleRules.unique(String(localized: "Мои правила"), among: RouteProfileStore.shared.profiles.map(\.name))
    }

    private static func ruleName(_ way: SimpleRules.Way) -> String {
        switch way.action {
        case "direct": return String(localized: "Адреса напрямую")
        case "block": return String(localized: "Заблокированные адреса")
        case "warp_bypass": return String(localized: "Адреса в обход WARP")
        default: return way.server == nil ? String(localized: "Адреса через прокси") : title(way)
        }
    }

    private func save(_ lines: [String]) {
        guard let way else { return }
        var changed = routes.current ?? RouteProfileModel(name: Self.newProfile)
        // Read before the first change: one added line may move another's rule.
        let changes = lines.filter(turned.contains).map { ($0, !SimpleRules.has(changed, $0, way)) }
        for (line, on) in changes {
            if on { SimpleRules.add(&changed, line, way, name: Self.ruleName(way)) } else { SimpleRules.remove(&changed, line, way) }
        }
        routes.upsert(changed)
        if routes.currentID != changed.id { routes.currentID = changed.id }
        store.message = String(localized: "Правила сохранены в «\(changed.name)»")
        store.routeProfileChanged()
        dismiss()
    }
}

/// A server for a rule, from all groups.
private struct RouteServerPicker: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    let chosen: UUID?
    let pick: (UUID) -> Void
    @State private var search = ""

    var body: some View {
        Form {
            group(nil, String(localized: "Список серверов"))
            ForEach(store.db.subscriptions) { group($0.id.uuidString, $0.name) }
        }
        .mobileForm()
        .searchable(text: $search, prompt: "Сервер")
        .navigationTitle("Выберите сервер")
        .navigationBarTitleDisplayMode(.inline)
    }

    @ViewBuilder private func group(_ id: String?, _ name: String) -> some View {
        let list = store.db.profiles.filter {
            $0.group == id && RouteServers.fits($0) && (search.isEmpty || $0.name.localizedCaseInsensitiveContains(search))
        }
        if !list.isEmpty {
            Section {
                ForEach(list) { profile in
                    Button { pick(profile.id); dismiss() } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(profile.name)
                                Text(ProtocolLabel.of(profile)).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            ChoiceMark(profile.id == chosen)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            } header: { Text(name) }.mobileRow()
        }
    }
}
