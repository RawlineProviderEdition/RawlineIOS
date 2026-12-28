import Foundation
import Security
import SwiftUI

/// A VK account in one of the account lab's nine slots: the calls token and the device id, in the
/// Keychain. An account comes from the sign-in in a server's settings (TurnAccountSection), whose web session renews
/// the token before each launch; one that an older version imported has a token alone, which serves while it lasts.
/// MRTT, qWDTT, CSQTT, WDTT Plus and FreeTurn profiles that run on an account get its token when the app connects.
@MainActor
final class VKAccountStore: ObservableObject {
    static let slots = 9
    static let shared = VKAccountStore(slot: 1)
    private static var stores: [Int: VKAccountStore] = [1: shared]

    static func slot(_ n: Int) -> VKAccountStore {
        if let store = stores[n] { return store }
        let store = VKAccountStore(slot: n)
        stores[n] = store
        return store
    }

    static var available: [Int] { Array(1...slots) }

    static var linked: [VKAccountStore] { available.map(slot).filter { $0.session != nil } }

    let slot: Int
    private let account: String

    init(slot: Int) {
        self.slot = slot
        account = slot == 1 ? "vk-account" : "vk-account-\(slot)"
        session = Self.read(account)
    }

    var title: String {
        guard let session else { return "Слот \(slot)" }
        if let name = session.name, !name.isEmpty { return "\(TurnService.first.title): \(name)" }
        return session.user.isEmpty ? "VK, слот \(slot)" : "VK ID \(session.user)"
    }

    struct Session: Codable {
        var token: String
        var expires: Date
        var user: String
        var deviceID: String
        /// The web session of an account signed in here; one imported by an older version has only its token.
        var cookies: [VKWebSession.Cookie]?
        var agent: String?
        var name: String?
        /// A token the service gave without an end date: it serves when the web session is over.
        var lasting: String?
    }

    var expired: Bool { session.map { $0.cookies == nil && $0.expires <= Date() } ?? false }

    var status: String {
        guard let session else { return "" }
        if session.cookies != nil { return String(localized: "Вход выполнен") }
        return expired ? String(localized: "Токен истёк") : String(localized: "Токен до \(session.expires.formatted(date: .abbreviated, time: .shortened))")
    }

    /// Saves a confirmed sign-in: over the same person's account, else over the one that signs in again (when it was
    /// imported without a name), else in a free slot. Returns its slot.
    static func save(_ account: VKWebSession.Account, replacing wanted: Int?) throws -> Int {
        for n in available { try slot(n).reload() }
        let same = available.first { slot($0).session?.user == account.user }
        let nameless = wanted.flatMap { slot($0).session?.user.isEmpty == true ? $0 : nil }
        let free = available.filter { slot($0).session == nil }
        // The slot whose removed account the server still asks for, else one no server asks for: a new account must
        // not take over the servers of a removed one.
        let asked = VKAccountChoice.slots
        guard let target = same ?? nameless ?? free.first(where: { $0 == wanted }) ?? free.first(where: { !asked.contains($0) }) ?? free.first else {
            throw VKError(String(localized: "Нет свободного места: удалите один из девяти аккаунтов"))
        }
        try slot(target).keep(account)
        return target
    }

    private func keep(_ account: VKWebSession.Account) throws {
        // One device per account, so the service sees the same one after every sign-in.
        let next = Session(token: account.token, expires: Date().addingTimeInterval(VKWebSession.tokenLifetime), user: account.user,
                           deviceID: session?.deviceID ?? UUID().uuidString.lowercased(), cookies: account.cookies, agent: account.agent,
                           name: account.name, lasting: account.lasting ?? (session?.user == account.user ? session?.lasting : nil))
        let status = Self.write(next, self.account)
        guard status == errSecSuccess else { throw VKError(KeychainItem.failure(status)) }
        session = next
    }

    @Published private(set) var session: Session?

    /// Reads the slot again when it looks empty: iOS keeps the Keychain closed until the first unlock after a
    /// restart, and the app may have been started before it. Throws when the slot still cannot be read.
    func reload() throws {
        guard session == nil else { return }
        let status = KeychainItem.read(account).1
        guard status != errSecItemNotFound else { return }
        guard status == errSecSuccess else { throw VKError(String(localized: "Не удалось прочитать аккаунты: хранилище ключей iOS не ответило. Разблокируйте устройство и попробуйте ещё раз.")) }
        if let saved = Self.read(account) { session = saved }
    }

    /// Removes the account; false (and the account stays shown) when the Keychain refused, so it does not
    /// come back after a restart unannounced.
    @discardableResult
    func unlink() -> Bool {
        guard Self.write(nil, account) == errSecSuccess else { return false }
        session = nil
        return true
    }

    /// The token already handed out for a launch.
    private var given: String?

    /// The token for a launch: a signed-in account's is renewed from its session, an imported one's serves while it lasts.
    func freshAccount() async throws -> [String: String] {
        try reload()
        guard let current = session else { throw VKError(Self.missing) }
        if let cookies = current.cookies {
            if current.expires > Date().addingTimeInterval(60) {
                // Asked for again: the first launch may have failed because the service took the token back early.
                let first = given != current.token
                given = current.token
                var refused = false
                if !first { refused = await VKWebSession.accepted(current.token) == false }
                if !refused { return ["token": current.token, "device_id": current.deviceID] }
            }
            let renewed = await VKWebSession.renew(cookies, agent: current.agent ?? "")
            var token = renewed.token, lasting = renewed.lasting ?? current.lasting
            if token == nil, let spare = lasting {
                let accepted = await VKWebSession.accepted(spare)
                if accepted == true { token = spare }
                // Revoked: only a new sign-in helps.
                if accepted == false { lasting = nil }
            }
            // Removed, or signed in again, while the service was answering.
            guard var now = session, now.user == current.user else { throw VKError(Self.missing) }
            if now.cookies == cookies {
                // Kept without a token too: what the service changed in the session replaces the old values for good.
                (now.cookies, now.lasting) = (renewed.cookies, lasting)
                if let token { (now.token, now.expires) = (token, Date().addingTimeInterval(VKWebSession.tokenLifetime)) }
                let status = Self.write(now, account)
                guard status == errSecSuccess else { throw VKError(KeychainItem.failure(status)) }
                session = now
            } else if now.expires > Date(), now.token != current.token {
                token = now.token
            }
            guard let token else {
                throw VKError(String(localized: "VK не подтвердил вход. Проверьте интернет или войдите заново: Изменить сервер → стрелка у «Источника TURN» → Войти заново."))
            }
            return ["token": token, "device_id": now.deviceID]
        }
        guard current.expires > Date() else {
            throw VKError("Токен VK истёк: войдите в аккаунт заново (Изменить сервер → стрелка у «Источника TURN»)")
        }
        return ["token": current.token, "device_id": current.deviceID]
    }

    static let missing = "Нет аккаунта VK: добавьте его в настройках сервера (Изменить → стрелка у «Источника TURN»)"

    private static func read(_ account: String) -> Session? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrAccount as String: account,
                                    kSecReturnData as String: true]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(Session.self, from: data)
    }

    @discardableResult
    private static func write(_ session: Session?, _ account: String) -> OSStatus {
        guard let session else { return KeychainItem.store(nil, account: account) }
        // A value that does not encode is a failed save, never a removal.
        guard let data = try? JSONEncoder().encode(session) else { return errSecParam }
        return KeychainItem.store(data, account: account)
    }
}

struct VKError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

/// The account a profile runs on: a slot chosen in the profile's menu, else the first one (AccountLab).
enum VKAccountChoice {
    private static let key = "vk-account-choice"

    static func slot(for profile: StoredProfile) -> Int? {
        let all = UserDefaults.standard.dictionary(forKey: key)
        // The link is the key of earlier versions, until the store has moved it (TurnChoice.settle).
        return (all?[profile.id.uuidString] ?? profile.link.flatMap { all?[$0] }) as? Int
    }

    static func set(_ slot: Int?, for profile: StoredProfile) {
        var all = UserDefaults.standard.dictionary(forKey: key) ?? [:]
        all[profile.id.uuidString] = slot
        UserDefaults.standard.set(all, forKey: key)
    }

    /// The slots some server has chosen.
    static var slots: Set<Int> { Set((UserDefaults.standard.dictionary(forKey: key) ?? [:]).values.compactMap { $0 as? Int }) }

    /// The slot of a removed account for the servers that ran on it (TurnAccounts.remove).
    static func keep(_ slot: Int, for profiles: [StoredProfile]) {
        var all = UserDefaults.standard.dictionary(forKey: key) ?? [:]
        for profile in profiles { all[profile.id.uuidString] = slot }
        UserDefaults.standard.set(all, forKey: key)
    }

    /// VK Teams guest calls instead of an account or hashes (slot 0).
    static func teams(for profile: StoredProfile) -> Bool { slot(for: profile) == 0 }

    static let teamsTypes: Set<String> = ["mrtt", "qwdtt", "wdttplus", "freeturn", "csqtt"]

    static func change(_ change: ([String: Int]) -> [String: Int]) {
        let all = (UserDefaults.standard.dictionary(forKey: key) ?? [:]).compactMapValues { $0 as? Int }
        let next = change(all)
        if next != all { UserDefaults.standard.set(next, forKey: key) }
    }

    @MainActor
    static func account(for profile: StoredProfile) async throws -> [String: String] {
        if let n = slot(for: profile), n > 0 {
            let store = VKAccountStore.slot(n)
            try store.reload()
            guard store.session != nil else { throw VKError(String(localized: "Аккаунт VK этого сервера отвязан: войдите снова в настройках сервера (Изменить → стрелка у «Источника TURN») или выберите там VK Teams")) }
            return try await store.freshAccount()
        }
        guard let first = VKAccountStore.linked.first else { throw VKError(VKAccountStore.missing) }
        return try await first.freshAccount()
    }
}
