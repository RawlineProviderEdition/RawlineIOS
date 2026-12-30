import SwiftUI

/// What the VPS screens were last told, kept while the app runs and nowhere else (it holds links and passwords):
/// a screen opened again shows it at once and asks for what is new behind it.
@MainActor
enum ServerAnswers {
    private static var kept: [String: Any] = [:]

    /// A server whose address or login was changed is another one.
    static func key(_ screen: String, _ server: [String: String]) -> String {
        ([screen] + ["id", "kind", "host", "user", "sshPort", "adminPort"].map { server[$0] ?? "" }).joined(separator: "\n")
    }

    static func last<Answer>(_ key: String) -> Answer? { kept[key] as? Answer }
    static func keep(_ answer: Any, _ key: String) { kept[key] = answer }
}

private struct Carried<Value>: @unchecked Sendable { let value: Value }

/// A screen that shows what a VPS answers: the answer, what went wrong, and whether something is on its way.
@MainActor
final class ServerPage<Answer>: ObservableObject {
    @Published private(set) var answer: Answer?
    @Published private(set) var message: String?
    @Published private var refreshing = 0
    @Published private var acting = 0
    private var actions = 0
    private let key: String

    init(_ screen: String, _ server: [String: String]) {
        key = ServerAnswers.key(screen, server)
        answer = ServerAnswers.last(key)
    }

    /// There is something to show: an answer, or why there is none.
    var ready: Bool { answer != nil || message != nil }
    var loading: Bool { refreshing + acting > 0 }
    /// The person has asked for a change that is not done yet.
    var busy: Bool { acting > 0 }

    /// Asks for what is there now. False when the answer was not taken: it failed, or a change has come since.
    @discardableResult
    func refresh(_ request: @escaping @Sendable () async throws -> Answer) async -> Bool {
        guard acting == 0 else { return false }
        let before = actions
        refreshing += 1
        let result = await Self.run(request)
        refreshing -= 1
        return before == actions && take(result, note: nil)
    }

    /// Changes something; `request` ends with what is there after it.
    @discardableResult
    func act(note: String? = nil, _ request: @escaping @Sendable () async throws -> Answer) async -> Bool {
        actions += 1
        acting += 1
        let result = await Self.run(request)
        acting -= 1
        return take(result, note: note)
    }

    /// Off the main thread: an SSH call holds the thread it runs on. `@Sendable`, or a request written in a view
    /// would belong to the main actor and return there.
    private static func run(_ request: @escaping @Sendable () async throws -> Answer) async -> Result<Answer, Error> {
        await Task.detached { () -> Carried<Result<Answer, Error>> in
            do { return Carried(value: .success(try await request())) } catch { return Carried(value: .failure(error)) }
        }.value.value
    }

    /// After a failure the last answer stays on the screen.
    private func take(_ result: Result<Answer, Error>, note: String?) -> Bool {
        switch result {
        case .success(let new):
            answer = new
            message = note
            ServerAnswers.keep(new, key)
            return true
        case .failure(let error):
            message = error.localizedDescription
            return false
        }
    }
}

extension View {
    /// The page comes whole and softly with its first answer. After that the wait shows in the header, where it
    /// moves no rows.
    func serverPage(ready: Bool, loading: Bool) -> some View {
        animation(nil, value: ready)
            .opacity(ready ? 1 : 0)
            .animation(.easeOut(duration: 0.2), value: ready)
            .accessibilityHidden(!ready)
            .overlay { if !ready { MobileSpinner(size: 28) } }
            .toolbar {
                if ready, loading { ToolbarItem(placement: .primaryAction) { MobileSpinner(size: 18) } }
            }
    }
}
