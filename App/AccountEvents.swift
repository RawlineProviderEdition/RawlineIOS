import SwiftUI
import UIKit

/// What happens to the TURN accounts, for every screen that lists them: a sign-in in a server's settings, a removal
/// there or in the account lab. A message is a UIKit alert on the topmost screen, so it shows whatever sheet is open.
@MainActor
final class AccountEvents: ObservableObject {
    static let shared = AccountEvents()
    /// Bumped after each change, for screens that list the accounts.
    @Published private(set) var revision = 0

    /// One message at a time: each waits for the one before it to be closed.
    private var last: Task<Void, Never>?

    /// After a sign-in added or renewed an account.
    func changed() { revision += 1 }

    /// After an account was removed, or was not.
    func removed(_ done: Bool) {
        revision += 1
        if !done { tell(String(localized: "Не удалось удалить аккаунт: хранилище ключей iOS не ответило. Попробуйте ещё раз.")) }
    }

    private func tell(_ message: String) {
        let previous = last
        last = Task { @MainActor in
            _ = await previous?.value
            await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
                let alert = UIAlertController(title: String(localized: "Аккаунты"), message: message, preferredStyle: .alert)
                alert.addAction(UIAlertAction(title: "OK", style: .cancel) { _ in done.resume() })
                Task { @MainActor in
                    if !(await self.present(alert)) { done.resume() }
                }
            }
        }
    }

    /// On the topmost screen, once the app has one that is not coming or going.
    private func present(_ alert: UIViewController) async -> Bool {
        for _ in 0..<300 {
            if let top = Self.topController(), !top.isBeingDismissed, !top.isBeingPresented {
                top.present(alert, animated: true)
                return true
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        return false
    }

    private static func topController() -> UIViewController? {
        let window = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .filter { $0.activationState == .foregroundActive }
            .flatMap(\.windows).first(where: \.isKeyWindow)
        var top = window?.rootViewController
        while let next = top?.presentedViewController, !next.isBeingDismissed { top = next }
        return top
    }
}
