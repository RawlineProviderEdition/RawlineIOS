import Foundation

/// The names of rules made in a route profile (RawlineMobile's RouteRuleCopy): none is taken twice.
enum RuleCopyName {
    /// rule_N after the highest N in use.
    static func next(_ names: [String]) -> String {
        var n = names.compactMap { $0.hasPrefix("rule_") ? Int($0.dropFirst(5)) : nil }.filter { $0 > 0 && $0 < 1_000_000 }.max() ?? 0
        repeat { n += 1 } while names.contains("rule_\(n)")
        return "rule_\(n)"
    }

    /// "Firefox" gives "Firefox 2", then "Firefox 3", also when "Firefox 2" is copied; rule_N and a rule without a name
    /// give the next rule_N. A larger number at the end ("Порт 443") is part of the name.
    static func copy(of name: String, among names: [String]) -> String {
        let name = name.trimmingCharacters(in: .whitespaces)
        if name.isEmpty || name.hasPrefix("rule_") && Int(name.dropFirst(5)) != nil { return next(names) }
        var base = name, n = 2
        if let space = name.lastIndex(of: " "), let last = Int(name[name.index(after: space)...]), (2..<100).contains(last) {
            (base, n) = (String(name[..<space]), last + 1)
        }
        while names.contains("\(base) \(n)") { n += 1 }
        return "\(base) \(n)"
    }
}
