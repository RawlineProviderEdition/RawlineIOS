import Foundation

/// The TURN account chosen per server, kept by the server's id. Earlier versions kept it by the server's link, so two
/// copies of one server had one choice between them.
enum ChoiceKeys {
    struct Server {
        var id: String
        var link: String?
    }

    /// The choices by id alone: each copy takes the one its link had, and what belongs to no server goes.
    static func byServer(_ all: [String: Int], servers: [Server]) -> [String: Int] {
        // No server at all may also be a list that has not been read.
        guard !servers.isEmpty else { return all }
        var out: [String: Int] = [:]
        for server in servers { out[server.id] = all[server.id] ?? server.link.flatMap { all[$0] } }
        return out
    }

    /// The choices after the list was replaced (a restored backup brings its servers under new ids): each server takes
    /// the choice of the one with its link that is not taken yet, copies in their order.
    static func replaced(_ all: [String: Int], old: [Server], new: [Server]) -> [String: Int] {
        var out: [String: Int] = [:]
        let kept = Set(new.map(\.id))
        var left: [String: [String]] = [:]
        for server in old where !kept.contains(server.id) {
            if let link = server.link { left[link, default: []].append(server.id) }
        }
        let known = Set(old.map(\.id))
        for server in new {
            if known.contains(server.id) {
                out[server.id] = all[server.id]
            } else if let link = server.link, var ids = left[link], !ids.isEmpty {
                out[server.id] = all[ids.removeFirst()]
                left[link] = ids
            }
        }
        return out
    }
}
