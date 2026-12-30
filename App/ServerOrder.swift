import Foundation

/// The servers of one group as the home screen lists them.
enum ServerOrder {
    /// `group` "" is the user's own servers; `latency` is given for a subscription sorted by ping: tested servers fastest
    /// first, unreachable and untested after, each in the order they came. The pinned ones stand above the rest.
    static func shown(_ all: [StoredProfile], group: String, pins: Set<UUID>, latency: [UUID: Int]?) -> [StoredProfile] {
        var list = all.filter { ($0.group ?? "") == group }
        if let latency {
            let keyed = list.enumerated().map { item -> (ping: Int, offset: Int) in
                guard let ms = latency[item.element.id] else { return (Int.max, item.offset) }
                return (ms > 0 ? ms : Int.max - 1, item.offset)
            }
            let from = list
            list = keyed.sorted { $0.ping != $1.ping ? $0.ping < $1.ping : $0.offset < $1.offset }.map { from[$0.offset] }
        }
        return pins.isEmpty ? list : list.filter { pins.contains($0.id) } + list.filter { !pins.contains($0.id) }
    }
}
