import Foundation

// The order of a group's servers (App/ServerOrder.swift), and how long a subscription of 3000 takes.
func check(_ ok: Bool, _ what: String) {
    if !ok { print("FAILED: " + what); exit(1) }
}

func server(_ name: String, _ group: String?) -> StoredProfile {
    StoredProfile(name: name, type: "vless", supported: true, native: false, note: nil, group: group, link: nil, json: "{}")
}

let all = [server("own", nil), server("a", "g"), server("b", "g"), server("c", "g"), server("d", "g"), server("other", "h")]
func names(_ group: String, pins: Set<UUID> = [], latency: [UUID: Int]? = nil) -> [String] {
    ServerOrder.shown(all, group: group, pins: pins, latency: latency).map(\.name)
}
check(names("") == ["own"], "the user's own")
check(names("g") == ["a", "b", "c", "d"], "as they came")
check(names("g", pins: [all[3].id]) == ["c", "a", "b", "d"], "the pinned one first")
let pings = [all[2].id: 90, all[3].id: -1, all[4].id: 30]
check(names("g", latency: pings) == ["d", "b", "c", "a"], "fastest, then unreachable, then untested")
check(names("g", pins: [all[1].id], latency: pings) == ["a", "d", "b", "c"], "pinned over the ping")

let many = (0..<6000).map { server("s\($0)", $0 % 2 == 0 ? "big" : "rest") }
let measured = Dictionary(uniqueKeysWithValues: many.enumerated().map { ($0.element.id, $0.offset * 7919 % 1000) })
let pinned = Set(many.prefix(20).map(\.id))
func milliseconds(_ work: () -> Void) -> Double {
    let began = DispatchTime.now().uptimeNanoseconds
    for _ in 0..<20 { work() }
    return Double(DispatchTime.now().uptimeNanoseconds - began) / 20e6
}
var counted = 0
let plain = milliseconds { counted += ServerOrder.shown(many, group: "big", pins: pinned, latency: nil).count }
let sorted = milliseconds { counted += ServerOrder.shown(many, group: "big", pins: pinned, latency: measured).count }
check(counted == 40 * 3000, "all of them")
print(String(format: "3000 of 6000 servers: %.1f ms, by ping %.1f ms", plain, sorted))
