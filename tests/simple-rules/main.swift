import Foundation

// The rules the connections screen adds (App/SimpleRules.swift), as RawlineMobile's SimpleRulesTest checks its own.
func check(_ ok: Bool, _ what: String) {
    if !ok { print("FAILED: " + what); exit(1) }
}

typealias Way = SimpleRules.Way
let site = "suffix:example.com"
let server = Way(action: "proxy", server: UUID())

check(SimpleRules.lines("Tile.Example.org") == ["suffix:tile.example.org", "suffix:example.org", "keyword:example", "suffix:org"], "levels of a name")
check(SimpleRules.lines("abc.com") == ["suffix:abc.com", "suffix:com"], "a short name has no keyword")
check(SimpleRules.lines("localhost") == ["suffix:localhost"], "a name of one level")
check(SimpleRules.lines("192.0.2.1") == ["ip:192.0.2.1"], "IPv4")
check(SimpleRules.lines("2001:db8::1") == ["ip:2001:db8::1"], "IPv6")
check(SimpleRules.lines("?").isEmpty, "an unknown address")
check(SimpleRules.label("ip:2001:db8::1") == "2001:db8::1", "an IPv6 label")

for line in [site, "keyword:sample", "ip:192.0.2.1", "ip:2001:db8::1"] {
    var profile = RouteProfileModel(name: "p")
    SimpleRules.add(&profile, line, .direct, name: "Direct")
    SimpleRules.add(&profile, line, server, name: "Server")
    check(SimpleRules.holders(profile, line) == [server], line + " moves to a server")
    check(profile.rules.count == 1, line + " leaves no empty rule")
    SimpleRules.add(&profile, line, .block, name: "Block")
    check(SimpleRules.holders(profile, line) == [.block], line + " moves to block")
    SimpleRules.remove(&profile, line, .block)
    check(profile.rules.isEmpty, line + " is gone")
}

// Targets of one way share a rule; the selected server and a rule's own server are two ways.
var shared = RouteProfileModel(name: "p")
SimpleRules.add(&shared, site, .proxy, name: "A")
SimpleRules.add(&shared, "keyword:sample", .proxy, name: "A")
SimpleRules.add(&shared, "suffix:example.net", server, name: "A")
check(shared.rules.count == 2 && shared.rules[0].domainKeyword == ["sample"] && shared.rules[1].name == "A 2", "rules are shared by the way")

// A rule with another condition, inverted or turned off is the user's own.
var ports = RouteRuleModel(name: "Own"); ports.domainSuffix = ["example.com"]; ports.port = ["443"]
var inverted = RouteRuleModel(name: "Not"); inverted.domainSuffix = ["example.com"]; inverted.invert = true
var off = RouteRuleModel(name: "Off"); off.domainSuffix = ["example.com"]; off.disabled = true
var own = RouteProfileModel(name: "p"); own.rules = [ports, inverted, off]
check(SimpleRules.holders(own, site).isEmpty, "own rules are not read")
SimpleRules.add(&own, site, .direct, name: "Direct")
check(own.rules.count == 4 && Array(own.rules.prefix(3)) == [ports, inverted, off], "own rules are left alone")

// An address written as a network of itself is the same one.
var network = RouteRuleModel(name: "Net"); network.ipCIDR = ["192.0.2.1/32"]
var nets = RouteProfileModel(name: "p"); nets.rules = [network]
check(SimpleRules.has(nets, "ip:192.0.2.1", .direct), "/32 is the address")

// A broader rule before it is named; one after it is not.
var broad = RouteProfileModel(name: "p")
SimpleRules.add(&broad, site, .block, name: "Block")
let found = SimpleRules.covering(broad, "suffix:api.example.com", .direct)
check(found?.line == site && found?.way == .block, "the broader rule")
check(SimpleRules.covering(broad, "suffix:myexample.com", .direct) == nil, "another name")
check(SimpleRules.covering(broad, site, .direct) == nil, "the same name moves instead")
SimpleRules.add(&broad, "suffix:api.example.com", .direct, name: "Direct")
broad.rules.reverse()
check(SimpleRules.covering(broad, "suffix:api.example.com", .direct) == nil, "a broader rule after it")
print("ok")
