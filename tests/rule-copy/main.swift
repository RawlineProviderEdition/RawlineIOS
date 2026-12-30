import Foundation

func check(_ name: String, _ names: [String], _ want: String) {
    let got = RuleCopyName.copy(of: name, among: names)
    guard got == want else {
        print("a copy of \"\(name)\" among \(names) is \"\(got)\", not \"\(want)\"")
        exit(1)
    }
}

check("Firefox", ["Firefox"], "Firefox 2")
check("Firefox", ["Firefox", "Firefox 2"], "Firefox 3")
check("Firefox 2", ["Firefox", "Firefox 2"], "Firefox 3")
check("Firefox", ["Firefox", "Firefox 3"], "Firefox 2")
check("rule_1", ["rule_1", "rule_4"], "rule_5")
check("", ["", "Firefox"], "rule_1")
check("Порт 443", ["Порт 443"], "Порт 443 2")
check("rule_x", ["rule_x"], "rule_x 2")
check("rule_9223372036854775807", ["rule_9223372036854775807"], "rule_1")
print("rule copies are named right")
