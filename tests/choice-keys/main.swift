import Foundation

func check(_ what: String, _ got: [String: Int], _ want: [String: Int]) {
    guard got == want else {
        print("\(what): \(got), not \(want)")
        exit(1)
    }
}

typealias Server = ChoiceKeys.Server
let copies = [Server(id: "a", link: "L"), Server(id: "b", link: "L"), Server(id: "c", link: nil)]
let moved = ChoiceKeys.byServer(["L": 2, "c": 1, "gone": 3], servers: copies)
check("a choice kept by the link goes to every copy", moved, ["a": 2, "b": 2, "c": 1])
var changed = moved
changed["b"] = 0
check("one copy's new choice is its own", ChoiceKeys.byServer(changed, servers: copies), ["a": 2, "b": 0, "c": 1])
changed["a"] = nil
check("a choice taken back does not return", ChoiceKeys.byServer(changed, servers: copies), ["b": 0, "c": 1])
check("a list that was not read loses nothing", ChoiceKeys.byServer(["L": 2], servers: []), ["L": 2])
check("a restored backup keeps each copy's choice",
      ChoiceKeys.replaced(["a": 2, "b": 0, "c": 1], old: copies, new: [Server(id: "x", link: "L"), Server(id: "y", link: "L"), Server(id: "z", link: "M"), Server(id: "c", link: nil)]),
      ["x": 2, "y": 0, "c": 1])
print("every server has a TURN choice of its own")
