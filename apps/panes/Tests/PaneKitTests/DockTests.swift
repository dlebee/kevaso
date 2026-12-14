import XCTest
@testable import PaneKit

/// The workspace layout: docking, splitting, tabs, floating and back, presets, dividers, what is
/// drawn when panes come and go, and the file it's kept in.
final class DockTests: XCTestCase {
    func testShowDocksIntoTheFocusedSlotAsTabs() {
        var l = DockLayout()
        l.show("ns/a")
        XCTAssertEqual(l.docked, ["ns/a"])
        XCTAssertEqual(l.slots.count, 1)
        l.show("ns/b")
        XCTAssertEqual(l.slots.count, 1, "a second pane is a tab, not a new window")
        XCTAssertEqual(l.slots[0].tabs, ["ns/a", "ns/b"])
        XCTAssertEqual(l.slots[0].selected, "ns/b")
        l.show("ns/a")
        XCTAssertEqual(l.slots[0].selected, "ns/a", "showing a docked pane selects its tab")
        XCTAssertEqual(l.docked, ["ns/a", "ns/b"], "and doesn't add it twice")
        XCTAssertTrue(l.floating.isEmpty, "nothing floats unless the person takes it out")
    }

    func testEdgesSplitAndCentreAddsATab() {
        var l = DockLayout()
        l.show("a")
        let first = l.slots[0].id
        l.insert("b", at: first, edge: .right)
        guard case .split(let s)? = l.root else { return XCTFail("want a split") }
        XCTAssertEqual(s.axis, .horizontal)
        XCTAssertEqual(l.docked, ["a", "b"])
        // left of b, same axis: a sibling, not a nested split; it takes half of b's share
        let b = l.slot(of: "b")!.id
        l.insert("c", at: b, edge: .left)
        guard case .split(let s2)? = l.root else { return XCTFail() }
        XCTAssertEqual(s2.children.count, 3)
        XCTAssertEqual(l.docked, ["a", "c", "b"])
        XCTAssertEqual(s2.fractions.reduce(0, +), 1, accuracy: 1e-9)
        XCTAssertEqual(s2.fractions, [0.5, 0.25, 0.25])
        // below a: a vertical split inside the horizontal one
        l.insert("d", at: first, edge: .bottom)
        guard case .split(let s3)? = l.root, case .split(let inner) = s3.children[0] else { return XCTFail() }
        XCTAssertEqual(inner.axis, .vertical)
        XCTAssertEqual(l.docked, ["a", "d", "c", "b"])
        // top edge puts it before
        l.insert("e", at: l.slot(of: "c")!.id, edge: .top)
        XCTAssertEqual(l.docked, ["a", "d", "e", "c", "b"])
        // centre: a tab of that slot
        l.insert("f", at: l.slot(of: "b")!.id, edge: .center)
        XCTAssertEqual(l.slot(of: "f")?.tabs, ["b", "f"])
        XCTAssertEqual(l.focused, l.slot(of: "f")?.id)
    }

    func testMovingAPaneLeavesNoEmptySlotBehind() {
        var l = DockLayout()
        l.show("a")
        l.insert("b", at: l.slots[0].id, edge: .right)
        // move b into a's slot as a tab: the right slot is empty, goes, and the split collapses
        l.insert("b", at: l.slot(of: "a")!.id, edge: .center)
        guard case .slot(let s)? = l.root else { return XCTFail("the split should collapse to one slot") }
        XCTAssertEqual(s.tabs, ["a", "b"])
        XCTAssertEqual(l.docked.filter { $0 == "b" }.count, 1)
    }

    func testRemoveCollapsesAndKeepsTheRest() {
        var l = DockLayout()
        l.show("a")
        l.insert("b", at: l.slots[0].id, edge: .right)
        l.insert("c", at: l.slot(of: "b")!.id, edge: .bottom)
        l.remove("b")
        XCTAssertEqual(l.docked, ["a", "c"])
        guard case .split(let s)? = l.root else { return XCTFail() }
        XCTAssertEqual(s.children.count, 2, "the vertical split with one child left is replaced by it")
        if case .split = s.children[1] { XCTFail("no split of one") }
        XCTAssertEqual(s.fractions.reduce(0, +), 1, accuracy: 1e-9)
        l.remove("a")
        l.remove("c")
        XCTAssertNil(l.root)
        XCTAssertNil(l.focused)
        XCTAssertFalse(l.contains("a"))
    }

    func testFloatAndDockBackToWhereItWas() {
        var l = DockLayout()
        l.show("a")
        l.insert("b", at: l.slots[0].id, edge: .right)
        l.insert("c", at: l.slot(of: "b")!.id, edge: .center)
        let bSlot = l.slot(of: "b")!.id
        l.float("b")
        XCTAssertTrue(l.isFloating("b"))
        XCTAssertFalse(l.docked.contains("b"))
        XCTAssertTrue(l.contains("b"), "a floating pane is still on")
        l.show("b")
        XCTAssertTrue(l.isFloating("b"), "showing a floating pane doesn't pull it back in")
        l.focused = l.slot(of: "a")!.id
        l.dock("b")
        XCTAssertFalse(l.isFloating("b"))
        XCTAssertEqual(l.slot(of: "b")?.id, bSlot, "back in the slot it left, not the focused one")
        // its slot is gone (it was alone): the focused slot
        l.insert("d", at: l.slot(of: "a")!.id, edge: .bottom)
        l.float("d")
        XCTAssertNil(l.slot(of: "d"))
        l.focused = l.slot(of: "a")!.id
        l.dock("d")
        XCTAssertEqual(l.slot(of: "d")?.id, l.slot(of: "a")?.id)
        // dropped on a spot: exactly there
        l.float("a")
        l.dock("a", at: l.slot(of: "b")!.id, edge: .left)
        XCTAssertEqual(l.docked, ["d", "a", "c", "b"], "a slot of its own, just left of b's")
        XCTAssertEqual(l.slot(of: "a")?.tabs, ["a"])
        // turning a floating pane off
        l.float("c")
        l.remove("c")
        XCTAssertFalse(l.contains("c"))
    }

    func testHomeBringsAReturningPaneBack() {
        var l = DockLayout()
        l.show("a")
        l.insert("b", at: l.slots[0].id, edge: .right)
        l.insert("c", at: l.slot(of: "b")!.id, edge: .center)
        let home = l.slot(of: "c")!.id
        l.remove("c")
        l.focused = l.slot(of: "a")!.id
        l.show("c")
        XCTAssertEqual(l.slot(of: "c")?.id, home)
    }

    func testPrunedDrawsOnlyThePanesThereAre() {
        var l = DockLayout()
        l.show("a")
        l.insert("b", at: l.slots[0].id, edge: .right)
        l.insert("c", at: l.slot(of: "b")!.id, edge: .center) // b, c tabs; c selected
        l.float("d")
        // c is gone for now: b's tab is drawn; the stored layout keeps c
        guard case .split(let s)? = l.pruned(present: ["a", "b", "d"]),
              case .slot(let right) = s.children[1] else { return XCTFail() }
        XCTAssertEqual(right.tabs, ["b"])
        XCTAssertEqual(right.selected, "b")
        XCTAssertTrue(l.docked.contains("c"))
        // only a is there: no split at all
        guard case .slot(let only)? = l.pruned(present: ["a"]) else { return XCTFail() }
        XCTAssertEqual(only.tabs, ["a"])
        XCTAssertNil(l.pruned(present: []))
        XCTAssertEqual(l.floatingPresent(["a", "d"]), ["d"])
        XCTAssertEqual(l.floatingPresent(["a"]), [])
    }

    func testPresets() {
        var l = DockLayout()
        for p in ["a", "b", "c", "d", "e"] { l.show(p) }
        l.float("e")
        l.apply(.columns)
        guard case .split(let c)? = l.root else { return XCTFail() }
        XCTAssertEqual(c.axis, .horizontal)
        XCTAssertEqual(c.children.count, 2)
        XCTAssertEqual(Set(l.docked), ["a", "b", "c", "d"])
        XCTAssertTrue(l.isFloating("e"), "presets leave floating panes alone")

        l.apply(.grid)
        XCTAssertEqual(l.slots.count, 4)
        guard case .split(let g)? = l.root else { return XCTFail() }
        XCTAssertEqual(g.axis, .vertical)

        l.apply(.mainAndStack)
        guard case .split(let m)? = l.root else { return XCTFail() }
        XCTAssertEqual(m.axis, .horizontal)
        XCTAssertEqual(l.slots.first?.tabs.count, 1, "one main pane")
        XCTAssertEqual(l.slots.count, 4)

        l.apply(.single)
        XCTAssertEqual(l.slots.count, 1)
        XCTAssertEqual(l.slots[0].tabs.count, 4)
        for p in ["a", "b", "c", "d"] { XCTAssertEqual(l.home[p], l.slots[0].id) }

        var one = DockLayout()
        one.show("x")
        for p in DockPreset.allCases {
            one.apply(p)
            XCTAssertEqual(one.slots.count, 1, "\(p) with one pane")
        }
        var none = DockLayout()
        none.apply(.grid)
        XCTAssertNil(none.root)
    }

    func testDividerSharesAreClamped() {
        var l = DockLayout()
        l.show("a")
        l.insert("b", at: l.slots[0].id, edge: .right)
        guard case .split(let s)? = l.root else { return XCTFail() }
        l.resize(split: s.id, fractions: [0.7, 0.3])
        guard case .split(let r)? = l.root else { return XCTFail() }
        XCTAssertEqual(r.fractions[0], 0.7, accuracy: 1e-9)
        l.resize(split: s.id, fractions: [0.999, 0.001])
        guard case .split(let c)? = l.root else { return XCTFail() }
        XCTAssertEqual(c.fractions[1], DockLayout.minFraction, accuracy: 1e-9, "a pane can't be squeezed to nothing")
        XCTAssertEqual(c.fractions.reduce(0, +), 1, accuracy: 1e-9)
        l.resize(split: s.id, fractions: [1]) // wrong count: ignored
        guard case .split(let same)? = l.root else { return XCTFail() }
        XCTAssertEqual(same.fractions, c.fractions)
        XCTAssertEqual(DockLayout.clamp([-1, 5]).reduce(0, +), 1, accuracy: 1e-9)
    }

    @MainActor
    func testWorkspaceFileRoundTripAndPermissions() throws {
        let f = FileManager.default.temporaryDirectory.appendingPathComponent("kevaso-ws-\(UUID().uuidString.prefix(8)).json")
        defer { try? FileManager.default.removeItem(at: f) }
        var l = DockLayout()
        l.show("team/api.overview")
        l.insert("team/scrape.overview", at: l.slots[0].id, edge: .bottom)
        l.float("team/api.overview")
        let w = WorkspaceFile(file: f)
        w.set("c1|team", l)
        w.saveNow()
        let again = WorkspaceFile(file: f)
        XCTAssertEqual(again.layout("c1|team"), l)
        XCTAssertEqual(again.layout("c2|team"), DockLayout(), "layouts are per cluster and namespace")
        let mode = try FileManager.default.attributesOfItem(atPath: f.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o600)
        // a damaged file is an empty workspace, not a crash
        try Data("{not json".utf8).write(to: f)
        XCTAssertTrue(WorkspaceFile(file: f).layouts.isEmpty)
    }
}
