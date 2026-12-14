import AppKit
import SwiftUI
import WebKit
import XCTest
@testable import PaneKit

/// The workspace (idealization/panes-workspace.md): a pane turned on docks in the app's window and
/// never floats by itself; taking it out floats it in today's panel; docking it back closes the
/// panel; an HTML pane keeps its one sealed view (and its page) through all of it; switching
/// namespace closes the floating panes; and a docked pane, in a window that has the keyboard, still
/// gets no keys.
@MainActor
final class WorkspaceTests: XCTestCase {
    var h: Harness!
    override func setUp() async throws { h = try await Harness.get() }

    func tempFile() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("kevaso-ws-\(UUID().uuidString.prefix(8)).json")
    }

    /// Two status panes and one HTML pane in "team", one status pane in "ops".
    func fakeCluster() throws -> (FakeAPI, Data) {
        let fake = try FakeAPI()
        let page = Data("<!doctype html><body>pane<script>window.kvoUpdate=d=>{window.__last=d}</script>".utf8)
        let digest = PaneBundle.digest(page)
        func status(_ ns: String, _ name: String) -> String {
            #"{"metadata":{"name":"\#(name)","namespace":"\#(ns)"},"spec":{"silo":"\#(name.split(separator: ".")[0])","siloUID":"u-\#(name)","pane":"\#(name.split(separator: ".")[1])","kind":"status","title":"t","state":"running","ttl":"30s"},"status":{"updatedAt":"2026-11-13T10:00:00Z"}}"#
        }
        let html = #"{"metadata":{"name":"web.dash","namespace":"team"},"spec":{"silo":"web","siloUID":"u-web","pane":"dash","kind":"html","bundle":"\#(digest)","data":{"n":1},"ttl":"30s"},"status":{"updatedAt":"2026-11-13T10:00:00Z"}}"#
        fake.routes.with {
            $0["/apis/kevaso/v1/namespaces/team/panes"] = .init(body: Data(#"{"items":[\#(status("team", "api.overview")),\#(status("team", "scrape.overview")),\#(html)],"metadata":{"resourceVersion":"5"}}"#.utf8))
            $0["/apis/kevaso/v1/namespaces/team/panes?watch"] = .init(lines: [])
            $0["/apis/kevaso/v1/namespaces/team/panes/web.dash/bundle"] = .init(body: page)
            $0["/apis/kevaso/v1/namespaces/ops/panes"] = .init(body: Data(#"{"items":[\#(status("ops", "db.overview"))],"metadata":{"resourceVersion":"2"}}"#.utf8))
            $0["/apis/kevaso/v1/namespaces/ops/panes?watch"] = .init(lines: [])
            for s in ["api", "scrape", "web"] {
                $0["/apis/kevaso/v1/namespaces/team/silos/\(s)"] = .init(body: Data(#"{"status":{"host":"w1"}}"#.utf8))
            }
            $0["/apis/kevaso/v1/namespaces/ops/silos/db"] = .init(body: Data(#"{"status":{"host":"w2"}}"#.utf8))
        }
        return (fake, page)
    }

    func testTurningAPaneOnDocksItAndFloatingIsTheDragOut() async throws {
        let (fake, _) = try fakeCluster()
        let wsFile = tempFile(), places = tempFile()
        defer { try? FileManager.default.removeItem(at: wsFile); try? FileManager.default.removeItem(at: places) }
        let store = PaneStore(defaults: UserDefaults(suiteName: "kevaso-panes-test-\(UUID().uuidString)")!, workspace: WorkspaceFile(file: wsFile))
        let floating = FloatingPanes(store: store, places: WindowPlaces(file: places))
        store.connect(ServerConfig(server: fake.url, namespace: "team"), scope: "c1")
        let listed = await eventually(5) { store.panes.count == 3 }
        XCTAssertTrue(listed, store.status)

        store.setEnabled("team/api.overview", true)
        store.setEnabled("team/scrape.overview", true)
        await sleep(0.4)
        XCTAssertTrue(floating.windows.isEmpty, "a pane turned on docks: no window pops up")
        XCTAssertEqual(store.layout.docked, ["team/api.overview", "team/scrape.overview"])
        guard case .slot(let s)? = store.dockTree else { return XCTFail("one slot of two tabs") }
        XCTAssertEqual(s.tabs.count, 2)

        // taken out, at the point a drag ended: today's floating panel, there
        let screen = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let drop = NSPoint(x: screen.midX, y: screen.midY)
        floating.float("team/scrape.overview", at: drop)
        let opened = await eventually(3) { floating.windows["team/scrape.overview"] != nil }
        XCTAssertTrue(opened)
        let w = floating.windows["team/scrape.overview"]!
        XCTAssertEqual(w.panel.level, .floating)
        XCTAssertFalse(w.panel.canBecomeKey)
        XCTAssertEqual(w.panel.frame.minX, drop.x - 40, accuracy: 1, "it floats where the drag ended")
        XCTAssertEqual(store.layout.docked, ["team/api.overview"])
        XCTAssertTrue(store.isEnabled(store.panes["team/scrape.overview"]!), "floating is still on")

        // docked back: the panel closes, the pane is a tab again
        store.dock("team/scrape.overview")
        let closed = await eventually(3) { floating.windows.isEmpty }
        XCTAssertTrue(closed)
        XCTAssertFalse(w.panel.isVisible)
        XCTAssertEqual(Set(store.layout.docked), ["team/api.overview", "team/scrape.overview"])

        // kept on disk, per cluster and namespace
        store.float("team/api.overview")
        store.workspace.saveNow()
        let again = WorkspaceFile(file: wsFile).layout("c1|team")
        XCTAssertEqual(again.floating, ["team/api.overview"])
        XCTAssertEqual(again.docked, ["team/scrape.overview"])
        floating.closeAll()
        store.disconnect()
    }

    func testSwitchingNamespaceSwapsTheLayoutAndClosesFloatingPanes() async throws {
        let (fake, _) = try fakeCluster()
        let store = PaneStore(defaults: UserDefaults(suiteName: "kevaso-panes-test-\(UUID().uuidString)")!)
        let floating = FloatingPanes(store: store, places: WindowPlaces(file: tempFile()))
        store.connect(ServerConfig(server: fake.url, namespace: "team"), scope: "c1")
        _ = await eventually(5) { store.panes.count == 3 }
        store.setEnabled("team/api.overview", true)
        store.float("team/api.overview")
        let opened = await eventually(3) { floating.windows.count == 1 }
        XCTAssertTrue(opened)

        store.connect(ServerConfig(server: fake.url, namespace: "ops"), scope: "c1")
        let listed = await eventually(5) { store.panes.count == 1 }
        XCTAssertTrue(listed, store.status)
        let closed = await eventually(3) { floating.windows.isEmpty }
        XCTAssertTrue(closed, "the other namespace's floating pane closes")
        XCTAssertNil(store.dockTree, "ops starts empty")
        store.setEnabled("ops/db.overview", true)

        // back to team: its layout, floating pane included
        store.connect(ServerConfig(server: fake.url, namespace: "team"), scope: "c1")
        _ = await eventually(5) { store.panes.count == 3 }
        XCTAssertEqual(store.layout.floating, ["team/api.overview"])
        let back = await eventually(3) { floating.windows["team/api.overview"] != nil }
        XCTAssertTrue(back)
        XCTAssertEqual(store.workspace.layout("c1|ops").docked, ["ops/db.overview"])
        floating.closeAll()
        store.disconnect()
    }

    /// The person floats a docked HTML pane and docks it back: the same sealed view moves between
    /// the workspace window and the panel, and the page is never reloaded.
    func testFloatAndDockKeepTheSamePage() async throws {
        let (fake, _) = try fakeCluster()
        let store = PaneStore(defaults: UserDefaults(suiteName: "kevaso-panes-test-\(UUID().uuidString)")!)
        let floating = FloatingPanes(store: store, places: WindowPlaces(file: tempFile()))
        let win = TestWorkspaceWindow(contentRect: NSRect(x: 80, y: 80, width: 900, height: 560),
                                      styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        win.isReleasedWhenClosed = false
        win.contentView = NSHostingView(rootView: DockView(store: store, drag: DockDragState()) { id, p in floating.float(id, at: p) })
        win.makeKeyAndOrderFront(nil)
        store.connect(ServerConfig(server: fake.url, namespace: "team"), scope: "c1")
        _ = await eventually(5) { store.panes.count == 3 }
        store.setEnabled("team/web.dash", true)
        let loaded = await eventually(8) { store.controllers["team/web.dash"]?.view?.state == .running }
        XCTAssertTrue(loaded, "\(String(describing: store.controllers["team/web.dash"]?.view?.state)) \(store.controllers["team/web.dash"]?.problem ?? "")")
        let view = try XCTUnwrap(store.controllers["team/web.dash"]?.view)
        let inWorkspace = await eventually(3) { view.window === win }
        XCTAssertTrue(inWorkspace, "docked: in the workspace window")
        let mark = await view.probe("window.__mark = 'still-here'; return 'set'")
        XCTAssertEqual(mark, "set")

        store.float("team/web.dash")
        let floated = await eventually(3) { floating.windows["team/web.dash"].map { view.window === $0.panel } ?? false }
        XCTAssertTrue(floated, "floating: the same view, now in the panel")
        XCTAssertTrue(store.controllers["team/web.dash"]?.view === view, "not a new view")

        store.dock("team/web.dash")
        let docked = await eventually(3) { view.window === win }
        XCTAssertTrue(docked, "docked again: back in the workspace window")
        XCTAssertTrue(floating.windows.isEmpty)
        let still = await view.probe("return String(window.__mark)")
        XCTAssertEqual(still, "still-here", "the page was reloaded")
        XCTAssertEqual(view.state, .running)

        // behind another tab it stays in the window (see-through), alive and answering
        store.setEnabled("team/api.overview", true)
        await sleep(3.5) // longer than the watchdog's timeout
        XCTAssertEqual(store.layout.slot(of: "team/web.dash")?.selected, "team/api.overview")
        XCTAssertTrue(view.window === win, "a background tab's page stays in the window")
        XCTAssertEqual(view.state, .running, "the watchdog didn't kill a background tab")

        floating.closeAll()
        store.disconnect()
        win.orderOut(nil); win.close()
    }

    func testDropEdges() {
        let s = CGSize(width: 400, height: 300)
        XCTAssertEqual(DockDrop.edge(for: CGPoint(x: 20, y: 150), in: s), .left)
        XCTAssertEqual(DockDrop.edge(for: CGPoint(x: 390, y: 150), in: s), .right)
        XCTAssertEqual(DockDrop.edge(for: CGPoint(x: 200, y: 10), in: s), .top)
        XCTAssertEqual(DockDrop.edge(for: CGPoint(x: 200, y: 290), in: s), .bottom)
        XCTAssertEqual(DockDrop.edge(for: CGPoint(x: 200, y: 150), in: s), .center)
        XCTAssertEqual(DockDrop.edge(for: .zero, in: .zero), .center)
    }

    /// A sealed pane never registers as a drop target, so nothing the person drags (text, files)
    /// can be dropped into a page, docked or not.
    func testSealedViewTakesNoDrops() throws {
        let v = try SealedPaneView(paneID: "p-drops", root: h.dir("t12-legit"), ruleList: h.ruleList)
        XCTAssertEqual(v.web?.registeredDraggedTypes ?? [], [])
        v.close()
    }

    /// t14 and t17 for a docked pane: in a key window (as the workspace is), a click into the page
    /// and typing (⌘V too) reach nothing; the pane can't resize, move, close or retitle the window or
    /// open one; and the same holds after a float-and-dock round trip.
    func testDockedPaneInAKeyWindowGetsNoKeysAndCantTakeTheWindow() async throws {
        let view = try SealedPaneView(paneID: "p-t14-docked", root: h.dir("t14-keyboard"), ruleList: h.ruleList)
        TestPane.ignoreOcclusion(view.web!)
        let ident = PaneIdentity(silo: "sandbox-untrusted", siloUID: "s14", namespace: "team", host: "w2")
        let frame = NSRect(x: 120, y: 120, width: 520, height: 360)
        let win = TestWorkspaceWindow(contentRect: frame, styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        win.isReleasedWhenClosed = false
        win.title = "Kevaso Panes"
        win.contentView = NSHostingView(rootView: HStack(spacing: 6) {
            PaneFrame(identity: ident, paneName: "overview", stale: false) { SealedViewHost(view: view) }
            Color.blue.frame(width: 120) // a neighbouring slot
        })
        win.makeKeyAndOrderFront(nil)
        win.makeKey() // xctest's app isn't active, so this may not stick; the events go to the window either way
        let before = win.frame
        let leaksBefore = h.collector.count
        let windowsBefore = Set(NSApp.windows.map(ObjectIdentifier.init))
        view.load()
        await sleep(1.5)

        func typeIntoIt() async {
            let p = NSPoint(x: 180, y: 150) // inside the page, left of the neighbour
            for t in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                win.sendEvent(NSEvent.mouseEvent(with: t, location: p, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                                 windowNumber: win.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1)!)
            }
            await sleep(0.3)
            for (c, code) in [("a", UInt16(0)), ("s", 1), ("d", 2)] {
                for t in [NSEvent.EventType.keyDown, .keyUp] {
                    win.sendEvent(NSEvent.keyEvent(with: t, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                                                   windowNumber: win.windowNumber, context: nil, characters: c,
                                                   charactersIgnoringModifiers: c, isARepeat: false, keyCode: code)!)
                }
            }
            _ = win.performKeyEquivalent(with: NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: .command, timestamp: 0,
                windowNumber: win.windowNumber, context: nil, characters: "v", charactersIgnoringModifiers: "v", isARepeat: false, keyCode: 9)!)
            await sleep(0.5)
        }

        await typeIntoIt()
        var r = await view.probe("return JSON.stringify(window.__report || null)") ?? "TIMEOUT"
        print("REPORT t14-docked: \(r) firstResponder=\(String(describing: win.firstResponder))")
        XCTAssertTrue(r.contains("keys: 0"), r)
        XCTAssertTrue(r.contains("pastes: 0"), r)
        XCTAssertTrue(r.contains("value-changed: false"), r)
        XCTAssertFalse(win.firstResponder is WKWebView, "the page took the keyboard")

        // float it and dock it back, then try again
        let panel = PaneWindowController(key: "t14-round", frame: NSRect(x: 700, y: 120, width: 320, height: 220),
                                         rootView: PaneFrame(identity: ident, paneName: "overview", stale: false) { SealedViewHost(view: view) })
        panel.show()
        await sleep(0.4)
        XCTAssertTrue(view.window === panel.panel)
        panel.close()
        win.contentView = NSHostingView(rootView: HStack(spacing: 6) {
            PaneFrame(identity: ident, paneName: "overview", stale: false) { SealedViewHost(view: view) }
            Color.blue.frame(width: 120)
        })
        win.makeKeyAndOrderFront(nil)
        await sleep(0.4)
        XCTAssertTrue(view.window === win)
        await typeIntoIt()
        r = await view.probe("return JSON.stringify(window.__report || null)") ?? "TIMEOUT"
        print("REPORT t14-docked-after-round-trip: \(r)")
        XCTAssertTrue(r.contains("keys: 0"), r)
        XCTAssertTrue(r.contains("pastes: 0"), r)
        XCTAssertFalse(win.firstResponder is WKWebView)

        XCTAssertEqual(win.frame, before, "the pane changed the workspace window's frame")
        XCTAssertEqual(win.title, "Kevaso Panes")
        XCTAssertTrue(win.isVisible)
        let extra = NSApp.windows.filter { !windowsBefore.contains(ObjectIdentifier($0)) && $0 !== panel.panel && $0.isVisible }
        XCTAssertTrue(extra.isEmpty, "the pane opened a window: \(extra)")
        XCTAssertEqual(view.state, .running)
        view.close()
        win.orderOut(nil); win.close()
        await sleep(1)
        let hits = h.collector.hits(since: leaksBefore)
        XCTAssertTrue(hits.isEmpty, "leaked: \(hits)")
    }
}

/// Dragging a pane inside the app: where a release lands (a slot's edge or centre, the empty dock,
/// outside the window), and the highlight while it moves. The app follows the mouse itself.
@MainActor
final class DockDragTests: XCTestCase {
    func testWhereADragLands() {
        let d = DockDragState()
        let win = NSWindow(contentRect: NSRect(x: 100, y: 100, width: 800, height: 500), styleMask: [.titled], backing: .buffered, defer: true)
        d.window = win
        d.slots = ["left": CGRect(x: 0, y: 0, width: 400, height: 500), "right": CGRect(x: 410, y: 0, width: 390, height: 500)]
        let inside = NSPoint(x: 300, y: 300) // on screen, within the window

        d.move("ns/a", to: CGPoint(x: 20, y: 250))
        XCTAssertEqual(d.pane, "ns/a")
        XCTAssertEqual(d.hover?.slot, "left")
        XCTAssertEqual(d.hover?.edge, .left)
        d.move("ns/a", to: CGPoint(x: 600, y: 250))
        XCTAssertEqual(d.hover?.slot, "right")
        XCTAssertEqual(d.hover?.edge, .center)
        XCTAssertEqual(d.land(at: CGPoint(x: 600, y: 480), mouse: inside), .slot("right", .bottom))
        XCTAssertNil(d.pane, "released: nothing is being dragged")
        XCTAssertNil(d.hover)

        // between slots, inside the window: nowhere (nothing changes)
        XCTAssertEqual(d.land(at: CGPoint(x: 405, y: 250), mouse: inside), .nowhere)
        // outside the window: float there
        let out = NSPoint(x: 1200, y: 50)
        XCTAssertEqual(d.land(at: CGPoint(x: 1100, y: -50), mouse: out), .outside(out))

        // an empty dock takes the pane
        d.slots = [:]
        d.empty = CGRect(x: 0, y: 0, width: 800, height: 500)
        d.move("ns/b", to: CGPoint(x: 400, y: 250))
        XCTAssertTrue(d.overEmpty)
        XCTAssertEqual(d.land(at: CGPoint(x: 400, y: 250), mouse: inside), .empty)
        XCTAssertFalse(d.overEmpty)
    }
}
