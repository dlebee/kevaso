import AppKit
import SwiftUI
import XCTest
@testable import PaneKit

/// The app's store against the fake control plane: it lists, opens only the panes turned on, and
/// refuses an HTML pane whose bundle doesn't match its digest.
@MainActor
final class PaneStoreTests: XCTestCase {
    func testStoreOpensEnabledPanesAndRefusesWrongDigest() async throws {
        let fake = try FakeAPI()
        let ns = "team", base = "/apis/kevaso/v1/namespaces/team/panes"
        let good = Data("<!doctype html><script>window.kvoUpdate=d=>{window.__last=d}</script>".utf8)
        let gd = PaneBundle.digest(good)
        func pane(_ name: String, _ bundle: String) -> String {
            #"{"metadata":{"name":"\#(name)","namespace":"\#(ns)"},"spec":{"silo":"api","siloUID":"s1","pane":"\#(name.split(separator: ".")[1])","kind":"html","bundle":"\#(bundle)","data":{"n":1},"ttl":"30s"},"status":{"updatedAt":"2026-11-13T10:00:00Z"}}"#
        }
        let otherDigest = PaneBundle.digest(Data("something else".utf8))
        fake.routes.with {
            $0[base] = .init(body: Data(#"{"items":[\#(pane("api.good", gd)),\#(pane("api.swapped", otherDigest)),\#(pane("api.off", gd))],"metadata":{"resourceVersion":"5"}}"#.utf8))
            $0[base + "?watch"] = .init(lines: [])
            $0[base + "/api.good/bundle"] = .init(body: good)
            $0[base + "/api.swapped/bundle"] = .init(body: good) // not what its digest says
            $0["/apis/kevaso/v1/namespaces/team/silos/api"] = .init(body: Data(#"{"status":{"host":"mac-mini-2"}}"#.utf8))
        }
        let defaults = UserDefaults(suiteName: "kevaso-panes-test-\(UUID().uuidString)")!
        let store = PaneStore(defaults: defaults)
        store.connect(ServerConfig(server: fake.url, namespace: ns), scope: "c1")
        store.setEnabled("team/api.good", true)
        store.setEnabled("team/api.swapped", true)
        let listed = await eventually(5) { store.panes.count == 3 }
        XCTAssertTrue(listed, store.status)
        let opened = await eventually(5) { store.controllers["team/api.good"]?.view != nil && store.controllers["team/api.swapped"]?.problem != nil }
        XCTAssertTrue(opened)
        XCTAssertNil(store.controllers["team/api.off"], "a pane that isn't turned on must not be opened")
        XCTAssertTrue(store.controllers["team/api.swapped"]?.problem?.contains("digestMismatch") ?? false, store.controllers["team/api.swapped"]?.problem ?? "")
        XCTAssertNil(store.controllers["team/api.swapped"]?.view)
        XCTAssertFalse(fake.requests.value.contains { $0.path.hasSuffix("/api.off/bundle") })
        let host = await eventually(5) { store.silos["s1"]?.host == "mac-mini-2" }
        XCTAssertTrue(host)
        XCTAssertTrue(store.shown.allSatisfy { store.isEnabled($0) })
        let p = store.panes["team/api.good"]!
        XCTAssertTrue(p.isStale(now: p.status!.updatedAt!.addingTimeInterval(60)))
        store.setEnabled("team/api.good", false)
        XCTAssertNil(store.controllers["team/api.good"])
        // the layout is kept per cluster and namespace: another scope starts with none on
        XCTAssertEqual(store.workspace.layout("c1|team").docked, ["team/api.swapped"])
        XCTAssertTrue(store.workspace.layout("c1|team").floating.isEmpty, "turning a pane on docks it")
        store.disconnect()
        store.connect(ServerConfig(server: fake.url, namespace: ns), scope: "c2")
        let relisted = await eventually(5) { store.panes.count == 3 }
        XCTAssertTrue(relisted)
        XCTAssertTrue(store.shown.isEmpty)
        store.disconnect()
    }

    /// A bundle that won't unpack is downloaded once, not again on every report; its error stays
    /// shown, and another digest is opened as usual.
    func testFailedBundleIsNotReopened() async throws {
        let fake = try FakeAPI()
        let path = "/apis/kevaso/v1/namespaces/team/panes/api.clash/bundle"
        let clash = PaneUnitTests().tar([("index.html", "<p>hi"), ("a", "1"), ("a/b", "2")])
        let good = Data("<!doctype html><p>ok".utf8)
        func pane(_ bundle: Data, n: Int) throws -> Pane {
            try Pane.decode(Data(#"{"metadata":{"name":"api.clash","namespace":"team"},"spec":{"silo":"api","siloUID":"s1","pane":"clash","kind":"html","bundle":"\#(PaneBundle.digest(bundle))","data":{"n":\#(n)}}}"#.utf8))
        }
        var downloads: Int { fake.requests.value.filter { $0.path == path }.count }
        fake.routes.with { $0[path] = .init(body: clash) }
        let c = HTMLPaneController(api: try PaneAPI(ServerConfig(server: fake.url, namespace: "team")))
        c.update(try pane(clash, n: 1))
        let failed = await eventually(5) { c.problem != nil }
        XCTAssertTrue(failed)
        XCTAssertNil(c.view)
        XCTAssertEqual(downloads, 1)
        for n in 2...4 { c.update(try pane(clash, n: n)) }
        await sleep(0.5)
        XCTAssertEqual(downloads, 1, "the same digest must not be tried again")
        XCTAssertNotNil(c.problem)
        fake.routes.with { $0[path] = .init(body: good) }
        c.update(try pane(good, n: 5))
        let opened = await eventually(5) { c.view != nil }
        XCTAssertTrue(opened, c.problem ?? "")
        XCTAssertNil(c.problem)
        c.close()
    }

    /// Renders the frame the client draws (rim, silo, namespace, host, stale) around a status pane to a
    /// PNG in the temp folder, for a look by eye; checks only that it renders.
    func testFrameRenders() throws {
        let spec = Pane.Spec(silo: "payments-api", siloUID: "s1", pane: "overview", kind: "status", title: "claude · refactor",
                             state: "needs-you", progress: 0.57, message: "Keep legacy rounding in roundCents()?",
                             fields: [.init(label: "tests", value: "212/240")], bundle: nil, data: nil, ttl: "60s")
        let id = PaneIdentity(silo: "payments-api", siloUID: "s1", namespace: "team", host: "mac-mini-2")
        let bad = PaneIdentity(silo: "sandbox-untrusted", siloUID: "s2", namespace: "team", host: "worker-02")
        let v = NSHostingView(rootView: HStack {
            PaneFrame(identity: id, paneName: "overview", stale: true, needsYou: true) { StatusPaneView(spec: spec, rim: id.rim) }
                .frame(width: 340, height: 220)
            PaneFrame(identity: bad, paneName: "overview", stale: false) { StatusPaneView(spec: spec, rim: bad.rim) }
                .frame(width: 340, height: 220)
        }.padding(10).background(Color.black))
        v.frame = NSRect(x: 0, y: 0, width: 720, height: 240)
        v.layoutSubtreeIfNeeded()
        let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds)!
        v.cacheDisplay(in: v.bounds, to: rep)
        let png = rep.representation(using: .png, properties: [:])!
        XCTAssertGreaterThan(png.count, 1000)
        let out = FileManager.default.temporaryDirectory.appendingPathComponent("kevaso-pane-frame.png")
        try png.write(to: out)
        print("FRAME \(out.path)")
    }
}
