// Kevaso Panes (design §7, §10.1): sign in to your clusters like `kvo login`, pick a namespace, turn
// panes on: they dock in the app's window in layouts (idealization/panes-workspace.md), and one
// floats in its own small always-on-top window only when the person takes it out. The identity is
// always drawn by the app.
//
//   kvo panes                      (installed as kvo's plugin: kvo's current context and tokens)
//   swift run KevasoPanes
//   KVO_SERVER=https://… KVO_CA_FILE=ca.pem KVO_TOKEN=… KVO_NAMESPACE=team swift run KevasoPanes   (CI)
import AppKit
import Combine
import PaneKit
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    let contexts = ContextStore()
    let store = PaneStore(workspace: WorkspaceFile(file: ContextStore.defaultFolder.appendingPathComponent("workspace.json")))
    let vault = KeychainVault()
    let floating: FloatingPanes
    /// A pane being dragged from a tab or a sidebar row.
    let drag = DockDragState()
    let notifier: NeedsYouNotifier
    /// Started by kvo (kvo panes): its current context, tokens from kvo. Else KVO_SERVER (and
    /// friends): a cluster from the environment. Either way, no sign-in.
    let environment: ServerConfig?
    let environmentLabel: String
    /// KVO_TOKEN: overrides any sign-in, for CI.
    let tokenOverride = ServerConfig.tokenOverride()

    @Published var signedIn: Set<String> = []
    @Published var message = ""
    @Published var busy = false
    @Published var notify: Bool { didSet { UserDefaults.standard.set(notify, forKey: "notifyNeedsYou"); notifier.enabled = notify } }
    private var sessions: [String: ClusterSession] = [:]
    private var badge: AnyCancellable?

    init() {
        var env: ServerConfig?
        var problem = ""
        let kvo = KvoPluginContext.fromEnvironment()
        do { env = try kvo?.serverConfig() ?? ServerConfig.fromEnvironment() } catch { problem = "\(error)" }
        environment = env
        environmentLabel = kvo.map { $0.context.isEmpty ? "From kvo" : "From kvo (\($0.context))" } ?? "From the environment (KVO_SERVER)"
        floating = FloatingPanes(store: store, places: WindowPlaces(file: ContextStore.defaultFolder.appendingPathComponent("windows.json")))
        let on = UserDefaults.standard.bool(forKey: "notifyNeedsYou")
        notifier = NeedsYouNotifier(enabled: on)
        notify = on
        message = problem
        store.onNeedsYou = { [weak self] p, id in self?.notifier.needsYou(p, id) }
        store.onSessionEnded = { [weak self] e in self?.sessionEnded(e) }
        for c in contexts.contexts where (try? vault.read(c.id)) ?? nil != nil { signedIn.insert(c.id) }
        // the Dock icon counts the panes that need you
        badge = store.objectWillChange.receive(on: DispatchQueue.main).sink { [weak self] _ in
            guard let self else { return }
            let n = self.store.needingYou.count
            NSApp.dockTile.badgeLabel = n > 0 ? "\(n)" : nil
        }
        connect()
    }

    func session(_ c: ClusterContext) throws -> ClusterSession {
        if let s = sessions[c.id], s.context == c { return s }
        let s = try ClusterSession(context: c, vault: vault)
        Task { await s.setOnEnded { [weak self] e in Task { @MainActor in self?.sessionEnded(e) } } }
        sessions[c.id] = s
        return s
    }

    func sessionEnded(_ e: Error) {
        guard let c = contexts.current else { return }
        signedIn.remove(c.id)
        message = "\(e)"
        floating.closeAll()
        store.disconnect()
    }

    /// Connects to the current cluster when it can: the environment's, or a signed-in context.
    func connect() {
        if let environment {
            store.connect(environment, scope: "env")
            return
        }
        floating.closeAll()
        guard let c = contexts.current else { store.disconnect(); return }
        guard signedIn.contains(c.id) || tokenOverride != nil else { store.disconnect(); return }
        do {
            let tokens: AccessTokens = try tokenOverride ?? session(c)
            store.connect(ServerConfig(server: c.server, ca: try c.pinnedCA(), tokens: tokens, namespace: c.namespace), scope: c.id)
        } catch {
            message = "\(error)"
        }
    }

    func select(_ id: String?) {
        guard id != contexts.currentID else { return }
        contexts.currentID = id
        message = ""
        connect()
    }

    func setNamespace(_ ns: String) {
        guard var c = contexts.current, c.namespace != ns else { return }
        c.namespace = ns
        contexts.upsert(c)
        connect()
    }

    func add(name: String, server: String, fingerprint: String, namespace: String) async {
        busy = true
        defer { busy = false }
        do {
            guard let u = URL(string: server.trimmingCharacters(in: .whitespaces)), u.scheme == "https", u.host != nil else {
                throw TrustError.insecure(server)
            }
            let ca = try await PinnedSession.fetchCA(server: u, fingerprint: fingerprint)
            let c = ClusterContext(name: name.isEmpty ? (u.host ?? "cluster") : name, server: u, ca: ca,
                                   namespace: namespace.isEmpty ? "default" : namespace)
            contexts.upsert(c)
            contexts.currentID = c.id
            message = "CA \(ca.fingerprint) pinned for \(c.name)."
            await signIn(c)
        } catch {
            message = "\(error)"
        }
    }

    func signIn(_ c: ClusterContext) async {
        busy = true
        defer { busy = false }
        do {
            message = "Sign in in your browser…"
            try await session(c).signIn { url in await MainActor.run { _ = NSWorkspace.shared.open(url) } }
            signedIn.insert(c.id)
            message = "Signed in to \(c.name)."
            NSApp.activate(ignoringOtherApps: true)
            if contexts.current?.id == c.id { connect() }
        } catch {
            message = "\(error)"
        }
    }

    func signOut(_ c: ClusterContext) async {
        let s = try? session(c)
        if contexts.current?.id == c.id { floating.closeAll(); store.disconnect() }
        let confirmed = await s?.signOut() ?? false
        try? vault.delete(c.id)
        signedIn.remove(c.id)
        message = confirmed ? "Signed out of \(c.name)." : "Signed out of \(c.name) here (the cluster didn't confirm; its session ends when idle)."
    }

    func remove(_ c: ClusterContext) async {
        if signedIn.contains(c.id) { await signOut(c) }
        sessions[c.id] = nil
        contexts.remove(c.id)
        connect()
    }

    func setNotify(_ on: Bool) async {
        if on, SystemNotifications.available, !(await SystemNotifications.requestAuthorization()) {
            message = "Notifications are off for Kevaso Panes in System Settings."
        }
        notify = on
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: AppModel?
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated { model?.floating.closeAll(); model?.store.workspace.saveNow() }
    }
}

struct MainView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var store: PaneStore
    @EnvironmentObject var contexts: ContextStore
    @State private var adding = false
    @State private var nextNeedsYou = 0

    var body: some View {
        NavigationSplitView {
            SidebarView(adding: $adding)
                .navigationSplitViewColumnWidth(min: 190, ideal: 230)
        } detail: {
            VStack(spacing: 0) {
                if let c = contexts.current, model.environment == nil, !model.signedIn.contains(c.id) {
                    HStack {
                        Text(verbatim: "Signed out of \(c.name).").font(.callout)
                        Spacer()
                        Button("Sign In…") { Task { await model.signIn(c) } }.keyboardShortcut(.defaultAction).disabled(model.busy)
                    }
                    .padding(10)
                    Divider()
                }
                DockView(store: store, drag: model.drag) { id, point in model.floating.float(id, at: point) }
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .navigation) {
                clusterMenu
                if store.namespaces.count > 0 {
                    Picker("Namespace", selection: Binding(get: { store.namespace }, set: { model.setNamespace($0) })) {
                        ForEach(store.namespaces, id: \.self) { Text(verbatim: $0).tag($0) }
                    }
                    .pickerStyle(.menu)
                    .disabled(model.environment != nil)
                    .help("Namespace")
                }
            }
            ToolbarItemGroup(placement: .primaryAction) {
                if !store.needingYou.isEmpty {
                    Button { showNextNeedsYou() } label: {
                        Label("\(store.needingYou.count) needs you", systemImage: "flag.fill")
                    }
                    .labelStyle(.titleAndIcon).foregroundStyle(Brand.amber)
                    .help("Show the next pane that needs you")
                }
                ControlGroup {
                    Button { store.apply(.single) } label: { Label("One pane", systemImage: "rectangle") }.help("One pane, the rest as tabs")
                    Button { store.apply(.columns) } label: { Label("Two columns", systemImage: "rectangle.split.2x1") }.help("Two columns")
                    Button { store.apply(.grid) } label: { Label("Grid", systemImage: "rectangle.split.2x2") }.help("A 2×2 grid")
                    Button { store.apply(.mainAndStack) } label: { Label("Main and stack", systemImage: "sidebar.right") }.help("One big pane and a stack")
                }
            }
        }
        // the cluster and namespace are in the toolbar already; the window's title (for the Window
        // menu and Mission Control) isn't drawn, so the layout buttons keep their room
        .navigationTitle((model.environment != nil ? "Kevaso Panes" : (contexts.current?.name ?? "Kevaso Panes")) + " – " + store.namespace)
        .modifier(NoDrawnTitle())
        .sheet(isPresented: $adding) { AddClusterView(done: { adding = false }) }
    }

    var clusterMenu: some View {
        Menu {
            if model.environment != nil {
                Text(verbatim: model.environmentLabel)
            } else {
                ForEach(contexts.contexts) { c in
                    Button { model.select(c.id) } label: {
                        Label(c.name + (model.signedIn.contains(c.id) ? "" : " (signed out)"),
                              systemImage: c.id == contexts.current?.id ? "checkmark" : "server.rack")
                    }
                }
                if let c = contexts.current {
                    Divider()
                    if model.signedIn.contains(c.id) {
                        Button("Sign Out of \(c.name)") { Task { await model.signOut(c) } }
                    } else {
                        Button("Sign In to \(c.name)…") { Task { await model.signIn(c) } }
                    }
                    Button("Remove \(c.name)", role: .destructive) { Task { await model.remove(c) } }
                }
                Divider()
                Button("Add Cluster…") { adding = true }
            }
        } label: {
            Label(model.environment != nil ? (model.environmentLabel.hasPrefix("From kvo") ? model.environmentLabel : "KVO_SERVER") : (contexts.current?.name ?? "No cluster"), systemImage: "server.rack")
                .labelStyle(.titleAndIcon)
        }
        .help(contexts.current.map { $0.server.absoluteString + " · CA " + $0.fingerprint.prefix(23) + "…" } ?? "Clusters")
    }

    func showNextNeedsYou() {
        let list = store.needingYou
        guard !list.isEmpty else { return }
        let p = list[nextNeedsYou % list.count]
        nextNeedsYou += 1
        if store.layout.isFloating(p.id) { model.floating.windows[p.id]?.show() } else { store.show(p.id) }
    }
}

/// The silos of the namespace and their panes. Click a pane to show it (it docks when it's off),
/// drag it into the dock to place it, or out of the window to float it.
struct SidebarView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var store: PaneStore
    @EnvironmentObject var contexts: ContextStore
    @Binding var adding: Bool

    var groups: [(silo: String, panes: [Pane])] {
        Dictionary(grouping: store.sorted, by: { $0.spec.silo }).map { ($0.key, $0.value) }.sorted { $0.silo < $1.silo }
    }

    var body: some View {
        List {
            if contexts.contexts.isEmpty && model.environment == nil {
                Text("Add a cluster to start.").foregroundStyle(.secondary)
            } else if store.panes.isEmpty {
                Text("No panes here yet.").foregroundStyle(.secondary)
            }
            ForEach(groups, id: \.silo) { g in
                Section {
                    ForEach(g.panes) { p in row(p) }
                } header: {
                    let ident = store.identity(g.panes[0])
                    HStack(spacing: 6) {
                        Circle().fill(ident.rim).frame(width: 8, height: 8)
                        Text(verbatim: ident.silo)
                        if let h = ident.host { Text(verbatim: h).foregroundStyle(.tertiary) }
                        if g.panes.contains(where: { $0.spec.state == "needs-you" }) {
                            Image(systemName: "flag.fill").foregroundStyle(Brand.amber)
                        }
                    }
                }
            }
        }
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading, spacing: 6) {
                Toggle("Notify me when a pane needs me", isOn: Binding(get: { model.notify }, set: { on in Task { await model.setNotify(on) } }))
                    .toggleStyle(.checkbox).font(.caption)
                Text(verbatim: model.message.isEmpty ? store.status : model.message).font(.caption2).foregroundStyle(.secondary)
                    .lineLimit(3).textSelection(.enabled)
                if model.environment == nil {
                    Button { adding = true } label: { Label("Add Cluster…", systemImage: "plus") }.buttonStyle(.borderless)
                }
            }
            .padding(10)
        }
    }

    func row(_ p: Pane) -> some View {
        let on = store.isEnabled(p), floating = store.layout.isFloating(p.id)
        let needs = p.spec.state == "needs-you"
        return HStack(spacing: 7) {
            VStack(alignment: .leading, spacing: 1) {
                Text(verbatim: PlainText.clean(p.spec.pane, max: 60)).font(.system(size: 12, weight: .medium))
                Text(verbatim: [p.spec.kind, PlainText.clean(p.spec.state, max: 20), p.isStale(now: store.now) ? "stale" : ""]
                    .filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.system(size: 10.5)).foregroundStyle(needs ? Brand.amber : .secondary)
            }
            Spacer(minLength: 4)
            if floating {
                Image(systemName: "macwindow.on.rectangle").foregroundStyle(.secondary).help("Floating")
            } else if on {
                Image(systemName: "checkmark").foregroundStyle(.secondary).help("In the workspace")
            }
        }
        .padding(.vertical, 2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .paneDrag(p.id, drag: model.drag, store: store, onClick: { show(p) }) { id, pt in model.floating.float(id, at: pt) }
        .contextMenu {
            Button("Show") { show(p) }
            if !floating { Button("Float") { store.setEnabled(p.id, true); model.floating.float(p.id) } }
            if floating { Button("Dock") { store.dock(p.id) } }
            if on { Button("Turn Off") { store.setEnabled(p.id, false) } }
        }
    }

    func show(_ p: Pane) {
        if store.layout.isFloating(p.id) { model.floating.windows[p.id]?.show() } else { store.show(p.id) }
    }
}

struct AddClusterView: View {
    @EnvironmentObject var model: AppModel
    let done: () -> Void
    @State private var name = ""
    @State private var server = ""
    @State private var fingerprint = ""
    @State private var namespace = "default"

    var body: some View {
        Form {
            Text("Like `kvo login SERVER --ca FINGERPRINT`: your admin gives you both.").font(.callout).foregroundStyle(.secondary)
            TextField("Name", text: $name, prompt: Text("home"))
            TextField("Server", text: $server, prompt: Text("https://203.0.113.10:6443"))
            TextField("CA fingerprint", text: $fingerprint, prompt: Text("sha256:…")).font(.system(.body, design: .monospaced))
            TextField("Namespace", text: $namespace)
            if !model.message.isEmpty { Text(verbatim: model.message).font(.caption).foregroundStyle(.secondary) }
            HStack {
                Spacer()
                Button("Cancel", action: done).keyboardShortcut(.cancelAction)
                Button("Add and Sign In") {
                    Task {
                        await model.add(name: name, server: server, fingerprint: fingerprint, namespace: namespace)
                        if model.contexts.current?.server.absoluteString == server.trimmingCharacters(in: .whitespaces) { done() }
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(model.busy || server.isEmpty || PinnedCA.normalize(fingerprint: fingerprint) == nil)
            }
        }
        .padding(20)
        .frame(width: 480)
    }
}

/// The window's title isn't drawn in the toolbar (macOS 15+): the cluster and namespace are there
/// already, and the layout buttons need the room. On macOS 14 it's drawn as usual.
struct NoDrawnTitle: ViewModifier {
    func body(content: Content) -> some View {
        if #available(macOS 15.0, *) { content.toolbar(removing: .title) } else { content }
    }
}

struct KevasoPanesApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject var model = AppModel()

    init() {
        // Before the store exists, so no pane is open here; and not beside another copy of the app,
        // whose open panes live in the same folder.
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: KeychainVault.appService)
            .filter { $0 != .current }
        if others.isEmpty { HTMLPaneController.sweepCache() }
    }

    var body: some Scene {
        Window("Kevaso Panes", id: "main") {
            MainView()
                .environmentObject(model).environmentObject(model.store).environmentObject(model.contexts)
                .frame(minWidth: 820, minHeight: 520)
                .onAppear { delegate.model = model }
        }
    }
}

KevasoPanesApp.main()
