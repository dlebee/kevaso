import Foundation

// The workspace layout (idealization/panes-workspace.md): panes dock in the app's window, in a tree
// of splits whose leaves are slots of tabs, and float only when the person takes one out. Pure: no
// AppKit, no I/O. The stored layout keeps the person's intent (a pane that is gone for a moment
// keeps its tab); `pruned(present:)` is what is drawn.

/// How a split lays out its children: `horizontal` side by side, `vertical` one above the other.
public enum DockAxis: String, Codable, Sendable { case horizontal, vertical }

/// Where a dropped pane goes, relative to a slot: an edge splits it, the centre adds a tab.
public enum DockEdge: String, Codable, Sendable, CaseIterable {
    case left, right, top, bottom, center

    var axis: DockAxis? {
        switch self {
        case .left, .right: return .horizontal
        case .top, .bottom: return .vertical
        case .center: return nil
        }
    }
    var before: Bool { self == .left || self == .top }
}

/// The layout presets of the toolbar.
public enum DockPreset: String, Codable, Sendable, CaseIterable {
    case single, columns, grid, mainAndStack
}

/// A leaf: tabs of panes (pane ids, "namespace/name"), one of them selected.
public struct DockSlot: Codable, Equatable, Sendable {
    public var id: String
    public var tabs: [String]
    public var selected: String?

    public init(id: String = DockLayout.newID(), tabs: [String] = [], selected: String? = nil) {
        self.id = id
        self.tabs = tabs
        self.selected = selected ?? tabs.first
    }
}

/// A split: children side by side or stacked, each with a share of the space (shares sum to 1).
public struct DockSplit: Codable, Equatable, Sendable {
    public var id: String
    public var axis: DockAxis
    public var children: [DockNode]
    public var fractions: [Double]

    public init(id: String = DockLayout.newID(), axis: DockAxis, children: [DockNode], fractions: [Double]? = nil) {
        self.id = id
        self.axis = axis
        self.children = children
        self.fractions = fractions ?? Array(repeating: 1 / Double(max(children.count, 1)), count: children.count)
    }
}

public indirect enum DockNode: Codable, Equatable, Sendable {
    case split(DockSplit)
    case slot(DockSlot)

    /// The panes of this subtree, in reading order (left to right, top to bottom, tab order).
    public var panes: [String] {
        switch self {
        case .slot(let s): return s.tabs
        case .split(let s): return s.children.flatMap(\.panes)
        }
    }

    public var slots: [DockSlot] {
        switch self {
        case .slot(let s): return [s]
        case .split(let s): return s.children.flatMap(\.slots)
        }
    }
}

/// One namespace's workspace: the docked tree, the panes floating out of it, which slot has focus,
/// and where each pane was docked last (so docking it back, or its coming back, finds its place).
public struct DockLayout: Codable, Equatable, Sendable {
    public var root: DockNode?
    public var floating: [String]
    public var focused: String?
    public var home: [String: String]

    public static let minFraction = 0.1

    public init(root: DockNode? = nil, floating: [String] = [], focused: String? = nil, home: [String: String] = [:]) {
        self.root = root
        self.floating = floating
        self.focused = focused
        self.home = home
    }

    public static func newID() -> String { String(UUID().uuidString.lowercased().prefix(8)) }

    // MARK: reading

    public var docked: [String] { root?.panes ?? [] }
    public var slots: [DockSlot] { root?.slots ?? [] }
    /// On screen: docked or floating.
    public func contains(_ pane: String) -> Bool { docked.contains(pane) || floating.contains(pane) }
    public func isFloating(_ pane: String) -> Bool { floating.contains(pane) }
    public func slot(of pane: String) -> DockSlot? { slots.first { $0.tabs.contains(pane) } }
    public func slot(id: String) -> DockSlot? { slots.first { $0.id == id } }
    /// Is the pane the selected tab of its slot (drawn, not behind another tab)?
    public func isFront(_ pane: String) -> Bool { slot(of: pane)?.selected == pane }

    // MARK: changing

    /// Turn a pane on, or bring it forward: a docked pane's tab is selected, a floating pane stays
    /// floating, a pane not on screen docks where it was last, else in the focused slot.
    public mutating func show(_ pane: String) {
        if isFloating(pane) { return }
        if let s = slot(of: pane) {
            select(pane)
            focused = s.id
            return
        }
        if let h = home[pane], slot(id: h) != nil {
            insert(pane, at: h, edge: .center)
        } else if let f = focused, slot(id: f) != nil {
            insert(pane, at: f, edge: .center)
        } else if let first = slots.first {
            insert(pane, at: first.id, edge: .center)
        } else {
            let s = DockSlot(tabs: [pane])
            root = .slot(s)
            focused = s.id
            home[pane] = s.id
        }
    }

    /// Select a docked pane's tab.
    public mutating func select(_ pane: String) {
        root = root.map { Self.map($0) { s in
            var s = s
            if s.tabs.contains(pane) { s.selected = pane }
            return s
        } }
        if let s = slot(of: pane) { focused = s.id }
    }

    /// Put a pane next to (or into) a slot. It leaves wherever it was first (another slot, or
    /// floating). A slot that isn't there any more means the focused slot, or a new root.
    public mutating func insert(_ pane: String, at slotID: String, edge: DockEdge) {
        removeFromDock(pane)
        floating.removeAll { $0 == pane }
        guard let target = slot(id: slotID) ?? focused.flatMap({ slot(id: $0) }) ?? slots.first, let root else {
            let s = DockSlot(tabs: [pane])
            self.root = .slot(s)
            focused = s.id
            home[pane] = s.id
            return
        }
        if edge == .center {
            self.root = Self.map(root) { s in
                var s = s
                if s.id == target.id {
                    s.tabs.append(pane)
                    s.selected = pane
                }
                return s
            }
            focused = target.id
            home[pane] = target.id
            return
        }
        let fresh = DockSlot(tabs: [pane])
        self.root = Self.split(root, at: target.id, with: fresh, edge: edge)
        focused = fresh.id
        home[pane] = fresh.id
    }

    /// Turn a pane off: it leaves the dock (an empty slot goes, a split left with one child is
    /// replaced by it) and stops floating. Its home is kept.
    public mutating func remove(_ pane: String) {
        removeFromDock(pane)
        floating.removeAll { $0 == pane }
    }

    /// Take a docked pane out into its own floating window.
    public mutating func float(_ pane: String) {
        guard !isFloating(pane) else { return }
        if let s = slot(of: pane) { home[pane] = s.id }
        removeFromDock(pane)
        floating.append(pane)
    }

    /// Dock a floating pane again: where it was, else the focused slot. `at`/`edge` place it exactly.
    public mutating func dock(_ pane: String, at slotID: String? = nil, edge: DockEdge = .center) {
        floating.removeAll { $0 == pane }
        if let slotID { insert(pane, at: slotID, edge: edge) } else { show(pane) }
    }

    /// Change a split's shares (a divider was dragged). Each share is kept at `minFraction` or more.
    public mutating func resize(split id: String, fractions: [Double]) {
        root = root.map { Self.resize($0, id, fractions) }
    }

    /// Re-flow the docked panes, in reading order, into a preset's slots. Floating panes stay out.
    public mutating func apply(_ preset: DockPreset) {
        let panes = docked
        guard !panes.isEmpty else { return }
        func slot(_ ps: ArraySlice<String>) -> DockNode { .slot(DockSlot(tabs: Array(ps))) }
        func deal(_ n: Int) -> [[String]] {
            var out = Array(repeating: [String](), count: n)
            for (i, p) in panes.enumerated() { out[i % n].append(p) }
            return out.filter { !$0.isEmpty }
        }
        switch preset {
        case .single:
            root = slot(panes[...])
        case .columns:
            let cols = deal(2)
            root = cols.count == 1 ? slot(cols[0][...]) : .split(DockSplit(axis: .horizontal, children: cols.map { slot($0[...]) }))
        case .grid:
            let cells = deal(4)
            if cells.count <= 2 {
                root = cells.count == 1 ? slot(cells[0][...]) : .split(DockSplit(axis: .horizontal, children: cells.map { slot($0[...]) }))
            } else {
                let top = Array(cells.prefix(2)), bottom = Array(cells.dropFirst(2))
                func row(_ r: [[String]]) -> DockNode {
                    r.count == 1 ? slot(r[0][...]) : .split(DockSplit(axis: .horizontal, children: r.map { slot($0[...]) }))
                }
                root = .split(DockSplit(axis: .vertical, children: [row(top), row(bottom)]))
            }
        case .mainAndStack:
            if panes.count == 1 { root = slot(panes[...]); break }
            let rest = Array(panes.dropFirst())
            // at most three stacked slots; the rest become tabs of the last one
            var stack = rest.prefix(2).map { [$0] }
            if rest.count > 2 { stack.append(Array(rest.dropFirst(2))) }
            let right: DockNode = stack.count == 1 ? slot(stack[0][...])
                : .split(DockSplit(axis: .vertical, children: stack.map { slot($0[...]) }))
            root = .split(DockSplit(axis: .horizontal, children: [slot(panes[..<1]), right], fractions: [0.62, 0.38]))
        }
        for s in slots { for p in s.tabs { home[p] = s.id } }
        focused = slots.first?.id
    }

    /// What is drawn: the tree with only the panes there are now. A slot with none goes, and a
    /// split left with one child is replaced by it; a selected tab that isn't there moves to one that is.
    public func pruned(present: Set<String>) -> DockNode? {
        root.flatMap { Self.prune($0, present) }
    }

    /// Floating panes that exist now.
    public func floatingPresent(_ present: Set<String>) -> [String] { floating.filter(present.contains) }

    // MARK: tree helpers

    private mutating func removeFromDock(_ pane: String) {
        guard let r = root else { return }
        root = Self.prune(r, Set(r.panes).subtracting([pane]))
        if let f = focused, slot(id: f) == nil { focused = slots.first?.id }
    }

    static func map(_ n: DockNode, _ f: (DockSlot) -> DockSlot) -> DockNode {
        switch n {
        case .slot(let s): return .slot(f(s))
        case .split(var s):
            s.children = s.children.map { map($0, f) }
            return .split(s)
        }
    }

    static func prune(_ n: DockNode, _ keep: Set<String>) -> DockNode? {
        switch n {
        case .slot(var s):
            s.tabs = s.tabs.filter(keep.contains)
            if s.tabs.isEmpty { return nil }
            if let sel = s.selected, !s.tabs.contains(sel) { s.selected = s.tabs.first }
            if s.selected == nil { s.selected = s.tabs.first }
            return .slot(s)
        case .split(var s):
            var kids: [DockNode] = [], fr: [Double] = []
            for (k, f) in zip(s.children, s.fractions) {
                if let k = prune(k, keep) { kids.append(k); fr.append(f) }
            }
            if kids.isEmpty { return nil }
            if kids.count == 1 { return kids[0] }
            s.children = kids
            s.fractions = normalize(fr)
            return .split(s)
        }
    }

    /// Split the target slot: the new slot goes before or after it on the edge's axis. When the
    /// slot's parent already splits on that axis, the new slot becomes a sibling and takes half the
    /// target's share; otherwise the slot is replaced by a new split of the two.
    static func split(_ n: DockNode, at target: String, with fresh: DockSlot, edge: DockEdge) -> DockNode {
        guard let axis = edge.axis else { return n }
        switch n {
        case .slot(let s) where s.id == target:
            let kids: [DockNode] = edge.before ? [.slot(fresh), .slot(s)] : [.slot(s), .slot(fresh)]
            return .split(DockSplit(axis: axis, children: kids))
        case .slot:
            return n
        case .split(var s):
            if s.axis == axis, let i = s.children.firstIndex(where: { if case .slot(let c) = $0 { return c.id == target }; return false }) {
                let half = s.fractions[i] / 2
                s.fractions[i] = half
                let at = edge.before ? i : i + 1
                s.children.insert(.slot(fresh), at: at)
                s.fractions.insert(half, at: at)
                return .split(s)
            }
            s.children = s.children.map { split($0, at: target, with: fresh, edge: edge) }
            return .split(s)
        }
    }

    static func resize(_ n: DockNode, _ id: String, _ fractions: [Double]) -> DockNode {
        switch n {
        case .slot: return n
        case .split(var s):
            if s.id == id, fractions.count == s.children.count {
                s.fractions = clamp(fractions)
            } else {
                s.children = s.children.map { resize($0, id, fractions) }
            }
            return .split(s)
        }
    }

    static func normalize(_ f: [Double]) -> [Double] {
        let sum = f.reduce(0, +)
        guard sum > 0 else { return Array(repeating: 1 / Double(max(f.count, 1)), count: f.count) }
        return f.map { $0 / sum }
    }

    /// Shares that sum to 1 with each at least `minFraction` (when that's possible).
    static func clamp(_ f: [Double]) -> [Double] {
        var f = normalize(f.map { max($0, 0) })
        guard Double(f.count) * minFraction <= 1 else { return normalize(Array(repeating: 1, count: f.count)) }
        for _ in 0..<f.count {
            let low = f.indices.filter { f[$0] < minFraction }
            if low.isEmpty { break }
            let need = low.reduce(0) { $0 + (minFraction - f[$1]) }
            for i in low { f[i] = minFraction }
            let rich = f.indices.filter { !low.contains($0) }
            let spare = rich.reduce(0) { $0 + f[$1] }
            for i in rich { f[i] -= need * f[i] / spare }
        }
        return normalize(f)
    }
}

/// The workspaces of every cluster and namespace, kept as JSON (0600) in the app's support folder.
@MainActor
public final class WorkspaceFile {
    public let file: URL?
    public private(set) var layouts: [String: DockLayout] = [:]
    private var pending: DispatchWorkItem?

    /// `file: nil` keeps everything in memory (tests that don't care).
    public init(file: URL?) {
        self.file = file
        if let file, let d = try? Data(contentsOf: file), let l = try? JSONDecoder().decode([String: DockLayout].self, from: d) {
            layouts = l
        }
    }

    public func layout(_ key: String) -> DockLayout { layouts[key] ?? DockLayout() }

    public func set(_ key: String, _ l: DockLayout) {
        layouts[key] = l
        guard file != nil else { return }
        pending?.cancel()
        let w = DispatchWorkItem { [weak self] in MainActor.assumeIsolated { self?.saveNow() } }
        pending = w
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4, execute: w)
    }

    public func saveNow() {
        pending?.cancel()
        pending = nil
        guard let file else { return }
        try? FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        guard let d = try? JSONEncoder().encode(layouts) else { return }
        FileManager.default.createFile(atPath: file.path, contents: nil, attributes: [.posixPermissions: 0o600])
        try? d.write(to: file, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
}
