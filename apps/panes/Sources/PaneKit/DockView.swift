import AppKit
import SwiftUI

/// A pane being dragged inside the app: from a tab or a sidebar row, to a slot's edge or centre,
/// the empty dock, or out of the window (where it floats). The app follows the mouse itself; no
/// pasteboard is used, so nothing but the app's own pane ids is ever "dropped", and nothing at all
/// can be dropped into the dock from outside.
@MainActor
public final class DockDragState: ObservableObject {
    /// The pane being dragged, and where it would land now.
    @Published public private(set) var pane: String?
    @Published public private(set) var hover: (slot: String, edge: DockEdge)?
    @Published public private(set) var overEmpty = false
    /// Each slot's frame, and the empty dock's, in the window's coordinates (SwiftUI's global space).
    var slots: [String: CGRect] = [:]
    var empty: CGRect?
    /// The workspace window: a drag released outside it floats the pane.
    weak var window: NSWindow?

    public enum Landing: Equatable {
        case slot(String, DockEdge)
        case empty
        case outside(NSPoint)
        case nowhere
    }

    public init() {}

    func move(_ pane: String, to p: CGPoint) {
        self.pane = pane
        if let (id, r) = slots.first(where: { $0.value.contains(p) }) {
            hover = (id, DockDrop.edge(for: CGPoint(x: p.x - r.minX, y: p.y - r.minY), in: r.size))
            overEmpty = false
        } else {
            hover = nil
            overEmpty = empty?.contains(p) ?? false
        }
    }

    /// Where a drag released at `p` (window coordinates; `mouse` on screen) lands.
    func land(at p: CGPoint, mouse: NSPoint) -> Landing {
        defer { pane = nil; hover = nil; overEmpty = false }
        if let w = window, !w.frame.contains(mouse) { return .outside(mouse) }
        if let (id, r) = slots.first(where: { $0.value.contains(p) }) {
            return .slot(id, DockDrop.edge(for: CGPoint(x: p.x - r.minX, y: p.y - r.minY), in: r.size))
        }
        if empty?.contains(p) ?? false { return .empty }
        return .nowhere
    }
}

extension View {
    /// Click to `onClick`; drag to place the pane in the dock, or out of the window to float it.
    public func paneDrag(_ id: String, drag: DockDragState, store: PaneStore, onClick: @escaping () -> Void,
                         onFloat: @escaping (String, NSPoint?) -> Void) -> some View {
        contentShape(Rectangle())
            .gesture(DragGesture(minimumDistance: 5, coordinateSpace: .global)
                .onChanged { v in drag.move(id, to: v.location) }
                .onEnded { v in
                    switch drag.land(at: v.location, mouse: NSEvent.mouseLocation) {
                    case .slot(let slot, let edge): store.place(id, at: slot, edge: edge)
                    case .empty: store.show(id)
                    case .outside(let p):
                        if !store.layout.contains(id) { store.setEnabled(id, true) }
                        if store.layout.isFloating(id) { store.dock(id) } // a floating pane dragged again: start from the dock
                        onFloat(id, p)
                    case .nowhere: break
                    }
                })
            .onTapGesture(perform: onClick)
    }
}

/// Tells the drag state which window the dock is in.
struct WindowReader: NSViewRepresentable {
    let drag: DockDragState
    func makeNSView(context: Context) -> NSView { Reader(drag: drag) }
    func updateNSView(_ v: NSView, context: Context) {}
    final class Reader: NSView {
        let drag: DockDragState
        init(drag: DockDragState) { self.drag = drag; super.init(frame: .zero) }
        @available(*, unavailable) required init?(coder: NSCoder) { fatalError() }
        override func viewDidMoveToWindow() { MainActor.assumeIsolated { drag.window = window } }
        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }
}

struct SlotFramesKey: PreferenceKey {
    static let defaultValue: [String: CGRect] = [:]
    static func reduce(value: inout [String: CGRect], nextValue: () -> [String: CGRect]) { value.merge(nextValue()) { $1 } }
}

extension DockNode {
    var id: String {
        switch self {
        case .slot(let s): return s.id
        case .split(let s): return s.id
        }
    }
}

/// Which part of a slot a drop at `point` means: within a quarter of an edge, that edge (a split);
/// the middle, the centre (a tab).
public enum DockDrop {
    public static func edge(for point: CGPoint, in size: CGSize) -> DockEdge {
        guard size.width > 0, size.height > 0 else { return .center }
        let x = point.x / size.width, y = point.y / size.height // SwiftUI: y grows downwards
        let d: [(DockEdge, CGFloat)] = [(.left, x), (.right, 1 - x), (.top, y), (.bottom, 1 - y)]
        let near = d.min { $0.1 < $1.1 }!
        return near.1 < 0.25 ? near.0 : .center
    }
}

/// The docked panes: the layout tree of the current namespace, as drawn (only the panes there are).
/// `onFloat` takes a pane out into its own window, at a screen point when a drag ended outside.
public struct DockView: View {
    @ObservedObject var store: PaneStore
    @ObservedObject var drag: DockDragState
    let onFloat: (String, NSPoint?) -> Void

    public init(store: PaneStore, drag: DockDragState, onFloat: @escaping (String, NSPoint?) -> Void) {
        self.store = store
        self.drag = drag
        self.onFloat = onFloat
    }

    public var body: some View {
        Group {
            if let tree = store.dockTree {
                DockNodeView(store: store, drag: drag, node: tree, onFloat: onFloat)
                    .onPreferenceChange(SlotFramesKey.self) { f in MainActor.assumeIsolated { drag.slots = f; drag.empty = nil } }
            } else {
                VStack(spacing: 6) {
                    Image(systemName: "rectangle.split.2x1").font(.system(size: 26)).foregroundStyle(.tertiary)
                    Text(store.panes.isEmpty ? "No panes here yet." : "Click a pane in the sidebar, or drag it here.")
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(RoundedRectangle(cornerRadius: 10).strokeBorder(drag.overEmpty ? Color.accentColor : .clear, lineWidth: 2))
                .background(GeometryReader { g in
                    Color.clear.onAppear { drag.empty = g.frame(in: .global); drag.slots = [:] }
                        .onChange(of: g.frame(in: .global)) { _, r in drag.empty = r }
                })
            }
        }
        .padding(6)
        .background(WindowReader(drag: drag))
    }
}

/// One node: a split or a slot. Type-erased, since the tree is recursive.
struct DockNodeView: View {
    @ObservedObject var store: PaneStore
    let drag: DockDragState
    let node: DockNode
    let onFloat: (String, NSPoint?) -> Void

    var body: some View {
        switch node {
        case .slot(let s):
            AnyView(DockSlotView(store: store, drag: drag, slot: s, onFloat: onFloat))
        case .split(let s):
            AnyView(DockSplitView(store: store, drag: drag, split: s, onFloat: onFloat))
        }
    }
}

/// Children side by side or stacked, with dividers the person drags.
struct DockSplitView: View {
    @ObservedObject var store: PaneStore
    let drag: DockDragState
    let split: DockSplit
    let onFloat: (String, NSPoint?) -> Void
    @State private var live: [Double]?
    static let divider: CGFloat = 6

    var body: some View {
        GeometryReader { g in
            let horizontal = split.axis == .horizontal
            let total = horizontal ? g.size.width : g.size.height
            let avail = max(total - Self.divider * CGFloat(split.children.count - 1), 1)
            let fr = live ?? split.fractions
            let stack = ForEach(Array(split.children.enumerated()), id: \.element.id) { i, child in
                DockNodeView(store: store, drag: drag, node: child, onFloat: onFloat)
                    .frame(width: horizontal ? avail * fr[i] : nil, height: horizontal ? nil : avail * fr[i])
                if i < split.children.count - 1 {
                    handle(i, horizontal: horizontal, avail: avail)
                }
            }
            if horizontal { HStack(spacing: 0) { stack } } else { VStack(spacing: 0) { stack } }
        }
    }

    func handle(_ i: Int, horizontal: Bool, avail: CGFloat) -> some View {
        Rectangle().fill(Color.clear)
            .frame(width: horizontal ? Self.divider : nil, height: horizontal ? nil : Self.divider)
            .overlay(Rectangle().fill(Color.secondary.opacity(0.25)).frame(width: horizontal ? 1 : nil, height: horizontal ? nil : 1))
            .contentShape(Rectangle())
            .onHover { inside in
                if inside { (horizontal ? NSCursor.resizeLeftRight : NSCursor.resizeUpDown).push() } else { NSCursor.pop() }
            }
            .gesture(DragGesture(minimumDistance: 1, coordinateSpace: .global)
                .onChanged { v in
                    var f = split.fractions
                    let d = Double((horizontal ? v.translation.width : v.translation.height) / avail)
                    let moved = min(max(d, DockLayout.minFraction - f[i]), f[i + 1] - DockLayout.minFraction)
                    f[i] += moved
                    f[i + 1] -= moved
                    live = f
                }
                .onEnded { _ in
                    if let live { store.resize(split: split.id, fractions: live) }
                    live = nil
                })
    }
}

/// A slot: a tab bar and the selected pane, framed by the client. Every tab's pane stays in the
/// window (the others are see-through and take no clicks), so an HTML pane behind a tab keeps
/// running, doesn't reload, and answers its watchdog.
struct DockSlotView: View {
    @ObservedObject var store: PaneStore
    @ObservedObject var drag: DockDragState
    let slot: DockSlot
    let onFloat: (String, NSPoint?) -> Void
    @State private var size: CGSize = .zero

    var target: DockEdge? { drag.hover?.slot == slot.id ? drag.hover?.edge : nil }

    var focused: Bool { store.layout.focused == slot.id }

    var body: some View {
        VStack(spacing: 0) {
            tabBar
            ZStack {
                ForEach(slot.tabs, id: \.self) { id in
                    if let p = store.panes[id] {
                        cell(p)
                            .opacity(id == slot.selected ? 1 : 0)
                            .allowsHitTesting(id == slot.selected)
                            .accessibilityHidden(id != slot.selected)
                    }
                }
            }
        }
        .background(GeometryReader { g in
            Color.clear.onAppear { size = g.size }.onChange(of: g.size) { _, s in size = s }
                .preference(key: SlotFramesKey.self, value: [slot.id: g.frame(in: .global)])
        })
        .overlay { highlight(size).allowsHitTesting(false) }
    }

    var tabBar: some View {
        HStack(spacing: 2) {
            ForEach(slot.tabs, id: \.self) { id in
                if let p = store.panes[id] { tab(p) }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 4).padding(.top, 3)
        .frame(height: 26)
        .overlay(alignment: .top) { Rectangle().fill(focused ? Color.accentColor.opacity(0.7) : .clear).frame(height: 2) }
    }

    func tab(_ p: Pane) -> some View {
        let ident = store.identity(p)
        let selected = p.id == slot.selected
        let needs = p.spec.state == "needs-you"
        return HStack(spacing: 4) {
            HStack(spacing: 5) {
                Circle().fill(ident.rim).frame(width: 7, height: 7)
                Text(verbatim: ident.silo + " · " + PlainText.clean(p.spec.pane, max: 40))
                    .font(.system(size: 11, weight: selected ? .semibold : .regular)).lineLimit(1)
                if needs { Image(systemName: "flag.fill").font(.system(size: 8)).foregroundStyle(Brand.amber) }
            }
            .padding(.leading, 8).padding(.vertical, 3)
            .fixedSize()
            .paneDrag(p.id, drag: drag, store: store, onClick: { store.select(p.id) }, onFloat: onFloat)
            Button { store.setEnabled(p.id, false) } label: { Image(systemName: "xmark").font(.system(size: 8, weight: .bold)) }
                .buttonStyle(.plain).foregroundStyle(.secondary).help("Turn this pane off")
                .padding(.trailing, 6)
        }
        .background(RoundedRectangle(cornerRadius: 6).fill(needs ? Brand.amber.opacity(0.28) : selected ? Color.secondary.opacity(0.18) : .clear))
        .help(ident.silo + " · " + PlainText.clean(p.spec.pane, max: 60) + " · " + ident.namespace)
    }

    func cell(_ p: Pane) -> some View {
        let ident = store.identity(p)
        return PaneFrame(identity: ident, paneName: PlainText.clean(p.spec.pane, max: 60), stale: p.isStale(now: store.now),
                         needsYou: p.spec.state == "needs-you",
                         trailing: AnyView(HStack(spacing: 8) {
                             Button { onFloat(p.id, nil) } label: {
                                 Image(systemName: "macwindow.on.rectangle").font(.system(size: 9.5, weight: .bold))
                             }.buttonStyle(.plain).foregroundStyle(.secondary).help("Float this pane in its own window")
                             Button { store.setEnabled(p.id, false) } label: {
                                 Image(systemName: "xmark").font(.system(size: 9, weight: .bold))
                             }.buttonStyle(.plain).foregroundStyle(.secondary).help("Turn this pane off")
                         })) {
            if p.isHTML, let c = store.controllers[p.id] {
                HTMLPaneSlot(controller: c)
            } else {
                StatusPaneView(spec: p.spec, rim: ident.rim)
            }
        }
        .padding(.top, 3)
    }

    @ViewBuilder func highlight(_ size: CGSize) -> some View {
        if let t = target {
            let r: CGRect = switch t {
            case .left: CGRect(x: 0, y: 0, width: size.width / 2, height: size.height)
            case .right: CGRect(x: size.width / 2, y: 0, width: size.width / 2, height: size.height)
            case .top: CGRect(x: 0, y: 0, width: size.width, height: size.height / 2)
            case .bottom: CGRect(x: 0, y: size.height / 2, width: size.width, height: size.height / 2)
            case .center: CGRect(origin: .zero, size: size)
            }
            RoundedRectangle(cornerRadius: 10).fill(Color.accentColor.opacity(0.18))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.accentColor, lineWidth: 2))
                .frame(width: r.width, height: r.height).position(x: r.midX, y: r.midY)
        }
    }
}
