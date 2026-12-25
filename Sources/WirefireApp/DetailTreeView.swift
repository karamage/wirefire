import AppKit
import SwiftUI
import WireCore

/// The decoded fields of one packet as a tree. Selecting a line highlights its bytes.
struct DetailTreeView: NSViewRepresentable {
    let session: CaptureSession
    let fontSize: Double

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let outline = DetailOutlineView(), scroll = NSScrollView()
        let column = NSTableColumn(identifier: .init("field"))
        column.resizingMask = .autoresizingMask
        outline.addTableColumn(column)
        outline.outlineTableColumn = column
        outline.headerView = nil
        outline.style = .fullWidth
        outline.indentationPerLevel = 14
        outline.dataSource = context.coordinator
        outline.delegate = context.coordinator
        outline.setAccessibilityLabel(String(localized: "Packet details"))
        let menu = NSMenu()
        menu.delegate = context.coordinator
        outline.menu = menu
        outline.coordinator = context.coordinator
        context.coordinator.outline = outline
        scroll.documentView = outline
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) { context.coordinator.update(self) }

    final class Item {
        let index: Int
        var children: [Item] = []
        init(_ index: Int) { self.index = index }
    }

    @MainActor
    final class Coordinator: NSObject, NSOutlineViewDataSource, NSOutlineViewDelegate, NSMenuDelegate {
        weak var outline: NSOutlineView?
        private var session: CaptureSession?
        private var dissection: Dissection?
        private var items: [Item] = [], roots: [Item] = []
        private var frame: UInt32?, nodeCount = -1, generation = -1, fontSize = 0.0, isUpdating = false
        /// Remembered by field, so that stepping through packets keeps the same layers open.
        private var expanded: Set<Int32> = []
        private var collapsed: Set<Int32> = []

        func update(_ view: DetailTreeView) {
            session = view.session
            guard let outline else { return }
            isUpdating = true
            defer { isUpdating = false }
            let s = view.session, d = s.dissection
            if frame != s.selectedFrame || nodeCount != d?.nodes.count ?? 0 || generation != s.listGeneration || fontSize != view.fontSize {
                (frame, nodeCount, generation, fontSize) = (s.selectedFrame, d?.nodes.count ?? 0, s.listGeneration, view.fontSize)
                dissection = d
                build(d?.nodes ?? [])
                outline.rowHeight = ceil(fontSize * 1.6)
                outline.reloadData()
                let innermost = roots.last { d?.nodes[$0.index].def.type == .proto }
                func open(_ item: Item, isInnermost: Bool) {
                    guard !item.children.isEmpty, let id = d?.nodes[item.index].def.id else { return }
                    if expanded.contains(id) || (isInnermost && !collapsed.contains(id)) { outline.expandItem(item) }
                    for child in item.children { open(child, isInnermost: false) }
                }
                for item in roots { open(item, isInnermost: item === innermost) }
            }
            if let node = s.selectedNode, items.indices.contains(node) {
                reveal(node)
                let row = outline.row(forItem: items[node])
                if row >= 0, outline.selectedRow != row {
                    outline.selectRowIndexes([row], byExtendingSelection: false)
                    outline.scrollRowToVisible(row)
                }
            } else if outline.selectedRow >= 0 {
                outline.deselectAll(nil)
            }
        }

        private func build(_ nodes: [FieldNode]) {
            items = nodes.indices.map(Item.init)
            roots = []
            var stack: [Item] = []
            for (item, node) in zip(items, nodes) {
                stack.removeLast(max(0, stack.count - Int(node.depth)))
                if let parent = stack.last { parent.children.append(item) } else { roots.append(item) }
                stack.append(item)
            }
        }

        private func reveal(_ node: Int) {
            func path(_ list: [Item]) -> [Item]? {
                // Children follow their parent in index order, so only the last candidate can contain the node.
                guard let item = list.last(where: { $0.index <= node }) else { return nil }
                return item.index == node ? [] : path(item.children).map { [item] + $0 }
            }
            for item in path(roots) ?? [] { outline?.expandItem(item) }
        }

        func outlineView(_ v: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int { (item as? Item)?.children.count ?? roots.count }
        func outlineView(_ v: NSOutlineView, child index: Int, ofItem item: Any?) -> Any { (item as? Item)?.children[index] ?? roots[index] }
        func outlineView(_ v: NSOutlineView, isItemExpandable item: Any) -> Bool { (item as? Item)?.children.isEmpty == false }

        func outlineView(_ v: NSOutlineView, viewFor column: NSTableColumn?, item: Any) -> NSView? {
            guard let item = item as? Item, let dissection else { return nil }
            let id = NSUserInterfaceItemIdentifier("field")
            let label = v.makeView(withIdentifier: id, owner: nil) as? NSTextField ?? {
                let l = NSTextField(labelWithString: "")
                l.identifier = id
                l.lineBreakMode = .byTruncatingTail
                l.usesSingleLineMode = true
                return l
            }()
            let node = dissection.nodes[item.index], text = dissection.text(of: node), isLayer = node.depth == 0 && node.def.type == .proto
            label.stringValue = text.count > 600 ? String(text.prefix(600)) + "…" : text
            label.font = isLayer ? .systemFont(ofSize: fontSize, weight: .semibold) : .monospacedDigitSystemFont(ofSize: fontSize, weight: .regular)
            label.textColor = switch node.severity {
            case .error?: .systemRed
            case .warning?: .systemOrange
            default: text.hasPrefix("[") ? .secondaryLabelColor : .labelColor
            }
            label.toolTip = text.count > 80 ? String(text.prefix(2000)) : nil
            return label
        }

        func outlineViewSelectionDidChange(_ notification: Notification) {
            guard !isUpdating, let outline else { return }
            session?.selectedNode = (outline.item(atRow: outline.selectedRow) as? Item)?.index
        }

        func outlineViewItemDidExpand(_ n: Notification) { remember(n, isExpanded: true) }
        func outlineViewItemDidCollapse(_ n: Notification) { remember(n, isExpanded: false) }

        private func remember(_ n: Notification, isExpanded: Bool) {
            guard !isUpdating, let item = n.userInfo?["NSObject"] as? Item, let id = dissection?.nodes[item.index].def.id else { return }
            if isExpanded { expanded.insert(id); collapsed.remove(id) } else { expanded.remove(id); collapsed.insert(id) }
        }

        func copySelection() {
            guard let outline, let dissection else { return }
            let lines = outline.selectedRowIndexes.compactMap { outline.item(atRow: $0) as? Item }.map { dissection.text(of: dissection.nodes[$0.index]) }
            NSPasteboard.copy(lines.joined(separator: "\n"))
        }

        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let outline, let session, let d = dissection, let item = outline.item(atRow: outline.clickedRow) as? Item else { return }
            outline.selectRowIndexes([outline.clickedRow], byExtendingSelection: false)
            let node = d.nodes[item.index], expression = d.filterExpression(for: node)
            if (try? DisplayFilter(expression)) != nil {
                let short = expression.count > 70 ? String(expression.prefix(70)) + "…" : expression
                menu.addItem(ActionItem(String(localized: "Filter: \(short)")) { session.setFilter(expression) })
                if session.filter != nil { menu.addItem(ActionItem(String(localized: "Add to Filter: && \(short)")) { session.setFilter(expression, combining: "&&") }) }
                menu.addItem(ActionItem(String(localized: "Hide These: !(\(short))")) { session.setFilter("!(\(expression))", combining: session.filter == nil ? nil : "&&") })
                menu.addItem(.separator())
                menu.addItem(ActionItem(String(localized: "Copy Filter Name: \(node.def.abbrev)")) { NSPasteboard.copy(node.def.abbrev) })
            }
            menu.addItem(ActionItem(String(localized: "Copy Line")) { NSPasteboard.copy(d.text(of: node)) })
            menu.addItem(ActionItem(String(localized: "Copy Value")) { NSPasteboard.copy(d.valueText(of: node)) })
            if node.length > 0 { menu.addItem(ActionItem(String(localized: "Copy Bytes as Hex")) { NSPasteboard.copy(Hex.string(d.bytes(of: node))) }) }
            if item.children.isEmpty { return }
            menu.addItem(.separator())
            menu.addItem(ActionItem(String(localized: "Expand All")) { outline.expandItem(item, expandChildren: true) })
            menu.addItem(ActionItem(String(localized: "Collapse All")) { outline.collapseItem(item, collapseChildren: true) })
        }
    }
}

private final class DetailOutlineView: NSOutlineView {
    weak var coordinator: DetailTreeView.Coordinator?

    @objc func copy(_ sender: Any?) { coordinator?.copySelection() }
}
