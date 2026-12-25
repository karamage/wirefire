import AppKit
import SwiftUI
import WireCore

/// The packet list. NSTableView only builds visible rows, so millions of packets scroll smoothly.
struct PacketListView: NSViewRepresentable {
    let session: CaptureSession
    let ui: WindowState
    let timeFormat: TimeFormat
    let fontSize: Double
    let showsNames: Bool

    enum Column: String, CaseIterable {
        case number, time, source, destination, proto, length, process, info

        var title: String {
            switch self {
            case .number: return String(localized: "No.")
            case .time: return String(localized: "Time")
            case .source: return String(localized: "Source")
            case .destination: return String(localized: "Destination")
            case .proto: return String(localized: "Protocol")
            case .length: return String(localized: "Length")
            case .process: return String(localized: "Process")
            case .info: return String(localized: "Info")
            }
        }

        var width: CGFloat {
            switch self {
            case .number: return 62
            case .time: return 92
            case .source, .destination: return 170
            case .proto: return 86
            case .length: return 58
            case .process: return 110
            case .info: return 520
            }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSScrollView {
        let table = PacketTableView(), scroll = NSScrollView()
        for column in Column.allCases {
            let c = NSTableColumn(identifier: .init(column.rawValue))
            c.title = column.title
            c.width = column.width
            c.minWidth = 40
            if column == .number || column == .length { c.headerCell.alignment = .right }
            table.addTableColumn(c)
        }
        table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        table.style = .fullWidth
        table.usesAlternatingRowBackgroundColors = false
        table.intercellSpacing = NSSize(width: 8, height: 0)
        table.allowsMultipleSelection = true
        table.allowsColumnReordering = true
        table.autosaveName = "packets"
        table.autosaveTableColumns = true
        table.dataSource = context.coordinator
        table.delegate = context.coordinator
        table.doubleAction = #selector(Coordinator.doubleClicked)
        table.target = context.coordinator
        table.setAccessibilityLabel(String(localized: "Packets"))
        let menu = NSMenu()
        menu.delegate = context.coordinator
        table.menu = menu
        context.coordinator.table = table
        table.coordinator = context.coordinator
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.update(self)
    }

    @MainActor
    final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate, NSMenuDelegate {
        weak var table: NSTableView?
        private var parent: PacketListView?
        private var count = 0, generation = -1, reveals = 0, style = "", isUpdating = false
        private var font = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .regular)

        private var session: CaptureSession? { parent?.session }

        func update(_ new: PacketListView) {
            parent = new
            guard let table else { return }
            isUpdating = true
            defer { isUpdating = false }
            let s = new.session, newStyle = "\(new.timeFormat)|\(new.fontSize)|\(new.showsNames)"
            let isReplaced = generation != s.listGeneration || newStyle != style || s.visibleCount < count
            if newStyle != style {
                font = .monospacedDigitSystemFont(ofSize: new.fontSize, weight: .regular)
                table.rowHeight = ceil(new.fontSize * 1.7)
                style = newStyle
            }
            generation = s.listGeneration
            let grew = s.visibleCount > count
            count = s.visibleCount
            if isReplaced { table.reloadData() } else if grew { table.noteNumberOfRowsChanged() }

            let isRevealed = reveals != s.revealCount
            reveals = s.revealCount
            if let frame = s.selectedFrame, let row = s.row(of: frame) {
                if !table.selectedRowIndexes.contains(row) { table.selectRowIndexes([row], byExtendingSelection: false) }
                if isRevealed || isReplaced { center(row) }
            } else if table.selectedRow >= 0 {
                table.deselectAll(nil)
            }
            if s.followsTail, s.isCapturing, grew { table.scrollRowToVisible(count - 1) }
        }

        private func center(_ row: Int) {
            guard let table, let clip = table.enclosingScrollView?.contentView else { return }
            let visible = table.rows(in: table.visibleRect)
            if visible.length > 2, NSLocationInRange(row, NSRange(location: visible.location + 1, length: visible.length - 2)) { return }
            let rect = table.rect(ofRow: row), header = table.headerView?.frame.height ?? 0
            let y = min(max(-header, rect.midY - clip.bounds.height / 2), max(-header, table.frame.height - clip.bounds.height))
            clip.scroll(to: NSPoint(x: clip.bounds.minX, y: y))
            table.enclosingScrollView?.reflectScrolledClipView(clip)
        }

        // MARK: Rows

        func numberOfRows(in tableView: NSTableView) -> Int { count }

        private func record(_ row: Int) -> PacketRecord? {
            guard let session, row >= 0, row < session.visibleCount else { return nil }
            return session.snapshot.packets[session.packetIndex(row: row)]
        }

        func tableView(_ tableView: NSTableView, viewFor column: NSTableColumn?, row: Int) -> NSView? {
            guard let parent, let session, let id = column?.identifier, let kind = Column(rawValue: id.rawValue), let r = record(row) else { return nil }
            let cell = tableView.makeView(withIdentifier: id, owner: nil) as? PacketCell ?? PacketCell(id, isTrailing: kind == .number || kind == .length)
            let names = parent.showsNames ? session.snapshot.names : [:]
            var tint: NSColor?, color = NSColor.labelColor, tip: String?
            let text: String
            switch kind {
            case .number:
                text = String(r.number)
                color = .secondaryLabelColor
            case .time:
                let i = session.packetIndex(row: row)
                text = parent.timeFormat.text(r.time, start: session.snapshot.environment.startTime, previous: row > 0 && i > 0 ? record(row - 1)?.time : nil)
                color = .secondaryLabelColor
            case .source, .destination:
                let address = kind == .source ? r.source : r.destination
                text = names[address] ?? address.description
                tip = names[address] == nil ? nil : address.description
            case .proto:
                text = r.proto.rawValue
                tint = r.proto.family.nsColor
            case .length: text = String(r.originalLength)
            case .process:
                let p = session.snapshot.process(of: r)
                text = p?.name ?? ""
                tip = p.map { "\($0.name) (\($0.pid))" }
            case .info: text = r.info
            }
            cell.show(text, font: font, color: color, tint: tint, tip: tip)
            return cell
        }

        func tableView(_ tableView: NSTableView, rowViewForRow row: Int) -> NSTableRowView? {
            let view = tableView.makeView(withIdentifier: .init("row"), owner: nil) as? PacketRowView ?? PacketRowView()
            view.identifier = .init("row")
            view.tint = record(row).flatMap(Self.tint)
            return view
        }

        /// Only trouble gets a row color; the protocol badge already carries the rest.
        private static func tint(_ r: PacketRecord) -> NSColor? {
            if r.tcpFlags.contains(.rst) { return .systemRed.withAlphaComponent(0.14) }
            switch r.severity {
            case .error?: return .systemRed.withAlphaComponent(0.14)
            case .warning?: return .systemOrange.withAlphaComponent(0.13)
            default: return r.tcpAnalysis.isDisjoint(with: .problems) ? nil : .systemOrange.withAlphaComponent(0.13)
            }
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !isUpdating, let table, let session else { return }
            let frame = record(table.selectedRow)?.number
            if frame != nil { session.followsTail = false }
            session.select(frame: frame)
        }

        @objc func doubleClicked() {
            guard let table, table.clickedRow >= 0, let session, let flow = session.selectedFlow, flow.transport == .tcp || flow.transport == .udp else { return }
            parent?.ui.sheet = .stream(flow)
        }

        // MARK: Copy and context menu

        func copySelection() {
            guard let table, let session else { return }
            // Joining millions of lines would freeze the app; exporting to a file has no such limit.
            let rows = table.selectedRowIndexes.prefix(50_000)
            NSPasteboard.copy(rows.compactMap(record).map { PacketExport.summaryLine($0, in: session.snapshot) }.joined(separator: "\n"))
        }

        func menuNeedsUpdate(_ menu: NSMenu) {
            menu.removeAllItems()
            guard let table, let session, let r = record(table.clickedRow) else { return }
            if !table.selectedRowIndexes.contains(table.clickedRow) { table.selectRowIndexes([table.clickedRow], byExtendingSelection: false) }
            let snapshot = session.snapshot
            if table.clickedColumn >= 0, let column = Column(rawValue: table.tableColumns[table.clickedColumn].identifier.rawValue),
               let text = Self.filter(column, r, snapshot) {
                menu.addItem(ActionItem(String(localized: "Filter: \(text)")) { session.setFilter(text) })
                if session.filter != nil { menu.addItem(ActionItem(String(localized: "Add to Filter: && \(text)")) { session.setFilter(text, combining: "&&") }) }
                menu.addItem(ActionItem(String(localized: "Hide These: !(\(text))")) { session.setFilter("!(\(text))", combining: session.filter == nil ? nil : "&&") })
                menu.addItem(.separator())
            }
            if r.flow >= 0, snapshot.flows.indices.contains(Int(r.flow)) {
                let flow = snapshot.flows[Int(r.flow)]
                menu.addItem(ActionItem(String(localized: "Show Only This Conversation")) { session.setFilter(CaptureSession.filter(for: flow)) })
                if flow.transport == .tcp || flow.transport == .udp {
                    menu.addItem(ActionItem(String(localized: "Follow Stream")) { [weak self] in self?.parent?.ui.sheet = .stream(flow) })
                }
            }
            for (title, frame) in [(String(localized: "Go to Request"), r.detail?.requestFrame), (String(localized: "Go to Response"), snapshot.environment.links?.response(for: r.number))] {
                if let frame { menu.addItem(ActionItem("\(title) (#\(frame))") { session.go(to: frame) }) }
            }
            menu.addItem(.separator())
            menu.addItem(ActionItem(String(localized: "Copy")) { [weak self] in self?.copySelection() })
            menu.addItem(ActionItem(String(localized: "Copy Details")) { NSPasteboard.copy(PacketExport.detailText(r, in: snapshot)) })
            menu.addItem(ActionItem(String(localized: "Copy as Hex Dump")) { NSPasteboard.copy(HexDump.text(snapshot.reader.bytes(of: r))) })
            menu.addItem(ActionItem(String(localized: "Copy as JSON")) { if let json = try? PacketExport.json(r, in: snapshot) { NSPasteboard.copy(json) } })
        }

        private static func filter(_ column: Column, _ r: PacketRecord, _ s: CaptureSnapshot) -> String? {
            func address(_ a: NetAddress, _ side: String) -> String? {
                switch a {
                case .v4, .v6: return "ip.\(side) == \(a)"
                case .mac: return "eth.\(side) == \(a)"
                case .none: return nil
                }
            }
            switch column {
            case .number: return "frame.number == \(r.number)"
            case .time: return nil
            case .source: return address(r.source, "src")
            case .destination: return address(r.destination, "dst")
            case .proto:
                // Not every display name is a filter name, so offer only those the registry knows.
                let name = [ProtocolID.http2: "http2", .ipv4: "ip", .ethernet: "eth"][r.proto] ?? r.proto.rawValue.lowercased()
                return (try? DisplayFilter(name)) == nil ? nil : name
            case .length: return "frame.len == \(r.originalLength)"
            case .process: return s.process(of: r).map { "process.name == \"\($0.name.replacingOccurrences(of: "\"", with: "\\\""))\"" }
            case .info: return nil
            }
        }
    }
}

/// A menu item that runs a closure.
final class ActionItem: NSMenuItem {
    private let handler: @MainActor () -> Void

    init(_ title: String, _ handler: @escaping @MainActor () -> Void) {
        self.handler = handler
        super.init(title: title, action: #selector(run), keyEquivalent: "")
        target = self
    }

    @available(*, unavailable) required init(coder: NSCoder) { fatalError() }

    // AppKit sends menu actions on the main thread.
    @objc private func run() {
        let handler = handler
        MainActor.assumeIsolated { handler() }
    }
}

private final class PacketTableView: NSTableView {
    weak var coordinator: PacketListView.Coordinator?

    @objc func copy(_ sender: Any?) { coordinator?.copySelection() }
}

private final class PacketRowView: NSTableRowView {
    var tint: NSColor? { didSet { if tint != oldValue { needsDisplay = true } } }

    override func drawBackground(in dirtyRect: NSRect) {
        super.drawBackground(in: dirtyRect)
        if let tint {
            tint.setFill()
            bounds.fill(using: .sourceOver)
        }
    }
}

private final class PacketCell: NSTableCellView {
    private let label = NSTextField(labelWithString: "")
    private var tint: NSColor?

    init(_ id: NSUserInterfaceItemIdentifier, isTrailing: Bool) {
        super.init(frame: .zero)
        identifier = id
        label.lineBreakMode = .byTruncatingTail
        label.usesSingleLineMode = true
        label.alignment = isTrailing ? .right : .left
        label.translatesAutoresizingMaskIntoConstraints = false
        addSubview(label)
        textField = label
        NSLayoutConstraint.activate([
            label.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            label.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -2),
            label.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
    }

    @available(*, unavailable) required init?(coder: NSCoder) { fatalError() }

    func show(_ text: String, font: NSFont, color: NSColor, tint: NSColor?, tip: String?) {
        label.stringValue = tint == nil ? text : " " + text
        label.font = font
        label.textColor = color
        toolTip = tip
        if self.tint != tint {
            self.tint = tint
            needsDisplay = true
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        guard let tint else { return }
        let width = min(bounds.width, label.intrinsicContentSize.width + 8), height = min(bounds.height - 3, label.intrinsicContentSize.height + 1)
        let isSelected = backgroundStyle == .emphasized
        (isSelected ? NSColor.white.withAlphaComponent(0.25) : tint.withAlphaComponent(0.24)).setFill()
        NSBezierPath(roundedRect: NSRect(x: 0, y: (bounds.height - height) / 2, width: width, height: height), xRadius: 4, yRadius: 4).fill()
    }

    override var backgroundStyle: NSView.BackgroundStyle { didSet { if tint != nil { needsDisplay = true } } }
}
