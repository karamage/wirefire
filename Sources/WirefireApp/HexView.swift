import AppKit
import SwiftUI
import WireCore

/// The bytes behind the detail tree, with a tab for each reassembled or decrypted buffer.
struct HexPane: View {
    let session: CaptureSession
    let fontSize: Double
    @State private var tab = 0

    private struct Selection: Equatable { let frame: UInt32?, node: Int? }

    var body: some View {
        // Observed out here because the bytes themselves come and go with the selection.
        Group { content }.onChange(of: Selection(frame: session.selectedFrame, node: session.selectedNode), initial: true, follow)
    }

    @ViewBuilder private var content: some View {
        if let d = session.dissection {
            let selected = session.selectedNode.map { d.nodes[$0] }
            let shown = min(tab, d.sources.count - 1)
            VStack(spacing: 0) {
                if d.sources.count > 1 {
                    let picker = Picker("Bytes", selection: $tab) {
                        ForEach(d.sources.indices, id: \.self) { i in Text(verbatim: "\(i > 2 ? "\(i + 1). " : "")\(d.sources[i].name) (\(d.sources[i].bytes.count))").tag(i) }
                    }
                    .labelsHidden()
                    // One packet can finish dozens of messages, far more than fit side by side.
                    Group { if d.sources.count <= 3 { picker.pickerStyle(.segmented) } else { picker.pickerStyle(.menu) } }.padding(6)
                    Divider()
                }
                HexRepresentable(bytes: d.sources[shown].bytes, highlight: selected.flatMap { Int($0.source) == shown && $0.length > 0 ? $0.range : nil },
                                 fontSize: fontSize) { offset in session.selectedNode = Self.node(at: offset, source: shown, in: d) }
            }
        } else {
            Color.clear
        }
    }

    /// Shows the buffer that holds the selected field.
    private func follow(_ old: Selection, _ new: Selection) {
        if let node = new.node, let d = session.dissection, d.nodes.indices.contains(node), d.nodes[node].length > 0 { tab = Int(d.nodes[node].source) }
        else if old.frame != new.frame { tab = 0 }
    }

    /// The most specific field covering a byte.
    static func node(at offset: Int, source: Int, in d: Dissection) -> Int? {
        d.nodes.indices.filter { Int(d.nodes[$0].source) == source && d.nodes[$0].range.contains(offset) }
            .min { (d.nodes[$0].length, -d.nodes[$0].depth, $0) < (d.nodes[$1].length, -d.nodes[$1].depth, $1) }
    }
}

private struct HexRepresentable: NSViewRepresentable {
    let bytes: [UInt8]
    let highlight: Range<Int>?
    let fontSize: Double
    let onSelect: (Int) -> Void

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView(), view = HexContentView()
        view.autoresizingMask = .width
        scroll.documentView = view
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.backgroundColor = .textBackgroundColor
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let view = scroll.documentView as? HexContentView else { return }
        view.onSelect = onSelect
        view.show(bytes, highlight, fontSize)
    }
}

/// Draws only the visible lines, so a 32 MB reassembled body costs as much as a small packet.
final class HexContentView: NSView {
    private var bytes: [UInt8] = []
    private var highlight: Range<Int>?
    private var font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
    private var cell = NSSize(width: 7, height: 15)
    var onSelect: (Int) -> Void = { _ in }

    /// Half as many bytes fit on a line in a narrow pane, so that the text column stays in view.
    private var perLine = 16
    private let margin: CGFloat = 10
    /// Character columns where the hex digits and the text begin.
    private var hexColumn: Int { max(4, String(max(0, bytes.count - 1), radix: 16).count) + 2 }
    private var textColumn: Int { hexColumn + perLine * 3 + 2 }

    override var isFlipped: Bool { true }
    override var acceptsFirstResponder: Bool { true }

    func show(_ new: [UInt8], _ range: Range<Int>?, _ size: Double) {
        let isNew = new != bytes || font.pointSize != size
        if isNew {
            bytes = new
            font = .monospacedSystemFont(ofSize: size, weight: .regular)
            cell = NSSize(width: font.maximumAdvancement.width, height: ceil(size * 1.45))
            fit()
            setAccessibilityElement(true)
            setAccessibilityRole(.staticText)
            setAccessibilityLabel(String(localized: "Packet bytes"))
            setAccessibilityValue(HexDump.text(bytes.prefix(512)))
        }
        if range != highlight || isNew {
            highlight = range
            needsDisplay = true
            if let range { scrollToVisible(NSRect(x: 0, y: CGFloat(range.lowerBound / perLine) * cell.height, width: 1, height: cell.height * 2)) }
            else if isNew { scroll(.zero) }
        }
    }

    /// The width that shows 16 bytes per line.
    static func fullWidth(fontSize: Double) -> CGFloat {
        20 + 74 * NSFont.monospacedSystemFont(ofSize: fontSize, weight: .regular).maximumAdvancement.width + NSScroller.scrollerWidth(for: .regular, scrollerStyle: .legacy)
    }

    private func fit() {
        perLine = 16
        if let available = enclosingScrollView?.contentSize.width, available > 0, contentWidth > available { perLine = 8 }
        setFrameSize(NSSize(width: contentWidth, height: CGFloat((bytes.count + perLine - 1) / perLine) * cell.height + 12))
    }

    private var contentWidth: CGFloat { margin * 2 + CGFloat(textColumn + perLine) * cell.width }

    override func resize(withOldSuperviewSize oldSize: NSSize) {
        let before = perLine
        fit()
        if perLine != before { needsDisplay = true }
    }

    private func column(_ i: Int) -> Int { hexColumn + i * 3 + (i >= 8 ? 1 : 0) }
    private func x(_ column: Int) -> CGFloat { margin + CGFloat(column) * cell.width }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.textBackgroundColor.setFill()
        dirtyRect.fill()
        guard !bytes.isEmpty else { return }
        let first = max(0, Int((dirtyRect.minY - 6) / cell.height)), last = min((bytes.count - 1) / perLine, Int((dirtyRect.maxY - 6) / cell.height))
        guard first <= last else { return }
        let plain: [NSAttributedString.Key: Any] = [.font: font, .foregroundColor: NSColor.labelColor]
        let dim: [NSAttributedString.Key: Any] = [.font: font, .foregroundColor: NSColor.tertiaryLabelColor]
        let digits = hexColumn - 2
        for line in first...last {
            let start = line * perLine, end = min(start + perLine, bytes.count), y = 6 + CGFloat(line) * cell.height
            if let h = highlight?.clamped(to: start..<end), !h.isEmpty {
                NSColor.selectedTextBackgroundColor.setFill()
                let a = h.lowerBound - start, b = h.upperBound - 1 - start
                NSRect(x: x(column(a)) - 2, y: y, width: x(column(b) + 2) - x(column(a)) + 4, height: cell.height).fill()
                NSRect(x: x(textColumn + a), y: y, width: CGFloat(b - a + 1) * cell.width, height: cell.height).fill()
            }
            let address = String(start, radix: 16)
            NSAttributedString(string: String(repeating: "0", count: max(0, digits - address.count)) + address, attributes: dim).draw(at: NSPoint(x: margin, y: y))
            // Zero bytes are dimmed so that content stands out.
            let hex = NSMutableAttributedString(), text = NSMutableAttributedString()
            for i in start..<end {
                let byte = bytes[i], isPrintable = byte >= 0x20 && byte < 0x7F
                hex.append(NSAttributedString(string: Hex.string([byte]) + (i - start == 7 ? "  " : " "), attributes: byte == 0 ? dim : plain))
                text.append(NSAttributedString(string: isPrintable ? String(UnicodeScalar(byte)) : "·", attributes: isPrintable ? plain : dim))
            }
            hex.draw(at: NSPoint(x: x(hexColumn), y: y))
            text.draw(at: NSPoint(x: x(textColumn), y: y))
        }
    }

    override func mouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        let p = convert(event.locationInWindow, from: nil), line = Int((p.y - 6) / cell.height), c = Int((p.x - margin) / cell.width)
        guard p.y >= 6 else { return }
        let i: Int? = c >= textColumn ? (c - textColumn < perLine ? c - textColumn : nil) : (0..<perLine).last { column($0) <= c }
        guard let i, line * perLine + i < bytes.count else { return }
        onSelect(line * perLine + i)
    }

    @objc func copy(_ sender: Any?) {
        NSPasteboard.copy(highlight.map { Hex.string(bytes[$0.clamped(to: 0..<bytes.count)]) } ?? HexDump.text(bytes))
    }

    override func menu(for event: NSEvent) -> NSMenu? {
        let menu = NSMenu(), data = bytes, range = highlight?.clamped(to: 0..<bytes.count)
        if let range, !range.isEmpty { menu.addItem(ActionItem(String(localized: "Copy Selected Bytes")) { NSPasteboard.copy(Hex.string(data[range])) }) }
        menu.addItem(ActionItem(String(localized: "Copy as Hex Dump")) { NSPasteboard.copy(HexDump.text(data)) })
        menu.addItem(ActionItem(String(localized: "Copy as Text")) { NSPasteboard.copy(FollowedStream.text(data)) })
        menu.addItem(ActionItem(String(localized: "Save Bytes…")) {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "bytes.bin"
            if panel.runModal() == .OK, let url = panel.url { try? Data(data).write(to: url) }
        })
        return menu
    }
}
