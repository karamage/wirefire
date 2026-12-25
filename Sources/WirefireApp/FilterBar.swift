import AppKit
import SwiftUI
import WireCore

/// The display filter field with completion, validation while typing, and ready-made filters.
struct FilterBar: View {
    @Bindable var session: CaptureSession
    let ui: WindowState
    @State private var completion = Completion()

    static let presets: [(LocalizedStringKey, String)] = [
        ("Problems", "tcp.analysis.flags || tcp.flags.reset == 1 || _ws.malformed || http.response.code >= 400 || dns.flags.rcode > 0"),
        ("Web requests", "http.request || http2.headers.method"),
        ("Name lookups", "dns"),
        ("New connections", "tcp.flags.syn == 1 && tcp.flags.ack == 0"),
        ("TLS handshakes", "tls.handshake"),
        ("Slow responses", "http.time > 0.5 || dns.time > 0.1"),
        ("Without background chatter", "!(arp || mdns || ssdp || stp || lldp || igmp || nbns || llmnr || icmpv6)"),
    ]

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Menu {
                    Section("Common Filters") { ForEach(Self.presets, id: \.1) { p in Button(p.0) { session.setFilter(p.1) } } }
                    let recent = Preferences.recentFilters
                    if !recent.isEmpty { Section("Recent") { ForEach(recent, id: \.self) { f in Button { session.setFilter(f) } label: { Text(verbatim: f) } } } }
                } label: { Image(systemName: "line.3.horizontal.decrease.circle") }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .help("Common and recent filters")
                    .accessibilityLabel("Common and recent filters")
                FilterField(session: session, completion: completion, focusRequests: ui.filterFocusRequests)
                if session.isFiltering { ProgressView().controlSize(.small) }
                if session.filter != nil || !session.filterText.isEmpty {
                    if session.filter != nil {
                        Text("\(session.visibleCount) of \(session.snapshot.packets.count)").font(.callout.monospacedDigit()).foregroundStyle(.secondary).fixedSize()
                    }
                    Button { session.clearFilter() } label: { Image(systemName: "xmark.circle.fill") }
                        .buttonStyle(.borderless)
                        .help("Clear the filter")
                        .accessibilityLabel("Clear the filter")
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .background(tint.opacity(0.1), ignoresSafeAreaEdges: [])
            if let error = session.filterError, !completion.isActive {
                Label { Text(verbatim: error.message) } icon: { Image(systemName: "exclamationmark.triangle.fill") }
                    .font(.callout)
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 12)
                    .padding(.bottom, 6)
            }
            Divider()
        }
        .overlay(alignment: .topLeading) {
            GeometryReader { bar in
                if completion.isActive { SuggestionList(completion: completion).fixedSize().offset(x: 36, y: bar.size.height + 4) }
            }
        }
        .zIndex(1)
    }

    private var tint: Color {
        if session.filterText.trimmingCharacters(in: .whitespaces).isEmpty { return .clear }
        return session.filterError == nil ? .green : .red
    }
}

@MainActor @Observable
final class Completion {
    var items: [FieldRegistry.Suggestion] = []
    var selected = 0
    @ObservationIgnored var accept: (Int) -> Void = { _ in }
    var isActive: Bool { !items.isEmpty }
}

private struct SuggestionList: View {
    let completion: Completion

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(completion.items.enumerated()), id: \.element.id) { i, item in
                let isSelected = i == completion.selected
                HStack(spacing: 12) {
                    Text(verbatim: item.name).font(.body.monospaced())
                    Spacer(minLength: 24)
                    Text(verbatim: item.detail).foregroundStyle(isSelected ? AnyShapeStyle(.white.opacity(0.85)) : AnyShapeStyle(.secondary)).lineLimit(1)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .foregroundStyle(isSelected ? AnyShapeStyle(.white) : AnyShapeStyle(.primary))
                .background(isSelected ? Color.accentColor : .clear, in: .rect(cornerRadius: 5))
                .contentShape(.rect)
                .onTapGesture { completion.accept(i) }
            }
        }
        .padding(5)
        .frame(width: 520)
        .background(.regularMaterial, in: .rect(cornerRadius: 9))
        .overlay(RoundedRectangle(cornerRadius: 9).strokeBorder(.separator))
        .shadow(color: .black.opacity(0.25), radius: 12, y: 5)
    }
}

/// An AppKit field, because completion needs the insertion point and the arrow keys.
private struct FilterField: NSViewRepresentable {
    let session: CaptureSession
    let completion: Completion
    let focusRequests: Int

    func makeCoordinator() -> Coordinator { Coordinator(session, completion) }

    func makeNSView(context: Context) -> NSTextField {
        let field = NSTextField()
        field.placeholderString = String(localized: "Filter packets, e.g. tcp.port == 443 && ip.addr == 192.168.1.0/24")
        field.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.usesSingleLineMode = true
        field.cell?.isScrollable = true
        field.delegate = context.coordinator
        field.setAccessibilityLabel(String(localized: "Display filter"))
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        context.coordinator.field = field
        context.coordinator.focusRequests = focusRequests
        return field
    }

    func updateNSView(_ field: NSTextField, context: Context) {
        if field.stringValue != session.filterText { field.stringValue = session.filterText }
        if context.coordinator.focusRequests != focusRequests {
            context.coordinator.focusRequests = focusRequests
            DispatchQueue.main.async { field.window?.makeFirstResponder(field) }
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTextFieldDelegate {
        let session: CaptureSession, completion: Completion
        weak var field: NSTextField?
        var focusRequests = 0
        private var token = NSRange()

        init(_ session: CaptureSession, _ completion: Completion) {
            self.session = session
            self.completion = completion
            super.init()
            completion.accept = { [weak self] in self?.accept($0) }
        }

        func controlTextDidChange(_ notification: Notification) {
            guard let field else { return }
            session.filterText = field.stringValue
            suggest()
        }

        func controlTextDidEndEditing(_ notification: Notification) { completion.items = [] }

        /// Completes the field name that ends at the insertion point.
        private func suggest() {
            completion.items = []
            completion.selected = 0
            guard let editor = field?.currentEditor(), editor.selectedRange.length == 0 else { return }
            let text = editor.string as NSString, end = editor.selectedRange.location
            var start = end
            let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._-"))
            while start > 0, let scalar = UnicodeScalar(text.character(at: start - 1)), allowed.contains(scalar) { start -= 1 }
            let before = text.substring(to: start), word = text.substring(with: NSRange(location: start, length: end - start))
            let isInQuotes = before.filter { $0 == "\"" }.count % 2 == 1
            // After a comparison comes a value, not a field.
            let tail = before.trimmingCharacters(in: .whitespaces)
            let isValue = ["=", "<", ">", "{", ",", " eq", " ne", " gt", " lt", " ge", " le", "contains", "matches", "~"].contains { tail.hasSuffix($0) }
            guard !isInQuotes, !isValue, word.count >= 2, word.first?.isLetter == true else { return }
            let found = FieldRegistry.shared.suggestions(for: word, limit: 9)
            if found.count == 1, found[0].name == word { return }
            token = NSRange(location: start, length: end - start)
            completion.items = found
        }

        private func accept(_ index: Int) {
            guard let editor = field?.currentEditor() as? NSTextView, completion.items.indices.contains(index) else { return }
            let name = completion.items[index].name
            completion.items = []
            if editor.shouldChangeText(in: token, replacementString: name) {
                editor.replaceCharacters(in: token, with: name)
                editor.setSelectedRange(NSRange(location: token.location + (name as NSString).length, length: 0))
                session.filterText = editor.string
            }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
            let isOpen = completion.isActive
            switch selector {
            case #selector(NSResponder.moveDown(_:)) where isOpen:
                completion.selected = min(completion.selected + 1, completion.items.count - 1)
            case #selector(NSResponder.moveUp(_:)) where isOpen:
                completion.selected = max(completion.selected - 1, 0)
            case #selector(NSResponder.insertTab(_:)) where isOpen: accept(completion.selected)
            case #selector(NSResponder.insertNewline(_:)):
                completion.items = []
                session.applyFilter()
            case #selector(NSResponder.cancelOperation(_:)):
                if isOpen { completion.items = [] } else { session.clearFilter() }
            default: return false
            }
            return true
        }
    }
}
