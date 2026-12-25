import SwiftUI
import UniformTypeIdentifiers
import WireCore

extension HTTPTransaction {
    fileprivate var statusSort: Int { status ?? 0 }
    fileprivate var typeText: String { contentType ?? "" }
    fileprivate var duration: Int64 { (end ?? firstByte).map { $0 - start } ?? -1 }
}

/// Requests in the style of a browser's network inspector, for every app and protocol version.
struct HTTPView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(WindowState.self) private var ui
    @State private var order = [KeyPathComparator(\HTTPTransaction.start)]
    @State private var selection: Int?

    var body: some View {
        let s = session.snapshot
        let first = s.http.first?.start ?? 0
        let last = s.http.reduce(first) { max($0, $1.end ?? $1.firstByte ?? $1.start) }
        VSplitView {
            SearchableTable(rows: s.http, version: s.packets.count, prompt: "Search URLs, methods, status codes, types", empty: "No HTTP Requests", matches: { t, q in
                t.url.localizedCaseInsensitiveContains(q) || t.method.localizedCaseInsensitiveContains(q) || t.typeText.localizedCaseInsensitiveContains(q) || t.status.map(String.init) == q
            }, order: $order) { rows in
                Table(rows, selection: $selection, sortOrder: $order) {
                    TableColumn("Method", value: \.method).width(65)
                    TableColumn("Status", value: \.statusSort) { StatusLabel(status: $0.status) }.width(65)
                    TableColumn("Host", value: \.host).width(min: 90, ideal: 130)
                    TableColumn("Path", value: \.path) { Text(verbatim: $0.path).lineLimit(1).help(Text(verbatim: $0.url)) }.width(min: 120, ideal: 210)
                    TableColumn("Type", value: \.typeText).width(min: 60, ideal: 105)
                    TableColumn("Size", value: \.responseBody.size) { Text(verbatim: Format.bytes($0.responseBody.size)).monospacedDigit() }.width(65)
                    TableColumn("Process") { t in Text(verbatim: s.flows[safe: Int(t.flow)].flatMap { s.process(of: $0) }?.name ?? "") }.width(min: 50, ideal: 90)
                    TableColumn("Duration", value: \.duration) { Text(verbatim: $0.duration < 0 ? "" : Format.duration($0.duration)).monospacedDigit() }.width(75)
                    TableColumn("Timeline") { WaterfallBar(transaction: $0, start: first, end: last) }.width(min: 100, ideal: 170)
                }
                .contextMenu(forSelectionType: Int.self) { ids in
                    if let t = ids.first.flatMap({ s.http[safe: $0] }) {
                        Button("Go to Request") { session.go(to: t.requestFrame) }
                        if let f = t.responseFrame { Button("Go to Response") { session.go(to: f) } }
                        Divider()
                        Button("Copy URL") { NSPasteboard.copy(t.url) }
                        Button("Copy as cURL") { NSPasteboard.copy(t.curlCommand) }
                        if !t.responseBody.data.isEmpty { Button("Save Response Body…") { BodyView.save(t) } }
                    }
                } primaryAction: { ids in if let t = ids.first.flatMap({ s.http[safe: $0] }) { session.go(to: t.requestFrame) } }
            }
            .frame(minHeight: 160, idealHeight: 380, maxHeight: .infinity)
            if let t = (selection ?? (ui.previewsFirstRow ? 0 : nil)).flatMap({ s.http[safe: $0] }) { TransactionView(transaction: t).id(t.id).frame(minHeight: 160, idealHeight: 340, maxHeight: .infinity) }
        }
    }
}

struct StatusLabel: View {
    let status: Int?

    var body: some View {
        if let status {
            HStack(spacing: 4) {
                if status >= 400 { Image(systemName: status >= 500 ? "xmark.octagon.fill" : "exclamationmark.triangle.fill").foregroundStyle(status >= 500 ? .red : .orange) }
                Text(verbatim: String(status)).monospacedDigit()
            }
        } else {
            Text(verbatim: "–").foregroundStyle(.secondary)
        }
    }
}

/// Waiting time in a light bar, then the response in a solid one.
private struct WaterfallBar: View {
    let transaction: HTTPTransaction, start: Int64, end: Int64

    var body: some View {
        GeometryReader { g in
            let span = Double(max(1, end - start)), t = transaction
            let a = Double(t.start - start) / span, b = Double((t.firstByte ?? t.end ?? t.start) - start) / span, c = Double((t.end ?? t.firstByte ?? t.start) - start) / span
            let wait = max(1.5, (b - a) * g.size.width), load = max(1.5, (c - b) * g.size.width)
            HStack(spacing: 1) {
                RoundedRectangle(cornerRadius: 2).fill(ChartInk.received.opacity(0.35)).frame(width: wait)
                RoundedRectangle(cornerRadius: 2).fill(ChartInk.received).frame(width: load)
            }
            .frame(height: 9)
            .offset(x: min(a * g.size.width, g.size.width - 4))
            .frame(maxHeight: .infinity)
        }
        .clipped()
        .help(help)
        .accessibilityHidden(true)
    }

    private var help: Text {
        let t = transaction
        guard let first = t.firstByte else { return Text("No response") }
        return Text("Waited \(Format.duration(first - t.start)), then received for \(Format.duration((t.end ?? first) - first))")
    }
}

private struct TransactionView: View {
    let transaction: HTTPTransaction
    @State private var tab = Tab.response

    enum Tab: Hashable { case request, response, curl }

    var body: some View {
        let t = transaction
        VStack(spacing: 0) {
            HStack {
                Picker("Show", selection: $tab) {
                    Text("Request").tag(Tab.request)
                    Text("Response").tag(Tab.response)
                    Text(verbatim: "cURL").tag(Tab.curl)
                }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
                Text(verbatim: t.url).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary).textSelection(.enabled)
                Spacer()
                Text(verbatim: t.version).foregroundStyle(.secondary)
            }
            .padding(8)
            Divider()
            switch tab {
            case .request:
                message(first: "\(t.method) \(t.path)", t.requestHeaders) { BodyView(data: t.decodedRequestBody, type: t.requestHeaders.first("content-type"), size: t.requestBody.size, isTruncated: t.requestBody.isTruncated) }
            case .response:
                message(first: t.status.map { "\($0) \(t.reason)" } ?? "", t.responseHeaders) {
                    BodyView(data: t.decodedResponseBody, type: t.contentType, size: t.responseBody.size, isTruncated: t.responseBody.isTruncated)
                }
            case .curl:
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(verbatim: t.curlCommand).font(.body.monospaced()).textSelection(.enabled)
                        Button("Copy") { NSPasteboard.copy(t.curlCommand) }
                    }
                    .padding(14).frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private func message(first: String, _ headers: [HeaderField], @ViewBuilder body: () -> some View) -> some View {
        HSplitView {
            ScrollView {
                VStack(alignment: .leading, spacing: 5) {
                    if !first.isEmpty { Text(verbatim: first).fontWeight(.semibold) }
                    ForEach(Array(headers.enumerated()), id: \.offset) { _, h in
                        Text("\(Text(verbatim: h.name + ":").foregroundStyle(.secondary)) \(Text(verbatim: h.value))")
                    }
                }
                .textSelection(.enabled)
                .padding(14)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(minWidth: 240, idealWidth: 420, maxWidth: .infinity)
            body().frame(minWidth: 240, idealWidth: 520, maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

/// A body shown as what it is: an image, indented JSON, text, or bytes.
struct BodyView: View {
    let data: [UInt8]
    let type: String?
    let size: Int
    let isTruncated: Bool

    private enum Content { case none, image(NSImage), text(String), bytes }

    private static let textLimit = 512 << 10

    private var content: Content {
        if data.isEmpty { return .none }
        if type?.hasPrefix("image/") == true, let image = NSImage(data: Data(data)), image.isValid { return .image(image) }
        if data.first.map({ $0 == 0x7B || $0 == 0x5B }) == true, data.count <= Self.textLimit,
           let object = try? JSONSerialization.jsonObject(with: Data(data)),
           let pretty = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .withoutEscapingSlashes]) {
            return .text(String(decoding: pretty, as: UTF8.self))
        }
        guard let text = String(bytes: data.prefix(Self.textLimit), encoding: .utf8), !text.contains("\0") else { return .bytes }
        return .text(text)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            switch content {
            case .none: ContentUnavailableView("No Body", systemImage: "doc")
            case .image(let image): Image(nsImage: image).resizable().scaledToFit().frame(maxWidth: image.size.width, maxHeight: image.size.height).padding().frame(maxWidth: .infinity, maxHeight: .infinity)
            case .text(let text): TextPane(text: NSAttributedString(string: text))
            case .bytes: TextPane(text: NSAttributedString(string: HexDump.text(data.prefix(64 << 10))))
            }
            if isTruncated {
                Text("Only the first \(Format.bytes(data.count)) of \(Format.bytes(size)) were kept.").font(.callout).foregroundStyle(.secondary).padding(8)
            }
        }
    }

    @MainActor static func save(_ t: HTTPTransaction) {
        let panel = NSSavePanel()
        // The name comes from the network, so keep only a harmless last component.
        let last = (t.path.split(separator: "?").first.map(String.init) ?? "").split(separator: "/").last.map(String.init) ?? ""
        let safe = String(last.prefix(100).filter { $0.isLetter || $0.isNumber || "._-".contains($0) }.drop { $0 == "." })
        let name = safe.isEmpty ? "body" : safe
        let known = t.contentType.flatMap { UTType(mimeType: $0)?.preferredFilenameExtension }
        panel.nameFieldStringValue = name.contains(".") ? name : name + (known.map { ".\($0)" } ?? "")
        if panel.runModal() == .OK, let url = panel.url { try? Data(t.decodedResponseBody).write(to: url) }
    }
}

/// Selectable monospaced text of any length; SwiftUI's Text lays out everything at once.
struct TextPane: NSViewRepresentable {
    let text: NSAttributedString

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        if let view = scroll.documentView as? NSTextView {
            view.isEditable = false
            view.isRichText = true
            view.usesFindBar = true
            view.isIncrementalSearchingEnabled = true
            view.textContainerInset = NSSize(width: 10, height: 10)
            view.layoutManager?.allowsNonContiguousLayout = true
        }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let view = scroll.documentView as? NSTextView, context.coordinator.shown?.isEqual(to: text) != true else { return }
        context.coordinator.shown = text
        let string = NSMutableAttributedString(attributedString: text)
        let all = NSRange(location: 0, length: string.length)
        string.addAttribute(.font, value: NSFont.monospacedSystemFont(ofSize: 12, weight: .regular), range: all)
        string.enumerateAttribute(.foregroundColor, in: all) { color, range, _ in
            if color == nil { string.addAttribute(.foregroundColor, value: NSColor.labelColor, range: range) }
        }
        view.textStorage?.setAttributedString(string)
        view.scrollToBeginningOfDocument(nil)
    }

    final class Coordinator { var shown: NSAttributedString? }
    func makeCoordinator() -> Coordinator { Coordinator() }
}
