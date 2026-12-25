import SwiftUI
import WireCapture
import WireCore

/// Sorts and searches a list away from the main thread, so big captures stay responsive.
struct SearchableTable<Row: Identifiable & Sendable, Content: View>: View {
    let rows: [Row]
    /// Changes whenever the rows may have changed, even if their number did not.
    let version: Int
    let prompt: LocalizedStringKey
    let empty: LocalizedStringKey
    let matches: @Sendable (Row, String) -> Bool
    @Binding var order: [KeyPathComparator<Row>]
    @ViewBuilder let content: ([Row]) -> Content
    @State private var search = ""
    @State private var shown: [Row] = []

    private struct Input: Equatable { let version: Int, count: Int, search: String, order: [KeyPathComparator<Row>] }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField(prompt, text: $search).textFieldStyle(.plain)
                Text(shown.count, format: .number).monospacedDigit().foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            Divider()
            content(shown).overlay {
                if rows.isEmpty { ContentUnavailableView { Label(empty, systemImage: "tray") }.background(.background) }
            }
        }
        .onChange(of: Input(version: version, count: rows.count, search: search, order: order), initial: true) { update() }
    }

    private func update() {
        shown = (search.isEmpty ? rows : rows.filter { matches($0, search) }).sorted(using: order)
    }
}

private func contains(_ text: String?, _ search: String) -> Bool { text?.localizedCaseInsensitiveContains(search) ?? false }

extension FlowSummary {
    fileprivate var hostText: String { host ?? "" }
    fileprivate var rttSort: Int64 { initialRTT ?? -1 }
    fileprivate var aText: String { a.description }
    fileprivate var bText: String { b.description }
}

struct ConversationsView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(WindowState.self) private var ui
    @State private var order = [KeyPathComparator(\FlowSummary.totalBytes, order: .reverse)]
    @State private var selection: Int32?

    var body: some View {
        let s = session.snapshot
        SearchableTable(rows: s.flows, version: s.packets.count, prompt: "Search addresses, hosts, protocols", empty: "No Conversations", matches: { f, q in
            contains(f.a.description, q) || contains(f.b.description, q) || contains(f.host, q) || contains(f.proto.rawValue, q)
        }, order: $order) { rows in
            Table(rows, selection: $selection, sortOrder: $order) {
                TableColumn("Protocol", value: \.proto.rawValue) { ProtocolBadge(proto: $0.proto) }.width(90)
                TableColumn("Client", value: \.aText).width(min: 120, ideal: 170)
                TableColumn("Server", value: \.bText).width(min: 120, ideal: 170)
                TableColumn("Host", value: \.hostText).width(min: 100, ideal: 190)
                TableColumn("Process") { Text(verbatim: s.process(of: $0)?.name ?? "") }.width(min: 60, ideal: 110)
                TableColumn("Packets", value: \.totalPackets) { Text($0.totalPackets, format: .number).monospacedDigit() }.width(70)
                TableColumn("Sent", value: \.bytes.sent) { Text(verbatim: Format.bytes($0.bytes.sent)).monospacedDigit() }.width(75)
                TableColumn("Received", value: \.bytes.received) { Text(verbatim: Format.bytes($0.bytes.received)).monospacedDigit() }.width(75)
                TableColumn("RTT", value: \.rttSort) { Text(verbatim: $0.initialRTT.map(Format.duration) ?? "").monospacedDigit() }.width(75)
                TableColumn("State") { f in
                    HStack(spacing: 4) {
                        if f.state == .refused || f.state == .unanswered || f.retransmissions > 0 {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                                .help(f.retransmissions > 0 ? "\(f.retransmissions) retransmissions" : "The connection failed")
                        }
                        Text(verbatim: localized(f.state.rawValue))
                    }
                }.width(min: 70, ideal: 110)
            }
            .contextMenu(forSelectionType: Int32.self) { ids in
                if let flow = ids.first.flatMap({ s.flows[safe: Int($0)] }) {
                    Button("Show Only This Conversation") { session.setFilter(CaptureSession.filter(for: flow)) }
                    if flow.transport == .tcp || flow.transport == .udp { Button("Follow Stream") { ui.sheet = .stream(flow) } }
                    Button("Go to First Packet") { session.go(to: flow.firstFrame) }
                }
            } primaryAction: { ids in
                if let flow = ids.first.flatMap({ s.flows[safe: Int($0)] }) { session.setFilter(CaptureSession.filter(for: flow)) }
            }
        }
    }
}

extension Array {
    subscript(safe i: Int) -> Element? { indices.contains(i) ? self[i] : nil }
}

struct EndpointsView: View {
    @Environment(CaptureSession.self) private var session
    @State private var order = [KeyPathComparator(\EndpointSummary.bytes, order: .reverse)]
    @State private var selection: NetAddress?
    @State private var rows: [EndpointSummary] = []

    var body: some View {
        let s = session.snapshot
        SearchableTable(rows: rows, version: s.packets.count, prompt: "Search addresses and names", empty: "No Endpoints",
                        matches: { contains($0.address.description, $1) || contains($0.name, $1) }, order: $order) { rows in
            Table(rows, selection: $selection, sortOrder: $order) {
                TableColumn("Address", value: \.address.description).width(min: 140, ideal: 240)
                TableColumn("Name") { Text(verbatim: $0.name ?? "") }.width(min: 120, ideal: 260)
                TableColumn("Network") { e in
                    if e.address.isMulticastOrBroadcast { Text("Group") } else if e.address.isPrivate { Text("Local") } else { Text("Internet") }
                }.width(80)
                TableColumn("Conversations", value: \.flows) { Text($0.flows, format: .number).monospacedDigit() }.width(95)
                TableColumn("Packets", value: \.packets) { Text($0.packets, format: .number).monospacedDigit() }.width(80)
                TableColumn("Sent", value: \.sent) { Text(verbatim: Format.bytes($0.sent)).monospacedDigit() }.width(80)
                TableColumn("Received", value: \.received) { Text(verbatim: Format.bytes($0.received)).monospacedDigit() }.width(80)
            }
            .contextMenu(forSelectionType: NetAddress.self) { ids in
                if let a = ids.first {
                    Button("Show Packets") { show(a) }
                    Button("Copy Address") { NSPasteboard.copy(a.description) }
                }
            } primaryAction: { if let a = $0.first { show(a) } }
        }
        .task(id: s.packets.count) { rows = await Task.detached { s.endpoints() }.value }
    }

    private func show(_ a: NetAddress) { session.setFilter(a.isIP ? "ip.addr == \(a)" : "eth.addr == \(a)") }
}

struct ProcessesView: View {
    @Environment(CaptureSession.self) private var session
    @State private var order = [KeyPathComparator(\ProcessSummary.bytes, order: .reverse)]
    @State private var selection: String?
    @State private var rows: [ProcessSummary] = []

    var body: some View {
        let s = session.snapshot
        SearchableTable(rows: rows, version: s.packets.count, prompt: "Search processes and hosts", empty: "This Capture Does Not Name Processes",
                        matches: { p, q in contains(p.name, q) || p.hosts.keys.contains { contains($0, q) } }, order: $order) { rows in
            Table(rows, selection: $selection, sortOrder: $order) {
                TableColumn("Process", value: \.name) { p in
                    Text(verbatim: p.name).help(Text(verbatim: "PID " + p.pids.sorted().map(String.init).joined(separator: ", ")))
                }.width(min: 120, ideal: 200)
                TableColumn("Talks to") { Text(verbatim: $0.topHosts.prefix(6).joined(separator: ", ")).lineLimit(1) }.width(min: 200, ideal: 420)
                TableColumn("Conversations", value: \.flows) { Text($0.flows, format: .number).monospacedDigit() }.width(95)
                TableColumn("Sent", value: \.sent) { Text(verbatim: Format.bytes($0.sent)).monospacedDigit() }.width(80)
                TableColumn("Received", value: \.received) { Text(verbatim: Format.bytes($0.received)).monospacedDigit() }.width(80)
            }
            .contextMenu(forSelectionType: String.self) { _ in } primaryAction: { if let name = $0.first { session.setFilter("process.name == \"\(name)\"") } }
        }
        .task(id: s.packets.count) { rows = await Task.detached { s.processTotals() }.value }
    }
}

extension DNSTransaction {
    fileprivate var timeSort: Int64 { responseTime ?? .max }
    fileprivate var answerText: String { answers.isEmpty ? (rcode == nil || rcode == "No error" ? "" : rcode!) : answers.joined(separator: ", ") }
}

struct DNSView: View {
    @Environment(CaptureSession.self) private var session
    @State private var order = [KeyPathComparator(\DNSTransaction.start)]
    @State private var selection: Int?

    var body: some View {
        let s = session.snapshot
        SearchableTable(rows: s.dns, version: s.packets.count, prompt: "Search names and answers", empty: "No DNS Queries",
                        matches: { contains($0.name, $1) || contains($0.answerText, $1) }, order: $order) { rows in
            Table(rows, selection: $selection, sortOrder: $order) {
                TableColumn("Time", value: \.start) { Text(verbatim: String(format: "%.3f", Double($0.start - s.environment.startTime) / 1e9)).monospacedDigit() }.width(80)
                TableColumn("Name", value: \.name).width(min: 160, ideal: 300)
                TableColumn("Type", value: \.type).width(60)
                TableColumn("Answer", value: \.answerText) { t in
                    if t.responseFrame == nil { Text("No answer").foregroundStyle(.secondary) } else { Text(verbatim: t.answerText).lineLimit(1).help(Text(verbatim: t.answerText)) }
                }.width(min: 160, ideal: 340)
                TableColumn("Duration", value: \.timeSort) { t in
                    HStack(spacing: 4) {
                        Text(verbatim: t.responseTime.map(Format.duration) ?? "").monospacedDigit()
                        if let d = t.responseTime, d > 200_000_000 { Image(systemName: "tortoise.fill").foregroundStyle(.orange).help("Slower than 200 ms") }
                    }
                }.width(100)
                TableColumn("Server", value: \.server.description).width(min: 100, ideal: 140)
            }
            .contextMenu(forSelectionType: Int.self) { ids in
                if let t = ids.first.flatMap({ s.dns[safe: $0] }) {
                    Button("Go to Query") { session.go(to: t.queryFrame) }
                    if let f = t.responseFrame { Button("Go to Response") { session.go(to: f) } }
                    Button("Copy Name") { NSPasteboard.copy(t.name) }
                }
            } primaryAction: { ids in if let t = ids.first.flatMap({ s.dns[safe: $0] }) { session.go(to: t.queryFrame) } }
        }
    }
}

extension TLSSession {
    fileprivate var nameText: String { serverName ?? "" }
    fileprivate var versionText: String { version ?? "" }
}

struct TLSView: View {
    @Environment(CaptureSession.self) private var session
    @State private var order = [KeyPathComparator(\TLSSession.id)]
    @State private var selection: Int?

    var body: some View {
        let s = session.snapshot
        VSplitView {
            SearchableTable(rows: s.tls, version: s.packets.count, prompt: "Search servers, versions, fingerprints", empty: "No TLS Sessions", matches: { t, q in
                contains(t.serverName, q) || contains(t.version, q) || contains(t.cipherSuite, q) || contains(t.ja4, q) || contains(t.ja3, q)
            }, order: $order) { rows in
                Table(rows, selection: $selection, sortOrder: $order) {
                    TableColumn("Server", value: \.nameText) { t in
                        HStack(spacing: 5) {
                            Image(systemName: t.isDecrypted ? "lock.open.fill" : "lock.fill").foregroundStyle(t.isDecrypted ? AnyShapeStyle(.green) : AnyShapeStyle(.secondary))
                                .help(t.isDecrypted ? "Decrypted with the key log" : "Encrypted")
                            Text(verbatim: t.serverName ?? s.flows[safe: Int(t.flow)]?.b.description ?? "")
                        }
                    }.width(min: 160, ideal: 260)
                    TableColumn("Version", value: \.versionText) { Text(verbatim: $0.versionText + ($0.isQUIC ? " (QUIC)" : "")) }.width(110)
                    TableColumn("Cipher Suite") { Text(verbatim: $0.cipherSuite ?? "") }.width(min: 140, ideal: 240)
                    TableColumn("ALPN") { Text(verbatim: $0.alpn ?? "") }.width(70)
                    TableColumn("JA4") { Text(verbatim: $0.ja4 ?? "").font(.body.monospaced()) }.width(min: 120, ideal: 290)
                    TableColumn("Alert") { Text(verbatim: $0.alert ?? "") }.width(min: 60, ideal: 120)
                }
                .contextMenu(forSelectionType: Int.self) { ids in
                    if let t = ids.first.flatMap({ s.tls[safe: $0] }) {
                        Button("Go to Handshake") { session.go(to: t.firstFrame) }
                        if let ja4 = t.ja4 { Button("Copy JA4") { NSPasteboard.copy(ja4) } }
                        if let ja3 = t.ja3 { Button("Copy JA3") { NSPasteboard.copy(ja3) } }
                    }
                } primaryAction: { ids in if let t = ids.first.flatMap({ s.tls[safe: $0] }) { session.go(to: t.firstFrame) } }
            }
            .frame(minHeight: 160, idealHeight: 400, maxHeight: .infinity)
            if let t = selection.flatMap({ s.tls[safe: $0] }) { CertificateList(session: t).frame(minHeight: 120, idealHeight: 240, maxHeight: .infinity) }
        }
    }
}

private struct CertificateList: View {
    let session: TLSSession

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if session.certificates.isEmpty {
                    Text("No certificate is visible. TLS 1.3 encrypts certificates, and resumed sessions do not send one.").foregroundStyle(.secondary)
                }
                ForEach(session.certificates, id: \.self) { c in
                    Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 4) {
                        row("Subject", c.subject)
                        row("Issuer", c.issuer)
                        if let from = c.notBefore, let to = c.notAfter { row("Valid", "\(from.formatted(date: .abbreviated, time: .shortened)) – \(to.formatted(date: .abbreviated, time: .shortened))") }
                        if !c.names.isEmpty { row("Names", c.names.joined(separator: ", ")) }
                    }
                    Button("Save Certificate…") {
                        let panel = NSSavePanel()
                        panel.nameFieldStringValue = "certificate.der"
                        if panel.runModal() == .OK, let url = panel.url { try? Data(c.der).write(to: url) }
                    }
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func row(_ title: LocalizedStringKey, _ value: String) -> some View {
        GridRow {
            Text(title).foregroundStyle(.secondary).gridColumnAlignment(.trailing)
            Text(verbatim: value).textSelection(.enabled)
        }
    }
}

extension SocketEntry {
    fileprivate var processName: String { process.name }
    fileprivate var pid: Int32 { process.pid }
    fileprivate var localText: String { local.description }
    fileprivate var remoteText: String { remote.port == 0 ? "" : remote.description }
    fileprivate var stateText: String { state ?? "" }
}

/// Open sockets on this Mac right now. Needs no privileges and no capture.
struct ConnectionsView: View {
    @State private var rows: [SocketEntry] = []
    @State private var order = [KeyPathComparator(\SocketEntry.processName)]
    @State private var selection: String?
    @State private var scope = Scope.all

    enum Scope: Hashable { case all, connected, listening }

    var body: some View {
        let visible = rows.filter { scope == .all || (scope == .listening ? $0.isListening : $0.remote.port != 0) }
        VStack(spacing: 0) {
            Picker("Show", selection: $scope) {
                Text("All").tag(Scope.all)
                Text("Connected").tag(Scope.connected)
                Text("Listening").tag(Scope.listening)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .padding(8)
            Divider()
            SearchableTable(rows: visible, version: visible.hashValue, prompt: "Search processes, addresses, ports", empty: "No Open Connections", matches: { e, q in
                contains(e.process.name, q) || contains(e.local.description, q) || contains(e.remote.description, q) || String(e.process.pid) == q
            }, order: $order) { rows in
                Table(rows, selection: $selection, sortOrder: $order) {
                    TableColumn("Process", value: \.processName) { Text(verbatim: $0.process.name).help(Text(verbatim: $0.executable)) }.width(min: 120, ideal: 200)
                    TableColumn("PID", value: \.pid) { Text(verbatim: String($0.process.pid)).monospacedDigit() }.width(60)
                    TableColumn("Type") { Text(verbatim: $0.transport.title) }.width(45)
                    TableColumn("Local Address", value: \.localText).width(min: 140, ideal: 210)
                    TableColumn("Remote Address", value: \.remoteText).width(min: 140, ideal: 230)
                    TableColumn("State", value: \.stateText).width(110)
                }
            }
            Divider()
            Text("Processes of other users, including most system services, are visible only while capturing.").font(.callout).foregroundStyle(.secondary).padding(6)
        }
        .frame(minWidth: 700, minHeight: 360)
        .task {
            while !Task.isCancelled {
                rows = await Task.detached { SocketEntry.all() }.value
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }
}
