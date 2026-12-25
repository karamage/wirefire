import SwiftUI
import UniformTypeIdentifiers
import WireCore

struct RootView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(WindowState.self) private var ui

    var body: some View {
        @Bindable var session = session
        @Bindable var ui = ui
        Group {
            if session.isEmpty { WelcomeView() } else { CaptureView() }
        }
        .frame(minWidth: 900, minHeight: 560)
        .navigationTitle(Text(verbatim: session.title))
        .dropDestination(for: URL.self) { urls, _ in
            urls.filter(\.isFileURL).forEach { (NSApp.delegate as? AppDelegate)?.open($0) }
            return !urls.isEmpty
        }
        .alert("Something went wrong", isPresented: Binding { session.errorMessage != nil } set: { if !$0 { session.errorMessage = nil } }) {
            Button("OK") {}
        } message: { Text(verbatim: session.errorMessage ?? "") }
        .sheet(item: $ui.sheet) { sheet in
            switch sheet {
            case .goToPacket: GoToPacketView()
            case .remote: RemoteCaptureView()
            case .stream(let flow): StreamView(flow: flow, snapshot: session.snapshot, tab: ui.streamTab)
            }
        }
    }
}

extension CaptureSession.Pane {
    var title: LocalizedStringKey {
        switch self {
        case .overview: return "Overview"
        case .packets: return "Packets"
        case .http: return "HTTP"
        case .dns: return "DNS"
        case .tls: return "TLS"
        case .conversations: return "Conversations"
        case .endpoints: return "Endpoints"
        case .processes: return "Processes"
        case .hierarchy: return "Protocols"
        case .graph: return "Graph"
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "stethoscope"
        case .packets: return "list.bullet.rectangle"
        case .http: return "globe"
        case .dns: return "signpost.right"
        case .tls: return "lock"
        case .conversations: return "arrow.left.arrow.right"
        case .endpoints: return "desktopcomputer"
        case .processes: return "app.badge"
        case .hierarchy: return "square.stack.3d.up"
        case .graph: return "chart.xyaxis.line"
        }
    }
}

private struct CaptureView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(WindowState.self) private var ui

    var body: some View {
        @Bindable var session = session
        NavigationSplitView {
            List(selection: Binding { session.pane } set: { if let new = $0 { session.pane = new } }) {
                Section("Capture") { ForEach([CaptureSession.Pane.overview, .packets]) { row($0) } }
                Section("Applications") { ForEach([CaptureSession.Pane.http, .dns, .tls]) { row($0) } }
                Section("Traffic") { ForEach([CaptureSession.Pane.conversations, .endpoints, .processes, .hierarchy, .graph]) { row($0) } }
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 260)
        } detail: {
            VStack(spacing: 0) {
                if let notice = session.notice { NoticeBar(text: notice) { session.notice = nil } }
                content.frame(maxWidth: .infinity, maxHeight: .infinity)
                Divider()
                StatusBar()
            }
            .toolbar { toolbar }
        }
    }

    private func row(_ pane: CaptureSession.Pane) -> some View {
        Label(pane.title, systemImage: pane.symbol).badge(badge(pane)).tag(pane)
    }

    private func badge(_ pane: CaptureSession.Pane) -> Int {
        let s = session.snapshot
        switch pane {
        case .overview: return s.findings.filter { $0.kind.severity >= .warning }.count
        case .http: return s.http.count
        case .dns: return s.dns.count
        case .tls: return s.tls.count
        case .conversations: return s.flows.count
        default: return 0
        }
    }

    @ViewBuilder private var content: some View {
        switch session.pane {
        case .overview: OverviewView()
        case .packets: PacketsView()
        case .http: HTTPView()
        case .dns: DNSView()
        case .tls: TLSView()
        case .conversations: ConversationsView()
        case .endpoints: EndpointsView()
        case .processes: ProcessesView()
        case .hierarchy: HierarchyView()
        case .graph: GraphView()
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            if session.isCapturing {
                Button { session.followsTail.toggle() } label: { Label("Follow New Packets", systemImage: session.followsTail ? "arrow.down.to.line.circle.fill" : "arrow.down.to.line.circle") }
                    .help("Keep the newest packet in view")
                Button { session.stop() } label: { Label("Stop", systemImage: "stop.fill").foregroundStyle(.red) }
                    .help("Stop capturing")
            } else if session.lastRequest != nil {
                Button { NSApp.sendAction(#selector(CaptureWindowController.toggleCapture), to: nil, from: nil) } label: { Label("Restart Capture", systemImage: "arrow.clockwise") }
                    .help("Capture again with the same settings")
            }
            Button { if let flow = session.selectedFlow { ui.sheet = .stream(flow) } } label: { Label("Follow Stream", systemImage: "text.bubble") }
                .disabled(session.selectedFlow == nil)
                .help("Read the selected packet's conversation")
            Button { NSApp.sendAction(#selector(AppDelegate.showSettings), to: nil, from: nil) } label: {
                Label("TLS Decryption", systemImage: session.snapshot.keyLog.isEmpty ? "lock" : "lock.open")
            }
            .help("Choose a TLS key log to decrypt traffic")
            Button { NSApp.sendAction(#selector(CaptureWindowController.saveDocument), to: nil, from: nil) } label: { Label("Save", systemImage: "square.and.arrow.down") }
                .disabled(session.snapshot.packets.isEmpty || session.isLoading)
                .help("Save as pcapng or pcap")
        }
    }
}

private struct NoticeBar: View {
    let text: String
    let dismiss: () -> Void

    var body: some View {
        HStack {
            Label { Text(verbatim: text) } icon: { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
            Spacer()
            Button("Dismiss", action: dismiss).buttonStyle(.link)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(.orange.opacity(0.12))
    }
}

private struct StatusBar: View {
    @Environment(CaptureSession.self) private var session

    var body: some View {
        let s = session.snapshot
        HStack(spacing: 14) {
            if case .loading(let fraction) = session.phase {
                ProgressView(value: fraction).frame(width: 120)
            } else if session.isCapturing {
                Label("Capturing", systemImage: "record.circle").foregroundStyle(.red)
            }
            Text("\(s.packets.count) packets")
            Text(verbatim: Format.bytes(s.hierarchy.root.bytes))
            if let last = s.packets.last { Text(verbatim: Format.duration(max(0, last.time - s.environment.startTime))) }
            Spacer()
            if let r = session.selectedRecord, let flow = session.selectedFlow {
                Text(verbatim: "#\(r.number)  \(flow.a) ↔ \(flow.b)").lineLimit(1).truncationMode(.middle)
            }
        }
        .font(.callout.monospacedDigit())
        .foregroundStyle(.secondary)
        .padding(.horizontal, 12)
        .frame(height: 26)
    }
}

struct PacketsView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(WindowState.self) private var ui
    @AppStorage(Preferences.Key.timeFormat) private var timeFormat = TimeFormat.relative
    @AppStorage(Preferences.Key.fontSize) private var fontSize = 12.0
    @AppStorage(Preferences.Key.showsNames) private var showsNames = true

    var body: some View {
        VStack(spacing: 0) {
            FilterBar(session: session, ui: ui)
            VSplitView {
                PacketListView(session: session, ui: ui, timeFormat: timeFormat, fontSize: fontSize, showsNames: showsNames)
                    .frame(minHeight: 140, idealHeight: 420, maxHeight: .infinity)
                    .overlay {
                        if session.filter != nil, session.visibleCount == 0, !session.isFiltering, !session.isLoading {
                            ContentUnavailableView {
                                Label("No Matching Packets", systemImage: "line.3.horizontal.decrease.circle")
                            } description: { Text(verbatim: session.filter?.text ?? "") } actions: {
                                Button("Clear Filter") { session.clearFilter() }
                            }
                        }
                    }
                HSplitView {
                    DetailTreeView(session: session, fontSize: fontSize).frame(minWidth: 300, idealWidth: 560, maxWidth: .infinity)
                    HexPane(session: session, fontSize: fontSize)
                        .frame(minWidth: 320, idealWidth: HexContentView.fullWidth(fontSize: fontSize), maxWidth: HexContentView.fullWidth(fontSize: fontSize))
                        .layoutPriority(1)
                }
                .frame(minHeight: 120, idealHeight: 300, maxHeight: .infinity)
                .overlay {
                    if session.dissection == nil {
                        ContentUnavailableView("No Packet Selected", systemImage: "cursorarrow.click", description: Text("Select a packet to see its fields and bytes."))
                            .background(.background)
                    }
                }
            }
        }
    }
}

struct GoToPacketView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""

    private var frame: UInt32? { UInt32(text).flatMap { session.snapshot.packets.frame($0) }?.number }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Go to Packet").font(.headline)
            TextField("Packet number, 1 to \(session.snapshot.packets.count)", text: $text).frame(width: 280).onSubmit(go)
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Go", action: go).keyboardShortcut(.defaultAction).disabled(frame == nil)
            }
        }
        .padding(20)
    }

    private func go() {
        guard let frame else { return }
        session.go(to: frame)
        dismiss()
    }
}

@MainActor @Observable
final class SaveOptions {
    let hasFilter: Bool, hasSecrets: Bool
    var onlyVisible = false
    var includeSecrets = false

    init(hasFilter: Bool, hasSecrets: Bool) { (self.hasFilter, self.hasSecrets) = (hasFilter, hasSecrets) }
}

struct SaveOptionsView: View {
    @Bindable var options: SaveOptions

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("End the name in .pcap for the older format, which cannot store processes, comments, or keys.").foregroundStyle(.secondary)
            Toggle("Only packets matching the filter", isOn: $options.onlyVisible).disabled(!options.hasFilter)
            Toggle("Include TLS secrets, so that anyone with the file can decrypt it", isOn: $options.includeSecrets).disabled(!options.hasSecrets)
        }
        .padding(16)
        .frame(width: 480, alignment: .leading)
    }
}
