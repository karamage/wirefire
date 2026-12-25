import SwiftUI
import WireCapture
import WireCore

/// Samples interface counters once a second for the sparklines. Needs no privileges.
@MainActor @Observable
final class InterfaceMonitor {
    private(set) var interfaces: [NetworkInterface] = []
    /// Bytes per second, oldest first.
    private(set) var history: [String: [Double]] = [:]
    @ObservationIgnored private var last: [String: UInt64] = [:]

    static let length = 40

    func run() async {
        var previous = ContinuousClock.now
        while !Task.isCancelled {
            let current = NetworkInterface.all(), now = ContinuousClock.now
            let elapsed = max(0.1, Double(previous.duration(to: now).components.attoseconds) / 1e18 + Double(previous.duration(to: now).components.seconds))
            for i in current {
                let total = i.receivedBytes &+ i.sentBytes
                if let before = last[i.name], total >= before {
                    history[i.name, default: []].append(Double(total - before) / elapsed)
                    if history[i.name]!.count > Self.length { history[i.name]!.removeFirst() }
                }
                last[i.name] = total
            }
            interfaces = current
            previous = now
            try? await Task.sleep(for: .seconds(1))
        }
    }
}

struct WelcomeView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(WindowState.self) private var ui
    @AppStorage(Preferences.Key.captureFilter) private var captureFilter = ""
    @State private var monitor = InterfaceMonitor()
    @State private var selection: Set<String> = []
    @State private var showsAll = false

    private var shown: [NetworkInterface] {
        // Most Macs have a dozen internal interfaces without an address that nobody wants to capture.
        showsAll ? monitor.interfaces : monitor.interfaces.filter { $0.isUp && (!$0.addresses.allSatisfy { $0.hasPrefix("fe80") } || selection.contains($0.name)) }
    }

    private var filterProblem: String? { CaptureFilter.problem(in: captureFilter) }

    var body: some View {
        HStack(spacing: 0) {
            capture.frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            sidebar.frame(width: 300)
        }
        .task { await monitor.run() }
        .onChange(of: monitor.interfaces.count) { if selection.isEmpty, let first = monitor.interfaces.first { selection = [first.name] } }
    }

    private var capture: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Capture").font(.largeTitle.bold())
                Text("Choose one or more interfaces to see their traffic, with the app behind every packet.").foregroundStyle(.secondary)
            }
            List(shown, selection: $selection) { i in
                InterfaceRow(interface: i, history: monitor.history[i.name] ?? [])
            }
            .listStyle(.inset(alternatesRowBackgrounds: false))
            .clipShape(.rect(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator))
            .contextMenu(forSelectionType: String.self) { _ in } primaryAction: { start(Array($0)) }
            Toggle("Show inactive and internal interfaces", isOn: $showsAll)
            VStack(alignment: .leading, spacing: 5) {
                TextField("Capture filter (optional), e.g. tcp port 443 or host 1.1.1.1", text: $captureFilter)
                    .font(.body.monospaced())
                    .textFieldStyle(.roundedBorder)
                if let filterProblem {
                    Label { Text(verbatim: filterProblem) } icon: { Image(systemName: "exclamationmark.triangle.fill") }.font(.callout).foregroundStyle(.red)
                }
            }
            HStack(spacing: 12) {
                Button { start(Array(selection)) } label: { Label("Start Capture", systemImage: "record.circle").padding(.horizontal, 6) }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .keyboardShortcut(.defaultAction)
                    .disabled(selection.isEmpty || filterProblem != nil)
                if !LiveCapture.canReadBPF {
                    Text("macOS asks for an administrator password. Only Apple's tcpdump runs with privileges, never Wirefire itself.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(28)
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                action("Open Capture File…", "folder", #selector(AppDelegate.openDocument))
                Button { ui.sheet = .remote } label: { Label("Capture over SSH…", systemImage: "server.rack").frame(maxWidth: .infinity, alignment: .leading) }
                action("Show Open Connections", "network", #selector(AppDelegate.showConnections))
                if let sample = Bundle.main.url(forResource: "Sample", withExtension: "pcapng") {
                    Button { session.open(sample) } label: { Label("Explore a Sample Capture", systemImage: "sparkles").frame(maxWidth: .infinity, alignment: .leading) }
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
            Text("Recent").font(.headline)
            let recent = NSDocumentController.shared.recentDocumentURLs
            if recent.isEmpty {
                Text("Files you open appear here. You can also drop them on this window.").foregroundStyle(.secondary)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(recent, id: \.self) { url in
                            Button { session.open(url) } label: {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(verbatim: url.lastPathComponent).lineLimit(1)
                                    Text(verbatim: (url.deletingLastPathComponent().path as NSString).abbreviatingWithTildeInPath)
                                        .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 4)
                                .contentShape(.rect)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            Spacer(minLength: 0)
        }
        .padding(20)
        .background(.background.secondary)
    }

    private func action(_ title: LocalizedStringKey, _ symbol: String, _ selector: Selector) -> some View {
        Button { NSApp.sendAction(selector, to: nil, from: nil) } label: { Label(title, systemImage: symbol).frame(maxWidth: .infinity, alignment: .leading) }
    }

    private func start(_ names: [String]) {
        guard !names.isEmpty, filterProblem == nil else { return }
        session.start(CaptureRequest(source: .local(interfaces: names.sorted()), filter: captureFilter))
    }
}

private struct InterfaceRow: View {
    let interface: NetworkInterface
    let history: [Double]

    private var symbol: String {
        switch interface.kind {
        case .wifi: return "wifi"
        case .ethernet: return "cable.connector"
        case .loopback: return "arrow.triangle.2.circlepath"
        case .tunnel: return "lock.shield"
        case .bridge: return "point.3.connected.trianglepath.dotted"
        case .other: return "network"
        }
    }

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol).frame(width: 22).foregroundStyle(interface.isUp ? .primary : .tertiary)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(verbatim: interface.displayName ?? interface.name).fontWeight(.medium)
                    if interface.displayName != nil { Text(verbatim: interface.name).foregroundStyle(.secondary) }
                }
                Text(verbatim: interface.addresses.prefix(2).joined(separator: "  ")).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            Text(verbatim: Format.rate(bitsPerSecond: (history.last ?? 0) * 8)).font(.callout.monospacedDigit()).foregroundStyle(.secondary)
            Sparkline(values: history, capacity: InterfaceMonitor.length).frame(width: 110, height: 24)
        }
        .padding(.vertical, 5)
        .accessibilityElement(children: .combine)
    }
}

/// Recent activity, scaled to its own peak.
struct Sparkline: View {
    let values: [Double]
    let capacity: Int

    var body: some View {
        Canvas { context, size in
            let peak = max(values.max() ?? 0, 1)
            let step = size.width / CGFloat(max(1, capacity - 1)), offset = CGFloat(capacity - values.count) * step
            var line = Path()
            for (i, v) in values.enumerated() {
                let p = CGPoint(x: offset + CGFloat(i) * step, y: size.height - 1 - CGFloat(v / peak) * (size.height - 3))
                if i == 0 { line.move(to: p) } else { line.addLine(to: p) }
            }
            context.stroke(line, with: .color(ChartInk.received), style: StrokeStyle(lineWidth: 1.5, lineJoin: .round))
        }
        .accessibilityHidden(true)
    }
}

struct RemoteCaptureView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var target = Preferences.sshTarget ?? .init(host: "")
    @State private var port = Preferences.sshTarget?.port.map(String.init) ?? ""
    @State private var filter = ""

    private var isValid: Bool {
        !target.host.isEmpty && !target.interface.isEmpty && (port.isEmpty || UInt16(port) != nil) && CaptureFilter.problem(in: filter) == nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Capture over SSH").font(.headline)
            Text("Runs tcpdump on the other machine and shows its packets here. Log in with an SSH key; passwords are not supported. The SSH connection itself is left out of the capture.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Form {
                TextField("Host", text: $target.host, prompt: Text(verbatim: "user@server.example.com"))
                TextField("Port", text: $port, prompt: Text(verbatim: "22"))
                TextField("Interface", text: $target.interface, prompt: Text(verbatim: "any"))
                TextField("Capture filter", text: $filter, prompt: Text(verbatim: "port 80"))
                Toggle("Use sudo without a password", isOn: $target.usesSudo)
            }
            if let problem = CaptureFilter.problem(in: filter) { Text(verbatim: problem).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Start Capture") {
                    target.port = Int(port)
                    Preferences.sshTarget = target
                    dismiss()
                    session.start(CaptureRequest(source: .ssh(target), filter: filter))
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!isValid)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}
