import Charts
import SwiftUI
import WireCore

/// One conversation: its contents, its packets as a ladder diagram, and its sequence numbers over time.
struct StreamView: View {
    @Environment(CaptureSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    let flow: FlowSummary
    let snapshot: CaptureSnapshot

    enum Tab: Hashable { case contents, ladder, sequence }
    enum Direction: Hashable { case both, fromClient, fromServer }

    @State var tab = Tab.contents
    @State private var direction = Direction.both
    @State private var layer = FollowedStream.Layer.raw
    @State private var showsHex = false
    @State private var stream: FollowedStream?
    @State private var packets: [PacketRecord] = []

    private var canDecrypt: Bool { FollowedStream.hasDecryptedData(flow, in: snapshot) }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: flow.host ?? flow.b.description).font(.headline)
                    Text(verbatim: "\(flow.a) ↔ \(flow.b)").font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                Picker("Show", selection: $tab) {
                    Text("Contents").tag(Tab.contents)
                    Text("Sequence Diagram").tag(Tab.ladder)
                    if flow.transport == .tcp { Text("TCP Sequence").tag(Tab.sequence) }
                }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
            }
            .padding(14)
            Divider()
            Group {
                switch tab {
                case .contents: contents
                case .ladder: LadderView(flow: flow, packets: packets, start: snapshot.environment.startTime) { go($0) }
                case .sequence: SequenceChart(flow: flow, packets: packets) { go($0) }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            Divider()
            HStack {
                if tab == .contents {
                    Picker("Direction", selection: $direction) {
                        Text("Both directions").tag(Direction.both)
                        Text("Only client").tag(Direction.fromClient)
                        Text("Only server").tag(Direction.fromServer)
                    }
                    .labelsHidden().fixedSize()
                    if canDecrypt {
                        Picker("Layer", selection: $layer) {
                            Text("Decrypted").tag(FollowedStream.Layer.decrypted)
                            Text("Raw").tag(FollowedStream.Layer.raw)
                        }
                        .labelsHidden().fixedSize()
                    }
                    Toggle("Hex", isOn: $showsHex)
                    Button("Save…", action: save).disabled(stream == nil)
                }
                Spacer()
                Button("Show Packets") { dismiss(); session.setFilter(CaptureSession.filter(for: flow)) }
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(12)
        }
        .frame(minWidth: 860, idealWidth: 1000, minHeight: 560, idealHeight: 700)
        .onAppear { if canDecrypt { layer = .decrypted } }
        .task(id: layer) {
            let (flow, snapshot, layer) = (flow, snapshot, layer)
            stream = nil
            stream = await Task.detached { FollowedStream.follow(flow, layer: layer, in: snapshot) }.value
        }
        .task {
            let (flow, snapshot) = (flow, snapshot)
            packets = await Task.detached { snapshot.packets.dropFirst(Int(flow.firstFrame) - 1).lazy.filter { $0.flow == flow.id }.prefix(5000).map { $0 } }.value
        }
    }

    private func go(_ frame: UInt32) {
        dismiss()
        session.go(to: frame)
    }

    private var shown: [FollowedStream.Chunk] {
        (stream?.chunks ?? []).filter { direction == .both || $0.fromInitiator == (direction == .fromClient) }
    }

    @ViewBuilder private var contents: some View {
        if let stream {
            if stream.chunks.isEmpty {
                ContentUnavailableView("No Data", systemImage: "text.bubble", description: Text("This conversation carried no payload."))
            } else {
                VStack(spacing: 0) {
                    HStack(spacing: 16) {
                        key(.sent, "Client")
                        key(.received, "Server")
                        Spacer()
                        if stream.isTruncated || shown.reduce(0, { $0 + $1.bytes.count }) > Self.displayLimit { Text("Long stream: only the beginning is shown.").foregroundStyle(.secondary) }
                    }
                    .font(.callout).padding(.horizontal, 14).padding(.vertical, 6)
                    TextPane(text: text)
                }
            }
        } else {
            ProgressView()
        }
    }

    private enum Side { case sent, received }

    private func key(_ side: Side, _ title: LocalizedStringKey) -> some View {
        HStack(spacing: 5) {
            RoundedRectangle(cornerRadius: 3).fill(Color(nsColor: Self.ink(side)).opacity(0.25)).frame(width: 14, height: 10)
            Text(title)
        }
    }

    private static func ink(_ side: Side) -> NSColor { NSColor(side == .sent ? ChartInk.sent : ChartInk.received) }

    private static let displayLimit = 2 << 20

    private var text: NSAttributedString {
        let out = NSMutableAttributedString()
        var left = Self.displayLimit
        // Neighboring chunks from one side form one passage; characters may span packets.
        var passage = [UInt8](), isClient = true
        func flush() {
            guard !passage.isEmpty else { return }
            var s = showsHex ? HexDump.text(passage) : FollowedStream.text(passage)
            if !s.hasSuffix("\n") { s += "\n" }
            out.append(NSAttributedString(string: s, attributes: [.backgroundColor: Self.ink(isClient ? .sent : .received).withAlphaComponent(0.13)]))
            passage = []
        }
        for c in shown where left > 0 {
            if c.fromInitiator != isClient { flush(); isClient = c.fromInitiator }
            passage += c.bytes.prefix(left)
            left -= c.bytes.count
        }
        flush()
        return out
    }

    private func save() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "stream.bin"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        try? Data(shown.flatMap(\.bytes)).write(to: url)
    }
}

/// Packets as arrows between the two hosts.
private struct LadderView: View {
    let flow: FlowSummary, packets: [PacketRecord], start: Int64
    let onSelect: (UInt32) -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Color.clear.frame(width: 90, height: 1)
                Text(verbatim: flow.a.description).frame(maxWidth: .infinity, alignment: .leading)
                Text(verbatim: flow.b.description).frame(maxWidth: .infinity, alignment: .trailing)
            }
            .font(.callout.weight(.medium)).padding(.horizontal, 18).padding(.vertical, 8)
            Divider()
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(packets) { r in
                        Button { onSelect(r.number) } label: { row(r) }.buttonStyle(.plain).help("Show this packet")
                    }
                }
                .padding(.horizontal, 18)
            }
        }
    }

    private func row(_ r: PacketRecord) -> some View {
        let isForward = r.sourceEndpoint == flow.a, isProblem = !r.tcpAnalysis.isDisjoint(with: .problems) || r.tcpFlags.contains(.rst)
        let color = isProblem ? ChartInk.problem : isForward ? ChartInk.sent : ChartInk.received
        return HStack(spacing: 0) {
            Text(verbatim: String(format: "%.6f", Double(r.time - start) / 1e9)).font(.caption.monospacedDigit()).foregroundStyle(.secondary).frame(width: 90, alignment: .leading)
            ZStack(alignment: .bottom) {
                Canvas { c, size in
                    var rails = Path()
                    for x in [0.5, size.width - 0.5] { rails.move(to: CGPoint(x: x, y: 0)); rails.addLine(to: CGPoint(x: x, y: size.height)) }
                    c.stroke(rails, with: .color(.secondary.opacity(0.4)))
                    let y = size.height - 7, from = isForward ? 3 : size.width - 3, to = isForward ? size.width - 3 : 3, back: CGFloat = isForward ? -7 : 7
                    var arrow = Path()
                    arrow.move(to: CGPoint(x: from, y: y)); arrow.addLine(to: CGPoint(x: to, y: y))
                    arrow.move(to: CGPoint(x: to + back, y: y - 4)); arrow.addLine(to: CGPoint(x: to, y: y)); arrow.addLine(to: CGPoint(x: to + back, y: y + 4))
                    c.stroke(arrow, with: .color(color), lineWidth: 1.5)
                }
                HStack(spacing: 5) {
                    if isProblem { Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(color) }
                    Text(verbatim: r.info).lineLimit(1)
                }
                .font(.callout).padding(.horizontal, 24).padding(.bottom, 11)
            }
            .frame(height: 36)
        }
        .contentShape(.rect)
    }
}

/// Sequence numbers over time (a Stevens graph): slope is throughput, steps are stalls, marks below the line are resends.
private struct SequenceChart: View {
    let flow: FlowSummary, packets: [PacketRecord]
    let onSelect: (UInt32) -> Void
    @State private var fromServer = true
    @State private var hovered: PacketRecord?

    private var points: [PacketRecord] {
        let all = packets.filter { $0.payloadLength > 0 && ($0.sourceEndpoint == flow.b) == fromServer }
        guard all.count > 1500 else { return all }
        // Thin out ordinary segments, but never the interesting ones.
        let step = all.count / 1500 + 1
        return all.enumerated().filter { $0.offset % step == 0 || !$0.element.tcpAnalysis.isDisjoint(with: .anyRetransmission) }.map(\.element)
    }

    private func seconds(_ r: PacketRecord) -> Double { Double(r.time - flow.firstTime) / 1e9 }

    var body: some View {
        let points = points
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Picker("Data sent by", selection: $fromServer) {
                    Text("Server").tag(true)
                    Text("Client").tag(false)
                }
                .pickerStyle(.segmented).fixedSize()
                Spacer()
                if let hovered { Text(verbatim: "#\(hovered.number)  \(hovered.info)").font(.callout.monospacedDigit()).lineLimit(1) }
            }
            if points.isEmpty {
                ContentUnavailableView("No Data", systemImage: "chart.xyaxis.line", description: Text("This side sent no payload."))
            } else {
                Chart(points) { r in
                    let isResent = !r.tcpAnalysis.isDisjoint(with: .anyRetransmission)
                    PointMark(x: .value("Time", seconds(r)), y: .value("Sequence", Int(r.relativeSequence)))
                        .symbolSize(isResent ? 60 : 14)
                        .symbol(isResent ? .cross : .circle)
                        .foregroundStyle(isResent ? ChartInk.problem : ChartInk.received)
                }
                .chartXAxisLabel("Seconds since the conversation began")
                .chartYAxisLabel("Bytes sent (relative sequence number)")
                .chartOverlay { proxy in
                    GeometryReader { g in
                        Rectangle().fill(.clear).contentShape(.rect)
                            .onContinuousHover { phase in
                                guard case .active(let p) = phase, let f = proxy.plotFrame else { hovered = nil; return }
                                hovered = points.min { distance($0, p, proxy, g[f]) < distance($1, p, proxy, g[f]) }
                            }
                            .onTapGesture { if let hovered { onSelect(hovered.number) } }
                    }
                }
                HStack(spacing: 16) {
                    Label("Data segment", systemImage: "circle.fill").foregroundStyle(ChartInk.received)
                    Label("Retransmission", systemImage: "plus").foregroundStyle(ChartInk.problem)
                    Text("Click a point to show its packet.").foregroundStyle(.secondary)
                }
                .font(.callout)
            }
        }
        .padding(18)
    }

    private func distance(_ r: PacketRecord, _ p: CGPoint, _ proxy: ChartProxy, _ f: CGRect) -> CGFloat {
        guard let x = proxy.position(forX: seconds(r)), let y = proxy.position(forY: Int(r.relativeSequence)) else { return .infinity }
        return hypot(x + f.minX - p.x, y + f.minY - p.y)
    }
}
