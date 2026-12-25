import SwiftUI
import WireCore

/// What a person wants to know first: how much, who, and what is wrong.
struct OverviewView: View {
    @Environment(CaptureSession.self) private var session
    @State private var summary = Summary()

    struct Summary: Sendable {
        var series: TrafficSeries?
        var endpoints: [EndpointSummary] = []
        var processes: [ProcessSummary] = []
    }

    var body: some View {
        let s = session.snapshot
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                tiles(s)
                if let series = summary.series { TrafficChart(series: series, height: 130) }
                VStack(alignment: .leading, spacing: 10) {
                    Text("Findings").font(.title3.bold())
                    if s.findings.isEmpty {
                        Label("Nothing suspicious in this capture.", systemImage: "checkmark.circle.fill").foregroundStyle(.secondary)
                    }
                    ForEach(s.findings.sorted { ($0.kind.severity, $0.count) > ($1.kind.severity, $1.count) }) { FindingRow(finding: $0) }
                }
                HStack(alignment: .top, spacing: 28) {
                    if !summary.processes.isEmpty {
                        Ranking(title: "Busiest Processes", rows: summary.processes.prefix(6).map { p in
                            .init(id: p.name, title: p.name, detail: p.topHosts.first ?? "", bytes: p.bytes, filter: "process.name == \"\(p.name)\"")
                        }, total: summary.processes.reduce(0) { $0 + $1.bytes })
                    }
                    let hosts = summary.endpoints.filter { !$0.address.isPrivate }
                    Ranking(title: hosts.isEmpty ? "Busiest Addresses" : "Busiest Servers", rows: (hosts.isEmpty ? summary.endpoints : hosts).prefix(6).map { e in
                        .init(id: e.address.description, title: e.name ?? e.address.description, detail: e.name == nil ? "" : e.address.description, bytes: e.bytes,
                              filter: e.address.isIP ? "ip.addr == \(e.address)" : "eth.addr == \(e.address)")
                    }, total: max(1, s.hierarchy.root.bytes))
                }
            }
            .padding(24)
            .frame(maxWidth: 1100, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .task(id: s.packets.count) {
            summary = await Task.detached { Summary(series: TrafficSeries(s, maximum: 160), endpoints: s.endpoints(), processes: s.processTotals()) }.value
        }
    }

    private func tiles(_ s: CaptureSnapshot) -> some View {
        let duration = max(0, (s.packets.last?.time ?? 0) - s.environment.startTime), seconds = Double(duration) / 1e9
        return HStack(spacing: 32) {
            Tile("Packets", s.packets.count.formatted())
            Tile("Data", Format.bytes(s.hierarchy.root.bytes))
            Tile("Duration", Format.duration(s.packets.isEmpty ? 0 : duration))
            Tile("Average Rate", seconds > 0 ? Format.rate(bitsPerSecond: Double(s.hierarchy.root.bytes) * 8 / seconds) : "–")
            Tile("Conversations", s.flows.count.formatted())
        }
    }
}

private struct Tile: View {
    let title: LocalizedStringKey, value: String

    init(_ title: LocalizedStringKey, _ value: String) { (self.title, self.value) = (title, value) }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.callout).foregroundStyle(.secondary)
            Text(verbatim: value).font(.title2.weight(.semibold))
        }
        .accessibilityElement(children: .combine)
    }
}

private struct FindingRow: View {
    @Environment(CaptureSession.self) private var session
    let finding: Finding
    @State private var isExpanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button { withAnimation(.snappy(duration: 0.2)) { isExpanded.toggle() } } label: {
                HStack(spacing: 10) {
                    Image(systemName: finding.kind.severity.symbol).foregroundStyle(finding.kind.severity.color).frame(width: 20)
                        .accessibilityLabel(Text(verbatim: localized(finding.kind.severity.title)))
                    Text(verbatim: localized(finding.kind.title)).fontWeight(.medium)
                    if let example = finding.occurrences.first, !isExpanded { Text(verbatim: example.text).foregroundStyle(.secondary).lineLimit(1) }
                    Spacer()
                    Text(verbatim: finding.count.formatted()).monospacedDigit().foregroundStyle(.secondary)
                    Image(systemName: "chevron.right").rotationEffect(.degrees(isExpanded ? 90 : 0)).foregroundStyle(.tertiary)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            if isExpanded {
                VStack(alignment: .leading, spacing: 8) {
                    Text(verbatim: localized(finding.kind.explanation)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    ForEach(finding.occurrences.prefix(8)) { o in
                        Button { session.go(to: o.frame) } label: {
                            HStack(alignment: .firstTextBaseline) {
                                Text(verbatim: "#\(o.frame)").monospacedDigit().foregroundStyle(.link)
                                Text(verbatim: o.text).lineLimit(1)
                            }
                            .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                        .help("Show this packet")
                    }
                    if let filter = finding.kind.filter { Button("Show All in Packet List") { session.setFilter(filter) } }
                }
                .padding(.leading, 30)
            }
        }
        .padding(12)
        .background(.background.secondary, in: .rect(cornerRadius: 8))
    }
}

private struct Ranking: View {
    struct Row: Identifiable {
        let id: String, title: String, detail: String, bytes: Int, filter: String
    }

    @Environment(CaptureSession.self) private var session
    let title: LocalizedStringKey, rows: [Row], total: Int

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.title3.bold())
            ForEach(rows) { r in
                Button { session.setFilter(r.filter) } label: {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(alignment: .firstTextBaseline) {
                            Text(verbatim: r.title).lineLimit(1)
                            Text(verbatim: r.detail).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            Spacer()
                            Text(verbatim: Format.bytes(r.bytes)).monospacedDigit().foregroundStyle(.secondary)
                        }
                        ShareBar(fraction: Double(r.bytes) / Double(max(1, total)), color: ChartInk.received)
                    }
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .help("Show these packets")
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }
}
