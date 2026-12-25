import Charts
import SwiftUI
import WireCore

/// Series colors checked for color-vision deficiencies against both window backgrounds.
enum ChartInk {
    static let received = dynamic(0x257DE0, 0x338CED)
    static let sent = dynamic(0xF47230, 0xE76624)
    static let problem = dynamic(0xDC3C3D, 0xDC3C3D)

    private static func dynamic(_ light: Int, _ dark: Int) -> Color {
        func color(_ hex: Int) -> NSColor {
            NSColor(srgbRed: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255, alpha: 1)
        }
        return Color(nsColor: NSColor(name: nil) { $0.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? color(dark) : color(light) })
    }
}

/// Throughput over time, split by direction when the capture knows it.
struct TrafficChart: View {
    enum Measure { case rate, packets, retransmissions }

    let series: TrafficSeries
    var measure = Measure.rate
    let height: CGFloat
    var onSelect: ((TrafficSeries.Bucket) -> Void)?
    @State private var hovered: TrafficSeries.Bucket?

    private struct Point: Identifiable {
        let id: Int, time: Double, value: Double, name: String
    }

    private var hasDirections: Bool { measure == .rate && series.buckets.contains { $0.inbound > 0 || $0.outbound > 0 } }

    private func value(_ b: TrafficSeries.Bucket) -> Double {
        switch measure {
        case .rate: return Double(b.bytes) * 8 / series.interval
        case .packets: return Double(b.packets) / series.interval
        case .retransmissions: return Double(b.retransmissions)
        }
    }

    private func label(_ v: Double) -> String { measure == .rate ? Format.rate(bitsPerSecond: v) : v.formatted(.number.precision(.significantDigits(1...3))) }

    private var points: [Point] {
        let received = String(localized: "Received"), sent = String(localized: "Sent")
        if hasDirections {
            return series.buckets.map { Point(id: $0.index * 2, time: $0.time, value: Double($0.inbound) * 8 / series.interval, name: received) }
                + series.buckets.map { Point(id: $0.index * 2 + 1, time: $0.time, value: Double($0.outbound) * 8 / series.interval, name: sent) }
        }
        return series.buckets.map { Point(id: $0.index, time: $0.time, value: value($0), name: "") }
    }

    private var ticks: AxisMarkValues {
        let highest = series.buckets.map(\.retransmissions).max() ?? 0
        return measure == .retransmissions && highest <= 4 ? .stride(by: 1.0) : .automatic(desiredCount: 4)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            readout.font(.callout.monospacedDigit()).foregroundStyle(.secondary).frame(height: 18)
            Chart {
                ForEach(points) { p in
                    if measure == .retransmissions {
                        if p.value > 0 { BarMark(x: .value("Time", p.time), y: .value("Value", p.value), width: 3).foregroundStyle(ChartInk.problem) }
                    } else {
                        LineMark(x: .value("Time", p.time), y: .value("Value", p.value), series: .value("Direction", p.name))
                            .foregroundStyle(p.name == String(localized: "Sent") ? ChartInk.sent : ChartInk.received)
                            .lineStyle(StrokeStyle(lineWidth: 2, lineJoin: .round))
                    }
                }
                if let hovered { RuleMark(x: .value("Time", hovered.time)).foregroundStyle(.secondary.opacity(0.6)).lineStyle(StrokeStyle(lineWidth: 1)) }
            }
            .chartXScale(domain: 0...max(series.buckets.last?.time ?? 1, series.interval))
            .chartXAxis { AxisMarks { v in AxisGridLine().foregroundStyle(.quaternary); AxisValueLabel { if let t = v.as(Double.self) { Text(verbatim: Self.time(t)) } } } }
            .chartYAxis {
                AxisMarks(values: ticks) { v in
                    AxisGridLine().foregroundStyle(.quaternary)
                    // The same width in every chart keeps the time axes of stacked charts aligned.
                    AxisValueLabel { if let y = v.as(Double.self) { Text(verbatim: label(y)).frame(width: 70, alignment: .leading) } }
                }
            }
            .chartOverlay { proxy in
                GeometryReader { g in
                    Rectangle().fill(.clear).contentShape(.rect)
                        .onContinuousHover { phase in
                            if case .active(let p) = phase, let frame = proxy.plotFrame { hovered = bucket(at: p.x - g[frame].minX, proxy) } else { hovered = nil }
                        }
                        .onTapGesture { if let hovered { onSelect?(hovered) } }
                }
            }
            .frame(height: height)
        }
        .accessibilityElement(children: .contain)
    }

    private static func time(_ t: Double) -> String { t == 0 ? "0" : Format.duration(Int64(t * 1e9)).replacingOccurrences(of: ".000 s", with: " s").replacingOccurrences(of: ".00 ms", with: " ms") }

    private func bucket(at x: CGFloat, _ proxy: ChartProxy) -> TrafficSeries.Bucket? {
        guard let t: Double = proxy.value(atX: x) else { return nil }
        let i = Int((t / series.interval).rounded())
        return series.buckets.indices.contains(i) ? series.buckets[i] : nil
    }

    @ViewBuilder private var readout: some View {
        HStack(spacing: 14) {
            if hasDirections {
                key(ChartInk.received, String(localized: "Received"), hovered.map { Format.rate(bitsPerSecond: Double($0.inbound) * 8 / series.interval) })
                key(ChartInk.sent, String(localized: "Sent"), hovered.map { Format.rate(bitsPerSecond: Double($0.outbound) * 8 / series.interval) })
            } else {
                Text(measure == .rate ? "Throughput" : measure == .packets ? "Packets per second" : "Retransmissions")
                if let hovered { Text(verbatim: label(value(hovered))).foregroundStyle(.primary) }
            }
            if let hovered { Text("at \(Self.time(hovered.time))") }
        }
    }

    private func key(_ color: Color, _ name: String, _ value: String?) -> some View {
        HStack(spacing: 5) {
            RoundedRectangle(cornerRadius: 1).fill(color).frame(width: 12, height: 3)
            Text(verbatim: name)
            if let value { Text(verbatim: value).foregroundStyle(.primary) }
        }
    }
}

struct GraphView: View {
    @Environment(CaptureSession.self) private var session
    @State private var series: TrafficSeries?

    private struct Input: Equatable { let packets: Int, matches: Int?, generation: Int }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                if let filter = session.filter {
                    HStack {
                        Text("Only packets matching:").foregroundStyle(.secondary)
                        Text(verbatim: filter.text).font(.body.monospaced()).lineLimit(1)
                        Button("Clear Filter") { session.clearFilter() }.buttonStyle(.link)
                    }
                }
                if let series {
                    TrafficChart(series: series, height: 260, onSelect: show)
                    TrafficChart(series: series, measure: .packets, height: 150, onSelect: show)
                    if series.buckets.contains(where: { $0.retransmissions > 0 }) {
                        TrafficChart(series: series, measure: .retransmissions, height: 110, onSelect: show)
                    }
                    Text("Each point covers \(Format.duration(Int64(series.interval * 1e9))). Click a chart to go to the first packet at that time.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            .padding(24)
        }
        .task(id: Input(packets: session.snapshot.packets.count, matches: session.matches?.count, generation: session.listGeneration)) {
            let s = session.snapshot, matches = session.matches
            series = await Task.detached { TrafficSeries(s, packets: matches) }.value
        }
    }

    private func show(_ bucket: TrafficSeries.Bucket) {
        let s = session.snapshot, start = s.environment.startTime + Int64(bucket.time * 1e9)
        let candidates = session.matches ?? Array(s.packets.indices)
        if let i = candidates.first(where: { s.packets[$0].time >= start }) { session.go(to: s.packets[i].number) }
    }
}

struct HierarchyView: View {
    @Environment(CaptureSession.self) private var session

    private struct Row: Identifiable {
        let node: ProtocolHierarchy.Node, depth: Int
        var id: Int { node.id }
    }

    private func rows(_ h: ProtocolHierarchy) -> [Row] {
        var out = [Row]()
        func visit(_ id: Int, _ depth: Int) {
            out.append(Row(node: h.nodes[id], depth: depth))
            for child in h.nodes[id].children.sorted(by: { h.nodes[$0].bytes > h.nodes[$1].bytes }) { visit(child, depth + 1) }
        }
        for child in h.root.children.sorted(by: { h.nodes[$0].bytes > h.nodes[$1].bytes }) { visit(child, 0) }
        return out
    }

    var body: some View {
        let h = session.snapshot.hierarchy, total = max(1, h.root.bytes)
        Table(rows(h)) {
            TableColumn("Protocol") { r in Text(verbatim: r.node.name).padding(.leading, CGFloat(r.depth) * 18) }.width(min: 220, ideal: 340)
            TableColumn("Packets") { r in Text(r.node.packets, format: .number).monospacedDigit() }.width(90)
            TableColumn("Bytes") { r in Text(verbatim: Format.bytes(r.node.bytes)).monospacedDigit() }.width(90)
            TableColumn("Share of Bytes") { r in
                HStack {
                    ShareBar(fraction: Double(r.node.bytes) / Double(total), color: ChartInk.received)
                    Text(Double(r.node.bytes) / Double(total), format: .percent.precision(.fractionLength(1))).monospacedDigit().frame(width: 56, alignment: .trailing)
                }
            }
        }
        .contextMenu(forSelectionType: Int.self) { _ in } primaryAction: { ids in if let id = ids.first { session.setFilter(h.nodes[id].abbrev) } }
    }
}
