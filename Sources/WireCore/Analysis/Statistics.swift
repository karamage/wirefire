import Foundation

/// Traffic per time slot.
public struct TrafficSeries: Sendable {
    public struct Bucket: Sendable, Identifiable {
        public let index: Int
        /// Seconds since the first packet.
        public let time: Double
        public var packets = 0
        public var bytes = 0
        public var inbound = 0
        public var outbound = 0
        public var retransmissions = 0
        public var id: Int { index }
    }

    public let interval: Double
    public let buckets: [Bucket]

    /// Picks a round interval that yields at most `maximum` buckets.
    public init(_ s: CaptureSnapshot, packets: [Int]? = nil, maximum: Int = 240) {
        let start = s.environment.startTime
        var latest = start
        // Merged captures may be slightly out of order, so look at every packet.
        for r in s.packets { latest = max(latest, r.time) }
        let span = max(Double(latest - start) / 1e9, 0.001)
        let steps = [0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 86400]
        let interval = steps.first { span / $0 <= Double(maximum) } ?? span / Double(maximum)
        self.interval = interval
        var out = (0...max(0, min(maximum, Int(span / interval)))).map { Bucket(index: $0, time: Double($0) * interval) }
        func add(_ r: PacketRecord) {
            let i = min(max(0, Int(Double(r.time - start) / 1e9 / interval)), out.count - 1)
            out[i].packets += 1
            out[i].bytes += Int(r.originalLength)
            if r.direction == .inbound { out[i].inbound += Int(r.originalLength) }
            if r.direction == .outbound { out[i].outbound += Int(r.originalLength) }
            if !r.tcpAnalysis.isDisjoint(with: .anyRetransmission) { out[i].retransmissions += 1 }
        }
        if let packets { for i in packets { add(s.packets[i]) } } else { for r in s.packets { add(r) } }
        buckets = out
    }
}

public struct EndpointSummary: Sendable, Identifiable {
    public let address: NetAddress
    public internal(set) var name: String?
    public internal(set) var packets = 0
    public internal(set) var sent = 0
    public internal(set) var received = 0
    public internal(set) var flows = 0
    public var id: NetAddress { address }
    public var bytes: Int { sent + received }
}

public struct ProcessSummary: Sendable, Identifiable {
    /// Processes sharing a name are combined; browsers run dozens of helpers.
    public let name: String
    public internal(set) var pids: Set<Int32> = []
    public internal(set) var packets = 0
    public internal(set) var sent = 0
    public internal(set) var received = 0
    public internal(set) var flows = 0
    public internal(set) var hosts: [String: Int] = [:]
    public var id: String { name }
    public var bytes: Int { sent + received }
    public var topHosts: [String] { hosts.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.map(\.key) }
}

extension CaptureSnapshot {
    public func endpoints() -> [EndpointSummary] {
        var map = [NetAddress: EndpointSummary]()
        for f in flows {
            for (address, sent, received) in [(f.a.address, f.bytes.sent, f.bytes.received), (f.b.address, f.bytes.received, f.bytes.sent)] where address != .none {
                var e = map[address] ?? EndpointSummary(address: address, name: names[address])
                e.packets += f.totalPackets
                e.sent += sent
                e.received += received
                e.flows += 1
                map[address] = e
            }
        }
        return map.values.sorted { $0.bytes > $1.bytes }
    }

    /// Traffic per local process. "Sent" is from the process's point of view.
    public func processTotals() -> [ProcessSummary] {
        var map = [String: ProcessSummary]()
        for f in flows {
            guard let p = process(of: f) else { continue }
            var e = map[p.name] ?? ProcessSummary(name: p.name)
            e.pids.insert(p.pid)
            e.packets += f.totalPackets
            e.sent += f.bytes.sent
            e.received += f.bytes.received
            e.flows += 1
            e.hosts[f.host ?? f.b.address.description, default: 0] += f.totalBytes
            map[p.name] = e
        }
        return map.values.sorted { $0.bytes > $1.bytes }
    }
}
