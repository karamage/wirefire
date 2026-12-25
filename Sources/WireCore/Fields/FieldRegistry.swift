import Foundation

/// Looks up fields by their filter names.
public final class FieldRegistry: Sendable {
    public static let shared = FieldRegistry()

    /// All filterable fields, sorted by name.
    public let fields: [FieldDef]
    private let byName: [String: [FieldDef]]

    /// Names that stand for several fields, or that differ from the primary name.
    private static let aliases: [String: [String]] = [
        "eth.addr": ["eth.src", "eth.dst"],
        "ip.addr": ["ip.src", "ip.dst", "ipv6.src", "ipv6.dst"],
        "ipv6.addr": ["ipv6.src", "ipv6.dst"],
        "ip.host": ["ip.src_host", "ip.dst_host"],
        "tcp.port": ["tcp.srcport", "tcp.dstport"],
        "udp.port": ["udp.srcport", "udp.dstport"],
        "sctp.port": ["sctp.srcport", "sctp.dstport"],
        "port": ["tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport"],
        "wlan.addr": ["wlan.ra", "wlan.ta", "wlan.bssid"],
        "arp.src.proto": ["arp.src.proto_ipv4"],
        "icmpv6.nd.ns.target_address": ["icmpv6.nd.target_address"],
        "ssl": ["tls"], "bootp": ["dhcp"], "http2.header": ["http2.header.name"],
        "vlan.vid": ["vlan.id"],
        "tls.sni": ["tls.handshake.extensions_server_name"],
    ]

    private init() {
        var all = [FieldDef]()
        for group in Mirror(reflecting: F).children {
            for field in Mirror(reflecting: group.value).children {
                if let def = field.value as? FieldDef { all.append(def) }
            }
        }
        var map = Dictionary(grouping: all, by: \.abbrev)
        for (alias, targets) in Self.aliases { map[alias] = targets.flatMap { map[$0] ?? [] } }
        fields = all.filter { $0 != F.meta.group }.sorted { $0.abbrev < $1.abbrev }
        byName = map
    }

    public func lookup(_ name: String) -> [FieldDef]? { byName[name] }

    public struct Suggestion: Sendable, Identifiable, Equatable {
        public let name: String
        public let detail: String
        public let type: FieldType
        public var id: String { name }
    }

    private static let aliasDetails: [String: String] = [
        "eth.addr": "Source or destination MAC", "ip.addr": "Source or destination IP", "ipv6.addr": "Source or destination IPv6",
        "ip.host": "Source or destination host name", "tcp.port": "Source or destination TCP port",
        "udp.port": "Source or destination UDP port", "port": "Any TCP or UDP port", "wlan.addr": "Any 802.11 address",
        "tls.sni": "Server name in the TLS handshake",
    ]

    /// Completions for a partly typed name (every field, if it is empty): prefix matches first, then matches anywhere in the name or title.
    public func suggestions(for prefix: String, limit: Int = 12) -> [Suggestion] {
        let query = prefix.lowercased()
        var ranked: [(Int, Suggestion)] = []
        func consider(_ name: String, _ detail: String, _ type: FieldType) {
            let rank: Int
            if query.isEmpty || name == query { rank = 0 } else if name.hasPrefix(query) { rank = 1 + name.count } else if name.contains("." + query) { rank = 200 + name.count } else if query.count >= 3, name.contains(query) || detail.lowercased().contains(query) { rank = 400 + name.count } else { return }
            ranked.append((rank, Suggestion(name: name, detail: detail, type: type)))
        }
        for (name, detail) in Self.aliasDetails { consider(name, detail, byName[name]?.first?.type ?? .uint) }
        for f in fields { consider(f.abbrev, f.name, f.type) }
        return ranked.sorted { ($0.0, $0.1.name) < ($1.0, $1.1.name) }.prefix(limit).map(\.1)
    }

    /// The most similar known name, for "did you mean".
    func closest(to name: String) -> String? {
        let lower = name.lowercased()
        if let last = lower.split(separator: ".").last, lower.contains(".") {
            let head = lower.prefix(while: { $0 != "." })
            if let hit = byName.keys.filter({ $0.hasPrefix(head + ".") && $0.hasSuffix("." + last) }).min(by: { $0.count < $1.count }) { return hit }
        }
        // An unfinished name, such as "tls.hand".
        if lower.count >= 4, let whole = byName.keys.filter({ $0.hasPrefix(lower) }).min(by: { ($0.count, $0) < ($1.count, $1) }) { return whole }
        let best = byName.keys.map { ($0, Self.distance(lower, $0)) }.min { ($0.1, $0.0) < ($1.1, $1.0) }
        guard let best, best.1 <= max(1, name.count / 4) else { return nil }
        return best.0
    }

    private static func distance(_ a: String, _ b: String) -> Int {
        let x = Array(a.utf8), y = Array(b.utf8)
        guard abs(x.count - y.count) <= 4 else { return .max }
        var row = Array(0...y.count)
        for i in 1...max(1, x.count) where i <= x.count {
            var previous = row[0]
            row[0] = i
            for j in 1...max(1, y.count) where j <= y.count {
                let cost = min(row[j] + 1, row[j - 1] + 1, previous + (x[i - 1] == y[j - 1] ? 0 : 1))
                previous = row[j]
                row[j] = cost
            }
        }
        return row[y.count]
    }
}
