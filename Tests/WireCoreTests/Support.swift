import Foundation
@testable import WireCore

enum Fixture {
    static func url(_ name: String) -> URL {
        Bundle.module.resourceURL!.appendingPathComponent("Fixtures").appendingPathComponent(name)
    }

    static func load(_ name: String, keys: String? = nil) async throws -> CaptureSnapshot {
        let log = try keys.map { try TLSKeyLog(contentsOf: url($0)) } ?? TLSKeyLog()
        let engine = CaptureEngine(keyLog: log)
        let problem = try await engine.load(url(name))
        if let problem { throw problem }
        return await engine.snapshot()
    }
}

/// Builds packets and pcap files byte by byte, independently of the code under test.
enum Build {
    static func be16(_ v: Int) -> [UInt8] { [UInt8(v >> 8 & 255), UInt8(v & 255)] }
    static func be32(_ v: UInt32) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded: v >> UInt32(24 - 8 * $0)) } }
    static func le32(_ v: UInt32) -> [UInt8] { be32(v).reversed() }

    /// Joins parts without the type-checking cost of a long chain of `+`.
    static func join(_ parts: [UInt8]...) -> [UInt8] { parts.flatMap { $0 } }

    static func ethernet(_ payload: [UInt8], type: Int = 0x0800) -> [UInt8] {
        join([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2], be16(type), payload)
    }

    static func ipv4(_ from: String, _ to: String, proto: UInt8, _ payload: [UInt8], id: Int = 0, fragment: Int = 0) -> [UInt8] {
        func address(_ s: String) -> [UInt8] { s.split(separator: ".").map { UInt8($0)! } }
        return join([0x45, 0], be16(20 + payload.count), be16(id), be16(fragment), [64, proto, 0, 0], address(from), address(to), payload)
    }

    static func udp(_ from: Int, _ to: Int, _ payload: [UInt8]) -> [UInt8] { join(be16(from), be16(to), be16(8 + payload.count), [0, 0], payload) }

    static func tcp(_ from: Int, _ to: Int, seq: UInt32, ack: UInt32 = 0, _ flags: TCPFlags, window: Int = 1000,
                    options: [UInt8] = [], _ payload: [UInt8] = []) -> [UInt8] {
        let offset = UInt8(((20 + options.count) / 4) << 4)
        return join(be16(from), be16(to), be32(seq), be32(ack), [offset, UInt8(flags.rawValue & 255)], be16(window), [0, 0, 0, 0], options, payload)
    }

    /// Packets with their time in milliseconds.
    static func pcap(_ packets: [(ms: Int, bytes: [UInt8])], linkType: UInt32 = 1) -> [UInt8] {
        var out = join(le32(0xA1B2_C3D4), [2, 0, 4, 0], le32(0), le32(0), le32(65535), le32(linkType))
        for p in packets {
            let length = le32(UInt32(p.bytes.count))
            out += join(le32(UInt32(1_700_000_000 + p.ms / 1000)), le32(UInt32(p.ms % 1000 * 1000)), length, length, p.bytes)
        }
        return out
    }

    static func capture(_ packets: [(ms: Int, bytes: [UInt8])], linkType: UInt32 = 1) async throws -> CaptureSnapshot {
        let engine = CaptureEngine()
        try await engine.load(bytes: pcap(packets, linkType: linkType))
        return await engine.snapshot()
    }

    /// A TCP conversation between 10.0.0.1:5000 (client) and 10.0.0.2:port (server).
    struct Conversation {
        var port = 80
        var packets: [(ms: Int, bytes: [UInt8])] = []

        mutating func client(_ ms: Int, seq: UInt32, ack: UInt32 = 0, _ flags: TCPFlags = [.ack], window: Int = 1000, options: [UInt8] = [], _ data: String = "") {
            let segment = tcp(5000, port, seq: seq, ack: ack, flags, window: window, options: options, Array(data.utf8))
            packets.append((ms, ethernet(ipv4("10.0.0.1", "10.0.0.2", proto: 6, segment))))
        }

        mutating func server(_ ms: Int, seq: UInt32, ack: UInt32 = 0, _ flags: TCPFlags = [.ack], window: Int = 1000, options: [UInt8] = [], _ data: String = "") {
            let segment = tcp(port, 5000, seq: seq, ack: ack, flags, window: window, options: options, Array(data.utf8))
            packets.append((ms, ethernet(ipv4("10.0.0.2", "10.0.0.1", proto: 6, segment))))
        }

        mutating func client(_ ms: Int, seq: UInt32, ack: UInt32, _ data: String) { client(ms, seq: seq, ack: ack, [.ack], data) }
        mutating func server(_ ms: Int, seq: UInt32, ack: UInt32, _ data: String) { server(ms, seq: seq, ack: ack, [.ack], data) }

        /// Leaves the client at sequence 101 and the server at 501.
        mutating func handshake() {
            client(0, seq: 100, .syn)
            server(10, seq: 500, ack: 101, [.syn, .ack])
            client(20, seq: 101, ack: 501)
        }

        func load() async throws -> CaptureSnapshot { try await capture(packets) }
    }

    static func name(_ n: String) -> [UInt8] { n.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0] }

    static func dnsQuery(_ id: Int, _ host: String) -> [UInt8] {
        join(be16(id), be16(0x0100), be16(1), be16(0), be16(0), be16(0), name(host), be16(1), be16(1))
    }

    static func dnsAnswer(_ id: Int, _ host: String, _ address: [UInt8]?, rcode: Int = 0) -> [UInt8] {
        let record = address.map { join([0xC0, 12], be16(1), be16(1), be32(60), be16(4), $0) } ?? []
        return join(be16(id), be16(0x8180 | rcode), be16(1), be16(address == nil ? 0 : 1), be16(0), be16(0), name(host), be16(1), be16(1), record)
    }
}

extension CaptureSnapshot {
    func values(_ field: String, frame: UInt32) -> [String] {
        let d = dissect(packets.frame(frame)!)
        return d.nodes.filter { $0.def.abbrev == field }.map { d.valueText(of: $0) }
    }

    func frames(_ filter: String) async throws -> [Int] {
        try await DisplayFilter(filter).indexes(in: self, range: 0..<packets.count).map { $0 + 1 }
    }
}
