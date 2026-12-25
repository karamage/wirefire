import Foundation

/// The conversation carried by one flow, in the order it was sent.
public struct FollowedStream: Sendable {
    public enum Layer: String, Sendable, CaseIterable, Identifiable {
        case raw, decrypted
        public var id: String { rawValue }
    }

    public struct Chunk: Sendable, Identifiable {
        public let id: Int
        public let fromInitiator: Bool
        public let frame: UInt32
        public let time: Int64
        public let bytes: [UInt8]
    }

    public internal(set) var chunks: [Chunk] = []
    /// Data was left out because the stream exceeds the size limit.
    public internal(set) var isTruncated = false

    public func bytes(fromInitiator: Bool?) -> [UInt8] {
        chunks.filter { fromInitiator == nil || $0.fromInitiator == fromInitiator }.flatMap(\.bytes)
    }

    private mutating func add(_ fromInitiator: Bool, _ frame: UInt32, _ time: Int64, _ bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        chunks.append(Chunk(id: chunks.count, fromInitiator: fromInitiator, frame: frame, time: time, bytes: bytes))
    }

    public static func follow(_ flow: FlowSummary, layer: Layer, in snapshot: CaptureSnapshot, limit: Int = 32 << 20) -> FollowedStream {
        var out = FollowedStream(), total = 0
        var directions = [SegmentReassembler(), SegmentReassembler()]
        for r in snapshot.packets.dropFirst(Int(flow.firstFrame) - 1) where r.flow == flow.id {
            guard total < limit else { out.isTruncated = true; break }
            if Task.isCancelled { break }
            let fromInitiator = r.sourceEndpoint == flow.a, d = fromInitiator ? 0 : 1
            if layer == .decrypted {
                for pdu in r.detail?.pdus ?? [] {
                    guard case .tls(let info) = pdu.kind, info.innerType == 23, let plain = info.plaintext else { continue }
                    out.add(pdu.direction == 0, r.number, r.time, plain)
                    total += plain.count
                }
                continue
            }
            if r.tcpFlags.contains(.syn) { directions[d].start(at: r.sequence &+ 1) }
            guard r.payloadLength > 0, !r.tcpAnalysis.contains(.keepAlive) else { continue }
            let payload = payload(of: r, in: snapshot)
            total += payload.count
            guard flow.transport == .tcp else { out.add(fromInitiator, r.number, r.time, payload); continue }
            payload.withUnsafeBytes { raw in
                directions[d].add(sequence: r.sequence, raw, StreamPosition(direction: d, frame: r.number, time: r.time, offset: nil),
                                  deliver: { out.add(fromInitiator, $1.frame, $1.time, Array($0)) }, gap: {})
            }
        }
        return out
    }

    private static func payload(of r: PacketRecord, in snapshot: CaptureSnapshot) -> [UInt8] {
        let d = snapshot.reader.withBytes(of: r) { Dissector.fields(r, bytes: $0, environment: snapshot.environment) }
        // The last match belongs to the innermost transport header.
        guard let node = d.nodes.last(where: { $0.def == F.tcp.payload || $0.def == F.udp.payload }) else { return [] }
        return Array(d.bytes(of: node))
    }

    /// Whether any record in this flow was decrypted.
    public static func hasDecryptedData(_ flow: FlowSummary, in snapshot: CaptureSnapshot) -> Bool {
        snapshot.tls.contains { $0.flow == flow.id && $0.isDecrypted }
    }

    /// Readable text: printable characters and line breaks, dots for the rest.
    public static func text(_ bytes: [UInt8]) -> String {
        if let s = String(bytes: bytes, encoding: .utf8),
           !s.unicodeScalars.contains(where: { $0.value < 0x20 && !"\n\r\t".unicodeScalars.contains($0) }) { return s }
        return String(decoding: bytes.map { ($0 >= 0x20 && $0 < 0x7F) || $0 == 10 || $0 == 13 || $0 == 9 ? $0 : 0x2E }, as: UTF8.self)
    }
}

public enum HexDump {
    public static func text<C: Collection>(_ bytes: C) -> String where C.Element == UInt8 {
        var out = "", line = [UInt8](), offset = 0
        func flush() {
            let address = String(offset, radix: 16)
            var hex = ""
            for i in 0..<16 {
                hex += i < line.count ? Hex.string([line[i]]) + " " : "   "
                if i == 7 { hex += " " }
            }
            let ascii = String(decoding: line.map { $0 >= 0x20 && $0 < 0x7F ? $0 : 0x2E }, as: UTF8.self)
            out += String(repeating: "0", count: max(0, 4 - address.count)) + address + "  " + hex + " " + ascii + "\n"
            offset += line.count
            line.removeAll(keepingCapacity: true)
        }
        for b in bytes {
            line.append(b)
            if line.count == 16 { flush() }
        }
        if !line.isEmpty { flush() }
        return out
    }
}
