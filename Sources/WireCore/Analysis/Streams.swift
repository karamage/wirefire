import Foundation

/// The bytes of one application message.
enum PDUBytes: Sendable {
    /// Entirely inside the frame that completed it, at this offset of the current byte source.
    case inline(Range<Int>)
    /// Joined from several frames, or produced by decryption.
    case assembled([UInt8], frames: [UInt32])
}

/// A complete application-layer message found by a stream decoder, stored with the frame that finished it
/// so the frame can later be dissected on its own.
struct PDU: Sendable {
    enum Kind: Sendable {
        case tls(TLSRecordInfo)
        case httpHead(HTTPHead)
        case httpBody(HTTPBodyInfo)
        case http2(HTTP2FrameInfo)
        case http2Preface
        case webSocket
        case ssh(encrypted: Bool)
        case quicInitial(helloFrames: [UInt32], hello: [UInt8]?)
        case framed(ProtocolID)
    }

    let kind: Kind
    let bytes: PDUBytes
    /// 0 when sent by the connection's initiator, 1 when sent by the responder.
    let direction: Int
    var children: [PDU] = []
}

/// Where a chunk of stream data came from.
struct StreamPosition {
    let direction: Int
    let frame: UInt32
    let time: Int64
    /// Offset of the chunk in the frame's byte source, or nil for decrypted data and data from earlier frames.
    let offset: Int?
}

/// Accumulates one direction of a byte stream and remembers which frame supplied each byte.
struct StreamBuffer {
    private struct Mark { var end: Int; let frame: UInt32; let offset: Int? }

    private var bytes: [UInt8] = []
    private var head = 0
    /// Stream position of `bytes[head]`.
    private var position = 0
    private var marks: [Mark] = []

    var count: Int { bytes.count - head }

    subscript(_ i: Int) -> UInt8 { bytes[head + i] }

    mutating func append(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition) {
        guard !chunk.isEmpty else { return }
        if head > 65536, head > bytes.count / 2 {
            bytes.removeFirst(head)
            head = 0
        }
        bytes.append(contentsOf: chunk)
        marks.append(Mark(end: position + count, frame: at.frame, offset: at.offset))
    }

    func be16(_ i: Int) -> Int { Int(self[i]) << 8 | Int(self[i + 1]) }
    func be24(_ i: Int) -> Int { Int(self[i]) << 16 | Int(self[i + 1]) << 8 | Int(self[i + 2]) }
    func be32(_ i: Int) -> Int { be16(i) << 16 | be16(i + 2) }

    func hasPrefix(_ s: StaticString) -> Bool {
        guard count >= s.utf8CodeUnitCount else { return false }
        for i in 0..<s.utf8CodeUnitCount where self[i] != s.utf8Start[i] { return false }
        return true
    }

    func prefix(_ n: Int) -> ArraySlice<UInt8> { bytes[head..<head + min(max(n, 0), count)] }

    func firstIndex(of byte: UInt8, from: Int = 0) -> Int? {
        guard from < count else { return nil }
        return bytes[(head + from)...].firstIndex(of: byte).map { $0 - head }
    }

    /// Removes the next `n` bytes and reports where they came from.
    mutating func take(_ n: Int, currentFrame: UInt32) -> PDUBytes {
        let n = min(max(n, 0), count)
        let end = position + n
        let result: PDUBytes
        if let first = marks.first, first.end >= end, first.frame == currentFrame, let offset = first.offset {
            // `offset` refers to the start of the mark; earlier takes may have used part of it.
            let begin = offset + (position - markStart)
            result = .inline(begin..<begin + n)
        } else {
            var frames = [UInt32]()
            for mark in marks {
                if frames.last != mark.frame { frames.append(mark.frame) }
                if mark.end >= end { break }
            }
            result = .assembled(Array(prefix(n)), frames: frames)
        }
        head += n
        position = end
        while let first = marks.first, first.end <= position {
            markStart = first.end
            marks.removeFirst()
        }
        if head == bytes.count {
            bytes.removeAll(keepingCapacity: bytes.capacity <= 1 << 20)
            head = 0
        }
        return result
    }

    /// Stream position where the first mark begins.
    private var markStart = 0

    mutating func clear() {
        head = 0
        bytes = []
        marks = []
        markStart = position
    }
}

/// Splits one connection's byte streams into messages.
protocol StreamDecoder: AnyObject {
    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU])
    /// Bytes were missing from the capture. Drop partial state and resynchronize.
    func gap(direction: Int)
    /// The sender closed its half of the connection.
    func finish(direction: Int, _ at: StreamPosition, _ out: inout [PDU])
}

extension StreamDecoder {
    func finish(direction: Int, _ at: StreamPosition, _ out: inout [PDU]) {}
}

/// Chooses a decoder from the first bytes seen, then forwards to it. Used for TCP payloads, decrypted TLS,
/// and proxy tunnels alike.
final class ApplicationStream {
    private(set) var decoder: (any StreamDecoder)?
    private unowned let tracker: Tracker
    private let flow: Flow
    private let isSecure: Bool
    private var gaveUp = false

    init(tracker: Tracker, flow: Flow, isSecure: Bool) {
        self.tracker = tracker
        self.flow = flow
        self.isSecure = isSecure
    }

    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU]) {
        if decoder == nil {
            guard !gaveUp || ByteView(chunk).looksLikeTLS else { return }
            decoder = sniff(ByteView(chunk), at)
            // Protocols announce themselves early. Only TLS may start later, after STARTTLS.
            if decoder == nil { gaveUp = true }
        }
        decoder?.feed(chunk, at, &out)
    }

    func gap(direction: Int) { decoder?.gap(direction: direction) }

    func finish(direction: Int, _ at: StreamPosition, _ out: inout [PDU]) {
        decoder?.finish(direction: direction, at, &out)
    }

    private func sniff(_ v: ByteView, _ at: StreamPosition) -> (any StreamDecoder)? {
        if v.looksLikeTLS { return TLSDecoder(tracker: tracker, flow: flow) }
        if v.hasPrefix("PRI * HTTP/2.0") { return HTTP2Decoder(tracker: tracker, flow: flow, isSecure: isSecure) }
        if isSecure, flow.alpn == "h2" { return HTTP2Decoder(tracker: tracker, flow: flow, isSecure: true) }
        if HTTP1Decoder.looksLikeHTTP(v) { return HTTP1Decoder(tracker: tracker, flow: flow, isSecure: isSecure) }
        if v.hasPrefix("SSH-") { return SSHDecoder() }
        return FramedDecoder.make(flow: flow, first: v)
    }
}

extension ByteView {
    var looksLikeTLS: Bool {
        guard count >= 5, let type = try? u8(0), let version = try? u16(1), let length = try? u16(3) else { return false }
        return (20...23).contains(type) && (0x0300...0x0304).contains(version) && length > 0 && length <= 16384 + 2048
    }
}

/// Decoder for protocols whose messages carry their own length.
final class FramedDecoder: StreamDecoder {
    enum Framing { case length(Int), needMore, invalid }

    private let proto: ProtocolID
    private let framing: (StreamBuffer, Int) -> Framing
    private var buffers = [StreamBuffer(), StreamBuffer()]
    private var isBroken = false

    init(_ proto: ProtocolID, _ framing: @escaping (StreamBuffer, Int) -> Framing) {
        self.proto = proto
        self.framing = framing
    }

    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU]) {
        guard !isBroken else { return }
        let d = at.direction
        buffers[d].append(chunk, at)
        while buffers[d].count > 0 {
            switch framing(buffers[d], d) {
            case .needMore: return
            case .invalid:
                isBroken = true
                return
            case .length(let n):
                guard n > 0, n <= 16 << 20 else { isBroken = true; return }
                guard buffers[d].count >= n else { return }
                out.append(PDU(kind: .framed(proto), bytes: buffers[d].take(n, currentFrame: at.frame), direction: d))
            }
        }
    }

    func gap(direction: Int) { buffers[direction].clear() }

    static func make(flow: Flow, first v: ByteView) -> FramedDecoder? {
        let ports = [flow.b.port, flow.a.port]
        func on(_ candidates: UInt16...) -> Bool { ports.contains(where: candidates.contains) }

        if on(53) {
            return FramedDecoder(.dns) { b, _ in b.count < 2 ? .needMore : .length(b.be16(0) + 2) }
        }
        if on(179), (try? v.u64(0)) == .max {
            return FramedDecoder(.bgp) { b, _ in b.count < 19 ? .needMore : b.be16(16) >= 19 ? .length(b.be16(16)) : .invalid }
        }
        if on(1883), let type = try? v.u8(0), type >> 4 != 0 {
            return FramedDecoder(.mqtt) { b, _ in
                var length = 0, shift = 0, i = 1
                while i < b.count, i <= 4 {
                    length |= Int(b[i] & 0x7F) << shift
                    if b[i] & 0x80 == 0 { return .length(length + i + 1) }
                    shift += 7
                    i += 1
                }
                return i > 4 ? .invalid : .needMore
            }
        }
        if on(5432) {
            // The client's first message has no type byte; neither does an SSLRequest retry after it.
            return FramedDecoder(.postgres) { b, d in
                if d == 1, b.count == 1, b[0] == 0x4E || b[0] == 0x53 { return .length(1) } // SSLRequest answer
                if d == 0, b[0] == 0 { return b.count < 4 ? .needMore : .length(b.be32(0)) }
                return b.count < 5 ? .needMore : .length(b.be32(1) + 1)
            }
        }
        if on(3306) {
            return FramedDecoder(.mysql) { b, _ in
                b.count < 4 ? .needMore : .length(Int(b[0]) | Int(b[1]) << 8 | Int(b[2]) << 16 + 4)
            }
        }
        if on(445, 139) {
            return FramedDecoder(.smb) { b, _ in b.count < 4 ? .needMore : .length(b.be24(1) + 4) }
        }
        if on(389), (try? v.u8(0)) == 0x30 {
            return FramedDecoder(.ldap) { b, _ in
                guard b.count >= 2 else { return .needMore }
                guard b[0] == 0x30 else { return .invalid }
                if b[1] < 0x80 { return .length(Int(b[1]) + 2) }
                let n = Int(b[1] & 0x7F)
                guard (1...4).contains(n) else { return .invalid }
                guard b.count >= 2 + n else { return .needMore }
                return .length((0..<n).reduce(0) { $0 << 8 | Int(b[2 + $1]) } + 2 + n)
            }
        }
        if on(3389), (try? v.u16(0)) == 0x0300 {
            return FramedDecoder(.rdp) { b, _ in b.count < 4 ? .needMore : b[0] == 3 ? .length(b.be16(2)) : .invalid }
        }
        return nil
    }
}

/// SSH: a version line, then length-prefixed packets in the clear until NEWKEYS.
final class SSHDecoder: StreamDecoder {
    private var buffers = [StreamBuffer(), StreamBuffer()]
    private var sawBanner = [false, false]
    private var isEncrypted = [false, false]

    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU]) {
        let d = at.direction
        buffers[d].append(chunk, at)
        while buffers[d].count > 0 {
            let length: Int
            if !sawBanner[d] {
                guard let end = buffers[d].firstIndex(of: 0x0A) else { return }
                sawBanner[d] = true
                length = end + 1
            } else if isEncrypted[d] {
                length = buffers[d].count
            } else {
                guard buffers[d].count >= 6 else { return }
                length = buffers[d].be32(0) + 4
                guard length >= 8, length <= 256 * 1024 else { isEncrypted[d] = true; continue }
                guard buffers[d].count >= length else { return }
            }
            let wasEncrypted = isEncrypted[d]
            if !wasEncrypted, length > 5, buffers[d][0] == 0, buffers[d][5] == 21 { isEncrypted[d] = true } // SSH_MSG_NEWKEYS
            out.append(PDU(kind: .ssh(encrypted: wasEncrypted), bytes: buffers[d].take(length, currentFrame: at.frame), direction: d))
        }
    }

    func gap(direction: Int) {
        buffers[direction].clear()
        sawBanner[direction] = true
        isEncrypted[direction] = true
    }
}

/// Puts TCP segments back in order and drops duplicates before handing data to a decoder.
struct SegmentReassembler {
    private struct Segment { let sequence: UInt32; let bytes: [UInt8]; let position: StreamPosition }

    private var expected: UInt32?
    private var pending: [Segment] = []
    private var pendingBytes = 0
    /// Enough for a full window on a fast long-distance path.
    private static let maximumPending = 8 << 20

    mutating func start(at sequence: UInt32) {
        expected = sequence
        pending = []
        pendingBytes = 0
    }

    /// Calls `deliver` with each in-order run; `gap` when missing data is given up on.
    mutating func add(sequence: UInt32, _ payload: UnsafeRawBufferPointer, _ at: StreamPosition,
                      deliver: (UnsafeRawBufferPointer, StreamPosition) -> Void, gap: () -> Void) {
        let next = expected ?? sequence
        expected = next
        let distance = Int(Int32(bitPattern: sequence &- next))
        if distance > 0 {
            guard pendingBytes + payload.count <= Self.maximumPending else {
                gap()
                expected = sequence
                pending = []
                pendingBytes = 0
                return add(sequence: sequence, payload, at, deliver: deliver, gap: gap)
            }
            let saved = StreamPosition(direction: at.direction, frame: at.frame, time: at.time, offset: nil)
            let index = pending.firstIndex { Int32(bitPattern: $0.sequence &- sequence) > 0 } ?? pending.count
            pending.insert(Segment(sequence: sequence, bytes: Array(payload), position: saved), at: index)
            pendingBytes += payload.count
            return
        }
        let skip = -distance
        guard skip < payload.count else { return }
        let fresh = UnsafeRawBufferPointer(rebasing: payload[skip...])
        expected = next &+ UInt32(truncatingIfNeeded: fresh.count)
        deliver(fresh, StreamPosition(direction: at.direction, frame: at.frame, time: at.time, offset: at.offset.map { $0 + skip }))
        drain(at, deliver)
    }

    /// The peer acknowledged data we never saw, so waiting for it is pointless.
    mutating func acknowledged(_ ack: UInt32, _ at: StreamPosition,
                               deliver: (UnsafeRawBufferPointer, StreamPosition) -> Void, gap: () -> Void) {
        guard let next = expected, let first = pending.first,
              Int32(bitPattern: ack &- first.sequence) > 0, Int32(bitPattern: first.sequence &- next) > 0 else { return }
        gap()
        expected = first.sequence
        drain(at, deliver)
    }

    private mutating func drain(_ at: StreamPosition, _ deliver: (UnsafeRawBufferPointer, StreamPosition) -> Void) {
        while let segment = pending.first, let next = expected {
            let distance = Int(Int32(bitPattern: segment.sequence &- next))
            guard distance <= 0 else { return }
            pending.removeFirst()
            pendingBytes -= segment.bytes.count
            guard -distance < segment.bytes.count else { continue }
            segment.bytes.withUnsafeBytes { raw in
                let fresh = UnsafeRawBufferPointer(rebasing: raw[(-distance)...])
                expected = next &+ UInt32(truncatingIfNeeded: fresh.count)
                deliver(fresh, segment.position)
            }
        }
    }
}
