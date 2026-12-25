import CryptoKit
import Foundation

/// One packet inside a QUIC datagram, as far as the unprotected header reveals it.
struct QUICHeader {
    enum Kind { case initial, zeroRTT, handshake, retry, versionNegotiation, short }

    let kind: Kind
    let version: UInt32
    let destinationID: ByteView
    let sourceID: ByteView
    /// Offset of the protected packet number, relative to the packet's start.
    let packetNumberOffset: Int
    let totalLength: Int

    init(_ v: ByteView) throws {
        let first = try v.u8(0)
        guard first & 0x80 != 0 else {
            kind = .short
            version = 0
            destinationID = v.clamped(1, 0)
            sourceID = destinationID
            packetNumberOffset = 1
            totalLength = v.count
            return
        }
        var r = Cursor(v, at: 1)
        version = try r.u32()
        destinationID = try r.take(Int(try r.u8()))
        sourceID = try r.take(Int(try r.u8()))
        guard version != 0 else {
            kind = .versionNegotiation
            packetNumberOffset = r.position
            totalLength = v.count
            return
        }
        let bits = (first >> 4) & 3
        // QUIC v2 rotated the type codes (RFC 9369 §3.2).
        let order: [Kind] = version == Self.version2 ? [.retry, .initial, .zeroRTT, .handshake] : [.initial, .zeroRTT, .handshake, .retry]
        kind = order[Int(bits)]
        if kind == .retry {
            packetNumberOffset = r.position
            totalLength = v.count
            return
        }
        if kind == .initial { try r.skip(Int(clamping: try r.varint())) }
        let length = Int(clamping: try r.varint())
        packetNumberOffset = r.position
        guard length <= r.remaining else { throw DissectionError.truncated }
        totalLength = r.position + length
    }

    static let version2: UInt32 = 0x6B33_43CF

    static func versionName(_ v: UInt32) -> String {
        switch v {
        case 0: return "Version Negotiation"
        case 1: return "1"
        case version2: return "2"
        case 0xFF00_0000...0xFF00_00FF: return "draft-\(v & 0xFF)"
        default: return Hex.value(UInt64(v), width: 8)
        }
    }

    static func isKnown(_ v: UInt32) -> Bool { v == 1 || v == version2 || (0xFF00_001D...0xFF00_0022).contains(v) }
}

/// Decrypts QUIC Initial packets. Their keys derive from a connection ID sent in the clear (RFC 9001 §5.2),
/// which is what makes the server name visible without any secrets.
final class QUICConnection {
    private struct Keys { let key: SymmetricKey; let iv: [UInt8]; let headerKey: [UInt8] }

    private struct CryptoStream {
        var parts: [(offset: Int, bytes: [UInt8], frame: UInt32)] = []
        var delivered = 0
    }

    private unowned let tracker: Tracker
    private let flow: Flow
    private var keys: [Keys]?
    private var streams = [CryptoStream(), CryptoStream()]
    private var observer: HandshakeObserver?

    init(tracker: Tracker, flow: Flow) {
        self.tracker = tracker
        self.flow = flow
    }

    static func looksLikeInitial(_ v: ByteView) -> Bool {
        guard v.count >= 20, let first = try? v.u8(0), first & 0xC0 == 0xC0,
              let version = try? v.u32(1), QUICHeader.isKnown(version), let header = try? QUICHeader(v) else { return false }
        return header.kind == .initial && header.destinationID.count <= 20 && header.sourceID.count <= 20
    }

    func receive(_ datagram: ByteView, direction: Int, frame: UInt32) -> [PDU] {
        var pdus = [PDU](), offset = 0
        while offset < datagram.count, let packet = try? datagram.from(offset), let header = try? QUICHeader(packet) {
            if header.kind == .initial { pdus.append(open(packet.clamped(0, header.totalLength), header, direction, frame)) }
            guard header.kind != .short, header.totalLength > 0 else { break }
            offset += header.totalLength
        }
        return pdus
    }

    private func open(_ packet: ByteView, _ header: QUICHeader, _ direction: Int, _ frame: UInt32) -> PDU {
        let id = header.destinationID.array
        if keys == nil, direction == 0 { keys = Self.derive(id, header.version) }
        var plain = keys.flatMap { Self.decrypt(packet, header, $0[direction]) }
        if plain == nil, direction == 0 {
            // After a Retry the client restarts with the connection ID the server chose.
            let fresh = Self.derive(id, header.version)
            plain = Self.decrypt(packet, header, fresh[0])
            if plain != nil { keys = fresh; streams = [CryptoStream(), CryptoStream()] }
        }
        guard let plain else {
            return PDU(kind: .quicInitial(helloFrames: [], hello: nil), bytes: .assembled([], frames: [frame]), direction: direction)
        }
        var hello: [UInt8]?, frames = [UInt32]()
        plain.withUnsafeBytes { raw in
            try? QUICDissector.frames(ByteView(raw)) { type, body, offset in
                guard type == 6, streams[direction].parts.count < 256 else { return }
                streams[direction].parts.append((offset, body.array, frame))
            }
        }
        if let (message, sources) = assemble(direction) {
            hello = message
            frames = sources
            let at = StreamPosition(direction: direction, frame: frame, time: flow.summary.lastTime, offset: nil)
            let observer = self.observer ?? HandshakeObserver(tracker: tracker, flow: flow, isQUIC: true, frame: frame)
            self.observer = observer
            message.withUnsafeBytes { observer.observe(ByteView($0), at) }
        }
        return PDU(kind: .quicInitial(helloFrames: frames, hello: hello), bytes: .assembled(plain, frames: [frame]), direction: direction)
    }

    /// The first complete handshake message, once all of its CRYPTO frames have arrived in any order.
    private func assemble(_ d: Int) -> (message: [UInt8], frames: [UInt32])? {
        guard streams[d].delivered == 0 else { return nil }
        var bytes = [UInt8](), frames = Set<UInt32>()
        for part in streams[d].parts.sorted(by: { $0.offset < $1.offset }) {
            guard part.offset <= bytes.count else { return nil }
            let skip = bytes.count - part.offset
            guard skip < part.bytes.count else { continue }
            bytes += part.bytes[skip...]
            frames.insert(part.frame)
        }
        guard bytes.count >= 4 else { return nil }
        let length = Int(bytes[1]) << 16 | Int(bytes[2]) << 8 | Int(bytes[3])
        guard bytes.count >= length + 4 else { return nil }
        streams[d].delivered = length + 4
        return (Array(bytes.prefix(length + 4)), frames.sorted())
    }

    private static func derive(_ connectionID: [UInt8], _ version: UInt32) -> [Keys] {
        let salt: String
        switch version {
        case QUICHeader.version2: salt = "0dede3def700a6db819381be6e269dcbf9bd2ed9"
        case 0xFF00_001D...0xFF00_0020: salt = "afbfec289993d24c9e9786f19c6111e04390a899"
        default: salt = "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"
        }
        let extracted = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: connectionID), salt: Hex.bytes(salt)!)
        let initial = Array(extracted), prefix = version == QUICHeader.version2 ? "quicv2 " : "quic "
        return ["client in", "server in"].map { label in
            let secret = KeySchedule.expandLabel(initial, label, length: 32)
            return Keys(key: SymmetricKey(data: KeySchedule.expandLabel(secret, prefix + "key", length: 16)),
                        iv: KeySchedule.expandLabel(secret, prefix + "iv", length: 12),
                        headerKey: KeySchedule.expandLabel(secret, prefix + "hp", length: 16))
        }
    }

    private static func decrypt(_ packet: ByteView, _ header: QUICHeader, _ keys: Keys) -> [UInt8]? {
        let pn = header.packetNumberOffset
        guard let sample = try? packet.bytes(pn + 4, 16),
              let mask = AESBlock.crypt(key: keys.headerKey, iv: nil, sample, decrypt: false), mask.count >= 5 else { return nil }
        var bytes = packet.array
        bytes[0] ^= mask[0] & 0x0F
        let length = Int(bytes[0] & 3) + 1
        var number: UInt64 = 0
        for i in 0..<length {
            bytes[pn + i] ^= mask[1 + i]
            number = number << 8 | UInt64(bytes[pn + i])
        }
        // Initial packet numbers start at zero and stay small, so the truncated form is the full number.
        var nonce = keys.iv
        for i in 0..<8 { nonce[4 + i] ^= UInt8(truncatingIfNeeded: number >> UInt64(56 - 8 * i)) }
        let payload = bytes[(pn + length)...]
        guard payload.count >= 16 else { return nil }
        return RecordProtection.openAEAD(.gcm, key: keys.key, nonce: nonce, payload.dropLast(16), payload.suffix(16),
                                         Array(bytes[..<(pn + length)]))
    }
}
