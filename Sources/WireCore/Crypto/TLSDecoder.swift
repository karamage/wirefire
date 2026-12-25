import Foundation

/// What the stream decoder learned about a TLS record.
struct TLSRecordInfo: Sendable {
    /// Decrypted content, when keys were available.
    var plaintext: [UInt8]?
    /// Content type after decryption; equals the outer type for unencrypted records.
    var innerType: UInt8
    var isEncrypted: Bool
    /// A handshake message that started in an earlier record and ends in this one.
    var assembledHandshake: [UInt8]?
}

/// Records facts from handshake messages. Shared by TLS over TCP and by QUIC.
final class HandshakeObserver {
    private unowned let tracker: Tracker
    private let flow: Flow
    private let isQUIC: Bool
    private let index: Int
    private(set) var clientRandom: [UInt8] = []
    private(set) var server: ServerHello?

    init(tracker: Tracker, flow: Flow, isQUIC: Bool, frame: UInt32) {
        self.tracker = tracker
        self.flow = flow
        self.isQUIC = isQUIC
        index = tracker.tls.count
        tracker.tls.append(TLSSession(id: index, flow: flow.summary.id, isQUIC: isQUIC, firstFrame: frame))
        flow.tlsSession = index
    }

    func markDecrypted() { tracker.tls[index].isDecrypted = true }

    /// `message` includes the 4-byte handshake header.
    func observe(_ message: ByteView, _ at: StreamPosition) {
        guard let type = try? message.u8(0), let body = try? message.from(4) else { return }
        switch type {
        case 1:
            guard let hello = try? ClientHello(body) else { return }
            clientRandom = hello.random
            tracker.tls[index].serverName = hello.serverName
            tracker.tls[index].offeredALPN = hello.alpn
            tracker.tls[index].ja3 = hello.ja3
            tracker.tls[index].ja4 = hello.ja4(isQUIC: isQUIC)
            if let name = hello.serverName {
                flow.summary.host = name
                tracker.learn(name, for: flow.b.address)
            }
        case 2:
            guard let hello = try? ServerHello(body), !hello.isRetry else { return }
            server = hello
            tracker.tls[index].version = TLSNames.version(hello.version)
            tracker.tls[index].cipherSuite = CipherSuite.name(hello.cipher)
            tracker.tls[index].ja3s = hello.ja3s
            if let alpn = hello.alpn { setALPN(alpn) }
            let peer = flow.summary.host ?? flow.b.description
            if hello.version < 0x0303 {
                tracker.report(.tlsObsoleteVersion, "\(peer): \(TLSNames.version(hello.version))", frame: at.frame, flow: flow.summary.id)
            }
            if CipherSuite.lookup(hello.cipher)?.isWeak == true {
                tracker.report(.tlsWeakCipher, "\(peer): \(CipherSuite.name(hello.cipher))", frame: at.frame, flow: flow.summary.id)
            }
        case 8:
            // EncryptedExtensions carries the ALPN answer in TLS 1.3.
            guard let length = try? body.u16(0), var e = (try? body.sub(2, Int(length))).map({ Cursor($0) }) else { return }
            while e.remaining >= 4, let kind = try? e.u16(), let size = try? e.u16(), let value = try? e.take(Int(size)) {
                if kind == 16, let n = try? value.u8(2), let name = try? value.string(3, Int(n)) { setALPN(name) }
            }
        case 11 where at.direction == 1: certificates(body, at)
        default: break
        }
    }

    private func setALPN(_ name: String) {
        flow.alpn = name
        tracker.tls[index].alpn = name
    }

    private func certificates(_ body: ByteView, _ at: StreamPosition) {
        let is13 = (server?.version ?? 0) >= 0x0304
        let list = TLSDissector.certificateRanges(body, isTLS13: is13)
        let chain = list.compactMap { try? CertificateInfo(der: $0) }
        guard !chain.isEmpty else { return }
        tracker.tls[index].certificates = chain
        let now = Date(timeIntervalSince1970: Double(at.time) / 1e9)
        let leaf = chain[0]
        if let start = leaf.notBefore, let end = leaf.notAfter, now < start || now > end {
            tracker.report(.certificateExpired, "\(leaf.subject), valid \(start.formatted(.iso8601)) to \(end.formatted(.iso8601))",
                           frame: at.frame, flow: flow.summary.id)
        }
    }

    func alert(level: UInt8, description: UInt8, _ at: StreamPosition) {
        // close_notify and user_canceled end a session normally.
        guard description != 0, description != 90 else { return }
        let text = TLSNames.alert(description)
        tracker.tls[index].alert = text
        let from = at.direction == 0 ? "client" : "server"
        tracker.report(.tlsAlert, "\(flow.summary.host ?? flow.b.description): \(text) (sent by \(from))", frame: at.frame, flow: flow.summary.id)
    }
}

/// Splits a TLS stream into records, decrypts them when secrets are known, and decodes what is inside.
final class TLSDecoder: StreamDecoder {
    private struct Side {
        var buffer = StreamBuffer()
        var protection: RecordProtection?
        var trafficSecret: [UInt8]?
        var isEncrypted = false
        var handshake: [UInt8] = []
        /// A record failed to decrypt or was lost, so the record counter is no longer known.
        var isLost = false
    }

    private unowned let tracker: Tracker
    private let flow: Flow
    private var sides = [Side(), Side()]
    private var observer: HandshakeObserver?
    private lazy var inner = ApplicationStream(tracker: tracker, flow: flow, isSecure: true)

    init(tracker: Tracker, flow: Flow) {
        self.tracker = tracker
        self.flow = flow
    }

    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU]) {
        let d = at.direction
        sides[d].buffer.append(chunk, at)
        while sides[d].buffer.count >= 5 {
            let type = sides[d].buffer[0], length = sides[d].buffer.be16(3)
            guard (20...24).contains(type), sides[d].buffer[1] == 3, length <= 16384 + 2048 else {
                resynchronize(d)
                return
            }
            guard sides[d].buffer.count >= length + 5 else { return }
            let record = Array(sides[d].buffer.prefix(length + 5))
            let bytes = sides[d].buffer.take(length + 5, currentFrame: at.frame)
            var children = [PDU]()
            let info = process(record, type, at, &children)
            out.append(PDU(kind: .tls(info), bytes: bytes, direction: d, children: children))
        }
    }

    func gap(direction: Int) {
        sides[direction].buffer.clear()
        sides[direction].handshake = []
        sides[direction].isLost = true
        inner.gap(direction: direction)
    }

    func finish(direction: Int, _ at: StreamPosition, _ out: inout [PDU]) {
        inner.finish(direction: direction, at, &out)
    }

    /// After lost data the buffer may start mid-record; look for the next plausible header.
    private func resynchronize(_ d: Int) {
        let data = Array(sides[d].buffer.prefix(sides[d].buffer.count))
        let hit = data.indices.dropFirst().first { i in
            i + 5 <= data.count && (20...23).contains(data[i]) && data[i + 1] == 3 && data[i + 2] <= 4
                && Int(data[i + 3]) << 8 | Int(data[i + 4]) <= 16384 + 256
        }
        if let hit { _ = sides[d].buffer.take(hit, currentFrame: 0) } else { sides[d].buffer.clear() }
    }

    private func process(_ record: [UInt8], _ type: UInt8, _ at: StreamPosition, _ children: inout [PDU]) -> TLSRecordInfo {
        let d = at.direction, body = record[5...]
        let is13 = (observer?.server?.version ?? 0) >= 0x0304

        if type == 20 {
            if !is13 { startTLS12(d) }
            return TLSRecordInfo(innerType: 20, isEncrypted: false)
        }
        guard sides[d].isEncrypted || type == 23 else {
            var info = TLSRecordInfo(innerType: type, isEncrypted: false)
            if type == 22 { info.assembledHandshake = handshake(Array(body), at) }
            if type == 21, body.count == 2 { observe(at).alert(level: record[5], description: record[6], at) }
            return info
        }

        guard !sides[d].isLost, let protection = sides[d].protection,
              let plain = protection.open(type: type, header: Array(record[0..<5]), body: body) else {
            // Early data precedes the ServerHello and uses another key, so failing there is expected.
            if sides[d].protection != nil, !(is13 && d == 0) { sides[d].isLost = true }
            return TLSRecordInfo(innerType: type, isEncrypted: true)
        }
        observe(at).markDecrypted()
        var info = TLSRecordInfo(plaintext: plain.data, innerType: plain.type, isEncrypted: true)
        switch plain.type {
        case 22: info.assembledHandshake = handshake(plain.data, at)
        case 21 where plain.data.count == 2: observe(at).alert(level: plain.data[0], description: plain.data[1], at)
        case 23:
            let position = StreamPosition(direction: d, frame: at.frame, time: at.time, offset: nil)
            plain.data.withUnsafeBytes { inner.feed($0, position, &children) }
        default: break
        }
        return info
    }

    private func observe(_ at: StreamPosition) -> HandshakeObserver {
        if let observer { return observer }
        let new = HandshakeObserver(tracker: tracker, flow: flow, isQUIC: false, frame: at.frame)
        observer = new
        return new
    }

    /// Returns the assembled bytes if a message spanned several records.
    private func handshake(_ data: [UInt8], _ at: StreamPosition) -> [UInt8]? {
        let d = at.direction, continued = !sides[d].handshake.isEmpty
        sides[d].handshake += data
        var offset = 0, assembled: [UInt8]?
        let buffer = sides[d].handshake
        while buffer.count - offset >= 4 {
            let length = Int(buffer[offset + 1]) << 16 | Int(buffer[offset + 2]) << 8 | Int(buffer[offset + 3])
            guard buffer.count - offset >= length + 4 else { break }
            let message = Array(buffer[offset..<offset + length + 4])
            if continued, offset == 0 { assembled = message }
            message.withUnsafeBytes { observe(at).observe(ByteView($0), at) }
            advance(message[0], d)
            offset += length + 4
        }
        sides[d].handshake.removeFirst(offset)
        if sides[d].handshake.count > 1 << 20 { sides[d].handshake = [] }
        return assembled
    }

    /// Switches keys at the points the handshake defines.
    private func advance(_ message: UInt8, _ d: Int) {
        guard let observer, let server = observer.server, server.version >= 0x0304,
              let suite = CipherSuite.lookup(server.cipher) else { return }
        let random = observer.clientRandom
        func install(_ label: TLSKeyLog.Label, _ side: Int) {
            sides[side].isEncrypted = true
            sides[side].trafficSecret = tracker.keyLog.secret(label, clientRandom: random)
            sides[side].protection = sides[side].trafficSecret.flatMap { RecordProtection(suite: suite, trafficSecret: $0) }
        }
        switch message {
        case 2:
            install(.serverHandshake, 1)
            install(.clientHandshake, 0)
        case 20: install(d == 0 ? .clientTraffic : .serverTraffic, d)
        case 24:
            guard let old = sides[d].trafficSecret else { return }
            let next = KeySchedule.expandLabel(old, "traffic upd", length: old.count, sha384: suite.usesSHA384)
            sides[d].trafficSecret = next
            sides[d].protection = RecordProtection(suite: suite, trafficSecret: next)
        default: break
        }
    }

    private func startTLS12(_ d: Int) {
        sides[d].isEncrypted = true
        guard let observer, let server = observer.server, let suite = CipherSuite.lookup(server.cipher), server.version == 0x0303,
              let master = tracker.keyLog.secret(.masterSecret, clientRandom: observer.clientRandom) else { return }
        sides[d].protection = RecordProtection(suite: suite, masterSecret: master, clientRandom: observer.clientRandom,
                                               serverRandom: server.random, isClient: d == 0, encryptThenMAC: server.encryptThenMAC)
    }
}
