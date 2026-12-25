import Foundation

struct TLSFields: Sendable {
    let proto = FieldDef("tls", "Transport Layer Security", .proto)
    let record = FieldDef("tls.record", "TLS Record", .proto)
    let contentType = FieldDef("tls.record.content_type", "Content Type", .uint)
    let recordVersion = FieldDef("tls.record.version", "Version", .hex(4))
    let recordLength = FieldDef("tls.record.length", "Length", .uint)
    let appData = FieldDef("tls.app_data", "Encrypted Application Data", .bytes)
    let decrypted = FieldDef("tls.decrypted", "Decrypted", .bool)
    let alert = FieldDef("tls.alert_message", "Alert Message", .proto)
    let alertLevel = FieldDef("tls.alert_message.level", "Level", .uint)
    let alertDescription = FieldDef("tls.alert_message.desc", "Description", .uint)
    let handshake = FieldDef("tls.handshake", "Handshake Protocol", .proto)
    let handshakeType = FieldDef("tls.handshake.type", "Handshake Type", .uint)
    let handshakeLength = FieldDef("tls.handshake.length", "Length", .uint)
    let version = FieldDef("tls.handshake.version", "Version", .hex(4))
    let random = FieldDef("tls.handshake.random", "Random", .bytes)
    let sessionID = FieldDef("tls.handshake.session_id", "Session ID", .bytes)
    let cipher = FieldDef("tls.handshake.ciphersuite", "Cipher Suite", .hex(4))
    let sni = FieldDef("tls.handshake.extensions_server_name", "Server Name", .string)
    let alpn = FieldDef("tls.handshake.extensions_alpn_str", "ALPN Protocol", .string)
    let extensionType = FieldDef("tls.handshake.extension.type", "Extension", .uint)
    let supportedVersion = FieldDef("tls.handshake.extensions.supported_version", "Supported Version", .hex(4))
    let group = FieldDef("tls.handshake.extensions_supported_group", "Supported Group", .hex(4))
    let keyShareGroup = FieldDef("tls.handshake.extensions_key_share_group", "Key Share Group", .hex(4))
    let ja3 = FieldDef("tls.handshake.ja3", "JA3", .string)
    let ja3s = FieldDef("tls.handshake.ja3s", "JA3S", .string)
    let ja4 = FieldDef("tls.handshake.ja4", "JA4", .string)
    let certificate = FieldDef("tls.handshake.certificate", "Certificate", .bytes)
    let certificateSubject = FieldDef("x509sat.subject", "Subject", .string)
    let certificateIssuer = FieldDef("x509sat.issuer", "Issuer", .string)
    let certificateNames = FieldDef("x509ce.dNSName", "DNS Name", .string)
    let certificateNotBefore = FieldDef("x509af.notBefore", "Not Before", .string)
    let certificateNotAfter = FieldDef("x509af.notAfter", "Not After", .string)
}

enum TLSDissector {
    /// `v` is one complete record. `dissectChildren` decodes messages found in decrypted application data.
    static func record(_ v: ByteView, _ info: TLSRecordInfo?, _ c: DissectContext, children: () -> Void = {}) throws {
        let type = try v.u8(0), version = try v.u16(1), length = Int(try v.u16(3))
        let body = v.clamped(5, length)
        let inner = info?.innerType ?? type
        let isOpaque = info.map { $0.isEncrypted && $0.plaintext == nil } ?? (type == 23)
        let title = isOpaque && type == 22 ? "Encrypted Handshake Message" : TLSNames.contentType(inner)

        // A TLS 1.3 record always claims to be 1.2; the session knows better but the wire value is shown.
        try c.layer(F.tls.record, v, "\(TLSNames.version(version)) Record: \(title)\(info?.plaintext != nil ? " (decrypted)" : "")") {
            try c.u8(F.tls.contentType, v, 0, TLSNames.contentType)
            try c.u16(F.tls.recordVersion, v, 1, TLSNames.version)
            try c.u16(F.tls.recordLength, v, 3)
            if isOpaque {
                c.summarizeMessage(.tls, type == 23 ? "Application Data" : title)
                try c.bytes(F.tls.appData, body, 0, body.count)
                return
            }
            if let plain = info?.plaintext {
                c.generated(F.tls.decrypted, .bool(true), "Decrypted with key log")
                try c.withSource("Decrypted TLS", plain) { try content(inner, $0, info, c) }
                children()
            } else {
                try content(inner, body, info, c)
            }
        }
    }

    private static func content(_ type: UInt8, _ v: ByteView, _ info: TLSRecordInfo?, _ c: DissectContext) throws {
        switch type {
        case 20: c.summarizeMessage(.tls, "Change Cipher Spec")
        case 21:
            guard v.count >= 2 else { return c.summarizeMessage(.tls, "Encrypted Alert") }
            let level = try v.u8(0), description = try v.u8(1)
            c.summarizeMessage(.tls, "Alert (\(level == 2 ? "Fatal" : "Warning"): \(TLSNames.alert(description)))")
            try c.layer(F.tls.alert, v, "Alert: \(TLSNames.alert(description))") {
                try c.u8(F.tls.alertLevel, v, 0) { $0 == 2 ? "Fatal" : "Warning" }
                try c.u8(F.tls.alertDescription, v, 1, TLSNames.alert)
            }
        case 22:
            if let whole = info?.assembledHandshake {
                try c.withSource("Reassembled Handshake", whole) { try handshake($0, c) }
            } else {
                try handshake(v, c)
            }
        case 23: c.summarizeMessage(.tls, "Application Data")
        default: DataDissector.dissect(v, c)
        }
    }

    /// One or more handshake messages.
    static func handshake(_ v: ByteView, _ c: DissectContext) throws {
        var offset = 0
        while offset < v.count {
            let type = try v.u8(offset), name = TLSNames.handshake(type)
            guard v.count - offset >= 4, case let length = Int(try v.u24(offset + 1)), length <= v.count - offset - 4 else {
                c.summarizeMessage(.tls, "\(name) (fragment)")
                try c.bytes(F.meta.dataBytes, v, offset, v.count - offset)
                return
            }
            let message = try v.sub(offset, length + 4), body = try message.from(4)
            try c.layer(F.tls.handshake, message, "Handshake Protocol: \(name)") {
                try c.u8(F.tls.handshakeType, message, 0, TLSNames.handshake)
                try c.u24(F.tls.handshakeLength, message, 1)
                switch type {
                case 1: try clientHello(body, c)
                case 2: try serverHello(body, c)
                case 8:
                    c.summarizeMessage(.tls, name)
                    try extensions(body, 0, isServer: true, c)
                case 11:
                    c.summarizeMessage(.tls, name)
                    certificates(body, c)
                default: c.summarizeMessage(.tls, name)
                }
            }
            offset += length + 4
        }
    }

    static func clientHello(_ v: ByteView, _ c: DissectContext, isQUIC: Bool = false) throws {
        let hello = try ClientHello(v)
        c.summarizeMessage(isQUIC ? .quic : .tls, "Client Hello" + (hello.serverName.map { " (SNI=\($0))" } ?? ""))
        guard c.isRecording else { return }
        var r = Cursor(v)
        try c.u16(F.tls.version, v, 0, TLSNames.version)
        try c.bytes(F.tls.random, v, 2, 32)
        try r.skip(34)
        let idLength = Int(try r.u8())
        if idLength > 0 { try c.bytes(F.tls.sessionID, v, r.position, idLength) }
        try r.skip(idLength)
        let cipherLength = Int(try r.u16()), start = r.position
        try c.group(v, start, cipherLength, "Cipher Suites (\(cipherLength / 2))") {
            for i in stride(from: 0, to: cipherLength - 1, by: 2) {
                let id = try v.u16(start + i)
                c.node(F.tls.cipher, v, start + i, 2, .uint(UInt64(id)), .note(CipherSuite.name(id)))
            }
        }
        try r.skip(cipherLength)
        try r.skip(Int(try r.u8()))
        if !r.isAtEnd { try extensions(v, r.position, isServer: false, c) }
        c.generated(F.tls.ja4, .string(hello.ja4(isQUIC: isQUIC)), "JA4: \(hello.ja4(isQUIC: isQUIC))")
        c.generated(F.tls.ja3, .string(hello.ja3), "JA3: \(hello.ja3)")
    }

    static func serverHello(_ v: ByteView, _ c: DissectContext, isQUIC: Bool = false) throws {
        let hello = try ServerHello(v)
        c.summarizeMessage(isQUIC ? .quic : .tls, hello.isRetry ? "Hello Retry Request" : "Server Hello")
        guard c.isRecording else { return }
        var r = Cursor(v)
        try c.u16(F.tls.version, v, 0, TLSNames.version)
        try c.bytes(F.tls.random, v, 2, 32)
        try r.skip(34)
        let idLength = Int(try r.u8())
        if idLength > 0 { try c.bytes(F.tls.sessionID, v, r.position, idLength) }
        try r.skip(idLength)
        try c.u16(F.tls.cipher, v, r.position, CipherSuite.name)
        try r.skip(3)
        if !r.isAtEnd { try extensions(v, r.position, isServer: true, c) }
        c.generated(F.tls.ja3s, .string(hello.ja3s), "JA3S: \(hello.ja3s)")
    }

    private static func extensions(_ v: ByteView, _ offset: Int, isServer: Bool, _ c: DissectContext) throws {
        let total = Int(try v.u16(offset))
        var r = Cursor(try v.sub(offset + 2, total))
        try c.group(v, offset, total + 2, "Extensions (\(total) bytes)") {
            while r.remaining >= 4 {
                let start = r.position
                let type = try r.u16(), body = try r.take(Int(try r.u16()))
                c.node(F.tls.extensionType, r.view, start, body.count + 4, .uint(UInt64(type)),
                       .text("Extension: \(TLSNames.extension(type)) (len=\(body.count))"))
                try c.group(body, 0, body.count, "Details") {
                    switch type {
                    case 0 where body.count > 5: try c.string(F.tls.sni, body, 5, Int(try body.u16(3)))
                    case 10 where body.count >= 2:
                        for i in stride(from: 2, to: body.count - 1, by: 2) { try c.u16(F.tls.group, body, i, TLSNames.group) }
                    case 16 where body.count >= 2:
                        var a = Cursor(body, at: 2)
                        while !a.isAtEnd {
                            let n = Int(try a.u8())
                            try c.string(F.tls.alpn, body, a.position, n)
                            try a.skip(n)
                        }
                    case 43 where isServer: try c.u16(F.tls.supportedVersion, body, 0, TLSNames.version)
                    case 43:
                        for i in stride(from: 1, to: body.count - 1, by: 2) { try c.u16(F.tls.supportedVersion, body, i, TLSNames.version) }
                    case 51 where isServer: try c.u16(F.tls.keyShareGroup, body, 0, TLSNames.group)
                    case 51 where body.count >= 2:
                        var k = Cursor(body, at: 2)
                        while k.remaining >= 4 {
                            try c.u16(F.tls.keyShareGroup, body, k.position, TLSNames.group)
                            try k.skip(2)
                            try k.skip(Int(try k.u16()))
                        }
                    default: if !body.isEmpty { try c.bytes(F.meta.dataBytes, body, 0, body.count) }
                    }
                }
            }
        }
    }

    /// DER ranges in a Certificate message. TLS 1.3 adds a context up front and extensions after each entry.
    static func certificateRanges(_ v: ByteView, isTLS13: Bool) -> [ByteView] {
        var out = [ByteView]()
        do {
            var r = Cursor(v)
            if isTLS13 { try r.skip(Int(try r.u8())) }
            var list = Cursor(try r.take(Int(try r.u24())))
            while list.remaining >= 3, out.count < 32 {
                out.append(try list.take(Int(try list.u24())))
                if isTLS13 { try list.skip(Int(try list.u16())) }
            }
        } catch {}
        return out
    }

    private static func certificates(_ v: ByteView, _ c: DissectContext) {
        guard c.isRecording else { return }
        // TLS 1.2 starts with a 3-byte length covering the rest of the message; TLS 1.3 does not.
        let isTLS13 = (try? v.u24(0)).map { Int($0) != v.count - 3 } ?? false
        for der in certificateRanges(v, isTLS13: isTLS13) {
            let info = try? CertificateInfo(der: der)
            c.group(der, 0, der.count, "Certificate: \(info?.subject ?? "unreadable")") {
                c.node(F.tls.certificate, der, 0, der.count, .none)
                guard let info else { return }
                c.node(F.tls.certificateSubject, der, 0, 0, .string(info.subject))
                c.node(F.tls.certificateIssuer, der, 0, 0, .string(info.issuer))
                if let d = info.notBefore { c.node(F.tls.certificateNotBefore, der, 0, 0, .string(d.formatted(.iso8601))) }
                if let d = info.notAfter { c.node(F.tls.certificateNotAfter, der, 0, 0, .string(d.formatted(.iso8601))) }
                for name in info.names { c.node(F.tls.certificateNames, der, 0, 0, .string(name)) }
            }
        }
    }
}

struct QUICFields: Sendable {
    let proto = FieldDef("quic", "QUIC", .proto)
    let packetType = FieldDef("quic.packet_type", "Packet Type", .string)
    let version = FieldDef("quic.version", "Version", .hex(8))
    let dcid = FieldDef("quic.dcid", "Destination Connection ID", .bytes)
    let scid = FieldDef("quic.scid", "Source Connection ID", .bytes)
    let length = FieldDef("quic.length", "Length", .uint)
    let protected = FieldDef("quic.protected_payload", "Protected Payload", .bytes)
    let frame = FieldDef("quic.frame_type", "Frame Type", .hex(2))
    let cryptoOffset = FieldDef("quic.crypto.offset", "Crypto Offset", .uint)
    let closeReason = FieldDef("quic.cc.reason_phrase", "Close Reason", .string)
    let errorCode = FieldDef("quic.cc.error_code", "Error Code", .hex(4))
}

enum QUICDissector {
    static func looksLikeQUIC(_ v: ByteView) -> Bool {
        guard v.count >= 7, let first = try? v.u8(0), first & 0x80 != 0, let version = try? v.u32(1) else { return false }
        guard version == 0 ? first & 0x40 != 0 : QUICHeader.isKnown(version) else { return false }
        return (try? QUICHeader(v)) != nil
    }

    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        var initials = (c.record.detail?.pdus ?? [])[...]
        var offset = 0
        while offset < v.count {
            let packet = try v.from(offset)
            // Trailing zero bytes pad the datagram.
            if offset > 0, packet.buffer.allSatisfy({ $0 == 0 }) { return }
            let header = try QUICHeader(packet)
            let name: String
            switch header.kind {
            case .initial: name = "Initial"
            case .zeroRTT: name = "0-RTT"
            case .handshake: name = "Handshake"
            case .retry: name = "Retry"
            case .versionNegotiation: name = "Version Negotiation"
            case .short: name = "Protected Payload"
            }
            let whole = packet.clamped(0, header.totalLength)
            try c.layer(F.quic.proto, whole, "QUIC \(name)\(header.kind == .short ? "" : ", Version: \(QUICHeader.versionName(header.version))")") {
                c.node(F.quic.packetType, packet, 0, 1, .string(name))
                guard header.kind != .short else {
                    c.summarizeMessage(.quic, "\(name), \(packet.count) bytes")
                    try c.bytes(F.quic.protected, packet, 1, packet.count - 1)
                    return
                }
                c.node(F.quic.version, packet, 1, 4, .uint(UInt64(header.version)), .note(QUICHeader.versionName(header.version)))
                c.node(F.quic.dcid, header.destinationID, 0, header.destinationID.count, .none)
                c.node(F.quic.scid, header.sourceID, 0, header.sourceID.count, .none)
                if header.kind == .initial, let pdu = initials.popFirst(),
                   case .assembled(let plain, _) = pdu.bytes, case .quicInitial(let sources, let hello) = pdu.kind, !plain.isEmpty {
                    try decrypted(plain, hello, sources, c)
                } else {
                    c.summarizeMessage(.quic, name)
                    let rest = whole.clamped(header.packetNumberOffset, whole.count)
                    c.node(F.quic.protected, rest, 0, rest.count, .none)
                }
            }
            offset += max(1, header.totalLength)
        }
    }

    private static func decrypted(_ plain: [UInt8], _ hello: [UInt8]?, _ sources: [UInt32], _ c: DissectContext) throws {
        try c.withSource("Decrypted QUIC", plain) { v in
            var names = [String]()
            try frames(v) { type, body, offset in
                let name = frameName(type)
                if names.last != name { names.append(name) }
                try c.group(body, 0, body.count, "\(name) frame") {
                    c.node(F.quic.frame, body, 0, 0, .uint(type), .note(name))
                    if type == 6 { c.node(F.quic.cryptoOffset, body, 0, body.count, .uint(UInt64(offset))) }
                    if type == 0x1C || type == 0x1D {
                        c.node(F.quic.errorCode, body, 0, 0, .uint(UInt64(offset)))
                        try c.string(F.quic.closeReason, body, 0, body.count)
                    }
                }
                if type == 0x1C { c.summarizeMessage(.quic, "Connection Close: \(body.text)") }
            }
            guard let hello else { return c.summarizeMessage(.quic, "Initial (\(names.filter { $0 != "PADDING" }.joined(separator: ", ")))") }
            try c.withSource("QUIC Handshake", hello) { h in
                if sources.count > 1 {
                    c.generated(F.tcp.segments, .string(sources.map(String.init).joined(separator: ", ")),
                                "Assembled from frames \(sources.map { "#\($0)" }.joined(separator: ", "))")
                }
                let body = try h.from(4)
                try c.layer(F.tls.handshake, h, "TLS \(TLSNames.handshake(try h.u8(0)))") {
                    try c.u8(F.tls.handshakeType, h, 0, TLSNames.handshake)
                    switch try h.u8(0) {
                    case 1: try TLSDissector.clientHello(body, c, isQUIC: true)
                    case 2: try TLSDissector.serverHello(body, c, isQUIC: true)
                    default: break
                    }
                }
            }
        }
    }

    /// Walks the frames permitted in Initial packets. For CRYPTO, `offset` is the stream offset; for
    /// CONNECTION_CLOSE it is the error code.
    static func frames(_ v: ByteView, _ body: (_ type: UInt64, _ content: ByteView, _ offset: Int) throws -> Void) throws {
        var r = Cursor(v)
        while !r.isAtEnd {
            let start = r.position, type = try r.varint()
            switch type {
            case 0:
                while !r.isAtEnd, try v.u8(r.position) == 0 { try r.skip(1) }
                try body(0, v.clamped(start, r.position - start), 0)
            case 1: try body(1, v.clamped(start, 1), 0)
            case 2, 3:
                _ = try r.varint(); _ = try r.varint()
                let ranges = try r.varint()
                _ = try r.varint()
                guard ranges < 1000 else { throw DissectionError.malformed("ACK range count") }
                for _ in 0..<ranges { _ = try r.varint(); _ = try r.varint() }
                if type == 3 { for _ in 0..<3 { _ = try r.varint() } }
                try body(type, v.clamped(start, r.position - start), 0)
            case 6:
                let offset = Int(clamping: try r.varint()), length = Int(clamping: try r.varint())
                guard offset < 1 << 20 else { throw DissectionError.malformed("CRYPTO offset") }
                try body(6, try r.take(length), offset)
            case 0x1C, 0x1D:
                let code = Int(clamping: try r.varint())
                if type == 0x1C { _ = try r.varint() }
                try body(type, try r.take(Int(clamping: try r.varint())), code)
            default: throw DissectionError.malformed("frame type \(type) in an Initial packet")
            }
        }
    }

    private static func frameName(_ t: UInt64) -> String {
        [0: "PADDING", 1: "PING", 2: "ACK", 3: "ACK", 6: "CRYPTO", 0x1C: "CONNECTION_CLOSE", 0x1D: "CONNECTION_CLOSE"][t] ?? "Frame \(t)"
    }
}
