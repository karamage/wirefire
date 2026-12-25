import CryptoKit
import Foundation

/// The parts of a TLS ClientHello that identify a client and its destination.
struct ClientHello {
    var version: UInt16 = 0
    var random: [UInt8] = []
    var ciphers: [UInt16] = []
    var extensions: [UInt16] = []
    var serverName: String?
    var alpn: [String] = []
    var alpnFirst: [UInt8] = []
    var groups: [UInt16] = []
    var pointFormats: [UInt8] = []
    var signatureAlgorithms: [UInt16] = []
    var versions: [UInt16] = []

    /// `v` is the message body, after the 4-byte handshake header.
    init(_ v: ByteView) throws {
        var r = Cursor(v)
        version = try r.u16()
        random = try r.take(32).array
        try r.skip(Int(try r.u8()))
        let list = try r.take(Int(try r.u16()))
        ciphers = try stride(from: 0, to: list.count - list.count % 2, by: 2).map { try list.u16($0) }
        try r.skip(Int(try r.u8()))
        guard r.remaining >= 2 else { return }
        var e = Cursor(try r.take(Int(try r.u16())))
        while e.remaining >= 4 {
            let type = try e.u16()
            let body = try e.take(Int(try e.u16()))
            extensions.append(type)
            switch type {
            case 0 where body.count > 5: serverName = try body.string(5, Int(try body.u16(3)))
            case 10 where body.count >= 2: groups = try Self.list16(body, from: 2)
            case 11 where body.count >= 1: pointFormats = Array(body.array.dropFirst())
            case 13 where body.count >= 2: signatureAlgorithms = try Self.list16(body, from: 2)
            case 16 where body.count >= 2:
                var a = Cursor(try body.from(2))
                while !a.isAtEnd {
                    let name = try a.take(Int(try a.u8()))
                    if alpn.isEmpty { alpnFirst = name.array }
                    alpn.append(name.text)
                }
            case 43 where body.count >= 1: versions = try Self.list16(body, from: 1)
            default: break
            }
        }
    }

    private static func list16(_ v: ByteView, from start: Int) throws -> [UInt16] {
        try stride(from: start, to: v.count - 1, by: 2).map { try v.u16($0) }
    }

    /// https://github.com/salesforce/ja3
    var ja3: String {
        func join(_ list: [UInt16]) -> String { list.map { String($0) }.joined(separator: "-") }
        func clean(_ list: [UInt16]) -> [UInt16] { list.filter { !CipherSuite.isGREASE($0) } }
        let text = "\(version),\(join(clean(ciphers))),\(join(clean(extensions))),\(join(clean(groups))),\(join(pointFormats.map(UInt16.init)))"
        return Hex.string(Insecure.MD5.hash(data: Data(text.utf8)))
    }

    /// https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
    func ja4(isQUIC: Bool) -> String {
        let ciphers = self.ciphers.filter { !CipherSuite.isGREASE($0) }
        let extensions = self.extensions.filter { !CipherSuite.isGREASE($0) }
        let best = versions.filter { !CipherSuite.isGREASE($0) }.max() ?? version
        let versionCode = [0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"][Int(best)] ?? "00"
        var protocolCode = "00"
        if let first = alpnFirst.first, let last = alpnFirst.last {
            func isAlphanumeric(_ b: UInt8) -> Bool {
                (0x30...0x39).contains(b) || (0x41...0x5A).contains(b) || (0x61...0x7A).contains(b)
            }
            if isAlphanumeric(first), isAlphanumeric(last) {
                protocolCode = String(decoding: [first, last], as: UTF8.self)
            } else {
                let hex = Hex.string(alpnFirst)
                protocolCode = "\(hex.first!)\(hex.last!)"
            }
        }
        func hash(_ s: String) -> String {
            s.isEmpty ? "000000000000" : String(Hex.string(SHA256.hash(data: Data(s.utf8))).prefix(12))
        }
        func hex(_ list: [UInt16]) -> String {
            list.map { let s = String($0, radix: 16); return String(repeating: "0", count: 4 - s.count) + s }.joined(separator: ",")
        }
        func count(_ n: Int) -> String { n < 10 ? "0\(n)" : "\(min(n, 99))" }
        var tail = hex(extensions.filter { $0 != 0 && $0 != 16 }.sorted())
        let signatures = signatureAlgorithms.filter { !CipherSuite.isGREASE($0) }
        if !signatures.isEmpty { tail += "_" + hex(signatures) }
        return "\(isQUIC ? "q" : "t")\(versionCode)\(serverName == nil ? "i" : "d")\(count(ciphers.count))\(count(extensions.count))"
            + "\(protocolCode)_\(hash(hex(ciphers.sorted())))_\(hash(tail))"
    }
}

struct ServerHello {
    var version: UInt16 = 0
    var random: [UInt8] = []
    var cipher: UInt16 = 0
    var extensions: [UInt16] = []
    var alpn: String?
    var encryptThenMAC = false

    /// SHA-256("HelloRetryRequest"), which marks a retry disguised as a ServerHello.
    private static let retryRandom = Hex.bytes("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")!
    var isRetry: Bool { random == Self.retryRandom }

    private var legacyVersion: UInt16 = 0

    init(_ v: ByteView) throws {
        var r = Cursor(v)
        legacyVersion = try r.u16()
        version = legacyVersion
        random = try r.take(32).array
        try r.skip(Int(try r.u8()))
        cipher = try r.u16()
        try r.skip(1)
        guard r.remaining >= 2 else { return }
        var e = Cursor(try r.take(Int(try r.u16())))
        while e.remaining >= 4 {
            let type = try e.u16()
            let body = try e.take(Int(try e.u16()))
            extensions.append(type)
            switch type {
            case 16 where body.count > 3: alpn = try body.string(3, Int(try body.u8(2)))
            case 22: encryptThenMAC = true
            case 43: version = try body.u16(0)
            default: break
            }
        }
    }

    var ja3s: String {
        let text = "\(legacyVersion),\(cipher),\(extensions.map(String.init).joined(separator: "-"))"
        return Hex.string(Insecure.MD5.hash(data: Data(text.utf8)))
    }
}

enum TLSNames {
    static func version(_ v: UInt16) -> String {
        switch v {
        case 0x0300: return "SSL 3.0"
        case 0x0301: return "TLS 1.0"
        case 0x0302: return "TLS 1.1"
        case 0x0303: return "TLS 1.2"
        case 0x0304: return "TLS 1.3"
        default: return CipherSuite.isGREASE(v) ? "GREASE" : Hex.value(UInt64(v), width: 4)
        }
    }

    static func contentType(_ t: UInt8) -> String {
        [20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data"][t] ?? "Content type \(t)"
    }

    static func handshake(_ t: UInt8) -> String {
        [0: "Hello Request", 1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 5: "End of Early Data",
         8: "Encrypted Extensions", 11: "Certificate", 12: "Server Key Exchange", 13: "Certificate Request",
         14: "Server Hello Done", 15: "Certificate Verify", 16: "Client Key Exchange", 20: "Finished",
         22: "Certificate Status", 24: "Key Update", 25: "Compressed Certificate"][t] ?? "Handshake type \(t)"
    }

    static func alert(_ d: UInt8) -> String {
        [0: "Close Notify", 10: "Unexpected Message", 20: "Bad Record MAC", 22: "Record Overflow", 40: "Handshake Failure",
         42: "Bad Certificate", 43: "Unsupported Certificate", 44: "Certificate Revoked", 45: "Certificate Expired",
         46: "Certificate Unknown", 47: "Illegal Parameter", 48: "Unknown CA", 49: "Access Denied", 50: "Decode Error",
         51: "Decrypt Error", 70: "Protocol Version", 71: "Insufficient Security", 80: "Internal Error",
         86: "Inappropriate Fallback", 90: "User Canceled", 109: "Missing Extension", 110: "Unsupported Extension",
         112: "Unrecognized Name", 116: "Certificate Required", 120: "No Application Protocol"][d] ?? "Description \(d)"
    }

    static func `extension`(_ t: UInt16) -> String {
        [0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms",
         16: "application_layer_protocol_negotiation", 18: "signed_certificate_timestamp", 21: "padding",
         22: "encrypt_then_mac", 23: "extended_master_secret", 27: "compress_certificate", 28: "record_size_limit",
         35: "session_ticket", 41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 44: "cookie",
         45: "psk_key_exchange_modes", 49: "post_handshake_auth", 50: "signature_algorithms_cert", 51: "key_share",
         57: "quic_transport_parameters", 17513: "application_settings (old)", 17613: "application_settings",
         65037: "encrypted_client_hello", 65281: "renegotiation_info"][t]
            ?? (CipherSuite.isGREASE(t) ? "GREASE" : "extension \(t)")
    }

    static func group(_ g: UInt16) -> String {
        [23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519", 30: "x448", 256: "ffdhe2048", 257: "ffdhe3072",
         4587: "SecP256r1MLKEM768", 4588: "X25519MLKEM768", 25497: "X25519Kyber768Draft00"][g]
            ?? (CipherSuite.isGREASE(g) ? "GREASE" : Hex.value(UInt64(g), width: 4))
    }
}
