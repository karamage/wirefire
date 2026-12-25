import CommonCrypto
import CryptoKit
import Foundation

struct CipherSuite: Sendable {
    enum Mode: Sendable, Equatable { case gcm, chacha, cbc(macLength: Int), unsupported }

    let name: String
    let keyLength: Int
    let mode: Mode
    let usesSHA384: Bool

    var isWeak: Bool {
        ["_RC4_", "_3DES_", "_NULL_", "_EXPORT", "_DES_", "_anon_"].contains { name.contains($0) }
    }

    private init(_ name: String) {
        self.name = name
        keyLength = name.contains("AES_256") || name.contains("CHACHA20") ? 32 : 16
        usesSHA384 = name.hasSuffix("SHA384")
        if name.contains("_GCM_") {
            mode = .gcm
        } else if name.contains("CHACHA20") {
            mode = .chacha
        } else if name.contains("AES_128_CBC") || name.contains("AES_256_CBC") {
            mode = .cbc(macLength: name.hasSuffix("SHA384") ? 48 : name.hasSuffix("SHA256") ? 32 : 20)
        } else {
            mode = .unsupported
        }
    }

    static func name(_ id: UInt16) -> String {
        names[id].map { "TLS_" + $0 } ?? (isGREASE(id) ? "GREASE (\(Hex.value(UInt64(id), width: 4)))" : "Unknown (\(Hex.value(UInt64(id), width: 4)))")
    }

    static func lookup(_ id: UInt16) -> CipherSuite? { names[id].map { CipherSuite("TLS_" + $0) } }

    /// RFC 8701 values that clients insert at random to keep servers tolerant.
    static func isGREASE(_ v: UInt16) -> Bool { v & 0x0F0F == 0x0A0A && v >> 8 == v & 0xFF }

    // https://www.iana.org/assignments/tls-parameters
    private static let names: [UInt16: String] = [
        0x0001: "RSA_WITH_NULL_MD5", 0x0002: "RSA_WITH_NULL_SHA", 0x0004: "RSA_WITH_RC4_128_MD5", 0x0005: "RSA_WITH_RC4_128_SHA",
        0x0009: "RSA_WITH_DES_CBC_SHA", 0x000A: "RSA_WITH_3DES_EDE_CBC_SHA", 0x0016: "DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0x002F: "RSA_WITH_AES_128_CBC_SHA", 0x0032: "DHE_DSS_WITH_AES_128_CBC_SHA", 0x0033: "DHE_RSA_WITH_AES_128_CBC_SHA",
        0x0035: "RSA_WITH_AES_256_CBC_SHA", 0x0038: "DHE_DSS_WITH_AES_256_CBC_SHA", 0x0039: "DHE_RSA_WITH_AES_256_CBC_SHA",
        0x003C: "RSA_WITH_AES_128_CBC_SHA256", 0x003D: "RSA_WITH_AES_256_CBC_SHA256",
        0x0067: "DHE_RSA_WITH_AES_128_CBC_SHA256", 0x006B: "DHE_RSA_WITH_AES_256_CBC_SHA256",
        0x009C: "RSA_WITH_AES_128_GCM_SHA256", 0x009D: "RSA_WITH_AES_256_GCM_SHA384",
        0x009E: "DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "DHE_RSA_WITH_AES_256_GCM_SHA384",
        0x00FF: "EMPTY_RENEGOTIATION_INFO_SCSV", 0x5600: "FALLBACK_SCSV",
        0x1301: "AES_128_GCM_SHA256", 0x1302: "AES_256_GCM_SHA384", 0x1303: "CHACHA20_POLY1305_SHA256",
        0x1304: "AES_128_CCM_SHA256", 0x1305: "AES_128_CCM_8_SHA256",
        0xC007: "ECDHE_ECDSA_WITH_RC4_128_SHA", 0xC008: "ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        0xC009: "ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xC011: "ECDHE_RSA_WITH_RC4_128_SHA", 0xC012: "ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0xC013: "ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC023: "ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xC027: "ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0xC02B: "ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F: "ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8: "ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCAA: "DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    ]
}

enum KeySchedule {
    /// HKDF-Expand-Label (RFC 8446 §7.1). QUIC uses the same construction.
    static func expandLabel(_ secret: [UInt8], _ label: String, length: Int, sha384: Bool = false) -> [UInt8] {
        let full = "tls13 " + label
        var info = Data([UInt8(length >> 8), UInt8(length & 255), UInt8(full.utf8.count)])
        info.append(contentsOf: full.utf8)
        info.append(0)
        let key = sha384
            ? HKDF<SHA384>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
            : HKDF<SHA256>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
        return key.withUnsafeBytes { Array($0) }
    }

    /// The TLS 1.2 PRF (RFC 5246 §5).
    static func prf12(_ secret: [UInt8], _ label: String, _ seed: [UInt8], length: Int, sha384: Bool) -> [UInt8] {
        let key = SymmetricKey(data: secret)
        func hmac(_ data: [UInt8]) -> [UInt8] {
            sha384 ? Array(HMAC<SHA384>.authenticationCode(for: data, using: key))
                   : Array(HMAC<SHA256>.authenticationCode(for: data, using: key))
        }
        let full = Array(label.utf8) + seed
        var a = full, out = [UInt8]()
        while out.count < length {
            a = hmac(a)
            out += hmac(a + full)
        }
        return Array(out.prefix(length))
    }
}

/// Decrypts one direction of one TLS epoch.
final class RecordProtection {
    private let suite: CipherSuite
    private let key: SymmetricKey
    private let rawKey: [UInt8]
    private let iv: [UInt8]
    private let isTLS13: Bool
    private let encryptThenMAC: Bool
    private var sequence: UInt64 = 0

    /// TLS 1.3: derived from a traffic secret.
    init?(suite: CipherSuite, trafficSecret: [UInt8]) {
        guard suite.mode == .gcm || suite.mode == .chacha else { return nil }
        self.suite = suite
        rawKey = KeySchedule.expandLabel(trafficSecret, "key", length: suite.keyLength, sha384: suite.usesSHA384)
        key = SymmetricKey(data: rawKey)
        iv = KeySchedule.expandLabel(trafficSecret, "iv", length: 12, sha384: suite.usesSHA384)
        isTLS13 = true
        encryptThenMAC = false
    }

    /// TLS 1.2: derived from the master secret.
    init?(suite: CipherSuite, masterSecret: [UInt8], clientRandom: [UInt8], serverRandom: [UInt8], isClient: Bool, encryptThenMAC: Bool) {
        let macLength: Int, ivLength: Int
        switch suite.mode {
        case .gcm: (macLength, ivLength) = (0, 4)
        case .chacha: (macLength, ivLength) = (0, 12)
        case .cbc(let n): (macLength, ivLength) = (n, 0)
        case .unsupported: return nil
        }
        let block = KeySchedule.prf12(masterSecret, "key expansion", serverRandom + clientRandom,
                                      length: 2 * (macLength + suite.keyLength + ivLength), sha384: suite.usesSHA384)
        let keys = 2 * macLength, ivs = keys + 2 * suite.keyLength, side = isClient ? 0 : 1
        self.suite = suite
        rawKey = Array(block[(keys + side * suite.keyLength)..<(keys + (side + 1) * suite.keyLength)])
        key = SymmetricKey(data: rawKey)
        iv = Array(block[(ivs + side * ivLength)..<(ivs + (side + 1) * ivLength)])
        isTLS13 = false
        self.encryptThenMAC = encryptThenMAC
    }

    /// Returns the plaintext and its real content type, or nil if the record does not authenticate.
    func open(type: UInt8, header: [UInt8], body: ArraySlice<UInt8>) -> (type: UInt8, data: [UInt8])? {
        if case .cbc(let macLength) = suite.mode {
            defer { sequence += 1 }
            return openCBC(body, macLength: macLength).map { (type, $0) }
        }
        let explicit = !isTLS13 && suite.mode == .gcm ? 8 : 0
        guard body.count >= explicit + 16 else { return nil }
        let ciphertext = body.dropFirst(explicit).dropLast(16), tag = body.suffix(16)
        var nonce: [UInt8]
        if explicit > 0 {
            nonce = iv + body.prefix(8)
        } else {
            nonce = iv
            for i in 0..<8 { nonce[4 + i] ^= UInt8(truncatingIfNeeded: sequence >> UInt64(56 - 8 * i)) }
        }
        let additional: [UInt8]
        if isTLS13 {
            additional = header
        } else {
            var data = [UInt8]()
            for shift in stride(from: 56, through: 0, by: -8) { data.append(UInt8(truncatingIfNeeded: sequence >> UInt64(shift))) }
            data += header.prefix(3)
            data += [UInt8(ciphertext.count >> 8), UInt8(ciphertext.count & 255)]
            additional = data
        }
        guard var plain = Self.openAEAD(suite.mode, key: key, nonce: nonce, ciphertext, tag, additional) else { return nil }
        sequence += 1
        guard isTLS13 else { return (type, plain) }
        while plain.last == 0 { plain.removeLast() }
        guard let inner = plain.popLast() else { return nil }
        return (inner, plain)
    }

    static func openAEAD(_ mode: CipherSuite.Mode, key: SymmetricKey, nonce: [UInt8], _ ciphertext: ArraySlice<UInt8>,
                         _ tag: ArraySlice<UInt8>, _ additional: [UInt8]) -> [UInt8]? {
        switch mode {
        case .gcm:
            guard let n = try? AES.GCM.Nonce(data: nonce),
                  let box = try? AES.GCM.SealedBox(nonce: n, ciphertext: ciphertext, tag: tag) else { return nil }
            return (try? AES.GCM.open(box, using: key, authenticating: additional)).map { [UInt8]($0) }
        case .chacha:
            guard let n = try? ChaChaPoly.Nonce(data: nonce),
                  let box = try? ChaChaPoly.SealedBox(nonce: n, ciphertext: ciphertext, tag: tag) else { return nil }
            return (try? ChaChaPoly.open(box, using: key, authenticating: additional)).map { [UInt8]($0) }
        default: return nil
        }
    }

    private func openCBC(_ body: ArraySlice<UInt8>, macLength: Int) -> [UInt8]? {
        let sealed = encryptThenMAC ? body.dropLast(macLength) : body
        guard sealed.count >= 32, sealed.count % 16 == 0,
              var plain = AESBlock.crypt(key: rawKey, iv: Array(sealed.prefix(16)), Array(sealed.dropFirst(16)), decrypt: true),
              let padding = plain.last, Int(padding) + 1 <= plain.count,
              plain.suffix(Int(padding) + 1).allSatisfy({ $0 == padding }) else { return nil }
        plain.removeLast(Int(padding) + 1)
        if !encryptThenMAC {
            guard plain.count >= macLength else { return nil }
            plain.removeLast(macLength)
        }
        return plain
    }
}

enum AESBlock {
    /// AES-CBC, or single-block ECB when `iv` is nil.
    static func crypt(key: [UInt8], iv: [UInt8]?, _ input: [UInt8], decrypt: Bool) -> [UInt8]? {
        var output = [UInt8](repeating: 0, count: input.count + 16), written = 0
        let status = CCCrypt(CCOperation(decrypt ? kCCDecrypt : kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
                             CCOptions(iv == nil ? kCCOptionECBMode : 0), key, key.count, iv, input, input.count,
                             &output, output.count, &written)
        guard status == kCCSuccess else { return nil }
        return Array(output.prefix(written))
    }
}
