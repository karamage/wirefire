import Foundation

/// A network or link-layer address. Trivially copyable so it can live inline in millions of records.
public enum NetAddress: Hashable, Sendable {
    case none
    case v4(UInt32)
    case v6(UInt64, UInt64)
    case mac(UInt64)

    public var isIP: Bool {
        switch self {
        case .v4, .v6: return true
        case .none, .mac: return false
        }
    }

    public var isMulticastOrBroadcast: Bool {
        switch self {
        case .none: return false
        case .v4(let a): return a >> 28 == 0xE || a == 0xFFFF_FFFF
        case .v6(let hi, _): return hi >> 56 == 0xFF
        case .mac(let m): return (m >> 40) & 1 == 1
        }
    }

    public var isLoopback: Bool {
        switch self {
        case .v4(let a): return a >> 24 == 127
        case .v6(0, 1): return true
        default: return false
        }
    }

    /// RFC 1918, link-local, loopback, CGNAT, and unique-local ranges.
    public var isPrivate: Bool {
        switch self {
        case .v4(let a):
            return a >> 24 == 10 || a >> 20 == 0xAC1 || a >> 16 == 0xC0A8
                || a >> 16 == 0xA9FE || a >> 24 == 127 || a >> 22 == 0x191 // 100.64.0.0/10
        case .v6(let hi, let lo):
            return hi >> 57 == 0x7E || hi >> 54 == 0x3FA || (hi == 0 && lo == 1)
        case .none, .mac: return true
        }
    }

    /// 4 bytes for IPv4 or 16 for IPv6, in network order.
    public init?(bytes: [UInt8]) {
        func word(_ from: Int) -> UInt64 { bytes[from..<from + 8].reduce(0) { $0 << 8 | UInt64($1) } }
        switch bytes.count {
        case 4: self = .v4(bytes.reduce(0) { $0 << 8 | UInt32($1) })
        case 16: self = .v6(word(0), word(8))
        default: return nil
        }
    }

    public init?(ip string: String) {
        var v4 = in_addr()
        if inet_pton(AF_INET, string, &v4) == 1 {
            self = .v4(UInt32(bigEndian: v4.s_addr))
            return
        }
        var v6 = in6_addr()
        // Strip a zone index such as fe80::1%en0.
        let bare = string.split(separator: "%", maxSplits: 1).first.map(String.init) ?? string
        guard inet_pton(AF_INET6, bare, &v6) == 1 else { return nil }
        self = withUnsafeBytes(of: &v6) { raw in
            .v6(UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 0, as: UInt64.self)),
                UInt64(bigEndian: raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self)))
        }
    }

    public init?(mac string: String) {
        let parts = string.split(whereSeparator: { $0 == ":" || $0 == "-" })
        guard parts.count == 6 else { return nil }
        var value: UInt64 = 0
        for part in parts {
            guard part.count <= 2, let byte = UInt8(part, radix: 16) else { return nil }
            value = value << 8 | UInt64(byte)
        }
        self = .mac(value)
    }

    /// Orders addresses numerically within a family, and IPv4 before IPv6 before MAC.
    public static func numericallyPrecedes(_ a: NetAddress, _ b: NetAddress) -> Bool {
        switch (a, b) {
        case (.v4(let x), .v4(let y)): return x < y
        case (.v6(let h1, let l1), .v6(let h2, let l2)): return (h1, l1) < (h2, l2)
        case (.mac(let x), .mac(let y)): return x < y
        default: return a.rank < b.rank
        }
    }

    private var rank: Int {
        switch self {
        case .none: return 0
        case .v4: return 1
        case .v6: return 2
        case .mac: return 3
        }
    }
}

extension NetAddress: CustomStringConvertible {
    public var description: String {
        switch self {
        case .none: return ""
        case .v4(let a): return Self.formatV4(a)
        case .v6(let hi, let lo): return Self.formatV6(hi, lo)
        case .mac(let m): return Self.formatMAC(m)
        }
    }

    static func formatV4(_ a: UInt32) -> String {
        "\(a >> 24).\((a >> 16) & 255).\((a >> 8) & 255).\(a & 255)"
    }

    static func formatMAC(_ m: UInt64) -> String {
        var out = [UInt8]()
        out.reserveCapacity(17)
        for i in stride(from: 40, through: 0, by: -8) {
            let byte = UInt8(truncatingIfNeeded: m >> UInt64(i))
            out.append(Hex.digits[Int(byte >> 4)])
            out.append(Hex.digits[Int(byte & 15)])
            if i > 0 { out.append(0x3A) }
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// RFC 5952 canonical text form.
    static func formatV6(_ hi: UInt64, _ lo: UInt64) -> String {
        if hi == 0, lo >> 32 == 0xFFFF { return "::ffff:" + formatV4(UInt32(truncatingIfNeeded: lo)) }
        func group(_ i: Int) -> UInt64 {
            i < 4 ? (hi >> UInt64(48 - i * 16)) & 0xFFFF : (lo >> UInt64(48 - (i - 4) * 16)) & 0xFFFF
        }
        var bestStart = -1, bestLength = 1, i = 0
        while i < 8 {
            var j = i
            while j < 8, group(j) == 0 { j += 1 }
            if j - i > bestLength { bestStart = i; bestLength = j - i }
            i = max(j, i + 1)
        }
        var out = ""
        i = 0
        while i < 8 {
            if i == bestStart {
                out += "::"
                i += bestLength
                continue
            }
            if !out.isEmpty, !out.hasSuffix(":") { out += ":" }
            out += String(group(i), radix: 16)
            i += 1
        }
        return out
    }
}

/// An address and transport port. Port 0 means "no port".
public struct Endpoint: Hashable, Sendable, CustomStringConvertible {
    public var address: NetAddress
    public var port: UInt16

    public init(_ address: NetAddress, _ port: UInt16) {
        self.address = address
        self.port = port
    }

    public var description: String {
        guard port != 0 else { return address.description }
        if case .v6 = address { return "[\(address)]:\(port)" }
        return "\(address):\(port)"
    }
}

public enum Hex {
    static let digits = Array("0123456789abcdef".utf8)

    public static func string<S: Sequence>(_ bytes: S, separator: String = "") -> String where S.Element == UInt8 {
        var out = ""
        for byte in bytes {
            if !out.isEmpty { out += separator }
            out.unicodeScalars.append(Unicode.Scalar(digits[Int(byte >> 4)]))
            out.unicodeScalars.append(Unicode.Scalar(digits[Int(byte & 15)]))
        }
        return out
    }

    public static func value(_ v: UInt64, width: Int) -> String {
        let s = String(v, radix: 16)
        return "0x" + String(repeating: "0", count: max(0, width - s.count)) + s
    }

    /// Accepts "ff:0a", "ff-0a", "ff 0a", and "ff0a".
    public static func bytes(_ text: String) -> [UInt8]? {
        var out = [UInt8](), high: UInt8?
        for c in text.utf8 {
            let nibble: UInt8
            switch c {
            case 0x30...0x39: nibble = c - 0x30
            case 0x41...0x46: nibble = c - 0x41 + 10
            case 0x61...0x66: nibble = c - 0x61 + 10
            case 0x3A, 0x2D, 0x20, 0x0A, 0x0D, 0x09:
                if let h = high { out.append(h); high = nil }
                continue
            default: return nil
            }
            if let h = high { out.append(h << 4 | nibble); high = nil } else { high = nibble }
        }
        if let h = high { out.append(h) }
        return out
    }
}
