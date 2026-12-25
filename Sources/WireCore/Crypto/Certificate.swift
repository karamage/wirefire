import Foundation

/// A minimal DER walker, enough to read names and dates from X.509 certificates.
struct DERElement {
    let tag: UInt8
    let content: ByteView
    let totalLength: Int

    init(_ v: ByteView, at offset: Int = 0) throws {
        tag = try v.u8(offset)
        var length = Int(try v.u8(offset + 1)), header = 2
        if length & 0x80 != 0 {
            let n = length & 0x7F
            guard (1...4).contains(n) else { throw DissectionError.malformed("DER length") }
            length = Int(try v.uint(offset + 2, n))
            header += n
        }
        content = try v.sub(offset + header, length)
        totalLength = header + length
    }

    func children() throws -> [DERElement] {
        var out = [DERElement](), offset = 0
        while offset < content.count {
            guard out.count < 1000 else { throw DissectionError.malformed("too many DER elements") }
            let e = try DERElement(content, at: offset)
            out.append(e)
            offset += e.totalLength
        }
        return out
    }
}

extension CertificateInfo {
    init(der v: ByteView) throws {
        guard let tbs = try DERElement(v).children().first else { throw DissectionError.malformed("certificate") }
        var fields = try tbs.children()[...]
        if fields.first?.tag == 0xA0 { fields = fields.dropFirst() } // explicit version
        let f = Array(fields)
        guard f.count >= 6 else { throw DissectionError.malformed("certificate") }
        let validity = try f[3].children()
        var names = [String]()
        for e in f.dropFirst(6) where e.tag == 0xA3 {
            for item in try e.children().first?.children() ?? [] {
                let parts = try item.children()
                // 2.5.29.17 subjectAltName
                guard parts.count >= 2, parts[0].content.array == [0x55, 0x1D, 0x11], let value = parts.last else { continue }
                names = try DERElement(value.content).children().filter { $0.tag == 0x82 }.map(\.content.text)
            }
        }
        self.init(subject: try Self.name(f[4]), issuer: try Self.name(f[2]),
                  notBefore: validity.first.flatMap(Self.date), notAfter: validity.last.flatMap(Self.date),
                  names: names, der: v.array)
    }

    /// "CN=example.com, O=Example Inc."
    private static func name(_ e: DERElement) throws -> String {
        let types: [[UInt8]: String] = [[0x55, 4, 3]: "CN", [0x55, 4, 10]: "O", [0x55, 4, 11]: "OU", [0x55, 4, 6]: "C"]
        var out = [String]()
        for set in try e.children() {
            for pair in try set.children() {
                let kv = try pair.children()
                guard kv.count == 2, let key = types[kv[0].content.array] else { continue }
                out.append("\(key)=\(kv[1].content.text)")
            }
        }
        return out.reversed().joined(separator: ", ")
    }

    /// UTCTime or GeneralizedTime.
    private static func date(_ e: DERElement) -> Date? {
        var text = e.content.text
        guard text.hasSuffix("Z") else { return nil }
        text.removeLast()
        if e.tag == 0x17, let year = Int(text.prefix(2)) { text = (year >= 50 ? "19" : "20") + text }
        guard text.count == 14, let n = Int(text) else { return nil }
        var parts = tm()
        parts.tm_year = Int32(n / 10_000_000_000) - 1900
        parts.tm_mon = Int32(n / 100_000_000 % 100) - 1
        parts.tm_mday = Int32(n / 1_000_000 % 100)
        parts.tm_hour = Int32(n / 10_000 % 100)
        parts.tm_min = Int32(n / 100 % 100)
        parts.tm_sec = Int32(n % 100)
        return Date(timeIntervalSince1970: TimeInterval(timegm(&parts)))
    }
}
