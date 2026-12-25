import Foundation

public enum DissectionError: Error, Sendable {
    /// The packet ended before the field did: either the capture was cut short or a length lied.
    case truncated
    case malformed(String)
}

/// A bounds-checked window onto packet bytes.
///
/// Every accessor throws instead of trapping. Dissectors run on hostile input, so nothing here may
/// crash whatever offsets it is given. A view is only valid inside the closure that vended it.
struct ByteView {
    private let base: UnsafeRawPointer?
    /// Offset of this view's first byte within its byte source, used for hex-pane highlighting.
    let start: Int
    let count: Int

    init(_ buffer: UnsafeRawBufferPointer) {
        base = buffer.baseAddress
        start = 0
        count = buffer.count
    }

    private init(base: UnsafeRawPointer?, start: Int, count: Int) {
        self.base = base
        self.start = start
        self.count = count
    }

    var isEmpty: Bool { count == 0 }

    @inline(__always)
    private func check(_ offset: Int, _ length: Int) throws {
        guard offset >= 0, length >= 0, offset <= count, length <= count - offset else {
            throw DissectionError.truncated
        }
    }

    @inline(__always)
    func u8(_ offset: Int) throws -> UInt8 {
        guard offset >= 0, offset < count, let base else { throw DissectionError.truncated }
        return base.load(fromByteOffset: start + offset, as: UInt8.self)
    }

    @inline(__always)
    private func load<T: FixedWidthInteger & BitwiseCopyable>(_ offset: Int, as: T.Type) throws -> T {
        try check(offset, MemoryLayout<T>.size)
        guard let base else { throw DissectionError.truncated }
        return base.loadUnaligned(fromByteOffset: start + offset, as: T.self)
    }

    @inline(__always) func u16(_ o: Int) throws -> UInt16 { try load(o, as: UInt16.self).bigEndian }
    @inline(__always) func u32(_ o: Int) throws -> UInt32 { try load(o, as: UInt32.self).bigEndian }
    @inline(__always) func u64(_ o: Int) throws -> UInt64 { try load(o, as: UInt64.self).bigEndian }
    @inline(__always) func le16(_ o: Int) throws -> UInt16 { try load(o, as: UInt16.self).littleEndian }
    @inline(__always) func le32(_ o: Int) throws -> UInt32 { try load(o, as: UInt32.self).littleEndian }
    @inline(__always) func le64(_ o: Int) throws -> UInt64 { try load(o, as: UInt64.self).littleEndian }

    func u24(_ o: Int) throws -> UInt32 { UInt32(try u8(o)) << 16 | UInt32(try u16(o + 1)) }
    func u48(_ o: Int) throws -> UInt64 { UInt64(try u16(o)) << 32 | UInt64(try u32(o + 2)) }

    /// Big-endian unsigned integer of 1...8 bytes.
    func uint(_ o: Int, _ length: Int) throws -> UInt64 {
        guard (1...8).contains(length) else { throw DissectionError.malformed("integer width") }
        try check(o, length)
        var value: UInt64 = 0
        for i in 0..<length { value = value << 8 | UInt64(try u8(o + i)) }
        return value
    }

    func sub(_ offset: Int, _ length: Int) throws -> ByteView {
        try check(offset, length)
        return ByteView(base: base, start: start + offset, count: length)
    }

    func from(_ offset: Int) throws -> ByteView {
        try check(offset, 0)
        return ByteView(base: base, start: start + offset, count: count - offset)
    }

    /// Like `sub`, but shortens instead of throwing when the capture was cut off.
    func clamped(_ offset: Int, _ length: Int) -> ByteView {
        let o = min(max(offset, 0), count)
        return ByteView(base: base, start: start + o, count: min(max(length, 0), count - o))
    }

    /// A view at an absolute range of the underlying source, limited to bytes up to this view's end.
    func absolute(_ range: Range<Int>) -> ByteView {
        let end = min(range.upperBound, start + count)
        let begin = min(max(0, range.lowerBound), end)
        return ByteView(base: base, start: begin, count: end - begin)
    }

    var buffer: UnsafeRawBufferPointer {
        guard let base, count > 0 else { return UnsafeRawBufferPointer(start: nil, count: 0) }
        return UnsafeRawBufferPointer(start: base + start, count: count)
    }

    var array: [UInt8] { Array(buffer) }

    func bytes(_ offset: Int, _ length: Int) throws -> [UInt8] { try sub(offset, length).array }

    func string(_ offset: Int, _ length: Int) throws -> String { try sub(offset, length).text }

    /// UTF-8 with control characters made visible, so hostile strings cannot disturb the UI.
    var text: String { Self.printable(buffer) }

    static func printable(_ bytes: UnsafeRawBufferPointer) -> String {
        if bytes.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }) { return String(decoding: bytes, as: UTF8.self) }
        var out = ""
        for scalar in String(decoding: bytes, as: UTF8.self).unicodeScalars {
            switch scalar {
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\0": out += "\\0"
            default:
                if scalar.value < 0x20 || (0x7F...0x9F).contains(scalar.value) {
                    out.unicodeScalars.append("\u{FFFD}")
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        return out
    }

    func firstIndex(of byte: UInt8, from offset: Int = 0) -> Int? {
        guard offset >= 0, offset < count, let base else { return nil }
        guard let hit = memchr(base + start + offset, Int32(byte), count - offset) else { return nil }
        return UnsafeRawPointer(hit) - (base + start)
    }

    func hasPrefix(_ prefix: StaticString) -> Bool {
        let n = prefix.utf8CodeUnitCount
        guard count >= n, let base else { return false }
        return memcmp(base + start, prefix.utf8Start, n) == 0
    }

    /// Index just past the line's content and the start of the next line; tolerates bare LF.
    func line(from offset: Int) -> (content: ByteView, next: Int)? {
        guard let lf = firstIndex(of: 0x0A, from: offset) else { return nil }
        let end = lf > offset && (try? u8(lf - 1)) == 0x0D ? lf - 1 : lf
        return (clamped(offset, end - offset), lf + 1)
    }
}

/// Sequential reads over a `ByteView`.
struct Cursor {
    let view: ByteView
    private(set) var position: Int

    init(_ view: ByteView, at position: Int = 0) {
        self.view = view
        self.position = position
    }

    var remaining: Int { max(0, view.count - position) }
    var isAtEnd: Bool { remaining == 0 }

    mutating func u8() throws -> UInt8 { defer { position += 1 }; return try view.u8(position) }
    mutating func u16() throws -> UInt16 { defer { position += 2 }; return try view.u16(position) }
    mutating func u24() throws -> UInt32 { defer { position += 3 }; return try view.u24(position) }
    mutating func u32() throws -> UInt32 { defer { position += 4 }; return try view.u32(position) }
    mutating func u64() throws -> UInt64 { defer { position += 8 }; return try view.u64(position) }

    mutating func skip(_ n: Int) throws {
        guard n >= 0, n <= remaining else { throw DissectionError.truncated }
        position += n
    }

    mutating func take(_ n: Int) throws -> ByteView {
        let v = try view.sub(position, n)
        position += n
        return v
    }

    /// QUIC variable-length integer (RFC 9000 §16).
    mutating func varint() throws -> UInt64 {
        let first = try view.u8(position)
        let length = 1 << Int(first >> 6)
        let raw = try view.uint(position, length)
        position += length
        return length == 8 ? raw & 0x3FFF_FFFF_FFFF_FFFF : raw & ((1 << UInt64(length * 8 - 2)) - 1)
    }
}
