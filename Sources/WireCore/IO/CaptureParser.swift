import Foundation

public enum CaptureFileError: LocalizedError, Equatable {
    case io(Int32)
    case empty
    case notACapture
    case unsupportedVersion(Int)
    case corrupt(offset: Int, String)

    public var errorDescription: String? {
        switch self {
        case .io(let code): return String(cString: strerror(code))
        case .empty: return "The file is empty."
        case .notACapture: return "This is not a pcap or pcapng capture file."
        case .unsupportedVersion(let v): return "pcap version \(v) is not supported."
        case .corrupt(let offset, let what): return "The capture is damaged at byte \(offset): \(what). Packets before that point were loaded."
        }
    }
}

/// One item found in a capture stream. Byte offsets refer to the parsed buffer.
enum CaptureEvent {
    struct Packet {
        var time: Int64
        var offset: Int
        var capturedLength: Int
        var originalLength: Int
        var linkType: UInt16
        var interface: Int
        var direction: PacketDirection = .unknown
        var process: ProcessIdentity?
        var comment: String?
    }

    case interface(CaptureInterface)
    case packet(Packet)
    case keyLog(String)
    /// Name resolution record.
    case name(NetAddress, String)
}

/// Incremental parser for pcap and pcapng. The same code reads mapped files and live streams: feed it a
/// buffer that starts where the last call stopped, and it consumes as many whole records as it finds.
struct CaptureParser {
    private enum Format { case unknown, pcap, pcapng }

    private struct Interface { var linkType: UInt16; var unitsPerSecond: UInt64; var offsetSeconds: Int64; var snapLength: Int; var index: Int }

    private var format = Format.unknown
    private var isSwapped = false
    // pcap
    private var isNanosecond = false
    private var linkType: UInt16 = 0
    // pcapng; both lists restart with every section.
    private var interfaces: [Interface] = []
    private var processes: [ProcessIdentity] = []
    /// Interfaces reported so far, over all sections.
    private var interfaceCount = 0
    private var pktapInterfaces: [String: Int] = [:]

    /// Larger records are taken as a sign of corruption.
    private static let maximumRecord = 64 << 20

    /// Parses from `offset`, calling `emit` for each item until the data or `limit` packets run out.
    /// Returns the offset of the first unconsumed byte.
    mutating func parse(_ buffer: UnsafeRawBufferPointer, from start: Int, limit: Int = .max,
                        _ emit: (CaptureEvent) -> Void) throws -> Int {
        var offset = start, packets = 0
        if format == .unknown {
            guard buffer.count - offset >= 24 else {
                if buffer.count - offset >= 4, !Self.isMagic(buffer.loadUnaligned(fromByteOffset: offset, as: UInt32.self)) {
                    throw CaptureFileError.notACapture
                }
                return offset
            }
            offset = try fileHeader(buffer, offset, emit)
        }
        while packets < limit {
            let next: Int?
            if format == .pcap { next = try record(buffer, offset, emit) } else { next = try block(buffer, offset, emit, &packets) }
            guard let next else { return offset }
            if format == .pcap { packets += 1 }
            offset = next
        }
        return offset
    }

    private static func isMagic(_ m: UInt32) -> Bool {
        [0xA1B2_C3D4, 0xA1B2_3C4D, 0xD4C3_B2A1, 0x4D3C_B2A1, 0x0A0D_0D0A].contains(m)
    }

    private func u16(_ b: UnsafeRawBufferPointer, _ o: Int) -> UInt16 {
        let v = b.loadUnaligned(fromByteOffset: o, as: UInt16.self)
        return isSwapped ? v.byteSwapped : v
    }

    private func u32(_ b: UnsafeRawBufferPointer, _ o: Int) -> UInt32 {
        let v = b.loadUnaligned(fromByteOffset: o, as: UInt32.self)
        return isSwapped ? v.byteSwapped : v
    }

    // MARK: pcap

    private mutating func fileHeader(_ b: UnsafeRawBufferPointer, _ offset: Int, _ emit: (CaptureEvent) -> Void) throws -> Int {
        let magic = b.loadUnaligned(fromByteOffset: offset, as: UInt32.self)
        if magic == 0x0A0D_0D0A {
            format = .pcapng
            return offset
        }
        guard Self.isMagic(magic) else { throw CaptureFileError.notACapture }
        isSwapped = magic == 0xD4C3_B2A1 || magic == 0x4D3C_B2A1
        isNanosecond = magic == 0xA1B2_3C4D || magic == 0x4D3C_B2A1
        let version = Int(u16(b, offset + 4))
        guard version == 2 else { throw CaptureFileError.unsupportedVersion(version) }
        format = .pcap
        linkType = UInt16(truncatingIfNeeded: u32(b, offset + 20))
        addInterface(CaptureInterface(name: "capture", linkType: linkType), emit)
        return offset + 24
    }

    private mutating func record(_ b: UnsafeRawBufferPointer, _ offset: Int, _ emit: (CaptureEvent) -> Void) throws -> Int? {
        guard b.count - offset >= 16 else { return nil }
        let captured = Int(u32(b, offset + 8)), original = Int(u32(b, offset + 12))
        guard captured <= Self.maximumRecord else { throw CaptureFileError.corrupt(offset: offset, "packet length \(captured)") }
        guard b.count - offset - 16 >= captured else { return nil }
        let time = Int64(u32(b, offset)) * 1_000_000_000 + Int64(u32(b, offset + 4)) * (isNanosecond ? 1 : 1000)
        emitPacket(b, .init(time: time, offset: offset + 16, capturedLength: captured, originalLength: max(original, captured),
                            linkType: linkType, interface: 0), emit)
        return offset + 16 + captured
    }

    private mutating func addInterface(_ i: CaptureInterface, _ emit: (CaptureEvent) -> Void) {
        emit(.interface(i))
        interfaceCount += 1
    }

    /// Unwraps Apple's PKTAP header, which carries the owning process, so dissectors only see the real packet.
    private mutating func emitPacket(_ b: UnsafeRawBufferPointer, _ packet: CaptureEvent.Packet, _ emit: (CaptureEvent) -> Void) {
        var p = packet
        guard p.linkType == LinkType.pktap || p.linkType == LinkType.pktapDarwin, p.capturedLength >= 108 else { return emit(.packet(p)) }
        // struct pktap_header, always little-endian (xnu bsd/net/pktap.h)
        let h = UnsafeRawBufferPointer(rebasing: b[p.offset..<p.offset + p.capturedLength])
        func le(_ o: Int) -> UInt32 { UInt32(littleEndian: h.loadUnaligned(fromByteOffset: o, as: UInt32.self)) }
        func name(_ o: Int, _ n: Int) -> String { String(decoding: h[o..<o + n].prefix { $0 != 0 }, as: UTF8.self) }
        let length = Int(le(0))
        guard length >= 108, length <= p.capturedLength, le(4) == 1 else { return emit(.packet(p)) }
        let interface = name(12, 24), flags = le(36)
        p.linkType = UInt16(truncatingIfNeeded: le(8))
        if p.linkType == 12 { p.linkType = LinkType.raw }
        let pid = Int32(bitPattern: le(52)), effective = Int32(bitPattern: le(84))
        // The effective process is the app on whose behalf a system daemon opened the socket.
        if effective > 0, case let n = name(88, 17), !n.isEmpty {
            p.process = ProcessIdentity(pid: effective, name: n)
        } else if pid > 0, case let n = name(56, 17), !n.isEmpty {
            p.process = ProcessIdentity(pid: pid, name: n)
        }
        p.direction = flags & 1 != 0 ? .inbound : flags & 2 != 0 ? .outbound : .unknown
        p.offset += length
        p.capturedLength -= length
        p.originalLength = max(p.capturedLength, p.originalLength - length)
        if let index = pktapInterfaces[interface] {
            p.interface = index
        } else {
            p.interface = interfaceCount
            pktapInterfaces[interface] = interfaceCount
            addInterface(CaptureInterface(name: interface, linkType: p.linkType), emit)
        }
        emit(.packet(p))
    }

    // MARK: pcapng

    private mutating func block(_ b: UnsafeRawBufferPointer, _ offset: Int, _ emit: (CaptureEvent) -> Void, _ packets: inout Int) throws -> Int? {
        guard b.count - offset >= 12 else { return nil }
        let type = u32(b, offset)
        if type == 0x0A0D_0D0A {
            let order = b.loadUnaligned(fromByteOffset: offset + 8, as: UInt32.self)
            guard order == 0x1A2B_3C4D || order == 0x4D3C_2B1A else { throw CaptureFileError.corrupt(offset: offset, "byte-order mark") }
            isSwapped = order == 0x4D3C_2B1A
        }
        let length = Int(u32(b, offset + 4))
        guard length >= 12, length % 4 == 0, length <= Self.maximumRecord else {
            throw CaptureFileError.corrupt(offset: offset, "block length \(length)")
        }
        guard b.count - offset >= length else { return nil }
        let body = offset + 8, end = offset + length - 4

        switch type {
        case 0x0A0D_0D0A:
            interfaces = []
            processes = []
        case 1 where end - body >= 8: // Interface Description
            var name: String?, description: String?, units: UInt64 = 1_000_000, shift: Int64 = 0
            options(b, body + 8, end) { code, o, n in
                switch code {
                case 2: name = text(b, o, n)
                case 3: description = text(b, o, n)
                case 9 where n >= 1:
                    let r = Int(b[o] & 0x7F)
                    if b[o] & 0x80 != 0 { units = r < 63 ? 1 << UInt64(r) : units } else if r <= 18 { units = (0..<r).reduce(1) { x, _ in x * 10 } }
                case 14 where n >= 8:
                    let v = b.loadUnaligned(fromByteOffset: o, as: Int64.self)
                    shift = isSwapped ? v.byteSwapped : v
                default: break
                }
            }
            let link = u16(b, body)
            interfaces.append(Interface(linkType: link, unitsPerSecond: units, offsetSeconds: shift,
                                        snapLength: Int(u32(b, body + 4)), index: interfaceCount))
            addInterface(CaptureInterface(name: name ?? "interface \(interfaceCount)", linkType: link, description: description), emit)
        case 6 where end - body >= 20: // Enhanced Packet
            let captured = Int(u32(b, body + 12)), id = Int(u32(b, body))
            guard captured <= end - body - 20 else { throw CaptureFileError.corrupt(offset: offset, "packet length \(captured)") }
            guard let interface = interfaces[safe: id] else { throw CaptureFileError.corrupt(offset: offset, "unknown interface \(id)") }
            let ticks = UInt64(u32(b, body + 4)) << 32 | UInt64(u32(b, body + 8))
            var packet = CaptureEvent.Packet(
                time: Self.nanoseconds(ticks, interface), offset: body + 20, capturedLength: captured,
                originalLength: max(captured, Int(u32(b, body + 16))), linkType: interface.linkType, interface: interface.index)
            var owner: Int?, effective: Int?
            options(b, body + 20 + (captured + 3) & ~3, end) { code, o, n in
                switch code {
                case 1: packet.comment = text(b, o, n)
                case 2 where n == 4: packet.direction = [.unknown, .inbound, .outbound, .unknown][Int(u32(b, o) & 3)]
                // Apple's extensions: indexes of Process Information Blocks.
                case 0x8001 where n == 4: owner = Int(u32(b, o))
                case 0x8003 where n == 4: effective = Int(u32(b, o))
                default: break
                }
            }
            packet.process = effective.flatMap { processes[safe: $0] } ?? owner.flatMap { processes[safe: $0] }
            emitPacket(b, packet, emit)
            packets += 1
        case 3 where end - body >= 4: // Simple Packet
            guard let interface = interfaces.first else { throw CaptureFileError.corrupt(offset: offset, "packet before interface") }
            let original = Int(u32(b, body))
            var captured = min(original, end - body - 4)
            if interface.snapLength > 0 { captured = min(captured, interface.snapLength) }
            emitPacket(b, .init(time: 0, offset: body + 4, capturedLength: captured, originalLength: original,
                                linkType: interface.linkType, interface: interface.index), emit)
            packets += 1
        case 2 where end - body >= 20: // Obsolete Packet Block
            let captured = Int(u32(b, body + 12))
            guard captured <= end - body - 20, let interface = interfaces[safe: Int(u16(b, body))] else {
                throw CaptureFileError.corrupt(offset: offset, "packet block")
            }
            let ticks = UInt64(u32(b, body + 4)) << 32 | UInt64(u32(b, body + 8))
            emitPacket(b, .init(time: Self.nanoseconds(ticks, interface), offset: body + 20, capturedLength: captured,
                                originalLength: Int(u32(b, body + 16)), linkType: interface.linkType, interface: interface.index), emit)
            packets += 1
        case 4: // Name Resolution
            var o = body
            while o + 4 <= end {
                let kind = u16(b, o), n = Int(u16(b, o + 2))
                guard kind != 0, o + 4 + n <= end else { break }
                let addressLength = kind == 1 ? 4 : kind == 2 ? 16 : 0
                if addressLength > 0, n > addressLength {
                    let v = ByteView(UnsafeRawBufferPointer(rebasing: b[(o + 4)..<(o + 4 + n)]))
                    let address = kind == 1 ? (try? v.u32(0)).map { NetAddress.v4($0) } : (try? (v.u64(0), v.u64(8))).map { NetAddress.v6($0.0, $0.1) }
                    if let address { emit(.name(address, text(b, o + 4 + addressLength, n - addressLength))) }
                }
                o += 4 + (n + 3) & ~3
            }
        case 0x0A where end - body >= 8: // Decryption Secrets
            let n = Int(u32(b, body + 4))
            if u32(b, body) == 0x544C_534B, n <= end - body - 8 { emit(.keyLog(text(b, body + 8, n))) }
        case 0x8000_0001 where end - body >= 4: // Apple Process Information
            var name = ""
            options(b, body + 4, end) { code, o, n in if code == 2 { name = text(b, o, n) } }
            processes.append(ProcessIdentity(pid: Int32(bitPattern: u32(b, body)), name: name))
        default: break
        }
        return offset + length
    }

    private func text(_ b: UnsafeRawBufferPointer, _ o: Int, _ n: Int) -> String {
        String(decoding: b[o..<o + n].prefix { $0 != 0 }, as: UTF8.self)
    }

    private func options(_ b: UnsafeRawBufferPointer, _ start: Int, _ end: Int, _ body: (UInt16, Int, Int) -> Void) {
        var o = start
        while o + 4 <= end {
            let code = u16(b, o), n = Int(u16(b, o + 2))
            guard code != 0, o + 4 + n <= end else { return }
            body(code, o + 4, n)
            o += 4 + (n + 3) & ~3
        }
    }

    private static func nanoseconds(_ ticks: UInt64, _ i: Interface) -> Int64 {
        let seconds = ticks / i.unitsPerSecond, rest = ticks % i.unitsPerSecond
        let fraction = rest.multipliedFullWidth(by: 1_000_000_000)
        let ns = i.unitsPerSecond.dividingFullWidth(fraction).quotient
        let whole = Int64(clamping: seconds).multipliedReportingOverflow(by: 1_000_000_000)
        guard !whole.overflow else { return 0 }
        let base = whole.partialValue.addingReportingOverflow(Int64(clamping: ns))
        let shift = i.offsetSeconds.multipliedReportingOverflow(by: 1_000_000_000)
        guard !base.overflow, !shift.overflow else { return 0 }
        return base.partialValue &+ shift.partialValue
    }
}
