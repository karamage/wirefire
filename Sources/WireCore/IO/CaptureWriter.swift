import Foundation

/// Writes capture files. pcapng keeps processes, comments, interfaces, and TLS secrets; pcap keeps only packets.
public enum CaptureWriter {
    public enum Format: String, Sendable, CaseIterable {
        case pcapng, pcap
    }

    public static func write(_ snapshot: CaptureSnapshot, packets: [UInt32]? = nil, format: Format,
                             includeSecrets: Bool = false, to url: URL) throws {
        // Written next to the destination and renamed, so a failure cannot destroy an existing file.
        let temporary = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString.prefix(8))")
        guard FileManager.default.createFile(atPath: temporary.path, contents: nil) else { throw CocoaError(.fileWriteNoPermission) }
        do {
            let handle = try FileHandle(forWritingTo: temporary)
            defer { try? handle.close() }
            var writer = Writer(format: format, sink: { try handle.write(contentsOf: $0) })
            try writer.header(snapshot, includeSecrets: includeSecrets)
            if let packets {
                for number in packets { if let r = snapshot.packets.frame(number) { try writer.packet(r, snapshot) } }
            } else {
                for r in snapshot.packets { try writer.packet(r, snapshot) }
            }
            try writer.flush()
            guard rename(temporary.path, url.path) == 0 else { throw CaptureFileError.io(errno) }
        } catch {
            try? FileManager.default.removeItem(at: temporary)
            throw error
        }
    }

    private struct Writer {
        let format: Format
        let sink: (Data) throws -> Void
        var buffer = Data()
        /// pcapng processes already written, by index in the snapshot.
        var processes: [Int32: UInt32] = [:]
        var pcapLinkType: UInt16?

        mutating func u16(_ v: UInt16) { withUnsafeBytes(of: v.littleEndian) { buffer.append(contentsOf: $0) } }
        mutating func u32(_ v: UInt32) { withUnsafeBytes(of: v.littleEndian) { buffer.append(contentsOf: $0) } }

        mutating func padded<C: Collection>(_ bytes: C) where C.Element == UInt8 {
            buffer.append(contentsOf: bytes)
            buffer.append(contentsOf: repeatElement(0, count: (4 - bytes.count % 4) % 4))
        }

        mutating func option<C: Collection>(_ code: UInt16, _ value: C) where C.Element == UInt8 {
            let limited = value.prefix(65535)
            u16(code)
            u16(UInt16(limited.count))
            padded(limited)
        }

        mutating func block(_ type: UInt32, _ body: (inout Writer) -> Void) {
            let start = buffer.count
            u32(type)
            u32(0)
            body(&self)
            let length = UInt32(buffer.count - start + 4)
            u32(length)
            withUnsafeBytes(of: length.littleEndian) { buffer.replaceSubrange(start + 4..<start + 8, with: $0) }
        }

        mutating func flush() throws {
            try sink(buffer)
            buffer.removeAll(keepingCapacity: true)
        }

        mutating func header(_ s: CaptureSnapshot, includeSecrets: Bool) throws {
            guard format == .pcapng else {
                // One link type for the whole file; packets of other types cannot be represented.
                let link = s.packets.first?.linkType ?? LinkType.ethernet
                pcapLinkType = link
                u32(0xA1B2_3C4D)
                u16(2); u16(4)
                u32(0); u32(0); u32(262_144)
                u32(UInt32(link))
                return
            }
            block(0x0A0D_0D0A) {
                $0.u32(0x1A2B_3C4D)
                $0.u16(1); $0.u16(0)
                $0.u32(.max); $0.u32(.max)
                $0.option(4, Array("Wirefire".utf8))
                $0.u32(0)
            }
            if includeSecrets, !s.keyLog.isEmpty {
                block(0x0A) {
                    let text = Array(s.keyLog.text.utf8)
                    $0.u32(0x544C_534B)
                    $0.u32(UInt32(text.count))
                    $0.padded(text)
                }
            }
            for i in s.environment.interfaces {
                block(1) {
                    $0.u16(i.linkType); $0.u16(0)
                    $0.u32(0)
                    $0.option(2, Array(i.name.utf8))
                    if let d = i.description { $0.option(3, Array(d.utf8)) }
                    $0.option(9, [9]) // nanoseconds
                    $0.u32(0)
                }
            }
        }

        mutating func packet(_ r: PacketRecord, _ s: CaptureSnapshot) throws {
            let bytes = s.reader.bytes(of: r)
            if format == .pcap {
                guard r.linkType == pcapLinkType else { return }
                u32(UInt32(truncatingIfNeeded: r.time / 1_000_000_000))
                u32(UInt32(truncatingIfNeeded: r.time % 1_000_000_000))
                u32(UInt32(bytes.count))
                u32(r.originalLength)
                buffer.append(contentsOf: bytes)
            } else {
                var owner: UInt32?
                if r.process >= 0, let p = s.environment.processes[safe: Int(r.process)] {
                    if let known = processes[r.process] {
                        owner = known
                    } else {
                        owner = UInt32(processes.count)
                        processes[r.process] = owner
                        block(0x8000_0001) {
                            $0.u32(UInt32(bitPattern: p.pid))
                            $0.option(2, Array(p.name.utf8))
                            $0.u32(0)
                        }
                    }
                }
                block(6) {
                    let ticks = UInt64(bitPattern: r.time)
                    $0.u32(UInt32(r.interface))
                    $0.u32(UInt32(truncatingIfNeeded: ticks >> 32)); $0.u32(UInt32(truncatingIfNeeded: ticks))
                    $0.u32(UInt32(bytes.count)); $0.u32(r.originalLength)
                    $0.padded(bytes)
                    if let comment = r.detail?.comment { $0.option(1, Array(comment.utf8)) }
                    if r.direction != .unknown { $0.option(2, [r.direction == .inbound ? 1 : 2, 0, 0, 0]) }
                    if let owner { $0.option(0x8001, withUnsafeBytes(of: owner.littleEndian) { Array($0) }) }
                    $0.u32(0)
                }
            }
            if buffer.count > 1 << 20 { try flush() }
        }
    }
}
