import Foundation

struct TCPFields: Sendable {
    let proto = FieldDef("tcp", "Transmission Control Protocol", .proto)
    let srcPort = FieldDef("tcp.srcport", "Source Port", .uint)
    let dstPort = FieldDef("tcp.dstport", "Destination Port", .uint)
    let stream = FieldDef("tcp.stream", "Stream Index", .uint)
    let length = FieldDef("tcp.len", "Segment Length", .uint)
    let seq = FieldDef("tcp.seq", "Sequence Number (relative)", .uint)
    let seqRaw = FieldDef("tcp.seq_raw", "Sequence Number (raw)", .uint)
    let ack = FieldDef("tcp.ack", "Acknowledgment Number (relative)", .uint)
    let ackRaw = FieldDef("tcp.ack_raw", "Acknowledgment Number (raw)", .uint)
    let headerLength = FieldDef("tcp.hdr_len", "Header Length", .uint)
    let flags = FieldDef("tcp.flags", "Flags", .hex(3))
    let fin = FieldDef("tcp.flags.fin", "FIN", .bool)
    let syn = FieldDef("tcp.flags.syn", "SYN", .bool)
    let reset = FieldDef("tcp.flags.reset", "Reset", .bool)
    let push = FieldDef("tcp.flags.push", "Push", .bool)
    let ackFlag = FieldDef("tcp.flags.ack", "Acknowledgment", .bool)
    let urgent = FieldDef("tcp.flags.urg", "Urgent", .bool)
    let ece = FieldDef("tcp.flags.ece", "ECN-Echo", .bool)
    let cwr = FieldDef("tcp.flags.cwr", "Congestion Window Reduced", .bool)
    let window = FieldDef("tcp.window_size_value", "Window", .uint)
    let windowScaled = FieldDef("tcp.window_size", "Calculated Window Size", .uint)
    let checksum = FieldDef("tcp.checksum", "Checksum", .hex(4))
    let mss = FieldDef("tcp.options.mss_val", "Maximum Segment Size", .uint)
    let windowScale = FieldDef("tcp.options.wscale.shift", "Window Scale Shift", .uint)
    let sackPermitted = FieldDef("tcp.options.sack_perm", "SACK Permitted", .bool)
    let sackLeft = FieldDef("tcp.options.sack_le", "SACK Left Edge", .uint)
    let sackRight = FieldDef("tcp.options.sack_re", "SACK Right Edge", .uint)
    let tsValue = FieldDef("tcp.options.timestamp.tsval", "Timestamp Value", .uint)
    let tsEcho = FieldDef("tcp.options.timestamp.tsecr", "Timestamp Echo Reply", .uint)
    let payload = FieldDef("tcp.payload", "Payload", .bytes)
    let segment = FieldDef("tcp.segment_data", "Segment Data", .bytes)
    let anyAnalysis = FieldDef("tcp.analysis.flags", "TCP Analysis Flags", .proto)
    let retransmission = FieldDef("tcp.analysis.retransmission", "Retransmission", .proto)
    let fastRetransmission = FieldDef("tcp.analysis.fast_retransmission", "Fast Retransmission", .proto)
    let spuriousRetransmission = FieldDef("tcp.analysis.spurious_retransmission", "Spurious Retransmission", .proto)
    let outOfOrder = FieldDef("tcp.analysis.out_of_order", "Out-Of-Order", .proto)
    let lostSegment = FieldDef("tcp.analysis.lost_segment", "Previous Segment Not Captured", .proto)
    let ackLostSegment = FieldDef("tcp.analysis.ack_lost_segment", "ACKed Unseen Segment", .proto)
    let duplicateAck = FieldDef("tcp.analysis.duplicate_ack", "Duplicate ACK", .proto)
    let duplicateAckNumber = FieldDef("tcp.analysis.duplicate_ack_num", "Duplicate ACK Number", .uint)
    let zeroWindow = FieldDef("tcp.analysis.zero_window", "Zero Window", .proto)
    let windowUpdate = FieldDef("tcp.analysis.window_update", "Window Update", .proto)
    let windowFull = FieldDef("tcp.analysis.window_full", "Window Full", .proto)
    let keepAlive = FieldDef("tcp.analysis.keep_alive", "Keep-Alive", .proto)
    let keepAliveAck = FieldDef("tcp.analysis.keep_alive_ack", "Keep-Alive ACK", .proto)
    let acksFrame = FieldDef("tcp.analysis.acks_frame", "ACK To Frame", .uint)
    let ackRTT = FieldDef("tcp.analysis.ack_rtt", "ACK Round-Trip Time", .duration)
    let segments = FieldDef("tcp.segments", "Reassembled TCP Segments", .string)
}

struct UDPFields: Sendable {
    let proto = FieldDef("udp", "User Datagram Protocol", .proto)
    let srcPort = FieldDef("udp.srcport", "Source Port", .uint)
    let dstPort = FieldDef("udp.dstport", "Destination Port", .uint)
    let stream = FieldDef("udp.stream", "Stream Index", .uint)
    let length = FieldDef("udp.length", "Length", .uint)
    let checksum = FieldDef("udp.checksum", "Checksum", .hex(4))
    let payload = FieldDef("udp.payload", "Payload", .bytes)
}

struct SCTPFields: Sendable {
    let proto = FieldDef("sctp", "Stream Control Transmission Protocol", .proto)
    let srcPort = FieldDef("sctp.srcport", "Source Port", .uint)
    let dstPort = FieldDef("sctp.dstport", "Destination Port", .uint)
    let tag = FieldDef("sctp.verification_tag", "Verification Tag", .hex(8))
    let chunkType = FieldDef("sctp.chunk_type", "Chunk Type", .uint)
    let tsn = FieldDef("sctp.data_tsn", "Transmission Sequence Number", .uint)
}

/// Header values the tracker needs to follow a connection.
struct TCPSegment {
    var sequence: UInt32
    var acknowledgment: UInt32
    var flags: TCPFlags
    var window: UInt16
    var mss: UInt16?
    var windowShift: UInt8?
    /// Payload length on the wire, even if the capture is shorter.
    var length: Int
}

enum TCPDissector {
    static func dissect(_ v: ByteView, _ ip: IPInfo, _ c: DissectContext) throws {
        let source = try v.u16(0), destination = try v.u16(2)
        let offsetAndFlags = try v.u16(12)
        let headerLength = Int(offsetAndFlags >> 12) * 4
        if c.mode == .summary, !c.isQuoted {
            c.record.sourcePort = source
            c.record.destinationPort = destination
        }
        guard headerLength >= 20 else { throw DissectionError.malformed("header length \(headerLength)") }
        let missing = c.isTruncated ? Int(c.record.originalLength - c.record.capturedLength) : 0
        var segment = TCPSegment(sequence: try v.u32(4), acknowledgment: try v.u32(8),
                                 flags: TCPFlags(rawValue: offsetAndFlags & 0x1FF), window: try v.u16(14),
                                 length: max(0, v.count - headerLength + missing))
        let header = v.clamped(0, headerLength)
        var optionsText = ""
        let hasAck = segment.flags.contains(.ack)

        if c.mode == .summary {
            // The tracker must know the options before it can analyze the segment.
            try options(header, &segment, &optionsText, nil)
            let payload = v.clamped(headerLength, v.count)
            c.tracker?.tcp(segment, ip, source, destination, payload, c)
            let r = c.record
            c.summarize(.tcp, {
                var s = analysisPrefix(r)
                s += "\(source) → \(destination) [\(segment.flags.text)] Seq=\(r.relativeSequence)"
                if hasAck { s += " Ack=\(r.relativeAcknowledgment)" }
                s += " Win=\(scaledWindow(segment, r)) Len=\(segment.length)"
                return s + optionsText
            }())
        }

        let r = c.record
        try c.layer(F.tcp.proto, header, "Transmission Control Protocol, Src Port: \(source), Dst Port: \(destination), Len: \(segment.length)") {
            guard c.isRecording else { return }
            try c.u16(F.tcp.srcPort, v, 0)
            try c.u16(F.tcp.dstPort, v, 2)
            if !c.isQuoted, r.stream >= 0 { c.generated(F.tcp.stream, .uint(UInt64(r.stream)), "Stream index: \(r.stream)") }
            c.generated(F.tcp.length, .uint(UInt64(segment.length)), "Segment length: \(segment.length)")
            if !c.isQuoted { c.node(F.tcp.seq, v, 4, 4, .uint(UInt64(r.relativeSequence))) }
            try c.u32(F.tcp.seqRaw, v, 4)
            if hasAck, !c.isQuoted { c.node(F.tcp.ack, v, 8, 4, .uint(UInt64(r.relativeAcknowledgment))) }
            try c.u32(F.tcp.ackRaw, v, 8)
            c.node(F.tcp.headerLength, v, 12, 1, .uint(UInt64(headerLength)))
            c.node(F.tcp.flags, v, 12, 2, .uint(UInt64(segment.flags.rawValue)), .note(segment.flags.text))
            for (def, flag) in [(F.tcp.cwr, TCPFlags.cwr), (F.tcp.ece, .ece), (F.tcp.urgent, .urg), (F.tcp.ackFlag, .ack),
                                (F.tcp.push, .psh), (F.tcp.reset, .rst), (F.tcp.syn, .syn), (F.tcp.fin, .fin)] {
                c.flag(def, v, 13, segment.flags.contains(flag))
            }
            try c.u16(F.tcp.window, v, 14)
            c.generated(F.tcp.windowScaled, .uint(UInt64(scaledWindow(segment, r))), "Calculated window size: \(scaledWindow(segment, r))")
            try c.u16(F.tcp.checksum, v, 16) { _ in checksumNote(v, ip, proto: 6, c) }
            if headerLength > 20 {
                c.group(v, 20, headerLength - 20, "Options (\(headerLength - 20) bytes)") {
                    var ignored = "", copy = segment
                    try? options(header, &copy, &ignored, c)
                }
            }
            if !c.isQuoted { analysis(r, c) }
        }

        let payload = v.clamped(headerLength, v.count)
        guard !payload.isEmpty, !c.isQuoted else {
            if !c.isQuoted, let pdus = r.detail?.pdus, !pdus.isEmpty { PDUDissector.dissect(pdus, payload, c) }
            return
        }
        c.node(F.tcp.payload, payload, 0, payload.count, .none, .text("TCP payload (\(payload.count) bytes)"))
        if r.tcpAnalysis.isDisjoint(with: [.keepAlive]) {
            if let pdus = r.detail?.pdus, !pdus.isEmpty {
                PDUDissector.dissect(pdus, payload, c)
            } else if r.isStreamFragment {
                c.node(F.tcp.segment, payload, 0, payload.count, .none, .text("Part of a message completed in a later frame (\(payload.count) bytes)"))
            } else {
                PayloadDissector.tcp(payload, source, destination, c)
            }
        }
    }

    private static func scaledWindow(_ s: TCPSegment, _ r: PacketRecord) -> Int {
        // The window in a SYN itself is never scaled (RFC 7323 §2.2).
        s.flags.contains(.syn) || r.windowShift < 0 ? Int(s.window) : Int(s.window) << Int(r.windowShift)
    }

    static func checksumNote(_ v: ByteView, _ ip: IPInfo, proto: UInt8, _ c: DissectContext) -> String? {
        guard c.mode == .full, !c.isTruncated, !c.isQuoted else { return nil }
        let ok = IPDissector.checksum(v, seed: IPDissector.pseudoHeaderSum(ip, proto: proto, length: v.count)) == 0
        return ok ? "correct" : "unverified, probably computed by the network card"
    }

    private static func options(_ header: ByteView, _ segment: inout TCPSegment, _ text: inout String, _ c: DissectContext?) throws {
        var offset = 20
        while offset < header.count {
            let kind = try header.u8(offset)
            if kind == 0 { return }
            if kind == 1 { offset += 1; continue }
            let length = Int(try header.u8(offset + 1))
            guard length >= 2 else { throw DissectionError.malformed("option length \(length)") }
            switch (kind, length) {
            case (2, 4):
                segment.mss = try header.u16(offset + 2)
                text += " MSS=\(segment.mss!)"
                try c?.u16(F.tcp.mss, header, offset + 2)
            case (3, 3):
                // RFC 7323 caps the shift at 14.
                segment.windowShift = min(14, try header.u8(offset + 2))
                text += " WS=\(1 << Int(segment.windowShift!))"
                try c?.u8(F.tcp.windowScale, header, offset + 2) { "multiply by \(1 << Int(min(14, $0)))" }
            case (4, 2):
                text += " SACK_PERM"
                c?.flag(F.tcp.sackPermitted, header, offset, true)
            case (5, _):
                var i = offset + 2
                while i + 8 <= offset + length {
                    text += " SACK"
                    try c?.u32(F.tcp.sackLeft, header, i)
                    try c?.u32(F.tcp.sackRight, header, i + 4)
                    i += 8
                }
            case (8, 10):
                try c?.u32(F.tcp.tsValue, header, offset + 2)
                try c?.u32(F.tcp.tsEcho, header, offset + 6)
            default: break
            }
            offset += length
        }
    }

    static let analysisNames: [(TCPAnalysis, FieldDef, String)] = [
        (.fastRetransmission, F.tcp.fastRetransmission, "Fast Retransmission"),
        (.spuriousRetransmission, F.tcp.spuriousRetransmission, "Spurious Retransmission"),
        (.retransmission, F.tcp.retransmission, "Retransmission"),
        (.outOfOrder, F.tcp.outOfOrder, "Out-Of-Order"),
        (.lostSegment, F.tcp.lostSegment, "Previous segment not captured"),
        (.ackedLostSegment, F.tcp.ackLostSegment, "ACKed unseen segment"),
        (.duplicateAck, F.tcp.duplicateAck, "Dup ACK"),
        (.zeroWindow, F.tcp.zeroWindow, "ZeroWindow"),
        (.windowFull, F.tcp.windowFull, "Window Full"),
        (.windowUpdate, F.tcp.windowUpdate, "Window Update"),
        (.keepAlive, F.tcp.keepAlive, "Keep-Alive"),
        (.keepAliveAck, F.tcp.keepAliveAck, "Keep-Alive ACK"),
    ]

    private static func analysisPrefix(_ r: PacketRecord) -> String {
        guard !r.tcpAnalysis.isEmpty else { return "" }
        var out = ""
        for (flag, _, name) in analysisNames where r.tcpAnalysis.contains(flag) {
            out += flag == .duplicateAck ? "[TCP Dup ACK #\(r.detail?.duplicateAckNumber ?? 1)] " : "[TCP \(name)] "
        }
        return out
    }

    private static func analysis(_ r: PacketRecord, _ c: DissectContext) {
        for (flag, def, name) in analysisNames where r.tcpAnalysis.contains(flag) {
            let isProblem = TCPAnalysis.problems.contains(flag)
            c.generated(def, .none, name, severity: isProblem ? .warning : .note)
            if isProblem { c.generated(F.tcp.anyAnalysis, .none, "TCP analysis flag: \(name)") }
        }
        guard let detail = r.detail else { return }
        if detail.duplicateAckNumber > 0 {
            c.generated(F.tcp.duplicateAckNumber, .uint(UInt64(detail.duplicateAckNumber)), "Duplicate ACK #\(detail.duplicateAckNumber)")
        }
        if let frame = detail.ackedFrame {
            c.generated(F.tcp.acksFrame, .uint(UInt64(frame)), "This is an ACK to the segment in frame \(frame)")
        }
        if let rtt = detail.ackRTT {
            c.generated(F.tcp.ackRTT, .duration(rtt), "Round-trip time to ACK that segment: \(Format.duration(rtt))")
        }
    }
}

enum UDPDissector {
    static func dissect(_ v: ByteView, _ ip: IPInfo, _ c: DissectContext) throws {
        let source = try v.u16(0), destination = try v.u16(2), length = Int(try v.u16(4))
        if c.mode == .summary, !c.isQuoted {
            c.record.sourcePort = source
            c.record.destinationPort = destination
        }
        let payload = v.clamped(8, length >= 8 ? length - 8 : v.count - 8)
        c.summarize(.udp, "\(source) → \(destination) Len=\(max(0, length - 8))")
        if c.mode == .summary { c.tracker?.udp(ip, source, destination, payload, c) }
        try c.layer(F.udp.proto, v.clamped(0, 8), "User Datagram Protocol, Src Port: \(source), Dst Port: \(destination)") {
            guard c.isRecording else { return }
            try c.u16(F.udp.srcPort, v, 0)
            try c.u16(F.udp.dstPort, v, 2)
            try c.u16(F.udp.length, v, 4)
            let stored = try v.u16(6)
            try c.u16(F.udp.checksum, v, 6) { _ in
                stored == 0 ? "not used" : TCPDissector.checksumNote(v.clamped(0, length), ip, proto: 17, c)
            }
            if !c.isQuoted, c.record.stream >= 0 {
                c.generated(F.udp.stream, .uint(UInt64(c.record.stream)), "Stream index: \(c.record.stream)")
            }
        }
        guard length >= 8 || length == 0 else { throw DissectionError.malformed("length \(length)") }
        guard !payload.isEmpty, !c.isQuoted else { return }
        c.node(F.udp.payload, payload, 0, payload.count, .none, .text("UDP payload (\(payload.count) bytes)"))
        PayloadDissector.udp(payload, ip, source, destination, c)
    }
}

enum SCTPDissector {
    static func dissect(_ v: ByteView, _ ip: IPInfo, _ c: DissectContext) throws {
        let source = try v.u16(0), destination = try v.u16(2)
        if c.mode == .summary, !c.isQuoted {
            c.record.sourcePort = source
            c.record.destinationPort = destination
        }
        c.tracker?.sctp(ip, source, destination, v, c)
        func name(_ t: UInt8) -> String {
            let names = ["DATA", "INIT", "INIT ACK", "SACK", "HEARTBEAT", "HEARTBEAT ACK", "ABORT", "SHUTDOWN",
                         "SHUTDOWN ACK", "ERROR", "COOKIE ECHO", "COOKIE ACK"]
            return names[safe: Int(t)] ?? "chunk \(t)"
        }
        var chunks = [String]()
        try c.layer(F.sctp.proto, v, "Stream Control Transmission Protocol, Src Port: \(source), Dst Port: \(destination)") {
            try c.u16(F.sctp.srcPort, v, 0)
            try c.u16(F.sctp.dstPort, v, 2)
            try c.u32(F.sctp.tag, v, 4)
            var offset = 12
            while offset + 4 <= v.count {
                let type = try v.u8(offset), length = Int(try v.u16(offset + 2))
                guard length >= 4 else { throw DissectionError.malformed("chunk length \(length)") }
                chunks.append(name(type))
                try c.group(v, offset, length, "\(name(type)) chunk (\(length) bytes)") {
                    try c.u8(F.sctp.chunkType, v, offset) { name($0) }
                    if type == 0 {
                        try c.u32(F.sctp.tsn, v, offset + 4)
                        DataDissector.dissect(v.clamped(offset + 16, length - 16), c)
                    }
                }
                offset += (length + 3) & ~3
            }
            c.summarize(.sctp, "\(source) → \(destination) \(chunks.joined(separator: ", "))")
        }
    }
}
