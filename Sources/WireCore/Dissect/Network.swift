import Foundation

struct IPv4Fields: Sendable {
    let proto = FieldDef("ip", "Internet Protocol Version 4", .proto)
    let version = FieldDef("ip.version", "Version", .uint)
    let headerLength = FieldDef("ip.hdr_len", "Header Length", .uint)
    let dscp = FieldDef("ip.dsfield.dscp", "DSCP", .uint)
    let ecn = FieldDef("ip.dsfield.ecn", "ECN", .uint)
    let length = FieldDef("ip.len", "Total Length", .uint)
    let id = FieldDef("ip.id", "Identification", .hex(4))
    let df = FieldDef("ip.flags.df", "Don't Fragment", .bool)
    let mf = FieldDef("ip.flags.mf", "More Fragments", .bool)
    let fragmentOffset = FieldDef("ip.frag_offset", "Fragment Offset", .uint)
    let ttl = FieldDef("ip.ttl", "Time to Live", .uint)
    let transport = FieldDef("ip.proto", "Protocol", .uint)
    let checksum = FieldDef("ip.checksum", "Header Checksum", .hex(4))
    let checksumBad = FieldDef("ip.checksum.bad", "Bad Checksum", .bool)
    let src = FieldDef("ip.src", "Source Address", .ip)
    let dst = FieldDef("ip.dst", "Destination Address", .ip)
    let options = FieldDef("ip.options", "Options", .bytes)
    let srcHost = FieldDef("ip.src_host", "Source Host", .string)
    let dstHost = FieldDef("ip.dst_host", "Destination Host", .string)
    let reassembled = FieldDef("ip.fragments", "Reassembled From", .string)
}

struct IPv6Fields: Sendable {
    let proto = FieldDef("ipv6", "Internet Protocol Version 6", .proto)
    let trafficClass = FieldDef("ipv6.tclass", "Traffic Class", .hex(2))
    let flow = FieldDef("ipv6.flow", "Flow Label", .hex(5))
    let length = FieldDef("ipv6.plen", "Payload Length", .uint)
    let next = FieldDef("ipv6.nxt", "Next Header", .uint)
    let hopLimit = FieldDef("ipv6.hlim", "Hop Limit", .uint)
    let src = FieldDef("ipv6.src", "Source Address", .ip)
    let dst = FieldDef("ipv6.dst", "Destination Address", .ip)
    let fragmentOffset = FieldDef("ipv6.fragment.offset", "Fragment Offset", .uint)
    let fragmentMore = FieldDef("ipv6.fragment.more", "More Fragments", .bool)
    let fragmentID = FieldDef("ipv6.fragment.id", "Fragment ID", .hex(8))
    let reassembled = FieldDef("ipv6.fragments", "Reassembled From", .string)
}

struct ICMPFields: Sendable {
    let proto = FieldDef("icmp", "Internet Control Message Protocol", .proto)
    let type = FieldDef("icmp.type", "Type", .uint)
    let code = FieldDef("icmp.code", "Code", .uint)
    let checksum = FieldDef("icmp.checksum", "Checksum", .hex(4))
    let ident = FieldDef("icmp.ident", "Identifier", .uint)
    let sequence = FieldDef("icmp.seq", "Sequence Number", .uint)
    let mtu = FieldDef("icmp.mtu", "MTU of Next Hop", .uint)
    let gateway = FieldDef("icmp.redir_gw", "Gateway Address", .ip)
    let responseTo = FieldDef("icmp.resp_to", "Response To", .uint)
    let responseTime = FieldDef("icmp.resptime", "Response Time", .duration)
    let igmp = FieldDef("igmp", "Internet Group Management Protocol", .proto)
    let igmpType = FieldDef("igmp.type", "Type", .hex(2))
    let igmpGroup = FieldDef("igmp.maddr", "Multicast Address", .ip)
}

struct ICMPv6Fields: Sendable {
    let proto = FieldDef("icmpv6", "Internet Control Message Protocol v6", .proto)
    let type = FieldDef("icmpv6.type", "Type", .uint)
    let code = FieldDef("icmpv6.code", "Code", .uint)
    let checksum = FieldDef("icmpv6.checksum", "Checksum", .hex(4))
    let ident = FieldDef("icmpv6.echo.identifier", "Identifier", .uint)
    let sequence = FieldDef("icmpv6.echo.sequence_number", "Sequence Number", .uint)
    let mtu = FieldDef("icmpv6.mtu", "MTU", .uint)
    let target = FieldDef("icmpv6.nd.target_address", "Target Address", .ip)
    let linkAddress = FieldDef("icmpv6.opt.linkaddr", "Link-Layer Address", .mac)
    let prefix = FieldDef("icmpv6.opt.prefix", "Prefix", .ip)
    let routerLifetime = FieldDef("icmpv6.nd.ra.router_lifetime", "Router Lifetime", .uint)
}

struct TunnelFields: Sendable {
    let gre = FieldDef("gre", "Generic Routing Encapsulation", .proto)
    let greProtocol = FieldDef("gre.proto", "Protocol Type", .hex(4))
    let greKey = FieldDef("gre.key", "Key", .hex(8))
    let esp = FieldDef("esp", "Encapsulating Security Payload", .proto)
    let espSPI = FieldDef("esp.spi", "SPI", .hex(8))
    let espSequence = FieldDef("esp.sequence", "Sequence", .uint)
    let ah = FieldDef("ah", "Authentication Header", .proto)
    let ahSPI = FieldDef("ah.spi", "SPI", .hex(8))
    let vxlan = FieldDef("vxlan", "Virtual eXtensible LAN", .proto)
    let vxlanVNI = FieldDef("vxlan.vni", "VXLAN Network Identifier", .uint)
    let ospf = FieldDef("ospf", "Open Shortest Path First", .proto)
    let ospfType = FieldDef("ospf.msg", "Message Type", .uint)
    let ospfRouter = FieldDef("ospf.srcrouter", "Source Router", .ip)
    let vrrp = FieldDef("vrrp", "Virtual Router Redundancy Protocol", .proto)
    let vrrpID = FieldDef("vrrp.virt_rtr_id", "Virtual Router ID", .uint)
    let vrrpPriority = FieldDef("vrrp.prio", "Priority", .uint)
}

/// What a transport dissector needs to know about the IP header above it.
struct IPInfo {
    var source: NetAddress
    var destination: NetAddress
}

enum IPDissector {
    static func protocolName(_ p: UInt8) -> String? {
        switch p {
        case 0: return "IPv6 Hop-by-Hop"
        case 1: return "ICMP"
        case 2: return "IGMP"
        case 4: return "IPv4"
        case 6: return "TCP"
        case 17: return "UDP"
        case 41: return "IPv6"
        case 43: return "IPv6 Routing"
        case 44: return "IPv6 Fragment"
        case 47: return "GRE"
        case 50: return "ESP"
        case 51: return "AH"
        case 58: return "ICMPv6"
        case 59: return "No Next Header"
        case 60: return "IPv6 Destination Options"
        case 89: return "OSPF"
        case 112: return "VRRP"
        case 132: return "SCTP"
        default: return nil
        }
    }

    static func v4(_ v: ByteView, _ c: DissectContext) throws {
        let first = try v.u8(0)
        guard first >> 4 == 4 else { throw DissectionError.malformed("version is \(first >> 4), not 4") }
        let headerLength = Int(first & 0x0F) * 4
        guard headerLength >= 20 else { throw DissectionError.malformed("header length \(headerLength)") }
        let total = Int(try v.u16(2)), fragment = try v.u16(6), proto = try v.u8(9)
        let ip = IPInfo(source: .v4(try v.u32(12)), destination: .v4(try v.u32(16)))
        c.addresses(ip.source, ip.destination)
        c.summarize(.ipv4, protocolName(proto) ?? "IP protocol \(proto)")
        let header = try v.sub(0, headerLength)

        try c.layer(F.ip.proto, header, "Internet Protocol Version 4, Src: \(ip.source), Dst: \(ip.destination)") {
            guard c.isRecording else { return }
            c.node(F.ip.version, v, 0, 1, .uint(4))
            c.node(F.ip.headerLength, v, 0, 1, .uint(UInt64(headerLength)), .note("\(headerLength / 4) words"))
            let tos = try v.u8(1)
            c.node(F.ip.dscp, v, 1, 1, .uint(UInt64(tos >> 2)), dscpName(tos >> 2).map { .note($0) } ?? .automatic)
            c.node(F.ip.ecn, v, 1, 1, .uint(UInt64(tos & 3)),
                   .note(["Not ECN-capable", "ECT(1)", "ECT(0)", "Congestion Experienced"][Int(tos & 3)]))
            try c.u16(F.ip.length, v, 2)
            try c.u16(F.ip.id, v, 4)
            c.flag(F.ip.df, v, 6, fragment & 0x4000 != 0)
            c.flag(F.ip.mf, v, 6, fragment & 0x2000 != 0)
            c.node(F.ip.fragmentOffset, v, 6, 2, .uint(UInt64(fragment & 0x1FFF) * 8))
            try c.u8(F.ip.ttl, v, 8)
            try c.u8(F.ip.transport, v, 9, protocolName)
            let stored = try v.u16(10)
            // Zero means the NIC fills it in after the capture point.
            let ok = stored == 0 || checksum(header) == 0
            c.node(F.ip.checksum, v, 10, 2, .uint(UInt64(stored)),
                   .note(stored == 0 ? "offloaded to hardware" : ok ? "correct" : "incorrect"), severity: ok ? nil : .error)
            if !ok { c.generated(F.ip.checksumBad, .bool(true), "Bad header checksum", severity: .error) }
            try c.ipv4(F.ip.src, v, 12)
            try c.ipv4(F.ip.dst, v, 16)
            if headerLength > 20 { try c.bytes(F.ip.options, v, 20, headerLength - 20) }
            hosts(ip, c)
        }

        // Total length 0 means segmentation offload handed us a jumbo segment; trust the capture length.
        let payloadLength = total == 0 ? v.count - headerLength : total - headerLength
        guard payloadLength >= 0 else { throw DissectionError.malformed("total length \(total)") }
        if v.count < headerLength + payloadLength, !c.isTruncated, !c.isQuoted {
            throw DissectionError.malformed("total length \(total) exceeds the frame")
        }
        let payload = v.clamped(headerLength, payloadLength)

        if fragment & 0x3FFF != 0, !c.isQuoted {
            let key = FragmentKey(source: ip.source, destination: ip.destination, id: UInt32(try v.u16(4)), proto: proto)
            return fragmented(payload, key, offset: Int(fragment & 0x1FFF) * 8, more: fragment & 0x2000 != 0,
                              proto: proto, ip: ip, field: F.ip.reassembled, c)
        }
        transport(proto, payload, ip, c)
    }

    static func v6(_ v: ByteView, _ c: DissectContext) throws {
        let first = try v.u32(0)
        guard first >> 28 == 6 else { throw DissectionError.malformed("version is \(first >> 28), not 6") }
        let length = Int(try v.u16(4))
        var next = try v.u8(6)
        let ip = IPInfo(source: .v6(try v.u64(8), try v.u64(16)), destination: .v6(try v.u64(24), try v.u64(32)))
        c.addresses(ip.source, ip.destination)
        c.summarize(.ipv6, protocolName(next) ?? "Next header \(next)")
        var payload = v.clamped(40, length == 0 ? v.count - 40 : length)

        try c.layer(F.ipv6.proto, v.clamped(0, 40), "Internet Protocol Version 6, Src: \(ip.source), Dst: \(ip.destination)") {
            c.node(F.ipv6.trafficClass, v, 0, 2, .uint(UInt64(first >> 20) & 0xFF))
            c.node(F.ipv6.flow, v, 1, 3, .uint(UInt64(first & 0xFFFFF)))
            try c.u16(F.ipv6.length, v, 4)
            try c.u8(F.ipv6.next, v, 6, protocolName)
            try c.u8(F.ipv6.hopLimit, v, 7)
            try c.ipv6(F.ipv6.src, v, 8)
            try c.ipv6(F.ipv6.dst, v, 24)
            hosts(ip, c)

            var extensions = 0
            while [0, 43, 60, 44].contains(next) {
                extensions += 1
                guard extensions <= 16 else { throw DissectionError.malformed("too many extension headers") }
                let following = try payload.u8(0)
                if next == 44 {
                    let field = try payload.u16(2), id = try payload.u32(4)
                    c.group(payload, 0, 8, "Fragment Header, Offset: \(field & 0xFFF8), More: \(field & 1)") {
                        c.node(F.ipv6.fragmentOffset, payload, 2, 2, .uint(UInt64(field & 0xFFF8)))
                        c.flag(F.ipv6.fragmentMore, payload, 3, field & 1 != 0)
                        c.node(F.ipv6.fragmentID, payload, 4, 4, .uint(UInt64(id)))
                    }
                    payload = try payload.from(8)
                    next = following
                    if field & 0xFFF9 != 0, !c.isQuoted {
                        let key = FragmentKey(source: ip.source, destination: ip.destination, id: id, proto: next)
                        fragmented(payload, key, offset: Int(field & 0xFFF8), more: field & 1 != 0,
                                   proto: next, ip: ip, field: F.ipv6.reassembled, c)
                        next = 59
                        return
                    }
                } else {
                    let size = (Int(try payload.u8(1)) + 1) * 8
                    c.group(payload, 0, size, "\(protocolName(next) ?? "Extension") Header (\(size) bytes)") {}
                    payload = try payload.from(size)
                    next = following
                }
            }
        }
        if next != 59 { transport(next, payload, ip, c) }
    }

    /// Names seen elsewhere in the capture for these addresses.
    private static func hosts(_ ip: IPInfo, _ c: DissectContext) {
        guard c.isRecording, !c.environment.names.isEmpty else { return }
        if let name = c.environment.names[ip.source] { c.generated(F.ip.srcHost, .string(name), "Source host: \(name)") }
        if let name = c.environment.names[ip.destination] { c.generated(F.ip.dstHost, .string(name), "Destination host: \(name)") }
    }

    private static func fragmented(_ payload: ByteView, _ key: FragmentKey, offset: Int, more: Bool, proto: UInt8,
                                   ip: IPInfo, field: FieldDef, _ c: DissectContext) {
        c.summarize(c.record.proto, "Fragment of \(protocolName(proto) ?? "protocol \(proto)"), offset \(offset)"
            + (more ? "" : ", last") + ", ID \(Hex.value(UInt64(key.id), width: 4))")
        c.tracker?.fragment(key, offset: offset, more: more, payload: payload, c)
        guard let whole = c.record.detail?.defragmented else { return DataDissector.dissect(payload, c) }
        c.generated(field, .string(whole.frames.map(String.init).joined(separator: ", ")),
                    "\(whole.frames.count) fragments (\(whole.bytes.count) bytes): "
                        + whole.frames.map { "#\($0)" }.joined(separator: ", "))
        c.withSource("Reassembled IP", whole.bytes) { transport(proto, $0, ip, c) }
    }

    static func transport(_ proto: UInt8, _ v: ByteView, _ ip: IPInfo, _ c: DissectContext) {
        let name = protocolName(proto) ?? "IP protocol \(proto)"
        c.contain(name, v) {
            switch proto {
            case 1: try ICMPDissector.v4(v, ip, c)
            case 2: try ICMPDissector.igmp(v, c)
            case 4: try v4(v, c)
            case 6: try TCPDissector.dissect(v, ip, c)
            case 17: try UDPDissector.dissect(v, ip, c)
            case 41: try v6(v, c)
            case 47: try TunnelDissector.gre(v, c)
            case 50: try TunnelDissector.esp(v, c)
            case 51: try TunnelDissector.ah(v, ip, c)
            case 58: try ICMPDissector.v6(v, ip, c)
            case 89: try TunnelDissector.ospf(v, c)
            case 112: try TunnelDissector.vrrp(v, c)
            case 132: try SCTPDissector.dissect(v, ip, c)
            default: DataDissector.dissect(v, c)
            }
        }
    }

    private static func dscpName(_ d: UInt8) -> String? {
        switch d {
        case 0: return "Best Effort"
        case 46: return "Expedited Forwarding"
        case 8, 16, 24, 32, 40, 48, 56: return "CS\(d / 8)"
        case 10...38 where d % 2 == 0: return "AF\(d >> 3)\((d & 7) >> 1)"
        default: return nil
        }
    }

    /// One's-complement sum over the view; zero when a stored checksum is valid.
    static func checksum(_ v: ByteView, seed: UInt32 = 0) -> UInt16 {
        var sum = UInt64(seed)
        let bytes = v.buffer
        var i = 0
        while i + 1 < bytes.count {
            sum += UInt64(bytes[i]) << 8 | UInt64(bytes[i + 1])
            i += 2
        }
        if i < bytes.count { sum += UInt64(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(sum)
    }

    /// Partial sum of the TCP/UDP pseudo-header.
    static func pseudoHeaderSum(_ ip: IPInfo, proto: UInt8, length: Int) -> UInt32 {
        func words(_ x: UInt64) -> UInt32 {
            UInt32(x >> 48) + UInt32(x >> 32 & 0xFFFF) + UInt32(x >> 16 & 0xFFFF) + UInt32(x & 0xFFFF)
        }
        var sum = UInt32(proto) + UInt32(truncatingIfNeeded: length >> 16) + UInt32(length & 0xFFFF)
        for address in [ip.source, ip.destination] {
            switch address {
            case .v4(let a): sum += (a >> 16) + (a & 0xFFFF)
            case .v6(let hi, let lo): sum += words(hi) + words(lo)
            default: break
            }
        }
        return sum
    }
}

struct FragmentKey: Hashable {
    let source: NetAddress
    let destination: NetAddress
    let id: UInt32
    let proto: UInt8
}

enum ICMPDissector {
    static func v4(_ v: ByteView, _ ip: IPInfo, _ c: DissectContext) throws {
        let type = try v.u8(0), code = try v.u8(1)
        let name = describe(type, code)
        try c.layer(F.icmp.proto, v, "Internet Control Message Protocol, \(name)") {
            try c.u8(F.icmp.type, v, 0) { _ in name }
            try c.u8(F.icmp.code, v, 1)
            try c.u16(F.icmp.checksum, v, 2)
            switch type {
            case 0, 8:
                let id = try c.u16(F.icmp.ident, v, 4), seq = try c.u16(F.icmp.sequence, v, 6)
                c.summarize(.icmp, "\(name)  id=\(Hex.value(UInt64(id), width: 4)), seq=\(seq)")
                c.tracker?.echo(ip, id: id, sequence: seq, isReply: type == 0, c)
                echoTiming(c)
                DataDissector.dissect(v.clamped(8, v.count), c)
            case 3, 4, 5, 11, 12:
                if type == 3, code == 4 { try c.u16(F.icmp.mtu, v, 6) }
                if type == 5 { try c.ipv4(F.icmp.gateway, v, 4) }
                c.summarize(.icmp, name + ((try? quotedSummary(try v.from(8))).map { " for \($0)" } ?? ""))
                c.tracker?.icmpError(type: type, code: code, text: name, c)
                c.raise(type == 11 ? .note : .warning)
                let original = try v.from(8)
                c.quoted { c.contain("quoted packet", original) { try IPDissector.v4(original, c) } }
            default:
                c.summarize(.icmp, name)
                DataDissector.dissect(v.clamped(4, v.count), c)
            }
        }
    }

    static func v6(_ v: ByteView, _ ip: IPInfo, _ c: DissectContext) throws {
        let type = try v.u8(0), code = try v.u8(1)
        let name = describe6(type, code)
        try c.layer(F.icmpv6.proto, v, "Internet Control Message Protocol v6, \(name)") {
            try c.u8(F.icmpv6.type, v, 0) { _ in name }
            try c.u8(F.icmpv6.code, v, 1)
            try c.u16(F.icmpv6.checksum, v, 2)
            switch type {
            case 1, 2, 3, 4:
                if type == 2 { try c.u32(F.icmpv6.mtu, v, 4) }
                c.summarize(.icmpv6, name)
                c.tracker?.icmpError(type: type, code: code, text: name, c)
                c.raise(type == 3 ? .note : .warning)
                let original = try v.from(8)
                c.quoted { c.contain("quoted packet", original) { try IPDissector.v6(original, c) } }
            case 128, 129:
                let id = try c.u16(F.icmpv6.ident, v, 4), seq = try c.u16(F.icmpv6.sequence, v, 6)
                c.summarize(.icmpv6, "\(name)  id=\(Hex.value(UInt64(id), width: 4)), seq=\(seq)")
                c.tracker?.echo(ip, id: id, sequence: seq, isReply: type == 129, c)
                echoTiming(c)
                DataDissector.dissect(v.clamped(8, v.count), c)
            case 133:
                c.summarize(.icmpv6, name)
                try options(v, 8, c)
            case 134:
                c.summarize(.icmpv6, name)
                try c.u16(F.icmpv6.routerLifetime, v, 6)
                try options(v, 16, c)
            case 135, 136:
                let target = try c.ipv6(F.icmpv6.target, v, 8)
                c.summarize(.icmpv6, type == 135 ? "Neighbor Solicitation for \(target)" : "Neighbor Advertisement \(target)")
                try options(v, 24, c)
            default:
                c.summarize(.icmpv6, name)
                DataDissector.dissect(v.clamped(4, v.count), c)
            }
        }
    }

    private static func echoTiming(_ c: DissectContext) {
        guard c.isRecording, !c.isQuoted, let detail = c.record.detail, let request = detail.requestFrame else { return }
        c.generated(F.icmp.responseTo, .uint(UInt64(request)), "Reply to frame \(request)")
        if let t = detail.responseTime {
            c.generated(F.icmp.responseTime, .duration(t), "Response time: \(Format.duration(t))")
        }
    }

    private static func options(_ v: ByteView, _ start: Int, _ c: DissectContext) throws {
        var offset = start
        while offset + 2 <= v.count {
            let type = try v.u8(offset), size = Int(try v.u8(offset + 1)) * 8
            guard size > 0 else { throw DissectionError.malformed("zero-length option") }
            if (type == 1 || type == 2), size == 8 {
                let mac = try c.mac(F.icmpv6.linkAddress, v, offset + 2)
                c.appendInfo(type == 1 ? " from \(mac)" : " is at \(mac)")
            } else if type == 3 {
                try c.ipv6(F.icmpv6.prefix, v, offset + 16)
            }
            offset += size
        }
    }

    static func igmp(_ v: ByteView, _ c: DissectContext) throws {
        let type = try v.u8(0)
        let names: [UInt8: String] = [0x11: "Membership Query", 0x12: "Membership Report v1", 0x16: "Membership Report v2",
                                      0x17: "Leave Group", 0x22: "Membership Report v3"]
        try c.layer(F.icmp.igmp, v) {
            try c.u8(F.icmp.igmpType, v, 0) { names[$0] }
            if type == 0x22 {
                let count = Int(try v.u16(6))
                var offset = 8, groups = [String]()
                for _ in 0..<count {
                    let sources = Int(try v.u16(offset + 2)), aux = Int(try v.u8(offset + 1))
                    groups.append(try c.ipv4(F.icmp.igmpGroup, v, offset + 4).description)
                    offset += 8 + sources * 4 + aux * 4
                }
                c.summarize(.igmp, "Membership Report v3: \(groups.prefix(4).joined(separator: ", "))")
            } else {
                let group = try c.ipv4(F.icmp.igmpGroup, v, 4)
                c.summarize(.igmp, "\(names[type] ?? "Type \(type)") \(group)")
            }
        }
    }

    /// "UDP 10.0.0.1:123 → 8.8.8.8:53" for the packet an ICMP error complains about.
    private static func quotedSummary(_ v: ByteView) throws -> String {
        let header = Int(try v.u8(0) & 15) * 4, proto = try v.u8(9)
        var from = Endpoint(.v4(try v.u32(12)), 0), to = Endpoint(.v4(try v.u32(16)), 0)
        if proto == 6 || proto == 17 { from.port = try v.u16(header); to.port = try v.u16(header + 2) }
        return "\(IPDissector.protocolName(proto) ?? "protocol \(proto)") \(from) → \(to)"
    }

    private static func describe(_ type: UInt8, _ code: UInt8) -> String {
        switch type {
        case 0: return "Echo (ping) reply"
        case 3:
            let reasons = ["Network unreachable", "Host unreachable", "Protocol unreachable", "Port unreachable",
                           "Fragmentation needed", "Source route failed"]
            if [9, 10, 13].contains(code) { return "Destination unreachable (Administratively prohibited)" }
            return "Destination unreachable (\(reasons[safe: Int(code)] ?? "code \(code)"))"
        case 4: return "Source quench"
        case 5: return "Redirect"
        case 8: return "Echo (ping) request"
        case 9: return "Router advertisement"
        case 10: return "Router solicitation"
        case 11: return code == 0 ? "Time-to-live exceeded" : "Fragment reassembly time exceeded"
        case 12: return "Parameter problem"
        case 13: return "Timestamp request"
        case 14: return "Timestamp reply"
        default: return "Type \(type)"
        }
    }

    private static func describe6(_ type: UInt8, _ code: UInt8) -> String {
        switch type {
        case 1:
            let reasons = ["No route", "Administratively prohibited", "Beyond scope", "Address unreachable", "Port unreachable"]
            return "Destination unreachable (\(reasons[safe: Int(code)] ?? "code \(code)"))"
        case 2: return "Packet too big"
        case 3: return "Hop limit exceeded"
        case 4: return "Parameter problem"
        case 128: return "Echo (ping) request"
        case 129: return "Echo (ping) reply"
        case 130: return "Multicast Listener Query"
        case 131: return "Multicast Listener Report"
        case 132: return "Multicast Listener Done"
        case 133: return "Router Solicitation"
        case 134: return "Router Advertisement"
        case 135: return "Neighbor Solicitation"
        case 136: return "Neighbor Advertisement"
        case 137: return "Redirect"
        case 143: return "Multicast Listener Report v2"
        default: return "Type \(type)"
        }
    }
}

enum TunnelDissector {
    static func gre(_ v: ByteView, _ c: DissectContext) throws {
        let flags = try v.u16(0), type = try v.u16(2)
        var length = 4
        if flags & 0x8000 != 0 { length += 4 }
        let keyOffset = length
        if flags & 0x2000 != 0 { length += 4 }
        if flags & 0x1000 != 0 { length += 4 }
        if flags & 7 == 1, flags & 0x80 != 0 { length += 4 } // PPTP acknowledgment
        c.summarize(.gre, "Encapsulated \(LinkDissector.etherTypeName(type) ?? Hex.value(UInt64(type), width: 4))")
        try c.layer(F.tunnel.gre, v.clamped(0, length)) {
            try c.u16(F.tunnel.greProtocol, v, 2, LinkDissector.etherTypeName)
            if flags & 0x2000 != 0 { try c.u32(F.tunnel.greKey, v, keyOffset) }
        }
        let payload = try v.from(length)
        switch type {
        case 0x6558: try LinkDissector.ethernet(payload, c)
        case 0x880B: DataDissector.dissect(payload, c)
        default: LinkDissector.etherType(type, payload, c)
        }
    }

    static func esp(_ v: ByteView, _ c: DissectContext) throws {
        let spi = try v.u32(0), sequence = try v.u32(4)
        c.summarize(.esp, "ESP (SPI \(Hex.value(UInt64(spi), width: 8)), seq \(sequence))")
        try c.layer(F.tunnel.esp, v) {
            try c.u32(F.tunnel.espSPI, v, 0)
            try c.u32(F.tunnel.espSequence, v, 4)
            try c.bytes(F.meta.dataBytes, v, 8, v.count - 8)
        }
    }

    static func ah(_ v: ByteView, _ ip: IPInfo, _ c: DissectContext) throws {
        let next = try v.u8(0), length = (Int(try v.u8(1)) + 2) * 4
        c.summarize(.ah, "Authentication Header")
        try c.layer(F.tunnel.ah, v.clamped(0, length)) { try c.u32(F.tunnel.ahSPI, v, 4) }
        IPDissector.transport(next, try v.from(length), ip, c)
    }

    static func ospf(_ v: ByteView, _ c: DissectContext) throws {
        let type = try v.u8(1)
        func name(_ t: UInt8) -> String? { ["", "Hello", "Database Description", "LS Request", "LS Update", "LS Acknowledge"][safe: Int(t)] }
        try c.layer(F.tunnel.ospf, v) {
            try c.u8(F.tunnel.ospfType, v, 1, name)
            let router = try c.ipv4(F.tunnel.ospfRouter, v, 4)
            c.summarize(.ospf, "\(name(type) ?? "Type \(type)") from router \(router)")
        }
    }

    static func vrrp(_ v: ByteView, _ c: DissectContext) throws {
        try c.layer(F.tunnel.vrrp, v) {
            let id = try c.u8(F.tunnel.vrrpID, v, 1), priority = try c.u8(F.tunnel.vrrpPriority, v, 2)
            c.summarize(.vrrp, "Announcement, router \(id), priority \(priority)")
        }
    }

    static func vxlan(_ v: ByteView, _ c: DissectContext) throws {
        let vni = try v.u24(4)
        c.summarize(.vxlan, "VNI \(vni)")
        try c.layer(F.tunnel.vxlan, v.clamped(0, 8), "Virtual eXtensible LAN, VNI: \(vni)") { try c.u24(F.tunnel.vxlanVNI, v, 4) }
        try LinkDissector.ethernet(try v.from(8), c)
    }
}
