import Foundation

struct EthernetFields: Sendable {
    let proto = FieldDef("eth", "Ethernet II", .proto)
    let dst = FieldDef("eth.dst", "Destination", .mac)
    let src = FieldDef("eth.src", "Source", .mac)
    let type = FieldDef("eth.type", "Type", .hex(4))
    let length = FieldDef("eth.len", "Length", .uint)
    let vlan = FieldDef("vlan", "802.1Q Virtual LAN", .proto)
    let vlanID = FieldDef("vlan.id", "VLAN ID", .uint)
    let vlanPriority = FieldDef("vlan.priority", "Priority", .uint)
    let vlanType = FieldDef("vlan.etype", "Type", .hex(4))
}

struct LinkFields: Sendable {
    let null = FieldDef("null", "Null/Loopback", .proto)
    let nullFamily = FieldDef("null.family", "Family", .uint)
    let raw = FieldDef("raw", "Raw Packet Data", .proto)
    let sll = FieldDef("sll", "Linux Cooked Capture", .proto)
    let sllType = FieldDef("sll.pkttype", "Packet Type", .uint)
    let sllSource = FieldDef("sll.src.eth", "Source", .mac)
    let sllProtocol = FieldDef("sll.etype", "Protocol", .hex(4))
    let ppp = FieldDef("ppp", "Point-to-Point Protocol", .proto)
    let pppProtocol = FieldDef("ppp.protocol", "Protocol", .hex(4))
    let pppoe = FieldDef("pppoe", "PPP-over-Ethernet", .proto)
    let pppoeCode = FieldDef("pppoe.code", "Code", .hex(2))
    let pppoeSession = FieldDef("pppoe.session_id", "Session ID", .hex(4))
    let mpls = FieldDef("mpls", "MultiProtocol Label Switching", .proto)
    let mplsLabel = FieldDef("mpls.label", "Label", .uint)
    let mplsTTL = FieldDef("mpls.ttl", "TTL", .uint)
    let llc = FieldDef("llc", "Logical-Link Control", .proto)
    let llcDSAP = FieldDef("llc.dsap", "DSAP", .hex(2))
    let llcSSAP = FieldDef("llc.ssap", "SSAP", .hex(2))
    let llcControl = FieldDef("llc.control", "Control", .hex(2))
    let stp = FieldDef("stp", "Spanning Tree Protocol", .proto)
    let stpRootMAC = FieldDef("stp.root.hw", "Root Bridge", .mac)
    let stpRootCost = FieldDef("stp.root.cost", "Root Path Cost", .uint)
    let stpBridgeMAC = FieldDef("stp.bridge.hw", "Bridge", .mac)
    let lldp = FieldDef("lldp", "Link Layer Discovery Protocol", .proto)
    let lldpSystemName = FieldDef("lldp.tlv.system.name", "System Name", .string)
    let lldpSystemDescription = FieldDef("lldp.tlv.system.desc", "System Description", .string)
    let lldpPort = FieldDef("lldp.port.desc", "Port", .string)
    let eapol = FieldDef("eapol", "802.1X Authentication", .proto)
    let eapolType = FieldDef("eapol.type", "Type", .uint)
}

struct WLANFields: Sendable {
    let radiotap = FieldDef("radiotap", "Radiotap Header", .proto)
    let radiotapLength = FieldDef("radiotap.length", "Header Length", .uint)
    let proto = FieldDef("wlan", "IEEE 802.11", .proto)
    let typeSubtype = FieldDef("wlan.fc.type_subtype", "Type/Subtype", .hex(4))
    let protected = FieldDef("wlan.fc.protected", "Protected", .bool)
    let retry = FieldDef("wlan.fc.retry", "Retry", .bool)
    let receiver = FieldDef("wlan.ra", "Receiver Address", .mac)
    let transmitter = FieldDef("wlan.ta", "Transmitter Address", .mac)
    let bssid = FieldDef("wlan.bssid", "BSSID", .mac)
    let sequence = FieldDef("wlan.seq", "Sequence Number", .uint)
    let ssid = FieldDef("wlan.ssid", "SSID", .string)
    let channel = FieldDef("wlan.ds.current_channel", "Channel", .uint)
}

struct ARPFields: Sendable {
    let proto = FieldDef("arp", "Address Resolution Protocol", .proto)
    let hardwareType = FieldDef("arp.hw.type", "Hardware Type", .uint)
    let protocolType = FieldDef("arp.proto.type", "Protocol Type", .hex(4))
    let opcode = FieldDef("arp.opcode", "Opcode", .uint)
    let senderMAC = FieldDef("arp.src.hw_mac", "Sender MAC", .mac)
    let senderIP = FieldDef("arp.src.proto_ipv4", "Sender IP", .ip)
    let targetMAC = FieldDef("arp.dst.hw_mac", "Target MAC", .mac)
    let targetIP = FieldDef("arp.dst.proto_ipv4", "Target IP", .ip)
}

enum FrameDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) {
        guard c.isRecording else { return }
        let r = c.record
        let env = c.environment
        c.layer(F.frame.proto, v, "Frame \(r.number): \(r.originalLength) bytes on wire, \(r.capturedLength) captured") {
            if Int(r.interface) < env.interfaces.count {
                c.node(F.frame.interface, v, 0, 0, .string(env.interfaces[Int(r.interface)].name))
            }
            c.node(F.frame.epoch, v, 0, 0, .duration(r.time), .text("Arrival Time: \(Self.timestamp(r.time))"))
            c.node(F.frame.relative, v, 0, 0, .duration(r.time - env.startTime),
                   .text("Time Since First Frame: \(String(format: "%.9f", Double(r.time - env.startTime) / 1e9)) s"))
            c.node(F.frame.number, v, 0, 0, .uint(UInt64(r.number)))
            c.node(F.frame.length, v, 0, 0, .uint(UInt64(r.originalLength)))
            c.node(F.frame.captured, v, 0, 0, .uint(UInt64(r.capturedLength)))
            if r.direction != .unknown {
                c.node(F.frame.direction, v, 0, 0, .string(r.direction == .inbound ? "in" : "out"))
            }
            if let comment = r.detail?.comment { c.node(F.frame.comment, v, 0, 0, .string(comment)) }
        }
        if r.process >= 0, Int(r.process) < env.processes.count {
            let p = env.processes[Int(r.process)]
            c.layer(F.process.proto, v.clamped(0, 0), "Local Process: \(p.name) (pid \(p.pid))") {
                c.node(F.process.name, v, 0, 0, .string(p.name))
                c.node(F.process.pid, v, 0, 0, .uint(UInt64(max(0, p.pid))))
            }
        }
    }

    /// "2026-01-31 12:34:56.123456789" in the local time zone.
    static func timestamp(_ ns: Int64) -> String {
        var seconds = time_t(ns / 1_000_000_000)
        var parts = tm()
        localtime_r(&seconds, &parts)
        return String(format: "%04d-%02d-%02d %02d:%02d:%02d.%09lld", parts.tm_year + 1900, parts.tm_mon + 1,
                      parts.tm_mday, parts.tm_hour, parts.tm_min, parts.tm_sec, abs(ns % 1_000_000_000))
    }
}

enum LinkDissector {
    static func dissect(_ v: ByteView, linkType: UInt16, _ c: DissectContext) throws {
        switch linkType {
        case LinkType.ethernet: try ethernet(v, c)
        case LinkType.null, LinkType.loop: try null(v, c, bigEndian: linkType == LinkType.loop)
        case LinkType.raw, LinkType.rawBSD, LinkType.rawOpenBSD, LinkType.ipv4, LinkType.ipv6:
            try c.layer(F.link.raw, v.clamped(0, 0)) { try rawIP(v, c) }
        case LinkType.linuxSLL: try sll(v, c)
        case LinkType.linuxSLL2: try sll2(v, c)
        case LinkType.ppp: try ppp(v, c)
        case LinkType.ieee80211: try WLANDissector.dissect(v, c)
        case LinkType.radiotap: try WLANDissector.radiotap(v, c)
        default:
            c.summarize(.unknown, "\(LinkType.name(linkType)) is not supported (\(v.count) bytes)")
            DataDissector.dissect(v, c)
        }
    }

    static func rawIP(_ v: ByteView, _ c: DissectContext) throws {
        switch try v.u8(0) >> 4 {
        case 4: try IPDissector.v4(v, c)
        case 6: try IPDissector.v6(v, c)
        default: DataDissector.dissect(v, c)
        }
    }

    static func ethernet(_ v: ByteView, _ c: DissectContext) throws {
        let dst = NetAddress.mac(try v.u48(0)), src = NetAddress.mac(try v.u48(6))
        let type = try v.u16(12)
        c.addresses(src, dst)
        try c.layer(F.eth.proto, v.clamped(0, 14), "Ethernet II, Src: \(src), Dst: \(dst)") {
            try c.mac(F.eth.dst, v, 0)
            try c.mac(F.eth.src, v, 6)
            if type >= 0x600 { try c.u16(F.eth.type, v, 12, etherTypeName) } else { try c.u16(F.eth.length, v, 12) }
        }
        if type >= 0x600 {
            etherType(type, try v.from(14), c)
        } else {
            // 802.3: the length field excludes trailing padding.
            let payload = v.clamped(14, Int(type))
            c.contain("LLC", payload) { try llc(payload, c) }
        }
    }

    static func etherTypeName(_ type: UInt16) -> String? {
        switch type {
        case 0x0800: return "IPv4"
        case 0x0806: return "ARP"
        case 0x86DD: return "IPv6"
        case 0x8100: return "802.1Q VLAN"
        case 0x88A8: return "802.1ad QinQ"
        case 0x8847: return "MPLS"
        case 0x8863: return "PPPoE Discovery"
        case 0x8864: return "PPPoE Session"
        case 0x888E: return "802.1X"
        case 0x88CC: return "LLDP"
        case 0x88E5: return "MACsec"
        case 0x88F7: return "PTP"
        default: return nil
        }
    }

    static func etherType(_ type: UInt16, _ v: ByteView, _ c: DissectContext) {
        switch type {
        case 0x0800: c.contain("IPv4", v) { try IPDissector.v4(v, c) }
        case 0x86DD: c.contain("IPv6", v) { try IPDissector.v6(v, c) }
        case 0x0806: c.contain("ARP", v) { try arp(v, c) }
        case 0x8100, 0x88A8, 0x9100: c.contain("VLAN", v) { try vlan(v, c) }
        case 0x8847, 0x8848: c.contain("MPLS", v) { try mpls(v, c) }
        case 0x8863, 0x8864: c.contain("PPPoE", v) { try pppoe(v, c) }
        case 0x888E: c.contain("EAPOL", v) { try eapol(v, c) }
        case 0x88CC: c.contain("LLDP", v) { try lldp(v, c) }
        default:
            c.summarize(.ethernet, "\(etherTypeName(type) ?? "EtherType \(Hex.value(UInt64(type), width: 4))"), \(v.count) bytes")
            DataDissector.dissect(v, c)
        }
    }

    private static func vlan(_ v: ByteView, _ c: DissectContext) throws {
        let tci = try v.u16(0), type = try v.u16(2)
        try c.layer(F.eth.vlan, v.clamped(0, 4), "802.1Q Virtual LAN, ID: \(tci & 0xFFF)") {
            c.node(F.eth.vlanPriority, v, 0, 1, .uint(UInt64(tci >> 13)))
            c.node(F.eth.vlanID, v, 0, 2, .uint(UInt64(tci & 0xFFF)))
            try c.u16(F.eth.vlanType, v, 2, etherTypeName)
        }
        etherType(type, try v.from(4), c)
    }

    private static func mpls(_ v: ByteView, _ c: DissectContext) throws {
        var offset = 0, bottom = false
        while !bottom {
            let entry = try v.u32(offset)
            bottom = entry & 0x100 != 0
            c.layer(F.link.mpls, v.clamped(offset, 4), "MPLS, Label: \(entry >> 12), TTL: \(entry & 0xFF)") {
                c.node(F.link.mplsLabel, v, offset, 3, .uint(UInt64(entry >> 12)))
                c.node(F.link.mplsTTL, v, offset + 3, 1, .uint(UInt64(entry & 0xFF)))
            }
            offset += 4
        }
        try rawIP(try v.from(offset), c)
    }

    private static func null(_ v: ByteView, _ c: DissectContext, bigEndian: Bool) throws {
        // Written in the capturing host's byte order; address families are small, so detect it.
        var family = try v.le32(0)
        if bigEndian || family > 0xFFFF { family = family.byteSwapped }
        c.layer(F.link.null, v.clamped(0, 4)) {
            c.node(F.link.nullFamily, v, 0, 4, .uint(UInt64(family)), family == 2 ? .note("IPv4") : .note("IPv6"))
        }
        c.summarize(.loopback, "Address family \(family)")
        let payload = try v.from(4)
        switch family {
        case 2: try IPDissector.v4(payload, c)
        case 10, 24, 28, 30: try IPDissector.v6(payload, c)
        default: DataDissector.dissect(payload, c)
        }
    }

    private static func sll(_ v: ByteView, _ c: DissectContext) throws {
        let type = try v.u16(14)
        try c.layer(F.link.sll, v.clamped(0, 16)) {
            try c.u16(F.link.sllType, v, 0, sllTypeName)
            if try v.u16(4) == 6 { c.addresses(try c.mac(F.link.sllSource, v, 6), .none) }
            try c.u16(F.link.sllProtocol, v, 14, etherTypeName)
        }
        etherType(type, try v.from(16), c)
    }

    private static func sll2(_ v: ByteView, _ c: DissectContext) throws {
        let type = try v.u16(0)
        try c.layer(F.link.sll, v.clamped(0, 20), "Linux Cooked Capture v2") {
            try c.u16(F.link.sllProtocol, v, 0, etherTypeName)
            try c.u8(F.link.sllType, v, 10) { sllTypeName(UInt16($0)) }
            if try v.u8(11) == 6 { c.addresses(try c.mac(F.link.sllSource, v, 12), .none) }
        }
        etherType(type, try v.from(20), c)
    }

    private static func sllTypeName(_ type: UInt16) -> String? {
        ["Unicast to us", "Broadcast", "Multicast", "Unicast to another host", "Sent by us"][safe: Int(type)]
    }

    private static func ppp(_ v: ByteView, _ c: DissectContext) throws {
        let framed = try v.count >= 2 && v.u16(0) == 0xFF03
        let body = try v.from(framed ? 2 : 0)
        // Protocol field compression drops the leading zero byte.
        let compressed = try body.u8(0) & 1 == 1
        let proto = compressed ? UInt16(try body.u8(0)) : try body.u16(0)
        let headerLength = compressed ? 1 : 2
        c.layer(F.link.ppp, body.clamped(0, headerLength)) {
            c.node(F.link.pppProtocol, body, 0, headerLength, .uint(UInt64(proto)))
        }
        let payload = try body.from(headerLength)
        switch proto {
        case 0x0021: try IPDissector.v4(payload, c)
        case 0x0057: try IPDissector.v6(payload, c)
        case 0xC021: c.summarize(.ppp, "Link Control Protocol"); DataDissector.dissect(payload, c)
        case 0xC023: c.summarize(.ppp, "Password Authentication Protocol"); DataDissector.dissect(payload, c)
        case 0xC223: c.summarize(.ppp, "Challenge Handshake Authentication"); DataDissector.dissect(payload, c)
        default: c.summarize(.ppp, "Protocol \(Hex.value(UInt64(proto), width: 4))"); DataDissector.dissect(payload, c)
        }
    }

    private static func pppoe(_ v: ByteView, _ c: DissectContext) throws {
        let code = try v.u8(1), length = Int(try v.u16(4))
        try c.layer(F.link.pppoe, v.clamped(0, 6)) {
            try c.u8(F.link.pppoeCode, v, 1)
            try c.u16(F.link.pppoeSession, v, 2)
        }
        let payload = v.clamped(6, length)
        if code == 0 { return try ppp(payload, c) }
        let name = [0x09: "Discovery Initiation (PADI)", 0x07: "Discovery Offer (PADO)", 0x19: "Discovery Request (PADR)",
                    0x65: "Session Confirmation (PADS)", 0xA7: "Termination (PADT)"][Int(code)]
        c.summarize(.pppoe, name ?? "Code \(code)")
    }

    private static func llc(_ v: ByteView, _ c: DissectContext) throws {
        let dsap = try v.u8(0), ssap = try v.u8(1), control = try v.u8(2)
        c.summarize(.llc, "DSAP \(Hex.value(UInt64(dsap), width: 2)), SSAP \(Hex.value(UInt64(ssap), width: 2))")
        try c.layer(F.link.llc, v.clamped(0, 3)) {
            try c.u8(F.link.llcDSAP, v, 0)
            try c.u8(F.link.llcSSAP, v, 1)
            try c.u8(F.link.llcControl, v, 2)
        }
        if dsap == 0xAA, ssap == 0xAA, control == 3 {
            let oui = try v.u24(3)
            if oui == 0 { return etherType(try v.u16(6), try v.from(8), c) }
        } else if dsap == 0x42 {
            return try stp(try v.from(3), c)
        }
        DataDissector.dissect(v.clamped(3, v.count), c)
    }

    private static func stp(_ v: ByteView, _ c: DissectContext) throws {
        let version = try v.u8(2), type = try v.u8(3)
        let kind = type == 0x80 ? "Topology Change Notification" : version >= 2 ? "Rapid Spanning Tree" : "Configuration"
        try c.layer(F.link.stp, v) {
            guard type != 0x80 else { return c.summarize(.stp, kind) }
            let root = NetAddress.mac(try v.u48(7)), cost = try v.u32(13)
            c.summarize(.stp, "\(kind), Root \(root), Cost \(cost)")
            try c.mac(F.link.stpRootMAC, v, 7)
            try c.u32(F.link.stpRootCost, v, 13)
            try c.mac(F.link.stpBridgeMAC, v, 19)
        }
    }

    private static func lldp(_ v: ByteView, _ c: DissectContext) throws {
        try c.layer(F.link.lldp, v) {
            var offset = 0, name: String?, port: String?
            while offset + 2 <= v.count {
                let header = try v.u16(offset), type = header >> 9, length = Int(header & 0x1FF)
                if type == 0 { break }
                switch type {
                case 4: port = try c.string(F.link.lldpPort, v, offset + 2, length)
                case 5: name = try c.string(F.link.lldpSystemName, v, offset + 2, length)
                case 6: try c.string(F.link.lldpSystemDescription, v, offset + 2, length)
                default: _ = try v.sub(offset + 2, length)
                }
                offset += 2 + length
            }
            c.summarize(.lldp, ["Neighbor announcement", name.map { "System: \($0)" }, port.map { "Port: \($0)" }]
                .compactMap { $0 }.joined(separator: ", "))
        }
    }

    private static func eapol(_ v: ByteView, _ c: DissectContext) throws {
        let type = try v.u8(1)
        func name(_ t: UInt8) -> String? { ["EAP Packet", "Start", "Logoff", "Key"][safe: Int(t)] }
        try c.layer(F.link.eapol, v) { try c.u8(F.link.eapolType, v, 1, name) }
        c.summarize(.eapol, name(type) ?? "Type \(type)")
    }

    private static func arp(_ v: ByteView, _ c: DissectContext) throws {
        let hardware = try v.u16(0), type = try v.u16(2), opcode = try v.u16(6)
        guard hardware == 1, type == 0x0800, try v.u8(4) == 6, try v.u8(5) == 4 else {
            c.summarize(.arp, "Hardware type \(hardware), protocol type \(Hex.value(UInt64(type), width: 4))")
            return DataDissector.dissect(v, c)
        }
        let senderMAC = NetAddress.mac(try v.u48(8)), senderIP = NetAddress.v4(try v.u32(14))
        let targetIP = NetAddress.v4(try v.u32(24))
        func opcodeName(_ op: UInt16) -> String? { [1: "request", 2: "reply", 3: "RARP request", 4: "RARP reply"][op] }
        try c.layer(F.arp.proto, v.clamped(0, 28), "Address Resolution Protocol (\(opcodeName(opcode) ?? "opcode \(opcode)"))") {
            try c.u16(F.arp.hardwareType, v, 0) { _ in "Ethernet" }
            try c.u16(F.arp.protocolType, v, 2, etherTypeName)
            try c.u16(F.arp.opcode, v, 6, opcodeName)
            try c.mac(F.arp.senderMAC, v, 8)
            try c.ipv4(F.arp.senderIP, v, 14)
            try c.mac(F.arp.targetMAC, v, 18)
            try c.ipv4(F.arp.targetIP, v, 24)
        }
        let announcement = senderIP == targetIP
        switch opcode {
        case 1 where announcement: c.summarize(.arp, "Announcement: \(senderIP) is at \(senderMAC)")
        case 1 where senderIP == .v4(0): c.summarize(.arp, "Probe: is anyone using \(targetIP)?")
        case 1: c.summarize(.arp, "Who has \(targetIP)? Tell \(senderIP)")
        case 2: c.summarize(.arp, "\(senderIP) is at \(senderMAC)")
        default: c.summarize(.arp, opcodeName(opcode) ?? "Opcode \(opcode)")
        }
        c.tracker?.arp(ip: senderIP, mac: senderMAC, c)
    }
}

enum WLANDissector {
    static func radiotap(_ v: ByteView, _ c: DissectContext) throws {
        let length = Int(try v.le16(2))
        c.layer(F.wlan.radiotap, v.clamped(0, length)) {
            c.node(F.wlan.radiotapLength, v, 2, 2, .uint(UInt64(length)))
        }
        try dissect(try v.from(length), c)
    }

    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let control = try v.u8(0), flags = try v.u8(1)
        let type = (control >> 2) & 3, subtype = control >> 4
        let toDS = flags & 1 != 0, fromDS = flags & 2 != 0, protected = flags & 0x40 != 0
        let name = typeName(type, subtype)
        try c.layer(F.wlan.proto, v, "IEEE 802.11 \(name)") {
            c.node(F.wlan.typeSubtype, v, 0, 1, .uint(UInt64(type) << 4 | UInt64(subtype)), .note(name))
            c.flag(F.wlan.retry, v, 1, flags & 0x08 != 0)
            c.flag(F.wlan.protected, v, 1, protected)
            c.summarize(.wifi, name)
            let receiver = try c.mac(F.wlan.receiver, v, 4)
            c.addresses(.none, receiver)
            guard type != 1 else {
                if v.count >= 16, subtype != 12, subtype != 13 { c.addresses(try c.mac(F.wlan.transmitter, v, 10), receiver) }
                return
            }
            c.addresses(try c.mac(F.wlan.transmitter, v, 10), receiver)
            if !(toDS && fromDS) { try c.mac(F.wlan.bssid, v, toDS ? 4 : fromDS ? 10 : 16) }
            c.node(F.wlan.sequence, v, 22, 2, .uint(UInt64(try v.le16(22) >> 4)))
            var offset = 24
            if type == 0 {
                try management(subtype, v, offset, name, c)
            } else if type == 2 {
                if toDS && fromDS { offset += 6 }
                if subtype & 8 != 0 { offset += 2 }
                if subtype & 4 != 0 { return }
                if protected { return c.summarize(.wifi, "\(name) (encrypted), \(max(0, v.count - offset)) bytes") }
                let payload = try v.from(offset)
                if payload.count >= 8, try payload.u24(0) == 0xAAAA03 {
                    LinkDissector.etherType(try payload.u16(6), try payload.from(8), c)
                }
            }
        }
    }

    private static func management(_ subtype: UInt8, _ v: ByteView, _ start: Int, _ name: String, _ c: DissectContext) throws {
        // Fixed parameters before the tagged ones.
        let fixed: Int
        switch subtype {
        case 0: fixed = 4
        case 1, 3: fixed = 6
        case 2: fixed = 10
        case 4: fixed = 0
        case 5, 8: fixed = 12
        default: return
        }
        var offset = start + fixed
        while offset + 2 <= v.count {
            let tag = try v.u8(offset), length = Int(try v.u8(offset + 1))
            guard offset + 2 + length <= v.count else { break } // the frame check sequence
            if tag == 0 {
                let ssid = try c.string(F.wlan.ssid, v, offset + 2, length)
                c.summarize(.wifi, "\(name), SSID: \(ssid.isEmpty ? "<hidden>" : ssid)")
            } else if tag == 3, length == 1 {
                try c.u8(F.wlan.channel, v, offset + 2)
            }
            offset += 2 + length
        }
    }

    private static func typeName(_ type: UInt8, _ subtype: UInt8) -> String {
        switch (type, subtype) {
        case (0, 0): return "Association Request"
        case (0, 1): return "Association Response"
        case (0, 2): return "Reassociation Request"
        case (0, 3): return "Reassociation Response"
        case (0, 4): return "Probe Request"
        case (0, 5): return "Probe Response"
        case (0, 8): return "Beacon"
        case (0, 10): return "Disassociation"
        case (0, 11): return "Authentication"
        case (0, 12): return "Deauthentication"
        case (0, 13): return "Action"
        case (1, 8): return "Block Ack Request"
        case (1, 9): return "Block Ack"
        case (1, 11): return "Request to Send"
        case (1, 12): return "Clear to Send"
        case (1, 13): return "Acknowledgement"
        case (2, 0): return "Data"
        case (2, 4): return "Null Data"
        case (2, 8): return "QoS Data"
        case (2, 12): return "QoS Null"
        default: return "Type \(type) Subtype \(subtype)"
        }
    }
}

enum DataDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) {
        guard !v.isEmpty else { return }
        c.layer(F.meta.data, v, "Data (\(v.count) bytes)") {
            c.node(F.meta.dataBytes, v, 0, v.count, .none)
            c.node(F.meta.dataLength, v, 0, 0, .uint(UInt64(v.count)))
        }
    }
}

extension Array {
    subscript(safe index: Int) -> Element? { indices.contains(index) ? self[index] : nil }
}
