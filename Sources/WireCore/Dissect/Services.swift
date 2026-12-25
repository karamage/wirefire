import Foundation

struct DHCPFields: Sendable {
    let proto = FieldDef("dhcp", "Dynamic Host Configuration Protocol", .proto)
    let op = FieldDef("dhcp.type", "Message Op", .uint)
    let xid = FieldDef("dhcp.id", "Transaction ID", .hex(8))
    let client = FieldDef("dhcp.ip.client", "Client IP Address", .ip)
    let yours = FieldDef("dhcp.ip.your", "Your IP Address", .ip)
    let server = FieldDef("dhcp.ip.server", "Next Server IP Address", .ip)
    let mac = FieldDef("dhcp.hw.mac_addr", "Client MAC Address", .mac)
    let option = FieldDef("dhcp.option.type", "Option", .uint)
    let messageType = FieldDef("dhcp.option.dhcp", "DHCP Message Type", .uint)
    let hostName = FieldDef("dhcp.option.hostname", "Host Name", .string)
    let requested = FieldDef("dhcp.option.requested_ip_address", "Requested IP Address", .ip)
    let serverID = FieldDef("dhcp.option.dhcp_server_id", "DHCP Server", .ip)
    let router = FieldDef("dhcp.option.router", "Router", .ip)
    let dns = FieldDef("dhcp.option.domain_name_server", "Domain Name Server", .ip)
    let mask = FieldDef("dhcp.option.subnet_mask", "Subnet Mask", .ip)
    let lease = FieldDef("dhcp.option.ip_address_lease_time", "Lease Time", .uint)
    let domain = FieldDef("dhcp.option.domain_name", "Domain Name", .string)
    let vendor = FieldDef("dhcp.option.vendor_class_id", "Vendor Class", .string)
    let v6 = FieldDef("dhcpv6", "DHCPv6", .proto)
    let v6Type = FieldDef("dhcpv6.msgtype", "Message Type", .uint)
    let v6XID = FieldDef("dhcpv6.xid", "Transaction ID", .hex(6))
}

enum DHCPDissector {
    private static let types = ["", "Discover", "Offer", "Request", "Decline", "ACK", "NAK", "Release", "Inform"]

    static func v4(_ v: ByteView, _ c: DissectContext) throws {
        let op = try v.u8(0), xid = try v.u32(4)
        try c.layer(F.dhcp.proto, v) {
            try c.u8(F.dhcp.op, v, 0) { $0 == 1 ? "Boot Request" : "Boot Reply" }
            try c.u32(F.dhcp.xid, v, 4)
            let client = try c.ipv4(F.dhcp.client, v, 12)
            let yours = try c.ipv4(F.dhcp.yours, v, 16)
            try c.ipv4(F.dhcp.server, v, 20)
            let mac = try c.mac(F.dhcp.mac, v, 28)
            guard try v.u32(236) == 0x6382_5363 else { return c.summarize(.dhcp, op == 1 ? "BOOTP Request" : "BOOTP Reply") }
            var offset = 240, type = "Message", host: String?, requested: NetAddress?
            while offset < v.count {
                let code = try v.u8(offset)
                if code == 255 { break }
                if code == 0 { offset += 1; continue }
                let n = Int(try v.u8(offset + 1)), at = offset + 2
                _ = try v.sub(at, n)
                func addresses(_ def: FieldDef) throws {
                    for i in stride(from: 0, to: n - 3, by: 4) { try c.ipv4(def, v, at + i) }
                }
                switch code {
                case 1: try addresses(F.dhcp.mask)
                case 3: try addresses(F.dhcp.router)
                case 6: try addresses(F.dhcp.dns)
                case 12: host = try c.string(F.dhcp.hostName, v, at, n)
                case 15: try c.string(F.dhcp.domain, v, at, n)
                case 50 where n == 4: requested = try c.ipv4(F.dhcp.requested, v, at)
                case 51 where n == 4: try c.u32(F.dhcp.lease, v, at) { Format.duration(Int64($0) * 1_000_000_000) }
                case 53 where n == 1:
                    let t = try c.u8(F.dhcp.messageType, v, at) { types[safe: Int($0)] }
                    type = types[safe: Int(t)] ?? "Type \(t)"
                case 54: try addresses(F.dhcp.serverID)
                case 60: try c.string(F.dhcp.vendor, v, at, n)
                default: c.node(F.dhcp.option, v, offset, n + 2, .uint(UInt64(code)))
                }
                offset = at + n
            }
            var text = "DHCP \(type)"
            if op == 2, yours != .v4(0) { text += " \(yours)" } else if let requested, requested != .v4(0) { text += " for \(requested)" } else if client != .v4(0) { text += " from \(client)" }
            text += " (\(host.map { "\($0), " } ?? "")\(mac)), ID \(Hex.value(UInt64(xid), width: 8))"
            c.summarize(.dhcp, text)
        }
    }

    static func v6(_ v: ByteView, _ c: DissectContext) throws {
        let names = ["", "Solicit", "Advertise", "Request", "Confirm", "Renew", "Rebind", "Reply", "Release", "Decline",
                     "Reconfigure", "Information-request", "Relay-forward", "Relay-reply"]
        let type = try v.u8(0)
        try c.layer(F.dhcp.v6, v) {
            try c.u8(F.dhcp.v6Type, v, 0) { names[safe: Int($0)] }
            try c.u24(F.dhcp.v6XID, v, 1)
        }
        try c.summarize(.dhcpv6, "\(names[safe: Int(type)] ?? "Type \(type)"), ID \(Hex.value(UInt64(try v.u24(1)), width: 6))")
    }
}

struct NTPFields: Sendable {
    let proto = FieldDef("ntp", "Network Time Protocol", .proto)
    let version = FieldDef("ntp.flags.vn", "Version", .uint)
    let mode = FieldDef("ntp.flags.mode", "Mode", .uint)
    let stratum = FieldDef("ntp.stratum", "Stratum", .uint)
    let referenceID = FieldDef("ntp.refid", "Reference ID", .bytes)
    let transmit = FieldDef("ntp.xmt", "Transmit Timestamp", .string)
}

enum NTPDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let flags = try v.u8(0), mode = flags & 7, version = flags >> 3 & 7
        let names = ["Reserved", "Symmetric active", "Symmetric passive", "Client", "Server", "Broadcast", "Control", "Private"]
        try c.summarize(.ntp, "NTP v\(version), \(names[Int(mode)])\(mode == 4 ? ", stratum \(try v.u8(1))" : "")")
        try c.layer(F.ntp.proto, v) {
            c.node(F.ntp.version, v, 0, 1, .uint(UInt64(version)))
            c.node(F.ntp.mode, v, 0, 1, .uint(UInt64(mode)), .note(names[Int(mode)]))
            try c.u8(F.ntp.stratum, v, 1)
            try c.bytes(F.ntp.referenceID, v, 12, 4)
            let seconds = Int64(try v.u32(40))
            guard seconds > 0 else { return }
            // Seconds since 1900.
            let ns = (seconds - 2_208_988_800) * 1_000_000_000 + Int64(Double(try v.u32(44)) / 4_294_967_296 * 1e9)
            c.node(F.ntp.transmit, v, 40, 8, .string(FrameDissector.timestamp(ns)))
        }
    }
}

struct SNMPFields: Sendable {
    let proto = FieldDef("snmp", "Simple Network Management Protocol", .proto)
    let version = FieldDef("snmp.version", "Version", .uint)
    let community = FieldDef("snmp.community", "Community", .string)
    let oid = FieldDef("snmp.name", "Object Name", .string)
}

enum SNMPDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let parts = try DERElement(v).children()
        guard parts.count >= 3, let version = try? parts[0].content.u8(0) else { throw DissectionError.malformed("message") }
        let names = ["get-request", "get-next-request", "get-response", "set-request", "trap", "getBulkRequest", "informRequest",
                     "snmpV2-trap", "report"]
        try c.layer(F.snmp.proto, v) {
            c.node(F.snmp.version, parts[0].content, 0, 1, .uint(UInt64(version)), .note(version == 0 ? "v1" : version == 1 ? "v2c" : "v3"))
            guard version < 2 else { return c.summarize(.snmp, "SNMPv3 message") }
            c.node(F.snmp.community, parts[1].content, 0, parts[1].content.count, .string(parts[1].content.text))
            let pdu = parts[2]
            var oids = [String]()
            if let bindings = try pdu.children().last, bindings.tag == 0x30 {
                for binding in try bindings.children() {
                    guard let first = try binding.children().first, first.tag == 6 else { continue }
                    let oid = Self.oid(first.content.array)
                    oids.append(oid)
                    c.node(F.snmp.oid, first.content, 0, first.content.count, .string(oid))
                }
            }
            c.summarize(.snmp, "\(names[safe: Int(pdu.tag & 0x1F)] ?? "PDU") \(oids.prefix(3).joined(separator: " "))")
        }
    }

    private static func oid(_ b: [UInt8]) -> String {
        guard let first = b.first else { return "" }
        var out = [UInt64(first / 40), UInt64(first % 40)], value: UInt64 = 0
        for byte in b.dropFirst() {
            value = value << 7 | UInt64(byte & 0x7F)
            if byte & 0x80 == 0 { out.append(value); value = 0 }
        }
        return out.map(String.init).joined(separator: ".")
    }
}

struct TFTPFields: Sendable {
    let proto = FieldDef("tftp", "Trivial File Transfer Protocol", .proto)
    let opcode = FieldDef("tftp.opcode", "Opcode", .uint)
    let file = FieldDef("tftp.source_file", "File", .string)
}

enum TFTPDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let names = ["", "Read Request", "Write Request", "Data", "Acknowledgement", "Error", "Option Acknowledgement"]
        let op = try v.u16(0), name = names[safe: Int(op)] ?? "Opcode \(op)"
        try c.layer(F.tftp.proto, v) {
            try c.u16(F.tftp.opcode, v, 0) { names[safe: Int($0)] }
            if op == 1 || op == 2, let end = v.firstIndex(of: 0, from: 2) {
                try c.summarize(.tftp, "\(name), File: \(try c.string(F.tftp.file, v, 2, end - 2))")
            } else {
                try c.summarize(.tftp, op == 3 || op == 4 ? "\(name), Block \(try v.u16(2))" : name)
            }
        }
    }
}

struct STUNFields: Sendable {
    let proto = FieldDef("stun", "Session Traversal Utilities for NAT", .proto)
    let type = FieldDef("stun.type", "Message Type", .hex(4))
    let attribute = FieldDef("stun.attribute", "Attribute", .hex(4))
    let address = FieldDef("stun.att.ipv4", "Mapped Address", .ip)
    let port = FieldDef("stun.att.port", "Mapped Port", .uint)
    let software = FieldDef("stun.att.software", "Software", .string)
}

enum STUNDissector {
    static let cookie: UInt32 = 0x2112_A442

    static func matches(_ v: ByteView) -> Bool {
        v.count >= 20 && (try? v.u32(4)) == cookie && ((try? v.u8(0)) ?? 0xFF) & 0xC0 == 0
    }

    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let type = try v.u16(0)
        let kinds = ["Request", "Indication", "Success Response", "Error Response"]
        let kind = kinds[Int(type >> 7 & 2 | type >> 4 & 1)]
        let methods: [UInt16: String] = [1: "Binding", 3: "Allocate", 4: "Refresh", 6: "Send", 7: "Data", 8: "CreatePermission", 9: "ChannelBind"]
        let name = "\(methods[type & 0xF] ?? "Method \(type & 0xF)") \(kind)"
        try c.layer(F.stun.proto, v) {
            try c.u16(F.stun.type, v, 0) { _ in name }
            var offset = 20, mapped: Endpoint?
            while offset + 4 <= v.count {
                let kind = try v.u16(offset), n = Int(try v.u16(offset + 2)), at = offset + 4
                _ = try v.sub(at, n)
                if (kind == 0x20 || kind == 1), n >= 8, try v.u8(at + 1) == 1 {
                    let isXOR = kind == 0x20
                    let port = try v.u16(at + 2) ^ (isXOR ? UInt16(cookie >> 16) : 0)
                    let address = NetAddress.v4(try v.u32(at + 4) ^ (isXOR ? cookie : 0))
                    mapped = Endpoint(address, port)
                    c.node(F.stun.port, v, at + 2, 2, .uint(UInt64(port)))
                    c.node(F.stun.address, v, at + 4, 4, .address(address))
                } else if kind == 0x8022 {
                    try c.string(F.stun.software, v, at, n)
                } else {
                    c.node(F.stun.attribute, v, offset, n + 4, .uint(UInt64(kind)))
                }
                offset = at + (n + 3) & ~3
            }
            c.summarize(.stun, name + (mapped.map { ", public address \($0)" } ?? ""))
        }
    }
}

struct RTPFields: Sendable {
    let proto = FieldDef("rtp", "Real-Time Transport Protocol", .proto)
    let payloadType = FieldDef("rtp.p_type", "Payload Type", .uint)
    let sequence = FieldDef("rtp.seq", "Sequence Number", .uint)
    let timestamp = FieldDef("rtp.timestamp", "Timestamp", .uint)
    let ssrc = FieldDef("rtp.ssrc", "SSRC", .hex(8))
    let rtcp = FieldDef("rtcp", "RTP Control Protocol", .proto)
    let rtcpType = FieldDef("rtcp.pt", "Packet Type", .uint)
}

enum RTPDissector {
    /// RTP has no signature, so this only accepts well-formed headers on conventional media ports.
    static func matches(_ v: ByteView, _ source: UInt16, _ destination: UInt16) -> Bool {
        guard v.count >= 12, let first = try? v.u8(0), first >> 6 == 2, let second = try? v.u8(1) else { return false }
        if (200...207).contains(second) { return ((try? v.u16(2)).map { (Int($0) + 1) * 4 } ?? .max) <= v.count && source >= 1024 && destination >= 1024 }
        let type = second & 0x7F
        return (16384...32767).contains(destination) && (16384...32767).contains(source) && (type <= 34 || type >= 96)
    }

    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let second = try v.u8(1)
        if (200...207).contains(second) {
            let names = ["Sender Report", "Receiver Report", "Source Description", "Goodbye", "Application-defined",
                         "Transport Feedback", "Payload Feedback", "Extended Report"]
            c.summarize(.rtcp, names[Int(second) - 200])
            return try c.layer(F.rtp.rtcp, v) { try c.u8(F.rtp.rtcpType, v, 1) { names[safe: Int($0) - 200] } }
        }
        let codecs: [UInt8: String] = [0: "PCMU", 3: "GSM", 8: "PCMA", 9: "G722", 18: "G729", 26: "JPEG", 31: "H261", 34: "H263"]
        let type = second & 0x7F, sequence = try v.u16(2), ssrc = try v.u32(8)
        c.summarize(.rtp, "PT=\(codecs[type] ?? "\(type)"), SSRC=\(Hex.value(UInt64(ssrc), width: 8)), Seq=\(sequence)\(second & 0x80 != 0 ? ", Mark" : "")")
        try c.layer(F.rtp.proto, v) {
            c.node(F.rtp.payloadType, v, 1, 1, .uint(UInt64(type)), codecs[type].map { .note($0) } ?? .automatic)
            try c.u16(F.rtp.sequence, v, 2)
            try c.u32(F.rtp.timestamp, v, 4)
            try c.u32(F.rtp.ssrc, v, 8)
        }
    }
}

struct RADIUSFields: Sendable {
    let proto = FieldDef("radius", "RADIUS Protocol", .proto)
    let code = FieldDef("radius.code", "Code", .uint)
    let userName = FieldDef("radius.User_Name", "User-Name", .string)
}

enum RADIUSDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let names: [UInt8: String] = [1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 4: "Accounting-Request",
                                      5: "Accounting-Response", 11: "Access-Challenge"]
        let code = try v.u8(0)
        try c.layer(F.radius.proto, v) {
            try c.u8(F.radius.code, v, 0) { names[$0] }
            var offset = 20, user: String?
            while offset + 2 <= v.count {
                let type = try v.u8(offset), n = Int(try v.u8(offset + 1))
                guard n >= 2 else { throw DissectionError.malformed("attribute length") }
                if type == 1 { user = try c.string(F.radius.userName, v, offset + 2, n - 2) }
                offset += n
            }
            try c.summarize(.radius, "\(names[code] ?? "Code \(code)"), id=\(try v.u8(1))\(user.map { ", user \($0)" } ?? "")")
        }
    }
}

struct WireGuardFields: Sendable {
    let proto = FieldDef("wg", "WireGuard Protocol", .proto)
    let type = FieldDef("wg.type", "Type", .uint)
    let receiver = FieldDef("wg.receiver", "Receiver", .hex(8))
    let counter = FieldDef("wg.counter", "Counter", .uint)
}

enum WireGuardDissector {
    static func matches(_ v: ByteView) -> Bool {
        guard v.count >= 32, let word = try? v.u32(0), word & 0x00FF_FFFF == 0 else { return false }
        switch word >> 24 {
        case 1: return v.count == 148
        case 2: return v.count == 92
        case 3: return v.count == 64
        case 4: return v.count % 16 == 0
        default: return false
        }
    }

    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let names = ["", "Handshake Initiation", "Handshake Response", "Cookie Reply", "Transport Data"]
        let type = Int(try v.u8(0))
        try c.layer(F.wg.proto, v) {
            try c.u8(F.wg.type, v, 0) { names[safe: Int($0)] }
            guard type == 4 else { return c.summarize(.wireguard, names[type]) }
            c.node(F.wg.receiver, v, 4, 4, .uint(UInt64(try v.le32(4))))
            let counter = try v.le64(8)
            c.node(F.wg.counter, v, 8, 8, .uint(counter))
            c.summarize(.wireguard, v.count == 32 ? "Keepalive, counter=\(counter)" : "Transport Data, counter=\(counter), \(v.count - 32) bytes")
        }
    }
}
