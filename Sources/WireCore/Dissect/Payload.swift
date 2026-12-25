import Foundation

/// Picks an application dissector for payloads that no stream decoder claimed.
enum PayloadDissector {
    static func udp(_ v: ByteView, _ ip: IPInfo, _ source: UInt16, _ destination: UInt16, _ c: DissectContext) {
        func on(_ ports: UInt16...) -> Bool { ports.contains(source) || ports.contains(destination) }
        // The second pass has no connection state, but the first pass recorded its conclusion.
        let known = c.isRecording ? c.record.proto : (c.tracker?.isQUIC(c) == true ? .quic : .unknown)

        if on(53) { return c.contain("DNS", v) { try DNSDissector.dissect(v, .dns, c) } }
        if on(5353) { return c.contain("mDNS", v) { try DNSDissector.dissect(v, .mdns, c) } }
        if on(5355) { return c.contain("LLMNR", v) { try DNSDissector.dissect(v, .llmnr, c) } }
        if on(137) { return c.contain("NBNS", v) { try DNSDissector.dissect(v, .nbns, c) } }
        if on(67, 68) { return c.contain("DHCP", v) { try DHCPDissector.v4(v, c) } }
        if on(546, 547) { return c.contain("DHCPv6", v) { try DHCPDissector.v6(v, c) } }
        if on(123), v.count >= 48 { return c.contain("NTP", v) { try NTPDissector.dissect(v, c) } }
        if on(161, 162) { return c.contain("SNMP", v) { try SNMPDissector.dissect(v, c) } }
        if on(69) { return c.contain("TFTP", v) { try TFTPDissector.dissect(v, c) } }
        if on(514) { return TextDissector.syslog(v, c) }
        if on(1812, 1813, 1645, 1646) { return c.contain("RADIUS", v) { try RADIUSDissector.dissect(v, c) } }
        if on(4789, 8472), v.count > 22 { return c.contain("VXLAN", v) { try TunnelDissector.vxlan(v, c) } }
        if on(1900), v.firstIndex(of: 0x0A) != nil {
            return c.contain("SSDP", v) { try HTTPDissector.head(v, nil, c, proto: F.text.ssdp, id: .ssdp) }
        }
        if QUICDissector.looksLikeQUIC(v) || known == .quic { return c.contain("QUIC", v) { try QUICDissector.dissect(v, c) } }
        if STUNDissector.matches(v) { return c.contain("STUN", v) { try STUNDissector.dissect(v, c) } }
        if WireGuardDissector.matches(v) { return c.contain("WireGuard", v) { try WireGuardDissector.dissect(v, c) } }
        if on(5060) || v.hasPrefix("INVITE sip:") || v.hasPrefix("SIP/2.0 "), v.firstIndex(of: 0x0A) != nil {
            media(v, c)
            return c.contain("SIP", v) { try HTTPDissector.head(v, nil, c, proto: F.text.sip, id: .sip) }
        }
        if RTPDissector.matches(v, source, destination) || known == .rtp || known == .rtcp || c.tracker?.isMedia(c) == true { return c.contain("RTP", v) { try RTPDissector.dissect(v, c) } }
        DataDissector.dissect(v, c)
    }

    /// Remembers where a call's audio and video will flow, from its session description (RFC 4566).
    private static func media(_ v: ByteView, _ c: DissectContext) {
        guard let tracker = c.tracker else { return }
        var offset = 0, address: NetAddress?
        while let line = v.line(from: offset) {
            offset = line.next
            let words = line.content.hasPrefix("c=IN IP") || line.content.hasPrefix("m=") ? line.content.text.split(separator: " ") : []
            if words.count >= 3, words[0] == "c=IN" { address = NetAddress(ip: String(words[2])) }
            if words.count >= 3, words[0].hasPrefix("m="), words[2].contains("RTP"), let port = UInt16(words[1]), port > 0, let address {
                tracker.announceMedia(Endpoint(address, port))
                if port < 65535 { tracker.announceMedia(Endpoint(address, port + 1)) } // RTCP
            }
        }
    }

    static func tcp(_ v: ByteView, _ source: UInt16, _ destination: UInt16, _ c: DissectContext) {
        func on(_ ports: UInt16...) -> Bool { ports.contains(source) || ports.contains(destination) }
        func fromClient(_ ports: UInt16...) -> Bool { ports.contains(destination) }

        if on(21) { return TextDissector.lines(v, .ftp, F.text.ftp, isRequest: fromClient(21), c) }
        if on(25, 587, 2525) { return TextDissector.lines(v, .smtp, F.text.smtp, isRequest: fromClient(25, 587, 2525), c) }
        if on(110) { return TextDissector.lines(v, .pop, F.text.pop, isRequest: fromClient(110), c) }
        if on(143) { return TextDissector.lines(v, .imap, F.text.imap, isRequest: fromClient(143), c) }
        if on(23) { return TextDissector.telnet(v, c) }
        if on(6667) { return TextDissector.lines(v, .irc, F.text.irc, isRequest: fromClient(6667), c) }
        if on(6379) { return c.contain("Redis", v) { try DatabaseDissector.redis(v, isRequest: fromClient(6379), c) } }
        if on(11211) { return TextDissector.lines(v, .memcached, F.text.memcached, isRequest: fromClient(11211), c) }
        DataDissector.dissect(v, c)
    }
}

struct TextProtocolFields: Sendable {
    let ftp = FieldDef("ftp", "File Transfer Protocol", .proto)
    let smtp = FieldDef("smtp", "Simple Mail Transfer Protocol", .proto)
    let pop = FieldDef("pop", "Post Office Protocol", .proto)
    let imap = FieldDef("imap", "Internet Message Access Protocol", .proto)
    let telnet = FieldDef("telnet", "Telnet", .proto)
    let irc = FieldDef("irc", "Internet Relay Chat", .proto)
    let memcached = FieldDef("memcache", "Memcached", .proto)
    let ssdp = FieldDef("ssdp", "Simple Service Discovery Protocol", .proto)
    let sip = FieldDef("sip", "Session Initiation Protocol", .proto)
    let syslog = FieldDef("syslog", "Syslog", .proto)
    let syslogFacility = FieldDef("syslog.facility", "Facility", .uint)
    let syslogLevel = FieldDef("syslog.level", "Level", .uint)
    let syslogMessage = FieldDef("syslog.msg", "Message", .string)
    let request = FieldDef("text.request", "Request", .string)
    let response = FieldDef("text.response", "Response", .string)
}

enum TextDissector {
    static func lines(_ v: ByteView, _ id: ProtocolID, _ proto: FieldDef, isRequest: Bool, _ c: DissectContext) {
        guard let first = v.line(from: 0) ?? Optional((content: v, next: v.count)) else { return }
        // Mail bodies and file data also travel on these ports.
        let isText = v.buffer.prefix(64).allSatisfy { ($0 >= 0x20 && $0 != 0x7F) || (9...13).contains($0) }
        guard isText else { return DataDissector.dissect(v, c) }
        c.summarizeMessage(id, "\(isRequest ? "C" : "S"): \(first.content.clamped(0, 200).text)")
        if isRequest { credentials(first.content.text, id, c) }
        c.layer(proto, v) {
            guard c.isRecording else { return }
            var offset = 0, count = 0
            while offset < v.count, count < 500 {
                let line = v.line(from: offset) ?? (content: v.clamped(offset, v.count), next: v.count)
                c.node(isRequest ? F.text.request : F.text.response, line.content, 0, line.content.count, .string(line.content.text),
                       .text(line.content.text))
                offset = line.next
                count += 1
            }
        }
    }

    private static func credentials(_ line: String, _ id: ProtocolID, _ c: DissectContext) {
        guard let tracker = c.tracker else { return }
        let upper = line.uppercased()
        let found: Bool
        switch id {
        case .ftp, .pop: found = upper.hasPrefix("PASS ")
        case .smtp: found = upper.hasPrefix("AUTH PLAIN") || upper.hasPrefix("AUTH LOGIN")
        case .imap: found = upper.split(separator: " ")[safe: 1] == "LOGIN"
        default: found = false
        }
        // The finding never repeats the password itself.
        if found { tracker.cleartextPassword("\(id.rawValue) login to \(c.record.destination)", c) }
    }

    static func telnet(_ v: ByteView, _ c: DissectContext) {
        let isNegotiation = (try? v.u8(0)) == 0xFF
        c.summarizeMessage(.telnet, isNegotiation ? "Option negotiation" : "Data: \(v.clamped(0, 80).text)")
        c.layer(F.text.telnet, v) {
            if isNegotiation { c.node(F.meta.dataBytes, v, 0, v.count, .none) } else { c.node(F.text.response, v, 0, v.count, .string(v.text)) }
        }
    }

    static func syslog(_ v: ByteView, _ c: DissectContext) {
        guard (try? v.u8(0)) == 0x3C, let end = v.firstIndex(of: 0x3E), end <= 4,
              let priority = UInt64(v.clamped(1, end - 1).text) else { return DataDissector.dissect(v, c) }
        let levels = ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug"]
        let message = v.clamped(end + 1, v.count)
        c.summarizeMessage(.syslog, "\(levels[Int(priority % 8)]): \(message.clamped(0, 200).text)")
        c.layer(F.text.syslog, v) {
            c.node(F.text.syslogFacility, v, 1, end - 1, .uint(priority / 8))
            c.node(F.text.syslogLevel, v, 1, end - 1, .uint(priority % 8), .note(levels[Int(priority % 8)]))
            c.node(F.text.syslogMessage, message, 0, message.count, .string(message.text))
        }
    }
}
