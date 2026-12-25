import Foundation

struct DNSFields: Sendable {
    let proto = FieldDef("dns", "Domain Name System", .proto)
    let mdns = FieldDef("mdns", "Multicast Domain Name System", .proto)
    let llmnr = FieldDef("llmnr", "Link-Local Multicast Name Resolution", .proto)
    let nbns = FieldDef("nbns", "NetBIOS Name Service", .proto)
    let id = FieldDef("dns.id", "Transaction ID", .hex(4))
    let response = FieldDef("dns.flags.response", "Response", .bool)
    let opcode = FieldDef("dns.flags.opcode", "Opcode", .uint)
    let authoritative = FieldDef("dns.flags.authoritative", "Authoritative", .bool)
    let truncated = FieldDef("dns.flags.truncated", "Truncated", .bool)
    let recursionDesired = FieldDef("dns.flags.recdesired", "Recursion Desired", .bool)
    let recursionAvailable = FieldDef("dns.flags.recavail", "Recursion Available", .bool)
    let authenticated = FieldDef("dns.flags.authenticated", "Answer Authenticated", .bool)
    let rcode = FieldDef("dns.flags.rcode", "Reply Code", .uint)
    let queryCount = FieldDef("dns.count.queries", "Questions", .uint)
    let answerCount = FieldDef("dns.count.answers", "Answer RRs", .uint)
    let authorityCount = FieldDef("dns.count.auth_rr", "Authority RRs", .uint)
    let additionalCount = FieldDef("dns.count.add_rr", "Additional RRs", .uint)
    let queryName = FieldDef("dns.qry.name", "Name", .string)
    let queryType = FieldDef("dns.qry.type", "Type", .uint)
    let name = FieldDef("dns.resp.name", "Name", .string)
    let type = FieldDef("dns.resp.type", "Type", .uint)
    let ttl = FieldDef("dns.resp.ttl", "Time to Live", .uint)
    let a = FieldDef("dns.a", "Address", .ip)
    let aaaa = FieldDef("dns.aaaa", "AAAA Address", .ip)
    let cname = FieldDef("dns.cname", "CNAME", .string)
    let ptr = FieldDef("dns.ptr.domain_name", "Domain Name", .string)
    let ns = FieldDef("dns.ns", "Name Server", .string)
    let mx = FieldDef("dns.mx.mail_exchange", "Mail Exchange", .string)
    let txt = FieldDef("dns.txt", "TXT", .string)
    let srv = FieldDef("dns.srv.target", "Target", .string)
    let srvPort = FieldDef("dns.srv.port", "Port", .uint)
    let soa = FieldDef("dns.soa.mname", "Primary Name Server", .string)
    let svcb = FieldDef("dns.svcb.target", "Service Target", .string)
    let responseTo = FieldDef("dns.response_to", "Request In Frame", .uint)
    let responseIn = FieldDef("dns.response_in", "Response In Frame", .uint)
    let time = FieldDef("dns.time", "Response Time", .duration)
}

enum DNSDissector {
    static func dissect(_ v: ByteView, _ variant: ProtocolID, _ c: DissectContext) throws {
        let id = try v.u16(0), flags = try v.u16(2), isResponse = flags & 0x8000 != 0, rcode = flags & 15
        let counts = try (0..<4).map { Int(try v.u16(4 + $0 * 2)) }
        let isNetBIOS = variant == .nbns
        let def = [.mdns: F.dns.mdns, .llmnr: F.dns.llmnr, .nbns: F.dns.nbns][variant] ?? F.dns.proto
        var questions = [(name: String, type: String)](), answers = [String]()

        try c.layer(def, v, "\(def.name) (\(isResponse ? "response" : "query"))") {
            if c.isRecording {
                try c.u16(F.dns.id, v, 0)
                c.flag(F.dns.response, v, 2, isResponse)
                c.node(F.dns.opcode, v, 2, 1, .uint(UInt64(flags >> 11 & 15)))
                if isResponse { c.flag(F.dns.authoritative, v, 2, flags & 0x400 != 0) }
                c.flag(F.dns.truncated, v, 2, flags & 0x200 != 0)
                c.flag(F.dns.recursionDesired, v, 2, flags & 0x100 != 0)
                if isResponse {
                    c.flag(F.dns.recursionAvailable, v, 3, flags & 0x80 != 0)
                    c.flag(F.dns.authenticated, v, 3, flags & 0x20 != 0)
                    c.node(F.dns.rcode, v, 3, 1, .uint(UInt64(rcode)), .note(rcodeName(rcode)))
                }
                for (i, d) in [F.dns.queryCount, F.dns.answerCount, F.dns.authorityCount, F.dns.additionalCount].enumerated() {
                    try c.u16(d, v, 4 + i * 2)
                }
            }
            var offset = 12
            for _ in 0..<counts[0] {
                let start = offset
                let name = try readName(v, &offset, netBIOS: isNetBIOS)
                let type = try v.u16(offset)
                questions.append((name, typeName(type)))
                c.group(v, start, offset + 4 - start, "Query: \(name) \(typeName(type))") {
                    c.node(F.dns.queryName, v, start, offset - start, .string(name))
                    c.node(F.dns.queryType, v, offset, 2, .uint(UInt64(type)), .note(typeName(type)))
                }
                offset += 4
                _ = try v.sub(0, offset)
            }
            for (section, title) in [(1, "Answer"), (2, "Authority"), (3, "Additional")] {
                for _ in 0..<counts[section] {
                    let text = try resource(v, &offset, title, netBIOS: isNetBIOS, c)
                    if section == 1, let text { answers.append(text) }
                }
            }

            if c.mode == .summary, !c.isQuoted {
                if variant == .dns, let q = questions.first {
                    if isResponse {
                        c.tracker?.dnsResponse(id: id, rcode: rcodeName(rcode), code: Int(rcode), answers: answers, c)
                    } else {
                        c.tracker?.dnsQuery(id: id, name: q.name, type: q.type, c)
                    }
                }
                let subject = questions.prefix(3).map { "\($0.type) \($0.name)" }.joined(separator: ", ")
                var text = isResponse ? "Response" : "Query"
                if variant == .dns || variant == .llmnr { text += " \(Hex.value(UInt64(id), width: 4))" }
                if !subject.isEmpty { text += " \(subject)" }
                if isResponse, rcode != 0 { text += " → \(rcodeName(rcode))" }
                if !answers.isEmpty {
                    text += (isResponse ? " → " : " known: ") + answers.prefix(4).joined(separator: ", ") + (answers.count > 4 ? ", …" : "")
                }
                c.summarizeMessage(variant, text)
                if isResponse, rcode != 0 { c.raise(rcode == 3 ? .note : .warning) }
            }
            timing(isResponse, c)
        }
    }

    private static func timing(_ isResponse: Bool, _ c: DissectContext) {
        guard c.isRecording, !c.isQuoted else { return }
        if isResponse, let detail = c.record.detail, let request = detail.requestFrame {
            c.generated(F.dns.responseTo, .uint(UInt64(request)), "Request in frame \(request)")
            if let t = detail.responseTime { c.generated(F.dns.time, .duration(t), "Response time: \(Format.duration(t))") }
        } else if !isResponse, let response = c.environment.links?.response(for: c.record.number) {
            c.generated(F.dns.responseIn, .uint(UInt64(response)), "Response in frame \(response)")
        }
    }

    private static func resource(_ v: ByteView, _ offset: inout Int, _ section: String, netBIOS: Bool, _ c: DissectContext) throws -> String? {
        let start = offset
        let name = try readName(v, &offset, netBIOS: netBIOS)
        let header = offset
        let type = try v.u16(header), ttl = try v.u32(header + 4), length = Int(try v.u16(header + 8))
        let data = try v.sub(header + 10, length), at = header + 10
        offset = at + length
        var text: String?

        func target(_ skip: Int) throws -> String {
            var o = at + skip
            return try readName(v, &o)
        }
        var fields: [(FieldDef, Int, Int, FieldValue)] = []
        switch type {
        case 1 where length == 4:
            let a = NetAddress.v4(try data.u32(0))
            text = a.description
            fields.append((F.dns.a, 0, 4, .address(a)))
            c.tracker?.learn(name, for: a)
        case 28 where length == 16:
            let a = NetAddress.v6(try data.u64(0), try data.u64(8))
            text = a.description
            fields.append((F.dns.aaaa, 0, 16, .address(a)))
            c.tracker?.learn(name, for: a)
        case 2: text = try target(0); fields.append((F.dns.ns, 0, length, .string(text!)))
        case 5: text = try target(0); fields.append((F.dns.cname, 0, length, .string(text!)))
        case 6: text = try target(0); fields.append((F.dns.soa, 0, length, .string(text!)))
        case 12: text = try target(0); fields.append((F.dns.ptr, 0, length, .string(text!)))
        case 15: text = try target(2); fields.append((F.dns.mx, 2, length - 2, .string(text!)))
        case 16:
            var parts = [String](), i = 0
            while i < length {
                let n = Int(try data.u8(i))
                parts.append(try data.string(i + 1, n))
                i += n + 1
            }
            text = "\"\(parts.joined())\""
            fields.append((F.dns.txt, 0, length, .string(parts.joined())))
        case 33:
            let port = try data.u16(4), host = try target(6)
            text = "\(host):\(port)"
            fields = [(F.dns.srvPort, 4, 2, .uint(UInt64(port))), (F.dns.srv, 6, length - 6, .string(host))]
        case 64, 65:
            let host = try target(2)
            text = "\(typeName(type)) \(host.isEmpty ? "." : host)"
            fields.append((F.dns.svcb, 2, length - 2, .string(host)))
        case 41: break
        default: text = typeName(type)
        }
        let shown = name.isEmpty ? "<root>" : name
        c.group(v, start, offset - start, "\(section): \(shown) \(typeName(type))\(text.map { " \($0)" } ?? "")") {
            c.node(F.dns.name, v, start, header - start, .string(name))
            c.node(F.dns.type, v, header, 2, .uint(UInt64(type)), .note(typeName(type)))
            if type != 41 { c.node(F.dns.ttl, v, header + 4, 4, .uint(UInt64(ttl)), .note("\(Format.duration(Int64(ttl) * 1_000_000_000))")) }
            for (def, o, n, value) in fields { c.node(def, data, o, n, value) }
        }
        return text
    }

    static func readName(_ v: ByteView, _ offset: inout Int, netBIOS: Bool = false) throws -> String {
        var labels = [String](), position = offset, jumped = false, jumps = 0, total = 0
        while true {
            let length = Int(try v.u8(position))
            if length & 0xC0 == 0xC0 {
                let target = Int(try v.u16(position)) & 0x3FFF
                if !jumped { offset = position + 2 }
                jumped = true
                jumps += 1
                // Pointers may only go backwards, which also rules out loops.
                guard target < position, jumps < 64 else { throw DissectionError.malformed("name compression loop") }
                position = target
                continue
            }
            guard length < 64 else { throw DissectionError.malformed("label length") }
            position += 1
            if length == 0 { break }
            let label = try v.sub(position, length)
            total += length + 1
            guard total <= 255 else { throw DissectionError.malformed("name too long") }
            labels.append(netBIOS && length == 32 ? netBIOSName(label) ?? label.text : label.text)
            position += length
        }
        if !jumped { offset = position }
        return labels.joined(separator: ".")
    }

    /// Each byte is spread over two letters A...P (RFC 1001 §14.1).
    private static func netBIOSName(_ v: ByteView) -> String? {
        let b = v.array
        guard b.allSatisfy({ (0x41...0x50).contains($0) }) else { return nil }
        let raw = stride(from: 0, to: 32, by: 2).map { (b[$0] - 0x41) << 4 | (b[$0 + 1] - 0x41) }
        return String(decoding: raw.dropLast().filter { $0 >= 0x20 && $0 < 0x7F }, as: UTF8.self)
            .trimmingCharacters(in: .whitespaces) + "<\(Hex.string([raw[15]]))>"
    }

    static func typeName(_ t: UInt16) -> String {
        [1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA", 32: "NB", 33: "SRV",
         35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 50: "NSEC3", 52: "TLSA", 64: "SVCB",
         65: "HTTPS", 252: "AXFR", 255: "ANY", 257: "CAA"][t] ?? "TYPE\(t)"
    }

    private static func rcodeName(_ r: UInt16) -> String {
        ["No error", "Format error", "Server failure", "No such name", "Not implemented", "Refused"][safe: Int(r)] ?? "Code \(r)"
    }
}
