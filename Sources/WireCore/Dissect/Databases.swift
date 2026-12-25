import Foundation

struct MQTTFields: Sendable {
    let proto = FieldDef("mqtt", "MQ Telemetry Transport Protocol", .proto)
    let type = FieldDef("mqtt.msgtype", "Message Type", .uint)
    let clientID = FieldDef("mqtt.clientid", "Client ID", .string)
    let topic = FieldDef("mqtt.topic", "Topic", .string)
    let message = FieldDef("mqtt.msg", "Message", .string)
}

enum MQTTDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let names = ["Reserved", "Connect", "Connect Ack", "Publish", "Publish Ack", "Publish Received", "Publish Release",
                     "Publish Complete", "Subscribe", "Subscribe Ack", "Unsubscribe", "Unsubscribe Ack", "Ping Request",
                     "Ping Response", "Disconnect", "Auth"]
        let first = try v.u8(0), type = Int(first >> 4)
        var offset = 1
        while try v.u8(offset) & 0x80 != 0 { offset += 1 }
        offset += 1
        try c.layer(F.mqtt.proto, v) {
            c.node(F.mqtt.type, v, 0, 1, .uint(UInt64(type)), .note(names[type]))
            var text = names[type]
            switch type {
            case 1:
                let nameLength = Int(try v.u16(offset)), flags = try v.u8(offset + 3 + nameLength)
                let level = try v.u8(offset + 2 + nameLength)
                var at = offset + 6 + nameLength
                if level >= 5 { at += Int(try v.u8(at)) + 1 } // short property list
                let id = try c.string(F.mqtt.clientID, v, at + 2, Int(try v.u16(at)))
                text += " \(id)"
                if flags & 0x40 != 0 { c.tracker?.cleartextPassword("MQTT login to \(c.record.destination)", c) }
            case 3:
                let n = Int(try v.u16(offset))
                let topic = try c.string(F.mqtt.topic, v, offset + 2, n)
                let at = offset + 2 + n + (first & 6 != 0 ? 2 : 0)
                let body = v.clamped(at, v.count)
                c.node(F.mqtt.message, body, 0, body.count, .string(body.text))
                text += " [\(topic)] \(Format.bytes(body.count))"
            case 8:
                let n = Int(try v.u16(offset + 2))
                if n + offset + 4 <= v.count { text += " [\(try c.string(F.mqtt.topic, v, offset + 4, n))]" }
            default: break
            }
            c.summarizeMessage(.mqtt, text)
        }
    }
}

struct DatabaseFields: Sendable {
    let redis = FieldDef("redis", "Redis Serialization Protocol", .proto)
    let redisCommand = FieldDef("redis.command", "Command", .string)
    let postgres = FieldDef("pgsql", "PostgreSQL", .proto)
    let postgresType = FieldDef("pgsql.type", "Type", .string)
    let postgresQuery = FieldDef("pgsql.query", "Query", .string)
    let postgresError = FieldDef("pgsql.error", "Error", .string)
    let mysql = FieldDef("mysql", "MySQL Protocol", .proto)
    let mysqlCommand = FieldDef("mysql.command", "Command", .uint)
    let mysqlQuery = FieldDef("mysql.query", "Query", .string)
    let mysqlVersion = FieldDef("mysql.version", "Server Version", .string)
    let mysqlError = FieldDef("mysql.error_code", "Error Code", .uint)
    let ldap = FieldDef("ldap", "Lightweight Directory Access Protocol", .proto)
    let ldapOperation = FieldDef("ldap.protocolOp", "Operation", .uint)
    let ldapName = FieldDef("ldap.name", "Name", .string)
    let smb = FieldDef("smb2", "Server Message Block", .proto)
    let smbCommand = FieldDef("smb2.cmd", "Command", .uint)
    let smbStatus = FieldDef("smb2.nt_status", "NT Status", .hex(8))
    let rdp = FieldDef("rdp", "Remote Desktop Protocol", .proto)
}

enum DatabaseDissector {
    static func redis(_ v: ByteView, isRequest: Bool, _ c: DissectContext) throws {
        let first = try v.u8(0)
        var words = [String]()
        if first == 0x2A, isRequest {
            // *<count> then $<length> <data> pairs
            var offset = v.line(from: 0)?.next ?? v.count
            while words.count < 8, let size = v.line(from: offset), size.content.hasPrefix("$"),
                  let n = Int(size.content.clamped(1, 20).text), n >= 0, n <= v.count - size.next {
                words.append(v.clamped(size.next, min(n, 80)).text)
                offset = size.next + n + 2
            }
        }
        let line = v.line(from: 0)?.content ?? v
        let secret = words.first?.uppercased() == "AUTH"
        if secret { c.tracker?.cleartextPassword("Redis login to \(c.record.destination)", c) }
        let text = secret ? "AUTH ******" : words.isEmpty ? line.clamped(0, 120).text : words.joined(separator: " ")
        c.summarizeMessage(.redis, "\(isRequest ? "Request" : "Response"): \(text)")
        c.layer(F.db.redis, v) {
            c.node(F.db.redisCommand, v, 0, v.count, .string(words.isEmpty ? line.text : words.joined(separator: " ")))
        }
    }

    static func postgres(_ v: ByteView, _ direction: Int, _ c: DissectContext) throws {
        if v.count == 1 { return try c.summarizeMessage(.postgres, "SSL \(try v.u8(0) == 0x53 ? "accepted" : "refused")") }
        let type = try v.u8(0)
        try c.layer(F.db.postgres, v) {
            guard type != 0 else {
                let code = try v.u32(4)
                return c.summarizeMessage(.postgres, code == 80877103 ? "SSL Request" : code == 80877102 ? "Cancel Request" : "Startup Message")
            }
            let client: [Character: String] = ["Q": "Query", "P": "Parse", "B": "Bind", "E": "Execute", "D": "Describe", "S": "Sync",
                                               "X": "Terminate", "p": "Password", "C": "Close", "H": "Flush", "d": "Copy Data"]
            let server: [Character: String] = ["R": "Authentication", "S": "Parameter Status", "K": "Backend Key", "Z": "Ready",
                                               "T": "Row Description", "D": "Data Row", "C": "Command Complete", "E": "Error",
                                               "N": "Notice", "1": "Parse Complete", "2": "Bind Complete", "n": "No Data",
                                               "t": "Parameter Description", "I": "Empty Query", "d": "Copy Data"]
            let key = Character(Unicode.Scalar(type)), name = (direction == 0 ? client : server)[key] ?? "Message \(key)"
            c.node(F.db.postgresType, v, 0, 1, .string(name))
            var text = name
            if direction == 0, type == 0x51 { // Q
                text += ": \(try c.string(F.db.postgresQuery, v, 5, max(0, v.count - 6)).prefix(200))"
            } else if direction == 0, type == 0x50, let end = v.firstIndex(of: 0, from: 5), let stop = v.firstIndex(of: 0, from: end + 1) { // P
                text += ": \(try c.string(F.db.postgresQuery, v, end + 1, stop - end - 1).prefix(200))"
            } else if direction == 1, type == 0x45 { // E: fields of <code><string>\0
                var offset = 5
                while offset < v.count, let code = try? v.u8(offset), code != 0, let end = v.firstIndex(of: 0, from: offset + 1) {
                    if code == 0x4D { text += ": \(try c.string(F.db.postgresError, v, offset + 1, end - offset - 1))" }
                    offset = end + 1
                }
                c.raise(.warning)
            }
            c.summarizeMessage(.postgres, text)
        }
    }

    static func mysql(_ v: ByteView, _ direction: Int, _ c: DissectContext) throws {
        let sequence = try v.u8(3)
        try c.layer(F.db.mysql, v) {
            guard v.count > 4 else { return c.summarizeMessage(.mysql, "Empty packet") }
            let first = try v.u8(4)
            if direction == 0, sequence == 0 {
                let names: [UInt8: String] = [1: "Quit", 2: "Use Database", 3: "Query", 14: "Ping", 22: "Prepare Statement",
                                              23: "Execute Statement", 25: "Close Statement"]
                try c.u8(F.db.mysqlCommand, v, 4) { names[$0] }
                var text = names[first] ?? "Command \(first)"
                if first == 3 || first == 22 { text += ": \(try c.string(F.db.mysqlQuery, v, 5, v.count - 5).prefix(200))" }
                c.summarizeMessage(.mysql, text)
            } else if direction == 0 {
                c.summarizeMessage(.mysql, "Login Request")
            } else if sequence == 0, first == 10, let end = v.firstIndex(of: 0, from: 5) {
                try c.summarizeMessage(.mysql, "Server Greeting, version \(try c.string(F.db.mysqlVersion, v, 5, end - 5))")
            } else if first == 0xFF, v.count > 6 {
                let code = try v.le16(5)
                c.node(F.db.mysqlError, v, 5, 2, .uint(UInt64(code)))
                c.summarizeMessage(.mysql, "Error \(code): \(v.clamped(7, 200).text)")
                c.raise(.warning)
            } else {
                c.summarizeMessage(.mysql, first == 0 ? "OK" : "Response")
            }
        }
    }
}

enum DirectoryDissector {
    static func ldap(_ v: ByteView, _ c: DissectContext) throws {
        let names: [UInt8: String] = [0: "bindRequest", 1: "bindResponse", 2: "unbindRequest", 3: "searchRequest", 4: "searchResEntry",
                                      5: "searchResDone", 6: "modifyRequest", 7: "modifyResponse", 8: "addRequest", 10: "delRequest",
                                      19: "searchResRef", 23: "extendedReq", 24: "extendedResp"]
        let parts = try DERElement(v).children()
        guard parts.count >= 2 else { throw DissectionError.malformed("LDAP message") }
        let op = parts[1], type = op.tag & 0x1F
        c.layer(F.db.ldap, v) {
            c.node(F.db.ldapOperation, op.content, 0, 0, .uint(UInt64(type)), .note(names[type] ?? "operation \(type)"))
            var text = names[type] ?? "Operation \(type)"
            let fields = (try? op.children()) ?? []
            if let name = type == 0 ? fields[safe: 1] : fields.first, name.tag == 4 {
                c.node(F.db.ldapName, name.content, 0, name.content.count, .string(name.content.text))
                text += " \"\(name.content.text)\""
            }
            // Context tag 0 in a bind is simple authentication: the password itself.
            if type == 0, let auth = fields[safe: 2], auth.tag == 0x80, !auth.content.isEmpty {
                c.tracker?.cleartextPassword("LDAP simple bind to \(c.record.destination)", c)
            }
            c.summarizeMessage(.ldap, text)
        }
    }

    static func smb(_ v: ByteView, _ c: DissectContext) throws {
        let body = try v.from(4)
        try c.layer(F.db.smb, body) {
            if body.hasPrefix("\u{FD}") || (try? body.u32(0)) == 0xFD53_4D42 { return c.summarizeMessage(.smb, "Encrypted SMB3 message") }
            guard try body.u32(0) == 0xFE53_4D42 else { return try c.summarizeMessage(.smb, try v.u8(0) == 0x81 ? "NetBIOS Session Request" : "SMB1 message") }
            let names = ["Negotiate", "Session Setup", "Logoff", "Tree Connect", "Tree Disconnect", "Create", "Close", "Flush", "Read",
                         "Write", "Lock", "Ioctl", "Cancel", "Keepalive", "Query Directory", "Notify", "Query Info", "Set Info", "Break"]
            let command = try body.le16(12), status = try body.le32(8), isResponse = try body.le32(16) & 1 != 0
            c.node(F.db.smbCommand, body, 12, 2, .uint(UInt64(command)), .note(names[safe: Int(command)] ?? ""))
            c.node(F.db.smbStatus, body, 8, 4, .uint(UInt64(status)))
            var text = "\(names[safe: Int(command)] ?? "Command \(command)") \(isResponse ? "Response" : "Request")"
            if isResponse, status != 0 { text += ", status \(Hex.value(UInt64(status), width: 8))" }
            c.summarizeMessage(.smb, text)
        }
    }

    static func rdp(_ v: ByteView, _ c: DissectContext) {
        let type = (try? v.u8(5)) ?? 0
        c.summarizeMessage(.rdp, type == 0xE0 ? "Connection Request" : type == 0xD0 ? "Connection Confirm" : "Data (\(v.count) bytes)")
        c.layer(F.db.rdp, v) { c.node(F.meta.dataBytes, v, 0, v.count, .none) }
    }
}

struct BGPFields: Sendable {
    let proto = FieldDef("bgp", "Border Gateway Protocol", .proto)
    let type = FieldDef("bgp.type", "Type", .uint)
    let asNumber = FieldDef("bgp.open.myas", "My AS", .uint)
    let identifier = FieldDef("bgp.open.identifier", "BGP Identifier", .ip)
}

enum BGPDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let names = ["", "OPEN", "UPDATE", "NOTIFICATION", "KEEPALIVE", "ROUTE-REFRESH"]
        let type = try v.u8(18), name = names[safe: Int(type)] ?? "Type \(type)"
        try c.layer(F.bgp.proto, v, "Border Gateway Protocol - \(name)") {
            try c.u8(F.bgp.type, v, 18) { names[safe: Int($0)] }
            guard type == 1 else { return c.summarizeMessage(.bgp, name) }
            let number = try c.u16(F.bgp.asNumber, v, 20)
            try c.ipv4(F.bgp.identifier, v, 24)
            c.summarizeMessage(.bgp, "\(name), AS \(number)")
        }
    }
}
