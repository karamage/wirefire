import Foundation

struct HTTPFields: Sendable {
    let proto = FieldDef("http", "Hypertext Transfer Protocol", .proto)
    let request = FieldDef("http.request", "Request", .proto)
    let response = FieldDef("http.response", "Response", .proto)
    let method = FieldDef("http.request.method", "Request Method", .string)
    let uri = FieldDef("http.request.uri", "Request URI", .string)
    let fullURI = FieldDef("http.request.full_uri", "Full Request URI", .string)
    let version = FieldDef("http.version", "Version", .string)
    let status = FieldDef("http.response.code", "Status Code", .uint)
    let phrase = FieldDef("http.response.phrase", "Reason Phrase", .string)
    let host = FieldDef("http.host", "Host", .string)
    let userAgent = FieldDef("http.user_agent", "User-Agent", .string)
    let contentType = FieldDef("http.content_type", "Content-Type", .string)
    let contentLength = FieldDef("http.content_length", "Content-Length", .uint)
    let server = FieldDef("http.server", "Server", .string)
    let cookie = FieldDef("http.cookie", "Cookie", .string)
    let setCookie = FieldDef("http.set_cookie", "Set-Cookie", .string)
    let referer = FieldDef("http.referer", "Referer", .string)
    let location = FieldDef("http.location", "Location", .string)
    let authorization = FieldDef("http.authorization", "Authorization", .string)
    let header = FieldDef("http.header", "Header", .string)
    let body = FieldDef("http.file_data", "Body", .bytes)
    let time = FieldDef("http.time", "Time Since Request", .duration)
    let requestIn = FieldDef("http.request_in", "Request In Frame", .uint)
    let responseIn = FieldDef("http.response_in", "Response In Frame", .uint)
}

struct HTTP2Fields: Sendable {
    let proto = FieldDef("http2", "HyperText Transfer Protocol 2", .proto)
    let magic = FieldDef("http2.magic", "Connection Preface", .proto)
    let length = FieldDef("http2.length", "Length", .uint)
    let type = FieldDef("http2.type", "Type", .uint)
    let flags = FieldDef("http2.flags", "Flags", .hex(2))
    let stream = FieldDef("http2.streamid", "Stream Identifier", .uint)
    let headerName = FieldDef("http2.header.name", "Header Name", .string)
    let headerValue = FieldDef("http2.header.value", "Header Value", .string)
    let method = FieldDef("http2.headers.method", "Method", .string)
    let path = FieldDef("http2.headers.path", "Path", .string)
    let authority = FieldDef("http2.headers.authority", "Authority", .string)
    let status = FieldDef("http2.headers.status", "Status", .uint)
    let data = FieldDef("http2.data.data", "Data", .bytes)
    let errorCode = FieldDef("http2.error_code", "Error Code", .uint)
    let windowIncrement = FieldDef("http2.window_update.window_size_increment", "Window Size Increment", .uint)
    let settingsID = FieldDef("http2.settings.id", "Setting", .uint)
    let grpc = FieldDef("grpc", "gRPC Message", .proto)
    let grpcLength = FieldDef("grpc.message_length", "Message Length", .uint)
    let grpcCompressed = FieldDef("grpc.compressed_flag", "Compressed", .bool)
}

struct WebSocketFields: Sendable {
    let proto = FieldDef("websocket", "WebSocket", .proto)
    let fin = FieldDef("websocket.fin", "Final Fragment", .bool)
    let opcode = FieldDef("websocket.opcode", "Opcode", .uint)
    let masked = FieldDef("websocket.mask", "Masked", .bool)
    let length = FieldDef("websocket.payload_length", "Payload Length", .uint)
    let text = FieldDef("websocket.payload.text", "Text", .string)
    let payload = FieldDef("websocket.payload", "Payload", .bytes)
}

struct SSHFields: Sendable {
    let proto = FieldDef("ssh", "SSH Protocol", .proto)
    let banner = FieldDef("ssh.protocol", "Protocol", .string)
    let messageCode = FieldDef("ssh.message_code", "Message Code", .uint)
    let kex = FieldDef("ssh.kex_algorithms", "Key Exchange Algorithms", .string)
    let hostKey = FieldDef("ssh.server_host_key_algorithms", "Host Key Algorithms", .string)
    let encryption = FieldDef("ssh.encryption_algorithms_client_to_server", "Encryption Algorithms", .string)
}

/// Dissects the messages a stream decoder completed in this frame.
enum PDUDissector {
    static func dissect(_ pdus: [PDU], _ payload: ByteView, _ c: DissectContext) {
        for pdu in pdus { c.branch { one(pdu, payload, c) } }
    }

    private static func one(_ pdu: PDU, _ payload: ByteView, _ c: DissectContext) {
        switch pdu.bytes {
        case .inline(let range): message(pdu, payload.absolute(range), payload, c)
        case .assembled(let bytes, let frames):
            if frames.count > 1 {
                c.generated(F.tcp.segments, .string(frames.map(String.init).joined(separator: ", ")),
                            "Reassembled from \(frames.count) frames: \(frames.prefix(40).map { "#\($0)" }.joined(separator: ", "))\(frames.count > 40 ? "…" : "") (\(bytes.count) bytes)")
            }
            c.withSource(sourceName(pdu), bytes) { message(pdu, $0, payload, c) }
        }
    }

    private static func sourceName(_ pdu: PDU) -> String {
        switch pdu.kind {
        case .httpBody: return "HTTP Body"
        case .http2: return "HTTP/2 Frame"
        case .quicInitial: return "Decrypted QUIC"
        default: return "Reassembled TCP"
        }
    }

    private static func message(_ pdu: PDU, _ v: ByteView, _ payload: ByteView, _ c: DissectContext) {
        switch pdu.kind {
        case .tls(let info):
            c.contain("TLS", v) {
                try c.layer(F.tls.proto, v) {
                    try TLSDissector.record(v, info, c) { dissect(pdu.children, payload, c) }
                }
            }
        case .httpHead(let head): c.contain("HTTP", v) { try HTTPDissector.head(v, head, c) }
        case .httpBody(let info): HTTPDissector.body(v, info, c)
        case .http2Preface:
            c.layer(F.http2.proto, v, "HTTP/2 Connection Preface") { c.node(F.http2.magic, v, 0, v.count, .none) }
            c.summarizeMessage(.http2, "Magic")
        case .http2(let info): c.contain("HTTP/2", v) { try HTTP2Dissector.dissect(v, info, c) }
        case .webSocket: c.contain("WebSocket", v) { try WebSocketDissector.dissect(v, c) }
        case .ssh(let encrypted): c.contain("SSH", v) { try SSHDissector.dissect(v, encrypted: encrypted, c) }
        case .quicInitial: break // Handled while walking the datagram.
        case .framed(let proto): c.contain(proto.rawValue, v) { try framed(proto, v, pdu.direction, c) }
        }
    }

    private static func framed(_ proto: ProtocolID, _ v: ByteView, _ direction: Int, _ c: DissectContext) throws {
        switch proto {
        case .dns: try DNSDissector.dissect(try v.from(2), .dns, c)
        case .mqtt: try MQTTDissector.dissect(v, c)
        case .postgres: try DatabaseDissector.postgres(v, direction, c)
        case .mysql: try DatabaseDissector.mysql(v, direction, c)
        case .bgp: try BGPDissector.dissect(v, c)
        case .ldap: try DirectoryDissector.ldap(v, c)
        case .smb: try DirectoryDissector.smb(v, c)
        case .rdp: DirectoryDissector.rdp(v, c)
        default: DataDissector.dissect(v, c)
        }
    }
}

enum HTTPDissector {
    /// Also used for SSDP and SIP, which borrow HTTP's syntax.
    static func head(_ v: ByteView, _ info: HTTPHead?, _ c: DissectContext, proto: FieldDef = F.http.proto,
                     id: ProtocolID = .http) throws {
        guard let first = v.line(from: 0) else { throw DissectionError.malformed("no start line") }
        let line = first.content.text, parts = line.split(separator: " ", maxSplits: 2)
        let isRequest = info?.isRequest ?? !(line.hasPrefix("HTTP/") || line.hasPrefix("SIP/"))
        c.summarizeMessage(id, line)
        c.layer(proto, v) {
            guard c.isRecording else { return }
            let kind = isRequest ? F.http.request : F.http.response
            c.node(kind, v, 0, first.content.count, .none, .text(line))
            var offset = 0
            for (i, part) in parts.enumerated() {
                let def: FieldDef
                switch (isRequest, i) {
                case (true, 0): def = F.http.method
                case (true, 1): def = F.http.uri
                case (true, _), (false, 0): def = F.http.version
                case (false, 1): def = F.http.status
                default: def = F.http.phrase
                }
                let length = part.utf8.count
                let value: FieldValue = def == F.http.status ? .uint(UInt64(part) ?? 0) : .string(String(part))
                c.node(def, v, offset, length, value)
                offset += length + 1
            }
            var next = first.next, host: String?
            while let header = v.line(from: next), !header.content.isEmpty {
                let start = next
                next = header.next
                guard let colon = header.content.firstIndex(of: 0x3A) else { continue }
                let name = header.content.clamped(0, colon).text
                let value = header.content.clamped(colon + 1, header.content.count).text.trimmingCharacters(in: .whitespaces)
                let label = FieldNode.Label.text("\(name): \(value)")
                if let def = known(name) {
                    if def == F.http.host { host = value }
                    c.node(def, v, start, header.content.count, def.type == .uint ? .uint(UInt64(value) ?? 0) : .string(value), label)
                } else {
                    c.node(F.http.header, v, start, header.content.count, .string("\(name): \(value)"), label)
                }
            }
            if isRequest, id == .http, let host, parts.count > 1 {
                let scheme = c.record.destinationPort == 443 || c.record.proto == .tls ? "https" : "http"
                let uri = parts[1].contains("://") ? String(parts[1]) : "\(scheme)://\(host)\(parts[1])"
                c.generated(F.http.fullURI, .string(uri), "Full request URI: \(uri)")
            }
            links(isRequest: isRequest, info?.transaction, c)
        }
    }

    static func links(isRequest: Bool, _ transaction: Int?, _ c: DissectContext) {
        guard c.isRecording, let table = c.environment.links else { return }
        if isRequest, let response = table.response(for: c.record.number) {
            c.generated(F.http.responseIn, .uint(UInt64(response)), "Response in frame \(response)")
        }
        if !isRequest, let transaction, transaction >= 0, let t = c.environment.http[safe: transaction] {
            c.generated(F.http.requestIn, .uint(UInt64(t.requestFrame)), "Request in frame \(t.requestFrame)")
            let elapsed = c.record.time - t.start
            c.generated(F.http.time, .duration(elapsed), "Time since request: \(Format.duration(elapsed))")
        }
    }

    static func body(_ v: ByteView, _ info: HTTPBodyInfo, _ c: DissectContext) {
        let type = info.contentType?.split(separator: ";").first.map(String.init) ?? "no content type"
        c.summarizeMessage(.http, "\(info.isRequest ? "Request" : "Response") body complete (\(type), \(Format.bytes(info.size)))")
        c.layer(F.http.proto, v, "HTTP \(info.isRequest ? "Request" : "Response") Body: \(type), \(info.size) bytes") {
            c.node(F.http.body, v, 0, v.count, .none)
        }
    }

    private static func known(_ name: String) -> FieldDef? {
        switch name.lowercased() {
        case "host": return F.http.host
        case "user-agent": return F.http.userAgent
        case "content-type": return F.http.contentType
        case "content-length": return F.http.contentLength
        case "server": return F.http.server
        case "cookie": return F.http.cookie
        case "set-cookie": return F.http.setCookie
        case "referer": return F.http.referer
        case "location": return F.http.location
        case "authorization": return F.http.authorization
        default: return nil
        }
    }
}

enum HTTP2Dissector {
    private static let types = ["DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS", "PUSH_PROMISE", "PING", "GOAWAY",
                                "WINDOW_UPDATE", "CONTINUATION"]
    private static let errors = ["NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT",
                                 "STREAM_CLOSED", "FRAME_SIZE_ERROR", "REFUSED_STREAM", "CANCEL", "COMPRESSION_ERROR",
                                 "CONNECT_ERROR", "ENHANCE_YOUR_CALM", "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED"]
    private static let settings = ["", "HEADER_TABLE_SIZE", "ENABLE_PUSH", "MAX_CONCURRENT_STREAMS", "INITIAL_WINDOW_SIZE",
                                   "MAX_FRAME_SIZE", "MAX_HEADER_LIST_SIZE"]

    static func dissect(_ v: ByteView, _ info: HTTP2FrameInfo, _ c: DissectContext) throws {
        let length = Int(try v.u24(0)), type = try v.u8(3), flags = try v.u8(4)
        let stream = try v.u32(5) & 0x7FFF_FFFF, payload = v.clamped(9, length)
        let name = types[safe: Int(type)] ?? "Frame type \(type)"
        let id: ProtocolID = info.isGRPC ? .grpc : .http2
        c.summarizeMessage(id, {
            var s = "\(name)[\(stream)]"
            if let method = info.headers.first(":method") { s += ": \(method) \(info.headers.first(":path") ?? "")" }
            if let status = info.headers.first(":status") { s += ": \(status)" }
            return s
        }())
        try c.layer(F.http2.proto, v, "HTTP/2 \(name), Stream: \(stream), Length: \(length)") {
            guard c.isRecording else { return }
            try c.u24(F.http2.length, v, 0)
            try c.u8(F.http2.type, v, 3) { types[safe: Int($0)] }
            c.node(F.http2.flags, v, 4, 1, .uint(UInt64(flags)), flagNames(type, flags).map { .note($0) } ?? .automatic)
            c.node(F.http2.stream, v, 5, 4, .uint(UInt64(stream)))
            switch type {
            case 0:
                if info.isGRPC { grpc(payload, c) } else if !payload.isEmpty { try c.bytes(F.http2.data, payload, 0, payload.count) }
            case 3: try c.u32(F.http2.errorCode, payload, 0) { errors[safe: Int($0)] }
            case 4:
                for i in stride(from: 0, to: payload.count - 5, by: 6) {
                    let setting = try payload.u16(i), value = try payload.u32(i + 2)
                    c.node(F.http2.settingsID, payload, i, 6, .uint(UInt64(setting)),
                           .text("\(settings[safe: Int(setting)] ?? "Setting \(setting)"): \(value)"))
                }
            case 7: try c.u32(F.http2.errorCode, payload, 4) { errors[safe: Int($0)] }
            case 8: try c.u32(F.http2.windowIncrement, payload, 0)
            default: break
            }
            // HPACK compresses the headers together, so each one points at the whole block.
            for h in info.headers {
                let label = FieldNode.Label.text("\(h.name): \(h.value)")
                switch h.name {
                case ":method": c.node(F.http2.method, payload, 0, payload.count, .string(h.value), label)
                case ":path": c.node(F.http2.path, payload, 0, payload.count, .string(h.value), label)
                case ":authority": c.node(F.http2.authority, payload, 0, payload.count, .string(h.value), label)
                case ":status": c.node(F.http2.status, payload, 0, payload.count, .uint(UInt64(h.value) ?? 0), label)
                default:
                    c.node(F.http2.headerName, payload, 0, payload.count, .string(h.name), label)
                    c.node(F.http2.headerValue, payload, 0, payload.count, .string(h.value), .text("Value: \(h.value)"))
                }
            }
            if info.headers.first(":method") != nil { HTTPDissector.links(isRequest: true, nil, c) }
            if info.headers.first(":status") != nil { HTTPDissector.links(isRequest: false, info.transaction, c) }
        }
    }

    private static func grpc(_ v: ByteView, _ c: DissectContext) {
        guard let compressed = try? v.u8(0), let length = try? v.u32(1) else { return }
        c.layer(F.http2.grpc, v, "gRPC Message (\(length) bytes)") {
            c.flag(F.http2.grpcCompressed, v, 0, compressed != 0)
            c.node(F.http2.grpcLength, v, 1, 4, .uint(UInt64(length)))
            c.node(F.http2.data, v, 5, max(0, v.count - 5), .none)
        }
    }

    private static func flagNames(_ type: UInt8, _ flags: UInt8) -> String? {
        var names = [String]()
        if flags & 1 != 0 { names.append(type == 4 || type == 6 ? "ACK" : "END_STREAM") }
        if flags & 4 != 0 { names.append("END_HEADERS") }
        if flags & 8 != 0 { names.append("PADDED") }
        if flags & 0x20 != 0 { names.append("PRIORITY") }
        return names.isEmpty ? nil : names.joined(separator: ", ")
    }
}

enum WebSocketDissector {
    static func dissect(_ v: ByteView, _ c: DissectContext) throws {
        let first = try v.u8(0), second = try v.u8(1)
        var offset = 2, length = Int(second & 0x7F)
        if length == 126 { length = Int(try v.u16(2)); offset = 4 } else if length == 127 { length = Int(clamping: try v.u64(2)); offset = 10 }
        let isMasked = second & 0x80 != 0, opcode = first & 15
        let names: [UInt8: String] = [0: "Continuation", 1: "Text", 2: "Binary", 8: "Close", 9: "Ping", 10: "Pong"]
        var payload = [UInt8]()
        if isMasked {
            let mask = try v.bytes(offset, 4)
            offset += 4
            payload = try v.bytes(offset, length)
            for i in payload.indices { payload[i] ^= mask[i & 3] }
        } else {
            payload = try v.bytes(offset, length)
        }
        let isText = opcode == 1
        let preview = isText ? payload.prefix(80).withUnsafeBytes { ByteView.printable($0) } : ""
        c.summarizeMessage(.websocket, "WebSocket \(names[opcode] ?? "opcode \(opcode)")\(first & 0x80 == 0 ? " (fragment)" : "")"
            + (isText ? ": \(preview)" : " (\(length) bytes)"))
        try c.layer(F.ws.proto, v) {
            c.flag(F.ws.fin, v, 0, first & 0x80 != 0)
            c.node(F.ws.opcode, v, 0, 1, .uint(UInt64(opcode)), names[opcode].map { .note($0) } ?? .automatic)
            c.flag(F.ws.masked, v, 1, isMasked)
            c.node(F.ws.length, v, 1, 1, .uint(UInt64(length)))
            guard !payload.isEmpty else { return }
            func show(_ data: ByteView) {
                if isText { c.node(F.ws.text, data, 0, data.count, .string(data.text)) } else { c.node(F.ws.payload, data, 0, data.count, .none) }
            }
            if isMasked { c.withSource("Unmasked WebSocket", payload) { show($0) } } else { show(try v.sub(offset, length)) }
        }
    }
}

enum SSHDissector {
    static func dissect(_ v: ByteView, encrypted: Bool, _ c: DissectContext) throws {
        if v.hasPrefix("SSH-") {
            let banner = v.text.replacingOccurrences(of: "\\r", with: "").replacingOccurrences(of: "\\n", with: "")
            c.summarizeMessage(.ssh, "Protocol: \(banner)")
            return c.layer(F.ssh.proto, v) { c.node(F.ssh.banner, v, 0, v.count, .string(banner)) }
        }
        if encrypted {
            c.summarizeMessage(.ssh, "Encrypted packet (\(v.count) bytes)")
            return c.layer(F.ssh.proto, v, "SSH Protocol, encrypted") { c.node(F.meta.dataBytes, v, 0, v.count, .none) }
        }
        let code = try v.u8(5)
        let names: [UInt8: String] = [1: "Disconnect", 2: "Ignore", 20: "Key Exchange Init", 21: "New Keys",
                                      30: "Diffie-Hellman Key Exchange Init", 31: "Diffie-Hellman Key Exchange Reply",
                                      32: "Diffie-Hellman Group Exchange Init", 33: "Diffie-Hellman Group Exchange Reply",
                                      34: "Diffie-Hellman Group Exchange Request"]
        c.summarizeMessage(.ssh, names[code] ?? "Message \(code)")
        try c.layer(F.ssh.proto, v, "SSH Protocol, \(names[code] ?? "message \(code)")") {
            try c.u8(F.ssh.messageCode, v, 5) { names[$0] }
            guard code == 20 else { return }
            var r = Cursor(v, at: 22)
            for def in [F.ssh.kex, F.ssh.hostKey, F.ssh.encryption] {
                let n = Int(clamping: try r.u32())
                try c.string(def, v, r.position, n)
                try r.skip(n)
            }
        }
    }
}
