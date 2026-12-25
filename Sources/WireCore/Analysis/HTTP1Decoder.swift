import Foundation

struct HTTPHead: Sendable {
    let isRequest: Bool
    let headerLength: Int
    let transaction: Int
}

struct HTTPBodyInfo: Sendable {
    let size: Int
    let contentType: String?
    let transaction: Int
    let isRequest: Bool
}

/// HTTP/1.x with pipelining, chunked bodies, CONNECT tunnels, and WebSocket upgrades.
final class HTTP1Decoder: StreamDecoder {
    private enum State {
        case head
        case body(remaining: Int)
        case untilClose
        case chunkSize, chunkData(remaining: Int), trailer
        case tunnel
        /// Parsing failed; the rest of this direction is not HTTP we understand.
        case broken
    }

    private struct Side {
        var buffer = StreamBuffer()
        var state = State.head
        var transaction = -1
        var bodyStartedInFrame: UInt32 = 0
    }

    private unowned let tracker: Tracker
    private let flow: Flow
    private let isSecure: Bool
    private var sides = [Side(), Side()]
    /// Requests that have not been answered yet, oldest first.
    private var waiting: [Int] = []
    private var tunnel: (any TunnelStream)?

    init(tracker: Tracker, flow: Flow, isSecure: Bool) {
        self.tracker = tracker
        self.flow = flow
        self.isSecure = isSecure
    }

    private static let methods: [StaticString] = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ",
                                                  "TRACE ", "PROPFIND ", "REPORT ", "MKCOL ", "MOVE ", "COPY ", "LOCK ", "UNLOCK ",
                                                  "SUBSCRIBE ", "NOTIFY ", "M-SEARCH "]

    static func looksLikeHTTP(_ v: ByteView) -> Bool {
        v.hasPrefix("HTTP/1.") || methods.contains { v.hasPrefix($0) }
    }

    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU]) {
        if let tunnel, case .tunnel = sides[at.direction].state { return tunnel.feed(chunk, at, &out) }
        sides[at.direction].buffer.append(chunk, at)
        while step(at, &out) {}
    }

    func gap(direction: Int) {
        if let tunnel { return tunnel.gap(direction: direction) }
        sides[direction].buffer.clear()
        sides[direction].state = .head
    }

    func finish(direction d: Int, _ at: StreamPosition, _ out: inout [PDU]) {
        if let tunnel { return tunnel.finish(direction: d, at, &out) }
        if case .untilClose = sides[d].state { completeBody(at, &out) }
    }

    /// Consumes one element from the buffer. Returns false when more data is needed.
    private func step(_ at: StreamPosition, _ out: inout [PDU]) -> Bool {
        let d = at.direction
        guard sides[d].buffer.count > 0 else { return false }
        switch sides[d].state {
        case .head:
            guard let length = headerLength(d) else {
                if sides[d].buffer.count > 256 * 1024 { sides[d].state = .broken; sides[d].buffer.clear() }
                return false
            }
            return head(length, at, &out)
        case .body(let remaining):
            let n = min(remaining, sides[d].buffer.count)
            appendBody(sides[d].buffer.prefix(n), d)
            sides[d].state = .body(remaining: remaining - n)
            consume(n, at)
            if remaining == n { completeBody(at, &out) }
        case .untilClose:
            appendBody(sides[d].buffer.prefix(sides[d].buffer.count), d)
            consume(sides[d].buffer.count, at)
        case .chunkSize:
            guard let end = sides[d].buffer.firstIndex(of: 0x0A) else {
                if sides[d].buffer.count > 4096 { sides[d].state = .broken; sides[d].buffer.clear() }
                return false
            }
            let line = String(decoding: sides[d].buffer.prefix(end), as: UTF8.self)
            let digits = line.prefix { $0.isHexDigit }
            guard let size = Int(digits, radix: 16), size >= 0 else {
                sides[d].state = .broken
                sides[d].buffer.clear()
                return false
            }
            consume(end + 1, at)
            sides[d].state = size == 0 ? .trailer : .chunkData(remaining: size)
        case .chunkData(let remaining):
            if remaining == 0 {
                guard let end = sides[d].buffer.firstIndex(of: 0x0A) else { return false }
                consume(end + 1, at)
                sides[d].state = .chunkSize
                return true
            }
            let n = min(remaining, sides[d].buffer.count)
            appendBody(sides[d].buffer.prefix(n), d)
            consume(n, at)
            sides[d].state = .chunkData(remaining: remaining - n)
        case .trailer:
            guard let end = sides[d].buffer.firstIndex(of: 0x0A) else { return false }
            let isBlank = end == 0 || (end == 1 && sides[d].buffer[0] == 0x0D)
            consume(end + 1, at)
            if isBlank { completeBody(at, &out) }
        case .tunnel:
            guard let tunnel else { return false }
            let rest = Array(sides[d].buffer.prefix(sides[d].buffer.count))
            sides[d].buffer.clear()
            let position = StreamPosition(direction: d, frame: at.frame, time: at.time, offset: nil)
            rest.withUnsafeBytes { tunnel.feed($0, position, &out) }
            return false
        case .broken:
            sides[d].buffer.clear()
            return false
        }
        return true
    }

    private func consume(_ n: Int, _ at: StreamPosition) {
        _ = sides[at.direction].buffer.take(n, currentFrame: at.frame)
    }

    private func appendBody(_ bytes: ArraySlice<UInt8>, _ d: Int) {
        tracker.appendBody(bytes, to: sides[d].transaction, isRequest: d == 0)
    }

    /// Length of the head including the blank line, or nil if incomplete.
    private func headerLength(_ d: Int) -> Int? {
        let b = sides[d].buffer
        var from = 0
        while let lf = b.firstIndex(of: 0x0A, from: from) {
            if lf + 1 < b.count, b[lf + 1] == 0x0A { return lf + 2 }
            if lf + 2 < b.count, b[lf + 1] == 0x0D, b[lf + 2] == 0x0A { return lf + 3 }
            if lf == 0 || (lf == 1 && b[0] == 0x0D) { return lf + 1 } // stray blank line before a request
            from = lf + 1
        }
        return nil
    }

    private func head(_ length: Int, _ at: StreamPosition, _ out: inout [PDU]) -> Bool {
        let d = at.direction
        let raw = Array(sides[d].buffer.prefix(length))
        guard length > 2 else { consume(length, at); return true }
        guard let (first, headers) = raw.withUnsafeBytes({ Self.parse(ByteView($0)) }) else {
            sides[d].state = .broken
            sides[d].buffer.clear()
            return false
        }
        let bytes = sides[d].buffer.take(length, currentFrame: at.frame)
        let isRequest = !first.hasPrefix("HTTP/")
        let index = isRequest ? request(first, headers, at) : response(first, headers, at)
        sides[d].transaction = index
        sides[d].bodyStartedInFrame = at.frame
        out.append(PDU(kind: .httpHead(HTTPHead(isRequest: isRequest, headerLength: length, transaction: index)), bytes: bytes, direction: d))
        let status = isRequest ? 0 : first.split(separator: " ")[safe: 1].flatMap { Int($0) } ?? 0
        sides[d].state = bodyState(isRequest: isRequest, status: status, index, headers)
        if case .body(0) = sides[d].state { completeBody(at, &out, emit: false) }
        return true
    }

    private static func parse(_ v: ByteView) -> (String, [HeaderField])? {
        guard let first = v.line(from: 0) else { return nil }
        var headers = [HeaderField](), next = first.next
        while let line = v.line(from: next) {
            next = line.next
            guard !line.content.isEmpty, headers.count < 1000 else { break }
            guard let colon = line.content.firstIndex(of: 0x3A) else { continue }
            headers.append(HeaderField(line.content.clamped(0, colon).text,
                                       line.content.clamped(colon + 1, line.content.count).text.trimmingCharacters(in: .whitespaces)))
        }
        return (first.content.text, headers)
    }

    private func request(_ line: String, _ headers: [HeaderField], _ at: StreamPosition) -> Int {
        let parts = line.split(separator: " ", maxSplits: 2).map(String.init)
        let host = headers.first("host") ?? ""
        let index = tracker.http.count
        tracker.http.append(HTTPTransaction(
            id: index, flow: flow.summary.id, version: parts[safe: 2] ?? "HTTP/1.x", isSecure: isSecure,
            method: parts[safe: 0] ?? "", host: host, path: parts[safe: 1] ?? "/", requestHeaders: headers,
            requestFrame: at.frame, start: at.time))
        waiting.append(index)
        if !host.isEmpty, flow.summary.host == nil || !isSecure { flow.summary.host = host.split(separator: ":").first.map(String.init) }
        if !isSecure {
            tracker.cleartextHTTP(flow, host: host, frame: at.frame)
            if let auth = headers.first("authorization"), auth.lowercased().hasPrefix("basic ") {
                let decoded = Data(base64Encoded: String(auth.dropFirst(6))).map { String(decoding: $0, as: UTF8.self) }
                let user = decoded?.split(separator: ":").first.map(String.init) ?? "?"
                tracker.report(.cleartextPassword, "HTTP Basic authentication for user \(user) at \(host)", frame: at.frame, flow: flow.summary.id)
            }
        }
        return index
    }

    private func response(_ line: String, _ headers: [HeaderField], _ at: StreamPosition) -> Int {
        let parts = line.split(separator: " ", maxSplits: 2).map(String.init)
        let status = parts[safe: 1].flatMap { Int($0) } ?? 0
        guard let index = waiting.first else { return -1 }
        // Interim responses do not answer the request.
        if status >= 200 || status == 101 { waiting.removeFirst() } else { return -1 }
        tracker.recordResponse(index, status: status, reason: parts[safe: 2] ?? "", headers: headers, at)
        return index
    }

    private func bodyState(isRequest: Bool, status: Int, _ index: Int, _ headers: [HeaderField]) -> State {
        let method = index >= 0 ? tracker.http[index].method : ""
        if !isRequest {
            if method == "CONNECT", (200..<300).contains(status) { return beginTunnel(ApplicationStream(tracker: tracker, flow: flow, isSecure: false)) }
            if status == 101 {
                let upgrade = headers.first("upgrade")?.lowercased()
                return beginTunnel(upgrade == "websocket" ? WebSocketDecoder() : ApplicationStream(tracker: tracker, flow: flow, isSecure: isSecure))
            }
            if method == "HEAD" || status < 200 || status == 204 || status == 304 { return .body(remaining: 0) }
        }
        if headers.first("transfer-encoding")?.lowercased().contains("chunked") == true { return .chunkSize }
        if let length = headers.first("content-length").flatMap({ Int($0) }), length >= 0 { return .body(remaining: length) }
        return isRequest ? .body(remaining: 0) : .untilClose
    }

    private func beginTunnel(_ stream: any TunnelStream) -> State {
        tunnel = stream
        sides[0].state = .tunnel
        sides[1].state = .tunnel
        return .tunnel
    }

    private func completeBody(_ at: StreamPosition, _ out: inout [PDU], emit: Bool = true) {
        let d = at.direction, index = sides[d].transaction
        sides[d].state = .head
        sides[d].transaction = -1
        guard index >= 0 else { return }
        let body: HTTPBody
        if d == 0 {
            tracker.http[index].requestBody.isComplete = true
            body = tracker.http[index].requestBody
        } else {
            tracker.http[index].responseBody.isComplete = true
            tracker.http[index].end = at.time
            body = tracker.http[index].responseBody
        }
        guard emit, body.size > 0 else { return }
        let headers = d == 0 ? tracker.http[index].requestHeaders : tracker.http[index].responseHeaders
        let info = HTTPBodyInfo(size: body.size, contentType: headers.first("content-type"), transaction: index, isRequest: d == 0)
        out.append(PDU(kind: .httpBody(info), bytes: .assembled(body.data, frames: [sides[d].bodyStartedInFrame, at.frame]), direction: d))
    }
}

/// What can take over a connection after CONNECT or 101 Switching Protocols.
protocol TunnelStream: AnyObject {
    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU])
    func gap(direction: Int)
    func finish(direction: Int, _ at: StreamPosition, _ out: inout [PDU])
}

extension ApplicationStream: TunnelStream {}

final class WebSocketDecoder: StreamDecoder, TunnelStream {
    private var buffers = [StreamBuffer(), StreamBuffer()]

    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU]) {
        let d = at.direction
        buffers[d].append(chunk, at)
        while buffers[d].count >= 2 {
            var header = 2, length = Int(buffers[d][1] & 0x7F)
            if length == 126 {
                guard buffers[d].count >= 4 else { return }
                length = buffers[d].be16(2)
                header = 4
            } else if length == 127 {
                guard buffers[d].count >= 10 else { return }
                guard buffers[d].be32(2) == 0 else { buffers[d].clear(); return }
                length = buffers[d].be32(6)
                header = 10
            }
            if buffers[d][1] & 0x80 != 0 { header += 4 }
            guard length <= 64 << 20 else { buffers[d].clear(); return }
            guard buffers[d].count >= header + length else { return }
            out.append(PDU(kind: .webSocket, bytes: buffers[d].take(header + length, currentFrame: at.frame), direction: d))
        }
    }

    func gap(direction: Int) { buffers[direction].clear() }
}

extension Tracker {
    func recordResponse(_ index: Int, status: Int, reason: String, headers: [HeaderField], _ at: StreamPosition) {
        http[index].status = status
        http[index].reason = reason
        http[index].responseHeaders = headers
        http[index].responseFrame = at.frame
        http[index].firstByte = at.time
        links.setResponse(at.frame, for: http[index].requestFrame)
        let t = http[index], text = "\(t.method) \(t.url)"
        if status >= 500 { report(.httpServerError, "\(status) \(text)", frame: at.frame, flow: t.flow) }
        if (400..<500).contains(status) { report(.httpClientError, "\(status) \(text)", frame: at.frame, flow: t.flow) }
        if at.time - t.start > 1_000_000_000 {
            report(.httpSlow, "\(Format.duration(at.time - t.start)) \(text)", frame: at.frame, flow: t.flow)
        }
    }
}

enum ContentCoding {
    static func decode(_ data: [UInt8], encoding: String?) -> [UInt8] {
        switch encoding?.lowercased().trimmingCharacters(in: .whitespaces) {
        case "gzip", "x-gzip": return Inflate.gzip(data) ?? data
        case "deflate": return Inflate.zlib(data) ?? data
        case "br": return Inflate.brotli(data) ?? data
        default: return data
        }
    }
}
