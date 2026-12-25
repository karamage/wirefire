import Foundation

struct HTTP2FrameInfo: Sendable {
    var headers: [HeaderField] = []
    var transaction = -1
    var isGRPC = false
}

final class HTTP2Decoder: StreamDecoder {
    private struct Side {
        var buffer = StreamBuffer()
        var hpack = HPACKDecoder()
        /// Header block being continued: stream, flags of the HEADERS frame, and bytes so far.
        var pending: (stream: UInt32, flags: UInt8, block: [UInt8])?
        var isSynchronized = true
    }

    private unowned let tracker: Tracker
    private let flow: Flow
    private let isSecure: Bool
    private var sides = [Side(), Side()]
    private var transactions: [UInt32: Int] = [:]
    static let preface: StaticString = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

    init(tracker: Tracker, flow: Flow, isSecure: Bool) {
        self.tracker = tracker
        self.flow = flow
        self.isSecure = isSecure
    }

    func feed(_ chunk: UnsafeRawBufferPointer, _ at: StreamPosition, _ out: inout [PDU]) {
        let d = at.direction
        guard sides[d].isSynchronized else { return }
        sides[d].buffer.append(chunk, at)
        if sides[d].buffer.hasPrefix("PRI ") {
            guard sides[d].buffer.count >= 24 else { return }
            out.append(PDU(kind: .http2Preface, bytes: sides[d].buffer.take(24, currentFrame: at.frame), direction: d))
        }
        while sides[d].buffer.count >= 9 {
            let b = sides[d].buffer
            let length = b.be24(0), type = b[3], flags = b[4]
            let stream = UInt32(b.be32(5)) & 0x7FFF_FFFF
            guard length <= 1 << 24, type <= 0x20 else {
                sides[d].isSynchronized = false
                sides[d].buffer.clear()
                return
            }
            guard b.count >= length + 9 else { return }
            let payload = b.prefix(length + 9).dropFirst(9)
            let info = frame(type, flags, stream, Array(payload), at)
            out.append(PDU(kind: .http2(info), bytes: sides[d].buffer.take(length + 9, currentFrame: at.frame), direction: d))
        }
    }

    func gap(direction: Int) {
        // Header compression is stateful, so nothing after a gap can be trusted.
        sides[direction].isSynchronized = false
        sides[direction].buffer.clear()
    }

    private func frame(_ type: UInt8, _ flags: UInt8, _ stream: UInt32, _ payload: [UInt8], _ at: StreamPosition) -> HTTP2FrameInfo {
        let d = at.direction
        var info = HTTP2FrameInfo(transaction: transactions[stream] ?? -1)
        switch type {
        case 0:
            guard let body = Self.unpad(payload, flags) else { return info }
            tracker.appendBody(body, to: info.transaction, isRequest: d == 0)
            if flags & 1 != 0 { end(info.transaction, d, at) }
        case 1:
            guard var block = Self.unpad(payload, flags) else { return info }
            if flags & 0x20 != 0 { block = block.dropFirst(5) }
            sides[d].pending = (stream, flags, Array(block))
            if flags & 4 != 0 { info = headers(at) }
        case 9:
            guard sides[d].pending?.stream == stream, sides[d].pending!.block.count + payload.count <= 1 << 20 else { return info }
            sides[d].pending!.block += payload
            if flags & 4 != 0 { info = headers(at) }
        case 3:
            if info.transaction >= 0, tracker.http[info.transaction].end == nil { tracker.http[info.transaction].end = at.time }
        case 5:
            // A promised request comes from the server but belongs to the client's side of the table.
            guard let block = Self.unpad(payload, flags), block.count > 4, flags & 4 != 0 else { return info }
            info.headers = sides[d].hpack.decode(Array(block.dropFirst(4)))
        default: break
        }
        if info.transaction >= 0 { info.isGRPC = isGRPC(info.transaction) }
        return info
    }

    private func isGRPC(_ index: Int) -> Bool {
        tracker.http[index].requestHeaders.first("content-type")?.hasPrefix("application/grpc") == true
    }

    private static func unpad(_ payload: [UInt8], _ flags: UInt8) -> ArraySlice<UInt8>? {
        guard flags & 8 != 0 else { return payload[...] }
        guard let padding = payload.first, Int(padding) < payload.count else { return nil }
        return payload[1..<payload.count - Int(padding)]
    }

    private func headers(_ at: StreamPosition) -> HTTP2FrameInfo {
        let d = at.direction
        guard let pending = sides[d].pending else { return HTTP2FrameInfo() }
        sides[d].pending = nil
        let fields = sides[d].hpack.decode(pending.block)
        var info = HTTP2FrameInfo(headers: fields, transaction: transactions[pending.stream] ?? -1)
        if let method = fields.first(":method") {
            info.transaction = tracker.http.count
            transactions[pending.stream] = info.transaction
            let host = fields.first(":authority") ?? fields.first("host") ?? ""
            tracker.http.append(HTTPTransaction(
                id: info.transaction, flow: flow.summary.id, version: "HTTP/2", isSecure: isSecure, method: method, host: host,
                path: fields.first(":path") ?? "/", requestHeaders: fields, requestFrame: at.frame, start: at.time))
            if flow.summary.host == nil, !host.isEmpty { flow.summary.host = host.split(separator: ":").first.map(String.init) }
        } else if let status = fields.first(":status").flatMap({ Int($0) }), info.transaction >= 0, status >= 200 {
            tracker.recordResponse(info.transaction, status: status, reason: "", headers: fields, at)
        }
        if pending.flags & 1 != 0 { end(info.transaction, d, at) }
        return info
    }

    private func end(_ index: Int, _ d: Int, _ at: StreamPosition) {
        guard index >= 0 else { return }
        if d == 0 {
            tracker.http[index].requestBody.isComplete = true
        } else {
            tracker.http[index].responseBody.isComplete = true
            tracker.http[index].end = at.time
        }
    }
}
