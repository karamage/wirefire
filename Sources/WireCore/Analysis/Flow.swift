import Foundation
import os

public enum TransportProtocol: UInt8, Sendable, CaseIterable, Codable {
    case tcp, udp, sctp, ip, link

    public var title: String {
        switch self {
        case .tcp: return "TCP"
        case .udp: return "UDP"
        case .sctp: return "SCTP"
        case .ip: return "IP"
        case .link: return "Link"
        }
    }
}

public enum ConnectionState: String, Sendable {
    case none = ""
    case opening = "SYN sent"
    case refused = "Refused"
    case unanswered = "No answer"
    case established = "Established"
    case closing = "Closing"
    case closed = "Closed"
    case reset = "Reset"
}

/// Public snapshot of one conversation. `a` is the side that spoke first (the client, when known).
public struct FlowSummary: Sendable, Identifiable {
    public let id: Int32
    public let transport: TransportProtocol
    public let stream: Int32
    public let a: Endpoint
    public let b: Endpoint
    public internal(set) var packets: (sent: Int, received: Int) = (0, 0)
    public internal(set) var bytes: (sent: Int, received: Int) = (0, 0)
    public internal(set) var firstTime: Int64
    public internal(set) var lastTime: Int64
    public internal(set) var firstFrame: UInt32
    public internal(set) var proto: ProtocolID
    /// Server name from TLS SNI, HTTP Host, or captured DNS answers.
    public internal(set) var host: String?
    public internal(set) var process: Int32 = -1
    public internal(set) var state: ConnectionState = .none
    /// Handshake round-trip time.
    public internal(set) var initialRTT: Int64?
    public internal(set) var retransmissions = 0
    public internal(set) var lostSegments = 0
    public internal(set) var zeroWindows = 0

    public var totalPackets: Int { packets.sent + packets.received }
    public var totalBytes: Int { bytes.sent + bytes.received }
    public var duration: Int64 { lastTime - firstTime }
}

/// Requests whose response arrived later. Written by the engine, read by the UI.
public final class LinkTable: Sendable {
    private let responses = OSAllocatedUnfairLock<[UInt32: UInt32]>(initialState: [:])

    func setResponse(_ response: UInt32, for request: UInt32) {
        responses.withLock { if $0[request] == nil { $0[request] = response } }
    }

    public func response(for request: UInt32) -> UInt32? { responses.withLock { $0[request] } }
}

struct FlowKey: Hashable {
    let transport: TransportProtocol
    let low: Endpoint
    let high: Endpoint
    let proto: UInt8

    init(_ transport: TransportProtocol, _ x: Endpoint, _ y: Endpoint, proto: UInt8 = 0) {
        self.transport = transport
        self.proto = proto
        let ordered = x.address == y.address ? x.port <= y.port : NetAddress.numericallyPrecedes(x.address, y.address)
        low = ordered ? x : y
        high = ordered ? y : x
    }
}

/// Mutable per-conversation state. Confined to the engine.
final class Flow {
    /// One sender's half of a TCP connection.
    struct Direction {
        struct Unacked { let end: UInt32; let time: Int64; let frame: UInt32 }

        var base: UInt32?
        var next: UInt32?
        var nextTime: Int64 = 0
        var lastAck: UInt32?
        var lastAckTime: Int64 = 0
        var lastWindow: UInt16 = 0
        var windowShift: UInt8?
        var duplicateAcks = 0
        var unacked: [Unacked] = []
        var lastWasKeepAlive = false
        var finished = false
        var reassembler = SegmentReassembler()
    }

    var summary: FlowSummary
    var directions = [Direction(), Direction()]
    var application: ApplicationStream?
    var alpn: String?
    var synTime: Int64?
    var synFrame: UInt32 = 0
    var synAckTime: Int64?
    var quic: QUICConnection?
    var tlsSession: Int?

    var a: Endpoint { summary.a }
    var b: Endpoint { summary.b }

    init(_ summary: FlowSummary) { self.summary = summary }

    func direction(from source: Endpoint) -> Int { source == summary.a ? 0 : 1 }

    func endpoint(_ direction: Int) -> Endpoint { direction == 0 ? a : b }
}
