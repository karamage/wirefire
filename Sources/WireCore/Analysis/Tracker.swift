import Foundation

/// Follows conversations across packets. Used only during the ordered first pass and confined to the engine.
final class Tracker {
    private(set) var flows: [Flow] = []
    private var flowIndex: [FlowKey: Int] = [:]
    private var streamCounts: [TransportProtocol: Int32] = [:]
    let links = LinkTable()
    var keyLog: TLSKeyLog

    private(set) var names: [NetAddress: String] = [:]
    var http: [HTTPTransaction] = []
    var dns: [DNSTransaction] = []
    /// HTTP body bytes that may still be kept. Larger captures keep sizes but not contents.
    private var bodyBudget = 256 << 20
    var tls: [TLSSession] = []
    private(set) var findings: [FindingKind: Finding] = [:]
    private(set) var hierarchy = ProtocolHierarchy()
    private(set) var latestTime: Int64 = 0

    private struct DNSKey: Hashable { let client: Endpoint; let server: Endpoint; let id: UInt16 }
    private struct EchoKey: Hashable { let from: NetAddress; let to: NetAddress; let id: UInt16; let sequence: UInt16 }
    private struct HostPair: Hashable { let from: NetAddress; let to: NetAddress }
    private struct Pending { let frame: UInt32; let time: Int64 }
    private struct FragmentSet { var parts: [(offset: Int, bytes: [UInt8], frame: UInt32)] = []; var total: Int?; var time: Int64 }

    private var pendingDNS: [DNSKey: Int] = [:]
    private var pendingEcho: [EchoKey: Pending] = [:]
    private var fragments: [FragmentKey: FragmentSet] = [:]
    private var arpOwners: [NetAddress: NetAddress] = [:]
    private var probedPorts: [HostPair: Set<UInt16>] = [:]
    private var reportedCleartextHosts: Set<NetAddress> = []
    /// Media endpoints announced by SIP calls.
    private var mediaEndpoints: Set<Endpoint> = []

    init(keyLog: TLSKeyLog) { self.keyLog = keyLog }

    // MARK: Findings

    func report(_ kind: FindingKind, _ text: String, frame: UInt32, flow: Int32) {
        findings[kind, default: Finding(kind: kind)].add(.init(frame: frame, flow: flow, text: text))
    }

    func report(_ kind: FindingKind, _ text: String, _ c: DissectContext) {
        report(kind, text, frame: c.record.number, flow: c.record.flow)
        c.raise(kind.severity)
    }

    func noteMalformed(_ name: String, _ c: DissectContext) {
        report(.malformed, name, c)
    }

    /// Findings including those that only show through absence, judged against the capture clock.
    /// How long a request may stay open before it counts as unanswered.
    private static let patience: Int64 = 3_000_000_000

    private func isUnanswered(_ flow: Flow) -> Bool {
        flow.summary.transport == .tcp && flow.synTime != nil && flow.synAckTime == nil
            && flow.summary.state == .opening && latestTime - flow.summary.firstTime > Self.patience
    }

    func currentFlows() -> [FlowSummary] {
        flows.map {
            var summary = $0.summary
            if isUnanswered($0) { summary.state = .unanswered }
            return summary
        }
    }

    func currentFindings() -> [Finding] {
        var all = findings
        for flow in flows where isUnanswered(flow) {
            all[.connectionUnanswered, default: Finding(kind: .connectionUnanswered)]
                .add(.init(frame: flow.synFrame, flow: flow.summary.id, text: "\(flow.a) → \(label(flow.b))"))
        }
        for query in dns where query.responseFrame == nil && latestTime - query.start > Self.patience {
            all[.dnsUnanswered, default: Finding(kind: .dnsUnanswered)]
                .add(.init(frame: query.queryFrame, flow: query.flow, text: "\(query.name) (\(query.type)) asked of \(query.server)"))
        }
        return all.values.sorted {
            ($1.kind.severity, $0.kind.rawValue) < ($0.kind.severity, $1.kind.rawValue)
        }
    }

    private func label(_ e: Endpoint) -> String {
        names[e.address].map { "\($0):\(e.port)" } ?? e.description
    }

    // MARK: Flows

    private func flow(_ transport: TransportProtocol, _ source: Endpoint, _ destination: Endpoint,
                      startsNew: Bool = false, proto: UInt8 = 0, _ c: DissectContext) -> Flow {
        let key = FlowKey(transport, source, destination, proto: proto)
        if !startsNew, let index = flowIndex[key] { return flows[index] }
        let stream = streamCounts[transport, default: 0]
        streamCounts[transport] = stream + 1
        let summary = FlowSummary(id: Int32(flows.count), transport: transport, stream: stream, a: source, b: destination,
                                  firstTime: c.record.time, lastTime: c.record.time, firstFrame: c.record.number,
                                  proto: transport == .tcp ? .tcp : transport == .udp ? .udp : c.record.proto)
        let flow = Flow(summary)
        flowIndex[key] = flows.count
        flows.append(flow)
        return flow
    }

    private func attach(_ flow: Flow, _ c: DissectContext) {
        c.record.flow = flow.summary.id
        c.record.stream = flow.summary.stream
        c.record.transport = flow.summary.transport
    }

    /// Bookkeeping that needs the finished record.
    func finish(_ c: DissectContext) {
        latestTime = max(latestTime, c.record.time)
        hierarchy.add(c.layerPaths, bytes: Int(c.record.originalLength))
        if c.record.flow < 0, c.record.source != .none || c.record.destination != .none {
            let transport: TransportProtocol = c.record.source.isIP ? .ip : .link
            let flow = flow(transport, Endpoint(c.record.source, 0), Endpoint(c.record.destination, 0), c)
            c.record.flow = flow.summary.id
        }
        guard c.record.flow >= 0 else { return }
        let flow = flows[Int(c.record.flow)]
        let length = Int(c.record.originalLength)
        if flow.direction(from: c.record.sourceEndpoint) == 0 {
            flow.summary.packets.sent += 1
            flow.summary.bytes.sent += length
        } else {
            flow.summary.packets.received += 1
            flow.summary.bytes.received += length
        }
        flow.summary.firstTime = min(flow.summary.firstTime, c.record.time)
        flow.summary.lastTime = max(flow.summary.lastTime, c.record.time)
        if c.record.proto != .tcp, c.record.proto != .udp, c.record.severity != .error || flow.summary.proto == .unknown {
            flow.summary.proto = c.record.proto
        }
        if c.record.process >= 0 { flow.summary.process = c.record.process } else { c.record.process = flow.summary.process }
        if flow.summary.host == nil {
            // DNS servers themselves are better identified by address.
            flow.summary.host = names[flow.b.address]
        }
    }

    // MARK: TCP

    func tcp(_ s: TCPSegment, _ ip: IPInfo, _ sourcePort: UInt16, _ destinationPort: UInt16, _ payload: ByteView, _ c: DissectContext) {
        let source = Endpoint(ip.source, sourcePort), destination = Endpoint(ip.destination, destinationPort)
        let isSyn = s.flags.contains(.syn), isFirstSyn = isSyn && !s.flags.contains(.ack)
        let time = c.record.time

        // A SYN with a new sequence number on a used 4-tuple is a new connection, not a retransmission.
        var isNew = false
        if isFirstSyn, let index = flowIndex[FlowKey(.tcp, source, destination)] {
            let old = flows[index]
            let d = old.direction(from: source)
            isNew = old.directions[d].base.map { $0 != s.sequence } ?? true
        }
        var flow = flow(.tcp, source, destination, startsNew: isNew, c)
        if !isFirstSyn, flow.summary.totalPackets == 0, isSyn {
            // First packet seen is a SYN-ACK: its sender is the server.
            flow.summary = FlowSummary(id: flow.summary.id, transport: .tcp, stream: flow.summary.stream, a: destination, b: source,
                                       firstTime: time, lastTime: time, firstFrame: c.record.number, proto: .tcp)
        } else if flow.summary.totalPackets == 0, !isSyn, sourcePort < 1024 || (Self.wellKnown(sourcePort) && !Self.wellKnown(destinationPort)), destinationPort >= 1024 {
            flow.summary = FlowSummary(id: flow.summary.id, transport: .tcp, stream: flow.summary.stream, a: destination, b: source,
                                       firstTime: time, lastTime: time, firstFrame: c.record.number, proto: .tcp)
        }
        attach(flow, c)
        let d = flow.direction(from: source)
        analyze(s, &flow, d, c)
        handshake(s, flow, d, c)
        feed(s, flow, d, payload, c)
    }

    private static func wellKnown(_ port: UInt16) -> Bool {
        [1883, 3306, 3389, 5432, 5672, 6379, 8000, 8080, 8443, 9092, 9200, 27017].contains(port)
    }

    /// Follows the conditions Wireshark documents under "TCP Analysis".
    private func analyze(_ s: TCPSegment, _ flow: inout Flow, _ d: Int, _ c: DissectContext) {
        var me = flow.directions[d], peer = flow.directions[1 - d]
        let time = c.record.time
        let control: TCPFlags = [.syn, .fin, .rst]
        let hasControl = !s.flags.isDisjoint(with: control)
        let hasAck = s.flags.contains(.ack)
        let occupied = UInt32(truncatingIfNeeded: s.length) &+ (s.flags.contains(.syn) ? 1 : 0) &+ (s.flags.contains(.fin) ? 1 : 0)
        let end = s.sequence &+ occupied
        func after(_ x: UInt32, _ y: UInt32) -> Bool { Int32(bitPattern: x &- y) > 0 }

        if s.flags.contains(.syn) {
            me.base = s.sequence
            me.windowShift = s.windowShift
        } else if me.base == nil {
            me.base = s.sequence &- 1
        }
        if hasAck, peer.base == nil { peer.base = s.acknowledgment &- 1 }

        var found: TCPAnalysis = []
        if s.window == 0, !hasControl { found.insert(.zeroWindow) }
        if let next = me.next {
            if after(s.sequence, next), !s.flags.contains(.rst) { found.insert(.lostSegment) }
            if s.length <= 1, s.sequence == next &- 1, !hasControl, hasAck { found.insert(.keepAlive) }

            let isPureAck = s.length == 0 && !hasControl && hasAck && s.sequence == next && s.acknowledgment == me.lastAck
            if isPureAck {
                if s.window != me.lastWindow, s.window != 0 {
                    found.insert(.windowUpdate)
                } else if peer.lastWasKeepAlive {
                    found.insert(.keepAliveAck)
                } else if s.window != 0, let sent = peer.next, after(sent, s.acknowledgment) {
                    found.insert(.duplicateAck)
                }
            }
            if occupied > 0, !found.contains(.keepAlive), after(next, s.sequence) {
                if s.length > 0, let acked = peer.lastAck, !after(end, acked) {
                    found.insert(.spuriousRetransmission)
                } else if peer.duplicateAcks >= 2, peer.lastAck == s.sequence, time - peer.lastAckTime < 20_000_000 {
                    found.insert(.fastRetransmission)
                } else if time - me.nextTime < (flow.summary.initialRTT ?? 3_000_000), end != next {
                    found.insert(.outOfOrder)
                } else {
                    found.insert(.retransmission)
                }
            }
        }
        if s.length > 0, let ack = peer.lastAck, let shift = peer.windowShift, me.windowShift != nil,
           end == ack &+ (UInt32(peer.lastWindow) << UInt32(shift)), found.isDisjoint(with: .anyRetransmission) {
            found.insert(.windowFull)
        }
        if hasAck, let sent = peer.next, after(s.acknowledgment, sent), !s.flags.contains(.rst) { found.insert(.ackedLostSegment) }

        if found.contains(.duplicateAck) {
            me.duplicateAcks += 1
        } else if hasAck, s.acknowledgment != me.lastAck {
            me.duplicateAcks = 0
        }

        // Round-trip time, skipping retransmitted ranges (Karn's algorithm).
        var acked: Flow.Direction.Unacked?
        if hasAck, !peer.unacked.isEmpty {
            let covered = peer.unacked.prefix { !after($0.end, s.acknowledgment) }
            if let last = covered.last, last.end == s.acknowledgment { acked = last }
            peer.unacked.removeFirst(covered.count)
        }
        if !found.isDisjoint(with: .anyRetransmission) {
            me.unacked.removeAll { !after(s.sequence, $0.end) }
        } else if occupied > 0, !found.contains(.keepAlive), !found.contains(.outOfOrder), me.unacked.count < 4096 {
            me.unacked.append(.init(end: end, time: time, frame: c.record.number))
        }

        if occupied > 0, !found.contains(.keepAlive), me.next.map({ after(end, $0) }) ?? true {
            me.next = end
            me.nextTime = time
        } else if me.next == nil {
            me.next = s.sequence
        }
        if hasAck {
            if s.acknowledgment != me.lastAck { me.lastAckTime = time }
            me.lastAck = s.acknowledgment
            if found.contains(.ackedLostSegment) { peer.next = s.acknowledgment }
        }
        me.lastWindow = s.window
        me.lastWasKeepAlive = found.contains(.keepAlive)

        c.record.tcpFlags = s.flags
        c.record.tcpAnalysis = found
        c.record.sequence = s.sequence
        c.record.acknowledgment = s.acknowledgment
        c.record.sequenceBase = me.base ?? 0
        c.record.acknowledgmentBase = peer.base ?? 0
        c.record.payloadLength = UInt32(clamping: s.length)
        // Scaling applies only if both sides offered it.
        if let shift = me.windowShift, peer.windowShift != nil { c.record.windowShift = Int8(shift) }
        let duplicates = found.contains(.duplicateAck) ? me.duplicateAcks : 0
        if acked != nil || duplicates > 0 {
            c.record.updateDetail {
                $0.ackedFrame = acked?.frame
                $0.ackRTT = acked.map { time - $0.time }
                $0.duplicateAckNumber = duplicates
            }
        }
        flow.directions[d] = me
        flow.directions[1 - d] = peer

        let place = "\(label(flow.endpoint(d))) → \(label(flow.endpoint(1 - d)))"
        if !found.isDisjoint(with: .problems) { c.raise(.warning) }
        if !found.isDisjoint(with: .anyRetransmission) {
            flow.summary.retransmissions += 1
            report(.retransmissions, place, c)
        }
        if found.contains(.lostSegment) || found.contains(.ackedLostSegment) {
            flow.summary.lostSegments += 1
            if found.contains(.ackedLostSegment) { report(.lostInCapture, place, c) }
        }
        if found.contains(.zeroWindow) {
            flow.summary.zeroWindows += 1
            report(.zeroWindow, "\(label(flow.endpoint(d))) stopped \(label(flow.endpoint(1 - d)))", c)
        }
    }

    private func handshake(_ s: TCPSegment, _ flow: Flow, _ d: Int, _ c: DissectContext) {
        let time = c.record.time
        if s.flags.contains(.syn) {
            if !s.flags.contains(.ack) {
                if flow.synTime == nil {
                    flow.synTime = time
                    flow.synFrame = c.record.number
                    flow.summary.state = .opening
                }
                probe(flow, c)
            } else if flow.synAckTime == nil {
                flow.synAckTime = time
                flow.summary.state = .established
            }
        } else if s.flags.contains(.rst) {
            if flow.summary.state == .opening, d == 1 {
                flow.summary.state = .refused
                report(.connectionRefused, "\(label(flow.b)) refused \(flow.a.address)", c)
            } else if flow.summary.state != .closed, flow.summary.state != .refused, flow.summary.state != .reset {
                // Browsers routinely reset after both sides are done; that is not a problem.
                let wasClosing = flow.directions[0].finished || flow.directions[1].finished
                flow.summary.state = wasClosing ? .closed : .reset
                if !wasClosing { report(.connectionReset, "\(label(flow.endpoint(d))) reset \(label(flow.endpoint(1 - d)))", c) }
            }
        } else {
            if flow.summary.state == .none { flow.summary.state = .established }
            if d == 0, flow.summary.initialRTT == nil, let start = flow.synTime, flow.synAckTime != nil {
                let rtt = time - start
                flow.summary.initialRTT = rtt
                if rtt > 200_000_000 { report(.highLatency, "\(label(flow.b)): \(Format.duration(rtt))", c) }
            }
            if s.flags.contains(.fin) {
                flow.directions[d].finished = true
                flow.summary.state = flow.directions[1 - d].finished ? .closed : .closing
            }
        }
    }

    private func probe(_ flow: Flow, _ c: DissectContext) {
        let pair = HostPair(from: flow.a.address, to: flow.b.address)
        guard probedPorts[pair]?.count ?? 0 < 25 else { return }
        probedPorts[pair, default: []].insert(flow.b.port)
        if probedPorts[pair]!.count == 25 {
            report(.portScan, "\(pair.from) tried at least 25 ports on \(pair.to)", c)
        }
    }

    private func feed(_ s: TCPSegment, _ flow: Flow, _ d: Int, _ payload: ByteView, _ c: DissectContext) {
        let application = flow.application ?? ApplicationStream(tracker: self, flow: flow, isSecure: false)
        flow.application = application
        var pdus: [PDU] = []
        let at = StreamPosition(direction: d, frame: c.record.number, time: c.record.time, offset: payload.start)

        if s.flags.contains(.syn) { flow.directions[d].reassembler.start(at: s.sequence &+ 1) }
        if s.flags.contains(.ack), application.decoder != nil {
            let other = 1 - d
            flow.directions[other].reassembler.acknowledged(
                s.acknowledgment, StreamPosition(direction: other, frame: at.frame, time: at.time, offset: nil),
                deliver: { application.feed($0, $1, &pdus) }, gap: { application.gap(direction: other) })
        }
        if !payload.isEmpty, !c.record.tcpAnalysis.contains(.keepAlive) {
            flow.directions[d].reassembler.add(
                sequence: s.sequence, payload.buffer, at,
                deliver: { application.feed($0, $1, &pdus) }, gap: { application.gap(direction: d) })
            c.record.isStreamFragment = application.decoder != nil && pdus.isEmpty
        }
        if s.flags.contains(.fin) || s.flags.contains(.rst) { application.finish(direction: d, at, &pdus) }
        if !pdus.isEmpty { c.record.updateDetail { $0.pdus = pdus } }
    }

    // MARK: Datagram protocols

    func udp(_ ip: IPInfo, _ sourcePort: UInt16, _ destinationPort: UInt16, _ payload: ByteView, _ c: DissectContext) {
        let source = Endpoint(ip.source, sourcePort), destination = Endpoint(ip.destination, destinationPort)
        let flow = flow(.udp, source, destination, c)
        attach(flow, c)
        c.record.payloadLength = UInt32(clamping: payload.count)
        if QUICConnection.looksLikeInitial(payload) || flow.quic != nil {
            let connection = flow.quic ?? QUICConnection(tracker: self, flow: flow)
            flow.quic = connection
            let pdus = connection.receive(payload, direction: flow.direction(from: source), frame: c.record.number)
            if !pdus.isEmpty { c.record.updateDetail { $0.pdus = pdus } }
        }
    }

    func sctp(_ ip: IPInfo, _ sourcePort: UInt16, _ destinationPort: UInt16, _ payload: ByteView, _ c: DissectContext) {
        attach(flow(.sctp, Endpoint(ip.source, sourcePort), Endpoint(ip.destination, destinationPort), c), c)
    }

    func announceMedia(_ e: Endpoint) { if mediaEndpoints.count < 10_000 { mediaEndpoints.insert(e) } }

    func isMedia(_ c: DissectContext) -> Bool {
        !mediaEndpoints.isEmpty
            && (mediaEndpoints.contains(c.record.sourceEndpoint) || mediaEndpoints.contains(c.record.destinationEndpoint))
    }

    func appendBody(_ bytes: ArraySlice<UInt8>, to index: Int, isRequest: Bool) {
        guard index >= 0 else { return }
        if isRequest {
            http[index].requestBody.append(bytes, budget: &bodyBudget)
        } else {
            http[index].responseBody.append(bytes, budget: &bodyBudget)
        }
    }

    /// Whether this flow is known to be QUIC, so short-header packets can be labeled.
    func isQUIC(_ c: DissectContext) -> Bool { c.record.flow >= 0 && flows[Int(c.record.flow)].quic != nil }

    // MARK: IP helpers

    func fragment(_ key: FragmentKey, offset: Int, more: Bool, payload: ByteView, _ c: DissectContext) {
        if fragments.count > 1024 {
            let cutoff = c.record.time - 30_000_000_000
            fragments = fragments.filter { $0.value.time > cutoff }
            // A fragment flood: dropping everything beats unbounded growth.
            if fragments.count > 1024 { fragments.removeAll() }
        }
        var set = fragments[key] ?? FragmentSet(time: c.record.time)
        guard offset + payload.count <= 65535, !set.parts.contains(where: { $0.offset == offset }) else { return }
        set.parts.append((offset, payload.array, c.record.number))
        if !more { set.total = offset + payload.count }
        fragments[key] = set
        guard let total = set.total, set.parts.reduce(0, { $0 + $1.bytes.count }) >= total else { return }
        var bytes = [UInt8](repeating: 0, count: total), covered = 0
        for part in set.parts.sorted(by: { $0.offset < $1.offset }) {
            guard part.offset <= covered, part.offset + part.bytes.count <= total else { return }
            bytes.replaceSubrange(part.offset..<part.offset + part.bytes.count, with: part.bytes)
            covered = max(covered, part.offset + part.bytes.count)
        }
        guard covered == total else { return }
        fragments[key] = nil
        c.record.updateDetail { $0.defragmented = .init(bytes: bytes, frames: set.parts.map(\.frame).sorted()) }
    }

    func arp(ip: NetAddress, mac: NetAddress, _ c: DissectContext) {
        guard ip != .v4(0), mac != .mac(0) else { return }
        if let owner = arpOwners[ip], owner != mac { report(.duplicateAddress, "\(ip) is claimed by \(owner) and \(mac)", c) }
        arpOwners[ip] = mac
    }

    func echo(_ ip: IPInfo, id: UInt16, sequence: UInt16, isReply: Bool, _ c: DissectContext) {
        if isReply {
            guard let request = pendingEcho.removeValue(forKey: EchoKey(from: ip.destination, to: ip.source, id: id, sequence: sequence)) else { return }
            links.setResponse(c.record.number, for: request.frame)
            let elapsed = c.record.time - request.time
            c.record.updateDetail {
                $0.requestFrame = request.frame
                $0.responseTime = elapsed
            }
        } else {
            if pendingEcho.count > 10_000 { pendingEcho.removeAll() }
            pendingEcho[EchoKey(from: ip.source, to: ip.destination, id: id, sequence: sequence)] =
                Pending(frame: c.record.number, time: c.record.time)
        }
    }

    func icmpError(type: UInt8, code: UInt8, text: String, _ c: DissectContext) {
        let place = "\(c.record.source): \(text)"
        if case .v4 = c.record.source {
            if type == 3 { report(code == 4 ? .fragmentationNeeded : .unreachable, place, c) }
            if type == 11 { report(.routingLoop, place, c) }
        } else {
            if type == 1 { report(.unreachable, place, c) }
            if type == 2 { report(.fragmentationNeeded, place, c) }
            if type == 3 { report(.routingLoop, place, c) }
        }
    }

    // MARK: Names

    func learn(_ name: String, for address: NetAddress) {
        guard !name.isEmpty, name != "." else { return }
        names[address] = name
    }

    func dnsQuery(id: UInt16, name: String, type: String, _ c: DissectContext) {
        let r = c.record
        guard !r.destination.isMulticastOrBroadcast else { return }
        let key = DNSKey(client: r.sourceEndpoint, server: r.destinationEndpoint, id: id)
        // A repeated query keeps its original start time.
        if let index = pendingDNS[key], dns[index].name == name, dns[index].type == type { return }
        pendingDNS[key] = dns.count
        dns.append(DNSTransaction(id: dns.count, flow: r.flow, name: name, type: type, client: r.source,
                                  server: r.destination, queryFrame: r.number, start: r.time))
    }

    func dnsResponse(id: UInt16, rcode: String, code: Int, answers: [String], _ c: DissectContext) {
        let r = c.record
        let key = DNSKey(client: r.destinationEndpoint, server: r.sourceEndpoint, id: id)
        guard let index = pendingDNS.removeValue(forKey: key) else { return }
        let query = dns[index], elapsed = r.time - query.start
        dns[index].responseFrame = r.number
        dns[index].responseTime = elapsed
        dns[index].rcode = rcode
        dns[index].answers = answers
        links.setResponse(r.number, for: query.queryFrame)
        c.record.updateDetail {
            $0.requestFrame = query.queryFrame
            $0.responseTime = elapsed
        }
        if code == 3 { report(.dnsNotFound, "\(query.name) (\(query.type))", c) }
        if code == 2 || code == 5 { report(.dnsFailure, "\(query.name) (\(query.type)): \(rcode) from \(query.server)", c) }
        if elapsed > 200_000_000 { report(.dnsSlow, "\(query.name) took \(Format.duration(elapsed))", c) }
    }

    func cleartextPassword(_ what: String, _ c: DissectContext) { report(.cleartextPassword, what, c) }

    func cleartextHTTP(_ flow: Flow, host: String, frame: UInt32) {
        guard !flow.b.address.isPrivate, reportedCleartextHosts.insert(flow.b.address).inserted else { return }
        report(.cleartextHTTP, host.isEmpty ? flow.b.description : host, frame: frame, flow: flow.summary.id)
    }
}

/// Packet and byte counts per protocol path, e.g. eth → ip → tcp → tls.
public struct ProtocolHierarchy: Sendable {
    public struct Node: Sendable, Identifiable {
        public let id: Int
        public let name: String
        public let abbrev: String
        public internal(set) var packets = 0
        public internal(set) var bytes = 0
        public internal(set) var children: [Int] = []
    }

    public private(set) var nodes: [Node] = [Node(id: 0, name: "Frame", abbrev: "frame")]
    private var index: [Int64: Int] = [:]

    public var root: Node { nodes[0] }

    /// Counts one packet. Every protocol on any of its paths is counted once.
    mutating func add(_ paths: [[FieldDef]], bytes: Int) {
        nodes[0].packets += 1
        nodes[0].bytes += bytes
        var counted = [Int]()
        for path in paths {
            var current = 0
            for layer in path.prefix(16) {
                let key = Int64(current) << 32 | Int64(layer.id)
                let next: Int
                if let found = index[key] {
                    next = found
                } else {
                    // Crafted captures could otherwise nest tunnels in endless combinations.
                    guard nodes.count < 4096 else { return }
                    next = nodes.count
                    nodes.append(Node(id: next, name: layer.name, abbrev: layer.abbrev))
                    nodes[current].children.append(next)
                    index[key] = next
                }
                if !counted.contains(next) {
                    nodes[next].packets += 1
                    nodes[next].bytes += bytes
                    counted.append(next)
                }
                current = next
            }
        }
    }
}
