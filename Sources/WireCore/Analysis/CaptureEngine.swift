import Foundation

/// A consistent, immutable view of everything known about a capture at one moment.
public struct CaptureSnapshot: Sendable {
    public internal(set) var packets = PacketTable()
    public internal(set) var reader = ByteReader(chunks: [])
    public internal(set) var environment = DissectEnvironment()
    public internal(set) var flows: [FlowSummary] = []
    public internal(set) var http: [HTTPTransaction] = []
    public internal(set) var dns: [DNSTransaction] = []
    public internal(set) var tls: [TLSSession] = []
    public internal(set) var findings: [Finding] = []
    public internal(set) var hierarchy = ProtocolHierarchy()
    /// Names learned from captured DNS answers and TLS handshakes. Wirefire never looks anything up itself.
    public internal(set) var names: [NetAddress: String] = [:]
    public internal(set) var keyLog = TLSKeyLog()

    public init() {}

    public func dissect(_ record: PacketRecord) -> Dissection {
        reader.withBytes(of: record) { Dissector.dissect(record, bytes: $0, environment: environment) }
    }

    public func process(of record: PacketRecord) -> ProcessIdentity? { environment.processes[safe: Int(record.process)] }
    public func process(of flow: FlowSummary) -> ProcessIdentity? { environment.processes[safe: Int(flow.process)] }
}

/// Owns a capture: stores bytes, runs the ordered first pass, and hands out snapshots.
public actor CaptureEngine {
    private var parser = CaptureParser()
    private var tracker: Tracker
    private var packets = PacketTable()
    private var chunks: [ByteChunk] = []
    private var environment = DissectEnvironment()
    private var processIndex: [ProcessIdentity: Int32] = [:]
    /// Live stream bytes that do not yet form a whole record.
    private var pending: [UInt8] = []
    private let processLookup: (@Sendable (PacketRecord) -> ProcessIdentity?)?

    private static let chunkSize = 32 << 20

    /// - Parameter processLookup: Finds the local process behind a packet when the capture itself does not say.
    public init(keyLog: TLSKeyLog = TLSKeyLog(), processLookup: (@Sendable (PacketRecord) -> ProcessIdentity?)? = nil) {
        tracker = Tracker(keyLog: keyLog)
        self.processLookup = processLookup
        environment.links = tracker.links
    }

    public var packetCount: Int { packets.count }

    // MARK: Files

    /// Loads a file, reporting progress (0...1) with a snapshot after each batch.
    ///
    /// A damaged file is loaded up to the damage; the returned error describes what stopped the load.
    @discardableResult
    public func load(_ url: URL, progress: (@Sendable (Double, CaptureSnapshot) async -> Void)? = nil) async throws -> CaptureFileError? {
        var chunk = try ByteChunk.file(url)
        if chunk.used > 18, chunk.base.loadUnaligned(as: UInt16.self) == 0x8B1F {
            guard let data = Inflate.gzip(Array(UnsafeRawBufferPointer(start: chunk.base, count: chunk.used)), limit: 4 << 30) else {
                throw CaptureFileError.notACapture
            }
            chunk = try .bytes(data)
        }
        return try await ingest(chunk, progress)
    }

    @discardableResult
    public func load(bytes: [UInt8]) async throws -> CaptureFileError? { try await ingest(.bytes(bytes), nil) }

    private func ingest(_ chunk: ByteChunk, _ progress: (@Sendable (Double, CaptureSnapshot) async -> Void)?) async throws -> CaptureFileError? {
        chunks.append(chunk)
        let index = UInt32(chunks.count - 1), total = chunk.used
        var offset = 0, batch = 2_000
        while offset < total {
            try Task.checkCancellation()
            let next: Int
            do {
                next = try parser.parse(UnsafeRawBufferPointer(start: chunk.base, count: total), from: offset, limit: batch) {
                    handle($0) { (index, UInt64($0.offset)) }
                }
            } catch let error as CaptureFileError where packets.count > 0 {
                return error
            }
            if next == offset {
                if packets.count == 0, offset == 0 { throw CaptureFileError.notACapture }
                return .corrupt(offset: offset, "the last record is incomplete")
            }
            offset = next
            // Show something quickly, then spend less time on updates.
            batch = min(batch * 2, 100_000)
            if let progress { await progress(Double(offset) / Double(total), snapshot()) }
        }
        return nil
    }

    // MARK: Live streams

    /// Accepts the next piece of a live pcap or pcapng stream.
    public func append(_ data: Data) throws {
        pending.append(contentsOf: data)
        let buffer = pending
        let consumed = try buffer.withUnsafeBytes { raw in
            try parser.parse(raw, from: 0) { event in
                handle(event) { p in store(UnsafeRawBufferPointer(rebasing: raw[p.offset..<p.offset + p.capturedLength])) }
            }
        }
        pending.removeFirst(consumed)
    }

    private func store(_ bytes: UnsafeRawBufferPointer) -> (UInt32, UInt64) {
        if let last = chunks.last, last.capacity - last.used >= bytes.count {
            return (UInt32(chunks.count - 1), UInt64(last.append(bytes)))
        }
        // If scratch space runs out, keep the packet's metadata and drop its bytes.
        guard let chunk = try? ByteChunk.scratch(capacity: max(Self.chunkSize, bytes.count)) else { return (.max, 0) }
        chunks.append(chunk)
        return (UInt32(chunks.count - 1), UInt64(chunk.append(bytes)))
    }

    // MARK: First pass

    private func handle(_ event: CaptureEvent, _ place: (CaptureEvent.Packet) -> (UInt32, UInt64)) {
        switch event {
        case .interface(let i): environment.interfaces.append(i)
        case .keyLog(let text): tracker.keyLog.merge(text: text)
        case .name(let address, let name): tracker.learn(name, for: address)
        case .packet(let p):
            var r = PacketRecord()
            r.number = UInt32(packets.count + 1)
            r.time = p.time
            r.capturedLength = UInt32(p.capturedLength)
            r.originalLength = UInt32(clamping: p.originalLength)
            r.linkType = p.linkType
            r.interface = UInt16(clamping: p.interface)
            r.direction = p.direction
            (r.chunk, r.offset) = place(p)
            if r.chunk == .max {
                guard !chunks.isEmpty else { return }
                r.chunk = 0
                r.capturedLength = 0
            }
            if let process = p.process { r.process = index(of: process) }
            if let comment = p.comment { r.updateDetail { $0.comment = comment } }
            analyze(r)
        }
    }

    private func index(of process: ProcessIdentity) -> Int32 {
        if let known = processIndex[process] { return known }
        let new = Int32(environment.processes.count)
        environment.processes.append(process)
        processIndex[process] = new
        return new
    }

    private func analyze(_ record: PacketRecord) {
        if packets.isEmpty { environment.startTime = record.time }
        let context = DissectContext(mode: .summary, record: record, environment: environment, tracker: tracker)
        let chunk = chunks[Int(record.chunk)]
        Dissector.run(context, UnsafeRawBufferPointer(start: chunk.base + Int(record.offset), count: Int(record.capturedLength)))
        if context.record.process < 0, let processLookup, let process = processLookup(context.record) {
            context.record.process = index(of: process)
        }
        tracker.finish(context)
        packets.append(context.record)
    }

    // MARK: Results

    public func snapshot() -> CaptureSnapshot {
        var s = CaptureSnapshot()
        s.packets = packets
        s.reader = ByteReader(chunks: chunks)
        s.environment = environment
        s.environment.http = tracker.http
        s.environment.names = tracker.names
        s.flows = tracker.currentFlows()
        s.http = tracker.http
        s.dns = tracker.dns
        s.tls = tracker.tls
        s.findings = tracker.currentFindings()
        s.hierarchy = tracker.hierarchy
        s.names = tracker.names
        s.keyLog = tracker.keyLog
        return s
    }

    /// Runs the first pass again, for instance after TLS secrets became available.
    public func reanalyze(keyLog: TLSKeyLog) {
        var merged = tracker.keyLog
        merged.merge(keyLog)
        let old = packets
        tracker = Tracker(keyLog: merged)
        environment.links = tracker.links
        packets = PacketTable()
        for record in old {
            var r = PacketRecord()
            r.number = record.number
            r.time = record.time
            r.capturedLength = record.capturedLength
            r.originalLength = record.originalLength
            r.linkType = record.linkType
            r.interface = record.interface
            r.direction = record.direction
            r.process = record.process
            r.chunk = record.chunk
            r.offset = record.offset
            if let comment = record.detail?.comment { r.updateDetail { $0.comment = comment } }
            analyze(r)
        }
    }
}
