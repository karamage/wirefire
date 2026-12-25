import Foundation

/// Collects the output of the dissectors for one packet.
///
/// The same dissector code serves three purposes. `.summary` runs once per packet, in order, and fills
/// the packet-list columns while feeding the `Tracker`. `.fields` builds the values filters compare
/// against. `.full` adds display text and byte buffers for the detail pane. The latter two are
/// stateless: whatever depended on earlier packets was saved in the record.
final class DissectContext {
    enum Mode { case summary, fields, full }

    let mode: Mode
    let tracker: Tracker?
    let environment: DissectEnvironment
    var record: PacketRecord
    private(set) var nodes: [FieldNode] = []
    private(set) var sources: [ByteSource] = []
    /// Protocols from the outside in, for the hierarchy view. Splits when a packet carries several messages.
    private var layers: [FieldDef] = []
    private var finishedPaths: [[FieldDef]] = []
    var layerPaths: [[FieldDef]] { finishedPaths + [layers] }

    private var depth: Int16 = 0
    private var sourceIndex: UInt8 = 0
    /// Non-zero while decoding a packet quoted inside another one, such as an ICMP error's payload.
    private var quoteDepth = 0
    private(set) var nesting = 0
    private var hasApplicationInfo = false

    init(mode: Mode, record: PacketRecord, environment: DissectEnvironment, tracker: Tracker? = nil) {
        self.mode = mode
        self.record = record
        self.environment = environment
        self.tracker = tracker
        if mode != .summary { nodes.reserveCapacity(64) }
    }

    var isRecording: Bool { mode != .summary }
    var isQuoted: Bool { quoteDepth > 0 }
    var isTruncated: Bool { record.capturedLength < record.originalLength }

    // MARK: Tree

    func node(_ def: FieldDef, _ v: ByteView, _ offset: Int, _ length: Int, _ value: FieldValue,
              _ label: @autoclosure () -> FieldNode.Label = .automatic, severity: Severity? = nil) {
        guard mode != .summary else { return }
        nodes.append(FieldNode(
            def: def, value: value, label: mode == .full ? label() : .automatic, source: sourceIndex,
            depth: depth, start: Int32(clamping: v.start + offset), length: Int32(clamping: length), severity: severity
        ))
    }

    /// Adds a protocol node and nests everything `body` adds beneath it.
    func layer(_ def: FieldDef, _ v: ByteView, _ body: () throws -> Void) rethrows {
        try layer(def, v, nil, body)
    }

    func layer(_ def: FieldDef, _ v: ByteView, _ text: @autoclosure () throws -> String?,
               _ body: () throws -> Void) rethrows {
        if mode == .summary {
            if quoteDepth == 0, !def.isDetail, layers.last != def { layers.append(def) }
            return try body()
        }
        let title = mode == .full ? try text() : nil
        node(def, v, 0, v.count, .none, title.map { .text($0) } ?? .automatic)
        depth += 1
        defer { depth -= 1 }
        try body()
    }

    /// A heading that groups fields but is not itself filterable.
    func group(_ v: ByteView, _ offset: Int, _ length: Int, _ text: @autoclosure () -> String,
               _ body: () throws -> Void) rethrows {
        guard mode != .summary else { return try body() }
        node(F.meta.group, v, offset, length, .none, .text(text()))
        depth += 1
        defer { depth -= 1 }
        try body()
    }

    /// Fields computed by Wirefire rather than read from the wire. Shown in brackets.
    func generated(_ def: FieldDef, _ value: FieldValue, _ text: @autoclosure () -> String, severity: Severity? = nil) {
        guard mode != .summary else { return }
        nodes.append(FieldNode(def: def, value: value, label: mode == .full ? .text("[\(text())]") : .automatic,
                               source: sourceIndex, depth: depth, start: 0, length: 0, severity: severity))
    }

    /// Switches to another byte buffer, such as decrypted data, while `body` runs.
    func withSource(_ name: String, _ bytes: [UInt8], _ body: (ByteView) throws -> Void) rethrows {
        let previous = sourceIndex
        if mode != .summary, sources.count < 250 {            sources.append(ByteSource(name: name, bytes: bytes))
            sourceIndex = UInt8(sources.count - 1)
        }
        defer { sourceIndex = previous }
        try bytes.withUnsafeBytes { try body(ByteView($0)) }
    }

    /// Runs `body` for one of several messages in the packet, so the next one starts at the same level.
    func branch(_ body: () throws -> Void) rethrows {
        let saved = layers
        defer {
            if layers.count > saved.count { finishedPaths.append(layers) }
            layers = saved
        }
        try body()
    }

    // MARK: Typed readers

    @discardableResult
    func u8(_ d: FieldDef, _ v: ByteView, _ o: Int, _ note: (UInt8) -> String? = { _ in nil }) throws -> UInt8 {
        let x = try v.u8(o)
        node(d, v, o, 1, .uint(UInt64(x)), Self.label(note(x)))
        return x
    }

    @discardableResult
    func u16(_ d: FieldDef, _ v: ByteView, _ o: Int, _ note: (UInt16) -> String? = { _ in nil }) throws -> UInt16 {
        let x = try v.u16(o)
        node(d, v, o, 2, .uint(UInt64(x)), Self.label(note(x)))
        return x
    }

    @discardableResult
    func u24(_ d: FieldDef, _ v: ByteView, _ o: Int) throws -> UInt32 {
        let x = try v.u24(o)
        node(d, v, o, 3, .uint(UInt64(x)))
        return x
    }

    @discardableResult
    func u32(_ d: FieldDef, _ v: ByteView, _ o: Int, _ note: (UInt32) -> String? = { _ in nil }) throws -> UInt32 {
        let x = try v.u32(o)
        node(d, v, o, 4, .uint(UInt64(x)), Self.label(note(x)))
        return x
    }

    @discardableResult
    func uint(_ d: FieldDef, _ v: ByteView, _ o: Int, _ length: Int) throws -> UInt64 {
        let x = try v.uint(o, length)
        node(d, v, o, length, .uint(x))
        return x
    }

    func flag(_ d: FieldDef, _ v: ByteView, _ o: Int, _ on: Bool) { node(d, v, o, 1, .bool(on)) }

    @discardableResult
    func string(_ d: FieldDef, _ v: ByteView, _ o: Int, _ length: Int) throws -> String {
        let s = try v.string(o, length)
        node(d, v, o, length, .string(s))
        return s
    }

    func bytes(_ d: FieldDef, _ v: ByteView, _ o: Int, _ length: Int) throws {
        _ = try v.sub(o, length)
        node(d, v, o, length, .none)
    }

    @discardableResult
    func mac(_ d: FieldDef, _ v: ByteView, _ o: Int) throws -> NetAddress {
        let a = NetAddress.mac(try v.u48(o))
        node(d, v, o, 6, .address(a))
        return a
    }

    @discardableResult
    func ipv4(_ d: FieldDef, _ v: ByteView, _ o: Int) throws -> NetAddress {
        let a = NetAddress.v4(try v.u32(o))
        node(d, v, o, 4, .address(a))
        return a
    }

    @discardableResult
    func ipv6(_ d: FieldDef, _ v: ByteView, _ o: Int) throws -> NetAddress {
        let a = NetAddress.v6(try v.u64(o), try v.u64(o + 8))
        node(d, v, o, 16, .address(a))
        return a
    }

    private static func label(_ note: String?) -> FieldNode.Label { note.map { .note($0) } ?? .automatic }

    // MARK: Columns

    /// Sets the protocol and info columns, replacing what a lower layer put there.
    func summarize(_ proto: ProtocolID, _ info: @autoclosure () throws -> String) rethrows {
        guard mode == .summary, quoteDepth == 0 else { return }
        record.proto = proto
        record.info = try info()
    }

    /// Like `summarize`, but joins the descriptions when one packet carries several messages.
    func summarizeMessage(_ proto: ProtocolID, _ info: @autoclosure () throws -> String) rethrows {
        guard mode == .summary, quoteDepth == 0 else { return }
        if hasApplicationInfo {
            // TLS records wrapping HTTP: show the inner protocol, but never demote back to TLS.
            if proto != record.proto, proto == .tls { return }
            if proto != record.proto {
                record.info = try info()
            } else if record.info.utf8.count < 160 {
                record.info += ", "
                record.info += try info()
            }
        } else {
            record.info = try info()
            hasApplicationInfo = true
        }
        record.proto = proto
    }

    func appendInfo(_ text: @autoclosure () -> String) {
        guard mode == .summary, quoteDepth == 0 else { return }
        record.info += text()
    }

    func addresses(_ source: NetAddress, _ destination: NetAddress) {
        guard mode == .summary, quoteDepth == 0 else { return }
        record.source = source
        record.destination = destination
    }

    func raise(_ severity: Severity) {
        guard mode == .summary else { return }
        if (record.severity ?? .info) <= severity { record.severity = severity }
    }

    // MARK: Control

    /// Decodes a packet quoted by an error message. It adds fields but must not affect the columns or
    /// connection tracking, because it is not itself on the wire here.
    func quoted(_ body: () throws -> Void) rethrows {
        guard mode != .summary else { return }
        quoteDepth += 1
        defer { quoteDepth -= 1 }
        try body()
    }

    /// Runs the next dissector so that its failure is reported without discarding what is already decoded.
    func contain(_ name: @autoclosure () -> String, _ v: ByteView, _ body: () throws -> Void) {
        // Bounds recursion through nested tunnels in crafted packets.
        guard nesting < 24 else { return }
        nesting += 1
        defer { nesting -= 1 }
        let savedDepth = depth
        do {
            try body()
        } catch {
            depth = savedDepth
            // A quoted packet is cut short by design.
            if quoteDepth > 0 { return }
            if isTruncated {
                node(F.meta.truncated, v, 0, 0, .none, .text("[Packet cut short during capture: \(name())]"), severity: .note)
            } else {
                var reason = ""
                if case DissectionError.malformed(let why) = error { reason = " (\(why))" }
                node(F.meta.malformed, v, 0, v.count, .none, .text("[Malformed \(name())\(reason)]"), severity: .error)
                appendInfo(" [Malformed \(name())]")
                raise(.error)
                tracker?.noteMalformed(name(), self)
            }
        }
    }
}

/// Read-only context a stateless dissection needs besides the packet itself.
public struct DissectEnvironment: Sendable {
    public var interfaces: [CaptureInterface] = []
    public var processes: [ProcessIdentity] = []
    public var startTime: Int64 = 0
    /// Responses found after their request was already recorded.
    public var links: LinkTable?
    var http: [HTTPTransaction] = []
    var names: [NetAddress: String] = [:]

    public init() {}
}

/// Runs dissectors over captured packets.
public enum Dissector {
    /// Decodes a packet for display.
    public static func dissect(_ record: PacketRecord, bytes: UnsafeRawBufferPointer,
                               environment: DissectEnvironment) -> Dissection {
        let context = DissectContext(mode: .full, record: record, environment: environment)
        run(context, bytes)
        return Dissection(nodes: context.nodes, sources: context.sources)
    }

    /// Decodes a packet for filter evaluation: same nodes, no display text.
    static func fields(_ record: PacketRecord, bytes: UnsafeRawBufferPointer,
                       environment: DissectEnvironment) -> Dissection {
        let context = DissectContext(mode: .fields, record: record, environment: environment)
        run(context, bytes)
        return Dissection(nodes: context.nodes, sources: context.sources)
    }

    static func run(_ context: DissectContext, _ bytes: UnsafeRawBufferPointer) {
        if context.mode == .summary {
            decode(ByteView(bytes), context)
        } else {
            context.withSource("Frame", Array(bytes)) { decode($0, context) }
        }
    }

    private static func decode(_ v: ByteView, _ c: DissectContext) {
        FrameDissector.dissect(v, c)
        let type = c.record.linkType
        c.contain(LinkType.name(type), v) { try LinkDissector.dissect(v, linkType: type, c) }
    }
}
