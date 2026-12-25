import Foundation
import os

public enum FieldType: Sendable, Equatable {
    /// A protocol node. Only its presence can be tested.
    case proto
    case uint
    /// Unsigned integer shown in hex, zero-padded to `width` digits.
    case hex(Int)
    case bool
    case string
    case bytes
    case ip
    case mac
    /// Nanoseconds, shown and compared as seconds.
    case duration
    case double

    public var label: String {
        switch self {
        case .proto: return "protocol"
        case .uint: return "number"
        case .hex: return "hex number"
        case .bool: return "boolean"
        case .string: return "text"
        case .bytes: return "bytes"
        case .ip: return "IP address"
        case .mac: return "MAC address"
        case .duration: return "seconds"
        case .double: return "decimal"
        }
    }
}

/// Describes one filterable field. Plain data without reference counting, because millions of nodes
/// carry one and filters run on every core at once.
public struct FieldDef: Sendable, Hashable {
    public let id: Int32
    private let abbrevStorage: StaticString
    private let nameStorage: StaticString
    public let type: FieldType
    /// Part of a protocol, such as `tls.record`, rather than a protocol of its own.
    let isDetail: Bool

    private static let nextID = OSAllocatedUnfairLock<Int32>(initialState: 0)

    init(_ abbrev: StaticString, _ name: StaticString, _ type: FieldType) {
        id = Self.nextID.withLock { $0 += 1; return $0 }
        abbrevStorage = abbrev
        nameStorage = name
        self.type = type
        isDetail = type != .proto || UnsafeBufferPointer(start: abbrev.utf8Start, count: abbrev.utf8CodeUnitCount).contains(0x2E)
    }

    /// Filter name, e.g. `tcp.srcport`.
    public var abbrev: String { "\(abbrevStorage)" }
    /// Human-readable name, e.g. `Source Port`.
    public var name: String { "\(nameStorage)" }

    public static func == (a: FieldDef, b: FieldDef) -> Bool { a.id == b.id }
    public func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

public enum FieldValue: Sendable, Equatable {
    /// Presence only: protocol nodes and `.bytes` fields, whose content is the node's byte range.
    case none
    case uint(UInt64)
    case bool(Bool)
    case string(String)
    case address(NetAddress)
    case duration(Int64)
    case double(Double)
}

/// One line of the detail tree, stored flat in depth-first order.
public struct FieldNode: Sendable {
    public enum Label: Sendable {
        /// "Name: value"
        case automatic
        /// "Name: value (note)"
        case note(String)
        /// Replaces the whole line.
        case text(String)
    }

    public let def: FieldDef
    public let value: FieldValue
    public var label: Label
    public let source: UInt8
    public let depth: Int16
    public let start: Int32
    public var length: Int32
    public var severity: Severity?

    public var range: Range<Int> { Int(start)..<Int(start) + Int(length) }
}

public enum Severity: Int, Sendable, Comparable, CaseIterable, Codable {
    case info, note, warning, error

    public static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }

    public var title: String {
        switch self {
        case .info: return "Info"
        case .note: return "Note"
        case .warning: return "Warning"
        case .error: return "Error"
        }
    }
}

/// A named buffer shown as a tab in the hex pane: the frame itself, reassembled, or decrypted data.
public struct ByteSource: Sendable {
    public let name: String
    public let bytes: [UInt8]
}

/// The fully decoded form of one packet.
public struct Dissection: Sendable {
    public var nodes: [FieldNode]
    public var sources: [ByteSource]

    public func bytes(of node: FieldNode) -> ArraySlice<UInt8> {
        let data = sources[Int(node.source)].bytes
        return data[node.range.clamped(to: 0..<data.count)]
    }

    public func text(of node: FieldNode) -> String {
        switch node.label {
        case .text(let s): return s
        case .automatic:
            if node.def.type == .proto { return node.def.name }
            return "\(node.def.name): \(valueText(of: node))"
        case .note(let s):
            return "\(node.def.name): \(valueText(of: node)) (\(s))"
        }
    }

    public func valueText(of node: FieldNode) -> String {
        switch node.value {
        case .none:
            let data = bytes(of: node)
            let shown = Hex.string(data.prefix(32))
            return data.count > 32 ? shown + "… (\(data.count) bytes)" : shown
        case .uint(let v):
            if case .hex(let width) = node.def.type { return Hex.value(v, width: width) }
            return String(v)
        case .bool(let v): return v ? "True" : "False"
        case .string(let s): return s
        case .address(let a): return a.description
        case .duration(let ns): return Format.duration(ns)
        case .double(let d): return String(format: "%.6g", d)
        }
    }

    /// A filter expression matching this node's value, for "Apply as Filter".
    public func filterExpression(for node: FieldNode) -> String {
        let name = node.def.abbrev
        switch node.value {
        case .none:
            if node.def.type == .proto || node.length == 0 { return name }
            // Long values are recognized by how they start, which keeps the filter readable.
            let value = bytes(of: node), limit = 32
            let subject = value.count > limit ? "\(name)[0:\(limit)]" : name
            return "\(subject) == \(Hex.string(value.prefix(limit), separator: ":"))"
        case .uint(let v):
            if case .hex(let width) = node.def.type { return "\(name) == \(Hex.value(v, width: width))" }
            return "\(name) == \(v)"
        case .bool(let v): return "\(name) == \(v ? 1 : 0)"
        case .string(let s):
            let escaped = s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            return "\(name) == \"\(escaped)\""
        case .address(let a): return "\(name) == \(a)"
        case .duration(let ns): return "\(name) == \(String(format: "%.9f", Double(ns) / 1e9))"
        case .double(let d): return "\(name) == \(d)"
        }
    }
}

public enum Format {
    public static func duration(_ ns: Int64) -> String {
        let magnitude = abs(ns)
        if magnitude < 1_000 { return "\(ns) ns" }
        if magnitude < 1_000_000 { return String(format: "%.1f µs", Double(ns) / 1e3) }
        if magnitude < 1_000_000_000 { return String(format: "%.2f ms", Double(ns) / 1e6) }
        if magnitude < 120_000_000_000 { return String(format: "%.3f s", Double(ns) / 1e9) }
        let s = Int(ns / 1_000_000_000)
        return s < 7200 ? "\(s / 60) min \(s % 60) s" : "\(s / 3600) h \(s % 3600 / 60) min"
    }

    public static func bytes(_ n: Int) -> String {
        if n < 1000 { return "\(n) B" }
        var value = Double(n) / 1000
        for unit in ["kB", "MB", "GB"] {
            if value < 999.5 { return String(format: value < 10 ? "%.2f %@" : "%.1f %@", value, unit) }
            value /= 1000
        }
        return String(format: "%.2f TB", value)
    }

    public static func rate(bitsPerSecond b: Double) -> String {
        if b < 1000 { return String(format: "%.0f bit/s", b) }
        if b < 1e6 { return String(format: "%.1f kbit/s", b / 1e3) }
        if b < 1e9 { return String(format: "%.1f Mbit/s", b / 1e6) }
        return String(format: "%.2f Gbit/s", b / 1e9)
    }
}
