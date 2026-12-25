import Foundation

public struct FilterError: LocalizedError, Equatable, Sendable {
    public let message: String
    /// Character offsets of the offending text.
    public let range: Range<Int>
    public var errorDescription: String? { message }
}

/// A compiled display filter in Wireshark's syntax.
///
/// Supports field presence, `==` `!=` `~=` `<` `<=` `>` `>=`, `contains`, `matches`, `in {a, b..c}`, bitwise `&`,
/// byte slices such as `eth.src[0:3]`, the functions `len` `count` `lower` `upper`, and `&&` `||` `!` with their
/// word forms.
public struct DisplayFilter: Sendable {
    public let text: String
    let root: Expression

    public init(_ text: String) throws {
        self.text = text
        var parser = FilterParser(try FilterLexer.tokens(text), length: text.count)
        root = try parser.parse()
    }

    public func matches(_ record: PacketRecord, in snapshot: CaptureSnapshot) -> Bool {
        if let quick = root.evaluate(record) { return quick }
        return snapshot.reader.withBytes(of: record) {
            root.evaluate(Dissector.fields(record, bytes: $0, environment: snapshot.environment))
        }
    }

    /// Indexes of matching packets within `range`, evaluated on all cores. Empty when cancelled.
    public func indexes(in snapshot: CaptureSnapshot, range: Range<Int>) async -> [Int] {
        let chunk = 2048
        let starts = Array(stride(from: range.lowerBound, to: range.upperBound, by: chunk))
        if starts.count <= 1 { return range.filter { matches(snapshot.packets[$0], in: snapshot) } }
        return await withTaskGroup(of: (Int, [Int]).self) { group in
            var next = 0, results = [[Int]](repeating: [], count: starts.count)
            func enqueue() {
                guard next < starts.count else { return }
                let i = next, start = starts[i], end = min(start + chunk, range.upperBound)
                next += 1
                group.addTask {
                    if Task.isCancelled { return (i, []) }
                    return (i, (start..<end).filter { matches(snapshot.packets[$0], in: snapshot) })
                }
            }
            for _ in 0..<ProcessInfo.processInfo.activeProcessorCount { enqueue() }
            for await (i, hits) in group {
                results[i] = hits
                enqueue()
            }
            return Task.isCancelled ? [] : results.flatMap { $0 }
        }
    }
}

// MARK: - Syntax tree

enum Comparison: Sendable { case equal, notEqual, anyNotEqual, less, lessOrEqual, greater, greaterOrEqual }

indirect enum Expression: Sendable {
    case or(Expression, Expression)
    case and(Expression, Expression)
    case not(Expression)
    case exists(Operand)
    case compare(Operand, Comparison, Test)
    case compareFields(Operand, Comparison, Operand)
    case test(Operand, Test)

    func evaluate(_ d: Dissection) -> Bool {
        switch self {
        case .or(let a, let b): return a.evaluate(d) || b.evaluate(d)
        case .and(let a, let b): return a.evaluate(d) && b.evaluate(d)
        case .not(let a): return !a.evaluate(d)
        case .exists(let o): return o.exists(in: d)
        case .test(let o, let t): return o.values(in: d).contains(where: t.matches)
        case .compare(let o, let op, let t):
            let values = o.values(in: d)
            // "!=" means no occurrence is equal; "~=" means at least one differs.
            if op == .notEqual { return !values.isEmpty && !values.contains(where: t.matches) }
            if op == .anyNotEqual { return values.contains { !t.matches($0) } }
            return values.contains(where: t.matches)
        case .compareFields(let a, let op, let b):
            let x = a.values(in: d), y = b.values(in: d)
            guard !x.isEmpty, !y.isEmpty else { return false }
            if op == .notEqual { return !x.contains { l in y.contains { l == $0 } } }
            return x.contains { l in y.contains { op.holds(l, $0) } }
        }
    }

    /// Answers from the record alone where that is certain, which avoids dissecting the packet again.
    func evaluate(_ r: PacketRecord) -> Bool? {
        switch self {
        case .or(let a, let b):
            let x = a.evaluate(r), y = b.evaluate(r)
            if x == true || y == true { return true }
            return x == false && y == false ? false : nil
        case .and(let a, let b):
            let x = a.evaluate(r), y = b.evaluate(r)
            if x == false || y == false { return false }
            return x == true && y == true ? true : nil
        case .not(let a): return a.evaluate(r).map { !$0 }
        case .compare(let o, let op, let t):
            guard let value = o.recordValue(r) else { return nil }
            let hit = t.matches(value)
            return op == .notEqual || op == .anyNotEqual ? !hit : hit
        case .test(let o, let t): return o.recordValue(r).map(t.matches)
        case .exists, .compareFields: return nil
        }
    }
}

enum FilterValue: Sendable, Equatable {
    case uint(UInt64)
    case double(Double)
    case string(String)
    case address(NetAddress)
    case bytes([UInt8])
}

extension Comparison {
    func holds(_ a: FilterValue, _ b: FilterValue) -> Bool {
        func order<T: Comparable>(_ x: T, _ y: T) -> Bool {
            switch self {
            case .equal: return x == y
            case .notEqual, .anyNotEqual: return x != y
            case .less: return x < y
            case .lessOrEqual: return x <= y
            case .greater: return x > y
            case .greaterOrEqual: return x >= y
            }
        }
        switch (a, b) {
        case (.uint(let x), .uint(let y)): return order(x, y)
        case (.uint(let x), .double(let y)): return order(Double(x), y)
        case (.double(let x), .uint(let y)): return order(x, Double(y))
        case (.double(let x), .double(let y)): return order(x, y)
        case (.string(let x), .string(let y)): return order(x, y)
        case (.address(let x), .address(let y)):
            if x == y { return self == .equal || self == .lessOrEqual || self == .greaterOrEqual }
            if self == .notEqual || self == .anyNotEqual { return true }
            guard self != .equal else { return false }
            return NetAddress.numericallyPrecedes(x, y) == (self == .less || self == .lessOrEqual)
        case (.bytes(let x), .bytes(let y)):
            if self == .equal { return x == y }
            if self == .notEqual || self == .anyNotEqual { return x != y }
            let precedes = x.lexicographicallyPrecedes(y)
            return x == y ? self == .lessOrEqual || self == .greaterOrEqual : precedes == (self == .less || self == .lessOrEqual)
        default: return self == .notEqual || self == .anyNotEqual
        }
    }
}

/// The right-hand side of a comparison, already converted to the field's type.
enum Test: Sendable {
    case value(Comparison, FilterValue)
    case network(NetAddress, prefix: Int)
    case contains([UInt8])
    case regex(Pattern)
    case mask(UInt64)
    case any([Test])
    case range(FilterValue, FilterValue)

    /// NSRegularExpression is documented as immutable and thread safe but not marked Sendable.
    struct Pattern: @unchecked Sendable { let regex: NSRegularExpression }

    func matches(_ v: FilterValue) -> Bool {
        switch self {
        case .value(let op, let target):
            // Inequalities are resolved by the caller, across all occurrences of the field.
            return (op == .notEqual || op == .anyNotEqual ? Comparison.equal : op).holds(v, target)
        case .network(let network, let prefix):
            guard case .address(let a) = v else { return false }
            switch (a, network) {
            case (.v4(let x), .v4(let y)): return prefix == 0 || (x ^ y) >> UInt32(32 - prefix) == 0
            case (.v6(let h1, let l1), .v6(let h2, let l2)):
                if prefix <= 64 { return prefix == 0 || (h1 ^ h2) >> UInt64(64 - prefix) == 0 }
                return h1 == h2 && (l1 ^ l2) >> UInt64(128 - prefix) == 0
            default: return false
            }
        case .contains(let needle):
            switch v {
            case .bytes(let b): return Self.find(needle, in: b)
            case .string(let s): return Self.find(needle, in: Array(s.utf8))
            case .address(let a): return Self.find(needle, in: Array(a.description.utf8))
            default: return false
            }
        case .regex(let pattern):
            let text: String
            switch v {
            case .string(let s): text = s
            case .bytes(let b): text = String(bytes: b, encoding: .isoLatin1) ?? ""
            case .address(let a): text = a.description
            case .uint(let n): text = String(n)
            case .double(let n): text = String(n)
            }
            return pattern.regex.firstMatch(in: text, range: NSRange(location: 0, length: text.utf16.count)) != nil
        case .mask(let bits):
            guard case .uint(let x) = v else { return false }
            return x & bits != 0
        case .any(let tests): return tests.contains { $0.matches(v) }
        case .range(let low, let high): return Comparison.greaterOrEqual.holds(v, low) && Comparison.lessOrEqual.holds(v, high)
        }
    }

    private static func find(_ needle: [UInt8], in hay: [UInt8]) -> Bool {
        guard !needle.isEmpty else { return true }
        return memmem(hay, hay.count, needle, needle.count) != nil
    }
}

struct Operand: Sendable {
    enum Function: String, Sendable { case len, count, lower, upper }

    var fields: [FieldDef]
    var function: Function?
    /// Offset and length; negative offsets count from the end, nil length means "to the end".
    var slice: (offset: Int, length: Int?)?

    /// The type comparisons use, after slices and functions.
    var type: FieldType {
        if function == .len || function == .count { return .uint }
        return slice == nil ? fields[0].type : .bytes
    }

    func exists(in d: Dissection) -> Bool {
        if slice != nil { return !values(in: d).isEmpty }
        return d.nodes.contains { node in fields.contains { $0.id == node.def.id } }
    }

    func values(in d: Dissection) -> [FilterValue] {
        var out = [FilterValue]()
        for node in d.nodes where fields.contains(where: { $0.id == node.def.id }) {
            if function == .count { out.append(.uint(1)); continue }
            var value = Self.value(node, d)
            if let slice {
                guard let bytes = Self.slice(Self.bytes(value), slice) else { continue }
                value = .bytes(bytes)
            }
            switch function {
            case .len: value = .uint(UInt64(Self.bytes(value).count))
            case .lower: if case .string(let s) = value { value = .string(s.lowercased()) }
            case .upper: if case .string(let s) = value { value = .string(s.uppercased()) }
            case .count, nil: break
            }
            out.append(value)
        }
        return function == .count ? [.uint(UInt64(out.count))] : out
    }

    private static func value(_ node: FieldNode, _ d: Dissection) -> FilterValue {
        switch node.value {
        case .uint(let v): return .uint(v)
        case .bool(let v): return .uint(v ? 1 : 0)
        case .string(let s): return .string(s)
        case .address(let a): return .address(a)
        case .duration(let ns): return .double(Double(ns) / 1e9)
        case .double(let v): return .double(v)
        case .none:
            guard node.def.type == .proto else { return .bytes(Array(d.bytes(of: node))) }
            // Searching a protocol searches everything from its header onwards.
            let all = d.sources[Int(node.source)].bytes
            return .bytes(Array(all[min(Int(node.start), all.count)...]))
        }
    }

    private static func bytes(_ v: FilterValue) -> [UInt8] {
        func big(_ x: UInt64, _ n: Int) -> [UInt8] { (0..<n).map { UInt8(truncatingIfNeeded: x >> UInt64(8 * (n - 1 - $0))) } }
        switch v {
        case .bytes(let b): return b
        case .string(let s): return Array(s.utf8)
        case .address(.v4(let a)): return big(UInt64(a), 4)
        case .address(.v6(let h, let l)): return big(h, 8) + big(l, 8)
        case .address(.mac(let m)): return big(m, 6)
        case .address(.none), .double: return []
        case .uint(let n): return big(n, n > 0xFFFF_FFFF ? 8 : n > 0xFFFF ? 4 : n > 0xFF ? 2 : 1)
        }
    }

    private static func slice(_ b: [UInt8], _ s: (offset: Int, length: Int?)) -> [UInt8]? {
        let start = s.offset < 0 ? b.count + s.offset : s.offset
        guard start >= 0, start < b.count else { return nil }
        guard let length = s.length else { return Array(b[start...]) }
        guard length > 0, length <= b.count - start else { return nil }
        return Array(b[start..<start + length])
    }

    /// The operand's value when the record stores it unambiguously.
    func recordValue(_ r: PacketRecord) -> FilterValue? {
        guard function == nil, slice == nil, fields.count == 1 else { return nil }
        switch fields[0] {
        case F.frame.number: return .uint(UInt64(r.number))
        case F.frame.length: return .uint(UInt64(r.originalLength))
        case F.frame.captured: return .uint(UInt64(r.capturedLength))
        case F.tcp.stream where !r.tcpFlags.isEmpty: return .uint(UInt64(max(0, r.stream)))
        default: return nil
        }
    }
}
