import Foundation

struct FilterToken: Equatable {
    enum Kind: Equatable {
        case word(String), string(String)
        case and, or, not
        case compare(Comparison)
        case contains, matches, `in`
        case ampersand
        case leftParen, rightParen, leftBracket, rightBracket, leftBrace, rightBrace, comma
    }

    let kind: Kind
    let range: Range<Int>
}

enum FilterLexer {
    private static let keywords: [String: FilterToken.Kind] = [
        "and": .and, "or": .or, "not": .not, "eq": .compare(.equal), "ne": .compare(.notEqual), "gt": .compare(.greater),
        "lt": .compare(.less), "ge": .compare(.greaterOrEqual), "le": .compare(.lessOrEqual), "any_ne": .compare(.anyNotEqual),
        "contains": .contains, "matches": .matches, "in": .in, "bitwise_and": .ampersand,
    ]

    static func tokens(_ text: String) throws -> [FilterToken] {
        let c = Array(text)
        var out = [FilterToken](), i = 0
        func add(_ kind: FilterToken.Kind, _ n: Int) {
            out.append(FilterToken(kind: kind, range: i..<i + n))
            i += n
        }
        let pairs: [String: FilterToken.Kind] = [
            "&&": .and, "||": .or, "==": .compare(.equal), "!=": .compare(.notEqual), "~=": .compare(.anyNotEqual),
            ">=": .compare(.greaterOrEqual), "<=": .compare(.lessOrEqual),
        ]
        let singles: [Character: FilterToken.Kind] = [
            "!": .not, ">": .compare(.greater), "<": .compare(.less), "~": .matches, "&": .ampersand, "(": .leftParen, ")": .rightParen,
            "[": .leftBracket, "]": .rightBracket, "{": .leftBrace, "}": .rightBrace, ",": .comma,
        ]
        while i < c.count {
            if c[i].isWhitespace { i += 1; continue }
            if i + 1 < c.count, let kind = pairs[String(c[i...i + 1])] { add(kind, 2); continue }
            if c[i] == "\"" || (c[i] == "r" && i + 1 < c.count && c[i + 1] == "\"") {
                let start = i, isRaw = c[i] == "r"
                i += isRaw ? 2 : 1
                var s = ""
                while i < c.count, c[i] != "\"" {
                    if c[i] == "\\", !isRaw, i + 1 < c.count {
                        i += 1
                        // Unknown escapes stay as written so that "\d" works in regular expressions.
                        switch c[i] {
                        case "n": s += "\n"
                        case "r": s += "\r"
                        case "t": s += "\t"
                        case "0": s += "\0"
                        case "\"", "\\": s.append(c[i])
                        default: s += "\\"; s.append(c[i])
                        }
                    } else {
                        s.append(c[i])
                    }
                    i += 1
                }
                guard i < c.count else { throw FilterError(message: "The text is missing its closing quote.", range: start..<c.count) }
                i += 1
                out.append(FilterToken(kind: .string(s), range: start..<i))
                continue
            }
            if let kind = singles[c[i]] { add(kind, 1); continue }
            func isWord(_ ch: Character) -> Bool { ch.isLetter || ch.isNumber || "_.:/%-*".contains(ch) }
            guard isWord(c[i]) else {
                if c[i] == "=" { throw FilterError(message: "Use == to compare.", range: i..<i + 1) }
                throw FilterError(message: "Unexpected character “\(c[i])”.", range: i..<i + 1)
            }
            var end = i
            while end < c.count, isWord(c[end]) { end += 1 }
            let word = String(c[i..<end])
            add(keywords[word.lowercased()] ?? .word(word), end - i)
        }
        return out
    }
}

struct FilterParser {
    private let tokens: [FilterToken]
    private let length: Int
    private var position = 0
    private var depth = 0

    init(_ tokens: [FilterToken], length: Int) {
        self.tokens = tokens
        self.length = length
    }

    private var current: FilterToken? { position < tokens.count ? tokens[position] : nil }

    private func fail(_ message: String, _ token: FilterToken? = nil) -> FilterError {
        FilterError(message: message, range: (token ?? current)?.range ?? max(0, length - 1)..<max(1, length))
    }

    private mutating func accept(_ kind: FilterToken.Kind) -> Bool {
        guard current?.kind == kind else { return false }
        position += 1
        return true
    }

    private mutating func expect(_ kind: FilterToken.Kind, _ text: String) throws {
        guard accept(kind) else { throw fail("Expected “\(text)”.") }
    }

    mutating func parse() throws -> Expression {
        guard !tokens.isEmpty else { throw fail("The filter is empty.") }
        let e = try or()
        if let extra = current {
            throw fail(extra.kind == .rightParen ? "There is no matching “(”." : "Expected && or || here.")
        }
        return e
    }

    private mutating func or() throws -> Expression {
        var left = try and()
        while accept(.or) { left = .or(left, try and()) }
        return left
    }

    private mutating func and() throws -> Expression {
        var left = try unary()
        while accept(.and) { left = .and(left, try unary()) }
        return left
    }

    private mutating func unary() throws -> Expression {
        depth += 1
        defer { depth -= 1 }
        guard depth < 100 else { throw fail("The filter is nested too deeply.") }
        if accept(.not) { return .not(try unary()) }
        if accept(.leftParen) {
            let inner = try or()
            try expect(.rightParen, ")")
            return inner
        }
        return try relation()
    }

    private mutating func relation() throws -> Expression {
        let start = current
        let left = try operand()
        guard let token = current else { return .exists(left) }
        switch token.kind {
        case .compare(let op):
            position += 1
            // In "tcp.port == http" the word is a service, although http is a protocol too.
            if case .word(let name)? = current?.kind, FieldRegistry.shared.lookup(name) != nil, left.type != .string || name.contains("."),
               !(left.fields[0].abbrev.hasSuffix("port") && Self.services[name.lowercased()] != nil) {
                return .compareFields(left, op, try operand())
            }
            guard left.type != .proto else {
                throw fail("“\(left.fields[0].abbrev)” is a protocol. Test for it by name alone, or search it with contains.", start)
            }
            return .compare(left, op, try test(op, left))
        case .contains:
            position += 1
            return .test(left, .contains(try searchBytes()))
        case .matches:
            position += 1
            guard let t = current, case .string(let pattern) = t.kind else { throw fail("matches needs a quoted regular expression.") }
            position += 1
            do {
                return .test(left, .regex(.init(regex: try NSRegularExpression(pattern: pattern, options: .caseInsensitive))))
            } catch { throw fail("This regular expression is not valid.", t) }
        case .in:
            position += 1
            return .test(left, .any(try set(left)))
        case .ampersand:
            position += 1
            guard let t = current, case .word(let w) = t.kind, let bits = Self.integer(w) else { throw fail("& needs a number.") }
            position += 1
            return .test(left, .mask(bits))
        default: return .exists(left)
        }
    }

    private mutating func operand() throws -> Operand {
        guard let token = current else { throw fail("Something is missing at the end.") }
        guard case .word(let name) = token.kind else { throw fail("Expected a field name.", token) }
        position += 1
        if let function = Operand.Function(rawValue: name), accept(.leftParen) {
            var inner = try operand()
            guard inner.function == nil else { throw fail("Functions cannot be nested.", token) }
            try expect(.rightParen, ")")
            inner.function = function
            return inner
        }
        guard let fields = FieldRegistry.shared.lookup(name) else {
            var message = "There is no field named “\(name)”."
            if let near = FieldRegistry.shared.closest(to: name) {
                message += " Did you mean “\(near)”?"
            } else if !name.contains(".") {
                message += " To search packet contents, write: frame contains \"\(name)\""
            }
            throw fail(message, token)
        }
        var result = Operand(fields: fields)
        if accept(.leftBracket) { result.slice = try slice() }
        return result
    }

    /// `[i]`, `[i:n]`, `[i-j]`, `[i:]`, `[:n]`
    private mutating func slice() throws -> (Int, Int?) {
        guard let token = current, case .word(let w) = token.kind else { throw fail("Expected a byte range such as 0:4.") }
        position += 1
        try expect(.rightBracket, "]")
        if let i = Int(w) { return (i, 1) }
        if let colon = w.firstIndex(of: ":") {
            let a = w[..<colon], b = w[w.index(after: colon)...]
            let offset = a.isEmpty ? 0 : Int(a)
            if let offset, b.isEmpty { return (offset, nil) }
            if let offset, let n = Int(b), n > 0 { return (offset, n) }
        } else if let dash = w.dropFirst().firstIndex(of: "-"), let a = Int(w[..<dash]), let b = Int(w[w.index(after: dash)...]), b >= a {
            return (a, b - a + 1)
        }
        throw fail("“\(w)” is not a byte range. Use offset:length, such as 0:4.", token)
    }

    private mutating func searchBytes() throws -> [UInt8] {
        guard let token = current else { throw fail("contains needs text or bytes to look for.") }
        position += 1
        switch token.kind {
        case .string(let s): return Array(s.utf8)
        case .word(let w):
            if w.contains(":"), let bytes = Hex.bytes(w) { return bytes }
            return Array(w.utf8)
        default: throw fail("contains needs text or bytes to look for.", token)
        }
    }

    private mutating func set(_ left: Operand) throws -> [Test] {
        try expect(.leftBrace, "{")
        var tests = [Test]()
        while !accept(.rightBrace) {
            guard let token = current else { throw fail("The list is missing its closing “}”.") }
            // "80..90" arrives as one word.
            if case .word(let w) = token.kind, let dots = w.range(of: ".."), !w.contains("...") {
                position += 1
                let low = String(w[..<dots.lowerBound]), high = String(w[dots.upperBound...])
                tests.append(.range(try value(low, isQuoted: false, left, token), try value(high, isQuoted: false, left, token)))
            } else {
                tests.append(try test(.equal, left))
            }
            _ = accept(.comma)
        }
        guard !tests.isEmpty else { throw fail("The list is empty.") }
        return tests
    }

    /// Converts the literal at the cursor to the type of the field it is compared with.
    private mutating func test(_ op: Comparison, _ left: Operand) throws -> Test {
        guard let token = current else { throw fail("A value is missing after the comparison.") }
        let text: String, isQuoted: Bool
        switch token.kind {
        case .word(let w): (text, isQuoted) = (w, false)
        case .string(let s): (text, isQuoted) = (s, true)
        default: throw fail("Expected a value.", token)
        }
        position += 1
        if left.type == .ip, let slash = text.firstIndex(of: "/") {
            let prefix = Int(text[text.index(after: slash)...])
            guard let network = NetAddress(ip: String(text[..<slash])), let prefix,
                  case let maximum = { if case .v4 = network { return 32 } else { return 128 } }() as Int, (0...maximum).contains(prefix) else {
                throw fail("“\(text)” is not a network. Write it like 10.0.0.0/8.", token)
            }
            guard [.equal, .notEqual, .anyNotEqual].contains(op) else { throw fail("Networks can only be compared with == and !=.", token) }
            return .network(network, prefix: prefix)
        }
        return .value(op, try value(text, isQuoted: isQuoted, left, token))
    }

    private func value(_ text: String, isQuoted: Bool, _ left: Operand, _ token: FilterToken) throws -> FilterValue {
        let name = left.fields[0].abbrev
        switch left.type {
        case .proto: throw fail("“\(name)” is a protocol and has no value.", token)
        case .uint, .hex, .bool:
            if let n = Self.integer(text) { return .uint(n) }
            if left.type == .bool {
                if text.lowercased() == "true" { return .uint(1) }
                if text.lowercased() == "false" { return .uint(0) }
            }
            if let service = Self.services[text.lowercased()], name.hasSuffix("port") { return .uint(service) }
            throw fail("“\(name)” is a \(left.type.label), so “\(text)” cannot match it.", token)
        case .duration, .double:
            guard let n = Double(text) else { throw fail("“\(name)” is measured in \(left.type.label), so “\(text)” cannot match it.", token) }
            return .double(n)
        case .string: return .string(text)
        case .ip:
            guard let a = NetAddress(ip: text) else { throw fail("“\(text)” is not an IP address.\(isQuoted || text.contains(where: \.isLetter) ? " Use ip.host to match names." : "")", token) }
            return .address(a)
        case .mac:
            guard let a = NetAddress(mac: text) else { throw fail("“\(text)” is not a MAC address.", token) }
            return .address(a)
        case .bytes:
            if isQuoted { return .bytes(Array(text.utf8)) }
            guard let b = Hex.bytes(text.hasPrefix("0x") ? String(text.dropFirst(2)) : text) else {
                throw fail("“\(text)” is not a byte sequence. Write it like 0a:1b:2c, or put text in quotes.", token)
            }
            return .bytes(b)
        }
    }

    private static let services: [String: UInt64] = [
        "http": 80, "https": 443, "dns": 53, "domain": 53, "ssh": 22, "smtp": 25, "ftp": 21, "telnet": 23, "imap": 143, "pop3": 110,
        "ntp": 123, "snmp": 161, "ldap": 389, "mdns": 5353, "rdp": 3389, "mysql": 3306, "postgresql": 5432, "redis": 6379, "mqtt": 1883,
    ]

    static func integer(_ s: String) -> UInt64? {
        let lower = s.lowercased()
        if lower.hasPrefix("0x") { return UInt64(lower.dropFirst(2), radix: 16) }
        if lower.hasPrefix("0b") { return UInt64(lower.dropFirst(2), radix: 2) }
        return UInt64(lower)
    }
}
