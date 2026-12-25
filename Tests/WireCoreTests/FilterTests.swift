import Foundation
import Testing
@testable import WireCore

@Suite struct FilterTests {
    private func sample() async throws -> CaptureSnapshot {
        var t = Build.Conversation()
        t.handshake()
        t.client(30, seq: 101, ack: 501, [.psh, .ack], "GET /index.html HTTP/1.1\r\nHost: Example.com\r\n\r\n")
        t.server(40, seq: 501, ack: 148, [.psh, .ack], "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        t.packets.append((50, Build.ethernet(Build.ipv4("192.168.7.9", "8.8.8.8", proto: 17, Build.udp(5000, 53, Build.dnsQuery(7, "example.org"))))))
        return try await t.load()
    }

    @Test func suggestsFieldNames() {
        let registry = FieldRegistry.shared
        #expect(registry.closest(to: "tls.hand") == "tls.handshake")
        #expect(registry.closest(to: "tcp.prot") == "tcp.port")
        #expect(registry.closest(to: "zzzzzzzzzz") == nil)
        #expect(registry.suggestions(for: "", limit: .max).count >= registry.fields.count)
        #expect(registry.suggestions(for: "tcp.po", limit: 5).first?.name == "tcp.port")
    }

    @Test(arguments: [
        ("tcp", [1, 2, 3, 4, 5]), ("dns or http", [4, 5, 6]), ("!tcp", [6]), ("not (tcp and http)", [1, 2, 3, 6]),
        ("tcp.port == 80", [1, 2, 3, 4, 5]), ("tcp.dstport == http", [1, 3, 4]), ("tcp.port in {53, 79..81}", [1, 2, 3, 4, 5]),
        ("ip.addr == 10.0.0.0/24", [1, 2, 3, 4, 5]), ("ip.src == 192.168.0.0/16", [6]), ("ip.addr != 10.0.0.1", [6]), ("ip.addr ~= 10.0.0.1", [1, 2, 3, 4, 5, 6]),
        ("tcp.flags.syn == 1 && tcp.flags.ack == 0", [1]), ("tcp.flags.syn == true", [1, 2]), ("tcp.flags & 0x02", [1, 2]),
        (#"http.request.method == "GET""#, [4]), (#"http.host contains "ample""#, [4]), (#"http.host matches "^example\.COM$""#, [4]),
        ("http.response.code >= 400", [5]), (#"frame contains "index""#, [4]), ("frame contains 47:45:54", [4]), (#"tcp contains "Not Found""#, [5]),
        ("eth.src[0:3] == 02:00:00", [1, 2, 3, 4, 5, 6]), ("eth.src[-1] == 01", []), ("frame.number > 4", [5, 6]),
        ("len(http.host) == 11", [4]), (#"lower(http.host) == "example.com""#, [4]), ("count(ip.src) == 1", [1, 2, 3, 4, 5, 6]),
        ("ip.src == ip.dst", []), ("tcp.srcport > tcp.dstport", [1, 3, 4]), ("udp.port==53", [6]), ("tcp || udp && ip.src == 1.1.1.1", [1, 2, 3, 4, 5]),
        ("tcp.stream eq 0", [1, 2, 3, 4, 5]), ("frame.time_relative >= 0.04", [5, 6]),
    ])
    func selects(_ filter: String, _ expected: [Int]) async throws { #expect(try await sample().frames(filter) == expected) }

    @Test(arguments: [
        ("tcp.prot == 80", "tcp.port"), ("tcp.port == banana", "number"), ("ip.addr == 1.2.3", "not an IP address"), ("tcp.port = 80", "Use =="),
        ("(tcp", ")"), ("tcp)", "matching"), ("", "empty"), ("tcp and", "missing"), (#"http.host == "x"#, "closing quote"), ("google", "frame contains"),
        ("ip.addr == 10.0.0.0/40", "network"), ("tcp == 5", "protocol"), (#"http.host matches "(""#, "regular expression"), ("tcp.port in {}", "empty"),
        ("tcp udp", "&& or ||"), ("eth.src[a] == 1", "byte range"),
    ])
    func explainsMistakes(_ filter: String, _ hint: String) {
        do {
            _ = try DisplayFilter(filter)
            Issue.record("accepted \(filter)")
        } catch let error as FilterError {
            #expect(error.message.contains(hint), "\(error.message)")
            #expect(error.range.lowerBound >= 0 && error.range.upperBound <= max(1, filter.count))
        } catch { Issue.record("unexpected error \(error)") }
    }

    @Test func surviveNesting() { #expect(throws: FilterError.self) { try DisplayFilter(String(repeating: "(", count: 10_000) + "tcp") } }

    @Test func registryIsConsistent() {
        let names = FieldRegistry.shared.fields.map(\.abbrev)
        #expect(Set(names).count == names.count, "duplicate filter names")
        #expect(names.count > 400)
        #expect(FieldRegistry.shared.suggestions(for: "tcp.po").first?.name == "tcp.port")
    }

    /// "Apply as Filter" must always produce a filter that finds the packet it came from.
    @Test(arguments: ["h2", "tls12-gcm", "http1"])
    func generatedFiltersMatchTheirPacket(_ name: String) async throws {
        let s = try await Fixture.load("\(name).pcap", keys: name == "http1" ? nil : "\(name).keys")
        for r in s.packets {
            let d = s.dissect(r)
            for node in d.nodes where node.def != F.meta.group {
                let text = d.filterExpression(for: node)
                let filter = try DisplayFilter(text)
                #expect(filter.matches(r, in: s), "frame \(r.number): \(text)")
            }
        }
    }
}

@Suite struct RobustnessTests {
    /// Mutated packets must never crash a dissector. Set WIREFIRE_FUZZ to raise the number of rounds.
    @Test(arguments: 0..<8)
    func survivesCorruptedPackets(_ seed: Int) async throws {
        struct Random: RandomNumberGenerator {
            var state: UInt64
            mutating func next() -> UInt64 {
                state &+= 0x9E37_79B9_7F4A_7C15
                var z = state
                z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
                z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
                return z ^ (z >> 31)
            }
        }
        var random = Random(state: UInt64(seed + 1) &* 7919)
        let rounds = Int(ProcessInfo.processInfo.environment["WIREFIRE_FUZZ"] ?? "") ?? 6
        var corpus = [[UInt8]]()
        for name in ["h2.pcap", "http1.pcap", "tls12-gcm.pcap", "apple-process-info.pcapng"] {
            let s = try await Fixture.load(name)
            corpus += s.packets.map { s.reader.bytes(of: $0) }
        }
        let quic = try String(contentsOf: Fixture.url("rfc9001-initials.hex"), encoding: .utf8).split(separator: "\n").map { Hex.bytes(String($0))! }
        corpus.append(Build.ethernet(Build.ipv4("10.0.0.1", "10.0.0.2", proto: 17, Build.udp(5000, 443, quic[0]))))
        func noise() -> [UInt8] { (0..<80).map { _ in .random(in: 0...255, using: &random) } }
        // Random payloads on every port and protocol with a dissector.
        let udpPorts = [53, 5353, 5355, 137, 67, 546, 123, 161, 69, 514, 1812, 4789, 1900, 443, 3478, 51820, 5060, 20000]
        let tcpPorts = [21, 25, 110, 143, 23, 6667, 6379, 11211, 53, 179, 1883, 5432, 3306, 445, 389, 3389, 22, 80, 443]
        for port in udpPorts { corpus.append(Build.ethernet(Build.ipv4("10.0.0.1", "10.0.0.2", proto: 17, Build.udp(20000, port, noise())))) }
        for port in tcpPorts { corpus.append(Build.ethernet(Build.ipv4("10.0.0.1", "10.0.0.2", proto: 6, Build.tcp(5000, port, seq: 1, [.ack], noise())))) }
        for proto in [1, 2, 4, 41, 47, 50, 51, 58, 89, 112, 132] as [UInt8] { corpus.append(Build.ethernet(Build.ipv4("10.0.0.1", "10.0.0.2", proto: proto, noise()))) }
        for type in [0x0806, 0x86DD, 0x8100, 0x8847, 0x8863, 0x8864, 0x888E, 0x88CC, 40] { corpus.append(Build.ethernet(noise(), type: type)) }

        let linkTypes: [UInt32] = [1, 1, 1, 1, 0, 9, 101, 105, 108, 113, 127, 149, 258, 276]
        for _ in 0..<rounds {
            var packets = [(ms: Int, bytes: [UInt8])]()
            for (i, original) in corpus.enumerated() {
                var b = original
                for _ in 0..<Int.random(in: 1...6, using: &random) where !b.isEmpty {
                    let at = Int.random(in: 0..<b.count, using: &random)
                    switch Int.random(in: 0..<5, using: &random) {
                    case 0: b[at] = .random(in: 0...255, using: &random)
                    case 1: b[at] = [0, 0xFF, 0x7F, 0x80].randomElement(using: &random)!
                    case 2: b.removeLast(b.count - at)
                    case 3: b.insert(contentsOf: b[at...].prefix(8), at: at)
                    default: b[at] ^= 1 << UInt8.random(in: 0..<8, using: &random)
                    }
                }
                packets.append((i, b))
            }
            let s = try await Build.capture(packets, linkType: linkTypes.randomElement(using: &random)!)
            for r in s.packets {
                let d = s.dissect(r)
                for node in d.nodes { _ = d.text(of: node); _ = d.filterExpression(for: node) }
            }
            for flow in s.flows.prefix(40) { _ = FollowedStream.follow(flow, layer: .raw, in: s) }
        }
    }

    @Test(arguments: ["apple-process-info.pcapng", "http1.pcap"])
    func survivesCorruptedFiles(_ name: String) async throws {
        let original = Array(try Data(contentsOf: Fixture.url(name)))
        for at in stride(from: 0, to: min(original.count, 1200), by: 3) {
            for value in [0, 0xFF] as [UInt8] {
                var b = original
                b[at] = value
                _ = try? await CaptureEngine().load(bytes: b)
            }
        }
    }
}
