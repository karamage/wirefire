import Foundation
import Testing
@testable import WireCore

@Suite struct TCPAnalysisTests {
    @Test func measuresHandshake() async throws {
        var t = Build.Conversation()
        t.handshake()
        let s = try await t.load()
        #expect(s.flows.count == 1)
        #expect(s.flows[0].initialRTT == 20_000_000)
        #expect(s.flows[0].state == .established)
        #expect(s.packets[1].detail?.ackRTT == 10_000_000)
        #expect(s.packets.map(\.relativeSequence) == [0, 0, 1])
    }

    @Test func classifiesRetransmissions() async throws {
        var t = Build.Conversation()
        t.handshake()
        t.client(30, seq: 101, ack: 501, "aaaa")
        t.client(500, seq: 101, ack: 501, "aaaa") // nothing acknowledged: a timeout
        t.server(510, seq: 501, ack: 105)
        t.client(900, seq: 101, ack: 501, "aaaa") // already acknowledged
        let s = try await t.load()
        #expect(s.packets[4].tcpAnalysis == .retransmission)
        #expect(s.packets[6].tcpAnalysis == .spuriousRetransmission)
        #expect(s.flows[0].retransmissions == 2)
        #expect(s.findings.first { $0.kind == .retransmissions }?.count == 2)
    }

    @Test func recognizesFastRetransmission() async throws {
        var t = Build.Conversation()
        t.handshake()
        t.client(30, seq: 101, ack: 501, "aaaa")
        t.client(31, seq: 109, ack: 501, "cccc") // 105..<109 is missing
        t.client(32, seq: 113, ack: 501, "dddd")
        for ms in [40, 41, 42, 43] { t.server(ms, seq: 501, ack: 105) }
        t.client(45, seq: 105, ack: 501, "bbbb")
        let s = try await t.load()
        #expect(s.packets[4].tcpAnalysis == .lostSegment)
        #expect(s.packets[7...9].map(\.tcpAnalysis) == [.duplicateAck, .duplicateAck, .duplicateAck])
        #expect(s.packets[9].detail?.duplicateAckNumber == 3)
        #expect(s.packets[10].tcpAnalysis == .fastRetransmission)
    }

    @Test func handlesSequenceWraparound() async throws {
        var t = Build.Conversation(port: 9999)
        t.client(0, seq: 0xFFFF_FFF0, .syn)
        t.server(1, seq: 500, ack: 0xFFFF_FFF1, [.syn, .ack])
        t.client(2, seq: 0xFFFF_FFF1, ack: 501, String(repeating: "x", count: 30))
        t.client(3, seq: 0x0F, ack: 501, "tail")
        let s = try await t.load()
        #expect(s.packets.allSatisfy { $0.tcpAnalysis.isEmpty })
        #expect(s.packets[3].relativeSequence == 31)
        let followed = FollowedStream.follow(s.flows[0], layer: .raw, in: s)
        #expect(followed.bytes(fromInitiator: true) == Array((String(repeating: "x", count: 30) + "tail").utf8))
    }

    @Test func appliesWindowScalingOnlyWhenBothSidesOfferIt() async throws {
        let scale: [UInt8] = [3, 3, 7, 1]
        for (serverOptions, expected) in [(scale, "128000"), ([], "1000")] {
            var t = Build.Conversation()
            t.client(0, seq: 100, .syn, options: scale)
            t.server(1, seq: 500, ack: 101, [.syn, .ack], options: serverOptions)
            t.client(2, seq: 101, ack: 501)
            #expect(try await t.load().values("tcp.window_size", frame: 3) == [expected])
        }
    }

    @Test func newConnectionOnReusedPortsIsSeparate() async throws {
        var t = Build.Conversation()
        t.handshake()
        t.client(9000, seq: 7000, .syn)
        t.client(12000, seq: 7000, .syn) // a retry of the same attempt
        let s = try await t.load()
        #expect(s.flows.count == 2)
        #expect(s.packets[4].tcpAnalysis == .retransmission)
    }

    @Test func explainsFailedConnections() async throws {
        var refused = Build.Conversation()
        refused.client(0, seq: 1, .syn)
        refused.server(1, seq: 0, ack: 2, [.rst, .ack])
        let a = try await refused.load()
        #expect(a.flows[0].state == .refused)
        #expect(a.findings.map(\.kind) == [.connectionRefused])

        var silent = Build.Conversation()
        for ms in [0, 1000, 3000, 7000] { silent.client(ms, seq: 1, .syn) }
        #expect(try await silent.load().findings.contains { $0.kind == .connectionUnanswered && $0.count == 1 })
    }

    @Test func reportsAttemptsNobodyAnswered() async throws {
        var t = Build.Conversation(port: 8443)
        t.client(0, seq: 100, .syn)
        t.client(1000, seq: 100, .syn)
        t.client(3000, seq: 100, .syn)
        t.client(7000, seq: 100, .syn)
        let s = try await t.load()
        #expect(s.flows.first?.state == .unanswered)
        #expect(s.findings.contains { $0.kind == .connectionUnanswered })
    }

    @Test func reassemblesOutOfOrderHTTP() async throws {
        var t = Build.Conversation()
        t.handshake()
        t.client(30, seq: 101, ack: 501, "GET /a HTTP/1.1\r\n")
        t.client(31, seq: 126, ack: 501, "\r\n\r\n")
        t.client(32, seq: 118, ack: 501, "Host: x\u{61}")
        let s = try await t.load()
        #expect(s.http.map(\.path) == ["/a"])
        #expect(s.http.first?.host == "xa")
        #expect(s.packets[5].info == "GET /a HTTP/1.1")
        #expect(s.values("tcp.segments", frame: 6) == ["4, 6, 5"])
    }

    @Test func recoversAfterPacketsMissingFromCapture() async throws {
        var t = Build.Conversation()
        t.handshake()
        t.client(30, seq: 101, ack: 501, "GET /lost HTTP/1.1\r\nHo")
        t.client(40, seq: 151, ack: 501, "GET /next HTTP/1.1\r\nHost: x\r\n\r\n")
        t.server(50, seq: 501, ack: 181) // the receiver has everything
        #expect(try await t.load().http.map(\.path) == ["/next"])
    }

    @Test func pairsPipelinedRequestsAndChunkedBodies() async throws {
        var t = Build.Conversation()
        t.handshake()
        let requests = "GET /1 HTTP/1.1\r\n\r\nHEAD /2 HTTP/1.1\r\n\r\nGET /3 HTTP/1.1\r\n\r\n"
        t.client(30, seq: 101, ack: 501, requests)
        t.server(40, seq: 501, ack: 200, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n"
            + "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno")
        let s = try await t.load()
        #expect(s.http.map(\.status) == [200, 200, 404])
        #expect(s.http.map { String(decoding: $0.responseBody.data, as: UTF8.self) } == ["abcde", "", "no"])
    }
}

@Suite struct ProtocolTests {
    private func dns(_ ms: Int, _ payload: [UInt8], reply: Bool = false) -> (ms: Int, bytes: [UInt8]) {
        (ms, Build.ethernet(reply ? Build.ipv4("8.8.8.8", "10.0.0.1", proto: 17, Build.udp(53, 5000, payload))
                                  : Build.ipv4("10.0.0.1", "8.8.8.8", proto: 17, Build.udp(5000, 53, payload))))
    }

    @Test func pairsDNS() async throws {
        let s = try await Build.capture([
            dns(0, Build.dnsQuery(7, "example.com")), dns(300, Build.dnsAnswer(7, "example.com", [93, 184, 216, 34]), reply: true),
            dns(400, Build.dnsQuery(8, "nope.invalid")), dns(410, Build.dnsAnswer(8, "nope.invalid", nil, rcode: 3), reply: true),
            dns(500, Build.dnsQuery(9, "silent.test")), dns(9000, Build.dnsQuery(10, "last.test")),
        ])
        #expect(s.dns[0].answers == ["93.184.216.34"] && s.dns[0].responseTime == 300_000_000)
        #expect(s.names[NetAddress(ip: "93.184.216.34")!] == "example.com")
        let kinds = Set(s.findings.map(\.kind))
        #expect(kinds == [.dnsSlow, .dnsNotFound, .dnsUnanswered])
        #expect(s.findings.first { $0.kind == .dnsUnanswered }?.count == 1)
        #expect(s.values("dns.response_in", frame: 1) == ["2"])
        #expect(try await s.frames("dns.time > 0.2") == [2])
    }

    @Test func findsMediaAnnouncedBySIP() async throws {
        let sdp = "v=0\r\nc=IN IP4 10.0.0.2\r\nm=audio 40000 RTP/AVP 0\r\n"
        let invite = "INVITE sip:bob@example.test SIP/2.0\r\nContent-Type: application/sdp\r\nContent-Length: \(sdp.utf8.count)\r\n\r\n" + sdp
        let rtp: [UInt8] = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7] + [UInt8](repeating: 0xFF, count: 160)
        func packet(_ from: Int, _ to: Int, _ payload: [UInt8]) -> [UInt8] {
            Build.ethernet(Build.ipv4("10.0.0.1", "10.0.0.2", proto: 17, Build.udp(from, to, payload)))
        }
        let s = try await Build.capture([(0, packet(5060, 5060, Array(invite.utf8))), (20, packet(30000, 40000, rtp)), (21, packet(30000, 41234, rtp))])
        #expect(try await DisplayFilter("rtp").indexes(in: s, range: 0..<2) == [1])
    }

    @Test func rejectsCompressionLoops() async throws {
        let payload: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1]
        let s = try await Build.capture([dns(0, payload)])
        #expect(s.packets[0].info.contains("Malformed DNS"))
    }

    @Test func reassemblesFragments() async throws {
        let datagram = Build.udp(5000, 53, Build.dnsQuery(7, "fragmented.example.com"))
        func fragment(_ range: Range<Int>, more: Bool) -> [UInt8] {
            Build.ethernet(Build.ipv4("10.0.0.1", "8.8.8.8", proto: 17, Array(datagram[range]), id: 99, fragment: range.lowerBound / 8 | (more ? 0x2000 : 0)))
        }
        // Last fragment first.
        let s = try await Build.capture([(0, fragment(16..<datagram.count, more: false)), (1, fragment(0..<16, more: true))])
        #expect(s.packets[1].proto == .dns)
        #expect(s.values("dns.qry.name", frame: 2) == ["fragmented.example.com"])
    }

    @Test func reportsPasswordsWithoutRepeatingThem() async throws {
        var ftp = Build.Conversation(port: 21)
        ftp.handshake()
        ftp.client(30, seq: 101, ack: 501, "PASS hunter2\r\n")
        let s = try await ftp.load()
        let finding = try #require(s.findings.first { $0.kind == .cleartextPassword })
        #expect(!finding.occurrences.contains { $0.text.contains("hunter2") })
        let http = try await Fixture.load("http1.pcap")
        #expect(http.findings.first { $0.kind == .cleartextPassword }?.occurrences.first?.text == "HTTP Basic authentication for user alice at plain.test")
    }

    @Test func detectsAddressConflicts() async throws {
        func reply(_ last: UInt8) -> [UInt8] {
            Build.ethernet([0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, last, 10, 0, 0, 9, 2, 0, 0, 0, 0, 1, 10, 0, 0, 1], type: 0x0806)
        }
        let s = try await Build.capture([(0, reply(5)), (1, reply(6))])
        #expect(s.packets[0].info == "10.0.0.9 is at 02:00:00:00:00:05")
        #expect(s.findings.map(\.kind) == [.duplicateAddress])
    }

    @Test func quotedPacketsDoNotAffectColumns() async throws {
        let original = Build.ipv4("10.0.0.1", "8.8.8.8", proto: 17, Build.udp(1234, 33434, [0, 0, 0, 0]))
        let s = try await Build.capture([(0, Build.ethernet(Build.ipv4("192.0.2.1", "10.0.0.1", proto: 1, [11, 0, 0, 0, 0, 0, 0, 0] + original)))])
        #expect(s.packets[0].proto == .icmp && s.packets[0].source == NetAddress(ip: "192.0.2.1"))
        #expect(s.packets[0].info == "Time-to-live exceeded for UDP 10.0.0.1:1234 → 8.8.8.8:33434")
        #expect(s.flows.count == 1)
        #expect(try await s.frames("ip.src == 10.0.0.1 && udp.dstport == 33434") == [1])
    }

    @Test func hierarchyCountsEachProtocolOncePerPacket() async throws {
        let h = try await Fixture.load("tls13-aesgcm256.pcap", keys: "tls13-aesgcm256.keys").hierarchy
        let tls = h.nodes.filter { $0.abbrev == "tls" }
        #expect(tls.count == 1)
        #expect(tls[0].packets <= h.root.packets)
        #expect(tls[0].children.map { h.nodes[$0].abbrev } == ["http"])
    }

    @Test func buildsCurlCommands() async throws {
        let s = try await Fixture.load("http1.pcap")
        #expect(s.http[1].curlCommand.contains("curl 'http://plain.test/submit' \\\n  -X 'POST'"))
        #expect(s.http[1].curlCommand.hasSuffix("--data-raw 'a=1'"))
    }

    @Test func curlCommandsTakeCapturedTextLiterally() async throws {
        var t = Build.Conversation()
        t.handshake()
        t.client(30, seq: 101, ack: 501, "GET /it's[1-9]{a,b} HTTP/1.1\r\nHost: h.test\r\n@/etc/hosts: x\r\nX-A: $(id)\r\n\r\n")
        let command = try #require(try await t.load().http.first?.curlCommand)
        #expect(command.hasPrefix("curl 'http://h.test/it'\\''s[1-9]{a,b}'"))
        #expect(command.contains("--globoff"))
        #expect(command.contains("-H 'X-A: $(id)'"))
        #expect(!command.contains("/etc/hosts"))
    }
}

@Suite struct AddressTests {
    @Test(arguments: [("2001:db8:0:0:0:0:0:1", "2001:db8::1"), ("::", "::"), ("::1", "::1"), ("fe80:0:0:1:0:0:0:1", "fe80:0:0:1::1"),
                      ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"), ("::ffff:1.2.3.4", "::ffff:1.2.3.4"), ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4")])
    func formatsIPv6(_ input: String, _ expected: String) { #expect(NetAddress(ip: input)?.description == expected) }

    @Test func classifiesPrivateRanges() {
        for a in ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "169.254.1.1", "fe80::1", "fd00::1", "::1"] { #expect(NetAddress(ip: a)!.isPrivate, "\(a)") }
        for a in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1"] { #expect(!NetAddress(ip: a)!.isPrivate, "\(a)") }
    }
}
