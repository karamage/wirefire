import Foundation
import Testing
@testable import WireCore

@Suite struct DecryptionTests {
    /// The fixtures hold real client/server traffic, so each covers a full handshake, key switch, and record layer.
    @Test(arguments: ["tls13-aesgcm256", "tls13-chacha", "tls12-gcm", "tls12-cbc"])
    func decryptsHTTPOverTLS(_ name: String) async throws {
        let s = try await Fixture.load("\(name).pcap", keys: "\(name).keys")
        #expect(s.http.map(\.url) == ["gzip", "submit?x=1", "br", "fail"].map { "https://wirefire.test/\($0)" })
        #expect(s.http.map(\.status) == [200, 200, 200, 503])
        // gzip and Brotli bodies must decode to the same document.
        let json = String(decoding: s.http[0].decodedResponseBody, as: UTF8.self)
        #expect(json.hasPrefix(#"{"message":"hello from wirefire""#) && json.hasSuffix("]}"))
        #expect(s.http[2].decodedResponseBody == s.http[0].decodedResponseBody)
        #expect(s.http[1].requestBody.data == Array("name=value".utf8))
        #expect(s.tls.count == 1 && s.tls[0].isDecrypted && s.tls[0].serverName == "wirefire.test")
        #expect(s.tls[0].certificates.first?.names == ["wirefire.test", "api.wirefire.test"])
    }

    @Test func staysOpaqueWithoutKeys() async throws {
        let s = try await Fixture.load("tls13-aesgcm256.pcap")
        #expect(s.http.isEmpty)
        #expect(s.tls.count == 1 && !s.tls[0].isDecrypted)
        #expect(s.packets.allSatisfy { !$0.info.contains("Malformed") })
    }

    @Test func wrongKeysAreHarmless() async throws {
        let s = try await Fixture.load("tls13-aesgcm256.pcap", keys: "tls13-chacha.keys")
        #expect(s.http.isEmpty)
    }

    @Test func reanalysisAppliesLateKeys() async throws {
        let engine = CaptureEngine()
        try await engine.load(Fixture.url("tls12-gcm.pcap"))
        await engine.reanalyze(keyLog: try TLSKeyLog(contentsOf: Fixture.url("tls12-gcm.keys")))
        #expect(await engine.snapshot().http.count == 4)
    }

    @Test func decodesHTTP2() async throws {
        let s = try await Fixture.load("h2.pcap", keys: "h2.keys")
        #expect(s.http.map(\.path) == ["/data?page=1", "/data?page=2", "/upload"])
        #expect(s.http.map(\.status) == [200, 200, 201])
        #expect(s.http[2].requestBody.size == 40000)
        #expect(s.http[2].responseBody.data == Array("stored 40000".utf8))
        #expect(s.tls[0].alpn == "h2")
        #expect(try await s.frames(#"http2.headers.method == "POST""#).count == 1)
    }

    /// RFC 9001 Appendix A: the client's Initial carries a ClientHello for example.com.
    @Test func decryptsQUICInitials() async throws {
        let lines = try String(contentsOf: Fixture.url("rfc9001-initials.hex"), encoding: .utf8).split(separator: "\n").map { Hex.bytes(String($0))! }
        let s = try await Build.capture([
            (0, Build.ethernet(Build.ipv4("10.0.0.1", "10.0.0.2", proto: 17, Build.udp(5000, 443, lines[0])))),
            (9, Build.ethernet(Build.ipv4("10.0.0.2", "10.0.0.1", proto: 17, Build.udp(443, 5000, lines[1])))),
        ])
        #expect(s.packets[0].proto == .quic)
        #expect(s.packets[0].info == "Client Hello (SNI=example.com)")
        #expect(s.packets[1].info == "Server Hello")
        #expect(s.tls.first?.serverName == "example.com")
        #expect(s.tls.first?.isQUIC == true)
        #expect(s.values("tls.handshake.extensions_server_name", frame: 1) == ["example.com"])
    }

    /// The worked example in FoxIO's JA4 specification.
    @Test func computesJA4() throws {
        var body = Build.be16(0x0303) + [UInt8](repeating: 1, count: 32) + [0]
        let ciphers = [0x1A1A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x9C, 0x9D, 0x2F, 0x35]
        body += Build.be16(ciphers.count * 2) + ciphers.flatMap(Build.be16) + [1, 0]
        let signatures = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601].flatMap(Build.be16)
        let sni = Build.name("example.com").dropLast().dropFirst()
        let extensions: [(Int, [UInt8])] = [
            (0x2A2A, []), (0x1B, []), (0, Build.be16(sni.count + 3) + [0] + Build.be16(sni.count) + sni), (0x33, []),
            (0x10, Build.be16(12) + [2] + Array("h2".utf8) + [8] + Array("http/1.1".utf8)), (0x4469, []), (0x17, []), (0x2D, []),
            (0x0D, Build.be16(signatures.count) + signatures), (5, []), (0x23, []), (0x12, []), (0x2B, [4, 3, 4, 3, 3]), (0xFF01, []),
            (0x0B, []), (0x0A, []), (0x15, []),
        ]
        let packed = extensions.flatMap { Build.be16($0.0) + Build.be16($0.1.count) + $0.1 }
        body += Build.be16(packed.count) + packed
        let hello = try body.withUnsafeBytes { try ClientHello(ByteView($0)) }
        #expect(hello.ja4(isQUIC: false) == "t13d1516h2_8daaf6152771_e5627efa2ab1")
    }

    /// RFC 7541 Appendix C.4: Huffman-coded requests sharing one dynamic table.
    @Test func decodesHPACK() {
        var decoder = HPACKDecoder()
        let first = decoder.decode(Hex.bytes("828684418cf1e3c2e5f23a6ba0ab90f4ff")!)
        #expect(first == [HeaderField(":method", "GET"), HeaderField(":scheme", "http"), HeaderField(":path", "/"), HeaderField(":authority", "www.example.com")])
        let second = decoder.decode(Hex.bytes("828684be5886a8eb10649cbf")!)
        #expect(second.last == HeaderField("cache-control", "no-cache") && second.contains(HeaderField(":authority", "www.example.com")))
        let third = decoder.decode(Hex.bytes("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf")!)
        #expect(third.last == HeaderField("custom-key", "custom-value"))
    }
}
