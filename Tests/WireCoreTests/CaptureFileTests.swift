import Foundation
import Testing
@testable import WireCore

@Suite struct CaptureFileTests {
    /// Written by Apple's own libpcap, in the format `tcpdump -i pktap` produces.
    @Test func readsAppleProcessInformation() async throws {
        let s = try await Fixture.load("apple-process-info.pcapng")
        #expect(s.packets.map { s.process(of: $0)?.name } == ["curl", "Safari"])
        // The second packet was sent by mDNSResponder on Safari's behalf.
        #expect(s.packets.map { s.process(of: $0)?.pid } == [42, 777])
        #expect(s.packets.allSatisfy { $0.direction == .outbound })
        #expect(try await s.frames(#"process.name == "Safari""#) == [2])
    }

    @Test func roundTripsThroughPcapng() async throws {
        let original = try await Fixture.load("tls13-chacha.pcap", keys: "tls13-chacha.keys")
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID()).pcapng")
        defer { try? FileManager.default.removeItem(at: url) }
        try CaptureWriter.write(original, format: .pcapng, includeSecrets: true, to: url)
        let engine = CaptureEngine()
        #expect(try await engine.load(url) == nil)
        let copy = await engine.snapshot()
        #expect(copy.packets.map(\.info) == original.packets.map(\.info))
        #expect(copy.packets.map(\.time) == original.packets.map(\.time))
        #expect(copy.http.count == 4, "embedded secrets decrypt the copy without a separate key log")
    }

    @Test func keepsProcessesWhenSaving() async throws {
        let original = try await Fixture.load("apple-process-info.pcapng")
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID()).pcapng")
        defer { try? FileManager.default.removeItem(at: url) }
        try CaptureWriter.write(original, packets: [2], format: .pcapng, to: url)
        let engine = CaptureEngine()
        try await engine.load(url)
        let s = await engine.snapshot()
        #expect(s.packets.count == 1 && s.process(of: s.packets[0])?.name == "Safari")
        #expect(s.packets[0].direction == .outbound)
    }

    @Test func liveStreamMatchesFileInAnyChunking() async throws {
        let data = try Data(contentsOf: Fixture.url("h2.pcap")), expected = try await Fixture.load("h2.pcap")
        for size in [1, 7, 1000, 65536] {
            let engine = CaptureEngine()
            for start in stride(from: 0, to: data.count, by: size) { try await engine.append(data[start..<min(start + size, data.count)]) }
            #expect(await engine.snapshot().packets.map(\.info) == expected.packets.map(\.info))
        }
    }

    @Test func loadsWhatPrecedesDamage() async throws {
        var bytes = Build.pcap([(0, Build.ethernet([0, 0])), (1, Build.ethernet([0, 0]))])
        bytes.removeLast(5)
        let engine = CaptureEngine()
        let problem = try await engine.load(bytes: bytes)
        #expect(await engine.packetCount == 1)
        guard case .corrupt = problem else { Issue.record("expected a corruption error, got \(String(describing: problem))"); return }
    }

    @Test func rejectsOtherFiles() async {
        await #expect(throws: CaptureFileError.notACapture) { try await CaptureEngine().load(bytes: Array("hello, this is plain text".utf8)) }
    }

    @Test func snapshotsAreIndependentOfLaterPackets() async throws {
        let engine = CaptureEngine()
        let bytes = Build.pcap((0..<5000).map { ($0, Build.ethernet(Build.ipv4("10.0.0.1", "10.0.0.2", proto: 17, Build.udp(1, 2, [UInt8($0 & 255)])))) })
        let record = 16 + 14 + 20 + 8 + 1
        try await engine.append(Data(bytes[..<(24 + record * 4100)]))
        let early = await engine.snapshot()
        try await engine.append(Data(bytes[(24 + record * 4100)...]))
        let late = await engine.snapshot()
        #expect(early.packets.count == 4100 && late.packets.count == 5000)
        #expect(late.packets.map(\.number) == Array(1...5000))
        #expect(late.reader.bytes(of: late.packets[4999]).last == UInt8(4999 & 255))
    }

    @Test func escapesSpreadsheetFormulas() {
        #expect(PacketExport.csvField("=cmd|' /C calc'!A0") == "'=cmd|' /C calc'!A0")
        #expect(PacketExport.csvField(#"a "b", c"#) == #""a ""b"", c""#)
    }
}
