import Darwin
import Foundation
import Testing
import WireCore
@testable import WireCapture

@Suite struct CaptureCommandTests {
    @Test func capturesLocallyWithProcessInformation() throws {
        let c = try CaptureRequest(source: .local(interfaces: ["en0"]), filter: "tcp port 443").command(canReadBPF: false)
        #expect(c.path == "/usr/sbin/tcpdump" && c.needsAdministrator)
        #expect(c.arguments == ["-n", "-U", "-s", "0", "-B", "8192", "-i", "pktap,en0", "-w", "-", "--", "tcp port 443"])
        #expect(try CaptureRequest(source: .local(interfaces: [])).command(canReadBPF: false).arguments.contains("pktap,all"))
    }

    @Test func needsNoAdministratorWithBPFAccess() throws {
        let c = try CaptureRequest(source: .local(interfaces: ["en0"])).command(canReadBPF: true)
        #expect(!c.needsAdministrator && c.arguments.contains("en0"))
    }

    @Test(arguments: ["en0;reboot", "-w/etc/passwd", "en0,all", "$(id)", "", "en 0", "en0\n"])
    func rejectsInterfaceNames(_ name: String) {
        #expect(throws: CaptureError.invalidInterface(name)) { try CaptureRequest(source: .local(interfaces: [name])).command(canReadBPF: false) }
    }

    @Test(arguments: ["-oProxyCommand=evil", "a b", "host;id", "user@-host", ""])
    func rejectsHosts(_ host: String) {
        #expect(throws: CaptureError.invalidHost(host)) { try CaptureRequest(source: .ssh(.init(host: host))).command(canReadBPF: false) }
    }

    @Test func excludesItsOwnTrafficOverSSH() throws {
        let c = try CaptureRequest(source: .ssh(.init(host: "root@router", port: 2222, interface: "eth0", usesSudo: false)), filter: "udp or arp").command(canReadBPF: false)
        #expect(!c.needsAdministrator)
        #expect(c.arguments.suffix(3) == ["--", "root@router", "'tcpdump' '-n' '-U' '-s' '0' '-i' 'eth0' '-w' '-' '(udp or arp) and not (tcp port 2222)'"])
    }

    @Test func rejectsBadFilters() {
        #expect(throws: CaptureError.self) { try CaptureRequest(source: .local(interfaces: ["en0"]), filter: "tcp.port == 1").command(canReadBPF: false) }
    }

    /// Whatever the filter holds, a shell must pass it on as one inert argument.
    @Test(arguments: ["a'b", "'; touch /tmp/x; '", "$(id) `id` \\ \"", "line\nbreak", "é ' ' "])
    func quotesForTheShell(_ text: String) throws {
        let p = Process(), out = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "/usr/bin/printf %s " + Shell.quote(text)]
        p.standardOutput = out
        try p.run()
        #expect(String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self) == text)
    }

    @Test func extractsTheReasonForAFailure() {
        #expect(LiveCapture.reason(in: "tcpdump: listening on en9\n0:158: execution error: tcpdump: en9: No such device exists (1)\n") == "tcpdump: en9: No such device exists (1)")
        #expect(LiveCapture.reason(in: "Permission denied (publickey).\n") == "Permission denied (publickey).")
        #expect(LiveCapture.reason(in: "5 packets captured\n0 packets dropped by kernel\n") == nil)
    }
}

/// Exercises the privileged route end to end, with a plain shell standing in for the administrator prompt.
@Suite struct LiveCaptureTests {
    private func fixture() -> String {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../WireCoreTests/Fixtures/h2.pcap").standardized.path
    }

    private func start(_ path: String, _ arguments: [String]) throws -> LiveCapture {
        try LiveCapture(CaptureRequest(source: .command(path: path, arguments: arguments)), forcesSocket: true) { shell in
            CaptureCommand(path: "/bin/sh", arguments: ["-c", shell])
        }
    }

    @Test func deliversEveryByteThroughTheSocket() async throws {
        let engine = CaptureEngine()
        for try await data in try start("/usr/sbin/tcpdump", ["-r", fixture(), "-U", "-w", "-"]).bytes { try await engine.append(data) }
        #expect(await engine.packetCount == 53)
    }

    @Test func capturesFromAPlainCommand() async throws {
        let engine = CaptureEngine()
        for try await data in try LiveCapture(CaptureRequest(source: .command(path: "/bin/cat", arguments: [fixture()]))).bytes { try await engine.append(data) }
        #expect(await engine.packetCount == 53)
    }

    @Test func reportsWhyTheCaptureFailed() async throws {
        await #expect(throws: CaptureError.failed("tcpdump: /nonexistent: No such file or directory")) {
            for try await _ in try start("/usr/sbin/tcpdump", ["-r", "/nonexistent", "-w", "-"]).bytes {}
        }
    }

    @Test func stoppingEndsASilentCapture() async throws {
        // The odd duration identifies the process this test started.
        let marker = "61.\(getpid())\(UInt32.random(in: 0...9999))"
        let live = try start("/bin/sh", ["-c", "echo x; exec /bin/sleep \(marker)"])
        var received = Data()
        for try await data in live.bytes {
            received += data
            live.stop()
        }
        #expect(received == Data("x\n".utf8))
        let ps = Process(), out = Pipe()
        ps.executableURL = URL(fileURLWithPath: "/usr/bin/pgrep")
        ps.arguments = ["-f", "^/bin/sleep \(marker)"]
        ps.standardOutput = out
        try ps.run()
        #expect(out.fileHandleForReading.readDataToEndOfFile().isEmpty, "the capture process outlived the capture")
    }

    @Test func stoppingBeforeAnythingArrivesEndsTheStream() async throws {
        let live = try start("/bin/sleep", ["61"])
        live.stop()
        for try await _ in live.bytes {}
    }
}

@Suite struct SystemTests {
    @Test func listsInterfaces() throws {
        let loopback = try #require(NetworkInterface.all().first { $0.name == "lo0" })
        #expect(loopback.isUp && loopback.kind == .loopback && loopback.addresses.contains("127.0.0.1"))
    }

    @Test func findsTheProcessBehindASocket() throws {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(s) }
        var a = sockaddr_in()
        a.sin_family = sa_family_t(AF_INET)
        a.sin_addr.s_addr = UInt32(0x7F00_0001).bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            _ = bind(s, $0, length)
            _ = listen(s, 1)
            _ = getsockname(s, $0, &length)
        } }
        let port = UInt16(bigEndian: a.sin_port)
        let entry = try #require(SocketEntry.all().first { $0.process.pid == getpid() && $0.local.port == port })
        #expect(entry.isListening && entry.transport == .tcp && entry.local.address == NetAddress(ip: "127.0.0.1"))
    }
}
