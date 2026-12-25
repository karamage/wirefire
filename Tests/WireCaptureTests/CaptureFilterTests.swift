import Testing
@testable import WireCapture

@Suite struct CaptureFilterTests {
    @Test func validatesWithLibpcap() {
        #expect(CaptureFilter.problem(in: "tcp port 443 and host 1.1.1.1") == nil)
        #expect(CaptureFilter.problem(in: "  ") == nil)
        #expect(CaptureFilter.problem(in: "tcp.port == 443") != nil)
    }
}
