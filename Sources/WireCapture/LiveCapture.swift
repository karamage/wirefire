import Foundation
import os

/// A running capture that delivers a pcap or pcapng byte stream.
///
/// Wirefire itself never runs as root. When capturing needs privileges, macOS asks for an administrator and starts
/// Apple's own `/usr/sbin/tcpdump`, which hands the packets back through a private socket.
public final class LiveCapture: Sendable {
    /// Ends normally after `stop()`, or throws a `CaptureError`.
    public let bytes: AsyncThrowingStream<Data, any Error>
    private let worker: Worker

    public convenience init(_ request: CaptureRequest) throws {
        try self.init(request, elevate: Worker.askAdministrator)
    }

    /// Tests pass their own `elevate` to run the privileged path without privileges.
    init(_ request: CaptureRequest, forcesSocket: Bool = false, elevate: @escaping @Sendable (String) -> CaptureCommand) throws {
        var command = try request.command(canReadBPF: Self.canReadBPF)
        if forcesSocket { command.needsAdministrator = true }
        let (stream, continuation) = AsyncThrowingStream.makeStream(of: Data.self)
        bytes = stream
        worker = Worker(continuation)
        let worker = worker
        // Reading blocks, so it gets a thread of its own instead of one from the cooperative pool.
        Thread.detachNewThread { [command] in worker.run(command, elevate: elevate) }
        continuation.onTermination = { _ in worker.stop() }
    }

    /// Stops the capture. Packets that already arrived are still delivered.
    public func stop() { worker.stop() }

    /// Whether this user can capture without an administrator's password.
    public static var canReadBPF: Bool { access("/dev/bpf0", R_OK | W_OK) == 0 }
}

private final class Worker: Sendable {
    private struct State {
        var process: Process?
        var connection: Int32 = -1
        var isStopped = false
        var diagnostics = Data()
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let continuation: AsyncThrowingStream<Data, any Error>.Continuation

    init(_ continuation: AsyncThrowingStream<Data, any Error>.Continuation) { self.continuation = continuation }

    static func askAdministrator(_ shellCommand: String) -> CaptureCommand {
        CaptureCommand(path: "/usr/bin/osascript", arguments: [
            "-e", "on run argv",
            "-e", "do shell script (item 1 of argv) with prompt \"Wirefire wants to capture network traffic.\" with administrator privileges",
            "-e", "end run", shellCommand,
        ])
    }

    func stop() {
        state.withLock {
            guard !$0.isStopped else { return }
            $0.isStopped = true
            // Hanging up is what ends a privileged capture: a user may not signal root's processes.
            if $0.connection >= 0 { shutdown($0.connection, SHUT_RDWR) } else { $0.process?.terminate() }
        }
    }

    func run(_ command: CaptureCommand, elevate: (String) -> CaptureCommand) {
        do {
            if command.needsAdministrator { try runThroughSocket(command, elevate) } else { try runDirectly(command) }
            continuation.finish()
        } catch {
            continuation.finish(throwing: error)
        }
    }

    private func launch(_ command: CaptureCommand, output: Any) throws -> Process {
        let process = Process(), errors = Pipe()
        process.executableURL = URL(fileURLWithPath: command.path)
        process.arguments = command.arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = errors
        errors.fileHandleForReading.readabilityHandler = { [self] handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil }
            state.withLock { if $0.diagnostics.count < 64 << 10 { $0.diagnostics.append(data) } }
        }
        do { try process.run() } catch { throw CaptureError.failed("Could not start \(command.path): \(error.localizedDescription)") }
        state.withLock {
            $0.process = process
            if $0.isStopped { process.terminate() }
        }
        return process
    }

    private func runDirectly(_ command: CaptureCommand) throws {
        let output = Pipe()
        let process = try launch(command, output: output)
        forward(from: output.fileHandleForReading.fileDescriptor)
        try finish(process)
    }

    private func runThroughSocket(_ command: CaptureCommand, _ elevate: (String) -> CaptureCommand) throws {
        // mkdtemp creates the directory with mode 0700, so no other user can reach the socket.
        var template = Array((NSTemporaryDirectory() as NSString).appendingPathComponent("wf.XXXXXX").utf8CString)
        guard mkdtemp(&template) != nil else { throw CaptureError.failed("Could not create a temporary directory.") }
        let directory = template.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }, path = directory + "/s"
        defer {
            unlink(path)
            rmdir(directory)
        }
        let listener = try Self.listen(at: path)
        defer { close(listener) }

        let process = try launch(elevate(Shell.relayCommand(socket: path, command)), output: FileHandle.nullDevice)
        // The password prompt may stay open for as long as the user likes.
        var connection: Int32 = -1
        while connection < 0 {
            var waiter = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
            if poll(&waiter, 1, 200) > 0 {
                connection = accept(listener, nil, nil)
                var user = uid_t.max, group = gid_t.max
                if connection >= 0, getpeereid(connection, &user, &group) != 0 || (user != 0 && user != getuid()) {
                    close(connection)
                    connection = -1
                }
            } else if !process.isRunning {
                return try finish(process)
            }
        }
        let isStopped = state.withLock { [connection] in
            $0.connection = connection
            return $0.isStopped
        }
        if !isStopped { forward(from: connection) }
        state.withLock { $0.connection = -1 }
        close(connection)
        try finish(process)
    }

    private static func listen(at path: String) throws -> Int32 {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { throw CaptureError.failed("The temporary directory's path is too long.") }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let s = socket(AF_UNIX, SOCK_STREAM, 0)
        guard s >= 0 else { throw CaptureError.failed("Could not create a socket.") }
        let length = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, length) } }
        guard bound == 0, Darwin.listen(s, 1) == 0 else {
            close(s)
            throw CaptureError.failed("Could not listen on a socket: \(String(cString: strerror(errno)))")
        }
        return s
    }

    private func forward(from descriptor: Int32) {
        var buffer = [UInt8](repeating: 0, count: 256 << 10)
        while true {
            let n = read(descriptor, &buffer, buffer.count)
            if n < 0, errno == EINTR { continue }
            guard n > 0 else { return }
            continuation.yield(Data(buffer[..<n]))
        }
    }

    private func finish(_ process: Process) throws {
        process.waitUntilExit()
        let (isStopped, diagnostics) = state.withLock { ($0.isStopped, String(decoding: $0.diagnostics, as: UTF8.self)) }
        if isStopped || process.terminationStatus == 0 { return }
        if diagnostics.contains("(-128)") { throw CaptureError.canceled }
        throw CaptureError.failed(LiveCapture.reason(in: diagnostics) ?? "The capture ended unexpectedly (status \(process.terminationStatus)).")
    }
}

extension LiveCapture {
    /// Picks the line that explains a failure out of tcpdump's, ssh's, or osascript's chatter.
    static func reason(in diagnostics: String) -> String? {
        let noise = ["listening on", "packets captured", "packets received", "packets dropped", "data link type", "Terminated", "Done "]
        var line = diagnostics.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .last { l in !l.isEmpty && !noise.contains { l.contains($0) } }
        if let l = line, let marker = l.range(of: "execution error: ") { line = String(l[marker.upperBound...]) }
        return line
    }
}
