import Foundation

/// What to capture, and how to reach it. Turning a request into a command is pure, so it can be tested without privileges.
public struct CaptureRequest: Sendable, Hashable {
    public enum Source: Sendable, Hashable {
        /// Interfaces of this Mac. An empty list means all of them.
        case local(interfaces: [String])
        case ssh(SSHTarget)
        /// Any program that writes pcap or pcapng to its standard output.
        case command(path: String, arguments: [String])
    }

    public struct SSHTarget: Sendable, Hashable, Codable {
        /// `host`, `user@host`, or an alias from ~/.ssh/config.
        public var host: String
        public var port: Int?
        public var interface: String
        public var usesSudo: Bool

        public init(host: String, port: Int? = nil, interface: String = "any", usesSudo: Bool = true) {
            self.host = host
            self.port = port
            self.interface = interface
            self.usesSudo = usesSudo
        }
    }

    public var source: Source
    /// libpcap syntax. See `CaptureFilter`.
    public var filter: String

    public init(source: Source, filter: String = "") {
        self.source = source
        self.filter = filter.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

public enum CaptureError: LocalizedError, Equatable {
    case invalidInterface(String)
    case invalidHost(String)
    case invalidFilter(String)
    case canceled
    case failed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidInterface(let name): return "“\(name)” is not an interface name."
        case .invalidHost(let name): return "“\(name)” is not a host name. Use host or user@host."
        case .invalidFilter(let problem): return "The capture filter is not valid: \(problem)"
        case .canceled: return "The capture was canceled."
        case .failed(let message): return message
        }
    }
}

struct CaptureCommand: Equatable {
    var path: String
    var arguments: [String]
    var needsAdministrator = false
}

enum Shell {
    /// Quotes text so that a POSIX shell sees exactly one literal argument.
    static func quote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    /// Runs `"$@"` with its output sent to the Unix socket `$1`, and stops it when the socket closes.
    ///
    /// The privileged side only ever connects to a socket. It creates and opens no files, so nothing at a path the
    /// user controls can be overwritten as root. Because hanging up ends the capture, it cannot outlive the app
    /// even if the app crashes.
    static let relay = """
        set -o pipefail; s=$1; shift; \
        /bin/sh -c 'echo $$; exec "$@"' sh "$@" | { read p; /usr/bin/nc -U "$s"; kill "$p" 2>/dev/null; true; }
        """

    static func relayCommand(socket: String, _ command: CaptureCommand) -> String {
        (["/bin/sh", "-c", relay, "sh", socket, command.path] + command.arguments).map(quote).joined(separator: " ")
    }
}

extension CaptureRequest {
    static let tcpdump = "/usr/sbin/tcpdump"

    static func isInterfaceName(_ s: String) -> Bool {
        !s.isEmpty && s.utf8.count <= 32 && !s.hasPrefix("-")
            && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || [0x2D, 0x2E, 0x5F, 0x3A].contains($0) }
    }

    static func isHost(_ s: String) -> Bool {
        !s.isEmpty && s.utf8.count <= 255 && !s.hasPrefix("-") && !s.contains("@-")
            && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || [0x2D, 0x2E, 0x5F, 0x3A, 0x40, 0x5B, 0x5D, 0x25].contains($0) }
    }

    /// - Parameter canReadBPF: Whether this user may open /dev/bpf devices, as after installing Wireshark's ChmodBPF.
    func command(canReadBPF: Bool) throws -> CaptureCommand {
        var filterArguments: [String] = []
        if !filter.isEmpty {
            if let problem = CaptureFilter.problem(in: filter) { throw CaptureError.invalidFilter(problem) }
            // "--" keeps a filter that starts with "-" from being read as an option.
            filterArguments = ["--", filter]
        }
        switch source {
        case .local(let interfaces):
            for name in interfaces where !Self.isInterfaceName(name) { throw CaptureError.invalidInterface(name) }
            var arguments = ["-n", "-U", "-s", "0", "-B", "8192"]
            if canReadBPF, interfaces.count == 1 {
                arguments += ["-i", interfaces[0]]
            } else {
                // The pktap pseudo-interface reports the process behind every packet, and can combine interfaces.
                arguments += ["-i", "pktap," + (interfaces.isEmpty ? "all" : interfaces.joined(separator: ","))]
            }
            return CaptureCommand(path: Self.tcpdump, arguments: arguments + ["-w", "-"] + filterArguments,
                                  needsAdministrator: !(canReadBPF && interfaces.count == 1))
        case .ssh(let target):
            guard Self.isHost(target.host) else { throw CaptureError.invalidHost(target.host) }
            guard Self.isInterfaceName(target.interface) else { throw CaptureError.invalidInterface(target.interface) }
            // Without this, every captured packet would cause another one to carry it here.
            let ownTraffic = "not (tcp port \(target.port ?? 22))"
            let combined = filter.isEmpty ? ownTraffic : "(\(filter)) and \(ownTraffic)"
            let remote = (target.usesSudo ? ["sudo", "-n"] : []) + ["tcpdump", "-n", "-U", "-s", "0", "-i", target.interface, "-w", "-", combined]
            var arguments = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15"]
            if let port = target.port { arguments += ["-p", String(port)] }
            return CaptureCommand(path: "/usr/bin/ssh", arguments: arguments + ["--", target.host, remote.map(Shell.quote).joined(separator: " ")])
        case .command(let path, let arguments):
            return CaptureCommand(path: path, arguments: arguments)
        }
    }
}
