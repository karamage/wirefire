import Foundation
import WireCapture
import WireCore

let usage = """
    wirefire: network capture analysis

    USAGE
      wirefire read <file> [options]       Print packets
      wirefire stats <file> [options]      Print an overview, conversations, and findings
      wirefire http <file> [options]       Print HTTP requests
      wirefire capture [interface...]      Capture live; all interfaces if none is named
      wirefire interfaces                  List this Mac's interfaces
      wirefire connections                 List open sockets and their processes
      wirefire convert <in> <out>          Write matching packets to a .pcapng or .pcap file
      wirefire fields [text]               List filter fields

    OPTIONS
      -Y, --filter <expr>    Display filter in Wireshark syntax, e.g. 'tcp.port == 443 && tls'
      -k, --keylog <file>    TLS secrets in SSLKEYLOGFILE format
      -c, --count <n>        Stop after n packets
      -f, --capture <expr>   Capture filter in libpcap syntax, e.g. 'tcp port 443' (capture only)
          --ssh <host>       Capture on another machine with its tcpdump (capture only)
      -w, --write <file>     Also save what was captured (capture only)
      -V, --verbose          Print every decoded field
      -x, --hex              Print packet bytes (with -V)
          --json             Print one JSON object per packet
    """

struct UsageError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

struct Options {
    var positional = [String]()
    var filter: String?
    var keyLog: String?
    var count = Int.max
    var captureFilter = "", sshHost: String?, output: String?
    var isVerbose = false, showsHex = false, isJSON = false

    init(_ arguments: [String]) throws {
        var i = 0
        func value(_ name: String) throws -> String {
            i += 1
            guard i < arguments.count else { throw UsageError("\(name) needs a value.") }
            return arguments[i]
        }
        while i < arguments.count {
            let a = arguments[i]
            switch a {
            case "-Y", "--filter": filter = try value(a)
            case "-k", "--keylog": keyLog = try value(a)
            case "-f", "--capture": captureFilter = try value(a)
            case "--ssh": sshHost = try value(a)
            case "-w", "--write": output = try value(a)
            case "-c", "--count":
                guard let n = Int(try value(a)), n > 0 else { throw UsageError("\(a) needs a positive number.") }
                count = n
            case "-V", "--verbose": isVerbose = true
            case "-x", "--hex": showsHex = true
            case "--json": isJSON = true
            default:
                guard !a.hasPrefix("-") else { throw UsageError("Unknown option \(a).") }
                positional.append(a)
            }
            i += 1
        }
    }

    func load() async throws -> CaptureSnapshot {
        guard let path = positional.first else { throw UsageError("Name a capture file.") }
        let keys = try keyLog.map { try TLSKeyLog(contentsOf: URL(fileURLWithPath: $0)) } ?? TLSKeyLog()
        let engine = CaptureEngine(keyLog: keys)
        if let problem = try await engine.load(URL(fileURLWithPath: path)) { warn(problem.localizedDescription) }
        return await engine.snapshot()
    }

    func selection(_ s: CaptureSnapshot) async throws -> [Int] {
        guard let filter else { return Array(s.packets.indices.prefix(count)) }
        return Array(try await DisplayFilter(filter).indexes(in: s, range: 0..<s.packets.count).prefix(count))
    }
}

func warn(_ text: String) { FileHandle.standardError.write(Data("wirefire: \(text)\n".utf8)) }

func pad(_ s: String, _ n: Int) -> String { s.count >= n ? s : s + String(repeating: " ", count: n - s.count) }

func show(_ r: PacketRecord, _ s: CaptureSnapshot, _ o: Options) throws {
    if o.isJSON {
        print(try PacketExport.json(r, in: s))
    } else if o.isVerbose {
        print(PacketExport.detailText(r, in: s, hex: o.showsHex))
    } else {
        print(PacketExport.summaryLine(r, in: s))
    }
}

func read(_ o: Options) async throws {
    let s = try await o.load()
    for i in try await o.selection(s) { try show(s.packets[i], s, o) }
}

func capture(_ o: Options) async throws {
    let filter = try o.filter.map { try DisplayFilter($0) }
    let source: CaptureRequest.Source
    if let host = o.sshHost {
        source = .ssh(.init(host: host, interface: o.positional.first ?? "any"))
    } else {
        source = .local(interfaces: o.positional)
    }
    let live = try LiveCapture(CaptureRequest(source: source, filter: o.captureFilter))
    // Ctrl-C ends the capture instead of the program, so the file still gets written.
    signal(SIGINT, SIG_IGN)
    let interrupt = DispatchSource.makeSignalSource(signal: SIGINT)
    interrupt.setEventHandler { live.stop() }
    interrupt.resume()
    let lookup = ProcessLookup()
    let keys = try o.keyLog.map { try TLSKeyLog(contentsOf: URL(fileURLWithPath: $0)) } ?? TLSKeyLog()
    let isLocal = o.sshHost == nil
    let engine = CaptureEngine(keyLog: keys) { isLocal ? lookup.process(for: $0) : nil }
    var seen = 0, shown = 0
    for try await data in live.bytes {
        try await engine.append(data)
        let s = await engine.snapshot()
        let range = seen..<s.packets.count
        seen = range.upperBound
        let matches = if let filter { await filter.indexes(in: s, range: range) } else { Array(range) }
        for i in matches where shown < o.count {
            try show(s.packets[i], s, o)
            shown += 1
        }
        if shown >= o.count { live.stop() }
    }
    if let output = o.output {
        let url = URL(fileURLWithPath: output), s = await engine.snapshot()
        try CaptureWriter.write(s, format: url.pathExtension.lowercased() == "pcap" ? .pcap : .pcapng, to: url)
        warn("wrote \(s.packets.count) packets to \(output)")
    }
}

func interfaces() {
    for i in NetworkInterface.all() {
        print(pad(i.name, 10) + pad(i.displayName ?? "", 26) + pad(i.isUp ? "up" : "down", 6) + i.addresses.joined(separator: ", "))
    }
}

func connections() {
    for e in SocketEntry.all() {
        let remote = e.remote.port == 0 ? "" : " → \(e.remote)"
        print(pad(e.process.name, 28) + pad("\(e.process.pid)", 8) + pad(e.transport.title, 5) + pad(e.state ?? "", 14) + "\(e.local)\(remote)")
    }
}

func stats(_ o: Options) async throws {
    let s = try await o.load()
    guard let first = s.packets.first, let last = s.packets.last else { return print("No packets.") }
    let bytes = s.hierarchy.root.bytes
    print("\(s.packets.count) packets, \(Format.bytes(bytes)), \(Format.duration(last.time - first.time))\n\nPROTOCOLS")
    func tree(_ id: Int, _ depth: Int) {
        let n = s.hierarchy.nodes[id]
        print("  " + pad(String(repeating: "  ", count: depth) + n.abbrev, 32) + pad("\(n.packets)", 10) + Format.bytes(n.bytes))
        for child in n.children.sorted(by: { s.hierarchy.nodes[$0].packets > s.hierarchy.nodes[$1].packets }) { tree(child, depth + 1) }
    }
    tree(0, 0)
    print("\nTOP CONVERSATIONS")
    for f in s.flows.sorted(by: { $0.totalBytes > $1.totalBytes }).prefix(20) {
        print("  \(pad(f.proto.rawValue, 11)) \(f.a) → \(f.b)\(f.host.map { " (\($0))" } ?? "")  \(f.totalPackets) packets, \(Format.bytes(f.totalBytes))\(f.initialRTT.map { ", RTT \(Format.duration($0))" } ?? "")\(s.process(of: f).map { ", \($0.name)" } ?? "")")
    }
    if !s.tls.isEmpty {
        print("\nTLS SESSIONS")
        for t in s.tls.prefix(50) {
            print("  \(t.serverName ?? "?")  \(t.version ?? "?")  \(t.cipherSuite ?? "?")  ALPN \(t.alpn ?? "-")  \(t.ja4 ?? "")\(t.isDecrypted ? "  decrypted" : "")")
        }
    }
    print("\nFINDINGS")
    if s.findings.isEmpty { print("  None") }
    for f in s.findings {
        print("  [\(f.kind.severity.title)] \(f.kind.title): \(f.count)")
        for x in f.occurrences.prefix(3) { print("      #\(x.frame) \(x.text)") }
    }
}

func http(_ o: Options) async throws {
    let s = try await o.load()
    for t in s.http.prefix(o.count) {
        let time = t.end.map { Format.duration($0 - t.start) } ?? "pending"
        print("#\(t.requestFrame) \(t.method) \(t.url) → \(t.status.map(String.init) ?? "-") \(t.contentType ?? "") \(Format.bytes(t.responseBody.size)) \(time)")
        if o.isVerbose {
            print(t.curlCommand)
            print(FollowedStream.text(t.decodedResponseBody))
        }
    }
}

func convert(_ o: Options) async throws {
    guard o.positional.count == 2 else { throw UsageError("convert needs an input and an output file.") }
    let s = try await o.load(), out = URL(fileURLWithPath: o.positional[1])
    let numbers = try await o.selection(s).map { UInt32($0 + 1) }
    let format: CaptureWriter.Format = out.pathExtension.lowercased() == "pcap" ? .pcap : .pcapng
    try CaptureWriter.write(s, packets: numbers, format: format, includeSecrets: o.keyLog != nil, to: out)
    warn("wrote \(numbers.count) packets to \(out.path)")
}

func fields(_ o: Options) {
    let all = FieldRegistry.shared
    if let text = o.positional.first {
        for f in all.suggestions(for: text, limit: 200) { print(pad(f.name, 46) + pad(f.type.label, 14) + f.detail) }
    } else {
        for f in all.fields { print(pad(f.abbrev, 46) + pad(f.type.label, 14) + f.name) }
    }
}

setlinebuf(stdout)
signal(SIGPIPE, SIG_DFL)
let arguments = Array(CommandLine.arguments.dropFirst())
do {
    guard let command = arguments.first, !["-h", "--help", "help"].contains(command) else { print(usage); exit(0) }
    let options = try Options(Array(arguments.dropFirst()))
    switch command {
    case "read": try await read(options)
    case "stats": try await stats(options)
    case "http": try await http(options)
    case "capture": try await capture(options)
    case "interfaces": interfaces()
    case "connections": connections()
    case "convert": try await convert(options)
    case "fields": fields(options)
    default: throw UsageError("Unknown command \(command). Run wirefire --help.")
    }
} catch {
    warn(error.localizedDescription)
    exit(error is UsageError ? 64 : 1)
}
