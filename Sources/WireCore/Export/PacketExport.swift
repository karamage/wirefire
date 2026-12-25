import Foundation

/// Text forms of packets for other tools.
public enum PacketExport {
    public static func summaryLine(_ r: PacketRecord, in s: CaptureSnapshot) -> String {
        let time = String(format: "%.6f", Double(r.time - s.environment.startTime) / 1e9)
        func pad(_ x: String, _ n: Int) -> String { x.count >= n ? x : String(repeating: " ", count: n - x.count) + x }
        let process = s.process(of: r).map { " {\($0.name)}" } ?? ""
        return "\(pad("\(r.number)", 6)) \(pad(time, 12)) \(pad("\(r.source)", 15)) → \(r.destination)\(process) \(r.proto.rawValue) \(r.originalLength) \(r.info)"
    }

    /// The whole detail tree as indented text.
    public static func detailText(_ r: PacketRecord, in s: CaptureSnapshot, hex: Bool = false) -> String {
        let d = s.dissect(r)
        var out = d.nodes.map { String(repeating: "    ", count: Int($0.depth)) + d.text(of: $0) }.joined(separator: "\n") + "\n"
        if hex { out += "\n" + d.sources.map { "\($0.name) (\($0.bytes.count) bytes)\n" + HexDump.text($0.bytes) }.joined(separator: "\n") }
        return out
    }

    public static let csvHeader = "No.,Time,Source,Source Port,Destination,Destination Port,Protocol,Length,Process,Info\n"

    public static func csvRow(_ r: PacketRecord, in s: CaptureSnapshot) -> String {
        let fields = ["\(r.number)", String(format: "%.9f", Double(r.time - s.environment.startTime) / 1e9), "\(r.source)",
                      r.sourcePort == 0 ? "" : "\(r.sourcePort)", "\(r.destination)", r.destinationPort == 0 ? "" : "\(r.destinationPort)",
                      r.proto.rawValue, "\(r.originalLength)", s.process(of: r)?.name ?? "", r.info]
        return fields.map(csvField).joined(separator: ",") + "\n"
    }

    static func csvField(_ s: String) -> String {
        // A leading =, +, -, or @ would run as a formula in a spreadsheet, and packet contents are not trusted.
        let safe = s.first.map { "=+-@".contains($0) } == true ? "'" + s : s
        guard safe.contains(where: { $0 == "," || $0 == "\"" || $0.isNewline }) else { return safe }
        return "\"" + safe.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }

    /// One JSON object per packet, with every decoded field.
    public static func json(_ r: PacketRecord, in s: CaptureSnapshot, fields: Bool = true) throws -> String {
        var object: [String: Any] = [
            "number": r.number, "time": Double(r.time) / 1e9, "length": r.originalLength, "source": r.source.description,
            "destination": r.destination.description, "protocol": r.proto.rawValue, "info": r.info,
        ]
        if r.sourcePort != 0 || r.destinationPort != 0 {
            object["source_port"] = r.sourcePort
            object["destination_port"] = r.destinationPort
        }
        if let p = s.process(of: r) { object["process"] = ["name": p.name, "pid": p.pid] }
        if fields {
            let d = s.dissect(r)
            var values = [String: [Any]]()
            for node in d.nodes where node.def != F.meta.group {
                let value: Any
                switch node.value {
                case .none: value = node.def.type == .proto ? true : Hex.string(d.bytes(of: node).prefix(4096), separator: ":")
                case .uint(let v): value = v
                case .bool(let v): value = v
                case .string(let v): value = v
                case .address(let a): value = a.description
                case .duration(let ns): value = Double(ns) / 1e9
                case .double(let v): value = v
                }
                values[node.def.abbrev, default: []].append(value)
            }
            object["fields"] = values
        }
        return String(decoding: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]), as: UTF8.self)
    }

    public static func write(_ s: CaptureSnapshot, packets: [Int]?, to url: URL, header: String = "",
                             _ line: (PacketRecord) throws -> String) throws {
        guard FileManager.default.createFile(atPath: url.path, contents: Data(header.utf8)) else { throw CocoaError(.fileWriteNoPermission) }
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.seekToEnd()
        var buffer = ""
        for i in packets ?? Array(s.packets.indices) {
            buffer += try line(s.packets[i])
            if buffer.utf8.count > 1 << 20 {
                try handle.write(contentsOf: Data(buffer.utf8))
                buffer = ""
            }
        }
        try handle.write(contentsOf: Data(buffer.utf8))
    }
}
