import Foundation

/// Secrets in NSS key log format, as written by browsers and curl when `SSLKEYLOGFILE` is set.
public struct TLSKeyLog: Sendable, Equatable {
    public enum Label: String, Sendable, CaseIterable {
        case masterSecret = "CLIENT_RANDOM"
        case clientHandshake = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"
        case serverHandshake = "SERVER_HANDSHAKE_TRAFFIC_SECRET"
        case clientTraffic = "CLIENT_TRAFFIC_SECRET_0"
        case serverTraffic = "SERVER_TRAFFIC_SECRET_0"
    }

    private struct Key: Hashable, Sendable { let label: Label; let clientRandom: [UInt8] }
    private var secrets: [Key: [UInt8]] = [:]

    public init() {}

    public init(text: String) { merge(text: text) }

    public init(contentsOf url: URL) throws {
        merge(text: String(decoding: try Data(contentsOf: url), as: UTF8.self))
    }

    public var isEmpty: Bool { secrets.isEmpty }
    /// Number of connections with at least one secret.
    public var connectionCount: Int { Set(secrets.keys.map(\.clientRandom)).count }

    public mutating func merge(text: String) {
        for line in text.split(whereSeparator: \.isNewline) where !line.hasPrefix("#") {
            let parts = line.split(separator: " ")
            guard parts.count == 3, let label = Label(rawValue: String(parts[0])),
                  let random = Hex.bytes(String(parts[1])), random.count == 32,
                  let secret = Hex.bytes(String(parts[2])), !secret.isEmpty else { continue }
            secrets[Key(label: label, clientRandom: random)] = secret
        }
    }

    public mutating func merge(_ other: TLSKeyLog) { secrets.merge(other.secrets) { $1 } }

    func secret(_ label: Label, clientRandom: [UInt8]) -> [UInt8]? {
        secrets[Key(label: label, clientRandom: clientRandom)]
    }

    /// Text form, for embedding into a pcapng Decryption Secrets Block.
    public var text: String {
        secrets.map { "\($0.key.label.rawValue) \(Hex.string($0.key.clientRandom)) \(Hex.string($0.value))" }
            .sorted().joined(separator: "\n") + (secrets.isEmpty ? "" : "\n")
    }
}
