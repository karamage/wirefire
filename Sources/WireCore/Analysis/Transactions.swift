import Foundation

public struct HeaderField: Sendable, Hashable {
    public let name: String
    public let value: String

    public init(_ name: String, _ value: String) {
        self.name = name
        self.value = value
    }
}

extension Array where Element == HeaderField {
    /// First value with this case-insensitive name.
    public func first(_ name: String) -> String? {
        first { $0.name.caseInsensitiveCompare(name) == .orderedSame }?.value
    }
}

public struct HTTPBody: Sendable {
    public internal(set) var data: [UInt8] = []
    /// Size on the wire, which exceeds `data.count` once the retention limit is hit.
    public internal(set) var size = 0
    public internal(set) var isComplete = false

    static let retentionLimit = 16 << 20

    /// `budget` is what may still be kept across the whole capture.
    mutating func append(_ chunk: ArraySlice<UInt8>, budget: inout Int) {
        size += chunk.count
        let kept = chunk.prefix(max(0, min(Self.retentionLimit - data.count, budget)))
        data.append(contentsOf: kept)
        budget -= kept.count
    }

    public var isTruncated: Bool { size > data.count }
}

/// One HTTP request and its response, across HTTP/1.x and HTTP/2, decrypted or not.
public struct HTTPTransaction: Sendable, Identifiable {
    public let id: Int
    public let flow: Int32
    public let version: String
    public let isSecure: Bool
    public internal(set) var method: String
    public internal(set) var host: String
    public internal(set) var path: String
    public internal(set) var requestHeaders: [HeaderField]
    public internal(set) var requestBody = HTTPBody()
    public internal(set) var status: Int?
    public internal(set) var reason = ""
    public internal(set) var responseHeaders: [HeaderField] = []
    public internal(set) var responseBody = HTTPBody()
    public let requestFrame: UInt32
    public internal(set) var responseFrame: UInt32?
    public let start: Int64
    public internal(set) var firstByte: Int64?
    public internal(set) var end: Int64?

    public var url: String {
        if path.contains("://") { return path }
        return (isSecure ? "https://" : "http://") + host + path
    }

    public var contentType: String? {
        responseHeaders.first("content-type")?.split(separator: ";").first.map { $0.trimmingCharacters(in: .whitespaces) }
    }

    /// The response body with any Content-Encoding removed.
    public var decodedResponseBody: [UInt8] {
        ContentCoding.decode(responseBody.data, encoding: responseHeaders.first("content-encoding"))
    }

    public var decodedRequestBody: [UInt8] {
        ContentCoding.decode(requestBody.data, encoding: requestHeaders.first("content-encoding"))
    }

    /// An equivalent `curl` command.
    public var curlCommand: String {
        func quote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        var parts = ["curl \(quote(url))"]
        // curl would otherwise expand [1-9] and {a,b} into several requests.
        if url.contains(where: { "[]{}".contains($0) }) { parts.append("--globoff") }
        if method != "GET" { parts.append("-X \(quote(method))") }
        // curl computes these itself; repeating them breaks the request.
        let skipped: Set = ["host", "content-length", "connection", "transfer-encoding", "accept-encoding"]
        for h in requestHeaders where !h.name.hasPrefix(":") && !h.name.hasPrefix("@") /* names a file to read */ && !skipped.contains(h.name.lowercased()) {
            parts.append("-H \(quote("\(h.name): \(h.value)"))")
        }
        if requestHeaders.first("accept-encoding") != nil { parts.append("--compressed") }
        if !requestBody.data.isEmpty, !requestBody.isTruncated,
           let text = String(bytes: requestBody.data, encoding: .utf8), !text.contains("\0") {
            parts.append("--data-raw \(quote(text))")
        }
        return parts.joined(separator: " \\\n  ")
    }
}

public struct DNSTransaction: Sendable, Identifiable {
    public let id: Int
    public let flow: Int32
    public let name: String
    public let type: String
    public let client: NetAddress
    public let server: NetAddress
    public let queryFrame: UInt32
    public let start: Int64
    public internal(set) var responseFrame: UInt32?
    public internal(set) var responseTime: Int64?
    public internal(set) var rcode: String?
    public internal(set) var answers: [String] = []
}

public struct CertificateInfo: Sendable, Hashable {
    public let subject: String
    public let issuer: String
    public let notBefore: Date?
    public let notAfter: Date?
    public let names: [String]
    public let der: [UInt8]
}

public struct TLSSession: Sendable, Identifiable {
    public let id: Int
    public let flow: Int32
    public let isQUIC: Bool
    public let firstFrame: UInt32
    public internal(set) var serverName: String?
    public internal(set) var offeredALPN: [String] = []
    public internal(set) var alpn: String?
    public internal(set) var version: String?
    public internal(set) var cipherSuite: String?
    public internal(set) var ja3: String?
    public internal(set) var ja3s: String?
    public internal(set) var ja4: String?
    public internal(set) var certificates: [CertificateInfo] = []
    public internal(set) var alert: String?
    public internal(set) var isDecrypted = false
}
