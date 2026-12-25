import Foundation

/// Problems Wirefire recognizes, explained for someone who does not read RFCs for a living.
public enum FindingKind: String, Sendable, CaseIterable, Identifiable {
    case connectionRefused, connectionUnanswered, connectionReset, retransmissions, lostInCapture, zeroWindow, highLatency
    case dnsFailure, dnsNotFound, dnsUnanswered, dnsSlow
    case tlsAlert, tlsObsoleteVersion, tlsWeakCipher, certificateExpired
    case cleartextPassword, cleartextHTTP
    case httpServerError, httpClientError, httpSlow
    case unreachable, fragmentationNeeded, routingLoop
    case duplicateAddress, portScan, malformed

    public var id: String { rawValue }

    public var severity: Severity {
        switch self {
        case .cleartextPassword, .duplicateAddress, .certificateExpired, .connectionRefused, .dnsFailure: return .error
        case .connectionUnanswered, .connectionReset, .zeroWindow, .dnsUnanswered, .tlsAlert, .tlsObsoleteVersion,
             .tlsWeakCipher, .httpServerError, .unreachable, .fragmentationNeeded, .portScan, .malformed,
             .routingLoop, .retransmissions: return .warning
        case .highLatency, .dnsSlow, .dnsNotFound, .httpClientError, .httpSlow, .cleartextHTTP: return .note
        case .lostInCapture: return .info
        }
    }

    public var title: String {
        switch self {
        case .connectionRefused: return "Connection refused"
        case .connectionUnanswered: return "Connection attempts got no answer"
        case .connectionReset: return "Connection reset"
        case .retransmissions: return "TCP retransmissions"
        case .lostInCapture: return "Packets missing from the capture"
        case .zeroWindow: return "Receiver could not keep up"
        case .highLatency: return "High round-trip time"
        case .dnsFailure: return "DNS server failure"
        case .dnsNotFound: return "Name does not exist"
        case .dnsUnanswered: return "DNS query got no answer"
        case .dnsSlow: return "Slow DNS answers"
        case .tlsAlert: return "TLS alert"
        case .tlsObsoleteVersion: return "Obsolete TLS version"
        case .tlsWeakCipher: return "Weak TLS cipher suite"
        case .certificateExpired: return "Certificate outside its validity period"
        case .cleartextPassword: return "Password sent in clear text"
        case .cleartextHTTP: return "Unencrypted HTTP to a public server"
        case .httpServerError: return "HTTP server errors"
        case .httpClientError: return "HTTP client errors"
        case .httpSlow: return "Slow HTTP responses"
        case .unreachable: return "Destination unreachable"
        case .fragmentationNeeded: return "Packet too big for the path"
        case .routingLoop: return "Hop limit exceeded"
        case .duplicateAddress: return "Two devices claim one IP address"
        case .portScan: return "Possible port scan"
        case .malformed: return "Malformed packets"
        }
    }

    public var explanation: String {
        switch self {
        case .connectionRefused: return "The host answered the connection attempt with a reset. It is reachable, but nothing accepts connections on that port. Check that the service is running and listening on the right address."
        case .connectionUnanswered: return "SYN packets went out and nothing came back. A firewall is dropping them, the host is down, or the route is broken. A refusal would have produced a reset, so look for silent drops."
        case .connectionReset: return "One side aborted an open connection instead of closing it. Common causes are a crashing application, a load balancer's idle timeout, or a middlebox that blocks the traffic."
        case .retransmissions: return "Data had to be sent again because it was not acknowledged in time. A few are normal. More than about 1% usually means congestion or a poor Wi-Fi or cable link, and throughput suffers noticeably."
        case .lostInCapture: return "The receiver acknowledged data that is not in this capture. The network delivered it, but the capture missed it. Use a capture filter to reduce the load. Reassembly and decryption have gaps here."
        case .zeroWindow: return "The receiver's buffer was full, so it told the sender to stop. The network is fine; the receiving application reads too slowly."
        case .highLatency: return "The TCP handshake took more than 200 ms for one round trip. Every request on this connection waits at least that long. Check the distance to the server, VPNs, and bufferbloat."
        case .dnsFailure: return "The resolver answered SERVFAIL or REFUSED. The resolver or the domain's own name servers are misconfigured, or DNSSEC validation failed."
        case .dnsNotFound: return "The resolver answered NXDOMAIN. Look for typos, a missing record, or a search domain being appended to the name."
        case .dnsUnanswered: return "No response arrived within three seconds. The resolver is unreachable or overloaded, or port 53 is filtered. Applications stall until they time out."
        case .dnsSlow: return "Answers took longer than 200 ms. This adds directly to the start of every new connection. Consider a closer resolver."
        case .tlsAlert: return "One side reported a TLS error. The alert's description names the reason, such as an unknown CA, a handshake failure, or a protocol version mismatch."
        case .tlsObsoleteVersion: return "The connection negotiated TLS 1.1 or older. These versions were formally deprecated by RFC 8996 and browsers reject them. Upgrade the server's TLS configuration."
        case .tlsWeakCipher: return "The negotiated cipher suite uses RC4, 3DES, NULL, or export-grade encryption, all of which are considered broken."
        case .certificateExpired: return "The server's certificate was not valid when this connection was made. Clients that check it will refuse to connect. Also check the clocks on both sides."
        case .cleartextPassword: return "Credentials crossed the network without encryption. Anyone on the path can read them. Treat the password as compromised, change it, and move the service to TLS."
        case .cleartextHTTP: return "Requests and responses can be read and modified by anyone on the path. Use HTTPS."
        case .httpServerError: return "The server answered with a 5xx status. The request arrived, but the server or something behind it failed. Check the server's logs at these times."
        case .httpClientError: return "The server rejected requests with a 4xx status, for example because of missing authentication or a wrong URL."
        case .httpSlow: return "The server took more than one second to start answering. Compare this with the connection's round-trip time: if that is low, the time was spent in the server."
        case .unreachable: return "A router or host reported that it could not deliver a packet. The ICMP message says whether the network, the host, or the port was the problem."
        case .fragmentationNeeded: return "A router could not forward a packet because it exceeds the next link's MTU. If the sender ignores the message, large transfers hang while small ones work. VPNs are a frequent cause."
        case .routingLoop: return "Packets ran out of hops. This is how traceroute works. If you were not running it, look for a routing loop."
        case .duplicateAddress: return "ARP replies for the same address came from different hardware addresses. Either two devices are configured with the same IP, or someone is spoofing ARP to intercept traffic. Failover clusters also do this deliberately."
        case .portScan: return "One host tried to connect to many different ports on another within this capture. That is typical of a scanner such as nmap."
        case .malformed: return "These packets contradict their own protocol's format. Possible reasons are a corrupt capture, an unusual protocol on a well-known port, or a deliberate attack."
        }
    }

    /// A display filter that isolates the affected packets, where one filter can.
    public var filter: String? {
        switch self {
        case .retransmissions: return "tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.spurious_retransmission"
        case .lostInCapture: return "tcp.analysis.lost_segment || tcp.analysis.ack_lost_segment"
        case .zeroWindow: return "tcp.analysis.zero_window"
        case .connectionReset, .connectionRefused: return "tcp.flags.reset == 1"
        case .connectionUnanswered: return "tcp.flags.syn == 1 && tcp.flags.ack == 0"
        case .dnsFailure: return "dns.flags.rcode in {2, 5}"
        case .dnsNotFound: return "dns.flags.rcode == 3"
        case .dnsSlow: return "dns.time > 0.2"
        case .dnsUnanswered: return "dns.flags.response == 0"
        case .tlsAlert: return "tls.alert_message"
        case .httpServerError: return "http.response.code >= 500"
        case .httpClientError: return "http.response.code >= 400 && http.response.code < 500"
        case .httpSlow: return "http.time > 1"
        case .cleartextHTTP: return "http.request"
        case .unreachable: return "icmp.type == 3 || icmpv6.type == 1"
        case .fragmentationNeeded: return "(icmp.type == 3 && icmp.code == 4) || icmpv6.type == 2"
        case .routingLoop: return "icmp.type == 11 || icmpv6.type == 3"
        case .duplicateAddress: return "arp"
        case .malformed: return "_ws.malformed"
        case .highLatency, .tlsObsoleteVersion, .tlsWeakCipher, .certificateExpired, .cleartextPassword, .portScan: return nil
        }
    }
}

public struct Finding: Sendable, Identifiable {
    public struct Occurrence: Sendable, Identifiable {
        public let frame: UInt32
        public let flow: Int32
        public let text: String
        public var id: UInt32 { frame }
    }

    public let kind: FindingKind
    public internal(set) var count = 0
    /// The first occurrences; `count` has the true total.
    public internal(set) var occurrences: [Occurrence] = []

    public var id: String { kind.id }

    static let maximumOccurrences = 200

    mutating func add(_ occurrence: Occurrence) {
        count += 1
        if occurrences.count < Self.maximumOccurrences { occurrences.append(occurrence) }
    }
}
