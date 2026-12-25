import Foundation

/// The protocol shown in the packet list, i.e. the highest layer Wirefire understood.
public enum ProtocolID: String, Sendable, CaseIterable {
    case unknown = "Unknown"
    case ethernet = "Ethernet", arp = "ARP", lldp = "LLDP", stp = "STP", eapol = "EAPOL", wifi = "802.11"
    case pppoe = "PPPoE", ppp = "PPP", llc = "LLC", loopback = "Loopback"
    case ipv4 = "IPv4", ipv6 = "IPv6", icmp = "ICMP", icmpv6 = "ICMPv6", igmp = "IGMP"
    case gre = "GRE", esp = "ESP", ah = "AH", ospf = "OSPF", vrrp = "VRRP", sctp = "SCTP"
    case tcp = "TCP", udp = "UDP"
    case dns = "DNS", mdns = "MDNS", llmnr = "LLMNR", nbns = "NBNS"
    case dhcp = "DHCP", dhcpv6 = "DHCPv6", ntp = "NTP", ssdp = "SSDP", snmp = "SNMP", syslog = "Syslog"
    case tftp = "TFTP", stun = "STUN", rtp = "RTP", rtcp = "RTCP", sip = "SIP", radius = "RADIUS"
    case wireguard = "WireGuard", vxlan = "VXLAN", quic = "QUIC"
    case http = "HTTP", http2 = "HTTP/2", websocket = "WebSocket", grpc = "gRPC", tls = "TLS", ssh = "SSH"
    case ftp = "FTP", smtp = "SMTP", imap = "IMAP", pop = "POP3", telnet = "Telnet", irc = "IRC"
    case mqtt = "MQTT", redis = "Redis", postgres = "PostgreSQL", mysql = "MySQL", memcached = "Memcached"
    case bgp = "BGP", ldap = "LDAP", smb = "SMB", rdp = "RDP"

    public enum Family: Sendable { case link, network, tcp, udp, name, web, secure, management, text, database, other }

    public var family: Family {
        switch self {
        case .unknown: return .other
        case .ethernet, .lldp, .stp, .eapol, .wifi, .pppoe, .ppp, .llc, .loopback, .arp: return .link
        case .ipv4, .ipv6, .icmp, .icmpv6, .igmp, .gre, .esp, .ah, .ospf, .vrrp, .vxlan, .bgp: return .network
        case .tcp, .sctp: return .tcp
        case .udp, .rtp, .rtcp, .stun, .sip, .tftp: return .udp
        case .dns, .mdns, .llmnr, .nbns: return .name
        case .http, .http2, .websocket, .grpc: return .web
        case .tls, .quic, .ssh, .wireguard: return .secure
        case .dhcp, .dhcpv6, .ntp, .ssdp, .snmp, .syslog, .radius, .ldap: return .management
        case .ftp, .smtp, .imap, .pop, .telnet, .irc, .smb, .rdp: return .text
        case .mqtt, .redis, .postgres, .mysql, .memcached: return .database
        }
    }
}

public enum PacketDirection: UInt8, Sendable { case unknown, inbound, outbound }

public struct TCPFlags: OptionSet, Sendable, Hashable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }
    public static let fin = TCPFlags(rawValue: 0x01)
    public static let syn = TCPFlags(rawValue: 0x02)
    public static let rst = TCPFlags(rawValue: 0x04)
    public static let psh = TCPFlags(rawValue: 0x08)
    public static let ack = TCPFlags(rawValue: 0x10)
    public static let urg = TCPFlags(rawValue: 0x20)
    public static let ece = TCPFlags(rawValue: 0x40)
    public static let cwr = TCPFlags(rawValue: 0x80)
    public static let ae = TCPFlags(rawValue: 0x100)

    public var text: String {
        let names: [(TCPFlags, String)] = [
            (.fin, "FIN"), (.syn, "SYN"), (.rst, "RST"), (.psh, "PSH"), (.ack, "ACK"),
            (.urg, "URG"), (.ece, "ECE"), (.cwr, "CWR"), (.ae, "AE"),
        ]
        return names.filter { contains($0.0) }.map(\.1).joined(separator: ", ")
    }
}

/// Conditions inferred from a segment's position in its connection rather than from its own bytes.
public struct TCPAnalysis: OptionSet, Sendable, Hashable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }
    public static let retransmission = TCPAnalysis(rawValue: 1 << 0)
    public static let fastRetransmission = TCPAnalysis(rawValue: 1 << 1)
    public static let spuriousRetransmission = TCPAnalysis(rawValue: 1 << 2)
    public static let outOfOrder = TCPAnalysis(rawValue: 1 << 3)
    public static let lostSegment = TCPAnalysis(rawValue: 1 << 4)
    public static let ackedLostSegment = TCPAnalysis(rawValue: 1 << 5)
    public static let duplicateAck = TCPAnalysis(rawValue: 1 << 6)
    public static let zeroWindow = TCPAnalysis(rawValue: 1 << 7)
    public static let windowUpdate = TCPAnalysis(rawValue: 1 << 8)
    public static let windowFull = TCPAnalysis(rawValue: 1 << 9)
    public static let keepAlive = TCPAnalysis(rawValue: 1 << 10)
    public static let keepAliveAck = TCPAnalysis(rawValue: 1 << 11)

    public static let anyRetransmission: TCPAnalysis = [.retransmission, .fastRetransmission, .spuriousRetransmission]
    /// Everything except the benign window update and keep-alive notices.
    public static let problems: TCPAnalysis = [
        .retransmission, .fastRetransmission, .spuriousRetransmission, .outOfOrder,
        .lostSegment, .ackedLostSegment, .duplicateAck, .zeroWindow, .windowFull,
    ]
}

public struct CaptureInterface: Sendable, Hashable {
    public var name: String
    public var linkType: UInt16
    public var description: String?

    public init(name: String, linkType: UInt16, description: String? = nil) {
        self.name = name
        self.linkType = linkType
        self.description = description
    }
}

/// A local process that owned a packet's socket.
public struct ProcessIdentity: Sendable, Hashable {
    public var pid: Int32
    public var name: String

    public init(pid: Int32, name: String) {
        self.pid = pid
        self.name = name
    }
}

/// Everything the packet list needs, plus what is required to dissect the packet again on demand.
public struct PacketRecord: Sendable, Identifiable {
    /// 1-based frame number.
    public internal(set) var number: UInt32 = 0
    /// Nanoseconds since the Unix epoch.
    public var time: Int64 = 0
    public var capturedLength: UInt32 = 0
    public var originalLength: UInt32 = 0
    public var linkType: UInt16 = 0
    public var interface: UInt16 = 0
    var chunk: UInt32 = 0
    var offset: UInt64 = 0
    /// Index into `CaptureSnapshot.processes`, or -1.
    public var process: Int32 = -1
    public var direction: PacketDirection = .unknown

    public internal(set) var source: NetAddress = .none
    public internal(set) var destination: NetAddress = .none
    public internal(set) var sourcePort: UInt16 = 0
    public internal(set) var destinationPort: UInt16 = 0
    public internal(set) var proto: ProtocolID = .unknown
    public internal(set) var info: String = ""

    /// Index into `CaptureSnapshot.flows`, or -1.
    public internal(set) var flow: Int32 = -1
    public internal(set) var transport: TransportProtocol?
    /// Per-transport stream number as used by `tcp.stream` and `udp.stream`.
    public internal(set) var stream: Int32 = -1
    public internal(set) var tcpFlags: TCPFlags = []
    public internal(set) var tcpAnalysis: TCPAnalysis = []
    public internal(set) var payloadLength: UInt32 = 0
    public internal(set) var sequence: UInt32 = 0
    public internal(set) var acknowledgment: UInt32 = 0
    var sequenceBase: UInt32 = 0
    var acknowledgmentBase: UInt32 = 0
    /// Window scale shift, or -1 when the handshake was not captured.
    var windowShift: Int8 = -1
    /// The payload feeds a stream decoder but completed no message in this frame.
    var isStreamFragment = false
    public internal(set) var severity: Severity?
    public internal(set) var detail: PacketDetail?

    public var id: UInt32 { number }
    public var sourceEndpoint: Endpoint { Endpoint(source, sourcePort) }
    public var destinationEndpoint: Endpoint { Endpoint(destination, destinationPort) }
    /// TCP sequence number relative to the start of the stream.
    public var relativeSequence: UInt32 { sequence &- sequenceBase }
    public var relativeAcknowledgment: UInt32 { acknowledgment &- acknowledgmentBase }
}

/// Stateful results that only some packets have.
public final class PacketDetail: Sendable {
    struct Values: Sendable {
        var pdus: [PDU] = []
        var requestFrame: UInt32?
        var responseTime: Int64?
        var ackedFrame: UInt32?
        var ackRTT: Int64?
        var duplicateAckNumber = 0
        var defragmented: Defragmented?
        var comment: String?
    }

    /// An IP payload rebuilt from fragments, with the frames that supplied it.
    struct Defragmented: Sendable {
        let bytes: [UInt8]
        let frames: [UInt32]
    }

    let values: Values

    init(_ values: Values) { self.values = values }

    var pdus: [PDU] { values.pdus }
    var defragmented: Defragmented? { values.defragmented }
    /// Frame holding the request this packet answers.
    public var requestFrame: UInt32? { values.requestFrame }
    public var responseTime: Int64? { values.responseTime }
    /// Frame of the data segment this TCP ACK acknowledges.
    public var ackedFrame: UInt32? { values.ackedFrame }
    public var ackRTT: Int64? { values.ackRTT }
    public var duplicateAckNumber: Int { values.duplicateAckNumber }
    public var comment: String? { values.comment }
}

extension PacketRecord {
    mutating func updateDetail(_ change: (inout PacketDetail.Values) -> Void) {
        var values = detail?.values ?? PacketDetail.Values()
        change(&values)
        detail = PacketDetail(values)
    }
}

/// Append-only packet list with cheap snapshots: full blocks are shared, only the tail is copied.
public struct PacketTable: Sendable, RandomAccessCollection {
    static let blockSize = 4096

    final class Block: Sendable {
        let records: [PacketRecord]
        init(_ records: [PacketRecord]) { self.records = records }
    }

    private var blocks: [Block] = []
    private var tail: [PacketRecord] = []

    public init() {}

    public var startIndex: Int { 0 }
    public var endIndex: Int { blocks.count * Self.blockSize + tail.count }

    public subscript(index: Int) -> PacketRecord {
        let block = index / Self.blockSize
        return block < blocks.count ? blocks[block].records[index % Self.blockSize] : tail[index % Self.blockSize]
    }

    mutating func append(_ record: PacketRecord) {
        tail.append(record)
        if tail.count == Self.blockSize {
            blocks.append(Block(tail))
            tail = []
            tail.reserveCapacity(Self.blockSize)
        }
    }

    /// The record with a 1-based frame number.
    public func frame(_ number: UInt32) -> PacketRecord? {
        number >= 1 && Int(number) <= count ? self[Int(number) - 1] : nil
    }
}
