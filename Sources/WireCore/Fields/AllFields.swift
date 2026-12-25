/// Every field Wirefire can decode. `FieldRegistry` walks this value by reflection, so declaring a
/// field in one of these groups is all it takes to make it filterable and auto-completed.
struct AllFields: Sendable {
    let meta = MetaFields()
    let frame = FrameFields()
    let process = ProcessFields()
    let eth = EthernetFields()
    let link = LinkFields()
    let wlan = WLANFields()
    let arp = ARPFields()
    let ip = IPv4Fields()
    let ipv6 = IPv6Fields()
    let icmp = ICMPFields()
    let icmpv6 = ICMPv6Fields()
    let tunnel = TunnelFields()
    let tcp = TCPFields()
    let udp = UDPFields()
    let sctp = SCTPFields()
    let dns = DNSFields()
    let dhcp = DHCPFields()
    let ntp = NTPFields()
    let snmp = SNMPFields()
    let tftp = TFTPFields()
    let stun = STUNFields()
    let rtp = RTPFields()
    let radius = RADIUSFields()
    let wg = WireGuardFields()
    let quic = QUICFields()
    let tls = TLSFields()
    let http = HTTPFields()
    let http2 = HTTP2Fields()
    let ws = WebSocketFields()
    let ssh = SSHFields()
    let text = TextProtocolFields()
    let mqtt = MQTTFields()
    let db = DatabaseFields()
    let bgp = BGPFields()
}

/// Short on purpose: dissectors mention it on nearly every line.
let F = AllFields()

struct MetaFields: Sendable {
    let group = FieldDef("wirefire.group", "Group", .proto)
    let malformed = FieldDef("_ws.malformed", "Malformed Packet", .proto)
    let truncated = FieldDef("_ws.short", "Packet Cut Short", .proto)
    let data = FieldDef("data", "Data", .proto)
    let dataBytes = FieldDef("data.data", "Data", .bytes)
    let dataLength = FieldDef("data.len", "Length", .uint)
}

struct FrameFields: Sendable {
    let proto = FieldDef("frame", "Frame", .proto)
    let number = FieldDef("frame.number", "Frame Number", .uint)
    let length = FieldDef("frame.len", "Frame Length", .uint)
    let captured = FieldDef("frame.cap_len", "Capture Length", .uint)
    let relative = FieldDef("frame.time_relative", "Time Since First Frame", .duration)
    let epoch = FieldDef("frame.time_epoch", "Epoch Arrival Time", .duration)
    let interface = FieldDef("frame.interface_name", "Interface", .string)
    let direction = FieldDef("frame.p2p_dir", "Direction", .string)
    let comment = FieldDef("frame.comment", "Comment", .string)
}

struct ProcessFields: Sendable {
    let proto = FieldDef("process", "Local Process", .proto)
    let name = FieldDef("process.name", "Process Name", .string)
    let pid = FieldDef("process.pid", "Process ID", .uint)
}
