/// LINKTYPE_ values from https://www.tcpdump.org/linktypes.html that Wirefire can dissect.
public enum LinkType {
    public static let null: UInt16 = 0
    public static let ethernet: UInt16 = 1
    public static let ppp: UInt16 = 9
    public static let rawBSD: UInt16 = 12
    public static let rawOpenBSD: UInt16 = 14
    public static let raw: UInt16 = 101
    public static let ieee80211: UInt16 = 105
    public static let loop: UInt16 = 108
    public static let linuxSLL: UInt16 = 113
    public static let radiotap: UInt16 = 127
    /// Darwin's live DLT_PKTAP, which collides with DLT_USER2.
    public static let pktapDarwin: UInt16 = 149
    public static let ipv4: UInt16 = 228
    public static let ipv6: UInt16 = 229
    public static let pktap: UInt16 = 258
    public static let linuxSLL2: UInt16 = 276

    public static func name(_ type: UInt16) -> String {
        switch type {
        case null: return "BSD loopback"
        case ethernet: return "Ethernet"
        case ppp: return "PPP"
        case raw, rawBSD, rawOpenBSD: return "Raw IP"
        case ieee80211: return "802.11"
        case loop: return "OpenBSD loopback"
        case linuxSLL: return "Linux cooked v1"
        case radiotap: return "802.11 + radiotap"
        case ipv4: return "Raw IPv4"
        case ipv6: return "Raw IPv6"
        case linuxSLL2: return "Linux cooked v2"
        case pktap, pktapDarwin: return "Apple PKTAP"
        default: return "Link type \(type)"
        }
    }
}
