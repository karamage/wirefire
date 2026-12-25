import Darwin
import Foundation
import SystemConfiguration

public struct NetworkInterface: Sendable, Identifiable, Hashable {
    public enum Kind: Sendable, Hashable { case wifi, ethernet, loopback, tunnel, bridge, other }

    public let name: String
    /// The name shown in System Settings, such as "Wi-Fi".
    public let displayName: String?
    public let kind: Kind
    public let addresses: [String]
    public let isUp: Bool
    public let receivedBytes: UInt64
    public let sentBytes: UInt64

    public var id: String { name }

    /// All interfaces, the most useful ones first.
    public static func all() -> [NetworkInterface] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0 else { return [] }
        defer { freeifaddrs(first) }
        var order = [String](), flags = [String: Int32](), types = [String: UInt8](), addresses = [String: [String]]()
        for entry in sequence(first: first, next: { $0?.pointee.ifa_next }).prefix(while: { $0 != nil }) {
            guard let i = entry?.pointee, let address = i.ifa_addr else { continue }
            let name = String(cString: i.ifa_name)
            if flags[name] == nil { order.append(name) }
            flags[name] = Int32(bitPattern: i.ifa_flags)
            switch Int32(address.pointee.sa_family) {
            case AF_LINK: types[name] = address.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { $0.pointee.sdl_type }
            case AF_INET, AF_INET6:
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let text = String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                    addresses[name, default: []].append(String(text.prefix { $0 != "%" }))
                }
            default: break
            }
        }
        let names = displayNames(), traffic = counters()
        let all = order.map { name in
            NetworkInterface(
                name: name, displayName: names[name] ?? (name == "lo0" ? "Loopback" : nil),
                kind: kind(name, type: types[name] ?? 0, displayName: names[name]),
                addresses: (addresses[name] ?? []).sorted { !$0.contains(":") && $1.contains(":") },
                isUp: flags[name]! & (IFF_UP | IFF_RUNNING) == IFF_UP | IFF_RUNNING,
                receivedBytes: traffic[name]?.0 ?? 0, sentBytes: traffic[name]?.1 ?? 0)
        }
        return all.enumerated().sorted { ($1.element.rank, $0.offset) < ($0.element.rank, $1.offset) }.map(\.element)
    }

    private var rank: Int {
        (isUp ? 1 : 0) + (addresses.contains { !$0.contains(":") } ? 4 : 0) + (kind == .wifi || kind == .ethernet ? 2 : 0) + (kind == .loopback ? -2 : 0)
    }

    private static func kind(_ name: String, type: UInt8, displayName: String?) -> Kind {
        if name.hasPrefix("lo") { return .loopback }
        if name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp") || name.hasPrefix("gif") || name.hasPrefix("stf") { return .tunnel }
        if name.hasPrefix("bridge") || name.hasPrefix("vmenet") { return .bridge }
        if displayName == "Wi-Fi" || name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("ap") { return .wifi }
        return Int32(type) == IFT_ETHER ? .ethernet : .other
    }

    private static func displayNames() -> [String: String] {
        var names = [String: String]()
        for i in SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] ?? [] {
            if let bsd = SCNetworkInterfaceGetBSDName(i) as String?, let name = SCNetworkInterfaceGetLocalizedDisplayName(i) as String? { names[bsd] = name }
        }
        return names
    }

    /// 64-bit byte counters (received, sent). The ones in getifaddrs wrap at 4 GB.
    public static func counters() -> [String: (UInt64, UInt64)] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0], size = 0
        guard sysctl(&mib, 6, nil, &size, nil, 0) == 0 else { return [:] }
        size += size / 4 // Interfaces may appear between the two calls.
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 6, &buffer, &size, nil, 0) == 0 else { return [:] }
        var result = [String: (UInt64, UInt64)]()
        buffer.withUnsafeBytes { raw in
            var offset = 0
            while offset + MemoryLayout<if_msghdr>.size <= size {
                let header = raw.loadUnaligned(fromByteOffset: offset, as: if_msghdr.self)
                guard header.ifm_msglen > 0 else { return }
                if Int32(header.ifm_type) == RTM_IFINFO2, offset + MemoryLayout<if_msghdr2>.size <= size {
                    let full = raw.loadUnaligned(fromByteOffset: offset, as: if_msghdr2.self)
                    var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE) + 1)
                    if if_indextoname(UInt32(full.ifm_index), &name) != nil {
                        let text = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                        result[text] = (full.ifm_data.ifi_ibytes, full.ifm_data.ifi_obytes)
                    }
                }
                offset += Int(header.ifm_msglen)
            }
        }
        return result
    }
}
