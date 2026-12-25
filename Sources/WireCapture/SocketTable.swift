import Darwin
import Foundation
import os
import WireCore

/// One open network socket and the process that owns it.
public struct SocketEntry: Sendable, Identifiable, Hashable {
    public let transport: TransportProtocol
    public let local: Endpoint
    public let remote: Endpoint
    public let state: String?
    public let process: ProcessIdentity
    public let executable: String

    public var isListening: Bool { state == "LISTEN" }
    public var id: String { "\(process.pid)/\(transport.rawValue)/\(local)/\(remote)" }

    /// Sockets of every process this user may inspect. Needs no privileges, but omits other users' processes.
    public static func all() -> [SocketEntry] {
        let capacity = proc_listallpids(nil, 0)
        guard capacity > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(capacity) + 64)
        let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.stride))
        var result = Set<SocketEntry>()
        for pid in pids.prefix(Int(max(0, count))) where pid > 0 { result.formUnion(sockets(of: pid)) }
        return result.sorted { ($0.process.name.lowercased(), $0.process.pid, $0.id) < ($1.process.name.lowercased(), $1.process.pid, $1.id) }
    }

    private static func sockets(of pid: pid_t) -> [SocketEntry] {
        let needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard needed > 0 else { return [] }
        let stride = MemoryLayout<proc_fdinfo>.stride
        var descriptors = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(needed) / stride + 8)
        let used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &descriptors, Int32(descriptors.count * stride))
        var result = [SocketEntry](), identity: (ProcessIdentity, String)?
        for d in descriptors.prefix(Int(max(0, used)) / stride) where Int32(d.proc_fdtype) == PROX_FDTYPE_SOCKET {
            var info = socket_fdinfo()
            let size = Int32(MemoryLayout<socket_fdinfo>.size)
            guard proc_pidfdinfo(pid, d.proc_fd, PROC_PIDFDSOCKETINFO, &info, size) == size else { continue }
            let s = info.psi, isTCP = Int(s.soi_kind) == SOCKINFO_TCP
            guard isTCP || (Int(s.soi_kind) == SOCKINFO_IN && s.soi_protocol == IPPROTO_UDP) else { continue }
            let i = isTCP ? s.soi_proto.pri_tcp.tcpsi_ini : s.soi_proto.pri_in
            let who = identity ?? Self.identity(of: pid)
            identity = who
            result.append(SocketEntry(
                transport: isTCP ? .tcp : .udp, local: endpoint(i, isLocal: true), remote: endpoint(i, isLocal: false),
                state: isTCP ? stateName(s.soi_proto.pri_tcp.tcpsi_state) : nil, process: who.0, executable: who.1))
        }
        return result
    }

    private static func identity(of pid: pid_t) -> (ProcessIdentity, String) {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let n = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        let path = String(decoding: buffer.prefix(Int(max(0, n))), as: UTF8.self)
        var name = (path as NSString).lastPathComponent
        if name.isEmpty {
            let n = proc_name(pid, &buffer, UInt32(buffer.count))
            name = String(decoding: buffer.prefix(Int(max(0, n))), as: UTF8.self)
        }
        return (ProcessIdentity(pid: pid, name: name.isEmpty ? "pid \(pid)" : name), path)
    }

    private static func endpoint(_ i: in_sockinfo, isLocal: Bool) -> Endpoint {
        let port = UInt16(truncatingIfNeeded: isLocal ? i.insi_lport : i.insi_fport).byteSwapped
        if Int32(i.insi_vflag) & INI_IPV4 != 0 {
            let a = isLocal ? i.insi_laddr.ina_46.i46a_addr4 : i.insi_faddr.ina_46.i46a_addr4
            return Endpoint(.v4(UInt32(bigEndian: a.s_addr)), port)
        }
        var a = isLocal ? i.insi_laddr.ina_6 : i.insi_faddr.ina_6
        return withUnsafeBytes(of: &a) { raw in
            // KAME stores a link-local address's scope inside it; on the wire those bytes are zero.
            var bytes = Array(raw)
            if bytes[0] == 0xFE, bytes[1] & 0xC0 == 0x80 { (bytes[2], bytes[3]) = (0, 0) }
            return Endpoint(NetAddress(bytes: bytes) ?? .none, port)
        }
    }

    private static func stateName(_ state: Int32) -> String {
        let names = ["CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED", "CLOSE_WAIT", "FIN_WAIT_1", "CLOSING", "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT"]
        return names.indices.contains(Int(state)) ? names[Int(state)] : "UNKNOWN"
    }
}

/// Finds the process behind a packet when the capture does not name it.
public final class ProcessLookup: Sendable {
    private struct Key: Hashable {
        let transport: TransportProtocol, port: UInt16, remote: Endpoint?
    }

    private struct State {
        var table: [Key: ProcessIdentity] = [:]
        var refreshed: ContinuousClock.Instant?
        var isRefreshing = false
    }

    private let state = OSAllocatedUnfairLock(initialState: State())
    private let locals: Set<NetAddress>

    public init() {
        locals = Set(NetworkInterface.all().flatMap(\.addresses).compactMap { NetAddress(ip: $0) })
    }

    public func process(for r: PacketRecord) -> ProcessIdentity? {
        guard let transport = r.transport, transport == .tcp || transport == .udp else { return nil }
        refreshIfStale()
        let port: UInt16, remote: Endpoint
        if locals.contains(r.source) {
            (port, remote) = (r.sourcePort, r.destinationEndpoint)
        } else if locals.contains(r.destination) {
            (port, remote) = (r.destinationPort, r.sourceEndpoint)
        } else {
            return nil
        }
        return state.withLock {
            $0.table[Key(transport: transport, port: port, remote: remote)] ?? $0.table[Key(transport: transport, port: port, remote: nil)]
        }
    }

    /// Scanning takes milliseconds, so it happens off the capture's path and at most twice a second.
    private func refreshIfStale() {
        let isDue = state.withLock { s in
            if s.isRefreshing { return false }
            if let last = s.refreshed, last.duration(to: .now) < .milliseconds(500) { return false }
            s.isRefreshing = true
            return true
        }
        guard isDue else { return }
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            var found = [Key: ProcessIdentity]()
            for e in SocketEntry.all() {
                found[Key(transport: e.transport, port: e.local.port, remote: e.remote.port == 0 ? nil : e.remote)] = e.process
            }
            state.withLock { [found] in
                // Keep closed sockets for a while: their last packets are often still in flight.
                if $0.table.count > 20_000 { $0.table = [:] }
                $0.table.merge(found) { $1 }
                $0.refreshed = .now
                $0.isRefreshing = false
            }
        }
    }
}
