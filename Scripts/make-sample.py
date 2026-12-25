#!/usr/bin/env python3
"""Composes Resources/Sample.pcapng, the capture offered on the welcome screen.

Everything in it is synthetic: documentation addresses (RFC 5737), .test names, and TLS sessions recorded from
local fixture servers. It is meant to show every view of the app with something to find.
"""
import os
import random
import struct

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
FIXTURES = os.path.join(ROOT, "Tests/WireCoreTests/Fixtures")
START = 1798189200.0  # 2026-12-25 09:00 UTC, within the fixture certificate's validity
random.seed(1)

ME, ROUTER = "192.168.1.20", "192.168.1.1"
MY_MAC, ROUTER_MAC = bytes.fromhex("0200000000a1"), bytes.fromhex("0200000000b2")
PROCESSES = {"mDNSResponder": 312, "Safari": 2041, "node": 4410, "curl": 5127, "nsurlsessiond": 402, "timed": 171, "ping": 5130}
packets = []  # (time, frame, process or None, outbound)


def address(text):
    return bytes(int(x) for x in text.split("."))


def checksum(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def send(t, src, dst, proto, segment, process):
    if proto in (6, 17):
        at = 16 if proto == 6 else 6
        pseudo = address(src) + address(dst) + struct.pack(">BBH", 0, proto, len(segment))
        segment = segment[:at] + b"\0\0" + segment[at + 2:]
        segment = segment[:at] + struct.pack(">H", checksum(pseudo + segment)) + segment[at + 2:]
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(segment), random.randrange(65536), 0x4000, 64 if src == ME else 54, proto, 0)
    head += address(src) + address(dst)
    head = head[:10] + struct.pack(">H", checksum(head)) + head[12:]
    out = src == ME
    macs = ROUTER_MAC + MY_MAC if out else MY_MAC + ROUTER_MAC
    packets.append((t, macs + b"\x08\x00" + head + segment, process, out))


def udp(sport, dport, data):
    return struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data


def tcp(sport, dport, seq, ack, flags, data=b"", window=2058, options=b""):
    return struct.pack(">HHIIBBHHH", sport, dport, seq % 2**32, ack % 2**32, (20 + len(options)) << 2, flags, window, 0, 0) + options + data


def dns(t, name, answer, delay=0.012, rcode=0, qtype=1):
    ident, port = random.randrange(65536), random.randrange(50000, 60000)
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", qtype, 1)
    send(t, ME, ROUTER, 17, udp(port, 53, struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question), "mDNSResponder")
    if delay is None:
        return t
    record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + address(answer) if answer else b""
    send(t + delay, ROUTER, ME, 17, udp(53, port, struct.pack(">HHHHHH", ident, 0x8180 | rcode, 1, 1 if answer else 0, 0, 0) + question + record), "mDNSResponder")
    return t + delay


def replay(fixture, t, server, port, process, stretch):
    """Re-addresses a recorded fixture and spreads its packets over a plausible time."""
    data, at = open(os.path.join(FIXTURES, fixture), "rb").read(), 24
    previous = None
    while at < len(data):
        n = struct.unpack_from("<I", data, at + 8)[0]
        frame = data[at + 16:at + 16 + n]
        at += 16 + n
        ip = frame[14:]
        segment = bytearray(ip[20:struct.unpack_from(">H", ip, 2)[0]])
        out = ip[12:16] == bytes([10, 0, 0, 2])
        struct.pack_into(">H", segment, 0 if out else 2, port)
        if previous is not None:
            t += random.uniform(0.6, 1.4) * (stretch if previous != out else stretch / 40)
        previous = out
        send(t, *((ME, server) if out else (server, ME)), 6, bytes(segment), process)
    return t


SYN_OPTIONS = bytes.fromhex("020405b4010303060402 0000".replace(" ", ""))


def download(t, server, port, process, host, path, segments, rtt):
    """A cleartext download with slow start, one burst of loss, and its recovery."""
    c, s = 1000, 9000
    up = lambda at, seg: send(at, ME, server, 6, seg, process)
    down = lambda at, seg: send(at, server, ME, 6, seg, process)
    up(t, tcp(port, 80, c, 0, 2, options=SYN_OPTIONS))
    down(t + rtt, tcp(80, port, s, c + 1, 18, options=SYN_OPTIONS))
    c, s, t = c + 1, s + 1, t + rtt + 0.0002
    up(t, tcp(port, 80, c, s, 16))
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sample/1.0\r\nAccept: */*\r\n\r\n".encode()
    up(t + 0.0001, tcp(port, 80, c, s, 24, request))
    c, t = c + len(request), t + rtt * 1.5
    head = f"HTTP/1.1 200 OK\r\nServer: sample\r\nContent-Type: application/octet-stream\r\nContent-Length: {segments * 1448}\r\n\r\n".encode()
    down(t, tcp(80, port, s, c, 24, head))
    s += len(head)
    payload = bytes(random.randrange(256) for _ in range(1448))
    base, sent, window, lost, recovered = s, 0, 10, None, False
    while sent < segments:
        burst = min(window, segments - sent)
        for i in range(burst):
            at = t + i * 0.00035
            if lost is None and not recovered and sent + i == segments // 2:
                lost = sent + i
                continue
            down(at, tcp(80, port, base + (sent + i) * 1448, c, 16, payload))
            if lost is not None and sent + i > lost:
                up(at + 0.0001, tcp(port, 80, c, base + lost * 1448, 16))
            elif i % 2:
                up(at + 0.0001, tcp(port, 80, c, base + (sent + i + 1) * 1448, 16))
        t += max(rtt, burst * 0.00035)
        sent += burst
        if lost is not None:
            t += rtt * 0.6
            down(t, tcp(80, port, base + lost * 1448, c, 16, payload))
            up(t + 0.0002, tcp(port, 80, c, base + sent * 1448, 16))
            t, window, lost = t + rtt, max(4, window // 2), None
            recovered = True
        else:
            window = min(48, window + 4 if recovered else window * 2)
    s = base + segments * 1448
    up(t, tcp(port, 80, c, s, 17))
    down(t + rtt, tcp(80, port, s, c + 1, 17))
    up(t + rtt + 0.0001, tcp(port, 80, c + 1, s + 1, 16))
    return t


def arp(t, op, smac, sip, tmac, tip):
    out = smac == MY_MAC
    target = b"\xff" * 6 if op == 1 else tmac
    packets.append((t, target + smac + b"\x08\x06" + struct.pack(">HHBBH", 1, 0x0800, 6, 4, op) + smac + address(sip) + tmac + address(tip), None, out))


arp(0, 1, MY_MAC, ME, b"\0" * 6, ROUTER)
arp(0.002, 2, ROUTER_MAC, ROUTER, MY_MAC, ME)
t = dns(0.12, "wirefire.test", "203.0.113.10")
replay("h2.pcap", t + 0.004, "203.0.113.10", 51820, "Safari", 0.024)
t = dns(0.31, "api.wirefire.test", "203.0.113.22", 0.034)
replay("tls12-gcm.pcap", t + 0.003, "203.0.113.22", 51833, "node", 0.041)
t = dns(1.1, "plain.test", "198.51.100.80", 0.261)
replay("http1.pcap", t + 0.004, "198.51.100.80", 51840, "curl", 0.052)
dns(1.62, "printer.lan", None, 0.021, rcode=3)
t = dns(1.9, "downloads.test", "198.51.100.7", 0.018)
download(t + 0.004, "198.51.100.7", 51851, "nsurlsessiond", "downloads.test", "/release/image.bin", 420, 0.046)
dns(0.9, "telemetry.test", None, None)
for i in range(3):  # connection refused, tried again
    port = 51860 + i
    send(2.5 + i * 0.4, ME, "192.168.1.50", 6, tcp(port, 5432, 77, 0, 2, options=SYN_OPTIONS), "node")
    send(2.5012 + i * 0.4, "192.168.1.50", ME, 6, tcp(5432, port, 0, 78, 20, window=0), "node")
for wait in (0, 1, 3):  # silently dropped
    send(1.2 + wait, ME, "203.0.113.99", 6, tcp(51871, 8443, 500, 0, 2, options=SYN_OPTIONS), "curl")
for i in range(5):
    body = struct.pack(">HH", 0x1F2E, i) + bytes(range(56))
    for at, src, dst, kind in ((1 + i, ME, "203.0.113.10", 8), (1.0231 + i + random.random() / 200, "203.0.113.10", ME, 0)):
        message = struct.pack(">BBH", kind, 0, 0) + body
        send(at, src, dst, 1, message[:2] + struct.pack(">H", checksum(message)) + message[4:], "ping")
now = int((START + 2208988800 + 3.3)) << 32
send(3.3, ME, "192.0.2.123", 17, udp(123, 123, bytes([0x23, 0, 6, 0xEC]) + b"\0" * 36 + struct.pack(">Q", now)), "timed")
send(3.328, "192.0.2.123", ME, 17, udp(123, 123, bytes([0x24, 1, 6, 0xEC]) + b"\0" * 8 + b"GPS\0" + struct.pack(">QQQQ", now - 9, now, now + 1, now + 2)), "timed")


def option(code, value):
    return struct.pack("<HH", code, len(value)) + value + b"\0" * (-len(value) % 4)


def block(kind, body):
    return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)


keys = b"".join(open(os.path.join(FIXTURES, f), "rb").read() for f in ("h2.keys", "tls12-gcm.keys"))
out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + option(4, b"Wirefire make-sample.py") + bytes(4))
out += block(10, struct.pack("<II", 0x544C534B, len(keys)) + keys + b"\0" * (-len(keys) % 4))
out += block(1, struct.pack("<HHI", 1, 0, 0) + option(2, b"en0") + option(9, b"\x09") + bytes(4))
indexes = {}
for t, frame, process, outbound in sorted(packets, key=lambda p: p[0]):
    options = option(2, struct.pack("<I", 2 if outbound else 1))
    if process:
        if process not in indexes:
            indexes[process] = len(indexes)
            out += block(0x80000001, struct.pack("<I", PROCESSES[process]) + option(2, process.encode()) + bytes(4))
        options += option(0x8001, struct.pack("<I", indexes[process]))
    ns = int((START + t) * 1e6) * 1000
    out += block(6, struct.pack("<IIIII", 0, ns >> 32, ns & 0xFFFFFFFF, len(frame), len(frame)) + frame + b"\0" * (-len(frame) % 4) + options + bytes(4))
with open(os.path.join(ROOT, "Resources/Sample.pcapng"), "wb") as f:
    f.write(out)
print(len(packets), "packets,", len(out), "bytes")
