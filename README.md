<div align="center">
<img src="docs/images/icon.png" width="128" alt="">

# Wirefire

**A native packet analyzer for the Mac.** Written in Swift, without a single dependency.

[日本語](README.ja.md)
</div>

![The overview lists what is wrong with a capture](docs/images/overview.png)

Wirefire captures and dissects network traffic like Wireshark, and speaks the same filter language. It differs in three ways:

- **It starts with the diagnosis.** The overview says what is wrong (refused connections, retransmissions, DNS timeouts, expired certificates, passwords in clear text), why it matters, and which packets prove it.
- **It knows which app sent each packet.** Captures on this Mac carry the process name, so `process.name == "Safari"` is a filter.
- **It never runs as root.** Only Apple's own `tcpdump` gets administrator rights. The code that parses hostile bytes has none.

## Install

Requires macOS 14 or later. Building requires Xcode with Swift 6. Developed and tested on macOS 26 with Xcode 26; reports from older versions are welcome.

```sh
git clone https://github.com/karamage/wirefire.git && cd wirefire
Scripts/build-app.sh            # creates dist/Wirefire.app
open dist/Wirefire.app
```

> **Status:** first version. Analysis of capture files is well tested. Live capture through the administrator prompt and over SSH is covered only by automated tests with stand-ins, so please [report](https://github.com/karamage/wirefire/issues) how it works for you.

No capture at hand? Click **Explore a Sample Capture** on the first screen.

## What it does

| | |
|---|---|
| ![Packet list with details and bytes](docs/images/packets.png) | **Packets.** List, field tree, and bytes. Selecting a field shows its bytes, also in reassembled and decrypted data. Right-click any field to filter by it. |
| ![HTTP requests with a waterfall](docs/images/http.png) | **HTTP.** Every HTTP/1.1 and HTTP/2 request with a waterfall, headers, and the decompressed body (gzip, deflate, Brotli). Copy any request as cURL. |
| ![Sequence numbers over time](docs/images/stream-sequence.png) | **Conversations.** Read a stream as text or hex, as a sequence diagram, or as a plot of sequence numbers that makes stalls visible. |
| ![Throughput over time](docs/images/graph.png) | **Statistics.** Throughput, retransmissions, protocols, endpoints, processes, DNS timing, and TLS sessions with JA3 and JA4 fingerprints. |

- **TLS decryption** for TLS 1.2 and 1.3 with an `SSLKEYLOGFILE`, or with secrets embedded in a pcapng file
- **Capture** from one or several interfaces, or from another machine over SSH
- **Files:** pcap and pcapng, also gzip-compressed. Saves processes, comments, and optionally TLS secrets in pcapng; exports CSV, JSON, and text
- **Protocols:** Ethernet, Wi-Fi, VLAN, PPPoE, MPLS, IPv4, IPv6, ICMP, IGMP, TCP, UDP, SCTP, GRE, VXLAN, IPsec, WireGuard, OSPF, BGP, VRRP, STP, LLDP, DNS, mDNS, LLMNR, DHCP, NTP, TLS, QUIC, HTTP, HTTP/2, gRPC, WebSocket, SSH, SMB2, RDP, LDAP, RADIUS, SNMP, Syslog, SIP, RTP, MQTT, MySQL, PostgreSQL, Redis, Memcached, FTP, SMTP, IMAP, POP3, and more. `wirefire fields` lists all filter fields
- **Large files:** a 769 MB capture with one million packets opens in about five seconds on an 8-core Apple silicon Mac
- English and Japanese, light and dark mode

## Filters

Display filters use Wireshark's syntax, with completion and suggestions for typos.

```
tcp.port == 443 && ip.addr == 192.168.1.0/24
http.response.code >= 500
tls.handshake.extensions_server_name contains "example"
dns.time > 0.2
tcp.analysis.retransmission && process.name == "node"
```

## Decrypting TLS

Programs that support `SSLKEYLOGFILE` (Firefox, Chrome, curl, Node.js) write their session keys to a file:

```sh
export SSLKEYLOGFILE=~/tls-keys.log
open -a Firefox
```

Choose that file under **Settings → TLS Decryption**. Anyone who has it can decrypt the recorded traffic, so delete it afterwards.

## Command line

The app contains a command-line tool, `Wirefire.app/Contents/Helpers/wirefire`.

```sh
wirefire stats trace.pcapng                          # overview and findings
wirefire read trace.pcapng -Y 'http.response' --json
wirefire http trace.pcapng -k tls-keys.log
sudo wirefire capture en0 -f 'tcp port 443' -w out.pcapng
wirefire capture --ssh admin@router.example -f 'port 53'
wirefire connections                                 # open sockets and their processes
```

## When to use Wireshark instead

Wireshark has over 25 years of work in it. Wirefire is young. Use Wireshark if you need:

- one of its thousands of protocols that Wirefire does not know
- QUIC and HTTP/3 decryption. Wirefire decrypts only QUIC's initial packets, which name the server
- DTLS, Kerberos, IPsec, or WPA decryption
- Lua plugins, custom columns, or coloring rules

Filters, pcapng files, and key logs work in both, so you can switch at any time.

## Privacy

Wirefire makes no network connections except the SSH captures you start. It has no telemetry and does not look up host names; names come from the capture itself. [ARCHITECTURE.md](ARCHITECTURE.md) explains how privileges are separated.

Capture only traffic that you are allowed to see.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A new dissector is a good first contribution: most take fewer than 100 lines.

[MIT license](LICENSE)
