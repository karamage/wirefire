# Architecture

```
tcpdump / ssh / file ──bytes──▶ CaptureParser ─▶ Tracker ─▶ CaptureSnapshot ─▶ app, CLI
                                                    │
                                              Dissector (one implementation, three modes)
```

| Target | Contents | May not |
|---|---|---|
| `WireCore` | Parsing, dissection, stream tracking, decryption, filters, export | use UI frameworks, start processes, or need privileges |
| `WireCapture` | Capture commands, sockets, interfaces, process lookup | parse packets |
| `wirefire` | Command-line tool | |
| `WirefireApp` | SwiftUI, with AppKit for the packet list, field tree, and bytes | |

## Privileges

Capturing needs access to `/dev/bpf*`, which only root has by default. Packet dissectors handle input chosen by attackers, so they must not run as root.

1. The app creates a Unix socket in a directory that only the user can access.
2. macOS asks for an administrator password. With it, a short shell command runs Apple's `/usr/sbin/tcpdump` and pipes its output into the socket with `/usr/bin/nc`.
3. The app accepts only a peer that runs as root or as the same user, and parses the stream without privileges.

The privileged side only connects to the socket. It never opens or creates a file at a path that the user controls. When the app hangs up, crashes included, `nc` exits and the shell stops `tcpdump`. Interface names are checked against a strict pattern, and the capture filter is compiled by libpcap in the app first and then passed as one quoted argument.

If your user can already read `/dev/bpf*`, no password is needed.

## One pass, then on demand

The first pass visits each packet once. `Tracker` follows connections, reassembles streams, pairs requests with responses, decrypts, and stores a compact `PacketRecord`. The field tree is not stored. Selecting a packet, or filtering by a field, dissects it again with the state that the tracker recorded.

The same dissector code runs in every mode, so the list, the tree, and the filters cannot disagree:

- `summary` fills in the columns during the first pass
- `tree` creates every field, for the detail view
- `filter` collects only the fields that the filter needs

Bytes are memory-mapped. `PacketTable` is copy-on-write in chunks, so the app can take a snapshot of a growing capture without copying it. Filters run on all cores.

## Untrusted input

- `ByteView` checks every access. Reading past the end throws, and the packet is marked as malformed or cut short.
- Lengths and counts from packets never size an allocation without a limit. Decompression, reassembly, and stored bodies have budgets.
- Recursion (tunnels in tunnels, DNS compression) has a depth limit.
- `RobustnessTests` mutates and truncates every fixture. `WIREFIRE_FUZZ=350 Scripts/test.sh RobustnessTests` runs more rounds.
