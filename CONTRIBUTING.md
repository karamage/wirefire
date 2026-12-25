# Contributing

```sh
Scripts/test.sh                    # all tests
Scripts/test.sh FilterTests        # one suite
CONFIG=debug Scripts/build-app.sh  # dist/Wirefire.app
```

The tests need the full Xcode, not only the command-line tools. They need no administrator rights.

## Adding a protocol

1. Declare its fields in a struct next to a similar protocol in `Sources/WireCore/Dissect/`, and add it to `AllFields.swift`. Use Wireshark's field names, so that filters work in both programs.
2. Write the dissector. `c.layer` adds a protocol to the tree; `c.u16` and similar functions read a value and add its field. Do not check lengths yourself: reads past the end throw, and the caller marks the packet.
3. Register it by port or by content in `Payload.swift`.
4. Test it with bytes from the protocol's specification or an independent implementation, not with bytes produced by your own understanding of the format.

## Rules

- No dependencies.
- `WireCore` stays free of UI, processes, and privileges.
- Never add real traffic to the repository. It contains addresses, names, and often credentials. `Scripts/make-sample.py` shows how to build captures; the test fixtures were recorded between local processes.
- A finding must be right far more often than it is wrong. Its explanation says what happened, why it matters, and what to check next.
- After changing text in the app, run `Scripts/check-localization.py` and update `Resources/ja.lproj`.

## Screenshots

```sh
WIREFIRE_SNAPSHOTS=out WIREFIRE_CAPTURE=Resources/Sample.pcapng dist/Wirefire.app/Contents/MacOS/Wirefire
```

This renders every screen and quits. Set `WIREFIRE_APPEARANCE=dark` for dark mode. The first screen shows your own interfaces and addresses, so do not publish it.
