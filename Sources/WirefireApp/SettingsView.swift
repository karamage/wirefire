import SwiftUI
import WireCore

struct SettingsView: View {
    let onKeyLogChange: () -> Void
    @AppStorage(Preferences.Key.fontSize) private var fontSize = 12.0
    @AppStorage(Preferences.Key.showsNames) private var showsNames = true
    @State private var keyLog = Preferences.keyLogURL
    @State private var connections: Int?

    private static let setup = "export SSLKEYLOGFILE=~/sslkeys.log"

    var body: some View {
        Form {
            Section("TLS Decryption") {
                LabeledContent("Key log file") {
                    HStack {
                        if let keyLog {
                            Text(verbatim: keyLog.lastPathComponent).help(Text(verbatim: keyLog.path))
                            if let connections { Text("(\(connections) connections)").foregroundStyle(.secondary) }
                            Button("Remove") { set(nil) }
                        }
                        Button("Choose…", action: choose)
                    }
                }
                VStack(alignment: .leading, spacing: 8) {
                    Text("Firefox, Chrome, curl, Node.js, and other programs write their session keys to a file when SSLKEYLOGFILE is set. Run this in Terminal, start the program from there, and choose the file here.")
                        .foregroundStyle(.secondary)
                    HStack {
                        Text(verbatim: Self.setup).font(.body.monospaced()).textSelection(.enabled)
                        Button("Copy") { NSPasteboard.copy(Self.setup) }
                    }
                    Text("Anyone with this file can decrypt the recorded traffic. Delete it when you are done.").foregroundStyle(.secondary)
                }
            }
            Section("Packet List") {
                Stepper(value: $fontSize, in: 9...20) { LabeledContent("Text size") { Text(verbatim: String(Int(fontSize))) } }
                Toggle("Show host names", isOn: $showsNames)
                Text("Names come from DNS answers and TLS handshakes in the capture. Wirefire never looks up addresses itself.").foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 480, minHeight: 380)
        .onAppear(perform: count)
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.showsHiddenFiles = true
        panel.message = String(localized: "Choose a key log file in SSLKEYLOGFILE format.")
        if panel.runModal() == .OK { set(panel.url) }
    }

    private func set(_ url: URL?) {
        Preferences.keyLogURL = url
        keyLog = url
        count()
        onKeyLogChange()
    }

    private func count() { connections = keyLog == nil ? nil : Preferences.loadKeyLog().connectionCount }
}

struct FilterReferenceView: View {
    @State private var search = ""

    private static let examples: [(String, LocalizedStringKey)] = [
        ("ip.addr == 192.168.1.0/24", "Traffic from or to a network"),
        ("tcp.port in {80, 443, 8000..8999}", "Any of several ports"),
        ("process.name == \"curl\"", "Traffic of one program"),
        ("http.request.method == \"POST\"", "HTTP requests by method"),
        ("tls.handshake.extensions_server_name contains \"example\"", "TLS connections by server name"),
        ("frame contains \"password\"", "Text anywhere in a packet"),
        ("eth.src[0:3] == 00:1b:63", "A slice of a field's bytes"),
        ("http.host matches \"^api\\\\.\"", "A regular expression"),
        ("!(arp || mdns)", "Everything except some protocols"),
    ]

    var body: some View {
        let fields = search.isEmpty ? FieldRegistry.shared.suggestions(for: "", limit: 1000) : FieldRegistry.shared.suggestions(for: search, limit: 200)
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 10) {
                Text("Display filters use Wireshark's syntax.").font(.headline)
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 18, verticalSpacing: 5) {
                    ForEach(Self.examples, id: \.0) { e in
                        GridRow {
                            Text(verbatim: e.0).font(.body.monospaced()).textSelection(.enabled)
                            Text(e.1).foregroundStyle(.secondary)
                        }
                    }
                }
                TextField("Search fields", text: $search).textFieldStyle(.roundedBorder)
            }
            .padding(16)
            Table(fields) {
                TableColumn("Field") { Text(verbatim: $0.name).font(.body.monospaced()).textSelection(.enabled) }
                TableColumn("Type") { Text(verbatim: localized($0.type.label)) }.width(110)
                TableColumn("Meaning") { Text(verbatim: $0.detail) }
            }
        }
        .frame(minWidth: 640, minHeight: 420)
    }
}
