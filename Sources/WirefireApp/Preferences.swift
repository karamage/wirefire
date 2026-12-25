import Foundation
import WireCapture
import WireCore

/// Settings shared by all windows.
@MainActor
enum Preferences {
    enum Key {
        static let keyLog = "keyLogPath", filters = "recentFilters", timeFormat = "timeFormat", fontSize = "listFontSize"
        static let showsNames = "showsNames", captureFilter = "captureFilter", sshTarget = "sshTarget"
    }

    private static var defaults: UserDefaults { .standard }

    static var keyLogURL: URL? {
        get { defaults.string(forKey: Key.keyLog).map { URL(fileURLWithPath: $0) } }
        set { defaults.set(newValue?.path, forKey: Key.keyLog) }
    }

    static var keyLogDate: Date? {
        keyLogURL.flatMap { try? FileManager.default.attributesOfItem(atPath: $0.path)[.modificationDate] as? Date }
    }

    static func loadKeyLog() -> TLSKeyLog { keyLogURL.flatMap { try? TLSKeyLog(contentsOf: $0) } ?? TLSKeyLog() }

    static var recentFilters: [String] { defaults.stringArray(forKey: Key.filters) ?? [] }

    static func remember(filter: String) {
        guard !SnapshotScript.isRequested else { return }
        defaults.set(Array(([filter] + recentFilters.filter { $0 != filter }).prefix(12)), forKey: Key.filters)
    }

    static var sshTarget: CaptureRequest.SSHTarget? {
        get { defaults.data(forKey: Key.sshTarget).flatMap { try? JSONDecoder().decode(CaptureRequest.SSHTarget.self, from: $0) } }
        set { defaults.set(newValue.flatMap { try? JSONEncoder().encode($0) }, forKey: Key.sshTarget) }
    }
}
