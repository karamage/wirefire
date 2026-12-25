import AppKit
import SwiftUI
import UniformTypeIdentifiers
import WireCore

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuItemValidation {
    private var controllers: [CaptureWindowController] = []
    private var utilityWindows: [String: NSWindow] = [:]

    func applicationWillFinishLaunching(_ notification: Notification) {
        UserDefaults.standard.register(defaults: [Preferences.Key.fontSize: 12.0, Preferences.Key.showsNames: true])
        NSApp.mainMenu = MainMenu.make()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let script = SnapshotScript.fromEnvironment() { return script.run(self) }
        if controllers.isEmpty { newWindow(nil) }
        NSApp.activate()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls where url.isFileURL { open(url) }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { newWindow(nil) }
        return true
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let unsaved = controllers.filter { $0.session.isUnsaved || $0.session.isCapturing }.count
        guard unsaved > 0 else { return .terminateNow }
        let alert = NSAlert()
        alert.messageText = String(localized: "Quit without saving?")
        alert.informativeText = String(localized: "\(unsaved) captures have not been saved and will be lost.")
        alert.addButton(withTitle: String(localized: "Quit")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        return alert.runModal() == .alertFirstButtonReturn ? .terminateNow : .terminateCancel
    }

    func applicationWillTerminate(_ notification: Notification) { controllers.forEach { $0.session.close() } }

    // MARK: Windows

    var current: CaptureWindowController? { (NSApp.mainWindow ?? NSApp.keyWindow)?.windowController as? CaptureWindowController }

    @discardableResult
    func makeWindow() -> CaptureWindowController {
        let c = CaptureWindowController()
        c.onClose = { [weak self, weak c] in self?.controllers.removeAll { $0 === c } }
        if let last = controllers.last?.window { c.window?.setFrameTopLeftPoint(last.cascadeTopLeft(from: NSPoint(x: last.frame.minX, y: last.frame.maxY))) }
        controllers.append(c)
        c.showWindow(nil)
        return c
    }

    @objc func newWindow(_ sender: Any?) { makeWindow() }

    func open(_ url: URL) {
        if let existing = controllers.first(where: { $0.session.fileURL == url }) { return existing.showWindow(nil) }
        // Reuse a window that still shows the welcome screen.
        let target = controllers.first { $0.session.isEmpty } ?? makeWindow()
        target.showWindow(nil)
        target.session.open(url)
    }

    @objc func openDocument(_ sender: Any?) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.message = String(localized: "Choose pcap, pcapng, or gzip-compressed capture files.")
        if panel.runModal() == .OK { panel.urls.forEach(open) }
    }

    func showUtility(_ id: String, title: String, size: NSSize, _ content: some View) {
        if let window = utilityWindows[id] { return window.makeKeyAndOrderFront(nil) }
        let window = NSWindow(contentViewController: NSHostingController(rootView: content))
        window.title = title
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
        window.setContentSize(size)
        window.isReleasedWhenClosed = false
        window.center()
        window.setFrameAutosaveName(id)
        utilityWindows[id] = window
        window.makeKeyAndOrderFront(nil)
    }

    @objc func showConnections(_ sender: Any?) {
        showUtility("connections", title: String(localized: "Open Connections"), size: NSSize(width: 900, height: 560), ConnectionsView())
    }

    @objc func showSettings(_ sender: Any?) {
        showUtility("settings", title: String(localized: "Settings"), size: NSSize(width: 520, height: 380), SettingsView { [weak self] in
            self?.controllers.forEach { $0.session.applyKeyLog() }
        })
    }

    @objc func showFilterReference(_ sender: Any?) {
        showUtility("reference", title: String(localized: "Filter Reference"), size: NSSize(width: 820, height: 600), FilterReferenceView())
    }

    @objc func clearRecentDocuments(_ sender: Any?) { NSDocumentController.shared.clearRecentDocuments(sender) }

    func validateMenuItem(_ item: NSMenuItem) -> Bool { true }
}

@MainActor
final class CaptureWindowController: NSWindowController, NSWindowDelegate, NSMenuItemValidation {
    let session = CaptureSession()
    let ui = WindowState()
    var onClose: (() -> Void)?

    init() {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1280, height: 820),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: true)
        super.init(window: window)
        let host = NSHostingController(rootView: RootView().environment(session).environment(ui))
        host.sceneBridgingOptions = [.toolbars, .title]
        host.sizingOptions = [.minSize]
        window.contentViewController = host
        window.toolbarStyle = .unified
        window.tabbingMode = .preferred
        window.tabbingIdentifier = "capture"
        window.setContentSize(NSSize(width: 1280, height: 820))
        window.center()
        window.delegate = self
        window.isReleasedWhenClosed = false
    }

    @available(*, unavailable) required init?(coder: NSCoder) { fatalError() }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard session.isUnsaved || session.isCapturing else { return true }
        let alert = NSAlert()
        alert.messageText = String(localized: "Save this capture before closing?")
        alert.informativeText = String(localized: "The captured packets are lost if you do not save them.")
        alert.addButton(withTitle: String(localized: "Save…"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        alert.addButton(withTitle: String(localized: "Discard")).hasDestructiveAction = true
        alert.beginSheetModal(for: sender) { [self] response in
            switch response {
            case .alertFirstButtonReturn:
                session.stop()
                saveDocument(nil)
            case .alertThirdButtonReturn: close()
            default: break
            }
        }
        return false
    }

    func windowWillClose(_ notification: Notification) {
        session.close()
        onClose?()
    }

    // MARK: Menu actions

    @objc func saveDocument(_ sender: Any?) {
        guard let window else { return }
        let panel = NSSavePanel(), options = SaveOptions(hasFilter: session.filter != nil, hasSecrets: !session.snapshot.keyLog.isEmpty)
        let base = session.fileURL?.deletingPathExtension().lastPathComponent ?? "capture"
        panel.nameFieldStringValue = "\(base).pcapng"
        panel.allowedContentTypes = [UTType(filenameExtension: "pcapng"), UTType(filenameExtension: "pcap")].compactMap { $0 }
        panel.accessoryView = NSHostingView(rootView: SaveOptionsView(options: options))
        panel.beginSheetModal(for: window) { [self] in
            guard $0 == .OK, let url = panel.url else { return }
            session.write(to: url, format: url.pathExtension.lowercased() == "pcap" ? .pcap : .pcapng,
                          onlyVisible: options.onlyVisible, includeSecrets: options.includeSecrets)
        }
    }

    @objc func exportText(_ sender: Any?) {
        guard let window else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "packets.csv"
        panel.allowedContentTypes = [.commaSeparatedText, .json, .plainText]
        panel.isExtensionHidden = false
        panel.message = String(localized: "The file name's extension selects the format: csv, json (one object per line), or txt.")
        panel.beginSheetModal(for: window) { [self] in if $0 == .OK, let url = panel.url { session.exportText(to: url) } }
    }

    @objc func toggleCapture(_ sender: Any?) {
        if session.isCapturing { session.stop() } else if session.lastRequest != nil { confirmDiscard { self.session.restart() } }
    }

    /// Asks before a new capture replaces unsaved packets.
    func confirmDiscard(then action: @escaping () -> Void) {
        guard session.isUnsaved, let window else { return action() }
        let alert = NSAlert()
        alert.messageText = String(localized: "Start a new capture without saving this one?")
        alert.informativeText = String(localized: "The captured packets are lost if you do not save them.")
        alert.addButton(withTitle: String(localized: "Discard and Start")).hasDestructiveAction = true
        alert.addButton(withTitle: String(localized: "Cancel"))
        alert.beginSheetModal(for: window) { if $0 == .alertFirstButtonReturn { action() } }
    }

    @objc func focusFilter(_ sender: Any?) { session.pane = .packets; ui.filterFocusRequests += 1 }
    @objc func clearFilter(_ sender: Any?) { session.clearFilter() }
    @objc func goToPacket(_ sender: Any?) { ui.sheet = .goToPacket }
    @objc func followStream(_ sender: Any?) { if let flow = session.selectedFlow { ui.sheet = .stream(flow) } }
    @objc func filterConversation(_ sender: Any?) { if let flow = session.selectedFlow { session.setFilter(CaptureSession.filter(for: flow)) } }
    @objc func selectPane(_ sender: NSMenuItem) { session.pane = CaptureSession.Pane.allCases[sender.tag] }
    @objc func selectTimeFormat(_ sender: NSMenuItem) { UserDefaults.standard.set(TimeFormat.allCases[sender.tag].rawValue, forKey: Preferences.Key.timeFormat) }
    @objc func toggleNames(_ sender: Any?) {
        UserDefaults.standard.set(!UserDefaults.standard.bool(forKey: Preferences.Key.showsNames), forKey: Preferences.Key.showsNames)
    }
    @objc func makeTextLarger(_ sender: Any?) { changeFont(1) }
    @objc func makeTextSmaller(_ sender: Any?) { changeFont(-1) }

    private func changeFont(_ delta: Double) {
        let size = UserDefaults.standard.double(forKey: Preferences.Key.fontSize)
        UserDefaults.standard.set(min(20, max(9, size + delta)), forKey: Preferences.Key.fontSize)
    }

    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        let hasPackets = !session.snapshot.packets.isEmpty
        switch item.action {
        case #selector(toggleCapture):
            item.title = session.isCapturing ? String(localized: "Stop Capture") : String(localized: "Restart Capture")
            return session.isCapturing || session.lastRequest != nil
        case #selector(saveDocument), #selector(exportText): return hasPackets && !session.isLoading
        case #selector(focusFilter), #selector(goToPacket): return hasPackets
        case #selector(clearFilter): return session.filter != nil || !session.filterText.isEmpty
        case #selector(followStream):
            return session.selectedFlow.map { $0.transport == .tcp || $0.transport == .udp } ?? false
        case #selector(filterConversation): return session.selectedFlow != nil
        case #selector(selectPane):
            item.state = session.pane == CaptureSession.Pane.allCases[item.tag] ? .on : .off
            return !session.isEmpty
        case #selector(selectTimeFormat):
            let current = UserDefaults.standard.string(forKey: Preferences.Key.timeFormat) ?? TimeFormat.relative.rawValue
            item.state = TimeFormat.allCases[item.tag].rawValue == current ? .on : .off
            return true
        case #selector(toggleNames):
            item.state = UserDefaults.standard.bool(forKey: Preferences.Key.showsNames) ? .on : .off
            return true
        default: return true
        }
    }
}

/// Per-window presentation state that is not part of the capture.
@MainActor @Observable
final class WindowState {
    enum Sheet: Identifiable {
        case goToPacket, remote
        case stream(FlowSummary)

        var id: String {
            switch self {
            case .goToPacket: return "goto"
            case .remote: return "remote"
            case .stream(let f): return "stream\(f.id)"
            }
        }
    }

    var sheet: Sheet?
    /// Selects the first row of the HTTP list, for screenshots.
    var previewsFirstRow = false
    var streamTab = StreamView.Tab.contents
    var filterFocusRequests = 0
}
