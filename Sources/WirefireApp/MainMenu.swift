import AppKit

/// The menu bar. Items without a target travel the responder chain to the front window.
@MainActor
enum MainMenu {
    static func make() -> NSMenu {
        let main = NSMenu()
        add(to: main, "Wirefire", [
            item("About Wirefire", #selector(NSApplication.orderFrontStandardAboutPanel(_:))),
            .separator(),
            item("Settings…", #selector(AppDelegate.showSettings), ","),
            .separator(),
            item("Hide Wirefire", #selector(NSApplication.hide(_:)), "h"),
            item("Hide Others", #selector(NSApplication.hideOtherApplications(_:)), "h", [.command, .option]),
            item("Show All", #selector(NSApplication.unhideAllApplications(_:))),
            .separator(),
            item("Quit Wirefire", #selector(NSApplication.terminate(_:)), "q"),
        ])
        let recent = NSMenuItem(title: String(localized: "Open Recent"), action: nil, keyEquivalent: "")
        recent.submenu = RecentMenu()
        add(to: main, String(localized: "File"), [
            item("New Capture Window", #selector(AppDelegate.newWindow), "n"),
            item("Open…", #selector(AppDelegate.openDocument), "o"),
            recent,
            .separator(),
            item("Close", #selector(NSWindow.performClose(_:)), "w"),
            item("Save As…", #selector(CaptureWindowController.saveDocument), "s"),
            item("Export Packet List…", #selector(CaptureWindowController.exportText), "e", [.command, .shift]),
        ])
        add(to: main, String(localized: "Edit"), [
            item("Undo", Selector(("undo:")), "z"),
            item("Redo", Selector(("redo:")), "z", [.command, .shift]),
            .separator(),
            item("Cut", #selector(NSText.cut(_:)), "x"),
            item("Copy", #selector(NSText.copy(_:)), "c"),
            item("Paste", #selector(NSText.paste(_:)), "v"),
            item("Select All", #selector(NSText.selectAll(_:)), "a"),
            .separator(),
            item("Filter…", #selector(CaptureWindowController.focusFilter), "f"),
            item("Clear Filter", #selector(CaptureWindowController.clearFilter), "k", [.command, .shift]),
            item("Go to Packet…", #selector(CaptureWindowController.goToPacket), "l"),
        ])
        let titles = ["Overview", "Packets", "HTTP", "DNS", "TLS", "Conversations", "Endpoints", "Processes", "Protocols", "Graph"]
        var view = titles.enumerated().map { i, title in
            let entry = item(title, #selector(CaptureWindowController.selectPane), "\((i + 1) % 10)")
            entry.tag = i
            return entry
        }
        let time = NSMenuItem(title: String(localized: "Time Column"), action: nil, keyEquivalent: "")
        time.submenu = NSMenu()
        for (i, title) in ["Since First Packet", "Since Previous Packet", "Time of Day", "Date and Time"].enumerated() {
            let entry = item(title, #selector(CaptureWindowController.selectTimeFormat))
            entry.tag = i
            time.submenu?.addItem(entry)
        }
        view += [
            .separator(), time,
            item("Show Host Names", #selector(CaptureWindowController.toggleNames)),
            item("Make Text Bigger", #selector(CaptureWindowController.makeTextLarger), "+"),
            item("Make Text Smaller", #selector(CaptureWindowController.makeTextSmaller), "-"),
            .separator(),
            item("Enter Full Screen", #selector(NSWindow.toggleFullScreen(_:)), "f", [.command, .control]),
        ]
        add(to: main, String(localized: "View"), view)
        add(to: main, String(localized: "Capture"), [
            item("Restart Capture", #selector(CaptureWindowController.toggleCapture), "r"),
            .separator(),
            item("Follow Stream", #selector(CaptureWindowController.followStream), "f", [.command, .shift]),
            item("Show Only This Conversation", #selector(CaptureWindowController.filterConversation), "j"),
        ])
        let window = add(to: main, String(localized: "Window"), [
            item("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"),
            item("Zoom", #selector(NSWindow.performZoom(_:))),
            .separator(),
            item("Open Connections", #selector(AppDelegate.showConnections), "o", [.command, .shift]),
        ])
        NSApp.windowsMenu = window
        NSApp.helpMenu = add(to: main, String(localized: "Help"), [
            item("Filter Reference", #selector(AppDelegate.showFilterReference), "?"),
        ])
        return main
    }

    private static func item(_ title: String, _ action: Selector, _ key: String = "", _ modifiers: NSEvent.ModifierFlags = .command) -> NSMenuItem {
        let i = NSMenuItem(title: localized(title), action: action, keyEquivalent: key)
        i.keyEquivalentModifierMask = modifiers
        return i
    }

    @discardableResult
    private static func add(to main: NSMenu, _ title: String, _ items: [NSMenuItem]) -> NSMenu {
        let menu = NSMenu(title: title), holder = NSMenuItem()
        items.forEach(menu.addItem)
        holder.submenu = menu
        main.addItem(holder)
        return menu
    }
}

private final class RecentMenu: NSMenu, NSMenuDelegate {
    init() {
        super.init(title: "")
        delegate = self
    }

    @available(*, unavailable) required init(coder: NSCoder) { fatalError() }

    func menuNeedsUpdate(_ menu: NSMenu) {
        removeAllItems()
        for url in NSDocumentController.shared.recentDocumentURLs {
            let item = NSMenuItem(title: url.lastPathComponent, action: #selector(openRecent), keyEquivalent: "")
            item.target = self
            item.representedObject = url
            item.toolTip = url.path
            addItem(item)
        }
        if items.isEmpty { return }
        addItem(.separator())
        addItem(NSMenuItem(title: String(localized: "Clear Menu"), action: #selector(AppDelegate.clearRecentDocuments), keyEquivalent: ""))
    }

    @objc private func openRecent(_ sender: NSMenuItem) {
        guard let url = sender.representedObject as? URL else { return }
        MainActor.assumeIsolated { (NSApp.delegate as? AppDelegate)?.open(url) }
    }
}
