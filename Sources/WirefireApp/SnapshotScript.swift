import AppKit
import SwiftUI
import WireCapture
import WireCore

/// Renders every screen to PNG files and quits. Used for the README's pictures and to check layouts in CI.
///
/// With WIREFIRE_STREAM set to a shell command that writes a capture, it also exercises live capturing.
///
///     WIREFIRE_SNAPSHOTS=out WIREFIRE_CAPTURE=file.pcapng [WIREFIRE_APPEARANCE=dark] Wirefire.app/Contents/MacOS/Wirefire
@MainActor
struct SnapshotScript {
    let output: URL, capture: URL, isDark: Bool

    /// Automated runs leave no trace in the user's recent files and filters.
    static let isRequested = ProcessInfo.processInfo.environment["WIREFIRE_SNAPSHOTS"] != nil

    static func fromEnvironment() -> SnapshotScript? {
        let e = ProcessInfo.processInfo.environment
        guard let out = e["WIREFIRE_SNAPSHOTS"], let capture = e["WIREFIRE_CAPTURE"] else { return nil }
        return SnapshotScript(output: URL(fileURLWithPath: out), capture: URL(fileURLWithPath: capture), isDark: e["WIREFIRE_APPEARANCE"] == "dark")
    }

    func run(_ app: AppDelegate) {
        NSApp.appearance = NSAppearance(named: isDark ? .darkAqua : .aqua)
        Task {
            try? FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
            let controller = app.makeWindow(), session = controller.session
            guard let window = controller.window else { return }
            await settle(2.5)
            save(window, "welcome")
            session.open(capture)
            while session.isLoading { await settle(0.1) }
            for pane in CaptureSession.Pane.allCases where pane != .packets {
                session.pane = pane
                if pane == .http { controller.ui.previewsFirstRow = true }
                await settle(0.7)
                save(window, pane.rawValue)
            }
            session.pane = .packets
            await settle(0.8)
            if let t = session.snapshot.http.first { session.go(to: t.responseFrame ?? t.requestFrame) }
            session.selectedNode = session.dissection?.nodes.lastIndex { $0.def.abbrev == "http.content_type" || $0.def.abbrev == "http2.headers.status" }
            await settle(1)
            save(window, "packets")
            session.filterText = "tcp.port == 443 && tls.hand"
            controller.focusFilter(nil)
            await settle(0.8)
            save(window, "filter-error")
            session.clearFilter()
            controller.focusFilter(nil)
            await settle(0.4)
            if let editor = window.firstResponder as? NSTextView {
                editor.insertText("dns && tcp.ana", replacementRange: NSRange(location: NSNotFound, length: 0))
                await settle(0.5)
                save(window, "completion")
                editor.doCommand(by: #selector(NSResponder.moveDown(_:)))
                editor.doCommand(by: #selector(NSResponder.insertTab(_:)))
                print("completed: \(session.filterText)")
            }
            session.setFilter("http || dns")
            await settle(0.8)
            save(window, "filter")
            let flows = session.snapshot.flows
            let largest = flows.max { $0.totalBytes < $1.totalBytes }
            let readable = session.snapshot.http.last { $0.method == "POST" }.map { flows[Int($0.flow)] }
            for (flow, tab, name) in [(readable, StreamView.Tab.contents, "stream"), (largest, .ladder, "stream-ladder"), (largest, .sequence, "stream-sequence")] {
                guard let flow else { continue }
                controller.ui.streamTab = tab
                controller.ui.sheet = .stream(flow)
                await settle(0.9)
                if let sheet = window.attachedSheet { save(sheet, name) }
                controller.ui.sheet = nil
                await settle(0.6)
            }
            for (name, open) in [("settings", app.showSettings), ("reference", app.showFilterReference)] {
                open(nil)
                await settle(0.6)
                if let key = NSApp.windows.last(where: { $0 !== window && $0.isVisible && $0.canBecomeKey }) {
                    save(key, name)
                    key.orderOut(nil)
                }
            }
            if let command = ProcessInfo.processInfo.environment["WIREFIRE_STREAM"] {
                session.clearFilter()
                session.start(CaptureRequest(source: .command(path: "/bin/sh", arguments: ["-c", command])))
                await settle(2)
                save(window, "live")
                print("live: \(session.snapshot.packets.count) packets, capturing: \(session.isCapturing)")
                session.stop()
                await settle(1)
                save(window, "live-stopped")
                print("stopped: \(session.snapshot.packets.count) packets, capturing: \(session.isCapturing), unsaved: \(session.isUnsaved), error: \(session.errorMessage ?? "none")")
            }
            fflush(stdout)
            exit(0)
        }
    }

    private func settle(_ seconds: Double) async { try? await Task.sleep(for: .seconds(seconds)) }

    private func save(_ window: NSWindow, _ name: String) {
        // The real pixels need permission to record the screen. Without it, draw the views, minus their translucency.
        let file = output.appendingPathComponent("\(name).png")
        let tool = Process()
        tool.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        tool.arguments = ["-x", "-o", "-l\(window.windowNumber)", file.path]
        tool.standardError = FileHandle.nullDevice
        try? tool.run()
        tool.waitUntilExit()
        if FileManager.default.fileExists(atPath: file.path) { return }
        // The frame view includes the title bar and toolbar.
        guard let view = window.contentView?.superview ?? window.contentView, let image = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        window.displayIfNeeded()
        view.cacheDisplay(in: view.bounds, to: image)
        try? image.representation(using: .png, properties: [:])?.write(to: file)
    }
}
