import AppKit
import Observation
import WireCapture
import WireCore

/// Everything one window shows: the capture, the filter, and the selection.
@MainActor @Observable
final class CaptureSession {
    enum Phase: Equatable { case welcome, loading(Double), capturing, ready }

    enum Pane: String, CaseIterable, Identifiable {
        case overview, packets, http, dns, tls, conversations, endpoints, processes, hierarchy, graph
        var id: String { rawValue }
    }

    private(set) var phase = Phase.welcome
    private(set) var snapshot = CaptureSnapshot()
    private(set) var title = "Wirefire"
    private(set) var fileURL: URL?
    private(set) var isUnsaved = false
    var pane = Pane.packets
    /// Shown as an alert.
    var errorMessage: String?
    /// Shown as a dismissible banner.
    var notice: String?

    // MARK: Filter state

    var filterText = "" { didSet { if filterText != oldValue { validateFilter() } } }
    private(set) var filterError: FilterError?
    private(set) var filter: DisplayFilter?
    /// Indexes of matching packets, or nil while everything is shown.
    private(set) var matches: [Int]?
    private(set) var isFiltering = false
    /// Changes when rows were replaced instead of appended.
    private(set) var listGeneration = 0
    @ObservationIgnored private var filteredThrough = 0

    // MARK: Selection state

    private(set) var selectedFrame: UInt32?
    private(set) var dissection: Dissection?
    var selectedNode: Int?
    /// Counts explicit jumps, so that the list scrolls even when the frame was already selected.
    private(set) var revealCount = 0
    var followsTail = true

    @ObservationIgnored private var engine = CaptureEngine()
    @ObservationIgnored private var live: LiveCapture?
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private(set) var lastRequest: CaptureRequest?
    @ObservationIgnored private var keyLogDate: Date?

    var isEmpty: Bool { phase == .welcome }
    var isCapturing: Bool { phase == .capturing }
    var isLoading: Bool { if case .loading = phase { return true } else { return false } }
    var visibleCount: Int { matches?.count ?? snapshot.packets.count }

    func packetIndex(row: Int) -> Int { matches?[row] ?? row }

    func row(of frame: UInt32) -> Int? {
        let index = Int(frame) - 1
        guard let matches else { return index < snapshot.packets.count ? index : nil }
        var low = 0, high = matches.count
        while low < high {
            let middle = (low + high) / 2
            if matches[middle] < index { low = middle + 1 } else { high = middle }
        }
        return low < matches.count && matches[low] == index ? low : nil
    }

    // MARK: Files

    func open(_ url: URL) {
        reset(title: url.lastPathComponent)
        fileURL = url
        phase = .loading(0)
        if !SnapshotScript.isRequested { NSDocumentController.shared.noteNewRecentDocumentURL(url) }
        let engine = CaptureEngine(keyLog: Preferences.loadKeyLog())
        self.engine = engine
        task = Task {
            do {
                let problem = try await engine.load(url) { fraction, partial in await self.show(partial, progress: fraction) }
                publish(await engine.snapshot())
                if let problem { notice = String(localized: "Only part of this file could be read: \(problem.localizedDescription)") }
                phase = .ready
                followsTail = false
            } catch is CancellationError {
            } catch {
                phase = .welcome
                errorMessage = String(localized: "“\(url.lastPathComponent)” could not be opened. \(error.localizedDescription)")
            }
        }
    }

    private func show(_ partial: CaptureSnapshot, progress: Double) {
        guard isLoading, !Task.isCancelled else { return }
        phase = .loading(progress)
        publish(partial)
    }

    private func reset(title: String) {
        task?.cancel()
        live?.stop()
        live = nil
        self.title = title
        fileURL = nil
        isUnsaved = false
        notice = nil
        selectedFrame = nil
        dissection = nil
        selectedNode = nil
        snapshot = CaptureSnapshot()
        restartFilter()
    }

    // MARK: Live capture

    func start(_ request: CaptureRequest) {
        let live: LiveCapture
        do { live = try LiveCapture(request) } catch {
            errorMessage = error.localizedDescription
            return
        }
        reset(title: Self.title(for: request))
        lastRequest = request
        self.live = live
        phase = .capturing
        followsTail = true
        let lookup = ProcessLookup()
        var isLocal = false
        if case .local = request.source { isLocal = true }
        let engine = CaptureEngine(keyLog: Preferences.loadKeyLog()) { [isLocal] in isLocal ? lookup.process(for: $0) : nil }
        self.engine = engine
        keyLogDate = Preferences.keyLogDate
        task = Task {
            let ticker = Task {
                var pause = Duration.milliseconds(250)
                while !Task.isCancelled {
                    try? await Task.sleep(for: pause)
                    guard !Task.isCancelled else { return }
                    let start = ContinuousClock.now
                    publish(await engine.snapshot())
                    // Large captures take longer to summarize. Never spend more than a fifth of the time on it.
                    pause = max(.milliseconds(250), start.duration(to: .now) * 4)
                }
            }
            var problem: (any Error)?
            do { try await Self.pump(live, into: engine) } catch { problem = error }
            ticker.cancel()
            guard !Task.isCancelled else { return }
            await finishCapture(engine, problem)
        }
    }

    private nonisolated static func pump(_ live: LiveCapture, into engine: CaptureEngine) async throws {
        for try await data in live.bytes { try await engine.append(data) }
    }

    private func finishCapture(_ engine: CaptureEngine, _ problem: (any Error)?) async {
        // Browsers write secrets while the capture runs, so connections may be decryptable only now.
        if Preferences.keyLogDate != keyLogDate { await engine.reanalyze(keyLog: Preferences.loadKeyLog()) }
        let final = await engine.snapshot()
        live = nil
        isUnsaved = !final.packets.isEmpty
        phase = final.packets.isEmpty ? .welcome : .ready
        publish(final, isReplaced: true)
        if let problem, problem as? CaptureError != .canceled { errorMessage = problem.localizedDescription }
        else if problem == nil, final.packets.isEmpty { errorMessage = String(localized: "No packets were captured.") }
    }

    func stop() { live?.stop() }

    func restart() { if let lastRequest { start(lastRequest) } }

    /// Ends all work when the window closes.
    func close() {
        task?.cancel()
        live?.stop()
    }

    private static func title(for request: CaptureRequest) -> String {
        switch request.source {
        case .local(let interfaces): return interfaces.isEmpty ? String(localized: "All Interfaces") : interfaces.joined(separator: ", ")
        case .ssh(let target): return "\(target.host) (\(target.interface))"
        case .command(let path, _): return (path as NSString).lastPathComponent
        }
    }

    // MARK: Decryption

    func applyKeyLog() {
        guard !snapshot.packets.isEmpty, !isCapturing, !isLoading else { return }
        phase = .loading(1)
        task = Task {
            await engine.reanalyze(keyLog: Preferences.loadKeyLog())
            publish(await engine.snapshot(), isReplaced: true)
            phase = .ready
        }
    }

    // MARK: Snapshots and filtering

    private func publish(_ new: CaptureSnapshot, isReplaced: Bool = false) {
        snapshot = new
        if isReplaced {
            restartFilter()
            if let selectedFrame { select(frame: selectedFrame, reveal: false) }
        } else {
            continueFilter()
        }
    }

    private func validateFilter() {
        let text = filterText.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { filterError = nil; return }
        do {
            _ = try DisplayFilter(text)
            filterError = nil
        } catch { filterError = error as? FilterError }
    }

    func applyFilter() {
        let text = filterText.trimmingCharacters(in: .whitespaces)
        if text.isEmpty {
            guard filter != nil else { return }
            filter = nil
        } else {
            guard let new = try? DisplayFilter(text) else { return validateFilter() }
            guard new.text != filter?.text else { return }
            filter = new
            Preferences.remember(filter: text)
        }
        restartFilter()
        if let selectedFrame, filter == nil { select(frame: selectedFrame, reveal: true) }
    }

    /// Replaces the filter, or extends the current one.
    func setFilter(_ text: String, combining: String? = nil) {
        if let combining, !filterText.trimmingCharacters(in: .whitespaces).isEmpty {
            filterText = "(\(filterText)) \(combining) \(text)"
        } else {
            filterText = text
        }
        pane = .packets
        applyFilter()
    }

    func clearFilter() {
        filterText = ""
        applyFilter()
    }

    private func restartFilter() {
        listGeneration += 1
        filteredThrough = 0
        matches = filter == nil ? nil : []
        continueFilter()
    }

    private func continueFilter() {
        guard filter != nil, !isFiltering, filteredThrough < snapshot.packets.count else { return }
        isFiltering = true
        Task {
            while let filter, filteredThrough < snapshot.packets.count {
                let generation = listGeneration, current = snapshot
                // Batches keep the window responsive and show the first matches early.
                let range = filteredThrough..<min(current.packets.count, filteredThrough + 100_000)
                let found = await filter.indexes(in: current, range: range)
                guard generation == listGeneration else { continue }
                matches?.append(contentsOf: found)
                filteredThrough = range.upperBound
            }
            isFiltering = false
        }
    }

    // MARK: Selection

    func select(frame: UInt32?, reveal: Bool = false) {
        if frame != selectedFrame { selectedNode = nil }
        selectedFrame = frame
        dissection = frame.flatMap { snapshot.packets.frame($0) }.map { snapshot.dissect($0) }
        if let count = dissection?.nodes.count, let selectedNode, selectedNode >= count { self.selectedNode = nil }
        if reveal { revealCount += 1 }
    }

    /// Shows a packet in the list, dropping the filter if it hides that packet.
    func go(to frame: UInt32) {
        guard snapshot.packets.frame(frame) != nil else { return }
        followsTail = false
        pane = .packets
        if row(of: frame) == nil { clearFilter() }
        select(frame: frame, reveal: true)
    }

    var selectedRecord: PacketRecord? { selectedFrame.flatMap { snapshot.packets.frame($0) } }

    var selectedFlow: FlowSummary? {
        guard let i = selectedRecord?.flow, snapshot.flows.indices.contains(Int(i)) else { return nil }
        return snapshot.flows[Int(i)]
    }

    static func filter(for flow: FlowSummary) -> String {
        switch flow.transport {
        case .tcp: return "tcp.stream == \(flow.stream)"
        case .udp: return "udp.stream == \(flow.stream)"
        default: return "ip.addr == \(flow.a.address) && ip.addr == \(flow.b.address)"
        }
    }

    // MARK: Saving

    func write(to url: URL, format: CaptureWriter.Format, onlyVisible: Bool, includeSecrets: Bool) {
        let s = snapshot, numbers = onlyVisible ? matches?.map { UInt32($0 + 1) } : nil
        run(savesCapture: numbers == nil) { try CaptureWriter.write(s, packets: numbers, format: format, includeSecrets: includeSecrets, to: url) }
    }

    func exportText(to url: URL) {
        let s = snapshot, selection = matches, kind = url.pathExtension.lowercased()
        run(savesCapture: false) {
            switch kind {
            case "json", "jsonl": try PacketExport.write(s, packets: selection, to: url) { try PacketExport.json($0, in: s) + "\n" }
            case "csv": try PacketExport.write(s, packets: selection, to: url, header: PacketExport.csvHeader) { PacketExport.csvRow($0, in: s) }
            default: try PacketExport.write(s, packets: selection, to: url) { PacketExport.summaryLine($0, in: s) + "\n" }
            }
        }
    }

    private func run(savesCapture: Bool, _ work: @escaping @Sendable () throws -> Void) {
        Task {
            do {
                try await Task.detached(operation: work).value
                if savesCapture { isUnsaved = false }
            } catch { errorMessage = String(localized: "The file could not be saved. \(error.localizedDescription)") }
        }
    }
}
