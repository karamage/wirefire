import SwiftUI
import WireCore

/// Localizes text that originates in WireCore, which stays free of UI concerns.
func localized(_ key: String) -> String { Bundle.main.localizedString(forKey: key, value: key, table: nil) }

extension ProtocolID.Family {
    var nsColor: NSColor {
        switch self {
        case .link: return .systemBrown
        case .network: return .systemTeal
        case .tcp: return .systemIndigo
        case .udp: return .systemCyan
        case .name: return .systemBlue
        case .web: return .systemGreen
        case .secure: return .systemPurple
        case .management: return .systemOrange
        case .text: return .systemPink
        case .database: return .systemMint
        case .other: return .systemGray
        }
    }

    var color: Color { Color(nsColor: nsColor) }
}

extension Severity {
    var nsColor: NSColor {
        switch self {
        case .info: return .systemGray
        case .note: return .systemBlue
        case .warning: return .systemOrange
        case .error: return .systemRed
        }
    }

    var color: Color { Color(nsColor: nsColor) }

    var symbol: String {
        switch self {
        case .info: return "info.circle.fill"
        case .note: return "lightbulb.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }
}

/// A protocol name on its family's color. The text itself keeps full contrast.
struct ProtocolBadge: View {
    let proto: ProtocolID

    var body: some View {
        Text(verbatim: proto.rawValue)
            .font(.caption.weight(.medium))
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(proto.family.color.opacity(0.22), in: .rect(cornerRadius: 4))
            .lineLimit(1)
    }
}

/// A share of a whole, drawn behind numbers in tables.
struct ShareBar: View {
    let fraction: Double
    var color: Color = .accentColor

    var body: some View {
        GeometryReader { g in
            RoundedRectangle(cornerRadius: 2).fill(.quaternary)
            RoundedRectangle(cornerRadius: 2).fill(color).frame(width: max(1, g.size.width * min(1, max(0, fraction))))
        }
        .frame(height: 6)
        .accessibilityElement()
        .accessibilityValue(Text(fraction, format: .percent.precision(.fractionLength(0))))
    }
}

enum TimeFormat: String, CaseIterable, Identifiable {
    case relative, delta, clock, date
    var id: String { rawValue }

    var title: LocalizedStringKey {
        switch self {
        case .relative: return "Since First Packet"
        case .delta: return "Since Previous Packet"
        case .clock: return "Time of Day"
        case .date: return "Date and Time"
        }
    }

    @MainActor private static let clockFormatter = formatter("HH:mm:ss")
    @MainActor private static let dateFormatter = formatter("yyyy-MM-dd HH:mm:ss")

    private static func formatter(_ format: String) -> DateFormatter {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = format
        return f
    }

    @MainActor func text(_ time: Int64, start: Int64, previous: Int64?) -> String {
        switch self {
        case .relative: return Self.seconds(time - start)
        case .delta: return Self.seconds(time - (previous ?? time))
        case .clock, .date:
            // Split first: a Double cannot hold nanoseconds since 1970.
            let whole = Int64((Double(time) / 1e9).rounded(.down)), fraction = time - whole * 1_000_000_000
            let formatter = self == .clock ? Self.clockFormatter : Self.dateFormatter
            return formatter.string(from: Date(timeIntervalSince1970: Double(whole))) + String(format: ".%06d", max(0, fraction) / 1000)
        }
    }

    private static func seconds(_ ns: Int64) -> String { String(format: "%.6f", Double(ns) / 1e9) }
}

extension NSPasteboard {
    static func copy(_ text: String) {
        general.clearContents()
        general.setString(text, forType: .string)
    }
}
