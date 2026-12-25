import CPcap
import Foundation

/// Capture filters use libpcap's BPF syntax ("tcp port 443"), unlike display filters.
public enum CaptureFilter {
    /// Returns libpcap's complaint, or nil if the filter compiles.
    public static func problem(in text: String) -> String? {
        guard !text.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        guard let handle = pcap_open_dead(DLT_EN10MB, 65535) else { return nil }
        defer { pcap_close(handle) }
        var program = bpf_program()
        guard pcap_compile(handle, &program, text, 1, PCAP_NETMASK_UNKNOWN) == 0 else { return String(cString: pcap_geterr(handle)) }
        pcap_freecode(&program)
        return nil
    }
}
