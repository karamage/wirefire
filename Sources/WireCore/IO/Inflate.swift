import Compression
import Foundation

enum Inflate {
    /// Bounds the output so a decompression bomb inside a capture cannot exhaust memory.
    static let defaultLimit = 256 << 20

    static func gzip(_ data: [UInt8], limit: Int = defaultLimit) -> [UInt8]? {
        guard data.count > 18, data[0] == 0x1F, data[1] == 0x8B, data[2] == 8 else { return nil }
        let flags = data[3]
        var offset = 10
        if flags & 4 != 0 {
            offset += 2 + Int(data[10]) + Int(data[11]) << 8
        }
        for bit in [UInt8(8), 16] where flags & bit != 0 { // file name, comment
            guard offset < data.count, let end = data[offset...].firstIndex(of: 0) else { return nil }
            offset = end + 1
        }
        if flags & 2 != 0 { offset += 2 }
        guard offset < data.count else { return nil }
        return raw(data[offset...], COMPRESSION_ZLIB, limit)
    }

    static func zlib(_ data: [UInt8], limit: Int = defaultLimit) -> [UInt8]? {
        // "deflate" should carry a zlib header, but some servers send raw deflate.
        let hasHeader = data.count > 2 && data[0] & 0x0F == 8 && (Int(data[0]) << 8 | Int(data[1])) % 31 == 0
        return raw(hasHeader ? data[2...] : data[...], COMPRESSION_ZLIB, limit)
    }

    static func brotli(_ data: [UInt8], limit: Int = defaultLimit) -> [UInt8]? { raw(data[...], COMPRESSION_BROTLI, limit) }

    /// Returns what could be decoded; a truncated input yields a truncated output.
    private static func raw(_ data: ArraySlice<UInt8>, _ algorithm: compression_algorithm, _ limit: Int) -> [UInt8]? {
        guard !data.isEmpty else { return nil }
        let stream = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
        defer { stream.deallocate() }
        guard compression_stream_init(stream, COMPRESSION_STREAM_DECODE, algorithm) == COMPRESSION_STATUS_OK else { return nil }
        defer { compression_stream_destroy(stream) }
        let size = 1 << 18
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: size)
        defer { buffer.deallocate() }
        var out = [UInt8]()
        data.withUnsafeBufferPointer { input in
            stream.pointee.src_ptr = input.baseAddress!
            stream.pointee.src_size = input.count
            while out.count < limit {
                stream.pointee.dst_ptr = buffer
                stream.pointee.dst_size = size
                let status = compression_stream_process(stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let produced = size - stream.pointee.dst_size
                out.append(contentsOf: UnsafeBufferPointer(start: buffer, count: produced))
                if status != COMPRESSION_STATUS_OK || produced == 0 { break }
            }
        }
        return out.isEmpty ? nil : out
    }
}
