import Foundation
import os

/// Immutable-once-written backing memory for packet bytes.
final class ByteChunk: @unchecked Sendable {
    let base: UnsafeMutableRawPointer
    let capacity: Int
    /// Bytes written so far. Only the owning engine writes, and only past offsets already published.
    fileprivate(set) var used: Int

    private init(base: UnsafeMutableRawPointer, capacity: Int, used: Int) {
        self.base = base
        self.capacity = capacity
        self.used = used
    }

    deinit { munmap(base, capacity) }

    /// A writable chunk backed by an unlinked temporary file. The kernel can page it out under memory
    /// pressure, so a long live capture does not pin gigabytes of RAM.
    static func scratch(capacity: Int) throws -> ByteChunk {
        var template = Array((NSTemporaryDirectory() + "wirefire.XXXXXX").utf8CString)
        let fd = mkstemp(&template)
        guard fd >= 0 else { throw CaptureFileError.io(errno) }
        defer { close(fd) }
        unlink(template)
        guard ftruncate(fd, off_t(capacity)) == 0 else { throw CaptureFileError.io(errno) }
        guard let p = mmap(nil, capacity, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0), p != MAP_FAILED else {
            throw CaptureFileError.io(errno)
        }
        return ByteChunk(base: p, capacity: capacity, used: 0)
    }

    /// Maps a capture file read-only.
    ///
    /// Works on an APFS clone where possible: if another process truncates the original while it is
    /// mapped, touching the lost pages would otherwise kill the app with SIGBUS.
    static func file(_ url: URL) throws -> ByteChunk {
        let clone = NSTemporaryDirectory() + "wirefire-\(UUID().uuidString)"
        let cloned = clonefile(url.path, clone, 0) == 0
        defer { if cloned { unlink(clone) } }
        let fd = open(cloned ? clone : url.path, O_RDONLY)
        guard fd >= 0 else { throw CaptureFileError.io(errno) }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw CaptureFileError.io(errno) }
        guard info.st_mode & S_IFMT == S_IFREG else { throw CaptureFileError.notACapture }
        let size = Int(info.st_size)
        guard size > 0 else { throw CaptureFileError.empty }
        if cloned {
            guard let p = mmap(nil, size, PROT_READ, MAP_PRIVATE, fd, 0), p != MAP_FAILED else {
                throw CaptureFileError.io(errno)
            }
            return ByteChunk(base: p, capacity: size, used: size)
        }
        // Not clonable (network share, FAT volume): take a private copy.
        let chunk = try scratch(capacity: size)
        while chunk.used < size {
            let n = read(fd, chunk.base + chunk.used, size - chunk.used)
            if n < 0 { throw CaptureFileError.io(errno) }
            if n == 0 { break }
            chunk.used += n
        }
        return chunk
    }

    static func bytes(_ data: [UInt8]) throws -> ByteChunk {
        let chunk = try scratch(capacity: max(data.count, 1))
        chunk.append(data)
        return chunk
    }

    @discardableResult
    func append<B: ContiguousBytes>(_ data: B) -> Int {
        data.withUnsafeBytes { raw in
            precondition(raw.count <= capacity - used)
            let at = used
            if let source = raw.baseAddress { memcpy(base + at, source, raw.count) }
            used += raw.count
            return at
        }
    }
}

/// A `Sendable` handle that resolves packet records to bytes.
public struct ByteReader: Sendable {
    let chunks: [ByteChunk]

    public func withBytes<R>(of record: PacketRecord, _ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        let chunk = chunks[Int(record.chunk)]
        return try body(UnsafeRawBufferPointer(start: chunk.base + Int(record.offset), count: Int(record.capturedLength)))
    }

    public func bytes(of record: PacketRecord) -> [UInt8] { withBytes(of: record) { Array($0) } }
}
