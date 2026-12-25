import Foundation

/// Header decompression for HTTP/2 (RFC 7541).
struct HPACKDecoder {
    private var dynamic: [HeaderField] = []
    private var size = 0
    private var limit = 4096

    /// Decodes one complete header block. Stops at the first error and returns what it has.
    mutating func decode(_ block: [UInt8]) -> [HeaderField] {
        var out = [HeaderField](), i = 0
        while i < block.count, out.count < 1000 {
            let byte = block[i]
            if byte & 0x80 != 0 {
                guard let index = Self.integer(block, &i, prefix: 7), let field = entry(index) else { break }
                out.append(field)
            } else if byte & 0xE0 == 0x20 {
                guard let new = Self.integer(block, &i, prefix: 5), new <= 1 << 20 else { break }
                limit = new
                evict()
            } else {
                let isIndexed = byte & 0xC0 == 0x40
                guard let index = Self.integer(block, &i, prefix: isIndexed ? 6 : 4) else { break }
                let name: String
                if index == 0 {
                    guard let s = Self.string(block, &i) else { break }
                    name = s
                } else {
                    guard let field = entry(index) else { break }
                    name = field.name
                }
                guard let value = Self.string(block, &i) else { break }
                let field = HeaderField(name, value)
                out.append(field)
                if isIndexed {
                    dynamic.insert(field, at: 0)
                    size += Self.cost(field)
                    evict()
                }
            }
        }
        return out
    }

    private func entry(_ index: Int) -> HeaderField? {
        if index >= 1, index <= HPACKTables.fields.count {
            let f = HPACKTables.fields[index - 1]
            return HeaderField(f.0, f.1)
        }
        let i = index - HPACKTables.fields.count - 1
        if dynamic.indices.contains(i) { return dynamic[i] }
        // The capture started after this entry was added.
        return index > 0 ? HeaderField("(unknown)", "added before the capture started") : nil
    }

    private mutating func evict() {
        while size > limit, let last = dynamic.popLast() { size -= Self.cost(last) }
    }

    private static func cost(_ f: HeaderField) -> Int { f.name.utf8.count + f.value.utf8.count + 32 }

    static func integer(_ b: [UInt8], _ i: inout Int, prefix: Int) -> Int? {
        guard i < b.count else { return nil }
        let mask = (1 << prefix) - 1
        var value = Int(b[i]) & mask
        i += 1
        guard value == mask else { return value }
        var shift = 0
        while i < b.count, shift <= 28 {
            let byte = b[i]
            i += 1
            value += Int(byte & 0x7F) << shift
            shift += 7
            if byte & 0x80 == 0 { return value }
        }
        return nil
    }

    static func string(_ b: [UInt8], _ i: inout Int) -> String? {
        guard i < b.count else { return nil }
        let isHuffman = b[i] & 0x80 != 0
        guard let length = integer(b, &i, prefix: 7), length <= b.count - i else { return nil }
        let raw = b[i..<i + length]
        i += length
        let bytes = isHuffman ? huffman(raw) : Array(raw)
        return bytes?.withUnsafeBytes { ByteView.printable($0) }
    }

    /// Binary tree in an array: `children[2 * node + bit]` is a node index, or `-symbol - 1` for a leaf.
    private static let tree: [Int32] = {
        var children: [Int32] = [0, 0]
        for (symbol, (code, length)) in HPACKTables.huffman.enumerated() {
            var node = 0
            for bit in stride(from: Int(length) - 1, through: 0, by: -1) {
                let slot = 2 * node + Int(code >> UInt32(bit) & 1)
                if bit == 0 {
                    children[slot] = Int32(-symbol - 1)
                } else {
                    if children[slot] == 0 {
                        children[slot] = Int32(children.count / 2)
                        children += [0, 0]
                    }
                    node = Int(children[slot])
                }
            }
        }
        return children
    }()

    static func huffman(_ bytes: ArraySlice<UInt8>) -> [UInt8]? {
        var out = [UInt8](), node = 0
        for byte in bytes {
            for bit in stride(from: 7, through: 0, by: -1) {
                let next = tree[2 * node + Int(byte >> UInt8(bit) & 1)]
                if next < 0 {
                    let symbol = Int(-next - 1)
                    guard symbol < 256 else { return nil }
                    out.append(UInt8(symbol))
                    node = 0
                } else {
                    node = Int(next)
                }
            }
        }
        return out
    }
}
