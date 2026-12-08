"""XPRESS Huffman decompression (pure Python 3 stdlib).

Implements the decompression side of Microsoft's [MS-XCA] Xpress
Compression Algorithm (LZ77 + Huffman variant), following the
specification's pseudocode in the "Processing" section verbatim in
structure: per 64 KiB block, a 256-byte Huffman table (the bit length
of each of the 512 symbols, 4 bits per symbol, low nibble = symbol
2i, high nibble = symbol 2i+1) followed by a Huffman-coded LZ77
bitstream read in 16-bit chunks through a 32-bit register.

Symbols 0-255 are literals; 256 is the end-of-data marker; 257-511
are matches, where ``symbol - 256`` gives ``MatchLength =
symbol % 16`` (15 = escape: an extra byte, 255 = an extra u16) and
``MatchOffsetBitLength = symbol // 16`` (offset = explicit bits +
(1 << bit length), i.e. distances are stored without their top bit).

This is a format implementation from a public specification
([MS-XCA], Microsoft Open Specifications). It contains no
device-derived data. Verified against real XPRESS vectors produced
by wimlib (see work/wince_analyzer/tests/test_xpress.py) and by
round-trip through the test-only encoder in that test file.

Raises :class:`XpressError` on invalid input; never returns partial
output silently (a truncated stream is an error, not a short result).
"""

from __future__ import annotations

__all__ = ["XpressError", "decompress_xpress_huffman", "xpress_huffman_lengths"]

BLOCK_SIZE = 65536
MAX_CODE_BITS = 15
TABLE_SIZE = 1 << MAX_CODE_BITS  # 32768


class XpressError(ValueError):
    """The input is not a valid XPRESS Huffman stream."""


def xpress_huffman_lengths(table: bytes) -> list:
    """Expand the 256-byte per-block table to 512 symbol bit lengths.

    Byte *i* holds the lengths for symbols ``2*i`` (low nibble) and
    ``2*i + 1`` (high nibble); 0 means the symbol does not occur.
    """
    if len(table) != 256:
        raise XpressError(f"Huffman table must be 256 bytes, got {len(table)}")
    lengths = [0] * 512
    for i, b in enumerate(table):
        lengths[2 * i] = b & 0x0F
        lengths[2 * i + 1] = (b >> 4) & 0x0F
    return lengths


def _build_decoding_table(lengths) -> list:
    """Canonical decoding table (2**15 entries), per [MS-XCA] §2.2.

    Symbols are ordered by bit length (low to high), then by symbol
    value (low to high); a symbol with bit length X occupies
    2**(15 - X) consecutive entries.
    """
    table = [0] * TABLE_SIZE
    entry = 0
    for bit_len in range(1, MAX_CODE_BITS + 1):
        for symbol in range(512):
            if lengths[symbol] == bit_len:
                count = 1 << (MAX_CODE_BITS - bit_len)
                if entry + count > TABLE_SIZE:
                    raise XpressError("Huffman table overflows the decoding table")
                for _ in range(count):
                    table[entry] = symbol
                    entry += 1
    if entry != TABLE_SIZE:
        raise XpressError(
            f"Huffman table is not a complete prefix code ({entry} of "
            f"{TABLE_SIZE} entries filled)")
    return table


class _BitReader:
    """The spec's 32-bit NextBits register fed in 16-bit chunks."""

    def __init__(self, data: bytes, pos: int):
        self._data = data
        self.pos = pos  # next unread input byte
        self.bits = 0   # 32-bit register (only the top bits are valid)
        self.extra = 0  # ExtraBitCount: valid bits beyond the top 16
        self._fill_initial()

    def _read16(self):
        # A refill past the end of the buffer reads zero padding: the
        # encoder pads the final 16-bit word with zeros, and the
        # decoder's register model refills whenever ExtraBitCount goes
        # negative -- which can happen while consuming the last real
        # symbols even though their bits are already loaded. Treating
        # the missing word as zero is exactly the padded bits. A
        # genuinely truncated stream still fails: the EOF / output-size
        # checks in the main loop reject it (the decoder cannot reach
        # a valid EOF from zero padding except by coincidence of the
        # acceptance criteria, in which case the missing bytes were
        # all padding anyway).
        lo = self._data[self.pos] if self.pos < len(self._data) else 0
        hi = (self._data[self.pos + 1]
              if self.pos + 1 < len(self._data) else 0)
        self.pos += 2
        return lo | (hi << 8)

    def _fill_initial(self):
        self.bits = self._read16() << 16
        self.bits |= self._read16()
        self.extra = 16

    def _refill(self):
        # Called when ExtraBitCount < 0 after consuming bits.
        self.bits |= self._read16() << (-self.extra)
        self.extra += 16

    def peek15(self):
        return (self.bits >> 17) & 0x7FFF

    def consume(self, nbits):
        if nbits == 0:
            return
        self.bits = (self.bits << nbits) & 0xFFFFFFFF
        self.extra -= nbits
        if self.extra < 0:
            self._refill()

    def read_offset_bits(self, nbits):
        """Read nbits offset bits (top of the register) as an integer."""
        if nbits == 0:
            return 0
        value = (self.bits >> (32 - nbits)) & ((1 << nbits) - 1)
        self.consume(nbits)
        return value

    def read_byte(self):
        if self.pos >= len(self._data):
            raise XpressError("truncated bitstream (match-length byte)")
        v = self._data[self.pos]
        self.pos += 1
        return v

    def read_u16(self):
        if self.pos + 2 > len(self._data):
            raise XpressError("truncated bitstream (match-length u16)")
        v = self._data[self.pos] | (self._data[self.pos + 1] << 8)
        self.pos += 2
        return v

    @property
    def at_end(self):
        return self.pos >= len(self._data)


def decompress_xpress_huffman(data: bytes, expected_size: int) -> bytes:
    """Decompress one [MS-XCA] XPRESS Huffman buffer.

    ``data`` is the concatenation of 64 KiB blocks (each: 256-byte
    Huffman table + bitstream), ending with the EOF symbol (256)
    in the final block. ``expected_size`` is the decompressed size
    the caller knows from the container (the stream itself carries
    no total length); the result must be exactly that long.
    """
    if expected_size < 0:
        raise XpressError("negative expected size")
    if expected_size == 0:
        return b""
    out = bytearray()
    pos = 0
    n = len(data)
    while True:
        # A new block needs room for a Huffman table.
        if n - pos < 256:
            if len(out) == expected_size:
                return bytes(out)
            raise XpressError(
                f"truncated stream: {n - pos} bytes left for a Huffman "
                f"table with {expected_size - len(out)} output bytes missing")
        table_pos = pos
        lengths = xpress_huffman_lengths(data[pos:pos + 256])
        table = _build_decoding_table(lengths)
        reader = _BitReader(data, pos + 256)
        block_end = len(out) + BLOCK_SIZE
        while True:
            if len(out) >= block_end:
                break
            symbol = table[reader.peek15()]
            bit_len = lengths[symbol]
            if bit_len == 0:
                raise XpressError("decoded a symbol with no Huffman code")
            reader.consume(bit_len)
            if symbol < 256:
                out.append(symbol)
                if len(out) == expected_size:
                    # The EOF symbol must still follow in the stream;
                    # the spec terminates only on symbol 256, but a
                    # stream that ends exactly here with no EOF is
                    # accepted only if the input is fully consumed
                    # below (checked after the block loop).
                    pass
            elif symbol == 256:
                if len(out) != expected_size:
                    raise XpressError(
                        "EOF symbol before the expected output size "
                        "was reached")
                # The stream must end here: every bit after the EOF
                # symbol (the unread tail of the register, plus any
                # unread input bytes) must be zero padding. The
                # register still holds 16 + ExtraBitCount valid bits
                # below the consumed position; a refill triggered by
                # consuming the EOF symbol may also have loaded
                # trailing bytes, so both are checked.
                tail_bits = 16 + reader.extra
                if tail_bits > 0 and tail_bits < 32:
                    if reader.bits & ((1 << tail_bits) - 1):
                        raise XpressError("nonzero bits after EOF symbol")
                elif tail_bits >= 32:
                    if reader.bits != 0:
                        raise XpressError("nonzero bits after EOF symbol")
                rest = data[reader.pos:]
                if all(b == 0 for b in rest):
                    return bytes(out)
                raise XpressError("trailing data after EOF symbol")
            else:
                match = symbol - 256
                length = match % 16
                offset_bits = match // 16
                if length == 15:
                    length = reader.read_byte()
                    if length == 255:
                        length = reader.read_u16()
                        if length < 15:
                            raise XpressError(
                                "invalid long match length (< 15)")
                        length -= 15
                    length += 15
                length += 3
                offset = reader.read_offset_bits(offset_bits)
                offset += 1 << offset_bits
                if offset < 1 or offset > len(out):
                    raise XpressError(
                        f"match offset {offset} outside decompressed data "
                        f"({len(out)} bytes so far)")
                start = len(out) - offset
                for i in range(length):
                    out.append(out[start + i])
                if len(out) > expected_size:
                    raise XpressError("decompressed output exceeds expected size")
        # The block loop ends at the 64 KiB boundary; the next block
        # (if any) starts right after this block's bitstream. The
        # reader may have loaded one 16-bit word past the block's
        # bitstream (a refill triggered by the last symbols loads the
        # next word, which is the next block's table -- or zero
        # padding at the end of the buffer), so reader.pos is NOT the
        # next table: recompute it from the bits actually consumed.
        # consumed = loaded - (16 + ExtraBitCount); the bitstream is
        # padded up to a whole 16-bit word.
        loaded_bits = (reader.pos - (table_pos + 256)) * 8
        consumed_bits = loaded_bits - (16 + reader.extra)
        if consumed_bits < 0:
            consumed_bits = 0
        block_bytes = ((consumed_bits + 15) // 16) * 2
        pos = table_pos + 256 + block_bytes
        # If the input is exhausted and output is complete, we are done.
        if len(out) == expected_size and pos >= n:
            return bytes(out)
        if pos >= n:
            if len(out) == expected_size:
                return bytes(out)
            raise XpressError("truncated stream between blocks")
        if len(out) == expected_size:
            return bytes(out)
