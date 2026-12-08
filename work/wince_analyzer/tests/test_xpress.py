"""Tests for the XPRESS Huffman decoder (formats/xpress.py).

Real vectors: XPRESS chunks produced by wimlib (an independent
implementation of [MS-XCA]) from known fixed inputs, extracted with
work/round8-scratch/xpress_oracle.py. runs.bin (26,240 bytes of runs
+ a byte ramp) exercises long matches including the length-15 escape
path; text.txt chunk 0 (65,536 bytes of repeated English) exercises
ordinary matches. The full 6-resource oracle run passes separately
(see work/inference/round8-multiformat-report.md).

Also in this file: a TEST-ONLY XPRESS Huffman encoder (round-trip
checks + fixture generation for the IMGFS walker). It caps match
length at 17, so it never emits the length-15 escape bytes whose
placement in the bitstream needs the decoder-register reservation
logic; the decoder's escape paths are covered by the wimlib vectors
above instead. The encoder is not part of the tool.
"""

import unittest

from wince_analyzer.formats.xpress import (
    XpressError, decompress_xpress_huffman, xpress_huffman_lengths)

# --- Real wimlib vectors (deterministic inputs, see module docstring) ---
RUNS_BIN_ORIG = (b"A" * 5000 + b"\x00" * 3000 + b"BC" * 4000
                 + bytes(range(256)) * 40)
RUNS_BIN_CHUNK = bytes.fromhex(
    "9899999999898888888888888888888888888888888888888888888888888888"
    "7888888888888888888888888888888888888888888888888888888888888888"
    "8888888888888888888888888888888888888888888888888888888888888888"
    "8888888888888888888888888888888888888888888888888888888888888888"
    "0800000000000080000000000000008000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000080000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "03000be0e4e0ff8313e4ebffb40bf605ff3b1ffefb3f3fdfaffbf3fffe828183"
    "028403850486058706880789088a098b0a8c0b8d0c8e0d8f0e900f9110921193"
    "129413951496159716981799189a199b1a9c1b39003b3a3d3c3f3e4140434245"
    "44474649484b4a4d4c4f4e515053525554575659585b5a5d5c5f5e6160636265"
    "64676669686b6a6d6c6f6e717073727574777679787b7a7d7c7f7e8180838285"
    "84878689888b8a8d8c8f8e919093929594979699989b9a9d9c9f9ea1a0a3a2a5"
    "a4a7a6a9a8abaaadacafaeb1b0b3b2b5b4b7b6b9b8bbbabdbcbfbec1c0c3c2c5"
    "c4c7c6c9c8cbcacdcccfced1d0d3d2d5d4d7d6d9d8dbdadddcdfdee1e0e3e2e5"
    "e4e7e6e9e8ebeaedecefeef1f0f3f2f5f4faf6f700fffd260000")

TEXT_CHUNK_ORIG = (b"The quick brown fox jumps over the lazy dog. "
                     * (65536 // 45 + 1))[:65536]
TEXT_CHUNK0 = bytes.fromhex(
    "0000000000000000000000000000000003000000000000060000000000000000"
    "0000000000000000000005000000000060665666565555455555555555050000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0500000000000000000000000000000000000000000000000000000000000000"
    "0500000000000000000000000000005000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "e7379a0f503b05ea8f56c14a63330aa28087bd96e27cc2e380fbb76d0020ffcf"
    "ff0000")

TEXT_FULL_ORIG = b"The quick brown fox jumps over the lazy dog. " * 2000


def _huffman_lengths(freqs, max_bits=15):
    """Length-limited Huffman code lengths (zlib-style overflow fix).

    freqs: 512 counts (symbols 0-511). Returns 512 lengths, 0 for
    unused symbols, forming a complete prefix code.
    """
    import heapq
    items = []
    for i, c in enumerate(freqs):
        if c > 0:
            items.append((c, i, i))
    heapq.heapify(items)
    if len(items) == 0:
        return [0] * 512
    if len(items) == 1:
        lengths = [0] * 512
        lengths[items[0][2]] = 1
        lengths[256] = 1  # EOF must also exist; give it length 1 too.
        return lengths
    order = 512
    while len(items) > 1:
        c1, _, t1 = heapq.heappop(items)
        c2, _, t2 = heapq.heappop(items)
        heapq.heappush(items, (c1 + c2, order, (t1, t2)))
        order += 1
    lengths = [0] * 512

    def walk(tree, depth):
        if isinstance(tree, int):
            lengths[tree] = depth
        else:
            walk(tree[0], depth + 1)
            walk(tree[1], depth + 1)
    walk(items[0][2], 0)
    return _limit_lengths(lengths, max_bits)


def _limit_lengths(lengths, max_bits=15):
    """Clamp Huffman lengths to max_bits (zlib gen_bitlen overflow
    fix) and verify the resulting code is complete."""
    # Length limiting (zlib gen_bitlen overflow fix): clamp any length
    # over max_bits, then rebalance by moving leaves up.
    over = sum(1 for L in lengths if L > max_bits)
    if over:
        for i, L in enumerate(lengths):
            if L > max_bits:
                lengths[i] = max_bits
        # counts per length
        bl_count = [0] * (max_bits + 1)
        for L in lengths:
            if L:
                bl_count[L] += 1
        # Move leaves up until the overflow is absorbed (each move
        # fixes two overflowing leaves).
        while over > 0:
            # Find the longest length < max_bits that is in use.
            m = max_bits - 1
            while m > 0 and bl_count[m] == 0:
                m -= 1
            if m == 0:
                raise AssertionError("cannot limit Huffman lengths")
            bl_count[m] -= 1
            bl_count[m + 1] += 2
            over -= 2
        # Reassign lengths: sort symbols by (old length, symbol) and
        # hand out the new length multiset in order (canonical).
        used = sorted([i for i, L in enumerate(lengths) if L],
                      key=lambda i: (lengths[i], i))
        new_lengths = []
        for L in range(1, max_bits + 1):
            new_lengths.extend([L] * bl_count[L])
        if len(new_lengths) != len(used):
            raise AssertionError("length-limit rebalance miscount")
        lengths = [0] * 512
        for sym, L in zip(used, new_lengths):
            lengths[sym] = L
    # Completeness check: sum 2**(15-L) must be 2**15.
    total = sum(1 << (max_bits - L) for L in lengths if L)
    assert total == (1 << max_bits), f"incomplete code: {total}"
    return lengths


def _canonical_codes(lengths):
    """Canonical Huffman codes: (code, length) per symbol."""
    codes = {}
    code = 0
    for L in range(1, 16):
        for sym in range(512):
            if lengths[sym] == L:
                codes[sym] = (code, L)
                code += 1
        code <<= 1
    return codes


def _highbit(v):
    return v.bit_length() - 1


def encode_xpress_huffman(data):
    """TEST-ONLY XPRESS Huffman encoder (match length capped at 17).

    Mirrors the [MS-XCA] compression format: 64 KiB blocks, each with
    a 256-byte Huffman table (4 bits per symbol length) followed by
    the Huffman-coded LZ77 stream, ending with the EOF symbol (256).
    Match symbols encode length (3..17) and distance (1..65535).
    """
    out = bytearray()
    for base in range(0, len(data), 65536):
        block = data[base:base + 65536]
        # Greedy LZ77 with a 3-byte hash dictionary.
        symbols = []  # (symbol,) for literals, (symbol, dist) for matches
        index = {}
        i = 0
        n = len(block)
        while i < n:
            best_len, best_dist = 0, 0
            if i + 2 < n:
                key = block[i:i + 3]
                for pos in index.get(key, [])[::-1][:8]:
                    dist = i - pos
                    if dist > 65535:
                        continue
                    L = 0
                    while (i + L < n and L < 17
                           and block[pos + L] == block[i + L]):
                        L += 1
                    if L >= 3 and L > best_len:
                        best_len, best_dist = L, dist
                index.setdefault(key, []).append(i)
            if best_len >= 3:
                sym = 256 + (best_len - 3) + 16 * _highbit(best_dist)
                symbols.append((sym, best_dist))
                for j in range(i, i + best_len):
                    if j + 2 < n:
                        index.setdefault(block[j:j + 3], []).append(j)
                i += best_len
            else:
                symbols.append((block[i], None))
                i += 1
        symbols.append((256, None))  # EOF
        freqs = [0] * 512
        for sym, _ in symbols:
            freqs[sym] += 1
        lengths = _huffman_lengths(freqs)
        codes = _canonical_codes(lengths)
        # Table: 256 bytes, low nibble = symbol 2i, high = 2i+1.
        table = bytearray(256)
        for i in range(256):
            table[i] = lengths[2 * i] | (lengths[2 * i + 1] << 4)
        out += table
        # Bit writer: bits go MSB-first into 16-bit LE words.
        acc, nbits = 0, 0
        bitout = bytearray()

        def emit(code, L):
            nonlocal acc, nbits, bitout
            acc = (acc << L) | code
            nbits += L
            while nbits >= 16:
                word = (acc >> (nbits - 16)) & 0xFFFF
                bitout += bytes([word & 0xFF, word >> 8])
                acc &= (1 << (nbits - 16)) - 1
                nbits -= 16
        for sym, dist in symbols:
            code, L = codes[sym]
            emit(code, L)
            if dist is not None:
                # Offset bits: distance minus its top bit, MSB-first.
                hb = _highbit(dist)
                emit(dist - (1 << hb), hb)
        if nbits:
            word = (acc << (16 - nbits)) & 0xFFFF
            bitout += bytes([word & 0xFF, word >> 8])
        out += bitout
    return bytes(out)


class TestXpressRealVectors(unittest.TestCase):
    def test_runs_bin_vector(self):
        dec = decompress_xpress_huffman(RUNS_BIN_CHUNK, len(RUNS_BIN_ORIG))
        self.assertEqual(dec, RUNS_BIN_ORIG)

    def test_text_chunk0_vector(self):
        dec = decompress_xpress_huffman(TEXT_CHUNK0, 65536)
        self.assertEqual(dec, TEXT_CHUNK_ORIG)

    def test_table_nibbles(self):
        # The runs vector's table: symbol 'A' (65) and 'B' (66) etc.
        lengths = xpress_huffman_lengths(RUNS_BIN_CHUNK[:256])
        self.assertEqual(len(lengths), 512)
        self.assertTrue(all(0 <= L <= 15 for L in lengths))
        self.assertGreater(lengths[65], 0)  # 'A' occurs


class TestXpressRoundTrip(unittest.TestCase):
    def _roundtrip(self, data):
        enc = encode_xpress_huffman(data)
        dec = decompress_xpress_huffman(enc, len(data))
        self.assertEqual(dec, data)

    def test_empty(self):
        self.assertEqual(decompress_xpress_huffman(b"", 0), b"")

    def test_one_byte(self):
        self._roundtrip(b"Z")

    def test_short_text(self):
        self._roundtrip(b"hello world, hello XPRESS world!")

    def test_repetitive(self):
        self._roundtrip(b"abcdefgh" * 1000)

    def test_runs(self):
        self._roundtrip(b"A" * 5000 + b"\x00" * 3000 + b"BC" * 4000)

    def test_pseudo_random_fixed_seed(self):
        import random
        rnd = random.Random(1234)
        self._roundtrip(bytes(rnd.randrange(256) for _ in range(20000)))

    def test_multiblock(self):
        # > 64 KiB: two XPRESS blocks.
        self._roundtrip((b"Lorem ipsum dolor sit amet. " * 3000)[:70000])

    def test_long_run_matches(self):
        # 70000 identical bytes: matches of length 17 back-to-back.
        self._roundtrip(b"Q" * 70000)


class TestXpressErrors(unittest.TestCase):
    def test_empty_with_expected(self):
        with self.assertRaises(XpressError):
            decompress_xpress_huffman(b"", 10)

    def test_truncated_table(self):
        with self.assertRaises(XpressError):
            decompress_xpress_huffman(b"\x00" * 100, 10)

    def test_all_zero_table(self):
        # A table of all-zero lengths is not a complete prefix code.
        with self.assertRaises(XpressError):
            decompress_xpress_huffman(b"\x00" * 256 + b"\x00" * 16, 10)

    def test_trailing_garbage_after_eof(self):
        enc = encode_xpress_huffman(b"abc")
        with self.assertRaises(XpressError):
            decompress_xpress_huffman(enc + b"\xFF\xFF", 3)

    def test_wrong_expected_size(self):
        enc = encode_xpress_huffman(b"abcabcabc")
        with self.assertRaises(XpressError):
            decompress_xpress_huffman(enc, 4)


if __name__ == "__main__":
    unittest.main()
