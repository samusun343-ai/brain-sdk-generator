"""Tests for the IMGFS parser/walker (formats/imgfs.py).

All fixtures are synthetic: a minimal valid IMGFS region is built
here from the verified layout (header block, directory-block
chain, file/module/section/name entries, index blocks, data
chunks).  XPRESS-compressed areas use the test-only encoder from
test_xpress.py.  No device data, no real WM6 image — the walker
is verified on these fixtures only, as the module docstring says.
"""

import struct
import unittest

from wince_analyzer.formats.imgfs import (
    IMGFS_COMPRESSION_LZX, IMGFS_COMPRESSION_XPH,
    IMGFS_DIR_BLOCK_MAGIC, IMGFS_UUID, ImgfsError, find_imgfs_header,
    find_msflsh50, imgfs_status, parse_imgfs_header,
    parse_msflsh50, read_imgfs_file, walk_imgfs)
from wince_analyzer.tests.test_xpress import encode_xpress_huffman

BPB = 0x800          # bytesperblock
CPB = 0x20           # chunksperblock
BPC = BPB // CPB     # bytesperchunk = 64
DIRENT = 0x34        # direntsize
ENTRIES_PER_BLOCK = (BPB - 8) // DIRENT  # 39

MAGIC_FILE = 0xFFFFF6FE
MAGIC_MODULE = 0xFFFFFEFE
MAGIC_SECTION = 0xFFFFF6FD
MAGIC_NAME = 0xFFFFFEFB


def _name_hash(name: str) -> int:
    """The reference name-hash (see formats/imgfs.py docstring)."""
    if len(name) <= 4:
        return 0
    base = name
    i = name.rfind(".")
    if i == len(name) - 4 and i >= 4:
        base = name[:i]
    return ((ord(base[0]) << 24) | (ord(base[1]) << 16)
            | (ord(base[-2]) << 8) | ord(base[-1]))


def _utf16(s: str) -> bytes:
    return s.encode("utf-16-le")


class ImgfsBuilder:
    """Assemble a synthetic IMGFS region in memory."""

    def __init__(self, compression: int = 0x00525058, n_dir_blocks=1):
        self.compression = compression
        self.buf = bytearray(0x800 * (1 + n_dir_blocks) + 0x4000)
        self.chunk_next = 0x800 * (1 + n_dir_blocks)
        self.dir_slots: list[int] = []  # free entry offsets, in order
        for b in range(n_dir_blocks):
            base = 0x800 * (1 + b)
            struct.pack_into("<II", self.buf, base,
                             IMGFS_DIR_BLOCK_MAGIC,
                             0x800 * (2 + b) if b + 1 < n_dir_blocks else 0)
            for i in range(ENTRIES_PER_BLOCK):
                self.dir_slots.append(base + 8 + i * DIRENT)
        self.slot = 0
        # Header block.
        self.buf[0:16] = IMGFS_UUID
        struct.pack_into("<III", self.buf, 0x10, 1, 1, 1)
        struct.pack_into("<IIII", self.buf, 0x1C, DIRENT, CPB, BPB,
                         0x1000)
        struct.pack_into("<I", self.buf, 0x2C, compression)
        struct.pack_into("<II", self.buf, 0x30, 0, 0x40)

    def _alloc_entry(self) -> int:
        off = self.dir_slots[self.slot]
        self.slot += 1
        return off

    def _alloc_chunk(self, data: bytes) -> int:
        off = self.chunk_next
        self.buf[off:off + len(data)] = data
        # Chunk-round the allocation.
        self.chunk_next += ((len(data) + BPC - 1) // BPC) * BPC
        return off

    def _nameinfo(self, entry_off: int, name: str) -> None:
        """Write a nameinfo at entry_off+12; allocate NameEntry/chunk."""
        if len(name) <= 4:
            struct.pack_into("<HH", self.buf, entry_off + 12,
                             len(name), 0)
            raw = _utf16(name)
            self.buf[entry_off + 16:entry_off + 16 + len(raw)] = raw
            return
        if len(name) <= 24:
            name_off = self._alloc_entry()
            struct.pack_into("<I", self.buf, name_off, MAGIC_NAME)
            raw = _utf16(name)
            self.buf[name_off + 4:name_off + 4 + len(raw)] = raw
            struct.pack_into("<HHII", self.buf, entry_off + 12,
                             len(name), 2, _name_hash(name), name_off)
        else:
            raw = _utf16(name)
            chunk_off = self._alloc_chunk(raw)
            struct.pack_into("<HHII", self.buf, entry_off + 12,
                             len(name), 0, _name_hash(name), chunk_off)

    def _index_block(self, areas: list[tuple[bytes, bytes]]) -> tuple[int, int]:
        """areas: (compressed_bytes, full_bytes). Returns (ptr, size)."""
        recs = bytearray()
        for comp, full in areas:
            ptr = self._alloc_chunk(comp)
            recs += struct.pack("<HHI", len(comp), len(full), ptr)
        size = ((len(recs) + BPC - 1) // BPC) * BPC
        ptr = self._alloc_chunk(bytes(recs).ljust(size, b"\x00"))
        return ptr, size

    def add_file(self, name: str, data: bytes,
                 compress: bool = False) -> int:
        off = self._alloc_entry()
        comp = encode_xpress_huffman(data) if compress else data
        iptr, isize = self._index_block([(comp, data)])
        struct.pack_into("<I", self.buf, off, MAGIC_FILE)
        struct.pack_into("<II", self.buf, off + 4, 0, 0)
        self._nameinfo(off, name)
        struct.pack_into("<IIQIII", self.buf, off + 24, len(data),
                         0x20, 0, 0, iptr, isize)
        return off

    def add_module(self, name: str, pe_data: bytes,
                   sections: list[tuple[str, bytes, bool]]) -> int:
        off = self._alloc_entry()
        comp = encode_xpress_huffman(pe_data)
        iptr, isize = self._index_block([(comp, pe_data)])
        # Sections first (they take entry slots too).
        sec_offs = []
        prev = 0
        for sec_name, sec_data, compress in sections:
            sec_off = self._alloc_entry()
            sec_offs.append(sec_off)
            scomp = encode_xpress_huffman(sec_data) if compress \
                else sec_data
            siptr, sisize = self._index_block([(scomp, sec_data)])
            struct.pack_into("<I", self.buf, sec_off, MAGIC_SECTION)
            struct.pack_into("<II", self.buf, sec_off + 4, 0, 0)
            self._nameinfo(sec_off, sec_name)
            struct.pack_into("<III", self.buf, sec_off + 24,
                             len(sec_data), siptr, sisize)
            self.buf[sec_off + 36:sec_off + 52] = b"\x00" * 16
            if prev:
                struct.pack_into("<I", self.buf, prev + 8, sec_off)
            prev = sec_off
        struct.pack_into("<I", self.buf, off, MAGIC_MODULE)
        struct.pack_into("<II", self.buf, off + 4, 0,
                         sec_offs[0] if sec_offs else 0)
        self._nameinfo(off, name)
        struct.pack_into("<IIQIII", self.buf, off + 24, len(pe_data),
                         0x20, 0, 0, iptr, isize)
        return off

    def bytes(self) -> bytes:
        return bytes(self.buf[:self.chunk_next])


def _msflsh50_sector() -> bytes:
    data = bytearray(512)
    data[0:8] = b"MSFLSH50"
    struct.pack_into("<II", data, 8, 32, 84)  # 2 extras, 3 regions
    data[16:24] = b"LOGO\x00\x00\x00\x00"
    struct.pack_into("<II", data, 24, 0, 9)
    data[32:40] = b"MODEM\x00\x00\x00"
    struct.pack_into("<II", data, 40, 9, 0x10)
    base = 16 + 32
    for i, (t, lsize, compact) in enumerate(
            [(0, 0x54, 0), (1, 0x684, 2), (2, 0xFFFFFFFF, 2)]):
        struct.pack_into("<IIIIIII", data, base + 28 * i, t, 0, 0,
                         lsize, 0x40, 0x20000, compact)
    return bytes(data)


class TestMsflsh50(unittest.TestCase):
    def test_parse(self):
        parsed = parse_msflsh50(_msflsh50_sector())
        self.assertEqual([e["name"] for e in parsed["extra"]],
                         ["LOGO", "MODEM"])
        self.assertEqual(parsed["extra"][0]["start"], 0)
        self.assertEqual(parsed["extra"][0]["size"], 9)
        self.assertEqual(parsed["extra"][1]["start"], 9)
        self.assertEqual([r["type_name"] for r in parsed["regions"]],
                         ["xip", "readonly", "filesys"])
        self.assertEqual(parsed["regions"][0]["lsize"], 0x54)
        self.assertEqual(parsed["regions"][2]["lsize"], 0xFFFFFFFF)
        self.assertEqual(parsed["regions"][1]["blksectors"], 0x40)
        self.assertEqual(parsed["regions"][1]["blkbytes"], 0x20000)
        self.assertEqual(parsed["regions"][1]["compact"], 2)

    def test_bad_magic(self):
        with self.assertRaises(ImgfsError):
            parse_msflsh50(b"MSFLSH51" + b"\x00" * 504)

    def test_bad_sizes(self):
        data = bytearray(_msflsh50_sector())
        struct.pack_into("<I", data, 8, 17)  # not a multiple of 16
        with self.assertRaises(ImgfsError):
            parse_msflsh50(bytes(data))
        data = bytearray(_msflsh50_sector())
        struct.pack_into("<I", data, 12, 29)  # not a multiple of 28
        with self.assertRaises(ImgfsError):
            parse_msflsh50(bytes(data))

    def test_truncated(self):
        with self.assertRaises(ImgfsError):
            parse_msflsh50(_msflsh50_sector()[:100])

    def test_find_msflsh50(self):
        buf = bytearray(0x10000)
        buf[0x800:0x808] = b"MSFLSH50"
        self.assertEqual(find_msflsh50(bytes(buf)), 0x800)
        self.assertIsNone(find_msflsh50(bytes(0x10000)))

    def test_find_imgfs_header(self):
        buf = bytearray(0x2000)
        buf[0x1000:0x1010] = IMGFS_UUID
        self.assertEqual(find_imgfs_header(bytes(buf)), 0x1000)
        self.assertIsNone(find_imgfs_header(bytes(0x2000)))


class TestImgfsHeader(unittest.TestCase):
    def test_parse(self):
        b = ImgfsBuilder()
        hdr = parse_imgfs_header(b.bytes())
        self.assertEqual(hdr["direntsize"], 0x34)
        self.assertEqual(hdr["chunksperblock"], 0x20)
        self.assertEqual(hdr["bytesperblock"], 0x800)
        self.assertEqual(hdr["bytesperchunk"], 64)
        self.assertEqual(hdr["entriesperblock"], 39)
        self.assertEqual(hdr["compression"], "XPR")
        self.assertEqual(hdr["hiddensectorcount"], 0x40)

    def test_bad_uuid(self):
        with self.assertRaises(ImgfsError):
            parse_imgfs_header(b"\x00" * 0x800)

    def test_bad_direntsize(self):
        b = ImgfsBuilder()
        region = bytearray(b.bytes())
        struct.pack_into("<I", region, 0x1C, 0x30)
        with self.assertRaises(ImgfsError):
            parse_imgfs_header(bytes(region))


class TestWalkImgfs(unittest.TestCase):
    def _build(self, **kw):
        b = ImgfsBuilder(**kw)
        b.add_file("readme.txt", b"hello imgfs world", compress=False)
        b.add_file("ab", b"short name, inline", compress=False)
        b.add_file("a_very_long_filename_for_imgfs.txt",
                   b"long name lives in a raw chunk", compress=False)
        # NOTE: XPRESS areas must actually shrink: the encoder emits
        # a 256-byte Huffman table, so tiny inputs compress LARGER
        # than raw and a real image would store them raw instead.
        b.add_module("test.dll", b"MZ fake pe header" * 100,
                     [(".text", b"\x90" * 2000, True),
                      (".data", b"\x00" * 64, False)])
        return b.bytes()

    def test_walk_metadata(self):
        result = walk_imgfs(self._build())
        self.assertEqual(result["warnings"], [])
        names = [f["name"] for f in result["files"]]
        self.assertEqual(names, ["readme.txt", "ab",
                                 "a_very_long_filename_for_imgfs.txt",
                                 "test.dll"])
        by_name = {f["name"]: f for f in result["files"]}
        self.assertFalse(by_name["readme.txt"]["is_module"])
        self.assertTrue(by_name["test.dll"]["is_module"])
        self.assertEqual(by_name["readme.txt"]["size"], 17)
        self.assertEqual(by_name["ab"]["size"], 18)
        module = by_name["test.dll"]
        self.assertEqual([s["name"] for s in module["sections"]],
                         [".text", ".data"])
        self.assertEqual(module["sections"][0]["size"], 2000)
        self.assertEqual(module["sections"][1]["size"], 64)
        self.assertEqual(len(module["areas"]), 1)
        self.assertEqual(module["areas"][0]["fullsize"], 1700)

    def test_walk_include_data(self):
        result = walk_imgfs(self._build(), include_data=True)
        by_name = {f["name"]: f for f in result["files"]}
        self.assertEqual(by_name["readme.txt"]["data"],
                         b"hello imgfs world")
        self.assertEqual(by_name["ab"]["data"], b"short name, inline")
        module = by_name["test.dll"]
        self.assertEqual(module["data"], b"MZ fake pe header" * 100)
        self.assertEqual(module["sections"][0]["data"], b"\x90" * 2000)
        self.assertEqual(module["sections"][1]["data"], b"\x00" * 64)

    def test_read_file_case_insensitive(self):
        region = self._build()
        self.assertEqual(read_imgfs_file(region, "README.TXT"),
                         b"hello imgfs world")
        with self.assertRaises(ImgfsError):
            read_imgfs_file(region, "nope.txt")

    def test_dir_block_chain(self):
        b = ImgfsBuilder(n_dir_blocks=2)
        b.add_file("first.txt", b"in block one")
        # Fill block 1's remaining slots so the next file lands in
        # block 2: 39 slots per block, 2 used (file + NameEntry).
        for i in range(37):
            b.add_file(f"f{i:02d}.txt", b"x")
        b.add_file("second.txt", b"in block two")
        result = walk_imgfs(b.bytes())
        names = [f["name"] for f in result["files"]]
        self.assertIn("first.txt", names)
        self.assertIn("second.txt", names)
        # 1 + 37 + 1 files; each takes a file slot plus a NameEntry
        # slot, so 78 slots across the two 39-slot blocks.
        self.assertEqual(len(names), 39)

    def test_broken_dir_chain_warns(self):
        region = bytearray(self._build())
        struct.pack_into("<I", region, 0x800, 0xDEADBEEF)
        result = walk_imgfs(bytes(region))
        self.assertEqual(result["files"], [])
        self.assertTrue(any("bad magic" in w
                            for w in result["warnings"]))

    def test_free_and_unknown_entries_skipped(self):
        b = ImgfsBuilder()
        b.add_file("kept.txt", b"data")
        # A free (0xFF) slot and an unknown-magic slot.
        free_off = b._alloc_entry()
        b.buf[free_off:free_off + DIRENT] = b"\xFF" * DIRENT
        unk_off = b._alloc_entry()
        struct.pack_into("<I", b.buf, unk_off, 0x12345678)
        result = walk_imgfs(b.bytes())
        self.assertEqual([f["name"] for f in result["files"]],
                         ["kept.txt"])
        self.assertTrue(any("unknown magic" in w
                            for w in result["warnings"]))

    def test_xph_listed_not_decoded(self):
        b = ImgfsBuilder(compression=IMGFS_COMPRESSION_XPH)
        b.add_file("comp.bin", b"A" * 5000, compress=True)
        result = walk_imgfs(b.bytes(), include_data=True)
        self.assertEqual(len(result["files"]), 1)
        f = result["files"][0]
        self.assertIsNone(f["data"])
        self.assertIn("XPH", f["data_error"])

    def test_lzx_listed_not_decoded(self):
        b = ImgfsBuilder(compression=IMGFS_COMPRESSION_LZX)
        b.add_file("comp.bin", b"A" * 5000, compress=True)
        result = walk_imgfs(b.bytes(), include_data=True)
        f = result["files"][0]
        self.assertIsNone(f["data"])
        self.assertIn("LZX", f["data_error"])

    def test_status(self):
        status = imgfs_status()
        self.assertEqual(status["status"], "partial")
        self.assertIn("directory walker", status["implemented"][2])


if __name__ == "__main__":
    unittest.main()
