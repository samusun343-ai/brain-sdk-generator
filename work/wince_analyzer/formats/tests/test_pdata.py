"""Tests for formats.pdata (synthetic fixtures only).

Builds a minimal synthetic PE32 with an exception directory
(data directory 3) pointing at a .pdata section of crafted
8-byte CE entries, and checks decoding, VA-form handling,
kernel.dll exclusion, enclosing-function lookup, and scan bounds.
"""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.formats.pdata import (  # noqa: E402
    DD_EXCEPTION,
    parse_pdata,
)
from wince_analyzer.formats.pe import parse_pe  # noqa: E402

IMAGE_BASE = 0x10000
TEXT_RVA = 0x1000
PDATA_RVA = 0x2000


def _pack_entry(begin_rva, prolog_len, func_len_insns, is_arm32=True,
                has_exc=False):
    """One 8-byte CE .pdata entry (BeginAddress is VA-form)."""
    word = (prolog_len & 0xFF) | ((func_len_insns & 0x3FFFFF) << 8) | \
        ((1 if is_arm32 else 0) << 30) | ((1 if has_exc else 0) << 31)
    return struct.pack("<II", IMAGE_BASE + begin_rva, word)


def build_synthetic_pe(entries, with_directory=True, with_section=True):
    """Minimal PE32: .text + .pdata, exception directory optional."""
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    n_sections = (1 if with_section else 0) + 1
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x1C2, n_sections, 0, 0, 0,
                     224, 0x103)
    opt = 0x84 + 20
    struct.pack_into("<H", buf, opt, 0x10B)          # PE32 magic
    struct.pack_into("<I", buf, opt + 16, TEXT_RVA)  # entry RVA
    struct.pack_into("<I", buf, opt + 28, IMAGE_BASE)
    struct.pack_into("<H", buf, opt + 68, 9)         # subsystem CE GUI
    struct.pack_into("<I", buf, opt + 92, 16)        # NumberOfRvaAndSizes
    dd = opt + 96
    if with_directory:
        struct.pack_into("<II", buf, dd + 8 * DD_EXCEPTION,
                         PDATA_RVA, len(entries) * 8)
    sec = opt + 224
    struct.pack_into("<8sIIIIIIHHI", buf, sec,
                     b".text\0\0\0", 0x200, TEXT_RVA, 0x200, 0x200,
                     0, 0, 0, 0, 0x60000020)
    if with_section:
        struct.pack_into("<8sIIIIIIHHI", buf, sec + 40,
                         b".pdata\0\0", 0x100, PDATA_RVA, 0x100, 0x400,
                         0, 0, 0, 0, 0x40000040)
        for i, e in enumerate(entries):
            buf[0x400 + 8 * i:0x400 + 8 * i + 8] = e
    return bytes(buf)


class TestPdataReader(unittest.TestCase):
    def test_decode_arm_entry(self):
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=3, func_len_insns=10,
                        is_arm32=True, has_exc=True),
        ])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(res.source, "exception-directory")
        self.assertEqual(res.n_raw, 1)
        self.assertEqual(len(res.entries), 1)
        e = res.entries[0]
        self.assertEqual(e.start_rva, 0x1000)
        self.assertEqual(e.end_rva, 0x1000 + 10 * 4)
        self.assertEqual(e.prologue_len, 3)
        self.assertEqual(e.length_insns, 10)
        self.assertTrue(e.is_arm32)
        self.assertFalse(e.is_thumb)
        self.assertTrue(e.has_exception)
        self.assertTrue(e.has_exact_end)

    def test_decode_thumb_entry(self):
        data = build_synthetic_pe([
            _pack_entry(0x1100, prolog_len=1, func_len_insns=7,
                        is_arm32=False),
        ])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        e = res.entries[0]
        self.assertTrue(e.is_thumb)
        self.assertEqual(e.end_rva, 0x1100 + 7 * 2)  # Thumb: 2 bytes/insn
        self.assertEqual(res.n_thumb, 1)

    def test_zero_length_entry_kept_but_no_exact_end(self):
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=0, func_len_insns=0),
            _pack_entry(0x1040, prolog_len=2, func_len_insns=5),
        ])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(res.n_zero_length, 1)
        zero = res.by_start[0x1000]
        self.assertFalse(zero.has_exact_end)
        # scan_bounds falls back to the next start for a zero-length entry.
        end, is_thumb = res.scan_bounds(0x1000, 0x1040)
        self.assertEqual(end, 0x1040)
        self.assertFalse(is_thumb)
        # ... and uses the exact end for a normal entry.
        end, _ = res.scan_bounds(0x1040, 0x1040 + 0x1000)
        self.assertEqual(end, 0x1040 + 5 * 4)

    def test_va_form_begin_address(self):
        # BeginAddress = image_base + RVA (VA-form). An RVA-form value
        # (small number, no image_base) must NOT decode as a function.
        raw_entry = struct.pack("<II", 0x1000, (2 | (4 << 8) | (1 << 30)))
        data = build_synthetic_pe([raw_entry])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(len(res.entries), 0)
        self.assertEqual(res.n_dropped, 1)
        self.assertIn("dropped-out-of-range:1", res.notes)

    def test_out_of_range_begin_dropped(self):
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=1, func_len_insns=4),
            _pack_entry(0xF00000, prolog_len=1, func_len_insns=4),
        ])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(len(res.entries), 1)
        self.assertEqual(res.entries[0].start_rva, 0x1000)
        self.assertEqual(res.n_dropped, 1)

    def test_kernel_dll_excluded(self):
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=3, func_len_insns=10),
        ])
        res = parse_pdata(parse_pe(data), data, module_name="kernel.dll")
        self.assertEqual(res.entries, [])
        self.assertEqual(res.source, "none")
        self.assertIn("untrusted-pdata-format:excluded", res.notes)
        # Case-insensitive.
        res2 = parse_pdata(parse_pe(data), data, module_name="KERNEL.DLL")
        self.assertEqual(res2.entries, [])

    def test_no_directory_no_section(self):
        data = build_synthetic_pe([], with_directory=False,
                                   with_section=False)
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(res.entries, [])
        self.assertIn("no-exception-directory", res.notes)

    def test_section_fallback_when_no_directory(self):
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=1, func_len_insns=4),
        ], with_directory=False, with_section=True)
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(res.source, ".pdata-section")
        self.assertEqual(len(res.entries), 1)

    def test_enclosing(self):
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=1, func_len_insns=10),  # [1000,1028)
            _pack_entry(0x1028, prolog_len=2, func_len_insns=5),   # [1028,103C)
            _pack_entry(0x1100, prolog_len=0, func_len_insns=4),   # [1100,1110)
        ])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(res.enclosing(0x1000).start_rva, 0x1000)
        self.assertEqual(res.enclosing(0x1010).start_rva, 0x1000)
        self.assertEqual(res.enclosing(0x1028).start_rva, 0x1028)
        self.assertEqual(res.enclosing(0x103B).start_rva, 0x1028)
        self.assertIsNone(res.enclosing(0x103C))  # gap: no function here
        self.assertIsNone(res.enclosing(0x0FFC))  # before first function
        self.assertIsNone(res.enclosing(0x2000))  # after last function

    def test_enclosing_overlapping_pair(self):
        # quartz.dll-style overlap: the earlier entry is longer than
        # the gap to the next start. The latest start wins inside its
        # own range; an RVA past it still finds the earlier entry.
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=1, func_len_insns=100),  # [1000,1190)
            _pack_entry(0x1080, prolog_len=1, func_len_insns=4),    # [1080,1090)
        ])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(res.enclosing(0x1080).start_rva, 0x1080)
        self.assertEqual(res.enclosing(0x10A0).start_rva, 0x1000)

    def test_duplicate_starts_deduped(self):
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=1, func_len_insns=4),
            _pack_entry(0x1000, prolog_len=2, func_len_insns=8),
        ])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        self.assertEqual(len(res.entries), 1)
        self.assertIn("duplicate-starts:1", res.notes)

    def test_scan_bounds_unknown_start(self):
        data = build_synthetic_pe([
            _pack_entry(0x1000, prolog_len=1, func_len_insns=4),
        ])
        res = parse_pdata(parse_pe(data), data, module_name="synth.dll")
        end, is_thumb = res.scan_bounds(0x1040, 0x1080)
        self.assertEqual((end, is_thumb), (0x1080, False))


if __name__ == "__main__":
    unittest.main()
