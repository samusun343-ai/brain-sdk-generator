"""Tests for formats.pe (synthetic fixtures only).

Builds a minimal synthetic PE32 in memory: an export directory
with 5 EAT slots — a named export, a HOLE (RVA 0), a second named
export, a forwarder, and an ordinal-only export — plus an import
directory with one name import and one ordinal import.
"""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.formats.pe import parse_pe  # noqa: E402


def build_synthetic_pe() -> bytes:
    """Minimal PE32: .edata (exports) + .idata (imports)."""
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    # COFF: machine ARM, 2 sections, opt size 224, characteristics 0x103
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x1C2, 2, 0, 0, 0, 224, 0x103)
    opt = 0x84 + 20
    struct.pack_into("<H", buf, opt, 0x10B)          # PE32 magic
    struct.pack_into("<I", buf, opt + 16, 0x1000)    # entry RVA
    struct.pack_into("<I", buf, opt + 28, 0x10000)   # image base
    struct.pack_into("<H", buf, opt + 68, 9)         # subsystem CE GUI
    struct.pack_into("<I", buf, opt + 92, 16)        # NumberOfRvaAndSizes
    dd = opt + 96
    struct.pack_into("<II", buf, dd + 0, 0x1000, 0x200)   # export dir
    struct.pack_into("<II", buf, dd + 8, 0x2000, 0x200)   # import dir
    # Section .edata: RVA 0x1000 raw 0x200; .idata: RVA 0x2000 raw 0x400
    sec = opt + 224
    struct.pack_into("<8sIIIIIIHHI", buf, sec,
                     b".edata\0\0", 0x200, 0x1000, 0x200, 0x200,
                     0, 0, 0, 0, 0x40000040)
    struct.pack_into("<8sIIIIIIHHI", buf, sec + 40,
                     b".idata\0\0", 0x200, 0x2000, 0x200, 0x400,
                     0, 0, 0, 0, 0xC0000040)
    # --- export directory at file offset 0x200 (RVA 0x1000) ---
    ed = 0x200
    # EAT at RVA 0x1028 (off 0x228), ENPT 0x103C, EOT 0x1044,
    # dll name 0x1050, FuncA 0x1060, FuncB 0x1066, fwd str 0x1070
    struct.pack_into("<IIHHIIIIIII", buf, ed,
                     0, 0, 0, 0, 0x1050, 10, 5, 2, 0x1028, 0x103C, 0x1044)
    eat = [0x2000, 0, 0x2010, 0x1070, 0x2020]  # slot 1 is a HOLE
    for i, v in enumerate(eat):
        struct.pack_into("<I", buf, 0x228 + 4 * i, v)
    for i, rva in enumerate((0x1060, 0x1066)):
        struct.pack_into("<I", buf, 0x23C + 4 * i, rva)
    for i, idx in enumerate((0, 2)):
        struct.pack_into("<H", buf, 0x244 + 2 * i, idx)
    buf[0x250:0x250 + 12] = b"SYNTH.DLL\0\0\0"
    buf[0x260:0x260 + 6] = b"FuncA\0"
    buf[0x266:0x266 + 6] = b"FuncB\0"
    buf[0x270:0x270 + 16] = b"OTHERDLL.FuncX\0"
    # --- import directory at file offset 0x400 (RVA 0x2000) ---
    # descriptor: ILT 0x2028, Name 0x2060, IAT 0x2040; null descriptor after
    struct.pack_into("<IIIII", buf, 0x400, 0x2028, 0, 0, 0x2060, 0x2040)
    struct.pack_into("<I", buf, 0x428, 0x2050)          # name import thunk
    struct.pack_into("<I", buf, 0x42C, 0x80000000 | 42)  # ordinal import
    struct.pack_into("<H", buf, 0x450, 0)               # hint
    buf[0x452:0x452 + 10] = b"ImpFuncA\0"
    buf[0x460:0x460 + 12] = b"TESTDLL.dll\0"
    return bytes(buf)


class TestPeParser(unittest.TestCase):
    def test_exports_hole_rule(self):
        pe = parse_pe(build_synthetic_pe())
        # 5 EAT slots, 1 hole -> 4 real exports.
        self.assertEqual(pe.export_count, 4)
        self.assertEqual(pe.named_count, 2)
        self.assertEqual(pe.ordinal_only_count, 2)
        self.assertEqual(pe.forwarder_count, 1)
        self.assertEqual(pe.export_base, 10)
        by_ord = {e.ordinal: e for e in pe.exports}
        self.assertEqual(by_ord[10].name, "FuncA")
        self.assertEqual(by_ord[10].rva, 0x2000)
        self.assertEqual(by_ord[12].name, "FuncB")
        self.assertEqual(by_ord[13].forwarder, "OTHERDLL.FuncX")
        self.assertIsNone(by_ord[14].name)  # ordinal-only
        self.assertEqual(pe.export_dll_name, "SYNTH.DLL")

    def test_imports(self):
        pe = parse_pe(build_synthetic_pe())
        self.assertEqual(len(pe.imports), 2)
        named = [i for i in pe.imports if i.name]
        ordinal = [i for i in pe.imports if i.name is None]
        self.assertEqual(len(named), 1)
        self.assertEqual(named[0].name, "ImpFuncA")
        self.assertEqual(named[0].dll, "TESTDLL.dll")
        self.assertEqual(len(ordinal), 1)
        self.assertEqual(ordinal[0].ordinal, 42)

    def test_rejects_garbage(self):
        for bad in (b"", b"MZ", b"MZ" + b"\0" * 200):
            with self.assertRaises(ValueError):
                parse_pe(bad)


if __name__ == "__main__":
    unittest.main()
