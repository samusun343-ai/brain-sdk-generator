"""Tests for extract/coverage.py (synthetic fixtures only).

All fixtures are hand-made; nothing comes from any device image.
The FAT header-scan test builds a synthetic eMMC (MBR + FAT16
volume) containing one real MZ file with a .bin extension and one
.bin file that is plain data — the scan must find the first by its
header and reject the second despite its extension.
"""

import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.extract.coverage import (  # noqa: E402
    analyze_rom_files, classify_rom_file, extract_pe_strings,
    scan_fat_pes, search_diag_nk)
from wince_analyzer.tests.synth_fat import build_fat_image  # noqa: E402


def _synthetic_emmc() -> str:
    """Temp file: MBR + one FAT16 partition holding test files."""
    vol = build_fat_image(16, [
        {"path": "REAL.BIN", "content": b"MZ" + b"\x00" * 200},
        {"path": "DATA.BIN", "content": b"\x01\x02\x03\x04" * 50},
        {"path": "NOTE.TXT", "content": b"plain text here"},
    ])
    vol_bytes = Path(vol).read_bytes()
    Path(vol).unlink()
    sectors = (len(vol_bytes) + 511) // 512
    mbr = bytearray(512)
    e = 0x1BE
    mbr[e + 4] = 0x0E
    struct.pack_into("<II", mbr, e + 8, 1, sectors)
    mbr[510:512] = b"\x55\xaa"
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(bytes(mbr))
    f.write(vol_bytes)
    f.close()
    return f.name


class TestClassifyRomFile(unittest.TestCase):
    def test_magic_kinds(self):
        self.assertEqual(classify_rom_file("a.dll", b"MZ" + b"\x00" * 10)["kind"], "pe")
        self.assertEqual(classify_rom_file("a.wav", b"RIFF" + b"\x00" * 10)["kind"], "wav")
        self.assertEqual(classify_rom_file("a.bmp", b"BM" + b"\x00" * 10)["kind"], "bmp")
        self.assertEqual(classify_rom_file("a.jpg", b"\xff\xd8\xff\xe0")["kind"], "jpeg")
        self.assertEqual(classify_rom_file("a.ttf", b"\x00\x01\x00\x00" + b"\x00" * 8)["kind"], "ttf")
        self.assertEqual(classify_rom_file("a.ini", b"[section]\r\nkey=1\r\n")["kind"], "ini-text")

    def test_every_file_classified(self):
        # analyze_rom_files must return one row per entry, PE or not.
        class FakeFile:
            def __init__(self, name, data):
                self.name, self.data = name, data
                self.real_size, self.compressed = len(data), False
        class FakeRom:
            files = [FakeFile("x.dll", b"MZbad"), FakeFile("y.txt", b"hello")]
        rows = analyze_rom_files(FakeRom())
        self.assertEqual(len(rows), 2)
        self.assertEqual({r["name"] for r in rows}, {"x.dll", "y.txt"})
        self.assertTrue(all("sha256" in r for r in rows))


class TestPeStrings(unittest.TestCase):
    def test_counts_and_samples(self):
        data = b"hello world\x00" + "World!".encode("utf-16-le")
        got = extract_pe_strings(data)
        self.assertGreaterEqual(got["ascii_count"], 1)
        self.assertGreaterEqual(got["utf16_count"], 1)


class TestDiagNkSearch(unittest.TestCase):
    def test_no_diag_nk_in_empty_inventory(self):
        result = search_diag_nk("nonexistent.img", [])
        self.assertFalse(result["diagnostic_nk_found"])
        self.assertEqual(result["name_hits"], [])
        self.assertIn("No separate diagnostic NK", result["conclusion"])

    def test_name_hit_recorded(self):
        rows = [{"path": "\\DIAGAPP.EXE", "size": 10, "partition": 0},
                {"path": "\\BOOK\\Anne_Frank.zbf", "size": 10, "partition": 0}]
        result = search_diag_nk("nonexistent.img", rows)
        self.assertEqual(len(result["name_hits"]), 1)
        self.assertEqual(result["name_hits"][0]["path"], "\\DIAGAPP.EXE")

    def test_frankenstein_is_not_nk(self):
        # 'nk' inside a longer word must not match.
        rows = [{"path": "\\BOOK\\Frankenstein.zbf", "size": 1, "partition": 0}]
        result = search_diag_nk("nonexistent.img", rows)
        self.assertEqual(result["name_hits"], [])


class TestScanFatPes(unittest.TestCase):
    def test_header_scan_not_extension(self):
        path = _synthetic_emmc()
        try:
            result = scan_fat_pes(path)
        finally:
            Path(path).unlink()
        self.assertEqual(result["files_scanned"], 3)
        names = [p["path"] for p in result["pe_files"]]
        self.assertEqual(len(names), 1)
        self.assertIn("REAL.BIN", names[0].upper())
        # The .bin data file shares the extension but is not a PE.
        self.assertEqual(result["ext_pe_like_but_not_pe"], 1)


if __name__ == "__main__":
    unittest.main()
