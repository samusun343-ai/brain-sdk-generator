"""Tests for the pure-Python FAT reader (synthetic fixtures only).

All fixture names/contents are invented; nothing here comes from any
device image.
"""

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.formats.fat import FatError, FatVolume  # noqa: E402
from wince_analyzer.tests.synth_fat import build_fat_image  # noqa: E402

SPEC = [
    {"path": "README.TXT", "content": b"hello synthetic world"},
    {"path": "Long File Name.txt", "content": b"lfn content here"},
    {"path": "SUBDIR\\Inner File.dat", "content": b"\x00\x01\x02\x03inner"},
    {"path": "SUBDIR\\PLAIN.BIN", "content": b"plain"},
    {"path": "EMPTY.DAT", "content": b""},
    {"path": "Deleted File.txt", "content": b"must not appear", "deleted": True},
    {"path": "Bad Checksum Long Name.txt", "content": b"fallback",
     "bad_lfn": True},
    {"path": "EMPTYDIR", "is_dir": True},
]


class FatTestBase(unittest.TestCase):
    fat_type = 16
    tmp = None

    @classmethod
    def setUpClass(cls):
        cls.tmp = build_fat_image(cls.fat_type, SPEC)

    @classmethod
    def tearDownClass(cls):
        if cls.tmp:
            os.unlink(cls.tmp)

    def test_boot_sector_type(self):
        with FatVolume(self.tmp) as vol:
            self.assertEqual(vol.boot.fat_type, self.fat_type)

    def test_walk_lists_all_live_entries(self):
        with FatVolume(self.tmp) as vol:
            paths = sorted(e.path for e in vol.walk())
        # Deleted file must be absent; LFN names must be used.
        self.assertIn("\\README.TXT", paths)
        self.assertIn("\\Long File Name.txt", paths)
        self.assertIn("\\SUBDIR", paths)
        self.assertIn("\\SUBDIR\\Inner File.dat", paths)
        self.assertIn("\\SUBDIR\\PLAIN.BIN", paths)
        self.assertIn("\\EMPTY.DAT", paths)
        self.assertIn("\\EMPTYDIR", paths)
        self.assertNotIn("\\Deleted File.txt", paths)
        self.assertNotIn("\\DELETEDF.TXT", paths)
        # Bad-LFN file falls back to its short name.
        self.assertTrue(any(p.startswith("\\BADCHEC") for p in paths),
                        paths)
        self.assertNotIn("\\Bad Checksum Long Name.txt", paths)

    def test_read_file_contents_and_hash(self):
        with FatVolume(self.tmp) as vol:
            by_path = {e.path: e for e in vol.iter_files()}
            self.assertEqual(vol.read_file(by_path["\\README.TXT"]),
                             b"hello synthetic world")
            self.assertEqual(vol.read_file(by_path["\\SUBDIR\\Inner File.dat"]),
                             b"\x00\x01\x02\x03inner")
            self.assertEqual(vol.read_file(by_path["\\EMPTY.DAT"]), b"")
            self.assertEqual(
                vol.hash_file(by_path["\\README.TXT"]),
                hashlib.sha256(b"hello synthetic world").hexdigest())

    def test_metadata(self):
        with FatVolume(self.tmp) as vol:
            by_path = {e.path: e for e in vol.walk()}
            e = by_path["\\Long File Name.txt"]
            self.assertEqual(e.size, len(b"lfn content here"))
            self.assertFalse(e.is_dir)
            self.assertTrue(by_path["\\SUBDIR"].is_dir)
            self.assertEqual(e.modified.year, 2020)
            self.assertEqual(e.modified.month, 6)
            self.assertEqual(e.modified.day, 15)

    def test_cluster_chain_and_fat_entry(self):
        with FatVolume(self.tmp) as vol:
            by_path = {e.path: e for e in vol.iter_files()}
            e = by_path["\\README.TXT"]
            chain = vol.cluster_chain(e.first_cluster)
            self.assertEqual(len(chain), 1)
            self.assertGreaterEqual(chain[0], 2)

    def test_bad_boot_sector_rejected(self):
        bad = self.tmp + ".bad"
        with open(self.tmp, "rb") as f:
            data = bytearray(f.read(512))
        data[510:512] = b"\x00\x00"
        with open(bad, "wb") as f:
            f.write(bytes(data))
        try:
            with self.assertRaises(FatError):
                FatVolume(bad)
        finally:
            os.unlink(bad)


class TestFat16(FatTestBase, unittest.TestCase):
    fat_type = 16


class TestFat12(FatTestBase, unittest.TestCase):
    fat_type = 12


class TestFat32(FatTestBase, unittest.TestCase):
    fat_type = 32


if __name__ == "__main__":
    unittest.main()
