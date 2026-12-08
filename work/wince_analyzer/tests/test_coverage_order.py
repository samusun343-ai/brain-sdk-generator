"""Tests for deferred patch 04 (coverage ordering) — add as
wince_analyzer/tests/test_coverage_order.py AFTER applying
04-coverage-order.patch.  Synthetic fixtures only; parse_emmc is
stubbed so no real ROM image is needed.
"""

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.extract import coverage as cov  # noqa: E402
from wince_analyzer.formats.romimage import RomImageError  # noqa: E402

_STUB_ROM = SimpleNamespace(
    header=SimpleNamespace(cpu_type=0x1C2, load_base=0x80200000),
    model="", modules=[], files=[])


class TestCoverageOrder(unittest.TestCase):
    def test_non_rom_image_fails_before_whole_image_hash(self):
        # If the hash ran first, sha256 would be called before the
        # parse error; the patch makes parse run first.
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "junk.img"
            p.write_bytes(b"\x00" * 4096)
            with mock.patch.object(
                    cov, "parse_emmc",
                    side_effect=RomImageError("boom")), \
                    mock.patch.object(
                        hashlib, "sha256",
                        side_effect=AssertionError(
                            "hash ran before parse")):
                with self.assertRaises(RomImageError):
                    cov.build_exhaustive_inventory(str(p))

    def test_missing_fat_inventory_named_early(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "junk.img"
            p.write_bytes(b"\x00" * 4096)
            with mock.patch.object(cov, "parse_emmc",
                                  return_value=_STUB_ROM):
                with self.assertRaises(ValueError) as ctx:
                    cov.build_exhaustive_inventory(
                        str(p), fat_inventory_path="/nonexistent.json")
                self.assertIn("fat inventory", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
