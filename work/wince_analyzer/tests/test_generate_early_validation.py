"""Tests for deferred patch 03 (generate.py early validation) — add as
wince_analyzer/tests/test_generate_early_validation.py AFTER applying
03-generate-early-validation.patch.  Synthetic fixtures only: the
image is a small MBR+FAT file with no XIP ROM, so any run that gets
past validation fails at ROM parse — the tests assert validation
fires first (or, for a valid-shaped file, that parse is what fails).
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.formats.romimage import RomImageError  # noqa: E402
from wince_analyzer.sdk.generate import analyze_image  # noqa: E402
from wince_analyzer.tests.test_cli_robustness import (  # noqa: E402
    _synthetic_emmc)


class TestGenerateEarlyValidation(unittest.TestCase):
    def test_missing_fat_inventory_fails_before_parse(self):
        img = _synthetic_emmc()
        try:
            with self.assertRaises(ValueError) as ctx:
                analyze_image(img, fat_inventory_path="/nonexistent.json")
            self.assertIn("--fat-inventory", str(ctx.exception))
        finally:
            Path(img).unlink()

    def test_fat_inventory_wrong_shape_fails_before_parse(self):
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                bad = Path(tmp) / "fat.json"
                bad.write_text(json.dumps({"files": 3}))
                with self.assertRaises(ValueError) as ctx:
                    analyze_image(img, fat_inventory_path=str(bad))
                self.assertIn("--fat-inventory", str(ctx.exception))
                bad.write_text(json.dumps([{"path": "x"}]))
                with self.assertRaises(ValueError) as ctx:
                    analyze_image(img, fat_inventory_path=str(bad))
                self.assertIn("--fat-inventory", str(ctx.exception))
        finally:
            Path(img).unlink()

    def test_missing_retired_conflicts_fails_before_parse(self):
        img = _synthetic_emmc()
        try:
            with self.assertRaises(ValueError) as ctx:
                analyze_image(img,
                              retired_conflicts_path="/nonexistent.json")
            self.assertIn("--retired-conflicts", str(ctx.exception))
        finally:
            Path(img).unlink()

    def test_valid_shaped_fat_inventory_reaches_parse(self):
        # An empty (but well-shaped) inventory passes validation, so
        # the failure is the ROM parse — proving validation runs
        # before the image hash/parse.
        img = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                good = Path(tmp) / "fat.json"
                good.write_text("[]")
                with self.assertRaises(RomImageError) as ctx:
                    analyze_image(img, fat_inventory_path=str(good))
                self.assertIn("no XIP region", str(ctx.exception))
        finally:
            Path(img).unlink()


if __name__ == "__main__":
    unittest.main()
