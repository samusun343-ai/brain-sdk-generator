"""Tests for the unified CLI (synthetic fixtures only).

No device image is used here: the FAT inventory test builds a
synthetic eMMC (MBR + FAT16 volume) and the pipeline tests exercise
argument handling / stage resolution / error paths.
"""

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.cli import (  # noqa: E402
    STAGES, _resolve_stages, build_fat_inventory, main)
from wince_analyzer.tests.synth_fat import build_fat_image  # noqa: E402


def _synthetic_emmc() -> str:
    vol = build_fat_image(16, [
        {"path": "HELLO.TXT", "content": b"hello synthetic"},
        {"path": "SUB\\INNER.BIN", "content": b"\x00\x01\x02\x03"},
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


class TestStageResolution(unittest.TestCase):
    def test_default_is_all_stages_in_order(self):
        self.assertEqual(_resolve_stages(None, None), list(STAGES))

    def test_only_keeps_pipeline_order(self):
        self.assertEqual(_resolve_stages("verify,parse", None),
                         ["parse", "verify"])

    def test_from_resumes(self):
        self.assertEqual(_resolve_stages(None, "generate"),
                         ["generate", "verify"])

    def test_unknown_stage_rejected(self):
        with self.assertRaises(ValueError):
            _resolve_stages("bogus", None)
        with self.assertRaises(ValueError):
            _resolve_stages(None, "bogus")


class TestFatInventoryStage(unittest.TestCase):
    def test_build_fat_inventory(self):
        path = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                result = build_fat_inventory(
                    Path(path), Path(tmp) / "fat-inventory.json")
                self.assertEqual(result["summary"]["files"], 2)
                self.assertEqual(len(result["rows"]), 2)
                self.assertTrue(
                    (Path(tmp) / "fat-inventory.json").exists())
                self.assertTrue(
                    (Path(tmp) / "fat-inventory-summary.json").exists())
                paths = {r["path"] for r in result["rows"]}
                self.assertTrue(any("HELLO" in p for p in paths))
                self.assertTrue(all(r["sha256"] for r in result["rows"]))
        finally:
            Path(path).unlink()


class TestCliMain(unittest.TestCase):
    def test_missing_image_returns_2(self):
        self.assertEqual(
            main(["analyze", "/nonexistent/emmc.img", "--out", "/tmp/x"]),
            2)

    def test_extract_subcommand(self):
        path = _synthetic_emmc()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                rc = main(["extract", path, "--out", tmp])
                self.assertEqual(rc, 0)
                inv = json.loads(
                    (Path(tmp) / "fat-inventory.json").read_text())
                self.assertEqual(len(inv), 2)
        finally:
            Path(path).unlink()

    def test_verify_missing_kit_returns_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = main(["verify", tmp, "--out", tmp])
            self.assertEqual(rc, 1)
            summary = json.loads((Path(tmp) / "verify.json").read_text())
            self.assertEqual(summary["status"], "fail")

    def test_info_on_non_rom_returns_2(self):
        path = _synthetic_emmc()
        try:
            self.assertEqual(main(["info", path]), 2)
        finally:
            Path(path).unlink()


if __name__ == "__main__":
    unittest.main()
