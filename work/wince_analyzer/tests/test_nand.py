"""Tests for the raw-NAND strip-and-sniff work (formats/nand.py).

All fixtures are synthetic: a known clean image (MBR, ECEC or PE
header at the start) wrapped in data pages + spare areas.  No
device data, no test-image values — the geometries are the
tool's own known list, and the clean images are built here.
"""

import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from wince_analyzer.cli import main
from wince_analyzer.formats.detect import detect_input
from wince_analyzer.formats.nand import (
    parse_nand_geometry, probe_nand_geometry, sniff_stripped_geometry,
    strip_nand)


def _wrap_nand(clean: bytes, page: int = 2048, spare: int = 64,
               bad_blocks: frozenset = frozenset(),
               pages_per_block: int = 64) -> bytes:
    """Wrap clean data in NAND pages; spares are 0xFF except that
    the first page of each block in ``bad_blocks`` gets a bad-block
    marker (spare byte 0 = 0x00).  ``clean`` must be a whole number
    of pages."""
    assert len(clean) % page == 0
    out = bytearray()
    for idx in range(len(clean) // page):
        block = idx // pages_per_block
        marker = b"\x00" + b"\xFF" * (spare - 1) \
            if block in bad_blocks and idx % pages_per_block == 0 \
            else b"\xFF" * spare
        out += clean[idx * page:(idx + 1) * page] + marker
    return bytes(out)


def _mbr_clean(size: int = 512 << 10) -> bytes:
    """Clean image: MBR signature at 510, zeros elsewhere."""
    data = bytearray(size)
    data[510:512] = b"\x55\xaa"
    return bytes(data)


def _ecec_clean(size: int = 512 << 10) -> bytes:
    """Clean image: ECEC marker at 0x40 with a plausible pTOC VA."""
    data = bytearray(size)
    data[0x40:0x44] = b"ECEC"
    data[0x44:0x4C] = struct.pack("<II", 0x80001000, 0x1000)
    return bytes(data)


def _pe_clean(size: int = 512 << 10) -> bytes:
    """Clean image: MZ header with a PE signature at e_lfanew."""
    data = bytearray(size)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = struct.pack("<I", 0x80)
    data[0x80:0x84] = b"PE\0\0"
    return bytes(data)


def _write_temp(data: bytes) -> str:
    fd, path = tempfile.mkstemp()
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestParseGeometry(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(parse_nand_geometry("2048+64"), (2048, 64))
        self.assertEqual(parse_nand_geometry(" 512+16 "), (512, 16))

    def test_malformed(self):
        for bad in ("2048", "2048x64", "2048+", "abc+64", ""):
            with self.assertRaises(ValueError, msg=bad):
                parse_nand_geometry(bad)

    def test_unknown_geometry(self):
        with self.assertRaises(ValueError):
            parse_nand_geometry("1024+32")


class TestStripNand(unittest.TestCase):
    def test_roundtrip_mbr(self):
        clean = _mbr_clean()
        path = _write_temp(_wrap_nand(clean))
        try:
            out_path = path + ".stripped"
            report = strip_nand(path, out_path, 2048, 64)
            with open(out_path, "rb") as f:
                self.assertEqual(f.read(), clean)
            self.assertEqual(report["pages_total"], 256)
            self.assertEqual(report["pages_written"], 256)
            self.assertEqual(report["bad_blocks_skipped"], 0)
            self.assertEqual(report["bytes_written"], len(clean))
            self.assertTrue(report["skip_bad_blocks"])
        finally:
            os.unlink(path)
            if os.path.exists(path + ".stripped"):
                os.unlink(path + ".stripped")

    def test_bad_block_skipped(self):
        clean = _mbr_clean()
        path = _write_temp(_wrap_nand(clean, bad_blocks={1}))
        try:
            out_path = path + ".stripped"
            report = strip_nand(path, out_path, 2048, 64)
            with open(out_path, "rb") as f:
                stripped = f.read()
            # Block 1 (pages 64..127) is gone; the rest shifts up.
            self.assertEqual(stripped, clean[:64 * 2048]
                             + clean[128 * 2048:])
            self.assertEqual(report["bad_blocks_skipped"], 1)
            self.assertEqual(report["pages_written"], 256 - 64)
        finally:
            os.unlink(path)
            if os.path.exists(path + ".stripped"):
                os.unlink(path + ".stripped")

    def test_keep_bad_blocks(self):
        clean = _mbr_clean()
        path = _write_temp(_wrap_nand(clean, bad_blocks={1}))
        try:
            out_path = path + ".stripped"
            report = strip_nand(path, out_path, 2048, 64,
                                skip_bad_blocks=False)
            with open(out_path, "rb") as f:
                self.assertEqual(f.read(), clean)
            self.assertEqual(report["bad_blocks_skipped"], 0)
            self.assertFalse(report["skip_bad_blocks"])
        finally:
            os.unlink(path)
            if os.path.exists(path + ".stripped"):
                os.unlink(path + ".stripped")

    def test_explicit_pages_per_block(self):
        # A geometry whose block layout differs from the default:
        # 32 pages per block here, block 2 bad.
        clean = _mbr_clean()
        path = _write_temp(_wrap_nand(clean, bad_blocks={2},
                                      pages_per_block=32))
        try:
            out_path = path + ".stripped"
            report = strip_nand(path, out_path, 2048, 64,
                                pages_per_block=32)
            self.assertEqual(report["bad_blocks_skipped"], 1)
            with open(out_path, "rb") as f:
                stripped = f.read()
            self.assertEqual(stripped, clean[:64 * 2048]
                             + clean[96 * 2048:])
        finally:
            os.unlink(path)
            if os.path.exists(path + ".stripped"):
                os.unlink(path + ".stripped")

    def test_trailing_partial_page(self):
        clean = _mbr_clean()
        dump = _wrap_nand(clean) + b"\xAB" * 100  # cut mid-page
        path = _write_temp(dump)
        try:
            out_path = path + ".stripped"
            report = strip_nand(path, out_path, 2048, 64)
            self.assertTrue(report["trailing_partial_page"])
            with open(out_path, "rb") as f:
                stripped = f.read()
            self.assertEqual(stripped, clean + b"\xAB" * 100)
            self.assertEqual(report["bytes_written"],
                             len(clean) + 100)
        finally:
            os.unlink(path)
            if os.path.exists(path + ".stripped"):
                os.unlink(path + ".stripped")

    def test_too_small_raises(self):
        path = _write_temp(b"\x00" * 100)
        try:
            with self.assertRaises(ValueError):
                strip_nand(path, path + ".stripped", 2048, 64)
        finally:
            os.unlink(path)

    def test_wrong_geometry_strips_garbage(self):
        # Stripping with the wrong page size does not reproduce
        # the clean image — the guardrail the probe exists for.
        clean = _mbr_clean()
        path = _write_temp(_wrap_nand(clean))
        try:
            out_path = path + ".stripped"
            strip_nand(path, out_path, 512, 16)
            with open(out_path, "rb") as f:
                self.assertNotEqual(f.read(), clean)
        finally:
            os.unlink(path)
            if os.path.exists(path + ".stripped"):
                os.unlink(path + ".stripped")


class TestSniffStripped(unittest.TestCase):
    def test_mbr_sniff_finds_only_true_geometry(self):
        # 512 KiB clean: the dump divides by 512+16, 2048+64 and
        # 4096+128 alike — the sniff must pick out 2048+64.
        path = _write_temp(_wrap_nand(_mbr_clean()))
        try:
            results = sniff_stripped_geometry(path)
            by_geo = {r["geometry"]: r["hits"] for r in results}
            self.assertEqual(set(by_geo), {"512+16", "2048+64",
                                           "4096+128"})
            self.assertEqual(by_geo["2048+64"], ["mbr-signature"])
            self.assertEqual(by_geo["512+16"], [])
            self.assertEqual(by_geo["4096+128"], [])
        finally:
            os.unlink(path)

    def test_ecec_sniff(self):
        path = _write_temp(_wrap_nand(_ecec_clean()))
        try:
            results = sniff_stripped_geometry(path)
            by_geo = {r["geometry"]: r["hits"] for r in results}
            self.assertEqual(by_geo["2048+64"], ["ecec-marker"])
        finally:
            os.unlink(path)

    def test_pe_sniff(self):
        path = _write_temp(_wrap_nand(_pe_clean()))
        try:
            results = sniff_stripped_geometry(path)
            by_geo = {r["geometry"]: r["hits"] for r in results}
            self.assertEqual(by_geo["2048+64"], ["pe-mz"])
        finally:
            os.unlink(path)

    def test_no_hit_on_noise(self):
        # Random-ish data with 0xFF spares: divides, looks like
        # flash, but strips to nothing recognisable.
        import random
        rnd = random.Random(7)
        clean = bytes(rnd.randrange(256) for _ in range(512 << 10))
        path = _write_temp(_wrap_nand(clean))
        try:
            results = sniff_stripped_geometry(path)
            self.assertTrue(all(r["hits"] == [] for r in results))
        finally:
            os.unlink(path)

    def test_probe_carries_sniff(self):
        path = _write_temp(_wrap_nand(_mbr_clean()))
        try:
            probe = probe_nand_geometry(path)
            self.assertEqual(probe["verdict"], "consistent-with")
            winners = [s for s in probe["strip_sniff"] if s["hits"]]
            self.assertEqual(len(winners), 1)
            self.assertEqual(winners[0]["geometry"], "2048+64")
            self.assertEqual(winners[0]["hits"], ["mbr-signature"])
        finally:
            os.unlink(path)

    def test_detect_quotes_sniff_winner(self):
        # Block 0 is bad, so the raw head carries no MBR signature
        # (detection steps 1-4 do not fire) while the stripped
        # prefix starts at block 1, where the MBR sits at stripped
        # offset 510.  A dump whose logical image starts at dump
        # offset 0 with an MBR/ECEC at the very start is still
        # classified by the earlier MBR/flat-XIP steps before the
        # NAND probe runs — a known detection-order limitation,
        # recorded in the round-8 multiformat report.
        clean = bytearray(512 << 10)
        clean[64 * 2048 + 510:64 * 2048 + 512] = b"\x55\xaa"
        path = _write_temp(_wrap_nand(bytes(clean), bad_blocks={0}))
        try:
            det = detect_input(path)
            self.assertEqual(det["kind"], "nand-probable")
            self.assertTrue(any("strip-and-sniff" in e
                                and "2048+64" in e
                                for e in det["evidence"]),
                            det["evidence"])
        finally:
            os.unlink(path)


class TestStripNandCli(unittest.TestCase):
    def test_cli_strip(self):
        clean = _mbr_clean()
        path = _write_temp(_wrap_nand(clean))
        out_path = path + ".stripped"
        try:
            code, out, err = _run_cli(["strip-nand", path, "--out",
                                       out_path, "--nand-geometry",
                                       "2048+64"])
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["geometry"], "2048+64")
            self.assertEqual(report["pages_written"], 256)
            with open(out_path, "rb") as f:
                self.assertEqual(f.read(), clean)
        finally:
            os.unlink(path)
            if os.path.exists(out_path):
                os.unlink(out_path)

    def test_cli_bad_geometry(self):
        path = _write_temp(_wrap_nand(_mbr_clean()))
        try:
            code, out, err = _run_cli(["strip-nand", path, "--out",
                                       path + ".stripped",
                                       "--nand-geometry", "1024+32"])
            self.assertEqual(code, 2)
            self.assertIn("strip-nand", err)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
