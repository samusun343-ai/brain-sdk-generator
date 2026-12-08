"""Tests for the round-7 degraded-coverage mode.

All fixtures are SYNTHETIC: the hand-built minimal XIP ROM from
``test_b000ff`` (one module ``nk.exe`` + one ROM file), hand-built
MBRs, a fake NAND dump (zero pages + all-0xFF spares), and fixed
byte patterns.  Nothing comes from any device image, and no real
device data appears in any fixture.

What is pinned here:

* content detection (``formats/detect.py``) classifies B000FF,
  flat XIP, IMGFS (MSFLSH50 and/or MBR type 0x25), MBR-without-OS
  and raw-NAND-probable inputs by magic bytes, never by extension;
* the IMGFS and NAND modules report honestly what they cannot do
  (walker verified on synthetic fixtures only, XPH/LZX data not
  decoded, no parsing from a probe alone);
* a WM6-style image (MBR table up front, XIP partition after it)
  parses its XIP part from the nonzero file offset;
* the extract and coverage stages degrade instead of failing on a
  recognised non-MBR input — and keep failing on an unrecognised
  one (a 512-zero-byte file must still be an error);
* every partial output labels itself (``coverage_mode:
  "partial"`` + ``not_examined``) in parse.json, extract.json,
  coverage.json, the kit manifest and COVERAGE.txt;
* the full ``analyze`` pipeline runs end to end on B000FF, flat
  XIP and IMGFS inputs.
"""

import io
import json
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.cli import main  # noqa: E402
from wince_analyzer.extract.coverage import (  # noqa: E402
    build_exhaustive_inventory, scan_fat_pes, scan_imgfs,
    search_diag_nk)
from wince_analyzer.formats.detect import (  # noqa: E402
    DEGRADED_KINDS, detect_input, imgfs_detected)
from wince_analyzer.formats.fat import FatError  # noqa: E402
from wince_analyzer.formats.imgfs import (  # noqa: E402
    IMGFS_COMPRESSION_XPH, IMGFS_PARTITION_TYPE, MSFLSH50_MAGIC,
    imgfs_partition_present, imgfs_status, is_imgfs)
from wince_analyzer.formats.nand import probe_nand_geometry  # noqa: E402
from wince_analyzer.formats.romimage import parse_emmc  # noqa: E402
from wince_analyzer.tests.test_b000ff import (  # noqa: E402
    LOAD_BASE, build_synth_rom, wrap_b000ff)
from wince_analyzer.tests.test_imgfs import (  # noqa: E402
    ImgfsBuilder, _msflsh50_sector)


def _write_temp(data: bytes, suffix: str = ".bin") -> str:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    f.write(data)
    f.close()
    return f.name


def _build_mbr(partitions) -> bytes:
    """512-byte MBR; ``partitions`` is [(index, type, lba, sectors)]."""
    mbr = bytearray(512)
    for index, ptype, lba, sectors in partitions:
        e = 0x1BE + index * 16
        mbr[e + 4] = ptype
        struct.pack_into("<II", mbr, e + 8, lba, sectors)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def _build_imgfs_mbr_image() -> bytes:
    """WM6-style synthetic: MBR (XIP 0x23 + IMGFS 0x25) + the XIP
    ROM at file offset 512 + zero padding for the IMGFS partition.

    Mirrors the layout the round-5 study records for a WM6 .nb0
    (MBR-style table with types 0x20/0x23/0x25); the XIP bytes are
    the synthetic ROM, the IMGFS bytes are zeros (never read — the
    tool has no IMGFS walker).
    """
    rom = build_synth_rom()
    mbr = _build_mbr([(0, 0x23, 1, 64), (1, 0x25, 65, 64)])
    return mbr + rom + b"\x00" * (64 * 512)


def _build_imgfs_region(compression=0x00525058):
    """Synthetic IMGFS region: 2 files + 1 module (XPR default)."""
    b = ImgfsBuilder(compression=compression)
    b.add_file("readme.txt", b"hello imgfs world", compress=False)
    b.add_file("notes.hv", b"\x00" * 100, compress=False)
    b.add_module("test.dll", b"MZ fake pe header" * 100,
                 [(".text", b"\x90" * 2000, True),
                  (".data", b"\x00" * 64, False)])
    return b.bytes()


def _build_imgfs_mbr_image_with_region():
    """WM6-style synthetic: MBR (XIP 0x23 + IMGFS 0x25) with a
    REAL synthetic IMGFS region in the 0x25 partition (unlike
    _build_imgfs_mbr_image, whose IMGFS partition is zeros)."""
    rom = build_synth_rom()
    region = _build_imgfs_region()
    assert len(region) <= 64 * 512, len(region)
    mbr = _build_mbr([(0, 0x23, 1, 64), (1, 0x25, 65, 64)])
    img = mbr + rom
    img += b"\x00" * (65 * 512 - len(img))
    img += region
    img += b"\x00" * (65 * 512 + 64 * 512 - len(img))
    return bytes(img)


def _build_fake_nand(pages: int = 64, page: int = 2048, spare: int = 64,
                     data_byte: int = 0x00) -> bytes:
    """Fake raw NAND dump: data pages + all-0xFF spares (erased)."""
    return b"".join(bytes([data_byte]) * page + b"\xFF" * spare
                    for _ in range(pages))


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestImgfsDetect(unittest.TestCase):
    def test_msflsh50_at_0x200(self):
        head = bytearray(0x300)
        head[0x200:0x208] = MSFLSH50_MAGIC
        self.assertTrue(is_imgfs(bytes(head)))

    def test_msflsh50_elsewhere_is_not_imgfs(self):
        head = bytearray(0x300)
        head[0x100:0x108] = MSFLSH50_MAGIC
        self.assertFalse(is_imgfs(bytes(head)))

    def test_short_data_is_not_imgfs(self):
        self.assertFalse(is_imgfs(b"MSFLSH50"))
        self.assertFalse(is_imgfs(b""))

    def test_partition_type_0x25(self):
        class FakePart:
            def __init__(self, t):
                self.type = t
        self.assertTrue(imgfs_partition_present(
            [FakePart(0x0B), FakePart(IMGFS_PARTITION_TYPE)]))
        self.assertFalse(imgfs_partition_present(
            [FakePart(0x0B), FakePart(0x10)]))

    def test_imgfs_status_is_partial_with_reasons(self):
        # Round 8: the walker + XPR decoder exist, so the status is
        # "partial", not "unsupported" — with the limits stated.
        status = imgfs_status()
        self.assertEqual(status["status"], "partial")
        self.assertTrue(any("walker" in s for s in status["implemented"]))
        self.assertTrue(any("XPR" in s for s in status["implemented"]))
        self.assertTrue(any("synthetic fixtures" in s
                            for s in status["limitations"]))
        self.assertTrue(any("XPH" in s for s in status["limitations"]))
        self.assertTrue(status["what_would_be_needed"])
        self.assertIn("imgfs registry hives (files are listed; .hv "
                      "parsing is a separate step)",
                      status["not_examined"])


class TestScanImgfs(unittest.TestCase):
    """Round 9: scan_imgfs wires the IMGFS walker into coverage.

    All fixtures synthetic (ImgfsBuilder regions, hand-built MBRs).
    """

    def test_mbr_partition_region_lists_files(self):
        path = _write_temp(_build_imgfs_mbr_image_with_region(),
                           suffix=".nb0")
        try:
            rec = scan_imgfs(path)
        finally:
            Path(path).unlink()
        self.assertEqual(rec["status"], "partial")
        self.assertEqual(rec["coverage_mode"], "partial")
        self.assertEqual(rec["located_by"], "mbr-partition-0x25")
        self.assertEqual(rec["region_offset"], 65 * 512)
        self.assertEqual(rec["region_size"], 64 * 512)
        self.assertFalse(rec["region_truncated"])
        self.assertEqual(rec["file_count"], 3)
        self.assertEqual(rec["module_count"], 1)
        self.assertEqual([f["name"] for f in rec["files"]],
                         ["readme.txt", "notes.hv", "test.dll"])
        by_name = {f["name"]: f for f in rec["files"]}
        self.assertTrue(by_name["test.dll"]["is_module"])
        self.assertEqual(
            [s["name"] for s in by_name["test.dll"]["sections"]],
            [".text", ".data"])
        self.assertTrue(all(f["data_available"]
                            for f in rec["files"]))
        self.assertEqual(rec["files_with_unavailable_data"], [])
        self.assertGreater(rec["data_bytes_available"], 0)
        self.assertEqual(rec["data_bytes_unavailable"], 0)
        cats = [n["category"] for n in rec["not_examined"]]
        self.assertIn("imgfs-registry", cats)
        self.assertIn("imgfs-modules", cats)
        self.assertIn("imgfs-verification", cats)
        self.assertNotIn("imgfs-data", cats)
        self.assertNotIn("imgfs-region", cats)

    def test_flat_image_found_by_uuid_scan(self):
        region = _build_imgfs_region()
        img = b"\x00" * 0x1000 + region + b"\x00" * 0x1000
        path = _write_temp(img, suffix=".nb0")
        try:
            rec = scan_imgfs(path)
        finally:
            Path(path).unlink()
        self.assertEqual(rec["status"], "partial")
        self.assertEqual(rec["located_by"], "uuid-scan-first-64MiB")
        self.assertEqual(rec["region_offset"], 0x1000)
        self.assertEqual(rec["file_count"], 3)
        self.assertIsNone(rec.get("msflsh50"))

    def test_msflsh50_sector_parsed(self):
        region = _build_imgfs_region()
        img = bytearray(b"\x00" * 0x1000 + region)
        img[0x200:0x200 + 512] = _msflsh50_sector()
        path = _write_temp(bytes(img), suffix=".nb0")
        try:
            rec = scan_imgfs(path)
        finally:
            Path(path).unlink()
        self.assertEqual(rec["status"], "partial")
        self.assertEqual([e["name"] for e in rec["msflsh50"]["extra"]],
                         ["LOGO", "MODEM"])
        self.assertIsNone(rec["msflsh50_error"])

    def test_xph_files_listed_data_unavailable(self):
        b = ImgfsBuilder(compression=IMGFS_COMPRESSION_XPH)
        b.add_file("comp.bin", b"A" * 5000, compress=True)
        path = _write_temp(b.bytes(), suffix=".nb0")
        try:
            rec = scan_imgfs(path)
        finally:
            Path(path).unlink()
        self.assertEqual(rec["status"], "partial")
        self.assertEqual(rec["file_count"], 1)
        self.assertFalse(rec["files"][0]["data_available"])
        self.assertEqual(rec["files_with_unavailable_data"],
                         ["comp.bin"])
        self.assertGreater(rec["data_bytes_unavailable"], 0)
        cats = [n["category"] for n in rec["not_examined"]]
        self.assertIn("imgfs-data", cats)
        self.assertIn("XPH", rec["files"][0]["data_unavailable_reason"])

    def test_truncated_region_is_labelled(self):
        # Cap inside the directory block's index area: the walk
        # still reports partial, and the cap is recorded.
        path = _write_temp(_build_imgfs_mbr_image_with_region(),
                           suffix=".nb0")
        try:
            rec = scan_imgfs(path, region_cap_bytes=0x900)
        finally:
            Path(path).unlink()
        self.assertEqual(rec["status"], "partial")
        self.assertTrue(rec["region_truncated"])
        self.assertEqual(rec["region_bytes_read"], 0x900)
        cats = [n["category"] for n in rec["not_examined"]]
        self.assertIn("imgfs-region", cats)

    def test_zero_region_is_error_not_exception(self):
        path = _write_temp(_build_imgfs_mbr_image(), suffix=".nb0")
        try:
            rec = scan_imgfs(path)
        finally:
            Path(path).unlink()
        self.assertEqual(rec["status"], "error")
        self.assertEqual(rec["coverage_mode"], "partial")
        self.assertEqual(rec["files"], [])
        self.assertIn("UUID", rec["error"])

    def test_no_region_is_not_found(self):
        # MSFLSH50 marker but no 0x25 partition and no UUID: the
        # scan says so instead of raising.
        data = bytearray(0x10000)
        data[0x200:0x208] = MSFLSH50_MAGIC
        path = _write_temp(bytes(data), suffix=".nb0")
        try:
            rec = scan_imgfs(path)
        finally:
            Path(path).unlink()
        self.assertEqual(rec["status"], "not-found")
        self.assertEqual(rec["region_offset"], None)
        self.assertEqual(
            [n["category"] for n in rec["not_examined"]], ["imgfs"])


class TestNandProbe(unittest.TestCase):
    def test_fake_dump_is_consistent_with_2048_64(self):
        path = _write_temp(_build_fake_nand())
        try:
            probe = probe_nand_geometry(path)
        finally:
            Path(path).unlink()
        self.assertEqual(probe["verdict"], "consistent-with")
        cand = next(c for c in probe["candidates"]
                    if c["geometry"] == "2048+64")
        self.assertTrue(cand["size_divides"])
        self.assertEqual(cand["pages"], 64)
        self.assertEqual(cand["sampled_spares"], 32)
        self.assertEqual(cand["spare_all_ff"], 32)
        self.assertTrue(cand["consistent_with_nand"])
        self.assertIn("not an identification", probe["warning"])

    def test_random_size_matches_no_geometry(self):
        # 10240 bytes divides by no known page+spare unit.
        path = _write_temp(bytes(range(256)) * 40)
        try:
            probe = probe_nand_geometry(path)
        finally:
            Path(path).unlink()
        self.assertEqual(probe["verdict"], "no-geometry-matches")
        self.assertEqual(probe["candidates"], [])

    def test_size_divides_but_spares_are_not_flash(self):
        # 8 pages of 2048+64 with 0x5A spares: the size divides, but
        # the spares look nothing like erased flash — inconclusive,
        # never a positive identification.  (16896 bytes also divides
        # by 512+16 and 4096+128, which is exactly why a probe alone
        # cannot choose a geometry: three candidates, none
        # consistent.)
        data = b"".join(b"\x00" * 2048 + b"\x5A" * 64
                        for _ in range(8))
        path = _write_temp(data)
        try:
            probe = probe_nand_geometry(path)
        finally:
            Path(path).unlink()
        self.assertEqual(probe["verdict"], "inconclusive")
        self.assertEqual(
            {c["geometry"] for c in probe["candidates"]},
            {"512+16", "2048+64", "4096+128"})
        self.assertFalse(any(c["consistent_with_nand"]
                             for c in probe["candidates"]))


class TestDetectInput(unittest.TestCase):
    def test_b000ff(self):
        rom = build_synth_rom()
        path = _write_temp(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000))
        try:
            det = detect_input(path)
        finally:
            Path(path).unlink()
        self.assertEqual(det["kind"], "b000ff")
        self.assertTrue(det["degraded"])
        self.assertEqual([n["category"] for n in det["not_examined"]],
                         ["fat-partitions", "boot-blob"])
        self.assertIn("B000FF magic", det["evidence"][0])

    def test_flat_xip(self):
        path = _write_temp(build_synth_rom(), suffix=".nb0")
        try:
            det = detect_input(path)
        finally:
            Path(path).unlink()
        self.assertEqual(det["kind"], "flat-xip")
        self.assertTrue(det["degraded"])
        self.assertEqual([n["category"] for n in det["not_examined"]],
                         ["fat-partitions", "boot-blob"])

    def test_imgfs_by_msflsh50_no_mbr(self):
        data = bytearray(build_synth_rom())
        data[0x200:0x208] = MSFLSH50_MAGIC
        path = _write_temp(bytes(data), suffix=".nb0")
        try:
            det = detect_input(path)
        finally:
            Path(path).unlink()
        self.assertEqual(det["kind"], "imgfs")
        self.assertTrue(det["degraded"])
        self.assertEqual(det["imgfs"]["status"], "partial")
        self.assertEqual([n["category"] for n in det["not_examined"]],
                         ["imgfs", "fat-partitions", "boot-blob"])

    def test_imgfs_by_mbr_partition(self):
        path = _write_temp(_build_imgfs_mbr_image(), suffix=".nb0")
        try:
            det = detect_input(path)
            detected = imgfs_detected(path)
        finally:
            Path(path).unlink()
        self.assertEqual(det["kind"], "imgfs")
        self.assertTrue(det["degraded"])
        # The MBR is there, so FAT/boot-blob examination is possible
        # in principle (there just are no FAT/0x53 partitions); only
        # the IMGFS filesystem itself is unexaminable.
        self.assertEqual([n["category"] for n in det["not_examined"]],
                         ["imgfs"])
        self.assertEqual(len(det["mbr_partitions"]), 2)
        self.assertEqual(det["mbr_partitions"][1]["type"], "0x25")
        self.assertTrue(detected)

    def test_emmc_mbr_is_not_degraded(self):
        mbr = _build_mbr([(0, 0x10, 1, 64)])
        path = _write_temp(mbr + b"\x00" * (64 * 512), suffix=".img")
        try:
            det = detect_input(path)
        finally:
            Path(path).unlink()
        self.assertEqual(det["kind"], "emmc-mbr")
        self.assertFalse(det["degraded"])
        self.assertEqual(det["not_examined"], [])

    def test_mbr_without_os_partition_is_full_coverage(self):
        # MBR present, no 0x10: the OS comes from the flat fallback
        # but every evidence category is still examinable.
        mbr = _build_mbr([(0, 0x0E, 1, 64)])
        path = _write_temp(mbr + b"\x00" * (64 * 512), suffix=".img")
        try:
            det = detect_input(path)
        finally:
            Path(path).unlink()
        self.assertEqual(det["kind"], "mbr-no-os")
        self.assertFalse(det["degraded"])
        self.assertIn("flat fallback", det["note"])

    def test_fake_nand_is_nand_probable(self):
        path = _write_temp(_build_fake_nand())
        try:
            det = detect_input(path)
        finally:
            Path(path).unlink()
        self.assertEqual(det["kind"], "nand-probable")
        self.assertEqual(det["nand_probe"]["verdict"], "consistent-with")
        self.assertEqual(det["not_examined"][0]["category"], "everything")

    def test_unknown_file_lists_what_was_tried(self):
        path = _write_temp(bytes(range(256)) * 40)
        try:
            det = detect_input(path)
        finally:
            Path(path).unlink()
        self.assertEqual(det["kind"], "unknown")
        self.assertEqual(det["nand_probe"]["verdict"],
                         "no-geometry-matches")
        tried = " ".join(det["tried"])
        for needle in ("B000FF", "MBR", "MSFLSH50", "ECEC", "NAND"):
            self.assertIn(needle, tried)

    def test_degraded_kinds_cover_the_degradable_inputs(self):
        self.assertIn("b000ff", DEGRADED_KINDS)
        self.assertIn("flat-xip", DEGRADED_KINDS)
        self.assertIn("imgfs", DEGRADED_KINDS)
        self.assertNotIn("unknown", DEGRADED_KINDS)
        self.assertNotIn("nand-probable", DEGRADED_KINDS)


class TestOffsetXip(unittest.TestCase):
    def test_mbr_imgfs_image_parses_xip_at_offset_512(self):
        # The pre-existing parser assumed the XIP region starts at
        # file offset 0; a WM6-style image must parse its XIP part
        # from the partition offset instead.
        path = _write_temp(_build_imgfs_mbr_image(), suffix=".nb0")
        try:
            rom = parse_emmc(path)
        finally:
            Path(path).unlink()
        self.assertEqual([m.name for m in rom.modules], ["nk.exe"])
        self.assertEqual([f.name for f in rom.files], ["readme.txt"])
        self.assertEqual(rom.model, "ACME ZX-99 V010 ZX-PLAT")
        self.assertEqual(rom.xip_file_offset, 0x200)

    def test_flat_file_with_leading_padding_parses(self):
        data = b"\x00" * 512 + build_synth_rom()
        path = _write_temp(data, suffix=".nb0")
        try:
            rom = parse_emmc(path)
        finally:
            Path(path).unlink()
        self.assertEqual([m.name for m in rom.modules], ["nk.exe"])
        self.assertEqual(rom.xip_file_offset, 0x200)

    def test_region_at_offset_0_is_unchanged(self):
        path = _write_temp(build_synth_rom(), suffix=".nb0")
        try:
            rom = parse_emmc(path)
        finally:
            Path(path).unlink()
        self.assertEqual(rom.xip_file_offset, 0)


class TestDegradedCoverage(unittest.TestCase):
    def _b000ff_path(self):
        rom = build_synth_rom()
        return _write_temp(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000))

    def test_scan_fat_pes_absent_on_b000ff(self):
        path = self._b000ff_path()
        try:
            result = scan_fat_pes(path)
        finally:
            Path(path).unlink()
        self.assertEqual(result["status"], "absent")
        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(result["pe_files"], [])
        self.assertEqual(result["pe_count"], 0)
        self.assertIn("b000ff", result["reason"])

    def test_scan_fat_pes_still_raises_on_unknown(self):
        # An unrecognised input must keep failing, not degrade into
        # a silent empty result.
        path = _write_temp(b"\x00" * 512)
        try:
            with self.assertRaises(FatError):
                scan_fat_pes(path)
        finally:
            Path(path).unlink()

    def test_diag_nk_search_not_examined_without_fat(self):
        result = search_diag_nk("x.img", [], fat_available=False)
        self.assertEqual(result["status"], "not-examined")
        self.assertFalse(result["diagnostic_nk_found"])
        self.assertIn("Cannot be determined", result["conclusion"])
        self.assertIn("ROM modules", result["conclusion"])

    def test_diag_nk_search_unchanged_with_fat(self):
        # Default (fat available): the old conclusion stands.
        result = search_diag_nk("nonexistent.img", [])
        self.assertFalse(result["diagnostic_nk_found"])
        self.assertIn("No separate diagnostic NK", result["conclusion"])
        self.assertNotIn("status", result)

    def test_inventory_partial_on_b000ff(self):
        path = self._b000ff_path()
        try:
            inv = build_exhaustive_inventory(path, None)
        finally:
            Path(path).unlink()
        self.assertEqual(inv["coverage_mode"], "partial")
        self.assertEqual([n["category"] for n in inv["not_examined"]],
                         ["fat-partitions", "boot-blob"])
        self.assertIn("rom-modules", inv["examined"])
        self.assertNotIn("fat-scan", inv["examined"])
        self.assertEqual(inv["counts"]["rom_modules"], 1)
        self.assertEqual(inv["counts"]["rom_files"], 1)
        self.assertEqual(inv["counts"]["nand_pe_files"], 0)
        self.assertEqual(inv["counts"]["total"], 2)
        self.assertEqual(inv["fat_scan"]["status"], "absent")
        self.assertEqual(inv["diag_nk_search"]["status"], "not-examined")
        self.assertIsNone(inv["boot_blob"])
        self.assertIsNotNone(inv["boot_blob_error"])

    def test_inventory_partial_imgfs_only(self):
        path = _write_temp(_build_imgfs_mbr_image(), suffix=".nb0")
        try:
            inv = build_exhaustive_inventory(path, None)
        finally:
            Path(path).unlink()
        self.assertEqual(inv["coverage_mode"], "partial")
        self.assertEqual([n["category"] for n in inv["not_examined"]],
                         ["imgfs"])
        # The MBR was read: the FAT scan ran (0 files) and the boot
        # blob was looked for (absent — recorded, not unexamined).
        self.assertIn("fat-scan", inv["examined"])
        self.assertIn("boot-blob", inv["examined"])
        self.assertEqual(inv["fat_scan"]["files_scanned"], 0)
        self.assertEqual(inv["counts"]["total"], 2)
        # Round 9: the zero IMGFS region is an error record, not a
        # failure of the inventory.
        self.assertEqual(inv["imgfs"]["status"], "error")
        self.assertEqual(inv["imgfs"]["files"], [])

    def test_inventory_wires_imgfs_region(self):
        # Round 9: a WM6-style image with a REAL synthetic IMGFS
        # region lists the region's files in the inventory, while
        # the category stays in not_examined for what the walk
        # could not examine (hives, PE reconstruction, real-image
        # verification).
        path = _write_temp(_build_imgfs_mbr_image_with_region(),
                           suffix=".nb0")
        try:
            inv = build_exhaustive_inventory(path, None)
        finally:
            Path(path).unlink()
        self.assertEqual(inv["coverage_mode"], "partial")
        self.assertEqual([n["category"] for n in inv["not_examined"]],
                         ["imgfs"])
        self.assertEqual(inv["imgfs"]["status"], "partial")
        self.assertEqual(inv["imgfs"]["file_count"], 3)
        self.assertEqual(inv["imgfs"]["module_count"], 1)
        self.assertEqual([f["name"] for f in inv["imgfs"]["files"]],
                         ["readme.txt", "notes.hv", "test.dll"])
        self.assertIn("3 files, 1 modules listed",
                      inv["not_examined"][0]["reason"])
        # The inventory counts still cover only ROM/FAT binaries;
        # the IMGFS files live in their own record, not the counts.
        self.assertEqual(inv["counts"]["total"], 2)

    def test_inventory_partial_imgfs_no_mbr(self):
        data = bytearray(build_synth_rom())
        data[0x200:0x208] = MSFLSH50_MAGIC
        path = _write_temp(bytes(data), suffix=".nb0")
        try:
            inv = build_exhaustive_inventory(path, None)
        finally:
            Path(path).unlink()
        self.assertEqual(inv["coverage_mode"], "partial")
        self.assertEqual([n["category"] for n in inv["not_examined"]],
                         ["imgfs", "fat-partitions", "boot-blob"])


class TestDegradedCli(unittest.TestCase):
    def _analyze(self, path, extra=None):
        tmp = tempfile.TemporaryDirectory()
        argv = ["analyze", path, "--out", tmp.name, "--no-infer"]
        if extra:
            argv += extra
        code, out, err = _run_cli(argv)
        self.addCleanup(tmp.cleanup)
        if code != 0:
            self.fail(f"analyze rc={code} stderr={err!r}")
        manifest = json.loads(
            (Path(tmp.name) / "run-manifest.json").read_text())
        return tmp, manifest

    def test_analyze_b000ff_full_pipeline(self):
        rom = build_synth_rom()
        path = _write_temp(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000))
        try:
            tmp, manifest = self._analyze(path)
            out = Path(tmp.name)
            parse = manifest["stages"]["parse"]
            self.assertEqual(parse["input"]["kind"], "b000ff")
            self.assertEqual(parse["input"]["not_examined"][0]["category"],
                             "fat-partitions")
            self.assertEqual(parse["container"]["kind"], "b000ff")
            self.assertEqual(
                manifest["stages"]["extract"]["coverage_mode"], "partial")
            self.assertEqual(
                manifest["stages"]["coverage"]["coverage_mode"], "partial")
            self.assertEqual(
                manifest["stages"]["generate"]["coverage_mode"], "partial")
            self.assertEqual(manifest["stages"]["verify"]["status"], "pass")
            kit_manifest = json.loads(
                (out / "kit" / "manifest.json").read_text())
            self.assertEqual(kit_manifest["coverage_mode"], "partial")
            self.assertEqual([n["category"]
                              for n in kit_manifest["not_examined"]],
                             ["fat-partitions", "boot-blob"])
            cov_txt = (out / "kit" / "COVERAGE.txt").read_text()
            self.assertIn("coverage: PARTIAL", cov_txt)
            self.assertIn("overall: PASS", cov_txt)
            fat_inv = json.loads(
                (out / "intermediates" / "fat-inventory.json").read_text())
            self.assertEqual(fat_inv, [])
        finally:
            Path(path).unlink()

    def test_analyze_flat_xip(self):
        path = _write_temp(build_synth_rom(), suffix=".nb0")
        try:
            _tmp, manifest = self._analyze(path)
            self.assertEqual(
                manifest["stages"]["parse"]["input"]["kind"], "flat-xip")
            self.assertEqual(
                manifest["stages"]["coverage"]["coverage_mode"], "partial")
        finally:
            Path(path).unlink()

    def test_analyze_imgfs_mbr(self):
        path = _write_temp(_build_imgfs_mbr_image(), suffix=".nb0")
        try:
            tmp, manifest = self._analyze(path)
            out = Path(tmp.name)
            parse = manifest["stages"]["parse"]
            self.assertEqual(parse["input"]["kind"], "imgfs")
            self.assertEqual(parse["xip_file_offset"], "0x200")
            self.assertEqual(parse["input"]["imgfs"]["status"],
                             "partial")
            self.assertEqual(
                [n["category"] for n in
                 manifest["stages"]["coverage"]["not_examined"]],
                ["imgfs"])
            kit_manifest = json.loads(
                (out / "kit" / "manifest.json").read_text())
            self.assertEqual(kit_manifest["coverage_mode"], "partial")
            self.assertEqual([n["category"]
                              for n in kit_manifest["not_examined"]],
                             ["imgfs"])
        finally:
            Path(path).unlink()

    def test_analyze_imgfs_no_mbr(self):
        data = bytearray(build_synth_rom())
        data[0x200:0x208] = MSFLSH50_MAGIC
        path = _write_temp(bytes(data), suffix=".nb0")
        try:
            _tmp, manifest = self._analyze(path)
            self.assertEqual(
                manifest["stages"]["parse"]["input"]["kind"], "imgfs")
            self.assertEqual(
                [n["category"] for n in
                 manifest["stages"]["coverage"]["not_examined"]],
                ["imgfs", "fat-partitions", "boot-blob"])
        finally:
            Path(path).unlink()

    def test_extract_b000ff_returns_empty_degraded_inventory(self):
        rom = build_synth_rom()
        path = _write_temp(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000))
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _so, _se = _run_cli(
                    ["extract", path, "--out", out])
                self.assertEqual(code, 0)
                rows = json.loads(
                    (Path(out) / "fat-inventory.json").read_text())
                self.assertEqual(rows, [])
                summary = json.loads(
                    (Path(out) / "fat-inventory-summary.json").read_text())
                self.assertEqual(summary["coverage_mode"], "partial")
                self.assertEqual(summary["input_kind"], "b000ff")
        finally:
            Path(path).unlink()

    def test_coverage_subcommand_b000ff(self):
        rom = build_synth_rom()
        path = _write_temp(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000))
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _so, _se = _run_cli(
                    ["coverage", path, "--out", out])
                self.assertEqual(code, 0)
                inv = json.loads(
                    (Path(out) / "coverage.json").read_text())
                self.assertEqual(inv["coverage_mode"], "partial")
        finally:
            Path(path).unlink()

    def test_info_unknown_fails_with_detection(self):
        path = _write_temp(bytes(range(256)) * 40)
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _so, se = _run_cli(["info", path, "--out", out])
                self.assertEqual(code, 2)
                self.assertIn("input detection: kind=unknown", se)
                self.assertIn("tried:", se)
                self.assertIn("this tool handles:", se)
                self.assertIn("no XIP region found", se)
        finally:
            Path(path).unlink()

    def test_info_fake_nand_fails_with_probe(self):
        path = _write_temp(_build_fake_nand())
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _so, se = _run_cli(["info", path, "--out", out])
                self.assertEqual(code, 2)
                self.assertIn("input detection: kind=nand-probable", se)
                self.assertIn("nand probe: 2048+64", se)
                self.assertIn("raw NAND dumps are refused", se)
        finally:
            Path(path).unlink()

    def test_info_imgfs_only_fails_with_imgfs_reason(self):
        # MSFLSH50 present but no XIP up front at all: parse fails,
        # and the error names the IMGFS gap instead of only saying
        # "no XIP region found".
        data = bytearray(0x10000)
        data[0x200:0x208] = MSFLSH50_MAGIC
        path = _write_temp(bytes(data), suffix=".nb0")
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _so, se = _run_cli(["info", path, "--out", out])
                self.assertEqual(code, 2)
                self.assertIn("input detection: kind=imgfs", se)
                self.assertIn("imgfs:", se)
                self.assertIn("XPRESS", se)
        finally:
            Path(path).unlink()


if __name__ == "__main__":
    unittest.main()
