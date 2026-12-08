"""Tests for formats/b000ff.py and its wiring into parse_emmc / the CLI.

All fixtures are SYNTHETIC: a hand-built minimal XIP ROM (one module
``nk.exe`` + one ROM file) wrapped in hand-built B000FF record files.
Nothing comes from any device image, and no real device data appears
in any fixture.  The synthetic ROM exercises the real parser end to
end (ECEC -> ROMHDR -> TOC -> e32/o32 -> reconstructed PE), so a
B000FF file that unwraps correctly must yield the same modules as
the flat ROM.
"""

import io
import json
import struct
import sys
import tempfile
import unittest
import zlib
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.cli import main  # noqa: E402
from wince_analyzer.formats.b000ff import (  # noqa: E402
    B000FF_MAGIC, B000FFError, flatten_b000ff, is_b000ff, parse_b000ff)
from wince_analyzer.formats.romimage import (  # noqa: E402
    parse_emmc, parse_rom_image)

LOAD_BASE = 0x80200000
ROMHDR_OFF = 0x1000
ROM_SIZE = 0x8000


def build_synth_rom() -> bytes:
    """Minimal valid XIP ROM: ECEC + ROMHDR + 1 module + 1 file.

    Layout (file offsets): ECEC at 0x40, a model record at 0x800,
    ROMHDR at 0x1000, TOC at 0x1054, file table at 0x1074, names at
    0x1100/0x1110, e32_rom at 0x1200, o32_rom at 0x1300, one .text
    section's bytes at 0x1400, one ROM file's bytes at 0x1600.
    """
    buf = bytearray(ROM_SIZE)
    struct.pack_into("<4sII", buf, 0x40, b"ECEC",
                     LOAD_BASE + ROMHDR_OFF, ROMHDR_OFF)
    record = b"ACME    ZX-99  V010            ZX-PLAT         "
    buf[0x800:0x800 + len(record)] = record
    struct.pack_into(
        "<17I2HI2I", buf, ROMHDR_OFF,
        LOAD_BASE + 0x1000, LOAD_BASE + 0x2000,   # dllfirst, dlllast
        LOAD_BASE, LOAD_BASE + ROM_SIZE,          # physfirst, physlast
        1,                                        # nummods
        0x80000000, 0x80100000, 0x80200000,       # RAM start/free/end
        0, 0,                                     # copy entries/offset
        0, 0,                                     # profile len/offset
        1,                                        # numfiles
        0, 0, 0, 0,                               # flags, fs%, drivglob
        0x01C2, 0,                                # cpu ARM, misc
        0,                                        # extensions
        0, 0)                                     # tracking start/len
    toc = ROMHDR_OFF + 84
    struct.pack_into("<8I", buf, toc, 0, 0, 0, 0x400,
                     LOAD_BASE + 0x1100, LOAD_BASE + 0x1200,
                     LOAD_BASE + 0x1300, 0x80210000)
    file_data = b"SYNTHETIC-ROM-FILE"
    struct.pack_into("<7I", buf, toc + 32, 0, 0, 0,
                     len(file_data), len(file_data),
                     LOAD_BASE + 0x1110, LOAD_BASE + 0x1600)
    buf[0x1600:0x1600 + len(file_data)] = file_data
    buf[0x1100:0x1100 + 7] = b"nk.exe\x00"
    buf[0x1110:0x1110 + 11] = b"readme.txt\x00"
    # e32_rom, legacy layout (data directories at +0x20).
    struct.pack_into("<HHIIHHI", buf, 0x1200, 1, 0, 0x1000, 0x80210000,
                     5, 2, 0x10000)
    struct.pack_into("<I", buf, 0x1200 + 0x14, 0x2000)   # vsize
    struct.pack_into("<H", buf, 0x1200 + 0x68, 9)        # subsystem (CE GUI)
    # o32_rom: one .text section, 0x200 bytes at 0x1400.
    struct.pack_into("<6I", buf, 0x1300, 0x1000, 0x1000, 0x200,
                     LOAD_BASE + 0x1400, 0x80211000, 0x60000020)
    buf[0x1400:0x1600] = b"\x00\x00\xa0\xe1" * 128  # ARM mov r0, r0
    return bytes(buf)


def _checksum(payload: bytes, scheme: str) -> int:
    if scheme == "crc32":
        return zlib.crc32(payload) & 0xFFFFFFFF
    if scheme == "bad":
        return 0xDEADBEEF
    return sum(payload) & 0xFFFFFFFF  # "bytesum" (srec manpage rule)


def wrap_b000ff(rom: bytes, base: int, blocks, entry: int,
                checksum: str = "bytesum") -> bytes:
    """Wrap ``rom`` in a B000FF container.

    ``blocks`` is a list of (rom_offset, payload) pairs; the header's
    ImageStart/ImageLength are derived from the block span, and the
    terminator carries ``entry``.  Blocks are written in the order
    given (callers may pass them out of address order).
    """
    image_start = base + min(off for off, _ in blocks)
    image_end = base + max(off + len(p) for off, p in blocks)
    out = bytearray()
    out += B000FF_MAGIC
    out += struct.pack("<II", image_start, image_end - image_start)
    for off, payload in blocks:
        out += struct.pack("<III", base + off, len(payload),
                           _checksum(payload, checksum))
        out += payload
    out += struct.pack("<III", 0, entry, 0)
    return bytes(out)


def _write_temp(data: bytes, suffix: str = ".bin") -> str:
    f = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    f.write(data)
    f.close()
    return f.name


class TestB000FFDetect(unittest.TestCase):
    def test_magic_detected(self):
        rom = build_synth_rom()
        self.assertTrue(is_b000ff(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000)))

    def test_flat_rom_not_b000ff(self):
        self.assertFalse(is_b000ff(build_synth_rom()))

    def test_empty_and_short_not_b000ff(self):
        self.assertFalse(is_b000ff(b""))
        self.assertFalse(is_b000ff(b"B000FF"))

    def test_parse_rejects_non_b000ff(self):
        with self.assertRaises(B000FFError):
            parse_b000ff(build_synth_rom())
        with self.assertRaises(B000FFError):
            parse_b000ff(b"")


class TestB000FFFlatten(unittest.TestCase):
    def test_single_block_roundtrip(self):
        rom = build_synth_rom()
        data = wrap_b000ff(rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000)
        flat, container = flatten_b000ff(data)
        self.assertEqual(flat, rom)
        self.assertEqual(container.gaps, [])
        self.assertEqual(container.image_start, LOAD_BASE)
        self.assertEqual(container.image_length, len(rom))
        self.assertEqual(container.entry_point, LOAD_BASE + 0x1000)
        self.assertEqual(container.checksum_scheme, "bytesum")
        self.assertEqual(container.checksum_warnings, [])

    def test_split_blocks_with_gap(self):
        rom = build_synth_rom()
        # Gap 0x1700..0x2000 covers only unused trailing bytes of the
        # synthetic ROM (nothing references that range).
        blocks = [(0, rom[:0x1700]), (0x2000, rom[0x2000:])]
        flat, container = flatten_b000ff(
            wrap_b000ff(rom, LOAD_BASE, blocks, LOAD_BASE + 0x1000))
        self.assertEqual(flat[:0x1700], rom[:0x1700])
        self.assertEqual(flat[0x2000:], rom[0x2000:])
        self.assertEqual(flat[0x1700:0x2000], b"\xFF" * 0x900)
        self.assertEqual(container.gaps,
                         [(LOAD_BASE + 0x1700, LOAD_BASE + 0x2000)])
        summary = container.summary()
        self.assertEqual(summary["gap_fill"], "0xff")
        self.assertEqual(summary["gaps"],
                         [{"start": hex(LOAD_BASE + 0x1700),
                           "end": hex(LOAD_BASE + 0x2000),
                           "size": 0x900}])

    def test_blocks_out_of_address_order(self):
        rom = build_synth_rom()
        blocks = [(0x2000, rom[0x2000:]), (0, rom[:0x2000])]
        flat, _ = flatten_b000ff(
            wrap_b000ff(rom, LOAD_BASE, blocks, LOAD_BASE + 0x1000))
        self.assertEqual(flat, rom)

    def test_leading_gap_is_recorded_not_fatal(self):
        rom = build_synth_rom()
        # The header declares the full span starting at LOAD_BASE but
        # the first block starts 0x100 bytes in: the head is a gap.
        # (The wrap_b000ff helper derives ImageStart from the blocks,
        # so this file is assembled by hand.)
        out = bytearray(b"B000FF\n")
        out += struct.pack("<II", LOAD_BASE, len(rom))
        payload = rom[0x100:]
        out += struct.pack("<III", LOAD_BASE + 0x100, len(payload),
                           _checksum(payload, "bytesum"))
        out += payload
        out += struct.pack("<III", 0, LOAD_BASE + 0x1000, 0)
        flat, container = flatten_b000ff(bytes(out))
        self.assertEqual(flat[:0x100], b"\xFF" * 0x100)
        self.assertEqual(flat[0x100:], rom[0x100:])
        self.assertIn((LOAD_BASE, LOAD_BASE + 0x100), container.gaps)
        self.assertTrue(any("first block" in w
                            for w in container.checksum_warnings))

    def test_crc32_scheme_recognised(self):
        rom = build_synth_rom()
        _, container = flatten_b000ff(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000,
            checksum="crc32"))
        self.assertEqual(container.checksum_scheme, "crc32")
        self.assertEqual(container.checksum_warnings, [])

    def test_bad_checksum_warns_but_still_flattens(self):
        # Checksum semantics are disputed (byte-sum vs CRC32), so a
        # mismatch must never refuse an otherwise well-formed file.
        rom = build_synth_rom()
        flat, container = flatten_b000ff(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000,
            checksum="bad"))
        self.assertEqual(flat, rom)
        self.assertEqual(container.checksum_scheme, "unverified")
        self.assertTrue(container.checksum_warnings)

    def test_missing_terminator_raises(self):
        rom = build_synth_rom()
        data = wrap_b000ff(rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000)
        with self.assertRaises(B000FFError):
            parse_b000ff(data[:-12])  # terminator record removed

    def test_truncated_block_raises(self):
        rom = build_synth_rom()
        data = wrap_b000ff(rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000)
        with self.assertRaises(B000FFError):
            parse_b000ff(data[:100])  # cuts inside the block payload

    def test_block_outside_span_raises(self):
        rom = build_synth_rom()
        out = bytearray(b"B000FF\n")
        out += struct.pack("<II", LOAD_BASE, 0x1000)
        out += struct.pack("<III", LOAD_BASE + 0x2000, 4,
                           _checksum(b"abcd", "bytesum"))
        out += b"abcd"
        out += struct.pack("<III", 0, LOAD_BASE, 0)
        with self.assertRaises(B000FFError):
            parse_b000ff(bytes(out))

    def test_overlapping_blocks_raise(self):
        rom = build_synth_rom()
        blocks = [(0, rom[:0x2000]), (0x1000, rom[0x1000:0x2000])]
        with self.assertRaises(B000FFError):
            parse_b000ff(wrap_b000ff(rom, LOAD_BASE, blocks,
                                     LOAD_BASE + 0x1000))

    def test_zero_length_image_raises(self):
        out = bytearray(b"B000FF\n")
        out += struct.pack("<II", LOAD_BASE, 0)
        out += struct.pack("<III", 0, LOAD_BASE, 0)
        with self.assertRaises(B000FFError):
            parse_b000ff(bytes(out))

    def test_trailing_garbage_raises_but_zero_padding_allowed(self):
        rom = build_synth_rom()
        data = wrap_b000ff(rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000)
        with self.assertRaises(B000FFError):
            parse_b000ff(data + b"JUNK")
        flat, container = flatten_b000ff(data + b"\x00" * 8)
        self.assertEqual(flat, rom)
        self.assertEqual(container.trailing_padding, 8)


class TestB000FFParseEmmc(unittest.TestCase):
    def test_synthetic_rom_parses_flat_first(self):
        # The fixture itself must parse before the wrapper is blamed.
        rom = parse_rom_image(build_synth_rom())
        self.assertEqual([m.name for m in rom.modules], ["nk.exe"])
        self.assertEqual([f.name for f in rom.files], ["readme.txt"])
        self.assertEqual(rom.files[0].data, b"SYNTHETIC-ROM-FILE")
        self.assertEqual(rom.model, "ACME ZX-99 V010 ZX-PLAT")
        self.assertIsNone(rom.container)

    def test_b000ff_input_yields_same_modules(self):
        rom = build_synth_rom()
        flat_rom = parse_rom_image(rom)
        path = _write_temp(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000))
        try:
            parsed = parse_emmc(path)
        finally:
            Path(path).unlink()
        self.assertEqual([m.name for m in parsed.modules], ["nk.exe"])
        self.assertEqual([f.name for f in parsed.files], ["readme.txt"])
        self.assertEqual(parsed.files[0].data, b"SYNTHETIC-ROM-FILE")
        self.assertEqual(parsed.model, "ACME ZX-99 V010 ZX-PLAT")
        self.assertEqual(parsed.modules[0].pe, flat_rom.modules[0].pe)
        self.assertEqual(parsed.header.cpu_type, 0x01C2)
        self.assertEqual(parsed.load_base, LOAD_BASE)

    def test_b000ff_container_provenance_attached(self):
        rom = build_synth_rom()
        blocks = [(0, rom[:0x1700]), (0x2000, rom[0x2000:])]
        path = _write_temp(wrap_b000ff(rom, LOAD_BASE, blocks,
                                       LOAD_BASE + 0x1000))
        try:
            parsed = parse_emmc(path)
        finally:
            Path(path).unlink()
        container = parsed.container
        self.assertIsNotNone(container)
        self.assertEqual(container["kind"], "b000ff")
        self.assertEqual(container["image_start"], hex(LOAD_BASE))
        self.assertEqual(container["entry_point"], hex(LOAD_BASE + 0x1000))
        self.assertEqual(container["gaps"],
                         [{"start": hex(LOAD_BASE + 0x1700),
                           "end": hex(LOAD_BASE + 0x2000),
                           "size": 0x900}])
        self.assertEqual(container["checksum_scheme"], "bytesum")
        # One XIP region in the flattened span; the parser takes the
        # first (its standing contract) and says so.
        self.assertEqual(container["xip_regions"], 1)

    def test_malformed_b000ff_still_errors(self):
        rom = build_synth_rom()
        data = wrap_b000ff(rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000)
        path = _write_temp(data[:-12])  # no terminator
        try:
            with self.assertRaises(B000FFError):
                parse_emmc(path)
        finally:
            Path(path).unlink()


class TestB000FFCli(unittest.TestCase):
    def _run(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(argv)
        return code, buf.getvalue()

    def test_info_on_b000ff_returns_0_with_container(self):
        rom = build_synth_rom()
        path = _write_temp(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000))
        try:
            with tempfile.TemporaryDirectory() as out:
                code, stdout = self._run(["info", path, "--out", out])
                self.assertEqual(code, 0)
                summary = json.loads(
                    (Path(out) / "parse.json").read_text())
                self.assertEqual(summary["rom_modules"], 1)
                self.assertEqual(summary["rom_files"], 1)
                self.assertEqual(summary["model"],
                                 "ACME ZX-99 V010 ZX-PLAT")
                self.assertEqual(summary["container"]["kind"], "b000ff")
                self.assertEqual(summary["container"]["entry_point"],
                                 hex(LOAD_BASE + 0x1000))
                self.assertEqual(json.loads(stdout)["stage"], "parse")
        finally:
            Path(path).unlink()

    def test_analyze_only_parse_on_b000ff(self):
        rom = build_synth_rom()
        path = _write_temp(wrap_b000ff(
            rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000))
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _ = self._run(["analyze", path, "--out", out,
                                     "--only", "parse"])
                self.assertEqual(code, 0)
                manifest = json.loads(
                    (Path(out) / "run-manifest.json").read_text())
                self.assertEqual(
                    manifest["stages"]["parse"]["rom_modules"], 1)
                self.assertEqual(
                    manifest["stages"]["parse"]["container"]["kind"],
                    "b000ff")
        finally:
            Path(path).unlink()

    def test_analyze_only_parse_on_flat_rom(self):
        # Regression: --only parse used to fail demanding
        # fat-inventory.json / infer.json even though no selected
        # stage consumes them (resume gating, not B000FF-specific).
        path = _write_temp(build_synth_rom(), suffix=".nb0")
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _ = self._run(["analyze", path, "--out", out,
                                     "--only", "parse"])
                self.assertEqual(code, 0)
                manifest = json.loads(
                    (Path(out) / "run-manifest.json").read_text())
                self.assertEqual(
                    manifest["stages"]["parse"]["rom_modules"], 1)
        finally:
            Path(path).unlink()

    def test_info_on_flat_rom_has_no_container_key(self):
        # eMMC / flat inputs are unchanged: no container record.
        path = _write_temp(build_synth_rom(), suffix=".nb0")
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _ = self._run(["info", path, "--out", out])
                self.assertEqual(code, 0)
                summary = json.loads(
                    (Path(out) / "parse.json").read_text())
                self.assertEqual(summary["rom_modules"], 1)
                self.assertNotIn("container", summary)
        finally:
            Path(path).unlink()

    def test_info_on_malformed_b000ff_returns_2(self):
        rom = build_synth_rom()
        data = wrap_b000ff(rom, LOAD_BASE, [(0, rom)], LOAD_BASE + 0x1000)
        path = _write_temp(data[:-12])
        try:
            with tempfile.TemporaryDirectory() as out:
                code, _ = self._run(["info", path, "--out", out])
                self.assertEqual(code, 2)
        finally:
            Path(path).unlink()


if __name__ == "__main__":
    unittest.main()
