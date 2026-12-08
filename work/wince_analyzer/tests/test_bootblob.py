"""Tests for formats/bootblob.py (synthetic fixtures only).

All fixtures are hand-made byte strings; nothing comes from any
device image, and no real boot-blob bytes are asserted here.
"""

import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.formats.bootblob import (  # noqa: E402
    BOOT_STREAM_SIGNATURE, BootBlobError, ascii_strings, block_entropy,
    find_boot_partition, parse_boot_blob, parse_boot_partition,
    utf16_strings)


def _mbr_with_boot(lba=256, sectors=1024) -> bytes:
    mbr = bytearray(512)
    e = 0x1BE + 16  # second entry, like a boot partition at index 1
    mbr[e + 4] = 0x53
    struct.pack_into("<II", mbr, e + 8, lba, sectors)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def _blob(size=8192) -> bytes:
    buf = bytearray(size)
    struct.pack_into("<I", buf, 0, BOOT_STREAM_SIGNATURE)
    struct.pack_into("<I", buf, 4, 1)
    buf[2068:2072] = b"STMP"
    rec = b"ACME   MODEL9  V123            PLATFORM9"
    buf[3000:3000 + len(rec)] = rec
    return bytes(buf)


class TestBootBlob(unittest.TestCase):
    def test_signature_and_stmp(self):
        blob = parse_boot_blob(_blob(), partition_index=1, offset=131072)
        self.assertTrue(blob.signature_ok)
        self.assertEqual(blob.signature, BOOT_STREAM_SIGNATURE)
        self.assertEqual(blob.stmp_offsets, [2068])
        self.assertEqual(blob.offset, 131072)
        self.assertEqual(blob.size, 8192)
        self.assertFalse(blob.has_pe_header)

    def test_model_string_found_by_shape_not_name(self):
        blob = parse_boot_blob(_blob())
        self.assertIn("ACME   MODEL9  V123            PLATFORM9",
                      blob.model_strings)

    def test_high_entropy_assessment(self):
        import os
        data = os.urandom(65536)
        blob = parse_boot_blob(data)
        self.assertFalse(blob.signature_ok)
        self.assertIn("high-entropy", blob.payload_assessment)
        self.assertEqual(blob.entropy_blocks[0]["length"], 65536)
        self.assertGreater(blob.entropy_blocks[0]["entropy"], 7.5)

    def test_zero_block_is_not_code_like(self):
        # All-zero blocks "decode" as ARM andeq — they must not count.
        blob = parse_boot_blob(bytes(65536))
        self.assertEqual(blob.code_like_blocks, [])
        self.assertEqual(len(blob.zero_ranges), 1)
        self.assertEqual(blob.zero_ranges[0]["length"], 65536)

    def test_too_small_raises(self):
        with self.assertRaises(BootBlobError):
            parse_boot_blob(b"tiny")

    def test_find_boot_partition(self):
        part = find_boot_partition(_mbr_with_boot())
        self.assertIsNotNone(part)
        self.assertEqual(part["type"], 0x53)
        self.assertEqual(part["offset"], 256 * 512)
        self.assertEqual(part["size"], 1024 * 512)
        self.assertIsNone(find_boot_partition(bytes(512)))

    def test_parse_boot_partition_from_file(self):
        blob = _blob()
        with tempfile.NamedTemporaryFile(delete=False) as f:
            path = f.name
            f.write(_mbr_with_boot(lba=1, sectors=16))
            f.write(blob)
        try:
            parsed = parse_boot_partition(path)
        finally:
            Path(path).unlink()
        self.assertTrue(parsed.signature_ok)
        self.assertEqual(parsed.size, len(blob))
        self.assertEqual(parsed.stmp_offsets, [2068])

    def test_no_boot_partition_raises(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            path = f.name
            f.write(bytes(512))
        try:
            with self.assertRaises(BootBlobError):
                parse_boot_partition(path)
        finally:
            Path(path).unlink()

    def test_string_extractors(self):
        data = b"\x00hello world\x00\x00W\x00o\x00r\x00l\x00d\x00!\x00"
        self.assertIn("hello world",
                      [s["text"] for s in ascii_strings(data)])
        self.assertIn("World!", utf16_strings(data))


if __name__ == "__main__":
    unittest.main()
