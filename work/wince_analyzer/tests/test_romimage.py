"""Tests for formats/romimage.py model-string detection (synthetic only).

Covers detect_model_string (DESIGN.md §4 / generality rule): the ROM's
own model record is found by SCAN, never by a hardcoded offset or
model name.  All fixtures below are hand-made byte strings; nothing
comes from any device image, and no real model string from the test
eMMC is asserted here (the ground-truth test covers the real image
separately).
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.formats.romimage import detect_model_string  # noqa: E402


def _header_with_record(record: bytes, at: int = 0x1000) -> bytes:
    """Synthetic ROM header area: zeroes with ``record`` at ``at``."""
    buf = bytearray(0x10000)
    buf[at:at + len(record)] = record
    return bytes(buf)


class TestDetectModelString(unittest.TestCase):
    def test_finds_record(self):
        data = _header_with_record(
            b'SHARP   ED-AA2  V030            ED-SH6          ')
        self.assertEqual(detect_model_string(data),
                         'SHARP ED-AA2 V030 ED-SH6')

    def test_finds_record_at_other_offset(self):
        # Scan, not a hardcoded offset: the record is found wherever
        # it sits inside the header area.
        data = _header_with_record(
            b'ACME    ZX-99  V010            ZX-PLAT         ', at=0x2000)
        self.assertEqual(detect_model_string(data),
                         'ACME ZX-99 V010 ZX-PLAT')

    def test_no_record(self):
        self.assertEqual(detect_model_string(bytes(0x10000)), '')

    def test_no_version_field_rejected(self):
        # >= 3 fields but no V<digits> field: not a model record.
        data = _header_with_record(
            b'SHARP   ED-AA2  REV9            ED-SH6          ')
        self.assertEqual(detect_model_string(data), '')

    def test_short_run_rejected(self):
        # Under 32 chars: not a model record (fragments don't count).
        data = _header_with_record(b'ED-AA2  V030    ', at=0x1000)
        self.assertEqual(detect_model_string(data), '')

    def test_first_valid_wins(self):
        # Two valid records: the first (header area) wins.
        buf = bytearray(0x10000)
        r1 = b'FIRST   AA-1  V001            P1              '
        r2 = b'SECOND  BB-2  V002            P2              '
        buf[0x1000:0x1000 + len(r1)] = r1
        buf[0x2000:0x2000 + len(r2)] = r2
        self.assertEqual(detect_model_string(bytes(buf)),
                         'FIRST AA-1 V001 P1')

    def test_record_outside_window_ignored(self):
        # The scan covers the header area only; a record past it is
        # not the model block (e.g. a string inside module data).
        buf = bytearray(0x20000)
        r = b'SHARP   ED-AA2  V030            ED-SH6          '
        buf[0x18000:0x18000 + len(r)] = r
        self.assertEqual(detect_model_string(bytes(buf)), '')


if __name__ == '__main__':
    unittest.main()
