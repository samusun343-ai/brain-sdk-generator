"""Tests for deferred patch 02 (parse_emmc fallback cap) — add as
wince_analyzer/tests/test_romimage_fallback_cap.py AFTER applying
02-parse-emmc-memory-cap.patch.  Synthetic fixtures only (the large
file is sparse, created with truncate — no disk space used).
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.formats.romimage import RomImageError, parse_emmc  # noqa: E402


class TestFlatFallbackCap(unittest.TestCase):
    def test_large_file_without_mbr_is_refused(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            name = f.name
        try:
            os.truncate(name, 600 << 20)  # 600 MiB sparse, no MBR
            with self.assertRaises(RomImageError) as ctx:
                parse_emmc(name)
            self.assertIn("flat-ROM fallback limit", str(ctx.exception))
        finally:
            os.unlink(name)

    def test_small_file_without_mbr_keeps_old_error(self):
        # The old behaviour is unchanged below the cap: a small
        # no-MBR file still fails as "no XIP region", not as a
        # size refusal.
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "small.bin"
            p.write_bytes(b"\x00" * 4096)
            with self.assertRaises(RomImageError) as ctx:
                parse_emmc(str(p))
            self.assertIn("no XIP region", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
