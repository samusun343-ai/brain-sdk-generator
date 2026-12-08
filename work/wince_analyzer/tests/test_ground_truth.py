"""Ground-truth export-count test for THIS image.

Verified numbers (logs/format-discovery.md coordinator note):
an export is a NON-ZERO EAT slot only (RVA == 0 is a hole, not an
export).  Total 7,503 real exports (7,285 named, 218 ordinal-only,
189 forwarders); coredll.dll 1,805 (1,794 named, 94 forwarders).

These numbers are hardcoded ONLY here, as test assertions — never
in the tool logic (DESIGN.md §3 / task spec).  The test reads the
sandbox eMMC copy (read-only) and re-parses it with the real
romimage + pe modules.  Skipped when the image is absent.
"""

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

SANDBOX = Path(__file__).resolve().parents[3]
EMMC = Path(os.environ.get("WINCE_EMMC", SANDBOX / "emmc-copy" / "emmc.img"))


@unittest.skipUnless(EMMC.exists(), f"eMMC image not found at {EMMC}")
class TestGroundTruthCounts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from wince_analyzer.formats.pe import parse_pe
        from wince_analyzer.formats.romimage import parse_emmc
        rom = parse_emmc(str(EMMC))
        cls.modules = {m.name: parse_pe(m.pe) for m in rom.modules}
        cls.total = sum(p.export_count for p in cls.modules.values())
        cls.named = sum(p.named_count for p in cls.modules.values())
        cls.ordonly = sum(p.ordinal_only_count
                          for p in cls.modules.values())
        cls.fwd = sum(p.forwarder_count for p in cls.modules.values())

    def test_module_count(self):
        self.assertEqual(len(self.modules), 151)

    def test_total_exports(self):
        self.assertEqual(self.total, 7503)
        self.assertEqual(self.named, 7285)
        self.assertEqual(self.ordonly, 218)
        self.assertEqual(self.fwd, 189)

    def test_coredll(self):
        core = self.modules["coredll.dll"]
        self.assertEqual(core.export_count, 1805)
        self.assertEqual(core.named_count, 1794)
        self.assertEqual(core.forwarder_count, 94)

    def test_spot_counts(self):
        self.assertEqual(self.modules["k.coredll.dll"].export_count, 1804)
        self.assertEqual(self.modules["SharpLib.dll"].named_count, 439)
        self.assertEqual(self.modules["edwecli.dll"].named_count, 234)
        self.assertEqual(self.modules["oleaut32.dll"].export_count, 231)
        self.assertEqual(self.modules["ndis.dll"].export_count, 226)
        self.assertEqual(self.modules["ws2.dll"].export_count, 82)
        self.assertEqual(self.modules["ole32.dll"].export_count, 40)
        self.assertEqual(self.modules["commctrl.dll"].export_count, 77)
        self.assertEqual(self.modules["commctrl.dll"].named_count, 70)
        self.assertEqual(self.modules["ceshell.dll"].export_count, 22)


if __name__ == "__main__":
    unittest.main()
