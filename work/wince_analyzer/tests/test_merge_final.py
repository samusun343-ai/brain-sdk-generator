"""Tests for the NAND merge (work/inference/merge_nand_final.py).

The merge produces inference-v4.1-final.json = clean2 (7,503
exports / 151 modules) + the 50 NAND own exports from
nand-own-exports-v4.json (29 inferred / 21 unknown, in 4 modules
with exports). These tests pin the output file's invariants:

- 155 modules / 7,553 exports; confidence high 246 / medium
  5,475 / low 781 / none 1,051; inferred 6,502 / unknown 1,051;
  usable (high + medium, the v4.1 definition) 5,721 = 75.74%;
- the 7,503 clean2 records byte-identical in the final file
  (re-serialising exactly the clean2 modules reproduces the
  clean2 input bytes);
- the 50 added records are verbatim copies of the NAND file's
  records, as their own module entries, in the existing record
  format; the 3 NAND modules with 0 exports add nothing;
- zero dict-derived content anywhere in the final file
  (v3:dict-confirmed / dict: / callarg-ptr: / sigdb /
  documented_prototype);
- the merge refuses to overwrite an existing module.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))

import merge_nand_final as M  # noqa: E402

WORK = os.path.join(os.path.dirname(__file__), "..", "..")
INF = os.path.join(WORK, "inference")

FORBIDDEN = ("v3:dict-confirmed", "dict:", "callarg-ptr:", "sigdb",
             "documented_prototype")


def _load(name):
    with open(os.path.join(INF, name), encoding="utf-8") as fh:
        return json.load(fh)


class TestFinalInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clean2 = _load("inference-v4.1-clean2.json")
        cls.nand = _load("nand-own-exports-v4.json")
        cls.final = _load("inference-v4.1-final.json")
        cls.clean2_bytes = Path(INF, "inference-v4.1-clean2.json") \
            .read_bytes()
        cls.final_text = Path(INF, "inference-v4.1-final.json") \
            .read_text(encoding="utf-8")

    def test_counts(self):
        self.assertEqual(len(self.final), 155)
        self.assertEqual(
            sum(len(t) for t in self.final.values()), 7553)
        from collections import Counter
        conf = Counter()
        src = Counter()
        for tab in self.final.values():
            for rec in tab.values():
                conf[rec["sig_confidence"]] += 1
                src[rec["sig_source"]] += 1
        self.assertEqual(dict(conf), {"high": 246, "medium": 5475,
                                      "low": 781, "none": 1051})
        self.assertEqual(dict(src), {"inferred": 6502,
                                     "unknown": 1051})
        # Usable = high + medium (the v4.1 definition; low is too
        # weak to use). The 50 NAND exports add 12 medium, 17 low
        # and 21 none, so the share dips slightly from clean2's
        # 76.09% (5,709/7,503) to 75.74% (5,721/7,553).
        self.assertEqual(conf["high"] + conf["medium"], 5721)
        self.assertAlmostEqual(
            100 * (conf["high"] + conf["medium"]) / 7553, 75.74,
            places=2)

    def test_clean2_records_byte_identical(self):
        subset = {m: self.final[m] for m in self.clean2}
        self.assertEqual(
            json.dumps(subset, indent=1, ensure_ascii=False).encode(),
            self.clean2_bytes)
        # And record-by-record, for a readable failure.
        for mod, tab in self.clean2.items():
            for name, rec in tab.items():
                self.assertEqual(self.final[mod][name], rec,
                                 (mod, name))

    def test_added_modules_are_the_nand_own_exports(self):
        new_modules = [m for m in self.final if m not in self.clean2]
        self.assertEqual(sorted(new_modules),
                         ["acfb_papps.dll", "imaadpcm.dll",
                          "msadpcm.dll", "usbcpl.cpl"])
        added = 0
        for mod in new_modules:
            want = self.nand["modules"][mod]["exports"]
            self.assertEqual(self.final[mod], want, mod)
            added += len(want)
            for rec in want.values():
                self.assertEqual(set(rec.keys()),
                                 {"prototype", "sig_confidence",
                                  "sig_evidence", "sig_source"})
        self.assertEqual(added, 50)
        # The 3 NAND modules with 0 exports add nothing.
        for mod in ("appmain.exe", "usbset.exe", "wceprj.exe"):
            self.assertNotIn(mod, self.final)

    def test_added_confidence_split(self):
        added = [rec for mod in ("acfb_papps.dll", "imaadpcm.dll",
                                  "msadpcm.dll", "usbcpl.cpl")
                 for rec in self.final[mod].values()]
        self.assertEqual(
            sum(1 for r in added if r["sig_source"] == "inferred"), 29)
        self.assertEqual(
            sum(1 for r in added if r["sig_source"] == "unknown"), 21)

    def test_zero_dict_derived_content(self):
        for bad in FORBIDDEN:
            self.assertNotIn(bad, self.final_text, bad)


class TestMergeFunction(unittest.TestCase):
    def test_merge_reproduces_final(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "final.json")
            stats = M.merge(
                os.path.join(INF, "inference-v4.1-clean2.json"),
                os.path.join(INF, "nand-own-exports-v4.json"), out)
            self.assertEqual(stats["exports"], 7553)
            self.assertEqual(stats["added_exports"], 50)
            self.assertEqual(stats["added_inferred"], 29)
            self.assertEqual(stats["added_unknown"], 21)
            self.assertEqual(stats["usable"], 5721)
            self.assertEqual(stats["usable_share"], 75.74)
            got = Path(out).read_bytes()
            want = Path(INF, "inference-v4.1-final.json").read_bytes()
            self.assertEqual(got, want)

    def test_merge_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            nand_path = os.path.join(td, "nand.json")
            Path(nand_path).write_text(json.dumps({
                "modules": {"coredll.dll": {"exports": {
                    "FakeFn": {"prototype": "DWORD FakeFn(void);",
                               "sig_confidence": "low",
                               "sig_evidence": [],
                               "sig_source": "inferred"}}}}}))
            with self.assertRaises(ValueError):
                M.merge(
                    os.path.join(INF, "inference-v4.1-clean2.json"),
                    nand_path, os.path.join(td, "out.json"))
