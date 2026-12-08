"""Tests for the graduated middle-path Ghidra tier changes (v5, 2026-12-05).

Rule (DESIGN.md §6.3): name-matched Ghidra agreement no longer counts as
corroboration for confidence promotion. Applied on top of
inference-v4.1-v5.json by work/inference/apply_ghidra_tiers.py:
- 88 of the 186 keep medium (fresh-IR support) + confidence-basis:device
- 98 of the 186 drop to low + confidence-basis:name-matched
- 387 angr0-adopted name-matched mediums drop to low
  + confidence-basis:name-matched; the 23 generic-low stay low, untouched.
Confidence-tier changes ONLY: no prototype changes, no tag removals.
"""

import json
import os
import sys
import unittest
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))

import apply_ghidra_tiers as A  # noqa: E402

WORK = os.path.join(os.path.dirname(__file__), "..", "..")
INF = os.path.join(WORK, "inference")

TAG_DEVICE = "confidence-basis:device"
TAG_NAMED = "confidence-basis:name-matched"


def _load(name):
    with open(os.path.join(INF, name)) as f:
        return json.load(f)


def _rec(proto="DWORD Foo(DWORD a0, DWORD a1);", conf="medium",
         evidence=None):
    return {"prototype": proto, "sig_source": "inferred",
            "sig_confidence": conf,
            "sig_evidence": list(evidence or [])}


class TestApplyTiersSynthetic(unittest.TestCase):
    """apply_tiers() on a synthetic fixture of the real sizes."""

    def _fixture(self):
        base = {"s.dll": {}, "t.dll": {}}
        keep, drop, cap, generic = [], [], [], []
        for i in range(88):
            base["s.dll"][f"Keep{i}"] = _rec(conf="medium", evidence=[
                "owncode:prologue-2args", "ghidra:agree",
                "ghidra:name-matched"])
            keep.append(["s.dll", f"Keep{i}"])
        for i in range(98):
            base["s.dll"][f"Drop{i}"] = _rec(conf="medium", evidence=[
                "owncode:prologue-2args", "ghidra:agree",
                "ghidra:name-matched"])
            drop.append(["s.dll", f"Drop{i}"])
        for i in range(387):
            base["t.dll"][f"Cap{i}"] = _rec(conf="medium", evidence=[
                "ghidra:name-matched"],
                proto=f"DWORD Cap{i}(DWORD a0, DWORD a1);")
            base["t.dll"][f"Cap{i}"]["ghidra_prototype"] = (
                f"DWORD Cap{i}(DWORD a0);")
            cap.append(["t.dll", f"Cap{i}"])
        for i in range(23):
            base["t.dll"][f"Gen{i}"] = _rec(conf="low", evidence=[])
            generic.append(["t.dll", f"Gen{i}"])
        base["s.dll"]["Other"] = _rec(conf="high", evidence=[
            "callsites:5-agree"])
        lists = {
            "186_keep_medium": keep,
            "186_drop_to_low": drop,
            "186_tier_a": keep[:80],
            "186_tier_b": drop[:53],
            "186_tier_c": drop[53:],
            "186_ptr_agree": keep[:57] + drop[:3] + drop[53:58],
            "410_named_cap_to_low": cap,
            "410_generic_stay_low": generic,
        }
        return base, lists

    def test_synthetic_end_to_end(self):
        base, lists = self._fixture()
        new = A.apply_tiers(base, lists)
        for i in range(88):
            r = new["s.dll"][f"Keep{i}"]
            self.assertEqual(r["sig_confidence"], "medium")
            self.assertIn(TAG_DEVICE, r["sig_evidence"])
            self.assertNotIn(TAG_NAMED, r["sig_evidence"])
            self.assertEqual(r["prototype"],
                             base["s.dll"][f"Keep{i}"]["prototype"])
        for i in range(98):
            r = new["s.dll"][f"Drop{i}"]
            self.assertEqual(r["sig_confidence"], "low")
            self.assertIn(TAG_NAMED, r["sig_evidence"])
            self.assertEqual(r["prototype"],
                             base["s.dll"][f"Drop{i}"]["prototype"])
        for i in range(387):
            r = new["t.dll"][f"Cap{i}"]
            self.assertEqual(r["sig_confidence"], "low")
            self.assertIn(TAG_NAMED, r["sig_evidence"])
            self.assertEqual(r["prototype"],
                             base["t.dll"][f"Cap{i}"]["prototype"])
            self.assertIn("ghidra_prototype", r)
        for i in range(23):
            self.assertEqual(new["t.dll"][f"Gen{i}"],
                             base["t.dll"][f"Gen{i}"])
        self.assertEqual(new["s.dll"]["Other"], base["s.dll"]["Other"])
        # Base dict is not mutated.
        self.assertEqual(base["s.dll"]["Drop0"]["sig_confidence"],
                         "medium")

    def test_apply_rejects_non_medium_drop(self):
        base, lists = self._fixture()
        base["s.dll"]["Drop0"]["sig_confidence"] = "low"
        with self.assertRaises(AssertionError):
            A.apply_tiers(base, lists)

    def test_apply_rejects_already_tagged(self):
        base, lists = self._fixture()
        base["s.dll"]["Keep0"]["sig_evidence"].append(TAG_DEVICE)
        with self.assertRaises(AssertionError):
            A.apply_tiers(base, lists)

    def test_apply_rejects_overlapping_lists(self):
        base, lists = self._fixture()
        lists["186_drop_to_low"].append(["s.dll", "Keep0"])
        with self.assertRaises(AssertionError):
            A.apply_tiers(base, lists)

    def test_apply_rejects_wrong_list_size(self):
        base, lists = self._fixture()
        lists["186_keep_medium"] = lists["186_keep_medium"][:87]
        with self.assertRaises(AssertionError):
            A.apply_tiers(base, lists)


class TestOutputInvariants(unittest.TestCase):
    """The real output file vs the real base file."""

    @classmethod
    def setUpClass(cls):
        cls.base = _load("inference-v4.1-v5.json")
        cls.new = _load("inference-v4.1-v5-ghidra.json")
        cls.lists = _load("ghidra-tiers-lists.json")
        cls.keep = {tuple(x) for x in cls.lists["186_keep_medium"]}
        cls.drop = {tuple(x) for x in cls.lists["186_drop_to_low"]}
        cls.cap = {tuple(x) for x in cls.lists["410_named_cap_to_low"]}
        cls.generic = {tuple(x) for x in
                       cls.lists["410_generic_stay_low"]}

    def test_shape(self):
        self.assertEqual(len(self.new), 155)
        self.assertEqual(sum(len(t) for t in self.new.values()), 7553)

    def test_list_sizes_and_partition(self):
        self.assertEqual(len(self.keep), 88)
        self.assertEqual(len(self.drop), 98)
        self.assertEqual(len(self.cap), 387)
        self.assertEqual(len(self.generic), 23)
        self.assertFalse(self.keep & self.drop)
        self.assertFalse(self.keep & self.cap)
        self.assertFalse(self.drop & self.cap)
        self.assertFalse(self.generic & (self.keep | self.drop | self.cap))
        # The graduated rule itself: keep = tier A, or PTR agreement
        # in B/C; drop = the rest of the 186.
        tier_a = {tuple(x) for x in self.lists["186_tier_a"]}
        tier_b = {tuple(x) for x in self.lists["186_tier_b"]}
        tier_c = {tuple(x) for x in self.lists["186_tier_c"]}
        ptr = {tuple(x) for x in self.lists["186_ptr_agree"]}
        self.assertEqual((len(tier_a), len(tier_b), len(tier_c)),
                         (80, 53, 53))
        self.assertEqual(len(ptr), 65)
        self.assertEqual(len(tier_a & ptr), 57)
        self.assertEqual(len(tier_b & ptr), 3)
        self.assertEqual(len(tier_c & ptr), 5)
        self.assertEqual(self.keep, tier_a | (ptr & (tier_b | tier_c)))
        self.assertEqual(self.drop, (tier_b | tier_c) - ptr)
        self.assertEqual(len(self.keep | self.drop), 186)

    def test_counts(self):
        counts = Counter(r["sig_confidence"]
                         for ex in self.new.values() for r in ex.values())
        self.assertEqual(counts, {"high": 246, "medium": 4990,
                                  "low": 1266, "none": 1051})
        usable = counts["high"] + counts["medium"]
        self.assertEqual(usable, 5236)
        self.assertAlmostEqual(usable / 7553 * 100, 69.32, places=2)

    def test_only_confidence_and_basis_tags_differ(self):
        changed = []
        for m in self.base:
            for n in self.base[m]:
                a, b = self.base[m][n], self.new[m][n]
                self.assertEqual(set(a.keys()), set(b.keys()))
                self.assertEqual(a["prototype"], b["prototype"],
                                 (m, n))
                self.assertEqual(a["sig_source"], b["sig_source"])
                if "ghidra_prototype" in a:
                    self.assertEqual(a["ghidra_prototype"],
                                     b["ghidra_prototype"])
                if a != b:
                    changed.append((m, n))
                    diff = {k for k in a if a[k] != b[k]}
                    if (m, n) in self.keep:
                        # Keep-medium: evidence gains the device tag
                        # only; confidence stays medium.
                        self.assertEqual(diff, {"sig_evidence"}, (m, n))
                        self.assertEqual(
                            a["sig_confidence"], b["sig_confidence"])
                        self.assertEqual(
                            b["sig_evidence"],
                            a["sig_evidence"] + [TAG_DEVICE], (m, n))
                    else:
                        # Drop/cap: medium -> low + the name-matched tag.
                        self.assertEqual(
                            diff, {"sig_confidence", "sig_evidence"},
                            (m, n))
                        self.assertEqual(
                            (a["sig_confidence"], b["sig_confidence"]),
                            ("medium", "low"), (m, n))
                        self.assertEqual(
                            b["sig_evidence"],
                            a["sig_evidence"] + [TAG_NAMED], (m, n))
        self.assertEqual(len(changed), 573)
        self.assertEqual(set(changed), self.keep | self.drop | self.cap)

    def test_the_88_keep_medium_with_device_basis(self):
        for k in self.keep:
            m, n = k
            self.assertEqual(
                self.new[m][n]["sig_confidence"], "medium", k)
            self.assertEqual(
                self.new[m][n]["prototype"],
                self.base[m][n]["prototype"], k)
            self.assertIn(TAG_DEVICE, self.new[m][n]["sig_evidence"])
            self.assertIn("ghidra:agree",
                          self.new[m][n]["sig_evidence"])
            self.assertIn("ghidra:name-matched",
                          self.new[m][n]["sig_evidence"])
            self.assertNotIn(TAG_NAMED, self.new[m][n]["sig_evidence"])
        # The single IR-PTR disagreement inside the 186 stays medium
        # via tier A (its void* adoption is device evidence).
        k = ("oleaut32.dll", "SafeArrayGetUBound")
        self.assertIn(k, self.keep)
        self.assertEqual(self.new[k[0]][k[1]]["sig_confidence"], "medium")

    def test_the_98_drop_to_low_with_name_matched_basis(self):
        for k in self.drop:
            m, n = k
            self.assertEqual(
                self.new[m][n]["sig_confidence"], "low", k)
            self.assertEqual(
                self.new[m][n]["prototype"],
                self.base[m][n]["prototype"], k)
            self.assertIn(TAG_NAMED, self.new[m][n]["sig_evidence"])
            self.assertIn("ghidra:name-matched",
                          self.new[m][n]["sig_evidence"])
            self.assertNotIn(TAG_DEVICE, self.new[m][n]["sig_evidence"])

    def test_the_387_cap_to_low_with_name_matched_basis(self):
        for k in self.cap:
            m, n = k
            self.assertEqual(
                self.new[m][n]["sig_confidence"], "low", k)
            self.assertEqual(
                self.new[m][n]["prototype"],
                self.base[m][n]["prototype"], k)
            self.assertIn(TAG_NAMED, self.new[m][n]["sig_evidence"])
            self.assertIn("ghidra:name-matched",
                          self.new[m][n]["sig_evidence"])
            # Adopted prototypes are kept: the kept form still differs
            # from Ghidra's stored second opinion (nothing deleted).
            self.assertIn("ghidra_prototype", self.new[m][n])

    def test_the_23_generic_stay_low_untouched(self):
        for k in self.generic:
            m, n = k
            self.assertEqual(self.new[m][n], self.base[m][n], k)
            self.assertEqual(
                self.new[m][n]["sig_confidence"], "low", k)

    def test_ghidra_provenance_tags_kept_everywhere(self):
        base_agree = sum(
            1 for ex in self.base.values() for r in ex.values()
            if "ghidra:agree" in r["sig_evidence"])
        new_agree = sum(
            1 for ex in self.new.values() for r in ex.values()
            if "ghidra:agree" in r["sig_evidence"])
        base_named = sum(
            1 for ex in self.base.values() for r in ex.values()
            if "ghidra:name-matched" in r["sig_evidence"])
        new_named = sum(
            1 for ex in self.new.values() for r in ex.values()
            if "ghidra:name-matched" in r["sig_evidence"])
        self.assertEqual((base_agree, new_agree), (4065, 4065))
        self.assertEqual((base_named, new_named), (2551, 2551))

    def test_no_forbidden_markers_anywhere(self):
        blob = json.dumps(self.new)
        for marker in ("v3:dict-confirmed", "dict:",
                       "documented_prototype", "sigdb"):
            self.assertNotIn(marker, blob)

    def test_basis_tags_total(self):
        device = sum(
            1 for ex in self.new.values() for r in ex.values()
            if TAG_DEVICE in r["sig_evidence"])
        named = sum(
            1 for ex in self.new.values() for r in ex.values()
            if TAG_NAMED in r["sig_evidence"])
        self.assertEqual((device, named), (88, 485))


if __name__ == "__main__":
    unittest.main()
