"""Tests for the round-7 same-name twin-transfer engine rule
(apply_twin_transfer_rule in wince_analyzer/extract/infer.py).

Synthetic fixtures only: all module/export names here are invented
(TestAlpha...), all records are hand-built dicts. Nothing comes from
any device image. The rule is pinned by the SHAPE of the round-6
worker-I twin transfer (work/inference/round6-zero-clue-report.md
§2/§11.1): a tier-"none" record whose export name also exists in
another module with medium/high prototypes takes the twin's
prototype verbatim -- but ONLY when every medium/high twin agrees
on argc and argument types (unanimity guard; split twins are
blocked, never modal-voted). The result is tier "low" (one clue).
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract import infer as I  # noqa: E402


def rec(proto, tier, evidence=None):
    return {"prototype": proto, "sig_confidence": tier,
            "sig_source": "inferred" if tier != "none" else "unknown",
            "sig_evidence": list(evidence or [])}


def results(mapping):
    """{module: {export: record}} from {module: {export: (proto, tier)}}."""
    out = {}
    for mod, exports in mapping.items():
        out[mod] = {name: rec(proto, tier)
                    for name, (proto, tier) in exports.items()}
    return out


class TestTwinTransfer(unittest.TestCase):
    def test_single_medium_twin_copies_prototype_verbatim(self):
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("HANDLE TestFunc(DWORD a0, DWORD a1);",
                             "medium")},
        })
        changes = I.apply_twin_transfer_rule(r)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["module"], "testalpha.dll")
        self.assertEqual(changes[0]["export"], "TestFunc")
        self.assertEqual(changes[0]["twin_modules"], ["testbeta.dll"])
        self.assertEqual(changes[0]["twin_argc"], 2)
        self.assertEqual(changes[0]["new_tier"], "low")
        entry = r["testalpha.dll"]["TestFunc"]
        self.assertEqual(entry["prototype"],
                         "HANDLE TestFunc(DWORD a0, DWORD a1);")
        self.assertEqual(entry["sig_confidence"], "low")
        self.assertIn("v5:source:round6:twin-transfer",
                      entry["sig_evidence"])
        self.assertIn("round6:twin-agree:1", entry["sig_evidence"])

    def test_multiple_agreeing_twins(self):
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "medium")},
            "testgamma.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "high")},
        })
        changes = I.apply_twin_transfer_rule(r)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["twin_modules"],
                         ["testbeta.dll", "testgamma.dll"])
        self.assertIn("round6:twin-agree:2",
                      r["testalpha.dll"]["TestFunc"]["sig_evidence"])

    def test_split_twins_blocked_never_modal_voted(self):
        # Twins disagree on argc (2 vs 3): blocked, record untouched.
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0, DWORD a1);",
                             "medium")},
            "testgamma.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0, DWORD a1, "
                             "DWORD a2);", "medium")},
        })
        self.assertEqual(I.apply_twin_transfer_rule(r), [])
        self.assertEqual(
            r["testalpha.dll"]["TestFunc"]["prototype"],
            "void *TestFunc(void);")
        self.assertEqual(
            r["testalpha.dll"]["TestFunc"]["sig_confidence"], "none")

    def test_split_arg_types_blocked(self):
        # Same argc, different argument types: blocked.
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0, LPVOID a1);",
                             "medium")},
            "testgamma.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0, DWORD a1);",
                             "medium")},
        })
        self.assertEqual(I.apply_twin_transfer_rule(r), [])
        self.assertEqual(
            r["testalpha.dll"]["TestFunc"]["sig_confidence"], "none")

    def test_return_type_spelling_variance_allowed(self):
        # Twins agree on argc and arg types; only the return-type
        # spelling differs (DWORD vs BOOL). The first twin's
        # prototype in sorted module order is copied and the
        # variance is recorded.
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("BOOL TestFunc(DWORD a0);", "medium")},
            "testgamma.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "medium")},
        })
        changes = I.apply_twin_transfer_rule(r)
        self.assertEqual(len(changes), 1)
        # Sorted module order: testbeta.dll first -> BOOL prototype.
        self.assertEqual(changes[0]["new_prototype"],
                         "BOOL TestFunc(DWORD a0);")
        self.assertEqual(changes[0]["twin_return_variants"],
                         ["BOOL", "DWORD"])

    def test_low_twin_only_blocked(self):
        # Only a low-tier twin exists: no medium/high twin, blocked.
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "low")},
        })
        self.assertEqual(I.apply_twin_transfer_rule(r), [])
        self.assertEqual(
            r["testalpha.dll"]["TestFunc"]["sig_confidence"], "none")

    def test_no_twin_blocked(self):
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "OtherFunc": ("DWORD OtherFunc(DWORD a0);", "medium")},
        })
        self.assertEqual(I.apply_twin_transfer_rule(r), [])

    def test_target_already_low_or_medium_untouched(self):
        r = results({
            "testalpha.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "low"),
                "TestFunc2": ("DWORD TestFunc2(DWORD a0);", "medium")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0, DWORD a1);",
                             "medium"),
                "TestFunc2": ("DWORD TestFunc2(DWORD a0, DWORD a1);",
                              "medium")},
        })
        self.assertEqual(I.apply_twin_transfer_rule(r), [])
        self.assertEqual(
            r["testalpha.dll"]["TestFunc"]["prototype"],
            "DWORD TestFunc(DWORD a0);")
        self.assertEqual(
            r["testalpha.dll"]["TestFunc2"]["prototype"],
            "DWORD TestFunc2(DWORD a0);")

    def test_unparseable_twin_ignored(self):
        # A mangled C++ twin carries no parseable argc, so it
        # cannot establish agreement; the parseable twin decides.
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "medium")},
            "testgamma.dll": {
                "TestFunc": ("void *?TestFunc@@YAXXZ(void);", "medium")},
        })
        changes = I.apply_twin_transfer_rule(r)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["twin_modules"], ["testbeta.dll"])

    def test_unparseable_only_twin_blocked(self):
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("void *?TestFunc@@YAXXZ(void);", "medium")},
        })
        self.assertEqual(I.apply_twin_transfer_rule(r), [])

    def test_zero_arg_twin_copies_void_prototype(self):
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("void TestFunc(void);", "medium")},
        })
        changes = I.apply_twin_transfer_rule(r)
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["twin_argc"], 0)
        self.assertEqual(r["testalpha.dll"]["TestFunc"]["prototype"],
                         "void TestFunc(void);")
        self.assertEqual(r["testalpha.dll"]["TestFunc"]["sig_confidence"],
                         "low")

    def test_exclude_keys_hold(self):
        # A merge-time hold (e.g. awaiting QEMU verification)
        # skips the record without changing the rule.
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none"),
                "TestFunc2": ("void *TestFunc2(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "medium"),
                "TestFunc2": ("DWORD TestFunc2(DWORD a0);", "medium")},
        })
        changes = I.apply_twin_transfer_rule(
            r, exclude_keys={("testalpha.dll", "TestFunc")})
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["export"], "TestFunc2")
        self.assertEqual(
            r["testalpha.dll"]["TestFunc"]["sig_confidence"], "none")

    def test_rewritten_record_never_becomes_a_twin(self):
        # A chain A(none) <- B(medium) and C(none, same name as A
        # only via B?) -- more directly: two none records with the
        # same name in different modules and one medium twin: both
        # take the medium twin, but neither takes the other's fresh
        # low rewrite (the twin index is pre-pass).
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testgamma.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "medium")},
        })
        changes = I.apply_twin_transfer_rule(r)
        self.assertEqual(len(changes), 2)
        self.assertEqual(
            {c["module"] for c in changes},
            {"testalpha.dll", "testbeta.dll"})
        for c in changes:
            self.assertEqual(c["twin_modules"], ["testgamma.dll"])

    def test_never_demotes(self):
        # Every pre-existing tier is preserved except none -> low.
        before = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none"),
                "KeepHigh": ("DWORD KeepHigh(DWORD a0);", "high"),
                "KeepMed": ("DWORD KeepMed(DWORD a0);", "medium"),
                "KeepLow": ("DWORD KeepLow(DWORD a0);", "low")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "medium"),
                "KeepHigh": ("DWORD KeepHigh(DWORD a0, DWORD a1);",
                             "medium")},
        })
        snapshot = copy.deepcopy(before)
        I.apply_twin_transfer_rule(before)
        order = {"none": 0, "low": 1, "medium": 2, "high": 3}
        for mod in snapshot:
            for name, rec in snapshot[mod].items():
                new = before[mod][name]["sig_confidence"]
                self.assertGreaterEqual(order[new], order[rec["sig_confidence"]],
                                        f"{mod}!{name} demoted")
        # The one intended move happened.
        self.assertEqual(before["testalpha.dll"]["TestFunc"]["sig_confidence"],
                         "low")

    def test_preexisting_evidence_kept_and_tags_appended(self):
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "medium")},
        })
        r["testalpha.dll"]["TestFunc"]["sig_evidence"] = [
            "owncode:no-retval"]
        I.apply_twin_transfer_rule(r)
        ev = r["testalpha.dll"]["TestFunc"]["sig_evidence"]
        self.assertEqual(ev[0], "owncode:no-retval")
        self.assertIn("v5:source:round6:twin-transfer", ev)

    def test_does_not_rewrite_same_name_in_twin_module(self):
        # The twin itself (medium) is untouched; only the none
        # target is rewritten.
        r = results({
            "testalpha.dll": {
                "TestFunc": ("void *TestFunc(void);", "none")},
            "testbeta.dll": {
                "TestFunc": ("DWORD TestFunc(DWORD a0);", "medium")},
        })
        I.apply_twin_transfer_rule(r)
        self.assertEqual(r["testbeta.dll"]["TestFunc"]["prototype"],
                         "DWORD TestFunc(DWORD a0);")
        self.assertEqual(r["testbeta.dll"]["TestFunc"]["sig_confidence"],
                         "medium")


if __name__ == "__main__":
    unittest.main()
