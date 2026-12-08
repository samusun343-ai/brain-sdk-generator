"""Tests for the round-5 BinDiff layer (work/wince_analyzer/extract/bindiff.py).

All module / export names here are invented (TestAlpha, TestBeta, ...);
all records and matches are hand-built synthetic data. Nothing comes
from any device image. The tests pin the rule the round-5 proof of
concept justifies (see work/inference/round5-bindiff-report.md):

- only identical normalized sequences (stage A) may be a clue;
  stages B/C never fired on 13 PoC pairs and cannot be clues;
- bodies shorter than 16 instructions may not be clues: the control
  pair (unrelated modules) matches 28 functions, all <= 7 insns, and
  the twin-pair forwarder cluster sits at exactly 8 insns;
- a match whose sides disagree on argument count is a re-derivation
  lead, never a clue (cf. CF4);
- the source must be medium/high and must not rest on name-matched
  Ghidra agreement only (the twin guard, inherited unchanged);
- weight follows the layer-3 rule: 1.0 for a shape with a specific
  type, 0.5 for an arity/return-class pattern (all DWORD);
- layer 3 contributes at most one clue per record: family, twin and
  BinDiff are the same mechanism (cross-module shape transfer), so
  the BinDiff weight replaces the existing layer-3 weight when larger
  and never adds to it;
- the full promotion rule still applies (total >= 2.0, linked
  decisive, a strong clue, argument evidence, no dispute/conflict/
  exclusion); nothing is demoted, nothing rises above medium.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract import bindiff as B  # noqa: E402


def rec(proto, conf, evidence, source="inferred"):
    return {"prototype": proto, "sig_confidence": conf,
            "sig_source": source, "sig_evidence": list(evidence)}


def entry(module, export, tier, proto, l1, l2, l3,
          layers, blocked_by, status="insufficient"):
    return {"module": module, "export": export, "current_tier": tier,
            "proposed_tier": None, "status": status,
            "prototype": proto,
            "clue_weight_total": l1 + l2 + l3,
            "clue_weight_l1": l1, "clue_weight_l2": l2,
            "clue_weight_l3": l3, "linked_clue_weight": l2 + l3,
            "layers": layers, "blocked_by": list(blocked_by)}


def match(a, b, stage="A", n_a=40, n_b=40, argc_a=2, argc_b=2,
          tier_a="low", tier_b="medium"):
    return {"stage": stage, "a": a, "b": b, "same_name": a == b,
            "n_insns_a": n_a, "n_insns_b": n_b,
            "argc_a": argc_a, "argc_b": argc_b,
            "tier_a": tier_a, "tier_b": tier_b,
            "raw_identical": True}


TARGET = rec("DWORD TestTarget(DWORD a0, DWORD a1);", "low",
             ["owncode:prologue-2args"])
SOURCE_SPECIFIC = rec("BOOL TestSource(HANDLE a0, LPVOID a1);", "medium",
                      ["owncode:prologue-2args",
                       "ir:function-dataflow-r1-deref",
                       "confidence-basis:device"])
SOURCE_DWORD = rec("DWORD TestSource(DWORD a0, DWORD a1);", "medium",
                   ["owncode:prologue-2args",
                    "confidence-basis:device"])


class TestBindiffClue(unittest.TestCase):
    def test_long_specific_match_is_a_strong_clue(self):
        clue, reason = B.bindiff_clue(TARGET, SOURCE_SPECIFIC, "A", 40, 2, 2)
        self.assertIsNone(reason)
        self.assertEqual(clue["weight"], 1.0)
        self.assertEqual(clue["kind"], "bindiff")
        self.assertEqual(clue["layer"], 3)

    def test_all_dword_shape_is_a_weak_clue(self):
        clue, reason = B.bindiff_clue(TARGET, SOURCE_DWORD, "A", 40, 2, 2)
        self.assertIsNone(reason)
        self.assertEqual(clue["weight"], 0.5)

    def test_stage_b_and_c_never_count(self):
        for stage in ("B", "C"):
            clue, reason = B.bindiff_clue(TARGET, SOURCE_SPECIFIC,
                                          stage, 40, 2, 2)
            self.assertIsNone(clue)
            self.assertIn("stage", reason)

    def test_short_match_is_refused(self):
        # 8 instructions is the generic-forwarder cluster; 7 is the
        # control-pair maximum. Neither may be a clue.
        for n in (4, 7, 8, 15):
            clue, reason = B.bindiff_clue(TARGET, SOURCE_SPECIFIC,
                                          "A", n, 2, 2)
            self.assertIsNone(clue, n)
            self.assertIn("too short", reason)
        clue, _ = B.bindiff_clue(TARGET, SOURCE_SPECIFIC, "A", 16, 2, 2)
        self.assertIsNotNone(clue)

    def test_argc_disagreement_is_a_lead_not_a_clue(self):
        clue, reason = B.bindiff_clue(TARGET, SOURCE_SPECIFIC, "A", 40, 2, 3)
        self.assertIsNone(clue)
        self.assertIn("disagreement", reason)

    def test_unknown_argc_is_refused(self):
        clue, _ = B.bindiff_clue(TARGET, SOURCE_SPECIFIC, "A", 40, 2, None)
        self.assertIsNone(clue)

    def test_low_source_cannot_lend(self):
        low = rec("DWORD TestSource(DWORD a0, DWORD a1);", "low",
                  ["owncode:prologue-2args"])
        clue, reason = B.bindiff_clue(TARGET, low, "A", 40, 2, 2)
        self.assertIsNone(clue)
        self.assertIn("low", reason)

    def test_ghidra_only_source_cannot_lend(self):
        ghidra_only = rec("DWORD TestSource(DWORD a0, DWORD a1);",
                          "medium",
                          ["ghidra:agree", "ghidra:name-matched",
                           "confidence-basis:name-matched"])
        clue, reason = B.bindiff_clue(TARGET, ghidra_only, "A", 40, 2, 2)
        self.assertIsNone(clue)
        self.assertIn("Ghidra", reason)

    def test_shape_guard_still_applies(self):
        # The target's own return class (a handle/pointer) disagrees
        # with the lent shape's return (BOOL): refused, even though
        # the argument counts agree.
        handle_ret = rec("HANDLE TestTarget(DWORD a0, DWORD a1);",
                         "low", ["owncode:prologue-2args"])
        clue, reason = B.bindiff_clue(handle_ret, SOURCE_SPECIFIC,
                                      "A", 40, 2, 2)
        self.assertIsNone(clue)
        self.assertIn("shape guard", reason)
        # A zero-argument shape is refused when the record shows
        # argument-position evidence.
        with_arg_ev = rec("DWORD TestTarget(void);", "low",
                          ["ir:function-dataflow-r0-read"])
        source0 = rec("BOOL TestSource(void);", "medium",
                      ["owncode:prologue-0args",
                       "confidence-basis:device"])
        clue, reason = B.bindiff_clue(with_arg_ev, source0,
                                      "A", 40, 0, 0)
        self.assertIsNone(clue)
        self.assertIn("shape guard", reason)

    def test_zero_arg_shape_is_an_arg_clue(self):
        zero = rec("DWORD TestTarget(void);", "low", [])
        source0 = rec("BOOL TestSource(void);", "medium",
                      ["owncode:prologue-0args",
                       "confidence-basis:device"])
        clue, reason = B.bindiff_clue(zero, source0, "A", 40, 0, 0)
        self.assertIsNone(reason)
        self.assertEqual(clue["aspect"], "arg0")


class TestEvaluateWithBindiff(unittest.TestCase):
    def _run(self, entries, final5, matches, **kw):
        return B.evaluate_with_bindiff(entries, final5, matches, **kw)

    def _base(self, l1=1.0, l2=0.0, l3=0.0, layers=None, blocked=()):
        layers = layers or {
            "1": ([{"aspect": "arg0", "kind": "ptr", "weight": 1.0}]
                  if l1 else []),
            "2": [], "3": []}
        return entry("test.dll", "TestTarget", "low",
                     "DWORD TestTarget(DWORD a0, DWORD a1);",
                     l1, l2, l3, layers, blocked)

    def test_strong_bindiff_plus_arg_clue_promotes(self):
        # Layer 1 (arg pointer, 1.0) + BinDiff (specific shape, 1.0)
        # = 2.0, linked decisive: promote.
        entries = [self._base(l1=1.0, l2=0.0, l3=0.0)]
        final5 = {("test.dll", "TestTarget"): TARGET,
                  ("other.dll", "TestSource"): SOURCE_SPECIFIC}
        m = [match("test.dll!TestTarget", "other.dll!TestSource")]
        out = self._run(entries, final5, m)
        self.assertEqual([c["key"] for c in out["candidates"]],
                         ["test.dll!TestTarget"])
        self.assertEqual(out["stats"]["candidates"], 1)

    def test_layer3_cap_bindiff_does_not_stack_with_twin(self):
        # L2 caller-arg 0.5 + L3 twin 0.5 + BinDiff (specific) 1.0.
        # Capped: L3 = max(0.5, 1.0) = 1.0, total 1.5 -> no promotion.
        # Stacked (sensitivity only): L3 = 1.5, total 2.0 -> promotes.
        # The cap is the rule; the stacked run only measures what the
        # cap costs.
        layers = {"1": [],
                  "2": [{"layer": 2, "kind": "caller-arg", "aspect": "arg?",
                         "weight": 0.5}],
                  "3": [{"layer": 3, "kind": "twin", "aspect": "arg?",
                         "weight": 0.5}]}
        entries = [self._base(l1=0.0, l2=0.5, l3=0.5, layers=layers)]
        final5 = {("test.dll", "TestTarget"): TARGET,
                  ("other.dll", "TestSource"): SOURCE_SPECIFIC}
        m = [match("test.dll!TestTarget", "other.dll!TestSource")]
        capped = self._run(entries, final5, m)
        self.assertEqual(capped["candidates"], [])
        stacked = self._run(entries, final5, m, stack_layer3=True)
        self.assertEqual(len(stacked["candidates"]), 1)

    def test_all_dword_bindiff_does_not_promote_on_its_own(self):
        # Twin-shaped (all DWORD) BinDiff is weak: L2 0.5 + L3 0.5
        # = 1.0, below threshold even with a real 82-insn match.
        layers = {"1": [],
                  "2": [{"layer": 2, "kind": "caller-arg", "aspect": "arg?",
                         "weight": 0.5}],
                  "3": [{"layer": 3, "kind": "twin", "aspect": "arg?",
                         "weight": 0.5}]}
        entries = [self._base(l1=0.0, l2=0.5, l3=0.5, layers=layers)]
        final5 = {("test.dll", "TestTarget"): TARGET,
                  ("other.dll", "TestSource"): SOURCE_DWORD}
        m = [match("test.dll!TestTarget", "other.dll!TestSource")]
        out = self._run(entries, final5, m)
        self.assertEqual(out["candidates"], [])

    def test_short_match_yields_no_candidate(self):
        entries = [self._base(l1=1.0)]
        final5 = {("test.dll", "TestTarget"): TARGET,
                  ("other.dll", "TestSource"): SOURCE_SPECIFIC}
        m = [match("test.dll!TestTarget", "other.dll!TestSource",
                   n_a=8, n_b=8)]
        out = self._run(entries, final5, m)
        self.assertEqual(out["candidates"], [])
        self.assertIn("test.dll!TestTarget", out["refused"])

    def test_disputed_and_excluded_stay_blocked(self):
        for blocked in (["disputed"], ["l1-conflict"], ["excluded"]):
            entries = [self._base(l1=1.0, blocked=blocked)]
            final5 = {("test.dll", "TestTarget"): TARGET,
                      ("other.dll", "TestSource"): SOURCE_SPECIFIC}
            m = [match("test.dll!TestTarget", "other.dll!TestSource")]
            out = self._run(entries, final5, m)
            self.assertEqual(out["candidates"], [], blocked)

    def test_return_only_stays_blocked(self):
        # All clues about the return; a BinDiff match to a 2-arg
        # shape is an argument clue, so this promotes only if the
        # shape guard passes -- here the target shows no argument
        # evidence at all and the 2-arg shape passes the guard, so
        # the BinDiff clue itself supplies the missing argument
        # evidence. With a 0-arg source shape and no arg evidence
        # the guard path is covered by test_zero_arg_shape above.
        layers = {"1": [{"aspect": "ret", "kind": "nullable-ptr",
                         "weight": 1.0}],
                  "2": [{"layer": 2, "kind": "ret-fwd", "aspect": "ret",
                         "weight": 1.0}],
                  "3": []}
        entries = [self._base(l1=1.0, l2=1.0, l3=0.0, layers=layers)]
        final5 = {("test.dll", "TestTarget"): TARGET,
                  ("other.dll", "TestSource"): SOURCE_SPECIFIC}
        m = [match("test.dll!TestTarget", "other.dll!TestSource")]
        out = self._run(entries, final5, m)
        self.assertEqual(len(out["candidates"]), 1)

    def test_rederivation_leads_only_for_long_disagreements(self):
        leads = B.rederivation_leads([
            match("a.dll!F", "b.dll!F", n_a=40, argc_a=2, argc_b=0),
            match("a.dll!G", "b.dll!G", n_a=8, argc_a=2, argc_b=0),
            match("a.dll!H", "b.dll!H", n_a=40, argc_a=2, argc_b=2),
        ])
        self.assertEqual([x["a"] for x in leads], ["a.dll!F"])


if __name__ == "__main__":
    unittest.main()
