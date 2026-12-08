"""Tests for the round-3 methods engine (Retypd-style constraints +
argXtract-style trace chains).

All fixtures are synthetic: hand-built observation dicts and tiny
temporary JSON files.  Nothing comes from any device image, and no
dictionary / sigdb data is loaded anywhere.  The tests pin:

- solve_retypd: callee-side constraints, access-size deref verdicts
  (ptr8/ptr16/ptr32/ptr-struct), narrow value-load scalar verdicts,
  conflict reporting (never silently merged), the const1 refutation
  guard, and the 0.5-per-slot / 1.0-cap weight rule;
- solve_argxtract: pointer-kind verdicts need >=3 sites at >=60%
  share, const0 alone is never a clue, slots outside the kept argc
  never yield a verdict, conflicts with the prototype yield nothing;
- build_candidates: promotion needs total weight >= 2.0 with a
  methods contribution and a second clue, the prototype is never
  changed, none-tier records are never promoted, and keys already
  claimed by another worker are corroboration only.
"""

import json
import os
import sys
import tempfile
import unittest
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))

import round3_methods as M  # noqa: E402
from round3_methods import RetypdResult  # noqa: E402


def _res(obs):
    r = RetypdResult()
    for slot, lst in obs.items():
        r.obs[slot] = list(lst)
    return r


class TestSolveRetypd(unittest.TestCase):
    def test_callee_backed_ptr16(self):
        # arg0 passed to a known callee expecting LPCWSTR, and the
        # body also dereferences it 16-bit: ptr16 verdict.
        r = _res({0: [("callee", "coredll!X param0 expects LPCWSTR", "0x10"),
                      ("deref16", "load@0", "0x14")]})
        v, c, w = M.solve_retypd(r, {0: "DWORD"}, [])
        self.assertEqual(v[0]["kind"], "ptr16")
        self.assertEqual(v[0]["type"], "LPWORD")
        self.assertEqual(c, [])
        self.assertEqual(w, 0.5)

    def test_deref8_needs_two_obs(self):
        r = _res({0: [("deref8", "load@0", "0x10")]})
        v, _c, w = M.solve_retypd(r, {0: "DWORD"}, [])
        self.assertEqual(v, {})  # one deref8 obs is not enough
        r2 = _res({0: [("deref8", "load@0", "0x10"),
                       ("deref8", "load@4", "0x14")]})
        v2, _c2, w2 = M.solve_retypd(r2, {0: "DWORD"}, [])
        self.assertEqual(v2[0]["kind"], "ptr8")
        self.assertEqual(w2, 0.5)

    def test_scalar_from_narrow_value_plus_nullcheck(self):
        r = _res({0: [("value16", "ldrsh [sp, #16]", "0x10"),
                      ("nullcheck", "cmp r3, #0", "0x14")]})
        v, _c, _w = M.solve_retypd(r, {0: "DWORD"}, [])
        self.assertEqual(v[0]["kind"], "scalar")

    def test_nullcheck_alone_is_not_scalar(self):
        r = _res({0: [("nullcheck", "cmp r0, #0", "0x10")]})
        v, _c, _w = M.solve_retypd(r, {0: "DWORD"}, [])
        self.assertEqual(v, {})

    def test_conflict_is_reported_not_merged(self):
        # Body reads bytes, prototype says LPWSTR: conflict, no clue.
        r = _res({0: [("deref8", "load@0", "0x10"),
                      ("deref8", "load@1", "0x14")]})
        v, c, w = M.solve_retypd(r, {0: "LPWSTR"}, [])
        self.assertEqual(v, {})
        self.assertEqual(len(c), 1)
        self.assertEqual(c[0]["slot"], 0)
        self.assertEqual(c[0]["retypd_kind"], "ptr8")
        self.assertEqual(w, 0.0)

    def test_const1_refute_blocks_deref(self):
        r = _res({0: [("deref32", "load@0", "0x10"),
                      ("deref32", "load@4", "0x14")]})
        v, _c, _w = M.solve_retypd(
            r, {0: "DWORD"}, ["callsites:const1-refutes-ptr"])
        self.assertEqual(v, {})

    def test_weight_capped_at_one(self):
        r = _res({0: [("deref32", "load@0", "0x10"),
                      ("deref32", "load@4", "0x14")],
                  1: [("deref8", "load@0", "0x20"),
                      ("deref8", "load@1", "0x24")],
                  2: [("deref16", "load@0", "0x30"),
                      ("deref16", "load@2", "0x34")]})
        _v, _c, w = M.solve_retypd(r, {0: "DWORD", 1: "DWORD",
                                       2: "DWORD"}, [])
        self.assertEqual(w, 1.0)

    def test_dword_prototype_scalar_is_a_clue(self):
        # DWORD prototype + confirmed scalar use: rules out pointer.
        r = _res({0: [("value16", "ldrsh [sp, #16]", "0x10"),
                      ("arith-scalar", "cmp r3, #1", "0x14")]})
        v, _c, w = M.solve_retypd(r, {0: "DWORD"}, [])
        self.assertIn(0, v)
        self.assertEqual(w, 0.5)


class TestSolveArgxtract(unittest.TestCase):
    def test_strw_verdict_needs_three_sites_sixty_percent(self):
        agg = {0: Counter({"strW": 3, "incoming": 1, "unknown": 1})}
        v, w = M.solve_argxtract(agg, {0: "DWORD"}, kept_argc=1)
        self.assertEqual(v[0]["type"], "LPCWSTR")
        self.assertEqual(w, 0.5)

    def test_two_sites_is_not_enough(self):
        agg = {0: Counter({"strW": 2, "incoming": 1})}
        v, w = M.solve_argxtract(agg, {0: "DWORD"}, kept_argc=1)
        self.assertEqual(v, {})
        self.assertEqual(w, 0.0)

    def test_const0_alone_is_never_a_clue(self):
        agg = {0: Counter({"const0": 5, "incoming": 1})}
        v, _w = M.solve_argxtract(agg, {0: "DWORD"}, kept_argc=1)
        self.assertEqual(v, {})

    def test_slot_outside_kept_argc_no_verdict(self):
        agg = {1: Counter({"strA": 4})}
        v, _w = M.solve_argxtract(agg, {0: "DWORD", 1: "DWORD"},
                                  kept_argc=1)
        self.assertEqual(v, {})

    def test_conflict_with_prototype_no_verdict(self):
        agg = {0: Counter({"strA": 4})}
        v, _w = M.solve_argxtract(agg, {0: "LPWSTR"}, kept_argc=1)
        self.assertEqual(v, {})


class TestCandidateRule(unittest.TestCase):
    def _write(self, d, name, obj):
        p = os.path.join(d, name)
        with open(p, "w") as f:
            json.dump(obj, f)
        return p

    def test_promotion_needs_two_clue_total(self):
        with tempfile.TemporaryDirectory() as d:
            base = {"a.dll": {
                "F": {"prototype": "DWORD F(DWORD a0);",
                      "sig_confidence": "low", "sig_evidence": [],
                      "sig_source": "inferred"}}}
            linked = {"entries": [
                {"module": "a.dll", "export": "F",
                 "clue_weight_total": 1.5, "status": "near_miss"}],
                      "candidates": []}
            ev = {"retypd": {"a.dll!F": {"weight": 0.5, "verdicts": {
                "0": {"kind": "ptr32", "type": "LPVOID"}},
                "conflicts": []}},
                  "argxtract": {"a.dll!F": {"weight": 0.0, "verdicts": {}}}}
            M.BASE = self._write(d, "base.json", base)
            M.LINKED_ALL = self._write(d, "linked.json", linked)
            M.IA_CAND = self._write(d, "ia.json",
                                    {"candidates": [], "supporting_only": []})
            M.ML_CAND = self._write(d, "ml.json",
                                    {"candidates": [],
                                     "ml_high_confidence_targets": []})
            out = os.path.join(d, "cand.json")
            res = M.build_candidates(self._write(d, "ev.json", ev), out)
            self.assertEqual(res["n_candidates"], 1)
            self.assertEqual(res["candidates"][0]["export"], "F")
            self.assertEqual(res["candidates"][0]["proposed_tier"], "medium")
            self.assertEqual(res["candidates"][0]["prototype"],
                             "DWORD F(DWORD a0);")  # unchanged

    def test_methods_alone_never_promotes(self):
        with tempfile.TemporaryDirectory() as d:
            base = {"a.dll": {
                "F": {"prototype": "DWORD F(DWORD a0);",
                      "sig_confidence": "low", "sig_evidence": [],
                      "sig_source": "inferred"}}}
            linked = {"entries": [
                {"module": "a.dll", "export": "F",
                 "clue_weight_total": 0.0, "status": "insufficient"}],
                      "candidates": []}
            ev = {"retypd": {"a.dll!F": {"weight": 1.0, "verdicts": {
                "0": {"kind": "ptr32", "type": "LPVOID"}},
                "conflicts": []}},
                  "argxtract": {"a.dll!F": {"weight": 0.0, "verdicts": {}}}}
            M.BASE = self._write(d, "base.json", base)
            M.LINKED_ALL = self._write(d, "linked.json", linked)
            M.IA_CAND = self._write(d, "ia.json",
                                    {"candidates": [], "supporting_only": []})
            M.ML_CAND = self._write(d, "ml.json",
                                    {"candidates": [],
                                     "ml_high_confidence_targets": []})
            out = os.path.join(d, "cand.json")
            res = M.build_candidates(self._write(d, "ev.json", ev), out)
            self.assertEqual(res["n_candidates"], 0)

    def test_none_tier_never_promoted(self):
        with tempfile.TemporaryDirectory() as d:
            base = {"a.dll": {
                "F": {"prototype": "void *F(void);",
                      "sig_confidence": "none", "sig_evidence": [],
                      "sig_source": "unknown"}}}
            linked = {"entries": [
                {"module": "a.dll", "export": "F",
                 "clue_weight_total": 1.5, "status": "near_miss"}],
                      "candidates": []}
            ev = {"retypd": {"a.dll!F": {"weight": 1.0, "verdicts": {
                "0": {"kind": "ptr32", "type": "LPVOID"}},
                "conflicts": []}},
                  "argxtract": {"a.dll!F": {"weight": 0.0, "verdicts": {}}}}
            M.BASE = self._write(d, "base.json", base)
            M.LINKED_ALL = self._write(d, "linked.json", linked)
            M.IA_CAND = self._write(d, "ia.json",
                                    {"candidates": [], "supporting_only": []})
            M.ML_CAND = self._write(d, "ml.json",
                                    {"candidates": [],
                                     "ml_high_confidence_targets": []})
            out = os.path.join(d, "cand.json")
            res = M.build_candidates(self._write(d, "ev.json", ev), out)
            self.assertEqual(res["n_candidates"], 0)


class TestHelpers(unittest.TestCase):
    def test_mem_size(self):
        self.assertEqual(M._mem_size("ldrb"), 8)
        self.assertEqual(M._mem_size("strh"), 16)
        self.assertEqual(M._mem_size("ldr"), 32)
        self.assertIsNone(M._mem_size("mov"))

    def test_sp_imm_hex(self):
        self.assertEqual(M._sp_imm("r3, [sp, #0x14]"), 20)
        self.assertEqual(M._sp_imm("r3, [sp, #4]"), 4)
        self.assertEqual(M._sp_imm("r3, [sp]"), 0)
        self.assertIsNone(M._sp_imm("r3, [r0, #4]"))

    def test_mem_offset_hex(self):
        self.assertEqual(M._mem_offset("r3, [r0, #0x10]"), 16)
        self.assertEqual(M._mem_offset("r3, [r0]"), 0)
        self.assertIsNone(M._mem_offset("r3, [r0, r1]"))


if __name__ == "__main__":
    unittest.main()
