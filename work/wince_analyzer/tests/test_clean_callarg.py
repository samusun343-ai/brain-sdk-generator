"""Tests for the callarg-ptr cleanup consumer (work/inference/clean_callarg.py).

The consumer strips the dict-laundered `callarg-ptr:TYPE` evidence tags
from inference-v4.1-ir.json (78 records, 88 instances) into
inference-v4.1-clean.json, re-derives the 41 matching prototypes from
device evidence alone, and re-evaluates confidence by replaying the
pipeline stages minus the laundered clue.

These tests pin the rules with synthetic fixtures only -- no device
data, no dictionary content -- plus the output file's invariants:
- parse_prototype / param_type / downgrade_tags round-trips;
- type_clues counts kind-neutral callarg but never callarg-ptr:*
  (unless the replay-validation flag is set);
- replay_move / replay_context_final reproduce the phase-1/2 move
  rules (none->medium needs >= 2 clues, low->medium needs >= 1);
- ptr_evidence_for_position earns void* only from body deref or an
  address-kind caller setup with mode agreement -- never from
  const:0, never from Ghidra, never without mode agreement;
- the output file's invariants: 151 modules / 7,503 records, the
  7,425 non-78 records byte-identical to v4.1-ir, zero callarg-ptr: /
  v3:dict-confirmed / dict: / documented_prototype / sigdb anywhere,
  arity and return type unchanged for all 78, exactly 20
  medium->low downgrades, exactly 41 prototypes changed (2 void*).
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))

import clean_callarg as M  # noqa: E402

WORK = os.path.join(os.path.dirname(__file__), "..", "..")
INF = os.path.join(WORK, "inference")


def _load(name):
    with open(os.path.join(INF, name)) as f:
        return json.load(f)


class TestPrototypeHelpers(unittest.TestCase):
    def test_parse_prototype_plain(self):
        self.assertEqual(
            M.parse_prototype("BOOL F(LPCRITICAL_SECTION a0);"),
            ("BOOL", "F", ["LPCRITICAL_SECTION a0"]))

    def test_parse_prototype_void(self):
        self.assertEqual(
            M.parse_prototype("HANDLE GetProcessHeap(void);"),
            ("HANDLE", "GetProcessHeap", []))

    def test_parse_prototype_pointer_return(self):
        ret, name, params = M.parse_prototype(
            "LPVOID PathFileExistsW(LPCWSTR a0);")
        self.assertEqual((ret, name, params),
                         ("LPVOID", "PathFileExistsW", ["LPCWSTR a0"]))

    def test_parse_prototype_unparseable(self):
        self.assertIsNone(M.parse_prototype("not a prototype"))
        self.assertIsNone(M.parse_prototype(None))

    def test_param_type(self):
        self.assertEqual(M.param_type("LPCRITICAL_SECTION a0"),
                         "LPCRITICAL_SECTION")
        self.assertEqual(M.param_type("DWORD a1"), "DWORD")
        # '*' is spaced by the tokenizer, so a glued pointer type
        # comes back spaced -- the function is only used to match
        # dict spellings, never to re-emit them.
        self.assertEqual(M.param_type("LPVOID *ppv"), "LPVOID *")
        self.assertEqual(M.param_type("..."), "...")

    def test_argc_of(self):
        self.assertEqual(M.argc_of("DWORD F(DWORD a0, DWORD a1);"), 2)
        self.assertEqual(M.argc_of("DWORD F(void);"), 0)
        self.assertIsNone(M.argc_of("garbage"))


class TestDowngradeTags(unittest.TestCase):
    def test_downgrade_strips_type_leaves_callarg(self):
        tags, n = M.downgrade_tags(
            ["owncode:prologue-1args",
             "ir:context-dataflow-r0-callarg",
             "ir:context-dataflow-r0-callarg-ptr:HANDLE",
             "ghidra:agree"])
        self.assertEqual(n, 1)
        self.assertEqual(tags, ["owncode:prologue-1args",
                                "ir:context-dataflow-r0-callarg",
                                "ghidra:agree"])

    def test_downgrade_ptr_first_still_dedups(self):
        # Some records list the ptr tag before the plain tag; the
        # downgraded tag keeps the FIRST occurrence position.
        tags, n = M.downgrade_tags(
            ["ir:context-dataflow-r0-callarg-ptr:HANDLE",
             "ir:context-dataflow-r0-callarg"])
        self.assertEqual(n, 1)
        self.assertEqual(tags, ["ir:context-dataflow-r0-callarg"])

    def test_downgrade_multiple_regs(self):
        tags, n = M.downgrade_tags(
            ["ir:context-dataflow-r0-callarg-ptr:HKEY",
             "ir:context-dataflow-r0-callarg",
             "ir:context-dataflow-r1-callarg-ptr:LPCWSTR",
             "ir:context-dataflow-r1-callarg"])
        self.assertEqual(n, 2)
        self.assertEqual(tags, ["ir:context-dataflow-r0-callarg",
                                "ir:context-dataflow-r1-callarg"])

    def test_downgrade_leaves_other_tags_alone(self):
        tags, n = M.downgrade_tags(["ghidra:ptr-arg",
                                    "ir:context-caller-r0-strptr:1"])
        self.assertEqual(n, 0)
        self.assertEqual(tags, ["ghidra:ptr-arg",
                                "ir:context-caller-r0-strptr:1"])


class TestClueCounting(unittest.TestCase):
    def test_callarg_ptr_never_counts(self):
        ae = {"r0": ["callarg", "callarg-ptr:HANDLE"]}
        self.assertEqual(M.type_clues(ae), 1)  # callarg only
        # The replay-validation flag counts it (original behaviour).
        self.assertEqual(M.type_clues(ae, count_callarg_ptr=True), 2)

    def test_deref_read_arith_count(self):
        ae = {"r0": ["deref", "read"], "r1": ["arith"], "r2": ["read"]}
        self.assertEqual(M.type_clues(ae), 2)  # deref + arith; read is not a clue

    def test_empty_evidence_counts_zero(self):
        self.assertEqual(M.type_clues({}), 0)
        self.assertEqual(M.type_clues({"r0": ["read"]}), 0)


class TestReplayMove(unittest.TestCase):
    def test_none_needs_two_clues(self):
        ae = {"r0": ["callarg"]}
        self.assertEqual(
            M.replay_move("none", ae, 1, False), ("none->low", "low"))
        ae2 = {"r0": ["callarg"], "r1": ["callarg"]}
        self.assertEqual(
            M.replay_move("none", ae2, 2, False), ("none->medium", "medium"))

    def test_none_medium_collapses_without_ptr_clue(self):
        # The exact shape of the 20 downgrades: 2 clues with the
        # laundered kind, 1 without -> none->medium becomes none->low.
        ae = {"r0": ["callarg", "callarg-ptr:HANDLE"]}
        self.assertEqual(
            M.replay_move("none", ae, 1, True), ("none->medium", "medium"))
        self.assertEqual(
            M.replay_move("none", ae, 1, False), ("none->low", "low"))

    def test_low_needs_one_clue(self):
        ae = {"r0": ["callarg"]}
        self.assertEqual(
            M.replay_move("low", ae, 1, False), ("low->medium", "medium"))
        self.assertEqual(
            M.replay_move("low", {"r0": ["read"]}, 1, False),
            ("unchanged", "low"))

    def test_medium_never_moves(self):
        ae = {"r0": ["callarg", "callarg-ptr:HANDLE"]}
        self.assertEqual(
            M.replay_move("medium", ae, 1, False), ("unchanged", "medium"))


class TestReplayContext(unittest.TestCase):
    def _rec(self, nps, setup, retuse, capstone):
        return {"context": {"nargs_per_site": nps,
                            "arg_setup": setup,
                            "retuse": retuse},
                "ir": {"nargs_capstone": capstone},
                "move_alone": "unchanged"}

    def test_no_callers_leaves_after_conf(self):
        rec = self._rec([], {}, {}, 2)
        self.assertEqual(M.replay_context_final("none", "medium", rec),
                         ("medium", "unchanged"))

    def test_none_mode_ge_2_is_medium(self):
        # Caller argc agreement alone (mode >= 2) is medium even with
        # zero pointer-kind type hits -- the EngFreeMem shape.
        rec = self._rec([4, 4, 4], {}, {}, 4)
        self.assertEqual(M.replay_context_final("none", "low", rec),
                         ("medium", "none->medium"))

    def test_none_two_type_hits_is_medium(self):
        # A stackptr caller + a nullcmp retuse -- the PathFileExistsW shape.
        rec = self._rec([1, 1, 1], {"r0": {"stackptr": 1}},
                        {"nullcmp": 3}, 1)
        self.assertEqual(M.replay_context_final("none", "low", rec),
                         ("medium", "none->medium"))

    def test_none_one_hit_one_site_is_low(self):
        rec = self._rec([1], {"r0": {"unknown": 1}}, {}, 1)
        self.assertEqual(M.replay_context_final("none", "low", rec),
                         ("low", "none->low"))

    def test_low_mode_agree_plus_hit_is_medium(self):
        rec = self._rec([2, 2], {"r0": {"strptr": 1}}, {}, 2)
        self.assertEqual(M.replay_context_final("low", "low", rec),
                         ("medium", "low->medium"))

    def test_low_mode_disagree_leaves_after_conf(self):
        rec = self._rec([4, 4], {"r0": {"strptr": 1}}, {}, 2)
        self.assertEqual(M.replay_context_final("low", "low", rec),
                         ("low", "unchanged"))


class TestPtrEvidence(unittest.TestCase):
    def _rec(self, ae, setup, mode, lifted):
        return {"ir": {"arg_evidence": ae},
                "context": {"arg_setup": setup,
                            "nargs_context": mode,
                            "n_caller_sites_lifted": lifted}}

    def test_body_deref_earns_voidptr(self):
        rec = self._rec({"r0": ["deref", "read"]}, {}, None, 0)
        ty, _ = M.ptr_evidence_for_position(rec, "r0", 1)
        self.assertEqual(ty, "void*")

    def test_caller_strptr_mode_agree_earns_voidptr(self):
        rec = self._rec({"r0": ["callarg"]},
                        {"r0": {"strptr": 1}}, 1, 1)
        ty, _ = M.ptr_evidence_for_position(rec, "r0", 1)
        self.assertEqual(ty, "void*")

    def test_caller_stackptr_one_of_three_earns_voidptr(self):
        # PathFileExistsW shape: 1 stackptr site of 3, mode agrees.
        rec = self._rec({"r0": ["callarg"]},
                        {"r0": {"unknown": 1, "arith": 1, "stackptr": 1}},
                        1, 3)
        ty, _ = M.ptr_evidence_for_position(rec, "r0", 1)
        self.assertEqual(ty, "void*")

    def test_no_callers_earns_nothing(self):
        rec = self._rec({"r0": ["callarg"]}, {}, None, 0)
        ty, why = M.ptr_evidence_for_position(rec, "r0", 1)
        self.assertIsNone(ty)
        self.assertIn("no callers", why)

    def test_mode_disagree_earns_nothing(self):
        rec = self._rec({"r0": ["callarg"]},
                        {"r0": {"strptr": 2}}, 4, 3)
        ty, _ = M.ptr_evidence_for_position(rec, "r0", 3)
        self.assertIsNone(ty)

    def test_load_unknown_arg_earn_nothing(self):
        rec = self._rec({"r0": ["callarg"]},
                        {"r0": {"load": 1, "unknown": 1}}, 4, 2)
        ty, _ = M.ptr_evidence_for_position(rec, "r0", 4)
        self.assertIsNone(ty)

    def test_globalptr_needs_two_sites(self):
        rec = self._rec({"r0": ["callarg"]},
                        {"r0": {"globalptr": 1}}, 1, 1)
        ty, _ = M.ptr_evidence_for_position(rec, "r0", 1)
        self.assertIsNone(ty)
        rec2 = self._rec({"r0": ["callarg"]},
                         {"r0": {"globalptr": 2}}, 1, 2)
        ty2, _ = M.ptr_evidence_for_position(rec2, "r0", 1)
        self.assertEqual(ty2, "void*")

    def test_const0_never_earns_voidptr(self):
        # const:0 is not in any pointer-kind set, by rule.
        rec = self._rec({"r0": ["callarg"]},
                        {"r0": {"const:0": 3}}, 1, 3)
        ty, _ = M.ptr_evidence_for_position(rec, "r0", 1)
        self.assertIsNone(ty)


class TestOutputInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v41ir = _load("inference-v4.1-ir.json")
        cls.out = _load("inference-v4.1-clean.json")
        cls.detail = _load("clean-callarg-detail.json")
        cls.tset = {(e["module"], e["export"])
                    for e in cls.detail["entries"]}

    def test_shape(self):
        self.assertEqual(len(self.out), 151)
        self.assertEqual(sum(len(t) for t in self.out.values()), 7503)

    def test_targets_are_78(self):
        self.assertEqual(len(self.tset), 78)

    def test_non_78_byte_identical(self):
        for mod, tab in self.v41ir.items():
            for name, ent in tab.items():
                if (mod, name) in self.tset:
                    continue
                self.assertEqual(
                    json.dumps(self.out[mod][name], indent=1),
                    json.dumps(ent, indent=1), (mod, name))

    def test_no_forbidden_markers_anywhere(self):
        blob = json.dumps(self.out)
        self.assertNotIn("callarg-ptr:", blob)
        self.assertNotIn("v3:dict-confirmed", blob)
        self.assertNotIn("dict:", blob)
        self.assertNotIn("documented_prototype", blob)
        self.assertNotIn("sigdb", blob)

    def test_only_78_records_changed(self):
        changed = [(m, n) for m, tab in self.v41ir.items()
                   for n in tab if self.out[m][n] != self.v41ir[m][n]]
        self.assertEqual(len(changed), 78)
        self.assertEqual(set(changed), self.tset)

    def test_arity_and_return_never_change(self):
        for mod, name in self.tset:
            self.assertEqual(M.argc_of(self.out[mod][name]["prototype"]),
                             M.argc_of(
                                 self.v41ir[mod][name]["prototype"]),
                             (mod, name))
            self.assertEqual(
                M.parse_prototype(
                    self.out[mod][name]["prototype"])[0],
                M.parse_prototype(
                    self.v41ir[mod][name]["prototype"])[0],
                (mod, name))

    def test_confidence_moves_are_exactly_20_medium_to_low(self):
        moves = [(m, n) for m, n in self.tset
                 if self.out[m][n]["sig_confidence"]
                 != self.v41ir[m][n]["sig_confidence"]]
        self.assertEqual(len(moves), 20)
        for mod, name in moves:
            self.assertEqual(
                self.v41ir[mod][name]["sig_confidence"], "medium",
                (mod, name))
            self.assertEqual(
                self.out[mod][name]["sig_confidence"], "low", (mod, name))

    def test_confidence_distribution(self):
        conf = {}
        for tab in self.out.values():
            for e in tab.values():
                conf[e["sig_confidence"]] = \
                    conf.get(e["sig_confidence"], 0) + 1
        self.assertEqual(conf, {"high": 246, "medium": 5463,
                                "low": 764, "none": 1030})

    def test_prototypes_changed_are_exactly_41_with_2_voidptr(self):
        changed = [(m, n) for m, n in self.tset
                   if self.out[m][n]["prototype"]
                   != self.v41ir[m][n]["prototype"]]
        self.assertEqual(len(changed), 41)
        n_void = sum(self.out[m][n]["prototype"].count("void*")
                     for m, n in changed)
        self.assertEqual(n_void, 2)
        # The two void* adoptions are the only ones with device
        # pointer evidence: PathFileExistsW and I2COpenHandle.
        self.assertIn(("shcore.dll", "PathFileExistsW"), changed)
        self.assertIn(("i2csdk.dll", "I2COpenHandle"), changed)
        self.assertEqual(
            self.out["shcore.dll"]["PathFileExistsW"]["prototype"],
            "LPVOID PathFileExistsW(void* a0);")
        self.assertEqual(
            self.out["i2csdk.dll"]["I2COpenHandle"]["prototype"],
            "HANDLE I2COpenHandle(void* a0);")

    def test_new_param_vocabulary(self):
        # Every re-derived param is DWORD aN or void* aN; no dict
        # spelling survives in any of the 78 prototypes.
        for mod, name in self.tset:
            _, _, params = M.parse_prototype(
                self.out[mod][name]["prototype"])
            for p in params:
                if p == "...":
                    continue
                self.assertRegex(p, r"^(DWORD|void\*) a\d+$", (mod, name, p))

    def test_detail_covers_all_78_and_matches_output(self):
        self.assertEqual(len(self.detail["entries"]), 78)
        for e in self.detail["entries"]:
            ent = self.out[e["module"]][e["export"]]
            self.assertEqual(ent["prototype"], e["new_prototype"])
            self.assertEqual(ent["sig_confidence"], e["new_confidence"])
            self.assertEqual(ent["sig_evidence"], e["new_tags"])

    def test_summary_counts(self):
        s = self.detail["summary"]
        self.assertEqual(s["counts"]["records"], 78)
        self.assertEqual(s["counts"]["tags-downgraded"], 88)
        self.assertEqual(s["counts"]["matching-prototype"], 41)
        self.assertEqual(s["counts"]["prototype-changed"], 41)
        self.assertEqual(s["counts"]["void*-adopted"], 2)
        self.assertEqual(s["counts"]["dword-placeholder"], 41)
        self.assertEqual(s["counts"]["conf-medium->low"], 20)
        self.assertEqual(s["by_confidence"]["medium"], 5463)
        self.assertEqual(s["by_confidence"]["low"], 764)
        self.assertEqual(s["usable_n"], 5709)
        self.assertEqual(s["usable_share"], 0.7609)


if __name__ == "__main__":
    unittest.main()
