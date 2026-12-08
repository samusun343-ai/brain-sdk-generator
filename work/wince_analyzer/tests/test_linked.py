"""Tests for the linked (joint) inference engine (round 3).

All module / export names here are invented (TestAlpha, TestBeta,
...); all records are hand-built synthetic inference entries.
Nothing comes from any device image. The tests pin the layered
design (see work/inference/round3-linked-engine-design.md):

- layer 1 scores per-export evidence as type clues, with conflict
  cancellation, the thunk carve-out, and no credit for bare reads
  or for Ghidra tags;
- layer 2 propagates kinds across call edges (return-forward,
  caller null-check of the return, caller-arg passthrough capped
  at one weak clue per record);
- layer 3 transfers a family / twin shape only when the record's
  own measured argument count and return class agree, and never
  counts family + twin twice;
- promotion needs >= 2.0 clue-weight with linked evidence
  decisive, at least one strong clue, and argument evidence;
- nothing is demoted, nothing rises above medium, excluded
  exports are untouched, and layer 4 (archive) is a reserved slot
  that is never loaded.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract import linked as L  # noqa: E402


def rec(proto, conf, evidence, source="inferred"):
    return {"prototype": proto, "sig_confidence": conf,
            "sig_source": source, "sig_evidence": list(evidence)}


class TestLayer1(unittest.TestCase):
    def test_no_retval_counts_as_void(self):
        clues, conflict = L.l1_type_clues(
            rec("void TestA(DWORD a0);", "low",
                ["owncode:prologue-1args", "owncode:no-retval"]))
        self.assertEqual(clues, {("ret", "void"): 1.0})
        self.assertFalse(conflict)

    def test_thunk_no_retval_does_not_count(self):
        # A thunk's body is a jump; no return-value write in the
        # thunk says nothing about the real function.
        clues, conflict = L.l1_type_clues(
            rec("DWORD TestA(void);", "low",
                ["owncode:thunk-kernel", "owncode:no-retval",
                 "callsites:1-noargc"]))
        self.assertEqual(clues, {})
        self.assertFalse(conflict)

    def test_contradictory_return_clues_cancel(self):
        # own code says void, callers check the return against
        # NULL: one aspect, two answers -> the aspect is unresolved.
        clues, conflict = L.l1_type_clues(
            rec("DWORD TestA(DWORD a0);", "low",
                ["owncode:no-retval", "retval:checked-null"]))
        self.assertTrue(conflict)
        self.assertEqual(clues, {})

    def test_bare_reads_are_not_type_clues(self):
        clues, _ = L.l1_type_clues(
            rec("DWORD TestA(DWORD a0, DWORD a1);", "low",
                ["ir:function-dataflow-r0-read",
                 "ir:function-dataflow-r1-read"]))
        self.assertEqual(clues, {})

    def test_deref_and_nullcmp_are_pointer_clues(self):
        clues, _ = L.l1_type_clues(
            rec("DWORD TestA(DWORD a0, DWORD a1);", "low",
                ["ir:function-dataflow-r0-deref",
                 "ir:function-dataflow-r1-nullcmp"]))
        self.assertEqual(clues, {("arg0", "ptr"): 1.0,
                                 ("arg1", "nullable-ptr"): 1.0})

    def test_pointer_vs_numeric_on_same_arg_conflicts(self):
        clues, conflict = L.l1_type_clues(
            rec("DWORD TestA(DWORD a0);", "low",
                ["ir:function-dataflow-r0-deref",
                 "ir:function-dataflow-r0-arith"]))
        self.assertTrue(conflict)
        self.assertEqual(clues, {})

    def test_arith_is_a_weak_numeric_clue(self):
        clues, _ = L.l1_type_clues(
            rec("DWORD TestA(DWORD a0);", "low",
                ["ir:function-dataflow-r0-arith"]))
        self.assertEqual(clues, {("arg0", "numeric"): 0.5})

    def test_ghidra_tags_never_count(self):
        clues, _ = L.l1_type_clues(
            rec("DWORD TestA(DWORD a0);", "low",
                ["ghidra:agree", "ghidra:name-matched",
                 "ghidra:ptr-arg", "debug:pdb-path"]))
        self.assertEqual(clues, {})

    def test_retval_const_is_a_return_clue(self):
        clues, _ = L.l1_type_clues(
            rec("DWORD TestA(void);", "low",
                ["ir:function-retval-written:const:0,const:1"]))
        self.assertEqual(clues, {("ret", "const"): 1.0})


class TestLayer2(unittest.TestCase):
    def _index(self, target_conf="medium", target_proto=None):
        target_proto = target_proto or "char * TestTarget(DWORD a0);"
        return {
            ("testalpha.dll", "TestTarget"):
                rec(target_proto, target_conf, []),
            ("testalpha.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "low",
                    ["ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget",
                     "ir:context-caller-r0-arg:1"]),
        }

    def test_ret_forward_to_known_export_is_strong(self):
        index = self._index()
        clues = L.l2_clues(("testalpha.dll", "TestWrapper"),
                           index[("testalpha.dll", "TestWrapper")],
                           index, {})
        kinds = {(c["kind"], c["weight"]) for c in clues}
        self.assertIn(("ret-fwd", 1.0), kinds)

    def test_ret_forward_to_low_export_does_not_count(self):
        index = self._index(target_conf="low")
        clues = L.l2_clues(("testalpha.dll", "TestWrapper"),
                           index[("testalpha.dll", "TestWrapper")],
                           index, {})
        self.assertFalse(any(c["kind"] == "ret-fwd" for c in clues))

    def test_ret_forward_to_unresolved_target_does_not_count(self):
        index = {
            ("testalpha.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "low",
                    ["ir:function-retval-written:call:"
                     "TESTALPHA.dll!NoSuchExport"]),
        }
        clues = L.l2_clues(("testalpha.dll", "TestWrapper"),
                           index[("testalpha.dll", "TestWrapper")],
                           index, {})
        self.assertEqual(clues, [])

    def test_mixed_retval_writers_are_not_a_pure_forward(self):
        index = {
            ("testalpha.dll", "TestTarget"):
                rec("char * TestTarget(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "low",
                    ["ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget,load"]),
        }
        clues = L.l2_clues(("testalpha.dll", "TestWrapper"),
                           index[("testalpha.dll", "TestWrapper")],
                           index, {})
        self.assertFalse(any(c["kind"] == "ret-fwd" for c in clues))

    def test_ret_forward_incompatible_with_l1_void_is_dropped(self):
        index = {
            ("testalpha.dll", "TestTarget"):
                rec("BOOL TestTarget(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "low",
                    ["owncode:no-retval",
                     "ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget"]),
        }
        clues = L.l2_clues(("testalpha.dll", "TestWrapper"),
                           index[("testalpha.dll", "TestWrapper")],
                           index, {})
        self.assertFalse(any(c["kind"] == "ret-fwd" for c in clues))

    def test_unclassifiable_return_type_never_vetoes(self):
        # WSAEVENT is a handle typedef the SDK type list does not
        # name, so _ret_class would call it an integer and a
        # forward to a HANDLE export would look like a mismatch.
        # An unclassifiable type is a wildcard, never a veto.
        index = {
            ("testalpha.dll", "TestTarget"):
                rec("HANDLE TestTarget(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWrapper"):
                rec("WSAEVENT TestWrapper(void);", "low",
                    ["retval:checked-null",
                     "ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget"]),
        }
        clues = L.l2_clues(("testalpha.dll", "TestWrapper"),
                           index[("testalpha.dll", "TestWrapper")],
                           index, {})
        self.assertIn(("ret-fwd", 1.0),
                      {(c["kind"], c["weight"]) for c in clues})

    def test_ret_forward_to_void_is_a_void_clue(self):
        index = {
            ("testalpha.dll", "TestTarget"):
                rec("void TestTarget(void* a0);", "high", []),
            ("testalpha.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "low",
                    ["ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget"]),
        }
        clues = L.l2_clues(("testalpha.dll", "TestWrapper"),
                           index[("testalpha.dll", "TestWrapper")],
                           index, {})
        self.assertIn(("ret-fwd", 1.0),
                      {(c["kind"], c["weight"]) for c in clues})

    def test_caller_arg_capped_at_one_weak_clue(self):
        # Four positions of caller-arg forwarding come from the
        # same call sites: one observation, not four clues.
        index = {
            ("testalpha.dll", "TestFn"):
                rec("DWORD TestFn(DWORD a0, DWORD a1, DWORD a2, "
                    "DWORD a3);", "low",
                    ["ir:context-caller-r0-arg:1",
                     "ir:context-caller-r1-arg:2",
                     "ir:context-caller-r2-arg:1",
                     "ir:context-caller-r3-arg:1"]),
        }
        clues = L.l2_clues(("testalpha.dll", "TestFn"),
                           index[("testalpha.dll", "TestFn")],
                           index, {})
        caller = [c for c in clues if c["kind"] == "caller-arg"]
        self.assertEqual(len(caller), 1)
        self.assertEqual(caller[0]["weight"], 0.5)
        self.assertEqual(sum(c["weight"] for c in clues), 0.5)

    def test_retuse_nullcmp_counts_unless_l1_already_has_it(self):
        index = {
            ("testalpha.dll", "TestFn"):
                rec("DWORD TestFn(DWORD a0);", "low",
                    ["ir:context-retuse-nullcmp:2"]),
        }
        clues = L.l2_clues(("testalpha.dll", "TestFn"),
                           index[("testalpha.dll", "TestFn")],
                           index, {})
        self.assertEqual(
            [(c["kind"], c["weight"]) for c in clues],
            [("retuse-nullcmp", 1.0)])
        # Same observation via the capstone backend: one clue total.
        index[("testalpha.dll", "TestFn")] = rec(
            "DWORD TestFn(DWORD a0);", "low",
            ["retval:checked-null", "ir:context-retuse-nullcmp:2"])
        clues = L.l2_clues(("testalpha.dll", "TestFn"),
                           index[("testalpha.dll", "TestFn")],
                           index, {})
        self.assertEqual(clues, [])

    def test_resolve_target_by_ordinal(self):
        ordinal_map = {"testalpha.dll": {"7": "TestTarget"}}
        self.assertEqual(
            L.resolve_target("TESTALPHA.dll!#7", ordinal_map),
            ("testalpha.dll", "TestTarget"))
        self.assertEqual(
            L.resolve_target("TESTALPHA.dll!TestTarget", ordinal_map),
            ("testalpha.dll", "TestTarget"))
        self.assertIsNone(L.resolve_target("TESTALPHA.dll!#99",
                                           ordinal_map))


class TestLayer3(unittest.TestCase):
    def _family_index(self):
        # Four TestWidget* members in one module, three medium
        # sharing one shape; one low member to test.
        index = {}
        for name, conf, proto in [
                ("TestWidgetCreate", "medium",
                 "HANDLE TestWidgetCreate(DWORD a0);"),
                ("TestWidgetOpen", "medium",
                 "HANDLE TestWidgetOpen(DWORD a0);"),
                ("TestWidgetClone", "medium",
                 "HANDLE TestWidgetClone(DWORD a0);"),
                ("TestWidgetDelete", "high",
                 "void TestWidgetDelete(DWORD a0);"),
                ("TestWidgetQuery", "low",
                 "DWORD TestWidgetQuery(DWORD a0);"),
                ("TestOtherFn", "medium",
                 "DWORD TestOtherFn(DWORD a0, DWORD a1);")]:
            index[("testalpha.dll", name)] = rec(proto, conf, [])
        return index

    def test_family_shape_transfers_when_guards_pass(self):
        index = self._family_index()
        fam = L.build_family_index(index)
        self.assertIn(("testalpha.dll", "test_widget"), fam)
        clue = L.l3_clue(("testalpha.dll", "TestWidgetQuery"),
                         index[("testalpha.dll", "TestWidgetQuery")],
                         index, fam)
        self.assertIsNotNone(clue)
        self.assertEqual(clue["kind"], "family")
        # HANDLE return is a specific type: strong clue.
        self.assertEqual(clue["weight"], 1.0)

    def test_family_needs_three_known_sharing_a_shape(self):
        index = {}
        for name, conf, proto in [
                ("TestWidgetCreate", "medium",
                 "HANDLE TestWidgetCreate(DWORD a0);"),
                ("TestWidgetOpen", "medium",
                 "DWORD TestWidgetOpen(DWORD a0, DWORD a1);"),
                ("TestWidgetClone", "low",
                 "DWORD TestWidgetClone(DWORD a0);"),
                ("TestWidgetDelete", "low",
                 "DWORD TestWidgetDelete(DWORD a0);")]:
            index[("testalpha.dll", name)] = rec(proto, conf, [])
        fam = L.build_family_index(index)
        self.assertNotIn(("testalpha.dll", "test_widget"), fam)

    def test_family_blocked_by_argc_mismatch(self):
        index = self._family_index()
        fam = L.build_family_index(index)
        index[("testalpha.dll", "TestWidgetQuery")] = rec(
            "DWORD TestWidgetQuery(DWORD a0, DWORD a1);", "low",
            ["owncode:prologue-2args"])
        clue = L.l3_clue(("testalpha.dll", "TestWidgetQuery"),
                         index[("testalpha.dll", "TestWidgetQuery")],
                         index, fam)
        self.assertIsNone(clue)

    def test_vendor_prefix_group_with_diverse_shapes_is_not_a_family(
            self):
        # Every export shares one vendor prefix, but the members
        # do not share one signature shape, so no family forms:
        # a prefix alone is not a family.
        index = {}
        for name, conf, proto in [
                ("TestAbcOne", "medium", "DWORD TestAbcOne(void);"),
                ("TestAbcTwo", "medium", "DWORD TestAbcTwo(DWORD a0);"),
                ("TestAbcThree", "medium",
                 "DWORD TestAbcThree(DWORD a0, DWORD a1);"),
                ("TestAbcFour", "low", "DWORD TestAbcFour(DWORD a0);")]:
            index[("testalpha.dll", name)] = rec(proto, conf, [])
        fam = L.build_family_index(index)
        self.assertNotIn(("testalpha.dll", "test_abc"), fam)

    def test_twin_transfers_shape(self):
        index = {
            ("testalpha.dll", "TestShared"): rec(
                "DWORD TestShared(DWORD a0);", "low",
                ["owncode:prologue-1args"]),
            ("testbeta.dll", "TestShared"): rec(
                "HANDLE TestShared(DWORD a0);", "medium",
                ["owncode:prologue-1args", "callsites:3-agree"]),
        }
        fam = L.build_family_index(index)
        clue = L.l3_clue(("testalpha.dll", "TestShared"),
                         index[("testalpha.dll", "TestShared")],
                         index, fam)
        self.assertIsNotNone(clue)
        self.assertEqual(clue["kind"], "twin")
        self.assertEqual(clue["weight"], 1.0)

    def test_name_matched_only_twin_is_not_usable(self):
        index = {
            ("testalpha.dll", "TestShared"): rec(
                "DWORD TestShared(DWORD a0);", "low",
                ["owncode:prologue-1args"]),
            ("testbeta.dll", "TestShared"): rec(
                "HANDLE TestShared(DWORD a0);", "medium",
                ["ghidra:agree", "ghidra:name-matched",
                 "confidence-basis:name-matched"]),
        }
        fam = L.build_family_index(index)
        clue = L.l3_clue(("testalpha.dll", "TestShared"),
                         index[("testalpha.dll", "TestShared")],
                         index, fam)
        self.assertIsNone(clue)

    def test_family_and_twin_count_once(self):
        # A record with both a solid family and a solid twin gets
        # one layer-3 clue, not two.
        index = self._family_index()
        index[("testbeta.dll", "TestWidgetQuery")] = rec(
            "HANDLE TestWidgetQuery(DWORD a0);", "medium",
            ["owncode:prologue-1args", "callsites:3-agree"])
        fam = L.build_family_index(index)
        clue = L.l3_clue(("testalpha.dll", "TestWidgetQuery"),
                         index[("testalpha.dll", "TestWidgetQuery")],
                         index, fam)
        self.assertIsNotNone(clue)
        self.assertEqual(clue["weight"], 1.0)


class TestOwnDwordArgc(unittest.TestCase):
    def test_callsites_agree_count_is_not_an_argc(self):
        # Regression: linked._own_dword_argc used to read the N in
        # ``callsites:N-agree`` as an argument count, but infer.py
        # writes N as the NUMBER of agreeing call sites, not the
        # argc they agree on. A record with three agreeing sites
        # and a 1-arg prototype must measure None, not 3.
        self.assertIsNone(L._own_dword_argc(
            rec("DWORD TestA(DWORD a0);", "low",
                ["callsites:3-agree"])))
        self.assertIsNone(L._own_dword_argc(
            rec("DWORD TestA(DWORD a0, DWORD a1);", "low",
                ["nand:callsites:5-agree"])))

    def test_prologue_still_measures_argc(self):
        self.assertEqual(1, L._own_dword_argc(
            rec("DWORD TestA(DWORD a0);", "low",
                ["owncode:prologue-1args", "callsites:3-agree"])))
        self.assertEqual(0, L._own_dword_argc(
            rec("DWORD TestA(void);", "low",
                ["owncode:prologue-0args"])))

    def test_shape_guard_not_refused_by_site_count(self):
        # The guard must not refuse a 1-arg twin shape for a
        # 1-arg record just because 3 sites agree on that 1 arg.
        l1, _conflict = L.l1_type_clues(
            rec("DWORD TestA(DWORD a0);", "low",
                ["callsites:3-agree"]))
        self.assertIsNone(L._shape_guard_reason(
            rec("DWORD TestA(DWORD a0);", "low",
                ["callsites:3-agree"]), 1, "DWORD", l1))


class TestEvaluate(unittest.TestCase):
    def _index(self):
        # TestWrapper: ret-fwd to a known char* export (1.0) +
        # caller-arg (0.5) + twin shape (0.5) = 2.0, decisive.
        return {
            ("testalpha.dll", "TestTarget"):
                rec("char * TestTarget(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "low",
                    ["ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget",
                     "ir:context-caller-r0-arg:1"]),
            ("testbeta.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "medium",
                    ["owncode:prologue-1args", "callsites:3-agree"]),
            ("testalpha.dll", "TestSolid"):
                rec("DWORD TestSolid(DWORD a0);", "medium",
                    ["owncode:prologue-1args", "callsites:5-agree"]),
            ("testalpha.dll", "TestL1Only"):
                rec("DWORD TestL1Only(DWORD a0);", "low",
                    ["owncode:no-retval",
                     "ir:function-dataflow-r0-deref"]),
            ("testalpha.dll", "TestRetOnly"):
                rec("DWORD TestRetOnly(void);", "low",
                    ["retval:checked-null",
                     "ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget"]),
            ("testalpha.dll", "TestSplit"):
                rec("DWORD TestSplit(DWORD a0);", "low",
                    ["callsites:3-split",
                     "ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget",
                     "ir:context-caller-r0-arg:1"]),
        }

    def test_candidate_promoted_and_nothing_else_moves(self):
        report = L.evaluate(self._index(), {})
        self.assertEqual(
            [(c["module"], c["export"], c["current_tier"],
              c["proposed_tier"]) for c in report["candidates"]],
            [("testalpha.dll", "TestWrapper", "low", "medium")])
        self.assertEqual(report["promoted"], 1)
        # No medium/high record is touched.
        self.assertFalse(any(
            c["export"] in ("TestSolid", "TestTarget")
            for c in report["candidates"]))
        # Layer 4 is recorded, never run.
        self.assertIn("not run here", report["layers"]["4"])
        self.assertIn("Internet Archive", report["layers"]["4"])

    def test_l1_only_two_clues_are_not_regraded(self):
        # TestL1Only already has 2.0 of layer-1 weight; the linked
        # engine must not take credit for re-grading it.
        report = L.evaluate(self._index(), {})
        self.assertFalse(any(
            c["export"] == "TestL1Only" for c in report["candidates"]))
        self.assertTrue(any(
            b["export"] == "TestL1Only" and "not decisive" in b["reason"]
            for b in report["blocked"]))

    def test_return_only_evidence_never_promotes(self):
        report = L.evaluate(self._index(), {})
        self.assertFalse(any(
            c["export"] == "TestRetOnly" for c in report["candidates"]))
        self.assertTrue(any(
            b["export"] == "TestRetOnly" for b in report["blocked"]))

    def test_split_callsites_stay_blocked(self):
        report = L.evaluate(self._index(), {})
        self.assertFalse(any(
            c["export"] == "TestSplit" for c in report["candidates"]))
        self.assertTrue(any(
            b["export"] == "TestSplit" and "disputed" in b["reason"]
            for b in report["blocked"]))

    def test_none_can_reach_medium_on_two_linked_clues(self):
        index = {
            ("testalpha.dll", "TestTarget"):
                rec("void TestTarget(void* a0);", "high", []),
            ("testalpha.dll", "TestWidgetMake"):
                rec("HANDLE TestWidgetMake(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWidgetTake"):
                rec("HANDLE TestWidgetTake(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWidgetGive"):
                rec("HANDLE TestWidgetGive(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWidgetDrop"):
                rec("void TestWidgetDrop(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWidgetNew"):
                rec("void *TestWidgetNew(void);", "none", [],
                    source="unknown"),
        }
        # Give the none record a return-forward to the known void
        # export plus the family shape: 1.0 + 1.0 = 2.0.
        index[("testalpha.dll", "TestWidgetNew")] = rec(
            "void *TestWidgetNew(void);", "none",
            ["ir:function-retval-written:call:"
             "TESTALPHA.dll!TestTarget"],
            source="unknown")
        report = L.evaluate(index, {})
        self.assertEqual(
            [(c["export"], c["current_tier"], c["proposed_tier"])
             for c in report["candidates"]],
            [("TestWidgetNew", "none", "medium")])

    def test_excluded_exports_are_untouched(self):
        index = self._index()
        index[("coredll.dll", "SetLowestScheduledPriority")] = rec(
            "DWORD SetLowestScheduledPriority(void);", "low",
            ["ir:function-retval-written:call:"
             "TESTALPHA.dll!TestTarget",
             "ir:context-caller-r0-arg:1"])
        index[("testbeta.dll", "SetLowestScheduledPriority")] = rec(
            "DWORD SetLowestScheduledPriority(void);", "medium",
            ["owncode:prologue-0args", "callsites:3-agree"])
        report = L.evaluate(index, {})
        self.assertFalse(any(
            c["export"] == "SetLowestScheduledPriority"
            for c in report["candidates"]))

    def test_near_miss_reported(self):
        index = {
            ("testalpha.dll", "TestTarget"):
                rec("void TestTarget(void* a0);", "high", []),
            ("testalpha.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "low",
                    ["ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget",
                     "ir:context-caller-r0-arg:1"]),
        }
        report = L.evaluate(index, {})
        self.assertEqual(report["candidates"], [])
        self.assertEqual(
            [n["export"] for n in report["near_misses"]],
            ["TestWrapper"])

    def test_archive_layer_never_loaded(self):
        # The engine takes only inference / ordinal-map / call-site
        # inputs; there is no archive input anywhere in its surface,
        # and the layer-4 slot is recorded as not run.
        import inspect
        sig = inspect.signature(L.evaluate)
        self.assertNotIn("archive", sig.parameters)
        self.assertEqual(
            [n for n in dir(L) if n.startswith("load_")],
            ["load_callsites", "load_inference", "load_ordinal_map"])
        self.assertIn("not run here", L.ARCHIVE_LAYER_NOTE)


class TestComprehensive(unittest.TestCase):
    """Round-3 extension: linked evidence for ALL targets.

    evaluate_all() must record one entry per export with its
    linked neighbours and the blocking guards, and must promote
    exactly the same records as evaluate() -- the comprehensive
    mode changes coverage, not the promotion rule.
    """

    def _index(self):
        return {
            ("testalpha.dll", "TestTarget"):
                rec("char * TestTarget(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "low",
                    ["ir:function-retval-written:call:"
                     "TESTALPHA.dll!TestTarget",
                     "ir:context-caller-r0-arg:1"]),
            ("testbeta.dll", "TestWrapper"):
                rec("DWORD TestWrapper(DWORD a0);", "medium",
                    ["owncode:prologue-1args", "callsites:3-agree"]),
            ("testalpha.dll", "TestLonely"):
                rec("void *TestLonely(void);", "none", [],
                    source="unknown"),
            ("testalpha.dll", "TestL1Only"):
                rec("DWORD TestL1Only(DWORD a0);", "low",
                    ["owncode:no-retval",
                     "ir:function-dataflow-r0-deref"]),
        }

    def test_one_entry_per_export_and_same_promotions_as_v1(self):
        index = self._index()
        all_rep = L.evaluate_all(index, {})
        self.assertEqual(len(all_rep["entries"]), len(index))
        self.assertEqual(
            {(e["module"], e["export"]) for e in all_rep["entries"]},
            set(index))
        v1 = L.evaluate(index, {})
        self.assertEqual(
            [(e["module"], e["export"]) for e in all_rep["entries"]
             if e["status"] == "promote"],
            [(c["module"], c["export"]) for c in v1["candidates"]])
        self.assertEqual(
            [e["export"] for e in all_rep["entries"]
             if e["status"] == "near_miss"],
            [n["export"] for n in v1["near_misses"]])

    def test_ret_forwarder_is_recorded_on_the_target(self):
        index = self._index()
        all_rep = L.evaluate_all(index, {})
        by_key = {(e["module"], e["export"]): e
                  for e in all_rep["entries"]}
        target = by_key[("testalpha.dll", "TestTarget")]
        self.assertEqual(
            [(f["module"], f["export"])
             for f in target["neighbours"]["ret_forwarders"]],
            [("testalpha.dll", "TestWrapper")])
        wrapper = by_key[("testalpha.dll", "TestWrapper")]
        self.assertEqual(
            wrapper["neighbours"]["callees"][0]["linked_evidence"],
            "ret-fwd 1.0 (counts as a layer-2 clue)")

    def test_twin_guard_reason_is_recorded_not_dropped(self):
        # winsock-style case: the twin says 1 argument, the record
        # claims 4 -- the twin stays listed, with the refusal.
        index = {
            ("testalpha.dll", "TestFn"): rec(
                "DWORD TestFn(DWORD a0, DWORD a1, DWORD a2, "
                "DWORD a3);", "low", []),
            ("testbeta.dll", "TestFn"): rec(
                "char * TestFn(DWORD a0);", "medium",
                ["owncode:prologue-1args", "callsites:3-agree"]),
        }
        all_rep = L.evaluate_all(index, {})
        entry = [e for e in all_rep["entries"]
                 if e["export"] == "TestFn"
                 and e["module"] == "testalpha.dll"][0]
        self.assertEqual(entry["neighbours"]["n_twins"], 1)
        twin = entry["neighbours"]["twins"][0]
        self.assertFalse(twin["usable_as_clue"])
        self.assertIn("argument count 4", twin["guard"])

    def test_pe_forwarder_target_resolves(self):
        index = {
            ("testalpha.dll", "TestReal"): rec(
                "DWORD TestReal(DWORD a0);", "medium", []),
            ("testbeta.dll", "TestReal"): rec(
                "DWORD TestReal(DWORD a0);", "medium",
                ["forwarder:TESTALPHA.TestReal"]),
        }
        fwd = L.build_pe_forwarders(index, {})
        self.assertEqual(
            fwd, {("testalpha.dll", "TestReal"):
                  [("testbeta.dll", "TestReal")]})
        all_rep = L.evaluate_all(index, {})
        by_key = {(e["module"], e["export"]): e
                  for e in all_rep["entries"]}
        self.assertEqual(
            by_key[("testbeta.dll", "TestReal")]
            ["neighbours"]["pe_forwards_to_target"],
            {"module": "testalpha.dll", "export": "TestReal"})

    def test_guard_analysis_counts_add_up(self):
        index = self._index()
        guards = L.guard_analysis(index, {})
        self.assertEqual(
            guards["eligible_low_none"], 3)  # low x2 + none x1
        primary = guards["primary_guard_counts"]
        self.assertEqual(sum(primary.values()), 3)
        self.assertEqual(primary.get("promote"), 1)

    def test_counterfactuals_do_not_change_promotions(self):
        # The counterfactuals measure relaxations; they must not
        # feed back into evaluate_all's promotion set.
        index = self._index()
        cfs = L.relaxation_counterfactuals(index, {})
        self.assertEqual(len(cfs), 9)
        self.assertTrue(all("verdict" in c and "assessment" in c
                            for c in cfs))
        # The L1-only record is exactly the CF1 case: dropping
        # decisiveness would promote it, and only it.
        cf1 = [c for c in cfs if c["id"] == "CF1-drop-decisive"][0]
        self.assertEqual(cf1["would_promote_additional"], 1)
        self.assertIn("TestL1Only", cf1["exports"][0])
        all_rep = L.evaluate_all(index, {})
        self.assertFalse(any(
            e["export"] == "TestL1Only"
            and e["status"] == "promote"
            for e in all_rep["entries"]))

    def test_family_solidity_reason_recorded(self):
        index = {
            ("testalpha.dll", "TestAbcOne"): rec(
                "DWORD TestAbcOne(void);", "medium", []),
            ("testalpha.dll", "TestAbcTwo"): rec(
                "DWORD TestAbcTwo(DWORD a0);", "medium", []),
            ("testalpha.dll", "TestAbcThree"): rec(
                "DWORD TestAbcThree(DWORD a0, DWORD a1);", "low", []),
        }
        all_rep = L.evaluate_all(index, {})
        entry = [e for e in all_rep["entries"]
                 if e["export"] == "TestAbcThree"][0]
        family = entry["neighbours"]["family"]
        self.assertFalse(family["solid"])
        self.assertIn("only 3 members", family["solidity_reason"])


if __name__ == "__main__":
    unittest.main()
