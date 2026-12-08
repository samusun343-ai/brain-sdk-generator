"""Tests for evidence-tag retraction (round 14, worker F).

The merge scripts append evidence tags and never retract them
(round-12 precedent): when a round's new evidence CONTRADICTS a
record's old evidence, the old tags stayed in sig_evidence and the
emitted header comment kept listing them alongside the new tags.
The generator now retracts intra-record contradictions at load
time (sdk/generate.py: retract_contradicted_evidence, rules R1/R2)
and records every retraction in manifest.json; the merge side
gains the shared helper (work/inference/merge_lib.py) so future
merges retract by adjudication instead.

These tests fail on the old behaviour (a retracted tag surviving
into the emitted comment) and pass on the new one.  They use
synthetic records for the rules themselves -- no record names in
the rule -- plus the real final14 file for the one record the
rules actually fire on.
"""

import copy
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))

from wince_analyzer.formats.pe import Export  # noqa: E402
from wince_analyzer.sdk.generate import (  # noqa: E402
    _header_comment,
    load_inference,
    resolve_export,
    retract_contradicted_evidence,
    retract_contradicted_inference,
)

import merge_lib  # noqa: E402

WORK = Path(__file__).resolve().parents[3]
FINAL14 = WORK / "work" / "inference" / "inference-v4.1-v5-final14.json"


def _exp(ordinal, name=None, forwarder=None):
    return Export(ordinal=ordinal, name=name, rva=0x1000 + ordinal,
                  forwarder=forwarder)


class TestRetractRules(unittest.TestCase):
    """Rules R1/R2 on synthetic records (no record names)."""

    def test_r1_ir_register_read_retracts_no_arg_reads(self):
        ev = ["owncode:no-incoming-arg-reads",
              "ir:function-dataflow-r0-read",
              "owncode:thunk-kernel"]
        kept, retracted = retract_contradicted_evidence(
            ev, "void F(DWORD a0);")
        self.assertNotIn("owncode:no-incoming-arg-reads", kept)
        self.assertEqual([r["tag"] for r in retracted],
                         ["owncode:no-incoming-arg-reads"])
        self.assertEqual(retracted[0]["rule"], "R1")
        self.assertEqual(retracted[0]["contradicted_by"],
                         ["ir:function-dataflow-r0-read"])
        self.assertIn("ir:function-dataflow-r0-read", kept)

    def test_r1_ir_stack_read_retracts_no_arg_reads(self):
        ev = ["owncode:no-incoming-arg-reads",
              "ir:function-dataflow-stack1-read"]
        kept, retracted = retract_contradicted_evidence(
            ev, "DWORD F(DWORD a0, DWORD a1, DWORD a2, DWORD a3, "
                "DWORD a4, DWORD a5);")
        self.assertNotIn("owncode:no-incoming-arg-reads", kept)
        self.assertEqual(retracted[0]["rule"], "R1")

    def test_r1_impl_body_read_retracts_no_arg_reads(self):
        # Manual body-analysis tag shape: a impl-body-r<N>-read
        # segment inside a round tag.
        ev = ["owncode:no-incoming-arg-reads",
              "round99:probe:impl-body-r2-read"]
        kept, retracted = retract_contradicted_evidence(
            ev, "void F(DWORD a0, DWORD a1, DWORD a2);")
        self.assertNotIn("owncode:no-incoming-arg-reads", kept)
        self.assertEqual(retracted[0]["rule"], "R1")
        self.assertEqual(retracted[0]["contradicted_by"],
                         ["round99:probe:impl-body-r2-read"])

    def test_r1_no_read_evidence_keeps_tag(self):
        # A thunk that genuinely reads nothing keeps its tag: the
        # contradiction needs a body-arg-read tag, not just a
        # 1-arg prototype.
        ev = ["owncode:no-incoming-arg-reads", "owncode:thunk-kernel"]
        kept, retracted = retract_contradicted_evidence(
            ev, "void F(DWORD a0);")
        self.assertEqual(kept, ev)
        self.assertEqual(retracted, [])

    def test_r2_modal_zero_retracted_by_r0_read(self):
        ev = ["caller-modal:0-share-0.80", "caller-sites:5-callers:5",
              "round99:probe:impl-body-r0-read"]
        kept, retracted = retract_contradicted_evidence(
            ev, "void F(DWORD a0);")
        self.assertNotIn("caller-modal:0-share-0.80", kept)
        self.assertEqual(retracted[0]["rule"], "R2")
        self.assertEqual(retracted[0]["kept_argc"], 1)
        self.assertEqual(retracted[0]["contradicted_by"],
                         ["round99:probe:impl-body-r0-read"])

    def test_r2_modal_zero_kept_without_read_evidence(self):
        # The old final13 shape: modal 0, 0-arg prototype, no
        # body-read tag -- nothing contradicts the modal claim.
        ev = ["caller-modal:0-share-0.80", "owncode:thunk-kernel"]
        kept, retracted = retract_contradicted_evidence(
            ev, "void F(void);")
        self.assertEqual(kept, ev)
        self.assertEqual(retracted, [])

    def test_r2_modal_below_argc_kept_without_read_evidence(self):
        # An FSD shape: callers modally pass 4 of 5 args, the 5th
        # slot supplied by dispatch.  A modal below the kept argc
        # is NOT retracted without body-read evidence.
        ev = ["caller-modal:4-share-0.90"]
        kept, retracted = retract_contradicted_evidence(
            ev, "DWORD F(DWORD a0, DWORD a1, DWORD a2, DWORD a3, "
                "DWORD a4);")
        self.assertEqual(kept, ev)
        self.assertEqual(retracted, [])

    def test_r2_read_below_modal_index_does_not_retract(self):
        # Body reads r0 only; modal 2 claims callers pass 2 args.
        # The read does not reach the modal boundary, so the
        # modal claim stands.
        ev = ["caller-modal:2-share-0.70",
              "ir:function-dataflow-r0-read"]
        kept, retracted = retract_contradicted_evidence(
            ev, "void F(DWORD a0, DWORD a1, DWORD a2);")
        self.assertEqual(kept, ev)
        self.assertEqual(retracted, [])

    def test_r2_read_at_modal_index_retracts(self):
        # Body reads r2 (the 3rd arg); modal 2 is falsified.
        ev = ["caller-modal:2-share-0.70",
              "ir:function-dataflow-r2-read"]
        kept, retracted = retract_contradicted_evidence(
            ev, "void F(DWORD a0, DWORD a1, DWORD a2);")
        self.assertNotIn("caller-modal:2-share-0.70", kept)
        self.assertEqual(retracted[0]["rule"], "R2")
        self.assertEqual(retracted[0]["kept_argc"], 3)

    def test_r2_stack_slot_read_retracts_modal_four(self):
        # Stack slot 0 is argument index 4; a modal of 4 with a
        # 5-arg prototype and a stack-0 read is falsified.
        ev = ["caller-modal:4-share-0.60",
              "ir:function-dataflow-stack0-read"]
        kept, retracted = retract_contradicted_evidence(
            ev, "DWORD F(DWORD a0, DWORD a1, DWORD a2, DWORD a3, "
                "DWORD a4);")
        self.assertNotIn("caller-modal:4-share-0.60", kept)
        self.assertEqual(retracted[0]["rule"], "R2")

    def test_r1_and_r2_fire_together(self):
        # The SignalStarted shape, as a synthetic record: both
        # contradicted tags drop, the new evidence stays.
        ev = ["caller-modal:0-share-0.80", "caller-sites:5-callers:5",
              "owncode:no-incoming-arg-reads", "owncode:no-retval",
              "owncode:thunk-kernel",
              "round99:probe:impl-body-r0-read",
              "round99:probe:populated-table-flag-flip",
              "v5:source:round99:probe"]
        kept, retracted = retract_contradicted_evidence(
            ev, "void F(DWORD a0);")
        self.assertEqual(sorted(t["tag"] for t in retracted),
                         ["caller-modal:0-share-0.80",
                          "owncode:no-incoming-arg-reads"])
        self.assertEqual(sorted(t["rule"] for t in retracted),
                         ["R1", "R2"])
        self.assertEqual(kept, [
            "caller-sites:5-callers:5", "owncode:no-retval",
            "owncode:thunk-kernel",
            "round99:probe:impl-body-r0-read",
            "round99:probe:populated-table-flag-flip",
            "v5:source:round99:probe"])

    def test_unparseable_prototype_fires_r1_not_r2(self):
        # R2 needs an argc; R1 needs only a body-read tag.
        ev = ["owncode:no-incoming-arg-reads",
              "caller-modal:0-share-0.80",
              "ir:function-dataflow-r0-read"]
        kept, retracted = retract_contradicted_evidence(ev, "not-a-proto")
        self.assertNotIn("owncode:no-incoming-arg-reads", kept)
        self.assertIn("caller-modal:0-share-0.80", kept)
        self.assertEqual([r["rule"] for r in retracted], ["R1"])

    def test_idempotent(self):
        ev = ["caller-modal:0-share-0.80",
              "owncode:no-incoming-arg-reads",
              "round99:probe:impl-body-r0-read"]
        kept, first = retract_contradicted_evidence(
            ev, "void F(DWORD a0);")
        kept2, second = retract_contradicted_evidence(
            kept, "void F(DWORD a0);")
        self.assertEqual(kept2, kept)
        self.assertEqual(second, [])
        self.assertEqual(len(first), 2)


class TestRetractFinal14(unittest.TestCase):
    """The real final14 file: exactly one record retracts."""

    @classmethod
    def setUpClass(cls):
        cls.original = load_inference(str(FINAL14))

    def test_only_coredll_signal_started_retracts(self):
        inf = copy.deepcopy(self.original)
        recs = retract_contradicted_inference(inf)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["module"], "coredll.dll")
        self.assertEqual(recs[0]["name"], "SignalStarted")
        self.assertEqual(
            sorted(t["tag"] for t in recs[0]["retracted"]),
            ["caller-modal:0-share-0.80",
             "owncode:no-incoming-arg-reads"])
        self.assertEqual(
            sorted(t["rule"] for t in recs[0]["retracted"]),
            ["R1", "R2"])

    def test_no_other_record_changes(self):
        inf = copy.deepcopy(self.original)
        retract_contradicted_inference(inf)
        for mod, entries in self.original.items():
            for key, entry in entries.items():
                if mod == "coredll.dll" and key == "SignalStarted":
                    continue
                self.assertEqual(inf[mod][key]["sig_evidence"],
                                 entry["sig_evidence"],
                                 f"{mod}!{key} changed")

    def test_k_coredll_signal_started_untouched(self):
        # The twin was promoted prototype-unchanged; none of its
        # old tags is contradicted by the round-13 evidence.
        inf = copy.deepcopy(self.original)
        retract_contradicted_inference(inf)
        self.assertEqual(
            inf["k.coredll.dll"]["SignalStarted"]["sig_evidence"],
            self.original["k.coredll.dll"]["SignalStarted"]
            ["sig_evidence"])

    def test_emitted_comment_drops_retracted_tags(self):
        # End to end at the render level: the retracted record's
        # INFERRED comment lists the round-13 tags and neither
        # contradicted old tag; without the retraction the old
        # behaviour (both tags listed) is what the comment shows.
        rec = copy.deepcopy(
            self.original["coredll.dll"]["SignalStarted"])
        exp = _exp(639, "SignalStarted")
        before = _header_comment(resolve_export(
            "coredll.dll", exp,
            {"coredll.dll": {"SignalStarted": rec}}))
        self.assertIn("caller-modal:0-share-0.80", before)
        self.assertIn("owncode:no-incoming-arg-reads", before)
        kept, _ = retract_contradicted_evidence(
            rec["sig_evidence"], rec["prototype"])
        rec["sig_evidence"] = kept
        after = _header_comment(resolve_export(
            "coredll.dll", exp,
            {"coredll.dll": {"SignalStarted": rec}}))
        self.assertNotIn("caller-modal:0-share-0.80", after)
        self.assertNotIn("owncode:no-incoming-arg-reads", after)
        self.assertIn("round13:eventlog:impl-body-r0-read", after)
        self.assertIn("round13:eventlog:populated-table-flag-flip",
                      after)
        self.assertTrue(after.startswith("/* INFERRED (medium, "))
        self.assertIn("SignalStarted @639", after)


class TestMergeLib(unittest.TestCase):
    """The merge-side helper: retract by adjudication, not pattern."""

    def test_add_tags_appends_deduped_sorted(self):
        rec = {"sig_evidence": ["b-tag", "a-tag"]}
        merge_lib.add_tags(rec, ["c-tag", "a-tag"])
        self.assertEqual(rec["sig_evidence"],
                         ["a-tag", "b-tag", "c-tag"])

    def test_retract_tags_removes_and_reports(self):
        rec = {"sig_evidence": ["caller-modal:0-share-0.80",
                                "owncode:no-incoming-arg-reads",
                                "round13:eventlog:impl-body-r0-read"]}
        removed = merge_lib.retract_tags(
            rec, ["owncode:no-incoming-arg-reads",
                  "caller-modal:0-share-0.80"])
        self.assertEqual(removed, ["owncode:no-incoming-arg-reads",
                                   "caller-modal:0-share-0.80"])
        self.assertEqual(rec["sig_evidence"],
                         ["round13:eventlog:impl-body-r0-read"])

    def test_retract_tags_ignores_absent_tags(self):
        rec = {"sig_evidence": ["a-tag"]}
        self.assertEqual(merge_lib.retract_tags(rec, ["nope"]), [])
        self.assertEqual(rec["sig_evidence"], ["a-tag"])

    def test_retract_then_add_roundtrip(self):
        # A merge that retracts at merge time leaves a file the
        # generator pass finds clean (idempotent across layers).
        rec = {"prototype": "void F(DWORD a0);",
               "sig_evidence": ["caller-modal:0-share-0.80",
                                "owncode:no-incoming-arg-reads",
                                "round13:eventlog:impl-body-r0-read"]}
        merge_lib.retract_tags(
            rec, ["owncode:no-incoming-arg-reads",
                  "caller-modal:0-share-0.80"])
        kept, retracted = retract_contradicted_evidence(
            rec["sig_evidence"], rec["prototype"])
        self.assertEqual(kept, rec["sig_evidence"])
        self.assertEqual(retracted, [])


if __name__ == "__main__":
    unittest.main()
