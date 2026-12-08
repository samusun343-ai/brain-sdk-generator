"""Tests for the blind-spot landings (round 25, lever 2a).

All module / export names here are invented (TestAlpha, TestBeta,
...); all records are hand-built synthetic inference entries and
all forwarder rows / sections / alias groups are synthetic.
Nothing comes from any device image. The tests pin the three
engine mechanisms (see work/inference/round25/lever2a-blindspot/
blindspot-report.md):

- FPCRT names come only from the forwarder table (both sources
  must agree; a disagreement holds the ordinal), rename the
  ordinal-only record key and prototype text, and never change a
  tier;
- a data export is an EAT target in a non-executable section;
  reclassification is a category change (export_kind "data"),
  never a demotion, and unmapped targets are held;
- same RVA = same function: placeholder members adopt the
  measured shape, pointer / non-void / BOOL adoptions need the
  stated device evidence, and genuine conflicts (arity, HRESULT
  vs int) are held with reasons.
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract import blindspot as B  # noqa: E402
from wince_analyzer.extract import linked as L  # noqa: E402


def rec(proto, conf, evidence, source="inferred"):
    return {"prototype": proto, "sig_confidence": conf,
            "sig_source": source, "sig_evidence": list(evidence)}


def member(name, proto, tier, evidence, source="inferred"):
    return {"name": name, "prototype": proto, "tier": tier,
            "evidence": list(evidence), "source": source}


class TestRenamePrototypeName(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(
            B.rename_prototype_name("DWORD Ordinal_960(DWORD a0);",
                                    "__addd"),
            "DWORD __addd(DWORD a0);")

    def test_pointer_return_glued_star(self):
        self.assertEqual(
            B.rename_prototype_name("void *Ordinal_1002(void);",
                                    "_clearfp"),
            "void *_clearfp(void);")

    def test_unparseable_unchanged(self):
        self.assertEqual(B.rename_prototype_name("not a prototype",
                                                 "Foo"),
                         "not a prototype")

    def test_no_semicolon_preserved(self):
        self.assertEqual(
            B.rename_prototype_name("DWORD Ordinal_963(DWORD a0)",
                                    "__divs"),
            "DWORD __divs(DWORD a0)")


class TestPlaceholder(unittest.TestCase):
    def test_bare_unknown_is_placeholder(self):
        self.assertTrue(B.is_placeholder_prototype(
            rec("void *TestA(void);", "none", [])))

    def test_noargc_callsite_is_placeholder(self):
        self.assertTrue(B.is_placeholder_prototype(
            rec("void *TestA(void);", "low", ["callsites:1-noargc"])))

    def test_measured_zero_args_is_not_placeholder(self):
        self.assertFalse(B.is_placeholder_prototype(
            rec("DWORD TestA(void);", "low",
                ["nand:callsites:1-agree",
                 "r6:mechanism:p6-sealed-zero"])))

    def test_nonvoid_shape_is_not_placeholder(self):
        self.assertFalse(B.is_placeholder_prototype(
            rec("DWORD TestA(DWORD a0);", "low",
                ["owncode:prologue-1args"])))


class TestFpcrtNameMap(unittest.TestCase):
    ROWS = [
        {"source_module": "coredll.dll", "name": "__addd",
         "forwarder": "FPCRT.#960"},
        {"source_module": "k.coredll.dll", "name": "__addd",
         "forwarder": "FPCRT.#960"},
        {"source_module": "coredll.dll", "name": "__divs",
         "forwarder": "FPCRT.#963"},
        {"source_module": "k.coredll.dll", "name": "__divs",
         "forwarder": "FPCRT.#963"},
    ]

    def test_map_from_both_sources(self):
        name_map, conflicts = B.build_fpcrt_name_map(self.ROWS)
        self.assertEqual(name_map, {960: "__addd", 963: "__divs"})
        self.assertEqual(conflicts, [])

    def test_disagreement_holds_ordinal(self):
        rows = self.ROWS + [
            {"source_module": "k.coredll.dll", "name": "__other",
             "forwarder": "FPCRT.#963"}]
        name_map, conflicts = B.build_fpcrt_name_map(rows)
        self.assertNotIn(963, name_map)
        self.assertEqual(name_map.get(960), "__addd")
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["ordinal"], 963)
        self.assertEqual(conflicts[0]["names"], ["__divs", "__other"])

    def test_non_fpcrt_forwarders_ignored(self):
        rows = self.ROWS + [
            {"source_module": "ceshell.dll", "name": "TestX",
             "forwarder": "COREDLL.TestY"},
            {"source_module": "coredll.dll", "name": "TestZ",
             "forwarder": "OTHER.#5"}]
        name_map, conflicts = B.build_fpcrt_name_map(rows)
        self.assertEqual(name_map, {960: "__addd", 963: "__divs"})
        self.assertEqual(conflicts, [])

    def test_case_insensitive_target_module(self):
        rows = [{"source_module": "coredll.dll", "name": "__adds",
                 "forwarder": "fpcrt.#961"}]
        name_map, _ = B.build_fpcrt_name_map(rows)
        self.assertEqual(name_map, {961: "__adds"})

    def test_tuple_rows_accepted(self):
        name_map, _ = B.build_fpcrt_name_map(
            [("coredll.dll", "__addd", "FPCRT.#960")])
        self.assertEqual(name_map, {960: "__addd"})


class TestApplyFpcrtNames(unittest.TestCase):
    def test_rename_keeps_tier(self):
        inference = {
            "fpcrt.dll": {
                "Ordinal_963": rec("DWORD Ordinal_963(DWORD a0, DWORD a1);",
                                   "low", ["owncode:prologue-2args"]),
                "Ordinal_1002": rec("void *Ordinal_1002(void);",
                                    "none", []),
            },
            "coredll.dll": {
                "__divs": rec("DWORD Ordinal_963(DWORD a0, DWORD a1);",
                              "low", ["owncode:prologue-2args",
                                      "forwarder:FPCRT.#963"]),
                "__adds": rec("DWORD __adds(DWORD a0, DWORD a1);",
                              "medium", ["forwarder:FPCRT.#961"]),
            },
        }
        report = B.apply_fpcrt_names(inference, {963: "__divs",
                                                  1002: "_clearfp",
                                                  961: "__adds"})
        self.assertEqual(len(report["renamed"]), 2)
        self.assertEqual(report["tier_changes"], [])
        self.assertEqual(sorted(inference["fpcrt.dll"]),
                         ["__divs", "_clearfp"])
        self.assertEqual(
            inference["fpcrt.dll"]["__divs"]["prototype"],
            "DWORD __divs(DWORD a0, DWORD a1);")
        self.assertEqual(
            inference["fpcrt.dll"]["__divs"]["sig_confidence"], "low")
        self.assertEqual(
            inference["fpcrt.dll"]["_clearfp"]["prototype"],
            "void *_clearfp(void);")
        self.assertIn("fpcrt:name-from-forwarder",
                      inference["fpcrt.dll"]["__divs"]["sig_evidence"])
        # Source-module prototype text is fixed to the record key.
        self.assertEqual(len(report["prototype_fixed"]), 1)
        self.assertEqual(
            inference["coredll.dll"]["__divs"]["prototype"],
            "DWORD __divs(DWORD a0, DWORD a1);")
        # Already-correct source prototype is untouched.
        self.assertEqual(
            inference["coredll.dll"]["__adds"]["prototype"],
            "DWORD __adds(DWORD a0, DWORD a1);")

    def test_unknown_ordinal_held(self):
        inference = {"fpcrt.dll": {
            "Ordinal_999": rec("DWORD Ordinal_999(DWORD a0);",
                               "low", ["owncode:prologue-1args"])}}
        report = B.apply_fpcrt_names(inference, {960: "__addd"})
        self.assertEqual(report["renamed"], [])
        self.assertEqual(len(report["held"]), 1)
        self.assertIn("Ordinal_999", inference["fpcrt.dll"])

    def test_destination_collision_held(self):
        inference = {"fpcrt.dll": {
            "Ordinal_963": rec("DWORD Ordinal_963(DWORD a0);",
                               "low", []),
            "__divs": rec("DWORD __divs(DWORD a0);", "medium", [])}}
        report = B.apply_fpcrt_names(inference, {963: "__divs"})
        self.assertEqual(report["renamed"], [])
        self.assertEqual(len(report["held"]), 1)
        self.assertIn("Ordinal_963", inference["fpcrt.dll"])


class TestSectionOf(unittest.TestCase):
    SECTIONS = [
        {"name": ".text", "start": 0x1000, "end": 0x5000,
         "executable": True},
        {"name": ".data", "start": 0x5000, "end": 0x6000,
         "executable": False},
    ]

    def test_text_is_code(self):
        sec = B.section_of(0x2000, self.SECTIONS)
        self.assertEqual(sec["name"], ".text")
        self.assertTrue(sec["executable"])

    def test_data_section(self):
        sec = B.section_of(0x5FFF, self.SECTIONS)
        self.assertEqual(sec["name"], ".data")
        self.assertFalse(sec["executable"])

    def test_boundaries(self):
        self.assertEqual(B.section_of(0x1000, self.SECTIONS)["name"],
                         ".text")
        self.assertEqual(B.section_of(0x5000, self.SECTIONS)["name"],
                         ".data")
        self.assertIsNone(B.section_of(0x6000, self.SECTIONS))
        self.assertIsNone(B.section_of(0x0FFF, self.SECTIONS))


class TestClassifyDataExports(unittest.TestCase):
    SECTIONS = {
        "test.dll": [
            {"name": ".text", "start": 0x1000, "end": 0x5000,
             "executable": True},
            {"name": ".data", "start": 0x5000, "end": 0x6000,
             "executable": False},
        ],
    }

    def test_data_code_unmapped(self):
        rows = [
            {"module": "test.dll", "name": "g_Flag", "ordinal": 1,
             "rva": 0x5100},
            {"module": "test.dll", "name": "TestFunc", "ordinal": 2,
             "rva": 0x2000},
            {"module": "test.dll", "name": "TestOrphan", "ordinal": 3,
             "rva": 0x9000},
        ]
        classifications, held = B.classify_data_exports(
            rows, self.SECTIONS)
        self.assertEqual(len(classifications), 1)
        self.assertEqual(classifications[0]["name"], "g_Flag")
        self.assertEqual(classifications[0]["section"], ".data")
        self.assertEqual(classifications[0]["kind"], "data")
        self.assertEqual(len(held), 1)
        self.assertEqual(held[0]["name"], "TestOrphan")


class TestApplyDataReclassification(unittest.TestCase):
    def test_category_change_not_demotion(self):
        inference = {
            "test.dll": {
                "g_Flag": rec("DWORD g_Flag(DWORD a0, DWORD a1);",
                              "medium",
                              ["owncode:prologue-2args",
                               "ir:function-dataflow-r0-read"]),
                "g_Other": rec("DWORD g_Other(DWORD a0);", "low",
                               ["owncode:prologue-1args"]),
            },
        }
        before = B.count_functions(inference)
        report = B.apply_data_reclassification(inference, [
            {"module": "test.dll", "name": "g_Flag", "ordinal": 1,
             "rva": 0x5100, "section": ".data", "kind": "data"}])
        self.assertEqual(len(report["reclassified"]), 1)
        self.assertEqual(report["missing"], [])
        record = inference["test.dll"]["g_Flag"]
        self.assertEqual(record["export_kind"], "data")
        self.assertEqual(record["data_section"], ".data")
        self.assertEqual(record["data_declaration"],
                         "extern unsigned char g_Flag[];")
        self.assertIn("section:data", record["sig_evidence"])
        # Tier value is kept verbatim; the count moves because the
        # record leaves the function set.
        self.assertEqual(record["sig_confidence"], "medium")
        after = B.count_functions(inference)
        self.assertEqual(after["medium"], before["medium"] - 1)
        self.assertEqual(after["data"], 1)
        self.assertEqual(after["total"], before["total"])
        # The untouched record is unaffected.
        self.assertNotIn("export_kind",
                         inference["test.dll"]["g_Other"])

    def test_missing_record_held(self):
        inference = {"test.dll": {}}
        report = B.apply_data_reclassification(inference, [
            {"module": "test.dll", "name": "NoSuch", "ordinal": 9,
             "rva": 0x5100, "section": ".data", "kind": "data"}])
        self.assertEqual(report["reclassified"], [])
        self.assertEqual(len(report["missing"]), 1)


class TestAliasAdjudication(unittest.TestCase):
    def test_agree_no_action(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA", "DWORD TestA(DWORD a0);", "medium",
                       ["owncode:prologue-1args"]),
                member("TestB", "DWORD TestB(DWORD a0);", "medium",
                       ["owncode:prologue-1args"]),
            ]})
        self.assertEqual(verdict["status"], "agree")
        self.assertEqual(verdict["changes"], [])

    def test_placeholder_adopts_measured_shape(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestEnable", "DWORD TestEnable(DWORD a0);",
                       "medium", ["nand:callsites:20-agree"]),
                member("TestEnalbe", "void *TestEnalbe(void);",
                       "low", ["callsites:1-noargc"]),
            ]})
        self.assertEqual(verdict["status"], "reconciled")
        self.assertEqual(len(verdict["changes"]), 1)
        self.assertEqual(verdict["changes"][0]["name"], "TestEnalbe")
        self.assertEqual(verdict["changes"][0]["prototype_after"],
                         "DWORD TestEnalbe(DWORD a0);")
        self.assertEqual(verdict["changes"][0]["tier_before"], "low")
        self.assertEqual(verdict["changes"][0]["tier_after"], "low")

    def test_measured_zero_args_not_placeholder(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestDisable", "DWORD TestDisable(void);",
                       "low", ["nand:callsites:1-agree",
                               "r6:mechanism:p6-sealed-zero"]),
                member("TestDisalbe", "void *TestDisalbe(void);",
                       "low", ["callsites:1-noargc"]),
            ]})
        self.assertEqual(verdict["status"], "reconciled")
        self.assertEqual(verdict["changes"][0]["prototype_after"],
                         "DWORD TestDisalbe(void);")

    def test_arity_conflict_held(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA", "DWORD TestA(DWORD a0, DWORD a1);",
                       "medium", ["owncode:prologue-2args"]),
                member("TestB", "DWORD TestB(DWORD a0);", "medium",
                       ["owncode:prologue-1args"]),
            ]})
        self.assertEqual(verdict["status"], "held")
        self.assertEqual(verdict["blocking"], "arity-conflict")
        self.assertEqual(verdict["changes"], [])

    def test_pointer_arg_adopted_on_deref_evidence(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA",
                       "DWORD TestA(DWORD a0, DWORD a1, DWORD a2, "
                       "DWORD a3);",
                       "medium",
                       ["owncode:prologue-4args",
                        "ir:function-dataflow-r3-read",
                        "ir:context-caller-r3-stackptr:4"]),
                member("TestB",
                       "DWORD TestB(DWORD a0, DWORD a1, DWORD a2, "
                       "LPVOID a3);",
                       "medium", ["owncode:prologue-4args"]),
            ]})
        self.assertEqual(verdict["status"], "reconciled")
        self.assertEqual(verdict["canonical"]["types"],
                         ["DWORD", "DWORD", "DWORD", "LPVOID"])

    def test_pointer_arg_kept_wildcard_without_evidence(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA", "DWORD TestA(DWORD a0);", "medium",
                       ["owncode:prologue-1args"]),
                member("TestB", "DWORD TestB(LPVOID a0);", "medium",
                       ["owncode:prologue-1args"]),
            ]})
        self.assertEqual(verdict["status"], "reconciled")
        self.assertEqual(verdict["canonical"]["types"], ["DWORD"])

    def test_void_loses_to_observed_return_write(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA", "DWORD TestA(LPVOID a0);", "medium",
                       ["callsites:2-agree"]),
                member("TestB", "void TestB(LPVOID a0);", "medium",
                       ["ir:function-retval-written:call"]),
            ]})
        self.assertEqual(verdict["status"], "reconciled")
        self.assertEqual(verdict["canonical"]["ret"], "DWORD")

    def test_pointer_return_on_nullcmp_use(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA",
                       "LPVOID TestA(DWORD a0, DWORD a1);", "medium",
                       ["ir:context-retuse-nullcmp:10"]),
                member("TestB",
                       "DWORD TestB(DWORD a0, DWORD a1);", "medium",
                       []),
            ]})
        self.assertEqual(verdict["status"], "reconciled")
        self.assertEqual(verdict["canonical"]["ret"], "LPVOID")

    def test_bool_beats_dword_return(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA", "DWORD TestA(DWORD a0);", "medium",
                       ["owncode:prologue-1args",
                        "ir:function-dataflow-r0-deref"]),
                member("TestB", "BOOL TestB(void* a0);", "medium",
                       ["owncode:prologue-1args",
                        "ir:function-dataflow-r0-deref",
                        "ir:function-retval-written:const:1"]),
            ]})
        self.assertEqual(verdict["status"], "reconciled")
        self.assertEqual(verdict["canonical"]["ret"], "BOOL")
        self.assertEqual(verdict["canonical"]["types"], ["void *"])

    def test_hresult_vs_int_held(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA",
                       "HRESULT TestA(DWORD a0, DWORD a1);", "medium",
                       ["owncode:prologue-2args"]),
                member("TestB",
                       "int TestB(DWORD a0, DWORD a1);", "medium",
                       ["owncode:prologue-2args"]),
            ]})
        self.assertEqual(verdict["status"], "held")
        self.assertEqual(verdict["blocking"], "return-conflict")
        self.assertEqual(verdict["changes"], [])

    def test_ghidra_is_not_pointer_evidence(self):
        # A Ghidra-only pointer claim must not win the arg slot:
        # Ghidra tags are provenance, never corroboration.
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA", "DWORD TestA(DWORD a0);", "medium",
                       ["owncode:prologue-1args"]),
                member("TestB", "DWORD TestB(LPVOID a0);", "medium",
                       ["owncode:prologue-1args", "ghidra:ptr-arg"]),
            ]})
        self.assertEqual(verdict["status"], "reconciled")
        self.assertEqual(verdict["canonical"]["types"], ["DWORD"])

    def test_unparseable_held(self):
        verdict = B.adjudicate_alias_group({
            "module": "test.dll", "rva": "0x1000",
            "members": [
                member("TestA", "DWORD TestA(DWORD a0);", "medium",
                       []),
                member("TestB", "garbage", "low", []),
            ]})
        self.assertEqual(verdict["status"], "held")
        self.assertEqual(verdict["blocking"], "unparseable-prototype")


class TestApplyAliasAdjudication(unittest.TestCase):
    def test_apply_rewrites_and_tags(self):
        inference = {
            "test.dll": {
                "TestA": rec("DWORD TestA(DWORD a0);", "medium",
                             ["owncode:prologue-1args",
                              "ir:function-dataflow-r0-deref"]),
                "TestB": rec("BOOL TestB(void* a0);", "medium",
                             ["owncode:prologue-1args",
                              "ir:function-dataflow-r0-deref"]),
                "TestC": rec("HRESULT TestC(DWORD a0);", "medium",
                             ["owncode:prologue-1args"]),
                "TestD": rec("int TestD(DWORD a0);", "medium",
                             ["owncode:prologue-1args"]),
            },
        }
        report = B.apply_alias_adjudication(inference, [
            {"module": "test.dll", "rva": "0x1000",
             "names": ["TestA", "TestB"]},
            {"module": "test.dll", "rva": "0x2000",
             "names": ["TestC", "TestD"]},
        ])
        self.assertEqual(report["reconciled"], 1)
        self.assertEqual(report["held"], 1)
        self.assertEqual(report["agree"], 0)
        self.assertEqual(
            inference["test.dll"]["TestA"]["prototype"],
            "BOOL TestA(void* a0);")
        self.assertEqual(
            inference["test.dll"]["TestA"]["sig_confidence"], "medium")
        self.assertIn("alias:canonical-shape",
                      inference["test.dll"]["TestA"]["sig_evidence"])
        # Held group is untouched.
        self.assertEqual(
            inference["test.dll"]["TestC"]["prototype"],
            "HRESULT TestC(DWORD a0);")
        self.assertNotIn("alias:canonical-shape",
                         inference["test.dll"]["TestC"]["sig_evidence"])


class TestLinkedBlindspotHook(unittest.TestCase):
    def test_apply_blindspot_end_to_end(self):
        inference = {
            "fpcrt.dll": {
                "Ordinal_963": rec(
                    "DWORD Ordinal_963(DWORD a0, DWORD a1);", "low",
                    ["owncode:prologue-2args"]),
            },
            "coredll.dll": {
                "__divs": rec(
                    "DWORD Ordinal_963(DWORD a0, DWORD a1);", "low",
                    ["forwarder:FPCRT.#963"]),
                "g_Flag": rec("DWORD g_Flag(DWORD a0);", "low",
                              ["owncode:prologue-1args"]),
                "TestA": rec("DWORD TestA(DWORD a0);", "medium",
                             ["owncode:prologue-1args",
                              "ir:function-dataflow-r0-deref"]),
                "TestB": rec("BOOL TestB(void* a0);", "medium",
                             ["owncode:prologue-1args",
                              "ir:function-dataflow-r0-deref"]),
            },
        }
        evidence = {
            "fpcrt_forwarder_rows": [
                {"source_module": "coredll.dll", "name": "__divs",
                 "forwarder": "FPCRT.#963"},
                {"source_module": "k.coredll.dll", "name": "__divs",
                 "forwarder": "FPCRT.#963"},
            ],
            "data_export_rows": [
                {"module": "coredll.dll", "name": "g_Flag",
                 "ordinal": 1, "rva": 0x5100},
            ],
            "data_sections": {
                "coredll.dll": [
                    {"name": ".text", "start": 0x1000, "end": 0x5000,
                     "executable": True},
                    {"name": ".data", "start": 0x5000, "end": 0x6000,
                     "executable": False},
                ],
            },
            "alias_groups": [
                {"module": "coredll.dll", "rva": "0x1000",
                 "names": ["TestA", "TestB"]},
            ],
        }
        before = B.count_functions(inference)
        report = L.apply_blindspot(inference, evidence)
        after = B.count_functions(inference)
        self.assertEqual(len(report["fpcrt"]["renamed"]), 1)
        self.assertEqual(len(report["data"]["reclassified"]), 1)
        self.assertEqual(report["aliases"]["reconciled"], 1)
        self.assertEqual(report["tier_changes"], [])
        # low 3 -> 2: only g_Flag leaves the function set (the
        # FPCRT rename keeps its tier).
        self.assertEqual(after["low"], before["low"] - 1)
        self.assertEqual(after["data"], 1)
        self.assertEqual(after["total"], before["total"])
        self.assertIn("__divs", inference["fpcrt.dll"])
        self.assertNotIn("Ordinal_963", inference["fpcrt.dll"])

    def test_apply_blindspot_empty_evidence_is_noop(self):
        inference = {"test.dll": {"TestA": rec(
            "DWORD TestA(DWORD a0);", "medium", [])}}
        snapshot = copy.deepcopy(inference)
        report = L.apply_blindspot(inference, {})
        self.assertEqual(inference, snapshot)
        self.assertEqual(report["tier_changes"], [])
        self.assertEqual(report["fpcrt"]["renamed"], [])
        self.assertEqual(report["data"]["reclassified"], [])
        self.assertEqual(report["aliases"]["reconciled"], 0)


if __name__ == "__main__":
    unittest.main()
