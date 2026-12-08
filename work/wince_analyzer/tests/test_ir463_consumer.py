"""Tests for the IR-463 consumer (work/inference/merge_463.py).

The consumer merges fresh angr neighborhood lifting over exactly the
463 re-derived entries (inference-v4.1) into inference-v4.1-ir.json.
These tests pin the adoption rules (DESIGN.md §6.3/§6.4, phase-2 rules)
with synthetic fixtures only — no device data, no dictionary content:

- parse_prototype / argc_of round-trip the kept prototype forms;
- has_arg_tag distinguishes arg evidence from retval-only evidence;
- the output file's invariants: 151 modules / 7,503 records, the 7,040
  non-463 records byte-identical to v4.1, zero v3:dict-confirmed /
  dict: tags / documented_prototype fields, zero callarg-ptr tags on
  any of the 463 records, confidence capped at medium for IR moves;
- the adoption rules themselves are pinned on the merged detail file:
  void* only from deref / address-kind caller setup, never from
  const:0 / const:1 alone (pointer-vs-bool ambiguity), no BOOL
  adoptions, arity and return type never changed.
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))

import merge_463 as M  # noqa: E402

WORK = os.path.join(os.path.dirname(__file__), "..", "..")
INF = os.path.join(WORK, "inference")


def _load(name):
    with open(os.path.join(INF, name)) as f:
        return json.load(f)


class TestPrototypeHelpers(unittest.TestCase):
    def test_parse_prototype_plain(self):
        self.assertEqual(
            M.parse_prototype("HRESULT F(DWORD a0, DWORD a1);"),
            ("HRESULT", "F", ["DWORD a0", "DWORD a1"], False))

    def test_parse_prototype_void(self):
        self.assertEqual(
            M.parse_prototype("HANDLE GetProcessHeap(void);"),
            ("HANDLE", "GetProcessHeap", [], False))

    def test_parse_prototype_varargs(self):
        ret, name, params, ell = M.parse_prototype(
            "int wsprintfW(DWORD a0, DWORD a1, ...);")
        self.assertEqual((ret, name, params, ell),
                         ("int", "wsprintfW", ["DWORD a0", "DWORD a1"], True))

    def test_parse_prototype_pointer_return(self):
        ret, name, params, _ = M.parse_prototype(
            "void* F(void* a0, DWORD a1);")
        self.assertEqual(ret, "void*")
        self.assertEqual(params, ["void* a0", "DWORD a1"])

    def test_parse_prototype_unparseable(self):
        self.assertIsNone(M.parse_prototype("not a prototype"))
        self.assertIsNone(M.parse_prototype(None))

    def test_argc_of(self):
        self.assertEqual(M.argc_of("DWORD F(DWORD a0, DWORD a1);"), 2)
        self.assertEqual(M.argc_of("DWORD F(void);"), 0)
        self.assertEqual(M.argc_of("int F(DWORD a0, ...);"), 1)
        self.assertIsNone(M.argc_of("garbage"))

    def test_has_arg_tag(self):
        self.assertTrue(M.has_arg_tag(["ir:function-dataflow-r0-deref"]))
        self.assertTrue(M.has_arg_tag(["ir:context-caller-r1-stackptr:2"]))
        self.assertTrue(M.has_arg_tag(["ir:context-dataflow-r0-callarg"]))
        # retval-only evidence is NOT arg evidence
        self.assertFalse(M.has_arg_tag(["ir:function-retval-written:call"]))
        self.assertFalse(M.has_arg_tag([]))


class TestOutputInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v41 = _load("inference-v4.1.json")
        cls.out = _load("inference-v4.1-ir.json")
        cls.targets = _load("ir-463-targets.json")
        cls.detail = _load("ir-463-merge-detail.json")
        cls.tset = {(m, n) for m, ns in cls.targets.items() for n in ns}

    def test_shape(self):
        self.assertEqual(len(self.out), 151)
        self.assertEqual(sum(len(t) for t in self.out.values()), 7503)

    def test_non_463_byte_identical(self):
        for mod, tab in self.v41.items():
            for name, ent in tab.items():
                if (mod, name) in self.tset:
                    continue
                self.assertEqual(
                    json.dumps(self.out[mod][name], indent=1),
                    json.dumps(ent, indent=1), (mod, name))

    def test_no_forbidden_markers_anywhere(self):
        blob = json.dumps(self.out)
        self.assertNotIn("v3:dict-confirmed", blob)
        self.assertNotIn("dict:", blob)
        self.assertNotIn("documented_prototype", blob)
        self.assertNotIn("sigdb", blob)

    def test_no_callarg_ptr_on_463(self):
        for mod, name in self.tset:
            self.assertNotIn(
                "callarg-ptr", json.dumps(self.out[mod][name]),
                (mod, name))

    def test_only_463_records_changed_prototype_or_confidence(self):
        changed = [(m, n) for m, n in self.tset
                   if self.out[m][n] != self.v41[m][n]]
        # 462 differ; WSAGetOverlappedResult is identical because its
        # fresh IR tags were already in v4.1 (see ir-463-report.md).
        self.assertEqual(len(changed), 462)
        self.assertNotIn(("ws2.dll", "WSAGetOverlappedResult"), changed)

    def test_arity_and_return_never_change(self):
        for mod, name in self.tset:
            self.assertEqual(M.argc_of(self.out[mod][name]["prototype"]),
                             M.argc_of(self.v41[mod][name]["prototype"]),
                             (mod, name))
            self.assertEqual(
                M.parse_prototype(
                    self.out[mod][name]["prototype"])[0],
                M.parse_prototype(
                    self.v41[mod][name]["prototype"])[0],
                (mod, name))

    def test_confidence_never_above_medium_from_ir(self):
        # high entries keep high (IR never demotes); nothing is
        # promoted to high; the only promotions are low -> medium.
        for mod, name in self.tset:
            old = self.v41[mod][name]["sig_confidence"]
            new = self.out[mod][name]["sig_confidence"]
            if old == "high":
                self.assertEqual(new, "high", (mod, name))
            elif old == "medium":
                self.assertEqual(new, "medium", (mod, name))
            elif old == "low":
                self.assertIn(new, ("low", "medium"), (mod, name))

    def test_confidence_distribution(self):
        conf = {}
        for tab in self.out.values():
            for e in tab.values():
                conf[e["sig_confidence"]] = \
                    conf.get(e["sig_confidence"], 0) + 1
        self.assertEqual(conf, {"high": 246, "medium": 5483,
                                "low": 744, "none": 1030})

    def test_adopted_types_are_voidptr_only(self):
        for e in self.detail["entries"]:
            for a, v in e["adopted_types"].items():
                self.assertEqual(v["type"], "void*", (e, a))
                # void* only from a deref or an address-kind caller
                # setup — never from const:0 / const:1.
                self.assertNotIn("const:0", v["evidence"], (e, a))
                self.assertNotIn("const:1", v["evidence"], (e, a))

    def test_detail_covers_all_463(self):
        self.assertEqual(len(self.detail["entries"]), 463)
        keys = {(e["module"], e["export"])
                for e in self.detail["entries"]}
        self.assertEqual(keys, self.tset)

    def test_summary_counts_close(self):
        s = self.detail["summary"]
        self.assertEqual(s["n_type_refined"], 109)
        self.assertEqual(s["n_voidptr_params"], 126)
        self.assertEqual(s["n_bool_params"], 0)
        self.assertEqual(s["by_confidence"]["medium"], 5483)
        self.assertEqual(s["by_confidence"]["low"], 744)


if __name__ == "__main__":
    unittest.main()
