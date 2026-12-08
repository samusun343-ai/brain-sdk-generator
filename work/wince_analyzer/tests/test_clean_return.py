"""Tests for the return-type cleanup consumer (work/inference/clean_return.py).

The consumer re-derives the dict-laundered return types (the case-5
branch of analyze.py / analyze_p2.py's proto_ir, which took the return
type from the retired dictionary's import_sig whenever the retval kind
was call:<callee>) out of inference-v4.1-clean.json into
inference-v4.1-clean2.json, using only the device-derived cases.

These tests pin the rules with synthetic fixtures only -- no device
data, no dictionary content -- plus the output file's invariants:
- parse_prototype is anchored on the export name, so pointer returns
  (void *, char *, struct hostent *) are read correctly;
- device_predict / device_return / simulate_cases14 implement the
  device cases 1-4 only (r0 not written -> void; load -> LPVOID in
  the predictor / void* in the re-derivation spelling; const:0/1
  only -> BOOL; otherwise -> DWORD);
- the output file's invariants: 151 modules / 7,503 records, the
  7,440 non-changed records byte-identical to v4.1-clean, exactly 63
  changed records (all -> DWORD, params identical, confidence /
  source / evidence untouched), the 1 flagged 463 record and the 12
  rejected 463 records unchanged, zero callarg-ptr: / dict: /
  v3:dict-confirmed / documented_prototype / sigdb anywhere,
  confidence distribution identical to v4.1-clean (usable 76.09%).
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))

import clean_return as M  # noqa: E402

WORK = os.path.join(os.path.dirname(__file__), "..", "..")
INF = os.path.join(WORK, "inference")


def _load(name):
    with open(os.path.join(INF, name)) as f:
        return json.load(f)


class TestPrototypeParsing(unittest.TestCase):
    def test_parse_plain(self):
        self.assertEqual(
            M.parse_prototype("BOOL F(DWORD a0);", "F"),
            ("BOOL", ["DWORD a0"]))

    def test_parse_void_params(self):
        self.assertEqual(
            M.parse_prototype("HANDLE GetProcessHeap(void);",
                              "GetProcessHeap"),
            ("HANDLE", []))

    def test_parse_pointer_return(self):
        # Name-anchored parsing: the '*' belongs to the return type.
        self.assertEqual(
            M.parse_prototype("void *Foo(void);", "Foo"),
            ("void *", []))
        self.assertEqual(
            M.parse_prototype("char *inet_ntoa(DWORD a0);", "inet_ntoa"),
            ("char *", ["DWORD a0"]))
        self.assertEqual(
            M.parse_prototype(
                "struct hostent *gethostbyname(DWORD a0);",
                "gethostbyname"),
            ("struct hostent *", ["DWORD a0"]))
        self.assertEqual(
            M.parse_prototype("SAFEARRAY *F(DWORD a0);", "F"),
            ("SAFEARRAY *", ["DWORD a0"]))

    def test_parse_multiword_return(self):
        self.assertEqual(
            M.parse_prototype("unsigned long inet_addr(DWORD a0);",
                              "inet_addr"),
            ("unsigned long", ["DWORD a0"]))

    def test_parse_unparseable(self):
        self.assertIsNone(M.parse_prototype("not a prototype", "F"))
        self.assertIsNone(M.parse_prototype(None, "F"))
        # Wrong export name: the anchor must match.
        self.assertIsNone(
            M.parse_prototype("DWORD Foo(DWORD a0);", "Bar"))

    def test_ret_and_argc(self):
        self.assertEqual(M.ret_of("int bind(DWORD a0);", "bind"), "int")
        self.assertEqual(
            M.argc_of("DWORD F(DWORD a0, DWORD a1);", "F"), 2)
        self.assertEqual(M.argc_of("DWORD F(void);", "F"), 0)


class TestRetvalEvidence(unittest.TestCase):
    def test_retval_tags_written(self):
        written, kinds = M.retval_tags(
            ["ir:function-retval-written:call:COREDLL.dll!#36"])
        self.assertTrue(written)
        self.assertEqual(kinds, [frozenset({"call:COREDLL.dll!#36"})])

    def test_retval_tags_not_written(self):
        written, kinds = M.retval_tags(["ir:function-retval-not-written"])
        self.assertFalse(written)
        self.assertEqual(kinds, [])

    def test_retval_tags_multiple_kinds(self):
        written, kinds = M.retval_tags(
            ["ir:function-retval-written:call:COREDLL.dll!#33,const:0,unknown"])
        self.assertTrue(written)
        self.assertEqual(
            kinds,
            [frozenset({"call:COREDLL.dll!#33", "const:0", "unknown"})])

    def test_retval_tags_absent(self):
        self.assertEqual(M.retval_tags([]), (None, []))
        self.assertEqual(M.retval_tags(["owncode:prologue-1args"]),
                         (None, []))


class TestDeviceCases(unittest.TestCase):
    def test_predict_not_written_is_void(self):
        self.assertEqual(M.device_predict(False, []), "void")

    def test_predict_load_is_pointer(self):
        self.assertEqual(
            M.device_predict(True, [frozenset({"call:X", "load"})]),
            "LPVOID")

    def test_predict_const_only_is_bool(self):
        self.assertEqual(
            M.device_predict(True, [frozenset({"const:0"})]), "BOOL")
        self.assertEqual(
            M.device_predict(True, [frozenset({"const:1"})]), "BOOL")

    def test_predict_call_only_is_dword(self):
        # A bare call: kind with no load / no const-only pattern is
        # the device default DWORD -- the case-5 branch is the only
        # way proto_ir could have produced anything else.
        self.assertEqual(
            M.device_predict(True, [frozenset({"call:X"})]), "DWORD")
        self.assertEqual(
            M.device_predict(True, [frozenset({"call:X", "unknown"})]),
            "DWORD")

    def test_predict_missing_is_none(self):
        self.assertIsNone(M.device_predict(None, []))

    def test_device_return_spellings(self):
        # The re-derivation spells the device pointer case void*.
        self.assertEqual(
            M.device_return({"r0_written_before_ret": True,
                             "kinds": ["call:X", "load"]}),
            "void*")
        self.assertEqual(
            M.device_return({"r0_written_before_ret": False,
                             "kinds": []}),
            "void")
        self.assertEqual(
            M.device_return({"r0_written_before_ret": True,
                             "kinds": ["const:0"]}),
            "BOOL")
        self.assertEqual(
            M.device_return({"r0_written_before_ret": True,
                             "kinds": ["call:X"]}),
            "DWORD")
        self.assertEqual(M.device_return(None), "DWORD")

    def test_simulate_cases14(self):
        # Cases 1-4 only: a call: kind can never yield a specific
        # type here, which is exactly the case-5 signature.
        self.assertEqual(
            M.simulate_cases14({"r0_written_before_ret": True,
                                "kinds": ["call:X"]}),
            "DWORD")
        self.assertEqual(
            M.simulate_cases14({"r0_written_before_ret": True,
                                "kinds": ["call:X", "load"]}),
            "LPVOID")
        self.assertIsNone(M.simulate_cases14(None))


class TestOutputInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clean = _load("inference-v4.1-clean.json")
        cls.clean2 = _load("inference-v4.1-clean2.json")
        cls.detail = _load("clean-return-detail.json")
        cls.changed = {(e["module"], e["export"])
                       for e in cls.detail["entries"]
                       if e["verdict"] == "CONFIRMED-P2"}

    def test_shape(self):
        self.assertEqual(len(self.clean2), 151)
        self.assertEqual(
            sum(len(t) for t in self.clean2.values()), 7503)

    def test_exactly_63_changed(self):
        self.assertEqual(len(self.changed), 63)
        self.assertEqual(
            self.detail["summary"]["changed"], 63)

    def test_non_changed_byte_identical(self):
        n_same = 0
        for mod, tab in self.clean.items():
            for name, ent in tab.items():
                if (mod, name) in self.changed:
                    continue
                self.assertEqual(
                    json.dumps(self.clean2[mod][name], indent=1),
                    json.dumps(ent, indent=1), (mod, name))
                n_same += 1
        self.assertEqual(n_same, 7503 - 63)

    def test_changed_records_only_return_differs(self):
        for mod, name in self.changed:
            old = self.clean[mod][name]
            new = self.clean2[mod][name]
            self.assertEqual(set(new.keys()), set(old.keys()), (mod, name))
            for k in old:
                if k != "prototype":
                    self.assertEqual(new[k], old[k], (mod, name, k))
            old_ret, old_params = M.parse_prototype(
                old["prototype"], name)
            new_ret, new_params = M.parse_prototype(
                new["prototype"], name)
            self.assertEqual(new_params, old_params, (mod, name))
            self.assertEqual(new_ret, "DWORD", (mod, name))
            self.assertNotEqual(old_ret, "DWORD", (mod, name))

    def test_confidence_source_evidence_untouched(self):
        for mod, tab in self.clean.items():
            for name, ent in tab.items():
                for k in ("sig_confidence", "sig_source", "sig_evidence"):
                    self.assertEqual(
                        self.clean2[mod][name][k], ent[k], (mod, name, k))

    def test_confidence_distribution_unchanged(self):
        from collections import Counter
        self.assertEqual(
            Counter(e["sig_confidence"]
                    for t in self.clean2.values() for e in t.values()),
            {"high": 246, "medium": 5463, "low": 764, "none": 1030})
        self.assertEqual(self.detail["summary"]["usable_share"], 0.7609)

    def test_no_forbidden_strings(self):
        blob = json.dumps(self.clean2)
        for bad in ("callarg-ptr:", "dict:", "v3:dict-confirmed",
                    "documented_prototype", "sigdb"):
            self.assertNotIn(bad, blob)

    def test_flagged_463_record_unchanged(self):
        flagged = [e for e in self.detail["entries"]
                   if e["verdict"] == "CONFIRMED-P2-463-FLAG"]
        self.assertEqual(len(flagged), 1)
        e = flagged[0]
        self.assertEqual((e["module"], e["export"]),
                         ("ieceext.dll", "CoInitialize"))
        self.assertEqual(e["old_return"], "HRESULT")
        self.assertEqual(
            self.clean2[e["module"]][e["export"]],
            self.clean[e["module"]][e["export"]])

    def test_rejected_463_records_unchanged(self):
        rejected = [e for e in self.detail["entries"]
                    if e["verdict"] == "REJECT-463-kept"]
        self.assertEqual(len(rejected), 12)
        for e in rejected:
            self.assertEqual(
                self.clean2[e["module"]][e["export"]],
                self.clean[e["module"]][e["export"]],
                (e["module"], e["export"]))

    def test_detail_verdict_counts(self):
        from collections import Counter
        verdicts = Counter(e["verdict"]
                           for e in self.detail["entries"])
        self.assertEqual(dict(verdicts), {
            "CONFIRMED-P2": 63,
            "CONFIRMED-P2-463-FLAG": 1,
            "REJECT-463-kept": 12,
        })
        self.assertEqual(len(self.detail["entries"]), 76)
        self.assertEqual(len(self.detail["nochange"]), 87)


if __name__ == "__main__":
    unittest.main()
