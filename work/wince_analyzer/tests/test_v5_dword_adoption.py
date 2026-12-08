"""Tests for the void* adoption consumer (work/inference/adopt_dword_voidptr.py).

The target positions are a per-run INPUT (--targets JSON file), never
a value baked into the consumer. These tests use synthetic data only.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))

import adopt_dword_voidptr as M  # noqa: E402
import clean_callarg as CC  # noqa: E402


def _record(proto, conf="low"):
    return {"prototype": proto, "sig_source": "inferred",
            "sig_confidence": conf, "sig_evidence": []}


class TestLoadTargets(unittest.TestCase):
    def test_none_is_empty(self):
        self.assertEqual(M.load_targets(None), [])

    def test_valid_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "targets.json"
            p.write_text(json.dumps(
                [["synth.dll", "Foo", "r1", 1],
                 ["other.dll", "Bar", "r0", 0]]))
            self.assertEqual(
                M.load_targets(p),
                [("synth.dll", "Foo", "r1", 1),
                 ("other.dll", "Bar", "r0", 0)])

    def test_invalid_entries_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "targets.json"
            for bad in ([["synth.dll", "Foo", "r1"]],
                        [["synth.dll", "Foo", "r1", "1"]],
                        ([{"module": "synth.dll"}])):
                p.write_text(json.dumps(bad))
                with self.assertRaises(ValueError):
                    M.load_targets(p)
            p.write_text(json.dumps({"not": "a list"}))
            with self.assertRaises(ValueError):
                M.load_targets(p)


class TestRewriteParam(unittest.TestCase):
    def test_rewrites_one_param_only(self):
        self.assertEqual(
            M.rewrite_param_to_voidptr(
                "DWORD Foo(DWORD a0, DWORD a1);", 1),
            "DWORD Foo(DWORD a0, void* a1);")

    def test_round_trips_untouched(self):
        proto = "DWORD Foo(DWORD a0, DWORD a1);"
        self.assertEqual(
            M.rewrite_param_to_voidptr(proto, 1).replace(
                "void* a1", "DWORD a1"),
            proto)


class TestMainEndToEnd(unittest.TestCase):
    def _setup_dirs(self, tmp):
        inf = Path(tmp) / "inference"
        ir = Path(tmp) / "ir-experiment"
        inf.mkdir()
        ir.mkdir()
        rec = _record("DWORD Foo(DWORD a0, DWORD a1);")
        (inf / "inference-v4.1-final.json").write_text(
            json.dumps({"synth.dll": {"Foo": rec}}))
        (inf / "inference-v4.1-clean2.json").write_text(
            json.dumps({"synth.dll": {"Foo": dict(rec)}}))
        (ir / "results-phase2.json").write_text(json.dumps({"exports": [
            {"module": "synth.dll", "export": "Foo",
             "ir": {"arg_evidence": {"r1": ["deref"]}},
             "context": {}}]}))
        return inf, ir

    def test_adopts_target_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            inf, ir = self._setup_dirs(tmp)
            targets = Path(tmp) / "targets.json"
            targets.write_text(json.dumps(
                [["synth.dll", "Foo", "r1", 1]]))
            old_inf, old_ir = M.INF, M.IR
            try:
                M.INF, M.IR = inf, ir
                self.assertEqual(
                    M.main(["--targets", str(targets)]), 0)
            finally:
                M.INF, M.IR = old_inf, old_ir
            out = json.loads(
                (inf / "inference-v4.1-v5.json").read_text())
            self.assertEqual(
                out["synth.dll"]["Foo"]["prototype"],
                "DWORD Foo(DWORD a0, void* a1);")
            self.assertEqual(
                out["synth.dll"]["Foo"]["sig_confidence"], "low")
            detail = json.loads(
                (inf / "adopt-dword-detail.json").read_text())
            self.assertTrue(detail["entries"][0]["adopted"])
            # Phase 2 is skipped (no ir-463-targets.json in the
            # fixture) but its detail file is still written, empty.
            detail463 = json.loads(
                (inf / "adopt-463-detail.json").read_text())
            self.assertEqual(detail463["entries"], [])

    def test_no_targets_is_a_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            inf, ir = self._setup_dirs(tmp)
            old_inf, old_ir = M.INF, M.IR
            try:
                M.INF, M.IR = inf, ir
                self.assertEqual(M.main([]), 0)
            finally:
                M.INF, M.IR = old_inf, old_ir
            out = json.loads(
                (inf / "inference-v4.1-v5.json").read_text())
            self.assertEqual(
                out["synth.dll"]["Foo"]["prototype"],
                "DWORD Foo(DWORD a0, DWORD a1);")


class TestLoadReverts(unittest.TestCase):
    def test_none_is_empty(self):
        self.assertEqual(M.load_reverts(None), [])

    def test_dict_form_with_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "reverts.json"
            p.write_text(json.dumps(
                {"note": "provenance",
                 "reverts": [["a.dll", "Fn", 1, "why"]]}))
            self.assertEqual(M.load_reverts(p),
                             [("a.dll", "Fn", 1, "why")])

    def test_bare_list_form(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "reverts.json"
            p.write_text(json.dumps([["a.dll", "Fn", 0, "why"]]))
            self.assertEqual(M.load_reverts(p),
                             [("a.dll", "Fn", 0, "why")])

    def test_invalid_entries_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "reverts.json"
            for bad in ([["a.dll", "Fn", 1]],
                        [["a.dll", "Fn", "1", "why"]],
                        [["a.dll", "Fn", 1, 7]],
                        ([{"module": "a.dll"}])):
                p.write_text(json.dumps(bad))
                with self.assertRaises(ValueError):
                    M.load_reverts(p)


class TestRewriteToDword(unittest.TestCase):
    def test_rewrites_one_param_only(self):
        self.assertEqual(
            M.rewrite_param_to_dword(
                "DWORD Foo(void* a0, DWORD a1);", 0),
            "DWORD Foo(DWORD a0, DWORD a1);")

    def test_keeps_varargs(self):
        self.assertEqual(
            M.rewrite_param_to_dword(
                "int WsFn(void* a0, DWORD a1, ...);", 0),
            "int WsFn(DWORD a0, DWORD a1, ...);")

    def test_out_of_range_returns_none(self):
        self.assertIsNone(
            M.rewrite_param_to_dword("DWORD Foo(void* a0);", 3))


class TestFixedArgc(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(M.fixed_argc(["DWORD a0", "DWORD a1"]), 2)

    def test_varargs_slot_excluded(self):
        # wsprintfW: 2 fixed DWORDs + "..." -- the varargs slot is
        # not a positional argument (kept argc is 2, not 3).
        self.assertEqual(
            M.fixed_argc(["DWORD a0", "DWORD a1", "..."]), 2)

    def test_void_param_list(self):
        self.assertEqual(M.fixed_argc([]), 0)


def _wire(body=None, setup=None, setup_stack=None, mode=None,
          lifted=0):
    """Synthetic 463 wire record (results-<module>-463.json shape)."""
    return {
        "ir": {"arg_evidence": body or {},
               "nargs_ir": None},
        "context": {"arg_setup": setup or {},
                    "arg_setup_stack": setup_stack or {},
                    "nargs_context": mode,
                    "n_caller_sites_lifted": lifted,
                    "nargs_per_site": []},
    }


class TestLooseRule(unittest.TestCase):
    def test_body_deref_earns_without_mode(self):
        adopt, refused_mode, refused_range = M.loose_positions_for_record(
            _wire(body={"r0": ["read", "deref"]}, mode=4), kept_argc=1)
        self.assertEqual(adopt, {0: "body deref r0"})
        self.assertEqual(refused_mode, [])
        self.assertEqual(refused_range, [])

    def test_minority_strptr_earns(self):
        # strptr x2 under unknown x3: the top kind is unknown, but
        # two callers demonstrably passed a string address.
        rec = _wire(setup={"r0": {"unknown": 3, "strptr": 2}},
                    mode=2, lifted=5)
        adopt, _, _ = M.loose_positions_for_record(rec, kept_argc=2)
        self.assertIn(0, adopt)
        self.assertIn("strptr x2", adopt[0])

    def test_minority_stackptr_under_const0_top_earns(self):
        # stackptr x1 under const:0 x4: the NULL passes are
        # consistent with a pointer parameter (NULL is a valid
        # pointer value), they do not refute the address site.
        rec = _wire(setup={"r3": {"const:0": 4, "stackptr": 1}},
                    mode=4, lifted=5)
        adopt, _, _ = M.loose_positions_for_record(rec, kept_argc=4)
        self.assertIn(3, adopt)
        self.assertIn("stackptr x1", adopt[3])

    def test_weak_globalptr_two_sites_earns(self):
        rec = _wire(setup={"r3": {"const:0": 4, "globalptr": 2}},
                    mode=4, lifted=6)
        adopt, _, _ = M.loose_positions_for_record(rec, kept_argc=4)
        self.assertIn(3, adopt)
        self.assertIn("globalptr x2", adopt[3])

    def test_weak_ptr_one_site_plus_nullcmp_earns(self):
        rec = _wire(body={"r1": ["nullcmp"]},
                    setup={"r1": {"ptr": 1, "unknown": 2}},
                    mode=2, lifted=3)
        adopt, _, _ = M.loose_positions_for_record(rec, kept_argc=2)
        self.assertIn(1, adopt)

    def test_weak_ptr_one_site_alone_earns_nothing(self):
        rec = _wire(setup={"r1": {"ptr": 1, "unknown": 2}},
                    mode=2, lifted=3)
        adopt, refused_mode, _ = M.loose_positions_for_record(
            rec, kept_argc=2)
        self.assertEqual(adopt, {})
        self.assertEqual(refused_mode, [])

    def test_const0_only_earns_nothing(self):
        rec = _wire(setup={"r0": {"const:0": 5}}, mode=1, lifted=5)
        adopt, refused_mode, _ = M.loose_positions_for_record(
            rec, kept_argc=1)
        self.assertEqual(adopt, {})
        self.assertEqual(refused_mode, [])

    def test_mode_disagreement_refuses_caller_types(self):
        # Hoisted-setup pattern: mode 4 vs kept 1 -- the setups
        # may belong to a later call, so no caller type is adopted.
        rec = _wire(setup={"r0": {"stackptr": 3}}, mode=4, lifted=3)
        adopt, refused_mode, _ = M.loose_positions_for_record(
            rec, kept_argc=1)
        self.assertEqual(adopt, {})
        self.assertEqual(len(refused_mode), 1)
        self.assertIn("mode 4 != kept 1", refused_mode[0][1])

    def test_no_usable_mode_refuses_caller_types(self):
        rec = _wire(setup={"r0": {"strptr": 2}}, mode=None, lifted=2)
        adopt, refused_mode, _ = M.loose_positions_for_record(
            rec, kept_argc=1)
        self.assertEqual(adopt, {})
        self.assertEqual(len(refused_mode), 1)
        self.assertIn("no usable caller mode", refused_mode[0][1])

    def test_body_deref_survives_mode_disagreement(self):
        rec = _wire(body={"r0": ["deref"]},
                    setup={"r0": {"stackptr": 1}}, mode=4, lifted=1)
        adopt, _, _ = M.loose_positions_for_record(rec, kept_argc=1)
        self.assertEqual(adopt, {0: "body deref r0"})

    def test_stack_strong_earns_on_mode_agree_in_range(self):
        rec = _wire(setup_stack={"0": {"stackptr": 2}}, mode=5, lifted=2)
        adopt, _, _ = M.loose_positions_for_record(rec, kept_argc=5)
        self.assertEqual(list(adopt), [4])

    def test_stack_out_of_range_refused(self):
        # A stack setup for a non-existent 5th arg (spill/local
        # misread, not an argument).
        rec = _wire(setup_stack={"0": {"stackptr": 1}}, mode=1, lifted=1)
        adopt, _, refused_range = M.loose_positions_for_record(
            rec, kept_argc=1)
        self.assertEqual(adopt, {})
        self.assertEqual(len(refused_range), 1)
        self.assertIn("pos a4 >= kept 1", refused_range[0][1])

    def test_stack_mode_disagreement_refused(self):
        rec = _wire(setup_stack={"0": {"stackptr": 1}}, mode=4, lifted=1)
        adopt, refused_mode, _ = M.loose_positions_for_record(
            rec, kept_argc=8)
        self.assertEqual(adopt, {})
        self.assertEqual(len(refused_mode), 1)

    def test_ghidra_never_consulted(self):
        # Extra keys (a Ghidra opinion, had there been one) change
        # nothing: the derivation reads IR evidence only.
        rec = _wire(setup={"r0": {"unknown": 2}}, mode=1, lifted=2)
        rec["ghidra_prototype"] = "undefined4 Fn(LPCWSTR param_1);"
        adopt, _, _ = M.loose_positions_for_record(rec, kept_argc=1)
        self.assertEqual(adopt, {})


class TestPhase2EndToEnd(unittest.TestCase):
    def _setup_dirs(self, tmp):
        inf = Path(tmp) / "inference"
        ir = Path(tmp) / "ir-experiment"
        inf.mkdir()
        ir.mkdir()
        rec = _record("DWORD Bar(DWORD a0, DWORD a1);", conf="medium")
        (inf / "inference-v4.1-final.json").write_text(
            json.dumps({"synth.dll": {"Bar": rec}}))
        (inf / "inference-v4.1-clean2.json").write_text(
            json.dumps({"synth.dll": {"Bar": dict(rec)}}))
        (inf / "inference-v4.1-ir.json").write_text(
            json.dumps({"synth.dll": {"Bar": dict(rec)}}))
        (inf / "ir-463-targets.json").write_text(
            json.dumps({"synth.dll": ["Bar"]}))
        (ir / "results-phase2.json").write_text(
            json.dumps({"exports": []}))
        (ir / "results-synth.dll-463.json").write_text(json.dumps(
            {"exports": [{
                "module": "synth.dll", "export": "Bar",
                "ir": {"target463": True, "arg_evidence": {}},
                "context": {
                    "arg_setup": {"r0": {"strptr": 2}},
                    "arg_setup_stack": {},
                    "nargs_context": 2,
                    "n_caller_sites_lifted": 2,
                    "nargs_per_site": [2]},
            }]}))
        return inf, ir

    def test_promotes_one_position(self):
        with tempfile.TemporaryDirectory() as tmp:
            inf, ir = self._setup_dirs(tmp)
            old_inf, old_ir = M.INF, M.IR
            old_counts = (M.EXPECTED_463_PROMOTED,
                          M.EXPECTED_463_PROMOTED_ENTRIES,
                          M.EXPECTED_463_ALREADY_ADOPTED)
            try:
                M.INF, M.IR = inf, ir
                M.EXPECTED_463_PROMOTED = 1
                M.EXPECTED_463_PROMOTED_ENTRIES = 1
                M.EXPECTED_463_ALREADY_ADOPTED = 0
                self.assertEqual(M.main([]), 0)
            finally:
                M.INF, M.IR = old_inf, old_ir
                (M.EXPECTED_463_PROMOTED,
                 M.EXPECTED_463_PROMOTED_ENTRIES,
                 M.EXPECTED_463_ALREADY_ADOPTED) = old_counts
            out = json.loads(
                (inf / "inference-v4.1-v5.json").read_text())
            self.assertEqual(
                out["synth.dll"]["Bar"]["prototype"],
                "DWORD Bar(void* a0, DWORD a1);")
            detail = json.loads(
                (inf / "adopt-463-detail.json").read_text())
            self.assertEqual(detail["summary"]["counts"],
                             {"already-adopted-positions": 0,
                              "refused-mode-positions": 0,
                              "refused-range-positions": 0,
                              "void*-promoted": 1})


class TestRevertEndToEnd(unittest.TestCase):
    def _setup_dirs(self, tmp):
        inf = Path(tmp) / "inference"
        ir = Path(tmp) / "ir-experiment"
        inf.mkdir()
        ir.mkdir()
        rec = _record("DWORD Foo(void* a0, DWORD a1);", conf="medium")
        (inf / "inference-v4.1-final.json").write_text(
            json.dumps({"synth.dll": {"Foo": rec}}))
        (inf / "inference-v4.1-clean2.json").write_text(
            json.dumps({"synth.dll": {"Foo": dict(rec)}}))
        (ir / "results-phase2.json").write_text(
            json.dumps({"exports": []}))
        return inf, ir

    def test_reverts_voidptr_to_dword(self):
        with tempfile.TemporaryDirectory() as tmp:
            inf, ir = self._setup_dirs(tmp)
            reverts = Path(tmp) / "reverts.json"
            reverts.write_text(json.dumps(
                [["synth.dll", "Foo", 0, "test reason"]]))
            old_inf, old_ir = M.INF, M.IR
            try:
                M.INF, M.IR = inf, ir
                self.assertEqual(
                    M.main(["--reverts", str(reverts)]), 0)
            finally:
                M.INF, M.IR = old_inf, old_ir
            out = json.loads(
                (inf / "inference-v4.1-v5.json").read_text())
            self.assertEqual(
                out["synth.dll"]["Foo"]["prototype"],
                "DWORD Foo(DWORD a0, DWORD a1);")
            detail = json.loads(
                (inf / "adopt-reverts-detail.json").read_text())
            self.assertEqual(detail["summary"]["counts"],
                             {"void*-reverted": 1})
            self.assertEqual(detail["entries"][0]["revert_reason"],
                             "test reason")

    def test_reverting_a_dword_position_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            inf, ir = self._setup_dirs(tmp)
            # Overwrite Foo all-DWORD: there is no void* to revert.
            rec = _record("DWORD Foo(DWORD a0, DWORD a1);",
                          conf="medium")
            (inf / "inference-v4.1-final.json").write_text(
                json.dumps({"synth.dll": {"Foo": rec}}))
            (inf / "inference-v4.1-clean2.json").write_text(
                json.dumps({"synth.dll": {"Foo": dict(rec)}}))
            reverts = Path(tmp) / "reverts.json"
            reverts.write_text(json.dumps(
                [["synth.dll", "Foo", 0, "test reason"]]))
            old_inf, old_ir = M.INF, M.IR
            try:
                M.INF, M.IR = inf, ir
                with self.assertRaises(AssertionError):
                    M.main(["--reverts", str(reverts)])
            finally:
                M.INF, M.IR = old_inf, old_ir


WORK = os.path.join(os.path.dirname(__file__), "..", "..")
INF = os.path.join(WORK, "inference")


def _load(name):
    with open(os.path.join(INF, name)) as f:
        return json.load(f)


class TestOutputInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.final = _load("inference-v4.1-final.json")
        cls.v5 = _load("inference-v4.1-v5.json")
        cls.d1 = _load("adopt-dword-detail.json")
        cls.d2 = _load("adopt-463-detail.json")
        cls.dr = _load("adopt-reverts-detail.json")

    def test_shape(self):
        self.assertEqual(len(self.v5), 155)
        self.assertEqual(sum(len(t) for t in self.v5.values()), 7553)

    def test_exactly_28_records_differ_from_final(self):
        diff = [(m, n) for m in self.final for n in self.final[m]
                if self.final[m][n] != self.v5[m][n]]
        self.assertEqual(len(diff), 28)
        expected = {
            ("cxport.dll", "GetRegBinaryValue"),
            ("cxport.dll", "SetRegBinaryValue"),
            ("cxport.dll", "SetRegDWORDValue"),
            ("cxport.dll", "SetRegMultiSZValue"),
            ("mspart.dll", "PD_FindPartitionClose"),
            ("shcore.dll", "PathRemoveTrailingSlashes"),
            ("shlwapi.dll", "SHSetValueW"),
            ("coredll.dll", "CharLowerBuffW"),
            ("coredll.dll", "CharLowerW"),
            ("coredll.dll", "CreateDirectoryW"),
            ("coredll.dll", "CreateEventW"),
            ("coredll.dll", "FindFirstFileW"),
            ("coredll.dll", "GetDiskFreeSpaceExW"),
            ("coredll.dll", "LoadStringW"),
            ("coredll.dll", "MessageBoxW"),
            ("coredll.dll", "MultiByteToWideChar"),
            ("coredll.dll", "OutputDebugStringW"),
            ("coredll.dll", "RegDeleteKeyW"),
            ("coredll.dll", "SetFileAttributesW"),
            ("coredll.dll", "SetFileTime"),
            ("coredll.dll", "SetTimer"),
            ("coredll.dll", "lstrcmpW"),
            ("coredll.dll", "wvsprintfW"),
            ("ole32.dll", "CreateStreamOnHGlobal"),
            ("oleaut32.dll", "VariantChangeType"),
            ("oleaut32.dll", "SafeArrayGetUBound"),
            ("ws2.dll", "getaddrinfo"),
            ("ws2.dll", "ioctlsocket"),
        }
        self.assertEqual(set(diff), expected)

    def test_only_prototype_changes_confidence_and_tags_identical(self):
        for m in self.final:
            for n in self.final[m]:
                a, b = self.final[m][n], self.v5[m][n]
                if a != b:
                    self.assertEqual(
                        {k for k in a if a[k] != b[k]}, {"prototype"})
                self.assertEqual(a["sig_confidence"],
                                 b["sig_confidence"])
                self.assertEqual(a["sig_evidence"], b["sig_evidence"])

    def test_param_changes_are_31_dword_to_voidptr_and_1_revert(self):
        n_to_void = 0
        n_to_dword = 0
        for m in self.final:
            for n in self.final[m]:
                a = self.final[m][n]["prototype"]
                b = self.v5[m][n]["prototype"]
                if a == b:
                    continue
                pa = CC.parse_prototype(a)[2]
                pb = CC.parse_prototype(b)[2]
                self.assertEqual(len(pa), len(pb))
                for x, y in zip(pa, pb):
                    if x != y:
                        if (CC.param_type(x) == "DWORD"
                                and CC.param_type(y) == "void *"):
                            self.assertTrue(y.startswith("void* a"))
                            n_to_void += 1
                        elif (CC.param_type(x) == "void *"
                                and CC.param_type(y) == "DWORD"):
                            self.assertTrue(y.startswith("DWORD a"))
                            n_to_dword += 1
                        else:
                            self.fail(f"unexpected change {x} -> {y}")
        self.assertEqual(n_to_void, 31)   # 7 phase 1 + 24 phase 2
        self.assertEqual(n_to_dword, 1)   # SafeArrayGetUBound a1 revert

    def test_phase1_prototypes_exact(self):
        expected = {
            ("cxport.dll", "GetRegBinaryValue"):
                "DWORD GetRegBinaryValue(DWORD a0, void* a1, DWORD a2, "
                "DWORD a3);",
            ("cxport.dll", "SetRegBinaryValue"):
                "DWORD SetRegBinaryValue(DWORD a0, void* a1, DWORD a2, "
                "DWORD a3);",
            ("cxport.dll", "SetRegDWORDValue"):
                "DWORD SetRegDWORDValue(DWORD a0, void* a1, DWORD a2);",
            ("cxport.dll", "SetRegMultiSZValue"):
                "DWORD SetRegMultiSZValue(DWORD a0, void* a1, DWORD a2);",
            ("mspart.dll", "PD_FindPartitionClose"):
                "DWORD PD_FindPartitionClose(void* a0);",
            ("shcore.dll", "PathRemoveTrailingSlashes"):
                "DWORD PathRemoveTrailingSlashes(void* a0);",
            ("shlwapi.dll", "SHSetValueW"):
                "DWORD SHSetValueW(DWORD a0, void* a1, DWORD a2, "
                "DWORD a3);",
        }
        for (m, n), proto in expected.items():
            self.assertEqual(self.v5[m][n]["prototype"], proto)

    def test_phase2_prototypes_spot_exact(self):
        expected = {
            ("coredll.dll", "LoadStringW"):
                "int LoadStringW(DWORD a0, DWORD a1, void* a2, DWORD a3);",
            ("coredll.dll", "MessageBoxW"):
                "int MessageBoxW(DWORD a0, void* a1, void* a2, DWORD a3);",
            ("coredll.dll", "SetTimer"):
                "UINT_PTR SetTimer(DWORD a0, DWORD a1, DWORD a2, "
                "void* a3);",
            ("coredll.dll", "MultiByteToWideChar"):
                "int MultiByteToWideChar(DWORD a0, DWORD a1, void* a2, "
                "DWORD a3, DWORD a4, DWORD a5);",
            ("ws2.dll", "getaddrinfo"):
                "int getaddrinfo(void* a0, void* a1, void* a2, "
                "void* a3);",
        }
        for (m, n), proto in expected.items():
            self.assertEqual(self.v5[m][n]["prototype"], proto)

    def test_merge_voidptr_and_promotions_intact(self):
        # The 126 merge void* params are still present, plus the 24
        # newly promoted, minus the 1 reverted = 149 among the 463;
        # the 3 low->medium promotions are still medium.
        targets = _load("ir-463-targets.json")
        tset = {(m, n) for m, ns in targets.items() for n in ns}
        irf = _load("inference-v4.1-ir.json")
        n_ir = sum(1 for (m, n) in tset
                   for p in CC.parse_prototype(
                       irf[m][n]["prototype"])[2]
                   if CC.param_type(p) == "void *")
        n_v5 = sum(1 for (m, n) in tset
                   for p in CC.parse_prototype(
                       self.v5[m][n]["prototype"])[2]
                   if CC.param_type(p) == "void *")
        self.assertEqual(n_ir, 126)
        self.assertEqual(n_v5, 149)
        for (m, n) in [("toolhelp.dll", "Heap32ListNext"),
                       ("toolhelp.dll", "Process32Next"),
                       ("toolhelp.dll", "Thread32Next")]:
            self.assertEqual(self.v5[m][n]["sig_confidence"], "medium")

    def test_revert_record_exact(self):
        self.assertEqual(
            self.v5["oleaut32.dll"]["SafeArrayGetUBound"]["prototype"],
            "HRESULT SafeArrayGetUBound(DWORD a0, DWORD a1, DWORD a2);")

    def test_no_forbidden_markers_anywhere(self):
        blob = json.dumps(self.v5)
        for marker in ("callarg-ptr:", "v3:dict-confirmed", "dict:",
                       "documented_prototype", "sigdb"):
            self.assertNotIn(marker, blob)

    def test_detail_files_cover_their_phases(self):
        # (Counter omits zero counts: left-DWORD is absent because
        # all 7 were adopted.)
        self.assertEqual(self.d1["summary"]["counts"],
                         {"void*-adopted": 7})
        self.assertEqual(len(self.d1["entries"]), 7)
        self.assertTrue(all(e["adopted"] for e in self.d1["entries"]))
        self.assertEqual(self.d2["summary"]["counts"], {
            "already-adopted-positions": 126,
            "refused-mode-positions": 87,
            "refused-range-positions": 2,
            "void*-promoted": 24,
        })
        adopted = [e for e in self.d2["entries"] if e["adopted"]]
        refused = [e for e in self.d2["entries"] if not e["adopted"]]
        self.assertEqual(len(adopted), 24)
        self.assertEqual(len(refused), 89)
        self.assertEqual(len({(e["module"], e["export"])
                              for e in adopted}), 20)
        for e in adopted:
            self.assertEqual(
                self.v5[e["module"]][e["export"]]["prototype"],
                e["new_prototype"])
        for e in refused:
            # Refused = phase 2 left it exactly as the final file
            # had it (a later revert may change the v5 prototype --
            # SafeArrayGetUBound a2's refused entry predates its a1
            # revert -- so refused entries are checked against the
            # final file, not v5).
            self.assertEqual(e["new_prototype"], e["old_prototype"])
            self.assertEqual(
                e["old_prototype"],
                self.final[e["module"]][e["export"]]["prototype"])
        self.assertEqual(self.dr["summary"]["counts"],
                         {"void*-reverted": 1})
        self.assertEqual(len(self.dr["entries"]), 1)
        e = self.dr["entries"][0]
        self.assertEqual((e["module"], e["export"], e["arg"]),
                         ("oleaut32.dll", "SafeArrayGetUBound", 1))
        self.assertEqual(
            self.v5[e["module"]][e["export"]]["prototype"],
            e["new_prototype"])


if __name__ == "__main__":
    unittest.main()
