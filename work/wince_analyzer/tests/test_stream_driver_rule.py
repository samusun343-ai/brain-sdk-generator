"""Tests for the stream-driver contract rule and the XXX_Init CE-version
branch (round 4, adopted for final6).

All module/export names here are invented (TestDrv/TestMini...); no
device data is used. The tests pin:

- stream-entry name matching (bare verb or PREFIX_<verb>; Cancel is
  never a stream entry);
- the Init branch: CE major < 5 -> 1 arg (DWORD dwContext),
  CE 5.x -> 2 args (LPCTSTR pContext, DWORD dwBusContext),
  CE >= 6 -> 2 args (LPCTSTR pContext, LPCVOID lpvBusContext),
  unknown version -> Init is left alone (no guess);
- the driver rule: only tier-"none" records in a driver-like module
  (>= 6 DISTINCT stream-entry tails across the module's exports)
  whose export is a stream entry are rewritten to the contract
  prototype at tier "low" — never a demotion, never "medium"
  (one clue is not two);
- the rule is wired into infer_signatures/run_inference through the
  image CE version (modal PE subsystem version), never a hardcoded
  version.
"""

import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract import infer as I  # noqa: E402


def _none_record(proto="void *X(void);"):
    return {"prototype": proto, "sig_source": "unknown",
            "sig_confidence": "none", "sig_evidence": []}


def _driver_results():
    """A driver-like module (7 distinct tails) + a 5-tail module."""
    drv = {name: _none_record(f"void *{name}(void);") for name in (
        "TST_Init", "TST_Deinit", "TST_Open", "TST_Close", "TST_Read",
        "TST_Write", "TST_Seek", "TST_Status", "TST_Cancel")}
    mini = {name: _none_record(f"void *{name}(void);") for name in (
        "MIN_Open", "MIN_Close", "MIN_Read", "MIN_Write", "MIN_Seek")}
    return {"testdrv.dll": drv, "testmini.dll": mini}


def _fake_analysis(module, exports, owncode=None):
    """A hand-built analyze_module() result: stub exports, no sites."""
    return {
        "module": module,
        "exports": [{"key": e, "ordinal": i + 1, "rva": 0x1000 + i * 0x10,
                     "name": e, "forwarder": None}
                    for i, e in enumerate(exports)],
        "owncode": owncode or {},
        "callsites": [],
        "thunk_map": {},
        "pdb": None,
        "n_funcs": len(exports),
    }


class TestStreamEntryVerb(unittest.TestCase):
    def test_bare_and_prefixed_verbs_match(self):
        self.assertEqual(I.stream_entry_verb("Open"), "Open")
        self.assertEqual(I.stream_entry_verb("CSP_Open"), "Open")
        self.assertEqual(I.stream_entry_verb("BKL_IOControl"), "IOControl")
        self.assertEqual(I.stream_entry_verb("SDC_PreDeinit"), "PreDeinit")
        self.assertEqual(I.stream_entry_verb("UIP_PreClose"), "PreClose")

    def test_cancel_is_never_a_stream_entry(self):
        self.assertIsNone(I.stream_entry_verb("Cancel"))
        self.assertIsNone(I.stream_entry_verb("XXX_Cancel"))
        self.assertIsNone(I.stream_entry_verb("TST_Cancel"))

    def test_non_verbs_do_not_match(self):
        self.assertIsNone(I.stream_entry_verb("OpenFile"))
        self.assertIsNone(I.stream_entry_verb("CloseHandle"))
        self.assertIsNone(I.stream_entry_verb("ReadFileEx"))
        self.assertIsNone(I.stream_entry_verb("Status"))
        self.assertIsNone(I.stream_entry_verb("InitSomething"))


class TestInitBranching(unittest.TestCase):
    def test_ce_below_5_is_one_arg(self):
        self.assertEqual(I.driver_init_argc((4, 0)), 1)
        self.assertEqual(I.driver_init_argc((4, 2)), 1)
        self.assertEqual(I.driver_init_argc((3, 0)), 1)
        self.assertEqual(
            I.driver_init_prototype("TST_Init", (4, 0)),
            "DWORD TST_Init(DWORD dwContext);")

    def test_ce_5_is_two_args_with_dword_bus_context(self):
        self.assertEqual(I.driver_init_argc((5, 0)), 2)
        self.assertEqual(I.driver_init_argc((5, 2)), 2)
        self.assertEqual(
            I.driver_init_prototype("TST_Init", (5, 0)),
            "DWORD TST_Init(LPCTSTR pContext, DWORD dwBusContext);")

    def test_ce_6_and_above_is_two_args_with_void_bus_context(self):
        self.assertEqual(I.driver_init_argc((6, 0)), 2)
        self.assertEqual(I.driver_init_argc((7, 0)), 2)
        self.assertEqual(
            I.driver_init_prototype("TST_Init", (6, 0)),
            "DWORD TST_Init(LPCTSTR pContext, LPCVOID lpvBusContext);")

    def test_unknown_version_is_no_guess(self):
        self.assertIsNone(I.driver_init_argc(None))
        self.assertIsNone(I.driver_init_prototype("TST_Init", None))
        self.assertIsNone(I.driver_init_argc(("unknown", "unknown")))


class TestApplyStreamDriverRule(unittest.TestCase):
    def test_driver_like_module_entries_go_none_to_low(self):
        results = _driver_results()
        changes = I.apply_stream_driver_rule(results, (6, 0))
        self.assertEqual(len(changes), 7)
        by_key = {(c["module"], c["export"]): c for c in changes}
        self.assertEqual(
            by_key[("testdrv.dll", "TST_Init")]["new_prototype"],
            "DWORD TST_Init(LPCTSTR pContext, LPCVOID lpvBusContext);")
        self.assertEqual(
            by_key[("testdrv.dll", "TST_Open")]["new_prototype"],
            "DWORD TST_Open(DWORD a0, DWORD a1, DWORD a2);")
        rec = results["testdrv.dll"]["TST_Close"]
        self.assertEqual(rec["prototype"],
                         "DWORD TST_Close(DWORD a0);")
        self.assertEqual(rec["sig_confidence"], "low")
        self.assertEqual(rec["sig_source"], "inferred")
        self.assertIn("v5:source:stream-contract", rec["sig_evidence"])
        self.assertIn("ce:stream-driver-Close", rec["sig_evidence"])

    def test_five_tail_module_is_not_driver_like(self):
        results = _driver_results()
        I.apply_stream_driver_rule(results, (6, 0))
        for rec in results["testmini.dll"].values():
            self.assertEqual(rec["sig_confidence"], "none")
            self.assertTrue(rec["prototype"].startswith("void *"))

    def test_non_stream_and_cancel_exports_untouched(self):
        results = _driver_results()
        I.apply_stream_driver_rule(results, (6, 0))
        for name in ("TST_Status", "TST_Cancel"):
            rec = results["testdrv.dll"][name]
            self.assertEqual(rec["sig_confidence"], "none")
            self.assertEqual(rec["prototype"], f"void *{name}(void);")

    def test_rule_never_demotes(self):
        results = _driver_results()
        # A medium stream entry and a low one must be left exactly alone.
        results["testdrv.dll"]["TST_Open"] = {
            "prototype": "DWORD TST_Open(DWORD a0, DWORD a1, DWORD a2);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["owncode:prologue-3args"]}
        results["testdrv.dll"]["TST_Read"] = {
            "prototype": "DWORD TST_Read(DWORD a0, DWORD a1, DWORD a2);",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["owncode:prologue-3args"]}
        before = copy.deepcopy(results)
        changes = I.apply_stream_driver_rule(results, (6, 0))
        self.assertEqual(len(changes), 5)  # 7 - 2 already non-none
        self.assertEqual(results["testdrv.dll"]["TST_Open"],
                         before["testdrv.dll"]["TST_Open"])
        self.assertEqual(results["testdrv.dll"]["TST_Read"],
                         before["testdrv.dll"]["TST_Read"])

    def test_existing_evidence_is_kept(self):
        results = _driver_results()
        results["testdrv.dll"]["TST_Seek"]["sig_evidence"] = [
            "owncode:no-retval"]
        I.apply_stream_driver_rule(results, (6, 0))
        ev = results["testdrv.dll"]["TST_Seek"]["sig_evidence"]
        self.assertEqual(ev, ["owncode:no-retval",
                              "v5:source:stream-contract",
                              "ce:stream-driver-Seek"])

    def test_init_skipped_when_version_unknown(self):
        results = _driver_results()
        changes = I.apply_stream_driver_rule(results, None)
        # Every stream entry except Init is still rewritten.
        self.assertEqual(len(changes), 6)
        self.assertEqual(results["testdrv.dll"]["TST_Init"]
                         ["sig_confidence"], "none")
        self.assertEqual(results["testdrv.dll"]["TST_Open"]
                         ["sig_confidence"], "low")

    def test_init_is_one_arg_on_ce4(self):
        results = _driver_results()
        I.apply_stream_driver_rule(results, (4, 0))
        self.assertEqual(
            results["testdrv.dll"]["TST_Init"]["prototype"],
            "DWORD TST_Init(DWORD dwContext);")
        self.assertEqual(results["testdrv.dll"]["TST_Init"]
                         ["sig_confidence"], "low")

    def test_contract_table_arg_counts(self):
        verbs = {"Deinit": 1, "PreDeinit": 1, "Open": 3, "Close": 1,
                 "PreClose": 1, "Read": 3, "Write": 3, "Seek": 3,
                 "IOControl": 7, "PowerUp": 1, "PowerDown": 1}
        exports = [f"TST_{v}" for v in verbs]
        results = {"testdrv.dll": {
            e: _none_record(f"void *{e}(void);") for e in exports}}
        # 11 distinct tails -> driver-like.
        changes = I.apply_stream_driver_rule(results, (6, 0))
        self.assertEqual(len(changes), len(verbs))
        for c in changes:
            want = verbs[c["verb"]]
            got = c["new_prototype"].count("DWORD a")
            self.assertEqual(got, want, c)


class TestInferSignaturesIntegration(unittest.TestCase):
    """The rule runs inside infer_signatures only when the image CE
    version is supplied (run_inference reads it from the image)."""

    def _analysis(self):
        return _fake_analysis("testdrv.dll", [
            "TST_Init", "TST_Deinit", "TST_Open", "TST_Close", "TST_Read",
            "TST_Write", "TST_Seek", "TST_Status", "TST_Cancel"])

    def test_rule_applies_with_ce_version(self):
        results = I.infer_signatures([self._analysis()], ce_version=(6, 0))
        drv = results["testdrv.dll"]
        self.assertEqual(drv["TST_Init"]["prototype"],
                         "DWORD TST_Init(LPCTSTR pContext, "
                         "LPCVOID lpvBusContext);")
        self.assertEqual(drv["TST_Init"]["sig_confidence"], "low")
        self.assertEqual(drv["TST_Open"]["prototype"],
                         "DWORD TST_Open(DWORD a0, DWORD a1, DWORD a2);")
        self.assertEqual(drv["TST_Status"]["sig_confidence"], "none")
        self.assertEqual(drv["TST_Cancel"]["sig_confidence"], "none")

    def test_rule_does_not_apply_without_ce_version(self):
        results = I.infer_signatures([self._analysis()])
        for rec in results["testdrv.dll"].values():
            self.assertEqual(rec["sig_confidence"], "none")

    def test_init_branch_flows_through_infer_signatures(self):
        results = I.infer_signatures([self._analysis()], ce_version=(4, 0))
        self.assertEqual(
            results["testdrv.dll"]["TST_Init"]["prototype"],
            "DWORD TST_Init(DWORD dwContext);")
        results = I.infer_signatures([self._analysis()], ce_version=(5, 0))
        self.assertEqual(
            results["testdrv.dll"]["TST_Init"]["prototype"],
            "DWORD TST_Init(LPCTSTR pContext, DWORD dwBusContext);")


class TestApplyStreamDriverFamilyRule(unittest.TestCase):
    """Round 6 (final7): the (module, prefix) family guard.

    All names are invented; no device data is used. The guard is
    worker A's round-4 >= 3-verb family criterion: a single-prefix
    family with >= 3 distinct stream-entry verbs is a stream
    driver, even when its module has only 5 distinct tails and so
    fails the >= 6 module criterion.
    """

    def _five_tail_family(self):
        # One prefix, five verbs — the shape of the real 5-tail
        # modules (DVF_*/KPD_*/WAM_*/WAV_*).
        fam = {name: _none_record(f"void *{name}(void);") for name in (
            "DVF_Init", "DVF_Deinit", "DVF_Open", "DVF_Close",
            "DVF_IOControl")}
        return {"dvfc.dll": fam}

    def test_five_tail_single_prefix_family_goes_none_to_low(self):
        results = self._five_tail_family()
        changes = I.apply_stream_driver_family_rule(results, (6, 0))
        self.assertEqual(len(changes), 5)
        by_key = {(c["module"], c["export"]): c for c in changes}
        self.assertEqual(
            by_key[("dvfc.dll", "DVF_Init")]["new_prototype"],
            "DWORD DVF_Init(LPCTSTR pContext, LPCVOID lpvBusContext);")
        self.assertEqual(
            by_key[("dvfc.dll", "DVF_Open")]["new_prototype"],
            "DWORD DVF_Open(DWORD a0, DWORD a1, DWORD a2);")
        self.assertEqual(
            by_key[("dvfc.dll", "DVF_Deinit")]["new_prototype"],
            "DWORD DVF_Deinit(DWORD a0);")
        self.assertEqual(
            by_key[("dvfc.dll", "DVF_Close")]["new_prototype"],
            "DWORD DVF_Close(DWORD a0);")
        self.assertEqual(
            by_key[("dvfc.dll", "DVF_IOControl")]["new_prototype"],
            "DWORD DVF_IOControl(DWORD a0, DWORD a1, DWORD a2, DWORD a3, "
            "DWORD a4, DWORD a5, DWORD a6);")
        for c in changes:
            self.assertEqual(c["new_tier"], "low")
            self.assertEqual(c["family"]["prefix"], "DVF")
            self.assertEqual(c["family"]["n_verbs"], 5)
        rec = results["dvfc.dll"]["DVF_Init"]
        self.assertEqual(rec["sig_confidence"], "low")
        self.assertEqual(rec["sig_source"], "inferred")
        self.assertIn("v5:source:stream-contract", rec["sig_evidence"])
        self.assertIn("ce:stream-driver-Init", rec["sig_evidence"])
        self.assertIn("v5:source:stream-family", rec["sig_evidence"])

    def test_two_verb_family_is_excluded(self):
        # Bare Init / bare Deinit with only 2 verbs in the family
        # (the afd.dll / usbmsfn.dll shape): no contract inference.
        results = {"afd.dll": {
            "Init": _none_record("void *Init(void);"),
            "Open": _none_record("void *Open(void);"),
            "Other": _none_record("void *Other(void);")}}
        changes = I.apply_stream_driver_family_rule(results, (6, 0))
        self.assertEqual(changes, [])
        for rec in results["afd.dll"].values():
            self.assertEqual(rec["sig_confidence"], "none")

    def test_three_verb_family_is_the_floor(self):
        results = {"mini.dll": {
            name: _none_record(f"void *{name}(void);") for name in (
                "M_Open", "M_Close", "M_Read", "M_Helper")}}
        changes = I.apply_stream_driver_family_rule(results, (6, 0))
        self.assertEqual(len(changes), 3)
        self.assertEqual({c["export"] for c in changes},
                         {"M_Open", "M_Close", "M_Read"})

    def test_split_prefixes_do_not_combine(self):
        # Same module, two prefixes with 2 verbs each: neither family
        # reaches 3, so nothing is rewritten.
        results = {"split.dll": {
            name: _none_record(f"void *{name}(void);") for name in (
                "AAA_Open", "AAA_Close", "BBB_Open", "BBB_Close")}}
        changes = I.apply_stream_driver_family_rule(results, (6, 0))
        self.assertEqual(changes, [])

    def test_bare_verbs_form_their_own_family(self):
        results = {"bare.dll": {
            name: _none_record(f"void *{name}(void);") for name in (
                "Init", "Deinit", "Open", "Close")}}
        changes = I.apply_stream_driver_family_rule(results, (6, 0))
        self.assertEqual(len(changes), 4)
        self.assertTrue(all(c["family"]["prefix"] == ""
                            for c in changes))

    def test_family_rule_never_demotes_and_keeps_evidence(self):
        results = self._five_tail_family()
        results["dvfc.dll"]["DVF_Open"] = {
            "prototype": "DWORD DVF_Open(DWORD a0, DWORD a1, DWORD a2);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["owncode:prologue-3args"]}
        results["dvfc.dll"]["DVF_Close"]["sig_evidence"] = [
            "owncode:no-retval"]
        before = copy.deepcopy(results)
        changes = I.apply_stream_driver_family_rule(results, (6, 0))
        self.assertEqual(len(changes), 4)
        self.assertEqual(results["dvfc.dll"]["DVF_Open"],
                         before["dvfc.dll"]["DVF_Open"])
        ev = results["dvfc.dll"]["DVF_Close"]["sig_evidence"]
        self.assertEqual(ev, ["owncode:no-retval",
                              "v5:source:stream-contract",
                              "ce:stream-driver-Close",
                              "v5:source:stream-family"])

    def test_family_rule_follows_module_rule_without_double_count(self):
        # A 7-tail module is already handled by the module rule; the
        # family rule then only adds the 5-tail module's records and
        # leaves the module-rule records exactly alone.
        results = _driver_results()
        I.apply_stream_driver_rule(results, (6, 0))
        before_drv = copy.deepcopy(results["testdrv.dll"])
        changes = I.apply_stream_driver_family_rule(results, (6, 0))
        self.assertEqual(len(changes), 5)
        self.assertEqual({c["export"] for c in changes},
                         {"MIN_Open", "MIN_Close", "MIN_Read",
                          "MIN_Write", "MIN_Seek"})
        self.assertEqual(results["testdrv.dll"], before_drv)
        # Family rule alone (no module rule) rewrites both families.
        results2 = _driver_results()
        changes2 = I.apply_stream_driver_family_rule(results2, (6, 0))
        self.assertEqual(len(changes2), 12)  # 7 TST_* + 5 MIN_*

    def test_family_init_skipped_when_version_unknown(self):
        results = self._five_tail_family()
        changes = I.apply_stream_driver_family_rule(results, None)
        self.assertEqual(len(changes), 4)  # all but Init
        self.assertEqual(results["dvfc.dll"]["DVF_Init"]
                         ["sig_confidence"], "none")


class TestInferSignaturesFamilyIntegration(unittest.TestCase):
    """The family rule runs inside infer_signatures with a CE version."""

    def test_family_rule_applies_with_ce_version(self):
        analysis = _fake_analysis("dvfc.dll", [
            "DVF_Init", "DVF_Deinit", "DVF_Open", "DVF_Close",
            "DVF_IOControl"])
        results = I.infer_signatures([analysis], ce_version=(6, 0))
        fam = results["dvfc.dll"]
        self.assertEqual(fam["DVF_Init"]["prototype"],
                         "DWORD DVF_Init(LPCTSTR pContext, "
                         "LPCVOID lpvBusContext);")
        self.assertEqual(fam["DVF_Init"]["sig_confidence"], "low")
        self.assertEqual(fam["DVF_Open"]["prototype"],
                         "DWORD DVF_Open(DWORD a0, DWORD a1, DWORD a2);")

    def test_family_rule_does_not_apply_without_ce_version(self):
        analysis = _fake_analysis("dvfc.dll", [
            "DVF_Init", "DVF_Deinit", "DVF_Open", "DVF_Close",
            "DVF_IOControl"])
        results = I.infer_signatures([analysis])
        for rec in results["dvfc.dll"].values():
            self.assertEqual(rec["sig_confidence"], "none")


if __name__ == "__main__":
    unittest.main()
