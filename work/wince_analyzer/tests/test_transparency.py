"""Tests for v5 header transparency (sdk/generate.py).

Regression tests for the transparency gaps the v5 conflicts audit
(work/inference/v5-conflicts-report.md §3/§5) found in the kit
generator:

(a) an "unknown" record silently dropped its whole evidence list,
    including ``ghidra:disagree`` and the stored Ghidra prototype
    (8 records rendered as UNKNOWN SIGNATURE - no evidence);
(b) the Ghidra prototype TEXT appeared nowhere in the kit -- headers
    recorded THAT Ghidra disagrees, never WHAT it said (0 occurrences
    of "Ghidra" under work/kit/DevKit/);
(c) duplicate-name normalisation could erase a loser's disagreement
    (3 records dup-normalized to the winner's evidence);
(d) the 17 retired dictionary conflicts lost their competing
    Win32/documented form with the dictionary (only the
    ``v3:dict-conflict-retired`` tag survived).

Synthetic fixtures only, except the loader-shape test which builds
its own ablation-shaped JSON in a temp file (never the real
ablation file, and never the dictionary as a runtime input).
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.formats.pe import Export  # noqa: E402
from wince_analyzer.sdk.generate import (  # noqa: E402
    KitModule,
    _header_comment,
    _module_header,
    load_retired_conflicts,
    normalize_duplicate_names,
    resolve_export,
)


def _exp(ordinal, name=None, forwarder=None):
    return Export(ordinal=ordinal, name=name, rva=0x1000 + ordinal,
                  forwarder=forwarder)


def _km(name, exports):
    km = KitModule(name=name, path=f"\\Windows\\{name}",
                   pe_bytes=b"", origin="rom-toc")
    km.pe = SimpleNamespace(named_count=len(exports),
                            ordinal_only_count=0, forwarder_count=0)
    km.exports = exports
    return km


class TestUnknownKeepsDisagreement(unittest.TestCase):
    """(a) The unknown-source path preserves the full evidence list
    and the stored Ghidra prototype instead of discarding them."""

    def test_unknown_record_keeps_disagree_tag(self):
        # The coredll.dll getchar shape from the audit: unknown
        # source, return-type-only disagreement.
        inf = {"coredll.dll": {"getchar": {
            "prototype": "void *getchar(void);",
            "sig_source": "unknown", "sig_confidence": "none",
            "sig_evidence": ["ghidra:disagree"],
            "ghidra_prototype": "int getchar(void);"}}}
        r = resolve_export("coredll.dll", _exp(1104, "getchar"), inf)
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.prototype, "void* getchar(void)")
        self.assertIn("ghidra:disagree", r.sig_evidence)
        self.assertEqual(r.ghidra_prototype, "int getchar(void);")

    def test_unknown_record_keeps_full_evidence_list(self):
        # The coredll.dll ActivateDeviceEx shape: the disagreement
        # rides with other (thunk) evidence; all of it survives.
        inf = {"coredll.dll": {"ActivateDeviceEx": {
            "prototype": "void *ActivateDeviceEx(void);",
            "sig_source": "unknown", "sig_confidence": "none",
            "sig_evidence": ["owncode:thunk-kernel",
                             "owncode:no-retval", "ghidra:disagree"],
            "ghidra_prototype": "void ActivateDeviceEx(void);"}}}
        r = resolve_export("coredll.dll",
                           _exp(1, "ActivateDeviceEx"), inf)
        self.assertEqual(r.sig_evidence,
                         ["owncode:thunk-kernel", "owncode:no-retval",
                          "ghidra:disagree"])
        self.assertEqual(r.ghidra_prototype,
                         "void ActivateDeviceEx(void);")
        comment = _header_comment(r)
        self.assertIn("ghidra:disagree", comment)
        self.assertNotIn("no evidence", comment)
        self.assertIn("void ActivateDeviceEx(void);", comment)

    def test_unknown_record_without_evidence_still_says_none(self):
        # No evidence at all: the header still honestly says so.
        inf = {"coredll.dll": {"SynthUnknownFn": {
            "prototype": "void *SynthUnknownFn(void);",
            "sig_source": "unknown", "sig_confidence": "none",
            "sig_evidence": []}}}
        r = resolve_export("coredll.dll",
                           _exp(9999, "SynthUnknownFn"), inf)
        self.assertEqual(r.sig_evidence, ["no-evidence"])
        self.assertIn("no evidence", _header_comment(r))
        # And with no inference entry at all.
        r = resolve_export("coredll.dll",
                           _exp(9999, "SynthUnknownFn"), {})
        self.assertEqual(r.sig_evidence, ["no-evidence"])
        self.assertEqual(r.ghidra_prototype, "")


class TestGhidraPrototypePrinted(unittest.TestCase):
    """(b) Both-opinion records print the Ghidra prototype text in
    the header comment, not just the disagree tag."""

    def test_disagree_header_contains_ghidra_prototype(self):
        inf = {"coredll.dll": {"SynthFn": {
            "prototype": "DWORD SynthFn(DWORD a0, DWORD a1, DWORD a2, "
                         "DWORD a3);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["ir:context-caller-r0-arg:2",
                             "ghidra:disagree"],
            "ghidra_prototype": "void SynthFn(void);"}}}
        r = resolve_export("coredll.dll", _exp(9, "SynthFn"), inf)
        comment = _header_comment(r)
        self.assertIn("ghidra:disagree", comment)
        self.assertIn("void SynthFn(void);", comment)
        self.assertIn("GHIDRA SECOND OPINION", comment)
        # The kept form is still the INFERRED line, unchanged.
        self.assertIn(
            "/* INFERRED (medium, ir:context-caller-r0-arg:2, "
            "ghidra:disagree): SynthFn @9 */", comment)

    def test_disagree_header_renders_in_full_header(self):
        inf = {"synth.dll": {"SynthFn": {
            "prototype": "DWORD SynthFn(DWORD a0);",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["ghidra:disagree"],
            "ghidra_prototype": "void SynthFn(void);"}}}
        km = _km("synth.dll", [resolve_export(
            "synth.dll", _exp(1, "SynthFn"), inf)])
        hdr = _module_header(km, "hungarian")
        self.assertIn("/* GHIDRA SECOND OPINION (ghidra:disagree): "
                      "void SynthFn(void);", hdr)
        self.assertIn("extern DWORD SynthFn(DWORD a0);", hdr)

    def test_angr0_adopted_header_prints_ghidra_form(self):
        # The 410 angr-0 adoptions carry a stored Ghidra prototype
        # WITHOUT the disagree tag: the form is printed too. Round
        # 17 (D1 §6.1) added a third GHIDRA-line branch keyed on
        # arity: when the stored form agrees with the kept form on
        # arg count -- as here (1 == 1), and as for every genuine
        # angr-0 adoption, whose kept form IS Ghidra's form -- the
        # line reads "(agrees with kept form)", not "(adopted
        # source)". That wording is true for adoptions (the kept
        # form is Ghidra's), and it is the wording that keeps a
        # retracted ghidra:disagree from being mislabeled as an
        # adoption. The adoption history stays in the file's
        # provenance tags and the v5 audit, not in this line.
        inf = {"synth.dll": {"SynthFn": {
            "prototype": "DWORD SynthFn(DWORD a0);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["ghidra:agree"],
            "ghidra_prototype": "DWORD SynthFn(HANDLE h);"}}}
        r = resolve_export("synth.dll", _exp(1, "SynthFn"), inf)
        comment = _header_comment(r)
        self.assertIn("DWORD SynthFn(HANDLE h);", comment)
        self.assertIn("GHIDRA (agrees with kept form)", comment)
        self.assertNotIn("GHIDRA (adopted source)", comment)
        self.assertNotIn("SECOND OPINION", comment)

    def test_adopted_source_kept_when_arity_differs(self):
        # The "(adopted source)" wording survives only when the
        # stored form's arity DIFFERS from the kept form's (or the
        # stored field does not parse): agreement on arg count was
        # never established, so the line must not claim it.
        inf = {"synth.dll": {"SynthFn": {
            "prototype": "DWORD SynthFn(DWORD a0);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["ghidra:agree"],
            "ghidra_prototype": "DWORD SynthFn(HANDLE h, DWORD x, "
                                "DWORD y);"}}}
        r = resolve_export("synth.dll", _exp(1, "SynthFn"), inf)
        comment = _header_comment(r)
        self.assertIn("GHIDRA (adopted source)", comment)
        self.assertNotIn("agrees with kept form", comment)
        self.assertNotIn("SECOND OPINION", comment)

    def test_agree_record_without_prototype_prints_nothing_extra(self):
        inf = {"synth.dll": {"SynthFn": {
            "prototype": "DWORD SynthFn(DWORD a0);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["ghidra:agree"]}}}
        r = resolve_export("synth.dll", _exp(1, "SynthFn"), inf)
        self.assertEqual(
            _header_comment(r),
            "/* INFERRED (medium, ghidra:agree): SynthFn @1 */")


class TestDupNormalizationKeepsDisagreement(unittest.TestCase):
    """(c) Duplicate-name normalisation preserves the loser's
    disagreement: the winner's evidence must not erase it."""

    def _loser_winner(self):
        # The afd.dll Init shape from the audit: the loser is
        # unknown-with-disagree, the winner (regenum.dll Init) is
        # an inferred 1-arg form.
        loser_inf = {"afd.dll": {"Init": {
            "prototype": "void *Init(void);",
            "sig_source": "unknown", "sig_confidence": "none",
            "sig_evidence": ["ghidra:disagree"],
            "ghidra_prototype": "undefined4 Init(void);"}}}
        winner_inf = {"regenum.dll": {"Init": {
            "prototype": "DWORD Init(DWORD a0);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["owncode:prologue-1args", "ghidra:agree",
                             "ghidra:decompile-ok"]}}}
        loser = _km("afd.dll", [resolve_export(
            "afd.dll", _exp(5, "Init"), loser_inf)])
        winner = _km("regenum.dll", [resolve_export(
            "regenum.dll", _exp(1, "Init"), winner_inf)])
        return loser, winner

    def test_dup_loser_keeps_disagree_tag_and_prototype(self):
        loser, winner = self._loser_winner()
        choices = []
        n = normalize_duplicate_names([loser, winner], choices)
        self.assertEqual(n, 1)
        r = loser.exports[0]
        # Canonical prototype adopted, own evidence kept.
        self.assertEqual(r.prototype, "DWORD Init(DWORD a0)")
        self.assertEqual(r.sig_source, "inferred")
        self.assertIn("ghidra:disagree", r.sig_evidence)
        self.assertIn("dup-normalized-from:unknown", r.sig_evidence)
        self.assertEqual(r.ghidra_prototype, "undefined4 Init(void);")
        # The header renders the disagreement, not the winner's
        # evidence in its place.
        hdr = _module_header(loser, "hungarian")
        self.assertIn("ghidra:disagree", hdr)
        self.assertIn("undefined4 Init(void);", hdr)
        self.assertIn("GHIDRA SECOND OPINION", hdr)

    def test_dup_manifest_records_loser_disagreement(self):
        loser, winner = self._loser_winner()
        choices = []
        normalize_duplicate_names([loser, winner], choices)
        self.assertEqual(len(choices), 1)
        rewritten = choices[0]["rewritten"][0]
        self.assertEqual(rewritten["module"], "afd.dll")
        self.assertTrue(rewritten["old_ghidra_disagree"])
        self.assertEqual(rewritten["old_ghidra_prototype"],
                         "undefined4 Init(void);")
        self.assertEqual(rewritten["old_source"], "unknown")

    def test_dup_loser_thunk_evidence_does_not_voidify_return(self):
        # The coredll PegDeleteRecord shape: the loser is an
        # unknown-source kernel thunk whose own evidence says
        # owncode:no-retval (the THUNK writes no return). After
        # dup-normalisation the kept declaration is the twin's
        # inferred DWORD form -- the thunk's no-retval tag must not
        # voidify it (the naming engine honours that tag), while
        # the header comment still shows the loser's full evidence.
        loser_inf = {"coredll.dll": {"PegDeleteRecord": {
            "prototype": "void *PegDeleteRecord(void);",
            "sig_source": "unknown", "sig_confidence": "none",
            "sig_evidence": ["owncode:thunk-kernel",
                             "owncode:no-retval"]}}}
        winner_inf = {"k.coredll.dll": {"PegDeleteRecord": {
            "prototype": "DWORD PegDeleteRecord(DWORD a0, DWORD a1);",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["owncode:prologue-2args",
                             "ghidra:disagree"],
            "ghidra_prototype":
                "void PegDeleteRecord(undefined1 param_1);"}}}
        loser = _km("coredll.dll", [resolve_export(
            "coredll.dll", _exp(1, "PegDeleteRecord"), loser_inf)])
        winner = _km("k.coredll.dll", [resolve_export(
            "k.coredll.dll", _exp(1, "PegDeleteRecord"), winner_inf)])
        normalize_duplicate_names([loser, winner])
        hdr_loser = _module_header(loser, "hungarian")
        hdr_winner = _module_header(winner, "hungarian")
        self.assertIn(
            "extern DWORD PegDeleteRecord(DWORD a0, DWORD a1);",
            hdr_loser)
        self.assertIn(
            "extern DWORD PegDeleteRecord(DWORD a0, DWORD a1);",
            hdr_winner)
        self.assertNotIn("extern void PegDeleteRecord(", hdr_loser)
        # ... but the loser's own evidence is still on display.
        self.assertIn("owncode:no-retval", hdr_loser)
        self.assertIn("dup-normalized-from:unknown", hdr_loser)


class TestRetiredConflicts(unittest.TestCase):
    """(d) Retired-conflict records carry the competing form as a
    provenance field, restored from the ablation file at
    generation time only."""

    def _ablation_file(self):
        # Ablation-shaped JSON (same shapes as
        # work/ablation/inference-v4-dict.json): Heap32 carries a
        # separate documented_prototype; ImageList's dict-run
        # prototype IS the documented form; SynthOther is present
        # but NOT a retired record, so it must restore nothing.
        data = {
            "toolhelp.dll": {"Heap32First": {
                "prototype": "DWORD Heap32First(DWORD a0, DWORD a1, "
                             "DWORD a2, DWORD a3);",
                "sig_source": "inferred-conflict",
                "sig_confidence": "low",
                "sig_evidence": ["owncode:prologue-4args",
                                 "dict:conflict"],
                "documented_prototype":
                    "BOOL Heap32First(LPHEAPENTRY32 lphe, "
                    "DWORD th32ProcessID, ULONG_PTR th32HeapID);"}},
            "coredll.dll": {
                "ImageList_Add": {
                    "prototype": "int ImageList_Add(HIMAGELIST himl, "
                                 "HBITMAP hbmImage, HBITMAP hbmMask);",
                    "sig_source": "documented",
                    "sig_confidence": "medium",
                    "sig_evidence": ["dict:match"]},
                "SynthOther": {
                    "prototype": "DWORD SynthOther(DWORD a0);",
                    "sig_source": "documented",
                    "sig_confidence": "medium",
                    "sig_evidence": ["dict:match"]}},
        }
        f = tempfile.NamedTemporaryFile("w", suffix=".json",
                                        delete=False)
        json.dump(data, f)
        f.close()
        return f.name

    def _inference(self):
        return {
            "toolhelp.dll": {"Heap32First": {
                "prototype": "DWORD Heap32First(DWORD a0, DWORD a1, "
                             "DWORD a2, DWORD a3);",
                "sig_source": "inferred", "sig_confidence": "low",
                "sig_evidence": ["owncode:prologue-4args",
                                 "v3:dict-conflict-retired"]}},
            "coredll.dll": {
                "ImageList_Add": {
                    "prototype": "void ImageList_Add(DWORD a0, DWORD a1, "
                                 "DWORD a2);",
                    "sig_source": "inferred", "sig_confidence": "low",
                    "sig_evidence": ["ir:function-retval-written:call",
                                     "v3:dict-conflict-retired"]},
                "SynthOther": {
                    "prototype": "DWORD SynthOther(DWORD a0);",
                    "sig_source": "inferred", "sig_confidence": "low",
                    "sig_evidence": ["owncode:prologue-1args"]},
                # Retired in the inference file but absent from the
                # ablation file: must be reported missing, never
                # invented.
                "ImageList_Gone": {
                    "prototype": "DWORD ImageList_Gone(DWORD a0);",
                    "sig_source": "inferred", "sig_confidence": "low",
                    "sig_evidence": ["v3:dict-conflict-retired"]}},
        }

    def test_loader_restores_both_competing_form_shapes(self):
        path = self._ablation_file()
        found, missing = load_retired_conflicts(path, self._inference())
        self.assertEqual(len(found), 2)
        self.assertEqual(missing, ["coredll.dll:ImageList_Gone"])
        proto, src = found[("toolhelp.dll", "Heap32First")]
        self.assertEqual(
            proto,
            "BOOL Heap32First(LPHEAPENTRY32 lphe, DWORD th32ProcessID, "
            "ULONG_PTR th32HeapID);")
        self.assertIn("documented_prototype", src)
        proto, src = found[("coredll.dll", "ImageList_Add")]
        self.assertEqual(
            proto,
            "int ImageList_Add(HIMAGELIST himl, HBITMAP hbmImage, "
            "HBITMAP hbmMask);")
        self.assertIn("documented", src)
        # A record present in the ablation file but NOT tagged
        # retired restores nothing.
        self.assertNotIn(("coredll.dll", "SynthOther"), found)

    def test_loader_without_file_restores_nothing(self):
        found, missing = load_retired_conflicts(None, self._inference())
        self.assertEqual(found, {})
        self.assertEqual(missing, [])

    def test_loader_missing_file_raises(self):
        with self.assertRaises(ValueError):
            load_retired_conflicts("/nonexistent/ablation.json",
                                   self._inference())

    def test_retired_record_header_carries_competing_form(self):
        path = self._ablation_file()
        found, _ = load_retired_conflicts(path, self._inference())
        inf = self._inference()
        r = resolve_export("toolhelp.dll", _exp(4, "Heap32First"),
                           inf, found)
        # The kept form is untouched: still device-derived.
        self.assertEqual(
            r.prototype,
            "DWORD Heap32First(DWORD a0, DWORD a1, DWORD a2, DWORD a3)")
        self.assertEqual(r.sig_confidence, "low")
        self.assertEqual(
            r.retired_conflict_prototype,
            "BOOL Heap32First(LPHEAPENTRY32 lphe, DWORD th32ProcessID, "
            "ULONG_PTR th32HeapID);")
        self.assertIn("documented_prototype",
                      r.retired_conflict_source)
        comment = _header_comment(r)
        self.assertIn("RETIRED CONFLICT", comment)
        self.assertIn(
            "BOOL Heap32First(LPHEAPENTRY32 lphe, DWORD th32ProcessID, "
            "ULONG_PTR th32HeapID);", comment)
        self.assertIn("historical record only", comment)
        # The ImageList shape renders the same way.
        r2 = resolve_export("coredll.dll", _exp(1, "ImageList_Add"),
                            inf, found)
        self.assertIn(
            "int ImageList_Add(HIMAGELIST himl, HBITMAP hbmImage, "
            "HBITMAP hbmMask);", _header_comment(r2))

    def test_no_retired_file_means_no_competing_form(self):
        # Default behaviour: the tool restores nothing and stays
        # free of dictionary-derived content unless the caller
        # explicitly passes the ablation file.
        inf = self._inference()
        r = resolve_export("toolhelp.dll", _exp(4, "Heap32First"), inf)
        self.assertEqual(r.retired_conflict_prototype, "")
        self.assertEqual(r.retired_conflict_source, "")
        self.assertNotIn("RETIRED CONFLICT", _header_comment(r))


if __name__ == "__main__":
    unittest.main()
