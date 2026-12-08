"""Tests for sdk/generate.py signature resolution (synthetic only).

Covers the DESIGN.md §6 pipeline (no dictionary since the 2026-12-05
redirect): inference stands on its own, unknown stays unknown,
ordinal-only placeholders, mangled-name placeholders, and the
duplicate-name normalisation that keeps wince.h compilable.
"""

import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.extract.model import ImageFile  # noqa: E402
from wince_analyzer.extract.model import InMemoryImageFileTable  # noqa: E402
from wince_analyzer.extract.model import Module as ModelModule  # noqa: E402
from wince_analyzer.extract.provenance import build_provenance_map  # noqa: E402
from wince_analyzer.formats.pe import Export  # noqa: E402
from wince_analyzer.sdk.generate import (  # noqa: E402
    AnalyzedImage,
    KitModule,
    ResolvedExport,
    _apply_nand_pe_decisions,
    _filter_kit_modules,
    _ghidra_agrees_with_kept,
    _has_split_adjudication,
    _header_comment,
    _image_kind_from_model,
    _is_split_adjudicated,
    _load_nand_callsites,
    _module_header,
    _sanitize_proto_name,
    _split_adjudicated_prototype,
    _trusted_unknown_prototype,
    _has_trusted_unknown_source,
    apply_naming,
    disambiguate_nand_stems,
    load_inference,
    nand_addon_class,
    nand_pe_shipped_decision,
    normalize_duplicate_names,
    prototypes_agree,
    resolve_export,
)
from wince_analyzer.sdk.types import WINCE_TYPES_H  # noqa: E402


def _exp(ordinal, name=None, forwarder=None):
    return Export(ordinal=ordinal, name=name, rva=0x1000 + ordinal,
                  forwarder=forwarder)


class TestResolveExport(unittest.TestCase):
    def test_no_inference_is_unknown(self):
        # No dictionary anymore: a well-known name with no inference
        # entry is unknown, not documented from anywhere else.
        r = resolve_export("coredll.dll", _exp(168, "CreateFileW"), {})
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.prototype, "void* CreateFileW(void)")
        self.assertEqual(r.c_name, "CreateFileW")

    def test_unknown_named(self):
        r = resolve_export("coredll.dll", _exp(9999, "SynthUnknownFn"), {})
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.prototype, "void* SynthUnknownFn(void)")

    def test_unknown_ordinal_only(self):
        r = resolve_export("coredll.dll", _exp(9998, None), {})
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.prototype, "void* Ordinal_9998(void)")
        self.assertTrue(r.c_name_is_placeholder)

    def test_mangled_name_placeholder(self):
        r = resolve_export("coredll.dll", _exp(1094, "??2@YAPAXI@Z"), {})
        self.assertTrue(r.c_name_is_placeholder)
        self.assertEqual(r.c_name, "Ordinal_1094")

    def test_forwarder_kept(self):
        r = resolve_export("coredll.dll",
                           _exp(100, "SynthFwd", forwarder="OTHER.Fn"), {})
        self.assertEqual(r.export.forwarder, "OTHER.Fn")

    def test_inference_stands_as_inferred(self):
        # The inference file's prototype stands on its own evidence;
        # there is no dictionary to confirm it against anymore.
        inf = {"coredll.dll": {"CreateFileW": {
            "prototype": "HANDLE CreateFileW(LPCWSTR lpFileName, "
                         "DWORD dwDesiredAccess, DWORD dwShareMode, "
                         "LPSECURITY_ATTRIBUTES lpSecurityAttributes, "
                         "DWORD dwCreationDisposition, "
                         "DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)",
            "sig_source": "inferred", "sig_confidence": "high",
            "sig_evidence": ["callsites:12-agree"]}}}
        r = resolve_export("coredll.dll", _exp(168, "CreateFileW"), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(r.sig_confidence, "high")
        self.assertIn("DWORD dwDesiredAccess", r.prototype)
        self.assertNotIn("dict:match", r.sig_evidence)

    def test_inference_stands_without_dictionary(self):
        # A short inferred form stands as-is: there is no dictionary
        # form to disagree with or to win over it anymore.
        inf = {"coredll.dll": {"CreateFileW": {
            "prototype": "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD x)",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["callsites:3-agree"]}}}
        r = resolve_export("coredll.dll", _exp(168, "CreateFileW"), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(
            r.prototype,
            "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD x)")
        self.assertNotIn("dict:conflict-resolved", r.sig_evidence)

    def test_high_confidence_inference_stands(self):
        # High confidence with 5 agreeing call sites: the inferred
        # form stands, unchanged — there is no override threshold
        # anymore because there is nothing to override.
        inf = {"coredll.dll": {"CreateFileW": {
            "prototype": "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD x)",
            "sig_source": "inferred", "sig_confidence": "high",
            "sig_evidence": ["callsites:5-agree"]}}}
        r = resolve_export("coredll.dll", _exp(168, "CreateFileW"), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(r.sig_confidence, "high")
        self.assertEqual(
            r.prototype,
            "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD x)")

    def test_confidence_preserved_without_winner_policy(self):
        # The winner policy is gone with the dictionary: whatever
        # confidence the inference file carries is what the kit
        # reports — no threshold re-decides it.
        for conf, ev in (("high", ["callsites:2-agree"]),
                         ("medium", ["callsites:5-agree"]),
                         ("high", ["callsites:2-split"]),
                         ("high", []),
                         ("low", ["owncode:prologue-2args"])):
            inf = {"coredll.dll": {"CreateFileW": {
                "prototype":
                    "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD x)",
                "sig_source": "inferred", "sig_confidence": conf,
                "sig_evidence": ev}}}
            r = resolve_export("coredll.dll", _exp(168, "CreateFileW"),
                               inf)
            self.assertEqual(r.sig_source, "inferred",
                             f"conf={conf} ev={ev}")
            self.assertEqual(r.sig_confidence, conf)

    def test_interlocked_increment_one_arg(self):
        # The concrete check from the old conflict fix: the corrected
        # inference (1 arg, own code + 2 agreeing sites) stands as
        # the 1-arg LONG form, not the old 4-arg DWORD form.
        inf = {"coredll.dll": {"InterlockedIncrement": {
            "prototype": "LONG InterlockedIncrement(LPLONG lpAddend);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["owncode:prologue-1args",
                             "callsites:2-agree", "retval:returned"]}}}
        r = resolve_export("coredll.dll",
                           _exp(10, "InterlockedIncrement"), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(r.prototype,
                         "LONG InterlockedIncrement(LPLONG lpAddend)")
        # The old 4-arg form must not appear anywhere in the result.
        self.assertNotIn("DWORD a3", r.prototype)
        self.assertNotIn("DWORD a3", r.sig_evidence)

    def test_varbstr_cy_inferred_form_stands(self):
        # VarBstrFromCy: the inference reads 5 DWORDs (CY in r0-r1
        # + out-pointer + lcid + dwFlags). The 5-DWORD placeholder
        # form stands as inferred; the DWORD-aware agreement check
        # against a reference prototype lives in TestPrototypesAgree.
        inf = {"oleaut32.dll": {"VarBstrFromCy": {
            "prototype": "DWORD VarBstrFromCy(DWORD a0, DWORD a1, "
                         "DWORD a2, DWORD a3, DWORD a4)",
            "sig_source": "inferred",
            "sig_confidence": "medium",
            "sig_evidence": ["owncode:prologue-5args",
                             "owncode:stack-1args",
                             "callsites:1-agree"]}}}
        r = resolve_export("oleaut32.dll", _exp(67, "VarBstrFromCy"),
                           inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(
            r.prototype,
            "DWORD VarBstrFromCy(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3, DWORD a4)")

    def test_heap32_inferred_form_stands(self):
        # toolhelp Heap32Next: the device code reads 2 DWORDs — the
        # 2-arg inferred form stands, low confidence, no agreeing
        # call sites. There is no dictionary form to disagree with
        # anymore.
        inf = {"toolhelp.dll": {"Heap32Next": {
            "prototype": "DWORD Heap32Next(DWORD a0, DWORD a1)",
            "sig_source": "inferred",
            "sig_confidence": "low",
            "sig_evidence": ["owncode:prologue-2args"]}}}
        r = resolve_export("toolhelp.dll", _exp(7, "Heap32Next"), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(r.prototype,
                         "DWORD Heap32Next(DWORD a0, DWORD a1)")

    def test_inference_by_ordinal_key(self):
        inf = {"coredll.dll": {"9998": {
            "prototype": "DWORD SynthOrdinalFn(HANDLE h)",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["owncode:prologue-1arg"]}}}
        r = resolve_export("coredll.dll", _exp(9998, None), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(r.prototype, "DWORD SynthOrdinalFn(HANDLE h)")

    def test_inference_by_ordinal_n_key(self):
        # The inference engine keys ordinal-only exports "Ordinal_N".
        inf = {"coredll.dll": {"Ordinal_9998": {
            "prototype": "DWORD Ordinal_9998(HANDLE h)",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["owncode:prologue-1arg"]}}}
        r = resolve_export("coredll.dll", _exp(9998, None), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(r.prototype, "DWORD Ordinal_9998(HANDLE h)")

    def test_inference_unknown_stays_unknown(self):
        # Inference says "unknown" (placeholder prototype, no code
        # evidence): the export stays unknown. There is no dictionary
        # to supply a signature for it anymore.
        inf = {"commdlg.dll": {"CommDlgExtendedError": {
            "prototype": "void *CommDlgExtendedError(void);",
            "sig_source": "unknown", "sig_confidence": "none",
            "sig_evidence": []}}}
        r = resolve_export("commdlg.dll",
                           _exp(1, "CommDlgExtendedError"), inf)
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.prototype,
                         "void* CommDlgExtendedError(void)")

    def test_inference_unknown_without_dict_stays_unknown(self):
        inf = {"coredll.dll": {"SynthUnknownFn": {
            "prototype": "void *SynthUnknownFn(void);",
            "sig_source": "unknown", "sig_confidence": "none",
            "sig_evidence": []}}}
        r = resolve_export("coredll.dll", _exp(9999, "SynthUnknownFn"),
                           inf)
        self.assertEqual(r.sig_source, "unknown")

    # -- No cross-module fallback (dictionary gone) ---------------
    # There is no dictionary and no twin-module fallback anymore:
    # an export resolves ONLY from its own module's inference entry.
    # A name known in another module (or a well-known Win32 name)
    # must not leak a signature into a module with no evidence.

    def test_no_cross_module_fallback_with_inference(self):
        # ieceext.dll exports InternetOpenW (synthetic case) with
        # its own inference: the inference stands on its own.
        inf = {"ieceext.dll": {"InternetOpenW": {
            "prototype": "DWORD InternetOpenW(DWORD a0, DWORD a1, "
                         "DWORD a2, DWORD a3, DWORD a4)",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["owncode:prologue-5args"]}}}
        r = resolve_export("ieceext.dll", _exp(12, "InternetOpenW"), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(
            r.prototype,
            "DWORD InternetOpenW(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3, DWORD a4)")

    def test_no_cross_module_fallback_without_inference(self):
        # No code evidence either: the export stays unknown even
        # though the name is a real Win32 API.
        r = resolve_export("ieceext.dll", _exp(12, "InternetOpenW"), {})
        self.assertEqual(r.sig_source, "unknown")

    def test_same_name_in_other_module_stays_unknown(self):
        # The legitimate twin case is gone with the dictionary:
        # k.coredll.dll has no inference entry of its own, so its
        # CreateFileW stays unknown even when coredll.dll HAS an
        # entry for the same name — the twin's evidence is not this
        # module's evidence.
        inf = {"coredll.dll": {"CreateFileW": {
            "prototype": "HANDLE CreateFileW(LPCWSTR lpFileName, "
                         "DWORD dwDesiredAccess, DWORD dwShareMode, "
                         "LPSECURITY_ATTRIBUTES lpSecurityAttributes, "
                         "DWORD dwCreationDisposition, "
                         "DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)",
            "sig_source": "inferred", "sig_confidence": "high",
            "sig_evidence": ["callsites:12-agree"]}}}
        r = resolve_export("k.coredll.dll", _exp(168, "CreateFileW"),
                           inf)
        self.assertEqual(r.sig_source, "unknown")
        r = resolve_export("coredll.dll", _exp(168, "CreateFileW"), inf)
        self.assertEqual(r.sig_source, "inferred")

    def test_well_known_names_without_inference_stay_unknown(self):
        # Well-known Win32 names resolve to nothing without an
        # inference entry: no dictionary exists to supply them.
        for name in ("CreateFileA", "CreateFileW", "ImageList_Create"):
            r = resolve_export("coredll.dll", _exp(1, name), {})
            self.assertEqual(r.sig_source, "unknown", name)

    def test_mangled_name_with_inference(self):
        inf = {"coredll.dll": {"??2@YAPAXI@Z": {
            "prototype": "DWORD ??2@YAPAXI@Z(DWORD a0, DWORD a1)",
            "sig_source": "inferred", "sig_confidence": "high",
            "sig_evidence": ["callsites:7-agree"]}}}
        r = resolve_export("coredll.dll", _exp(1095, "??2@YAPAXI@Z"), inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(r.prototype,
                         "DWORD Ordinal_1095(DWORD a0, DWORD a1)")
        self.assertTrue(r.c_name_is_placeholder)

    def test_load_inference_absent_is_empty(self):
        self.assertEqual(load_inference("/nonexistent/inference.json"), {})
        self.assertEqual(load_inference(None), {})

    def test_load_inference_rejects_malformed(self):
        import json
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                        delete=False) as f:
            json.dump({"coredll.dll": {"CreateFileW": {"nope": 1}}}, f)
            path = f.name
        with self.assertRaises(ValueError):
            load_inference(path)


class TestTrustedUnknownPrototype(unittest.TestCase):
    """Round 11, worker E: unknown-source/medium records whose
    prototype is trusted (see _trusted_unknown_prototype in
    generate.py). The file's prototype is emitted, the sig_source
    label stays "unknown", and the record competes in
    duplicate-name normalisation as unknown -- so it can fill a
    void* slot but never displace an inferred form.
    """

    def _inf(self, proto, conf="medium", evidence=None):
        return {"synth.dll": {"SynthFn": {
            "prototype": proto, "sig_source": "unknown",
            "sig_confidence": conf,
            "sig_evidence": evidence if evidence is not None else [
                "v5:source:dyninv:unicorn-v2",
                "v5:source:stream-contract"]}}}

    def test_stream_contract_medium_is_trusted(self):
        # The round-4 class-B shape: DWORD 3-arg prototype, medium,
        # dyninv + stream-contract evidence.
        r = resolve_export(
            "synth.dll", _exp(1, "SynthFn"),
            self._inf("DWORD SynthFn(DWORD a0, DWORD a1, DWORD a2);"))
        self.assertEqual(r.prototype,
                         "DWORD SynthFn(DWORD a0, DWORD a1, DWORD a2)")
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.sig_confidence, "medium")
        self.assertIn("trusted-unknown-prototype", r.sig_evidence)

    def test_kcall_void_star_return_is_kept_verbatim(self):
        # A live-trace prototype whose return is the undetermined
        # void* placeholder: the argc is trusted, the placeholder
        # return is kept exactly as the file states it (round-9/10
        # merge precedent -- a trace determines argc, not return).
        inf = {"synth.dll": {"SynthFn": {
            "prototype": "void *SynthFn(DWORD a0, DWORD a1);",
            "sig_source": "unknown", "sig_confidence": "medium",
            "sig_evidence": ["round10:kcall-argtype-not-determined",
                             "v5:source:round10:kcall-live"]}}}
        r = resolve_export("synth.dll", _exp(1, "SynthFn"), inf)
        self.assertEqual(r.prototype, "void *SynthFn(DWORD a0, DWORD a1)")
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.sig_confidence, "medium")

    def test_low_confidence_is_not_trusted(self):
        # The 10 romfsd FSD twin-transfer records are unknown/low
        # with real prototypes: the guard is medium-only, so they
        # stay void* placeholders.
        r = resolve_export(
            "synth.dll", _exp(1, "SynthFn"),
            self._inf("DWORD SynthFn(DWORD a0, DWORD a1);",
                      conf="low",
                      evidence=["round10:stub-body-setlasterror5",
                                "round10:twin-agree-2-verbatim",
                                "round6:twin-transfer",
                                "v5:source:round10:exploration"]))
        self.assertEqual(r.prototype, "void* SynthFn(void)")
        self.assertEqual(r.sig_confidence, "none")
        self.assertNotIn("trusted-unknown-prototype", r.sig_evidence)

    def test_unnamed_source_is_not_trusted(self):
        # Medium + real prototype but no named live/dynamic source:
        # twin-transfer / exploration evidence alone does not
        # qualify, and neither does a bare v5:source: prefix tag
        # outside the explicit set.
        for evidence in (
                ["round6:twin-transfer",
                 "v5:source:round10:exploration"],
                ["v5:source:round8:nand-ghidra"],
                ["v5:source:round10:held"]):
            r = resolve_export(
                "synth.dll", _exp(1, "SynthFn"),
                self._inf("DWORD SynthFn(DWORD a0, DWORD a1);",
                          evidence=evidence))
            self.assertEqual(r.prototype, "void* SynthFn(void)",
                             evidence)
            self.assertEqual(r.sig_confidence, "none", evidence)

    def test_void_star_placeholder_is_not_trusted(self):
        # A "void* X(void)" form carries no signature (undetermined
        # return AND zero args): even at medium with a trusted
        # source tag it stays a placeholder.
        r = resolve_export(
            "synth.dll", _exp(1, "SynthFn"),
            self._inf("void *SynthFn(void);"))
        self.assertEqual(r.prototype, "void* SynthFn(void)")
        self.assertEqual(r.sig_confidence, "none")
        self.assertNotIn("trusted-unknown-prototype", r.sig_evidence)

    def test_helper_rejects_each_missing_condition(self):
        base = {"prototype": "DWORD SynthFn(DWORD a0);",
                "sig_source": "unknown", "sig_confidence": "medium",
                "sig_evidence": ["v5:source:round9:gdbstub-live"]}
        self.assertTrue(_trusted_unknown_prototype(base))
        self.assertFalse(_trusted_unknown_prototype(
            dict(base, sig_confidence="low")))
        self.assertFalse(_trusted_unknown_prototype(
            dict(base, sig_evidence=["owncode:prologue-1args"])))
        self.assertFalse(_trusted_unknown_prototype(
            dict(base, prototype="void *SynthFn(void);")))
        self.assertFalse(_trusted_unknown_prototype(
            dict(base, prototype="")))
        # A determined 0-arg return IS a real prototype.
        self.assertTrue(_trusted_unknown_prototype(
            dict(base, prototype="DWORD SynthFn(void);")))

    def test_header_comment_is_honest_for_trusted(self):
        # The comment keeps the "/* UNKNOWN SIGNATURE" prefix (the
        # verifier counts one marking per export) but must NOT
        # claim a placeholder is kept when a real prototype is
        # declared below it.
        r = resolve_export(
            "synth.dll", _exp(1, "SynthFn"),
            self._inf("DWORD SynthFn(DWORD a0, DWORD a1, DWORD a2);"))
        comment = _header_comment(r)
        self.assertTrue(comment.startswith("/* UNKNOWN SIGNATURE"),
                        comment)
        self.assertIn("(medium,", comment)
        self.assertNotIn("placeholder void* kept", comment)
        self.assertIn("trusted-unknown rule", comment)

    def test_trusted_never_displaces_inferred_twin(self):
        # Regression guard for the round-11 simulation: a
        # body-confirmed inferred 1-arg form (busenum Open) must
        # NOT be displaced by a trusted contract-assumed 3-arg
        # form (battdrvr Open) -- the trusted record competes as
        # unknown (source priority 0) and loses.
        inf = {
            "busenum.dll": {"Open": {
                "prototype": "DWORD Open(DWORD a0);",
                "sig_source": "inferred", "sig_confidence": "medium",
                "sig_evidence": ["owncode:prologue-1args",
                                 "ir:function-dataflow-r0-read",
                                 "ghidra:agree"]}},
            "battdrvr.dll": {"Open": {
                "prototype": "DWORD Open(DWORD a0, DWORD a1, DWORD a2);",
                "sig_source": "unknown", "sig_confidence": "medium",
                "sig_evidence": ["owncode:no-retval",
                                 "v5:source:dyninv:unicorn-v2",
                                 "v5:source:stream-contract"]}},
        }
        from types import SimpleNamespace
        modules = []
        for mod, ordinal in (("busenum.dll", 1), ("battdrvr.dll", 5)):
            km = KitModule(name=mod, path="\\\\Windows\\\\" + mod,
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            km.exports = [resolve_export(mod, _exp(ordinal, "Open"),
                                         inf)]
            modules.append(km)
        normalize_duplicate_names(modules)
        for km in modules:
            self.assertEqual(km.exports[0].prototype,
                             "DWORD Open(DWORD a0)")
            self.assertEqual(km.exports[0].sig_source, "inferred")

    def test_trusted_fills_all_unknown_void_star_group(self):
        # The DSK_* shape: every copy of the name is unknown, the
        # trusted medium forms agree, the void* copies adopt them.
        # No inferred twin exists, so the group keeps sig_source
        # unknown (with real prototypes) -- the manifest counts
        # reflect the headers, not the file.
        inf = {
            "nand00.dll": {"DSK_Open": {
                "prototype": "DWORD DSK_Open(DWORD a0, DWORD a1, "
                             "DWORD a2);",
                "sig_source": "unknown", "sig_confidence": "medium",
                "sig_evidence": ["v5:source:dyninv:unicorn-v2",
                                 "v5:source:stream-contract"]}},
            "nand01.dll": {"DSK_Open": {
                "prototype": "void *DSK_Open(void);",
                "sig_source": "unknown", "sig_confidence": "none",
                "sig_evidence": []}},
        }
        from types import SimpleNamespace
        modules = []
        for mod in ("nand00.dll", "nand01.dll"):
            km = KitModule(name=mod, path="\\\\Windows\\\\" + mod,
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            km.exports = [resolve_export(mod, _exp(8, "DSK_Open"), inf)]
            modules.append(km)
        choices = []
        normalize_duplicate_names(modules, choices)
        for km in modules:
            self.assertEqual(
                km.exports[0].prototype,
                "DWORD DSK_Open(DWORD a0, DWORD a1, DWORD a2)")
            self.assertEqual(km.exports[0].sig_source, "unknown")

    def test_trusted_identical_to_canonical_keeps_unknown_label(self):
        # The 26 round-11 label-only records: the trusted file
        # prototype is textually identical to the canonical
        # inferred twin's, so no dup rewrite fires and the record
        # keeps its own unknown label (manifest sig_inferred falls
        # by exactly these records; the prototype is unchanged).
        inf = {
            "regenum.dll": {"Deinit": {
                "prototype": "DWORD Deinit(DWORD a0);",
                "sig_source": "inferred", "sig_confidence": "medium",
                "sig_evidence": ["owncode:prologue-1args"]}},
            "afd.dll": {"Deinit": {
                "prototype": "DWORD Deinit(DWORD a0);",
                "sig_source": "unknown", "sig_confidence": "medium",
                "sig_evidence": ["v5:source:dyninv:unicorn-v2",
                                 "v5:source:stream-contract"]}},
        }
        from types import SimpleNamespace
        modules = []
        for mod, ordinal in (("regenum.dll", 1), ("afd.dll", 3)):
            km = KitModule(name=mod, path="\\\\Windows\\\\" + mod,
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            km.exports = [resolve_export(mod, _exp(ordinal, "Deinit"),
                                         inf)]
            modules.append(km)
        choices = []
        self.assertEqual(normalize_duplicate_names(modules, choices), 0)
        self.assertEqual(choices, [])
        afd = modules[1].exports[0]
        self.assertEqual(afd.prototype, "DWORD Deinit(DWORD a0)")
        self.assertEqual(afd.sig_source, "unknown")
        self.assertEqual(afd.sig_confidence, "medium")

    def test_dup_loser_to_inferred_has_plain_naming_comment(self):
        # A trusted record rewritten to an inferred canonical (the
        # battdrvr Open case) must NOT carry trusted wording in its
        # NAMING comment: the declaration shown is the canonical
        # inferred form, not the trusted file form. (The marker tag
        # survives in the loser's evidence list, so the comment
        # override must check sig_source, not just the marker.)
        from types import SimpleNamespace
        inf = {
            "busenum.dll": {"Open": {
                "prototype": "DWORD Open(DWORD a0);",
                "sig_source": "inferred", "sig_confidence": "medium",
                "sig_evidence": ["owncode:prologue-1args",
                                 "ir:function-dataflow-r0-read",
                                 "ghidra:agree"]}},
            "battdrvr.dll": {"Open": {
                "prototype": "DWORD Open(DWORD a0, DWORD a1, DWORD a2);",
                "sig_source": "unknown", "sig_confidence": "medium",
                "sig_evidence": ["owncode:no-retval",
                                 "v5:source:dyninv:unicorn-v2",
                                 "v5:source:stream-contract"]}},
        }
        modules = []
        for mod, ordinal in (("busenum.dll", 1), ("battdrvr.dll", 5)):
            km = KitModule(name=mod, path="\\\\Windows\\\\" + mod,
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            km.exports = [resolve_export(mod, _exp(ordinal, "Open"),
                                         inf)]
            modules.append(km)
        normalize_duplicate_names(modules)
        hdr = _module_header(modules[1], "hungarian")
        self.assertIn("extern DWORD Open(DWORD a0);", hdr)
        self.assertIn("/* INFERRED (medium, ", hdr)
        self.assertNotIn("trusted-unknown rule", hdr)

    def test_trusted_keeps_dword_return_in_header(self):
        # The naming engine must not voidify a trusted DWORD return
        # on the strength of owncode:no-retval (which describes the
        # stub/thunk body, not the asserted prototype): unknown
        # status keeps the input prototype verbatim.
        from types import SimpleNamespace
        inf = {"synth.dll": {"SynthFn": {
            "prototype": "DWORD SynthFn(DWORD a0, DWORD a1, DWORD a2);",
            "sig_source": "unknown", "sig_confidence": "medium",
            "sig_evidence": ["owncode:no-retval",
                             "v5:source:dyninv:unicorn-v2",
                             "v5:source:stream-contract"]}}}
        km = KitModule(name="synth.dll", path="\\\\Windows\\\\synth.dll",
                       pe_bytes=b"", origin="rom-toc")
        km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                forwarder_count=0)
        km.exports = [resolve_export("synth.dll", _exp(1, "SynthFn"),
                                     inf)]
        hdr = _module_header(km, "hungarian")
        self.assertIn("extern DWORD SynthFn(DWORD a0, DWORD a1, "
                      "DWORD a2);", hdr)
        # And the NAMING comment must not claim a placeholder is
        # kept when the declaration above it is a real prototype
        # (the engine's unknown-status comment says exactly that).
        self.assertNotIn("placeholder prototype kept as-is", hdr)
        self.assertIn("trusted-unknown rule", hdr)
        self.assertIn("/* NAMING-GENERATED (medium): SynthFn", hdr)

    # -- round 12: the round-11 QEMU live-test pass tag --------------
    # D's 3 newly promoted medium records (k.coredll SleepTillTick,
    # GetPasswordActive, GetPasswordStatus, via QEMU Test11B) carry
    # v5:source:round11:qemu:test11b:pass.  The tag is a named
    # live/dynamic source tag, so it joins _TRUSTED_UNKNOWN_SOURCES
    # as a literal entry -- same shape as the round-9/10 tags, not
    # a prefix/pattern, and not a per-record allowlist.

    def _qemu_inf(self, proto, conf="medium", evidence=None):
        # The exact final12 evidence shape of the 3 D records.
        return {"k.coredll.dll": {"SleepTillTick": {
            "prototype": proto, "sig_source": "unknown",
            "sig_confidence": conf,
            "sig_evidence": evidence if evidence is not None else [
                "round11:holds:promote-ready-qemu",
                "round11:holds:return-type-from-ghidra-named",
                "v5:source:round11:holds",
                "v5:source:round11:qemu:test11b:pass",
                "v5:source:round8:stub-target"]}}}

    def test_qemu_test11b_pass_is_trusted(self):
        # Each of the 3 D shapes renders its REAL return type:
        # void (not void*), DWORD (not void*), void (not void*).
        for proto, want in (
                ("void SleepTillTick(void);",
                 "void SleepTillTick(void)"),
                ("DWORD GetPasswordActive(void);",
                 "DWORD GetPasswordActive(void)"),
                ("void GetPasswordStatus(void);",
                 "void GetPasswordStatus(void)")):
            name = want.split()[1].split("(")[0]
            inf = {"k.coredll.dll": {name: {
                "prototype": proto, "sig_source": "unknown",
                "sig_confidence": "medium",
                "sig_evidence": [
                    "round11:holds:promote-ready-qemu",
                    "round11:holds:return-type-from-ghidra-named",
                    "v5:source:round11:holds",
                    "v5:source:round11:qemu:test11b:pass",
                    "v5:source:round8:stub-target"]}}}
            r = resolve_export("k.coredll.dll", _exp(1, name), inf)
            self.assertEqual(r.prototype, want, proto)
            self.assertEqual(r.sig_source, "unknown")
            self.assertEqual(r.sig_confidence, "medium")
            self.assertIn("trusted-unknown-prototype",
                          r.sig_evidence)

    def test_qemu_tag_without_medium_is_not_trusted(self):
        # The guard is still medium-only: the same tag at none
        # (the Lock/UnLockEventLog correction shape) trusts nothing.
        r = resolve_export(
            "k.coredll.dll", _exp(1, "SleepTillTick"),
            self._qemu_inf("void SleepTillTick(void);", conf="none"))
        self.assertEqual(r.prototype, "void* SleepTillTick(void)")
        self.assertEqual(r.sig_confidence, "none")
        self.assertNotIn("trusted-unknown-prototype", r.sig_evidence)

    def test_promote_ready_tag_alone_is_not_trusted(self):
        # "round11:holds:promote-ready-qemu" names no live source
        # -- it is the merge's verdict, not the QEMU pass itself --
        # so without the v5:source qemu tag nothing is trusted.
        r = resolve_export(
            "k.coredll.dll", _exp(1, "SleepTillTick"),
            self._qemu_inf(
                "void SleepTillTick(void);",
                evidence=["round11:holds:promote-ready-qemu",
                          "round11:holds:return-type-from-ghidra-named",
                          "v5:source:round11:holds",
                          "v5:source:round8:stub-target"]))
        self.assertEqual(r.prototype, "void* SleepTillTick(void)")
        self.assertEqual(r.sig_confidence, "none")

    def test_trusted_qemu_fills_void_star_twin(self):
        # Dup group: the coredll twin is none/void* (no live tag),
        # the k. copy is trusted medium/real -- both headers render
        # the real form, the coredll twin as a dup-normalized
        # unknown (never promoted to inferred).
        from types import SimpleNamespace
        inf = {
            "coredll.dll": {"SleepTillTick": {
                "prototype": "void *SleepTillTick(void);",
                "sig_source": "unknown", "sig_confidence": "none",
                "sig_evidence": ["owncode:thunk-kernel",
                                 "owncode:no-retval"]}},
            "k.coredll.dll": {"SleepTillTick": {
                "prototype": "void SleepTillTick(void);",
                "sig_source": "unknown", "sig_confidence": "medium",
                "sig_evidence": [
                    "round11:holds:promote-ready-qemu",
                    "v5:source:round11:qemu:test11b:pass",
                    "v5:source:round8:stub-target"]}},
        }
        modules = []
        for mod, ordinal in (("coredll.dll", 1534),
                             ("k.coredll.dll", 1534)):
            km = KitModule(name=mod, path="\\\\Windows\\\\" + mod,
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            km.exports = [resolve_export(
                mod, _exp(ordinal, "SleepTillTick"), inf)]
            modules.append(km)
        normalize_duplicate_names(modules)
        for km in modules:
            self.assertEqual(km.exports[0].prototype,
                             "void SleepTillTick(void)")
            self.assertEqual(km.exports[0].sig_source, "unknown")
            self.assertEqual(km.exports[0].sig_confidence, "medium")
        self.assertIn("dup-normalized-from:unknown",
                      modules[0].exports[0].sig_evidence)
        # And the coredll twin's comments must be honest: its
        # declaration is the real canonical form, so neither the
        # §6.3 comment nor the NAMING comment may claim a
        # placeholder is kept (round-12 fix: a dup-normalized
        # unknown loser with a real declaration says it is the
        # duplicate-name canonical form instead).
        hdr = _module_header(modules[0], "hungarian")
        self.assertIn("extern void SleepTillTick(void);", hdr)
        self.assertNotIn("placeholder void* kept", hdr)
        self.assertNotIn("placeholder prototype kept as-is", hdr)
        self.assertIn("duplicate-name canonical form", hdr)
        self.assertIn("/* NAMING-GENERATED (medium): SleepTillTick",
                      hdr)

    def test_event_log_correction_is_not_trusted(self):
        # LockEventLog / UnLockEventLog (round 11, D): the k. copy
        # carries a real 1-arg prototype at confidence NONE with
        # holds:correction evidence and no live/dynamic source tag
        # (Test11B S2/S3 could not run -- no real handle). The
        # trusted set does not fix it, and must not: the guard is
        # medium-only, and the 1-arg form is an unproven correction,
        # not a promoted signature. The kit keeps the void*
        # placeholder, exactly as the inference file says.
        inf = {"k.coredll.dll": {"LockEventLog": {
            "prototype": "void *LockEventLog(DWORD a0);",
            "sig_source": "unknown", "sig_confidence": "none",
            "sig_evidence": ["round11:holds:correction",
                             "v5:source:round11:holds",
                             "v5:source:round8:stub-target"]}}}
        r = resolve_export("k.coredll.dll", _exp(1973, "LockEventLog"),
                           inf)
        self.assertEqual(r.prototype, "void* LockEventLog(void)")
        self.assertEqual(r.sig_confidence, "none")
        self.assertNotIn("trusted-unknown-prototype", r.sig_evidence)

    def test_signal_started_inferred_twin_wins(self):
        # SignalStarted (round 11, D): the coredll copy is
        # inferred/low 0-arg; the k. copy is unknown/none 1-arg.
        # Even if the k. form were trusted, it competes as unknown
        # (source priority 0) and can never displace the inferred
        # coredll form -- the kit legitimately renders 0-arg in
        # both headers, and the k. record is dup-normalized to it.
        from types import SimpleNamespace
        inf = {
            "coredll.dll": {"SignalStarted": {
                "prototype": "void SignalStarted(void);",
                "sig_source": "inferred", "sig_confidence": "low",
                "sig_evidence": ["owncode:thunk-kernel",
                                 "owncode:no-retval",
                                 "v5:source:propagation:P4",
                                 "caller-modal:0-share-0.80"]}},
            "k.coredll.dll": {"SignalStarted": {
                "prototype": "void SignalStarted(DWORD a0);",
                "sig_source": "unknown", "sig_confidence": "none",
                "sig_evidence": ["round11:holds:correction",
                                 "v5:source:round11:holds",
                                 "v5:source:round8:stub-target"]}},
        }
        modules = []
        for mod in ("coredll.dll", "k.coredll.dll"):
            km = KitModule(name=mod, path="\\\\Windows\\\\" + mod,
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            km.exports = [resolve_export(
                mod, _exp(639, "SignalStarted"), inf)]
            modules.append(km)
        normalize_duplicate_names(modules)
        for km in modules:
            self.assertEqual(km.exports[0].prototype,
                             "void SignalStarted(void)")
        self.assertEqual(modules[0].exports[0].sig_source, "inferred")
        self.assertIn("dup-normalized-from:unknown",
                      modules[1].exports[0].sig_evidence)

    # -- round 18: QEMU-pass tag from a numbered test round --------
    # The round-11 rule admitted only the explicit set; dirunlock
    # (final18, edwopt.dll) failed condition 3 because its live
    # test18 PASS leg is tagged v5:source:round17:test18 -- the
    # round-16/17 merge shorthand, written only for candidates
    # whose live QEMU leg PASSED. The extension is a general rule:
    # a QEMU-pass tag from a numbered test round qualifies, in
    # either attested spelling (round<R>:test<T> shorthand or
    # round<R>:qemu:test<T>:pass long form). It is NOT a prefix
    # match and NOT a per-record entry.

    def _dirunlock_inf(self, proto=None, conf="medium", evidence=None):
        # The exact final18 evidence shape of e_f_opt_dirunlock.
        return {"edwopt.dll": {"e_f_opt_dirunlock": {
            "prototype": proto if proto is not None
            else "void e_f_opt_dirunlock(LPHANDLE phLock);",
            "sig_source": "unknown", "sig_confidence": conf,
            "sig_evidence": evidence if evidence is not None else [
                "owncode:no-retval",
                "round17:test18:argc-correction",
                "v5:source:round17:test18"]}}}

    def test_test18_shorthand_tag_rescues_dirunlock(self):
        # The motivating case: medium + real 1-arg void prototype
        # + v5:source:round17:test18 (test18 S39-6u PASS live in
        # QEMU) renders the real prototype, label stays unknown.
        r = resolve_export(
            "edwopt.dll", _exp(19, "e_f_opt_dirunlock"),
            self._dirunlock_inf())
        self.assertEqual(r.prototype,
                         "void e_f_opt_dirunlock(LPHANDLE phLock)")
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.sig_confidence, "medium")
        self.assertIn("trusted-unknown-prototype", r.sig_evidence)
        self.assertIn("v5:source:round17:test18", r.sig_evidence)

    def test_test17_shorthand_tag_also_qualifies(self):
        # Same shorthand, earlier round: round16:test17 (test17
        # S36-8/S38-1 PASS legs) qualifies by the same pattern --
        # the rule is by tag shape, not by round number.
        r = resolve_export(
            "edwopt.dll", _exp(19, "e_f_opt_dirunlock"),
            self._dirunlock_inf(evidence=[
                "owncode:no-retval",
                "round16:test17:return-type-correction",
                "v5:source:round16:test17"]))
        self.assertEqual(r.prototype,
                         "void e_f_opt_dirunlock(LPHANDLE phLock)")
        self.assertIn("trusted-unknown-prototype", r.sig_evidence)

    def test_numbered_round_qemu_long_form_qualifies(self):
        # The round-9/10/11 long form is the same rule, not a
        # one-off for test11b: round10:qemu:test11:pass qualifies.
        for tag in ("v5:source:round10:qemu:test11:pass",
                    "v5:source:round9:qemu:test9:pass",
                    "v5:source:round18:qemu:test19:pass",
                    "v5:source:round18:test19:pass"):
            self.assertTrue(_has_trusted_unknown_source([tag]), tag)
            r = resolve_export(
                "edwopt.dll", _exp(19, "e_f_opt_dirunlock"),
                self._dirunlock_inf(evidence=[
                    "owncode:no-retval", tag]))
            self.assertEqual(
                r.prototype,
                "void e_f_opt_dirunlock(LPHANDLE phLock)", tag)
            self.assertIn("trusted-unknown-prototype",
                          r.sig_evidence, tag)

    def test_trusted_named_parameter_gets_comment_line(self):
        # Round 18: dirunlock's filed prototype carries a REAL
        # parameter name (phLock, not a0). The verifier
        # (naming/SPEC.md §6) requires every non-aN parameter
        # name to have an "a{i} -> <name> [" line in the NAMING
        # comment -- the old trusted wording ("a0.. kept as
        # placeholders") would both lie and fail verification.
        # The line must be bracketed as kept as-is from the file,
        # NOT as evidence-derived by the naming engine.
        from types import SimpleNamespace
        inf = self._dirunlock_inf()
        km = KitModule(name="edwopt.dll",
                       path="\\\\Windows\\\\edwopt.dll",
                       pe_bytes=b"", origin="rom-toc")
        km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                forwarder_count=0)
        km.exports = [resolve_export(
            "edwopt.dll", _exp(19, "e_f_opt_dirunlock"), inf)]
        hdr = _module_header(km, "hungarian")
        self.assertIn("extern void e_f_opt_dirunlock(LPHANDLE phLock);",
                      hdr)
        self.assertIn("a0 -> phLock [trusted-unknown-prototype, "
                      "medium: kept as-is from the inference file; "
                      "name NOT re-derived]", hdr)
        self.assertNotIn("a0.. kept as placeholders", hdr)

    def test_pred0_tag_does_not_qualify(self):
        # setlocale (final18, edwopt.dll): low + static caller
        # audit / documented-form evidence, no live QEMU leg.
        # v5:source:round17:pred0 names static work, not a QEMU
        # pass -- it must not rescue the record, at low OR at
        # medium (condition 3 fails independently of condition 1).
        for conf in ("low", "medium"):
            r = resolve_export(
                "edwopt.dll", _exp(38, "e_f_opt_setlocale"),
                {"edwopt.dll": {"e_f_opt_setlocale": {
                    "prototype":
                        "void *e_f_opt_setlocale(DWORD a0, LPVOID a1);",
                    "sig_source": "unknown", "sig_confidence": conf,
                    "sig_evidence": [
                        "round17:pred0:correction-2arg",
                        "v5:source:round17:pred0"]}}})
            self.assertEqual(r.prototype,
                             "void* e_f_opt_setlocale(void)", conf)
            self.assertEqual(r.sig_confidence, "none", conf)
            self.assertNotIn("trusted-unknown-prototype",
                             r.sig_evidence, conf)

    def test_non_qemu_round_tags_do_not_qualify(self):
        # The pattern is anchored and test-specific: fsd / held /
        # exploration work from a numbered round, a bare round tag,
        # and the legacy unnumbered qemu:test pass tag are all
        # outside the rule.
        for tag in ("v5:source:round17:fsd",
                    "v5:source:round10:held",
                    "v5:source:round10:exploration",
                    "v5:source:round17:test",
                    "v5:source:qemu:test4:pass",
                    "v5:source:qemu-test2:pass"):
            self.assertFalse(_has_trusted_unknown_source([tag]),
                             tag)
            r = resolve_export(
                "edwopt.dll", _exp(19, "e_f_opt_dirunlock"),
                self._dirunlock_inf(evidence=["owncode:no-retval",
                                              tag]))
            self.assertEqual(r.prototype,
                             "void* e_f_opt_dirunlock(void)", tag)
            self.assertNotIn("trusted-unknown-prototype",
                             r.sig_evidence, tag)


class TestSplitAdjudicationRendering(unittest.TestCase):
    """Round 21, worker A: split-aware rendering.

    A twin pair the merge adjudicated as GENUINELY different --
    user-mode argc (impl consumption) vs kernel-mode argc (the k
    wrapper's marshal count) -- must render EACH copy's own form
    instead of converging on the twin.  The fixtures below use a
    synthetic name (SynthSplitFn) in the exact round-20 shape
    (coredll unknown/low with the split tag, k.coredll
    inferred/low with a prologue): the rule is driven by the
    merge-written tag, never by a function or module name.
    """

    def _split_inf(self, proto_user=None, proto_kern=None,
                   user_tag=True, user_source="unknown",
                   user_conf="low", kern_source="inferred",
                   kern_conf="low", user_evidence=None):
        user_ev = (user_evidence if user_evidence is not None else [
            "owncode:no-retval", "owncode:thunk-kernel",
            "round18:dup:twin-verified",
            "v5:source:round18:dup", "v5:source:round20:set7"])
        if user_tag:
            user_ev = user_ev + ["round20:set7:split-adjudication"]
        return {
            "coredll.dll": {"SynthSplitFn": {
                "prototype": proto_user if proto_user is not None
                else ("DWORD SynthSplitFn(DWORD a0, DWORD a1, "
                      "DWORD a2, DWORD a3);"),
                "sig_source": user_source,
                "sig_confidence": user_conf,
                "sig_evidence": user_ev}},
            "k.coredll.dll": {"SynthSplitFn": {
                "prototype": proto_kern if proto_kern is not None
                else "DWORD SynthSplitFn(DWORD a0, DWORD a1);",
                "sig_source": kern_source,
                "sig_confidence": kern_conf,
                "sig_evidence": ["owncode:prologue-2args",
                                 "ghidra:disagree"],
                "ghidra_prototype":
                    "void SynthSplitFn(undefined1 param_1);"}},
        }

    def _split_modules(self, **kwargs):
        from types import SimpleNamespace
        inf = self._split_inf(**kwargs)
        modules = []
        for mod, ordinal in (("coredll.dll", 2590),
                             ("k.coredll.dll", 2590)):
            km = KitModule(name=mod, path="\\\\Windows\\\\" + mod,
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            km.exports = [resolve_export(
                mod, _exp(ordinal, "SynthSplitFn"), inf)]
            modules.append(km)
        return modules

    def test_low_split_tag_is_trusted(self):
        # The round-20 shape: unknown/low with a real prototype
        # and the split-adjudication tag -- the file's form is
        # emitted, the label stays unknown, the confidence stays
        # low (no confidence floor: the tag IS the evidence).
        r = resolve_export("coredll.dll", _exp(2590, "SynthSplitFn"),
                           self._split_inf())
        self.assertEqual(
            r.prototype,
            "DWORD SynthSplitFn(DWORD a0, DWORD a1, DWORD a2, DWORD a3)")
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.sig_confidence, "low")
        self.assertIn("split-adjudicated-prototype", r.sig_evidence)

    def test_helper_conditions(self):
        base = {"prototype": "DWORD SynthSplitFn(DWORD a0);",
                "sig_source": "unknown", "sig_confidence": "low",
                "sig_evidence": ["round20:set7:split-adjudication"]}
        self.assertTrue(_split_adjudicated_prototype(base))
        # No tag: the low/unknown record stays a placeholder.
        self.assertFalse(_split_adjudicated_prototype(
            dict(base, sig_evidence=["owncode:thunk-kernel"])))
        # Placeholder prototype: no form to keep.
        self.assertFalse(_split_adjudicated_prototype(
            dict(base, prototype="void *SynthSplitFn(void);")))
        self.assertFalse(_split_adjudicated_prototype(
            dict(base, prototype="")))
        # The tag generalises over rounds and sets -- it is not
        # a round-20 / set-7 allowlist.
        self.assertTrue(_split_adjudicated_prototype(
            dict(base, sig_evidence=[
                "round21:set8:split-adjudication"])))
        # Lookalike tags are NOT adjudications: call-site counts
        # (callsites:N-split) and any unanchored substring.
        self.assertFalse(_has_split_adjudication(
            ["callsites:3-split"]))
        self.assertFalse(_has_split_adjudication(
            ["round20:set7:split"]))
        self.assertFalse(_has_split_adjudication(
            ["round20:set7:split-adjudication-extra"]))
        self.assertTrue(_has_split_adjudication(
            ["round20:set7:split-adjudication"]))
        self.assertTrue(_has_split_adjudication(
            ["split-adjudicated-prototype"]))

    def test_split_tag_without_real_prototype_is_not_trusted(self):
        # A merge tag on a void* placeholder record trusts
        # nothing: there is no form to keep.
        r = resolve_export(
            "coredll.dll", _exp(2590, "SynthSplitFn"),
            self._split_inf(
                proto_user="void *SynthSplitFn(void);"))
        self.assertEqual(r.prototype, "void* SynthSplitFn(void)")
        self.assertEqual(r.sig_confidence, "none")
        self.assertNotIn("split-adjudicated-prototype",
                         r.sig_evidence)

    def test_split_group_keeps_both_forms(self):
        # The core of the rule: neither copy is rewritten, the
        # exemption is recorded, and both copies are flagged
        # with their sibling's header guard.
        modules = self._split_modules()
        choices, split_choices = [], []
        self.assertEqual(
            normalize_duplicate_names(modules, choices, split_choices),
            0)
        self.assertEqual(choices, [])
        self.assertEqual(len(split_choices), 1)
        rec = split_choices[0]
        self.assertEqual(rec["name"], "SynthSplitFn")
        self.assertEqual(rec["stage"], "inference")
        self.assertEqual(rec["umbrella_module"], "coredll.dll")
        user, kern = modules[0].exports[0], modules[1].exports[0]
        self.assertEqual(
            user.prototype,
            "DWORD SynthSplitFn(DWORD a0, DWORD a1, DWORD a2, DWORD a3)")
        self.assertEqual(user.sig_source, "unknown")
        self.assertEqual(user.sig_confidence, "low")
        self.assertEqual(
            kern.prototype, "DWORD SynthSplitFn(DWORD a0, DWORD a1)")
        self.assertEqual(kern.sig_source, "inferred")
        self.assertNotIn("dup-normalized-from:unknown",
                         user.sig_evidence)
        self.assertTrue(user.split_adjudicated)
        self.assertTrue(kern.split_adjudicated)
        self.assertEqual(user.split_sibling_guards,
                         ("WINCE_K_COREDLL_H",))
        self.assertEqual(kern.split_sibling_guards,
                         ("WINCE_COREDLL_H",))
        self.assertTrue(_is_split_adjudicated(user))
        self.assertFalse(_is_split_adjudicated(kern))

    def test_split_agreeing_twins_are_untouched(self):
        # The exemption fires only when convergence would
        # actually rewrite a split form away: twins that already
        # agree are untouched (no flag, no manifest record).
        modules = self._split_modules(
            proto_kern="DWORD SynthSplitFn(DWORD a0, DWORD a1, "
                       "DWORD a2, DWORD a3);")
        split_choices = []
        self.assertEqual(
            normalize_duplicate_names(modules, [], split_choices), 0)
        self.assertEqual(split_choices, [])
        for km in modules:
            self.assertFalse(km.exports[0].split_adjudicated)
            self.assertEqual(km.exports[0].split_sibling_guards, ())

    def test_split_without_tag_still_converges(self):
        # Control: the same pair WITHOUT the tag behaves exactly
        # as before round 21 -- the unknown copy is discarded to
        # void*, then converged onto the inferred k form.
        modules = self._split_modules(user_tag=False)
        choices = []
        self.assertEqual(normalize_duplicate_names(modules, choices), 1)
        self.assertEqual(len(choices), 1)
        self.assertEqual(choices[0]["reason"],
                         "higher source priority")
        user = modules[0].exports[0]
        self.assertEqual(
            user.prototype, "DWORD SynthSplitFn(DWORD a0, DWORD a1)")
        self.assertEqual(user.sig_source, "inferred")
        self.assertIn("dup-normalized-from:unknown", user.sig_evidence)
        self.assertFalse(user.split_adjudicated)

    def test_split_on_inferred_record_exempts_too(self):
        # The exemption is not limited to unknown-source copies:
        # a future split whose user-mode copy is inferred (both
        # copies inferred, forms differ, tag on one) is exempt
        # the same way.
        modules = self._split_modules(user_source="inferred",
                                      user_conf="low")
        split_choices = []
        self.assertEqual(
            normalize_duplicate_names(modules, [], split_choices), 0)
        self.assertEqual(len(split_choices), 1)
        self.assertEqual(
            modules[0].exports[0].prototype,
            "DWORD SynthSplitFn(DWORD a0, DWORD a1, DWORD a2, DWORD a3)")
        self.assertEqual(
            modules[1].exports[0].prototype,
            "DWORD SynthSplitFn(DWORD a0, DWORD a1)")

    def test_header_comment_is_honest_for_split(self):
        # The comment keeps the "/* UNKNOWN SIGNATURE" prefix
        # (the verifier counts one marking per export) but must
        # NOT claim a placeholder is kept when a real prototype
        # is declared below it.
        r = resolve_export("coredll.dll", _exp(2590, "SynthSplitFn"),
                           self._split_inf())
        comment = _header_comment(r)
        self.assertTrue(comment.startswith("/* UNKNOWN SIGNATURE"),
                        comment)
        self.assertIn("(low,", comment)
        self.assertNotIn("placeholder void* kept", comment)
        self.assertIn("split-adjudication rule", comment)
        self.assertIn("NOT converged onto the twin", comment)

    def test_split_keeps_dword_return_in_header(self):
        # The naming engine must not voidify the split DWORD
        # return on the strength of owncode:no-retval (which
        # describes the stub/thunk body, not the asserted
        # prototype), and each header must render its own form
        # with the sibling guard around it.
        modules = self._split_modules()
        normalize_duplicate_names(modules, [], [])
        user_hdr = _module_header(modules[0], "hungarian")
        kern_hdr = _module_header(modules[1], "hungarian")
        self.assertIn(
            "extern DWORD SynthSplitFn(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3);", user_hdr)
        self.assertNotIn(
            "extern DWORD SynthSplitFn(DWORD a0, DWORD a1);", user_hdr)
        self.assertIn(
            "extern DWORD SynthSplitFn(DWORD a0, DWORD a1);", kern_hdr)
        self.assertNotIn("placeholder void* kept", user_hdr)
        self.assertNotIn("placeholder prototype kept as-is", user_hdr)
        self.assertIn("split-adjudication rule", user_hdr)
        self.assertIn("/* NAMING-GENERATED (low): SynthSplitFn",
                      user_hdr)
        self.assertIn("#ifndef WINCE_K_COREDLL_H", user_hdr)
        self.assertIn("#ifndef WINCE_COREDLL_H", kern_hdr)
        self.assertIn("split-adjudicated SynthSplitFn", user_hdr)

    def test_named_stage_keeps_split_declarations(self):
        # The named stage must not re-converge what the inference
        # stage split: the named declarations stay different, and
        # the skip is recorded.
        modules = self._split_modules()
        normalize_duplicate_names(modules, [], [])
        naming_split = []
        stats = apply_naming(modules, "hungarian", [],
                             split_choices=naming_split)
        self.assertEqual(stats["named_normalized"], 0)
        self.assertEqual(len(naming_split), 1)
        self.assertEqual(naming_split[0]["stage"], "named")
        user, kern = modules[0].exports[0], modules[1].exports[0]
        self.assertEqual(
            user.named_declaration,
            "extern DWORD SynthSplitFn(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3);")
        self.assertEqual(
            kern.named_declaration,
            "extern DWORD SynthSplitFn(DWORD a0, DWORD a1);")
        user_hdr = _module_header(modules[0], "hungarian")
        kern_hdr = _module_header(modules[1], "hungarian")
        self.assertIn(
            "extern DWORD SynthSplitFn(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3);", user_hdr)
        self.assertIn(
            "extern DWORD SynthSplitFn(DWORD a0, DWORD a1);", kern_hdr)

    @unittest.skipUnless(shutil.which("clang-18"),
                         "clang-18 not installed")
    def test_split_umbrella_compiles(self):
        # End to end: the two headers declare DIFFERENT
        # prototypes for one name, yet wince.h (which includes
        # both) still compiles, each header standalone still
        # compiles, and even the reverse include order compiles
        # (first-included header's form wins, never a conflict).
        # Without the guard this fails with clang's "conflicting
        # types" error -- the guard is what makes the split safe.
        modules = self._split_modules()
        normalize_duplicate_names(modules, [], [])
        apply_naming(modules, "hungarian", [],
                     split_choices=[])
        flags = ["--target=armv5te-none-eabi", "-ffreestanding",
                 "-fshort-wchar", "-fsyntax-only"]
        with tempfile.TemporaryDirectory() as tmp:
            inc = Path(tmp)
            (inc / "wince_types.h").write_text(
                "/* wince_types.h -- base WinCE types (generated). */\n"
                + WINCE_TYPES_H)
            for km in modules:
                (inc / km.header_name).write_text(
                    _module_header(km, "hungarian"))
            (inc / "wince.h").write_text(
                "/* wince.h -- generated. */\n"
                "#ifndef WINCE_H\n#define WINCE_H\n\n"
                '#include "wince_types.h"\n\n'
                '#include "coredll.h"\n'
                '#include "k.coredll.h"\n\n'
                "#endif /* WINCE_H */\n")
            (inc / "reverse.c").write_text(
                '#include "k.coredll.h"\n'
                '#include "coredll.h"\n'
                "int main(void){return 0;}\n")
            for target in ("coredll.h", "k.coredll.h", "wince.h",
                           "reverse.c"):
                r = subprocess.run(
                    ["clang-18", *flags, "-I", str(inc),
                     str(inc / target)],
                    capture_output=True, text=True, timeout=120)
                self.assertEqual(r.returncode, 0,
                                 f"{target} does not compile: "
                                 f"{r.stderr[:500]}")
            # And the umbrella exposes the user-mode (first in
            # kit order) form, not the kernel form.
            r = subprocess.run(
                ["clang-18", "--target=armv5te-none-eabi",
                 "-ffreestanding", "-fshort-wchar", "-E",
                 "-I", str(inc), str(inc / "wince.h")],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0)
            self.assertIn(
                "SynthSplitFn(DWORD a0, DWORD a1, DWORD a2, DWORD a3)",
                r.stdout)
            self.assertNotIn(
                "SynthSplitFn(DWORD a0, DWORD a1);", r.stdout)
            # While the kernel header standalone keeps its own.
            r = subprocess.run(
                ["clang-18", "--target=armv5te-none-eabi",
                 "-ffreestanding", "-fshort-wchar", "-E",
                 "-I", str(inc), str(inc / "k.coredll.h")],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0)
            self.assertIn(
                "SynthSplitFn(DWORD a0, DWORD a1);", r.stdout)
            self.assertNotIn(
                "SynthSplitFn(DWORD a0, DWORD a1, DWORD a2, DWORD a3)",
                r.stdout)


class TestGhidraAgreesBranch(unittest.TestCase):
    """Round 17 (D1 §6.1): the third GHIDRA-line branch.

    A stored Ghidra form whose arity equals the kept form's must
    NOT read "(adopted source)" -- that wording claims the kept
    form came from Ghidra, which is false for a retracted
    ghidra:disagree (round 14's tag-only precedent mislabeled 46
    lines this way; 294 D1 retractions would have made it 362).
    Fixtures are real final17 records (module/export/prototype/
    stored field copied from inference-v4.1-v5-final17.json).
    """

    def _inf(self, proto, evidence, ghidra_prototype):
        return {"synth.dll": {"SynthFn": {
            "prototype": proto,
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": evidence,
            "ghidra_prototype": ghidra_prototype}}}

    def test_retracted_disagree_renders_agrees_not_adopted(self):
        # coredll CheckMenuItem, final17: the disagree tag was
        # retracted in round 14; kept 3-arg, stored Ghidra 3-arg.
        inf = {"coredll.dll": {"CheckMenuItem": {
            "prototype": "void CheckMenuItem(DWORD a0, DWORD a1, "
                         "DWORD a2);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["ir:context-caller-r0-load:2",
                             "round14:ir-audit:fixed-rule-correction",
                             "v5:source:round14:ir-audit"],
            "ghidra_prototype": "DWORD CheckMenuItem(HMENU hMenu,"
                                "UINT uIDCheckItem,UINT uCheck);"}}}
        r = resolve_export("coredll.dll", _exp(9, "CheckMenuItem"),
                           inf)
        self.assertTrue(_ghidra_agrees_with_kept(r))
        comment = _header_comment(r)
        self.assertIn("DWORD CheckMenuItem(HMENU hMenu,"
                      "UINT uIDCheckItem,UINT uCheck);", comment)
        self.assertIn("GHIDRA (agrees with kept form)", comment)
        self.assertNotIn("GHIDRA (adopted source)", comment)
        self.assertNotIn("SECOND OPINION", comment)

    def test_disagree_tag_still_wins_over_matching_arity(self):
        # coredll CeZeroPointer, final17, D1 record: kept 0-arg,
        # stored 0-arg, but the disagree tag is still present, so
        # the line stays a SECOND OPINION.
        inf = {"coredll.dll": {"CeZeroPointer": {
            "prototype": "DWORD CeZeroPointer(void);",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["owncode:no-retval",
                             "callsites:1-agree", "retval:stored",
                             "ghidra:disagree"],
            "ghidra_prototype": "void CeZeroPointer(void);"}}}
        r = resolve_export("coredll.dll", _exp(1, "CeZeroPointer"),
                           inf)
        comment = _header_comment(r)
        self.assertIn("GHIDRA SECOND OPINION", comment)
        self.assertNotIn("agrees with kept form", comment)
        self.assertNotIn("adopted source", comment)

    def test_zero_arg_agreement_after_retraction(self):
        # Same record with the stale disagree tag retracted: void
        # vs void is a 0 == 0 arity agreement, not an adoption.
        inf = {"coredll.dll": {"CeZeroPointer": {
            "prototype": "DWORD CeZeroPointer(void);",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["owncode:no-retval",
                             "callsites:1-agree", "retval:stored"],
            "ghidra_prototype": "void CeZeroPointer(void);"}}}
        r = resolve_export("coredll.dll", _exp(1, "CeZeroPointer"),
                           inf)
        self.assertTrue(_ghidra_agrees_with_kept(r))
        comment = _header_comment(r)
        self.assertIn("GHIDRA (agrees with kept form)", comment)
        self.assertNotIn("GHIDRA (adopted source)", comment)

    def test_arity_mismatch_keeps_adopted_source(self):
        # No disagree tag, but stored 3-arg vs kept 1-arg: no
        # agreement was established, so the old wording stands.
        r = resolve_export(
            "synth.dll", _exp(1, "SynthFn"),
            self._inf("DWORD SynthFn(DWORD a0);", ["ghidra:agree"],
                      "DWORD SynthFn(HANDLE h, DWORD x, DWORD y);"))
        self.assertFalse(_ghidra_agrees_with_kept(r))
        comment = _header_comment(r)
        self.assertIn("GHIDRA (adopted source)", comment)
        self.assertNotIn("agrees with kept form", comment)

    def test_unparseable_stored_field_falls_back(self):
        # k.coredll ??_V@YAXPAXABUnothrow_t@std@@@Z, final17, D1
        # record: the stored field's "[]" declarator does not
        # parse, so no agreement can be established and the line
        # keeps the old wording (known residual, 1 record).
        r = ResolvedExport(
            export=_exp(1, "??_V@YAXPAXABUnothrow_t@std@@@Z"),
            prototype="void Ordinal_1(DWORD a0, DWORD a1)",
            sig_source="inferred", sig_confidence="low",
            sig_evidence=["ir:context-dataflow-r0-callarg"],
            c_name="Ordinal_1", c_name_is_placeholder=True,
            ghidra_prototype="void operator_delete[]"
                             "(void *param_1,nothrow_t *param_2);")
        self.assertFalse(_ghidra_agrees_with_kept(r))
        comment = _header_comment(r)
        self.assertIn("GHIDRA (adopted source)", comment)
        self.assertNotIn("agrees with kept form", comment)

    def test_no_stored_field_prints_no_ghidra_line(self):
        r = resolve_export(
            "synth.dll", _exp(1, "SynthFn"),
            self._inf("DWORD SynthFn(DWORD a0);", ["ghidra:agree"],
                      ""))
        self.assertFalse(_ghidra_agrees_with_kept(r))
        self.assertNotIn("GHIDRA", _header_comment(r))


class TestPrototypesAgree(unittest.TestCase):
    """DESIGN.md §6.2: the DWORD-aware comparison (2026-12-05).

    The comparison is the inference engine's (extract.infer);
    generate.py imports its helpers.  These tests pin the behaviour
    at the generator level, with the concrete cases that used to
    manufacture conflicts under naive string comparison.
    """

    def test_eight_byte_params_count_two_dwords(self):
        # DOUBLE / CY / DATE by value occupy two argument DWORDs.
        self.assertTrue(prototypes_agree(
            "DWORD VarBstrFromCy(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3, DWORD a4)",
            "HRESULT VarBstrFromCy(CY cyIn, LCID lcid, ULONG dwFlags, "
            "BSTR * pbstrOut)"))
        self.assertTrue(prototypes_agree(
            "DWORD VarBstrFromR8(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3, DWORD a4)",
            "HRESULT VarBstrFromR8(DOUBLE dblIn, LCID lcid, "
            "ULONG dwFlags, BSTR * pbstrOut)"))
        self.assertTrue(prototypes_agree(
            "DWORD VarBstrFromDate(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3, DWORD a4)",
            "HRESULT VarBstrFromDate(DATE dateIn, LCID lcid, "
            "ULONG dwFlags, BSTR * pbstrOut)"))
        # The same 5-DWORD inference does NOT agree with the old
        # (wrong) 2-parameter reference form.
        self.assertFalse(prototypes_agree(
            "DWORD VarBstrFromCy(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3, DWORD a4)",
            "HRESULT VarBstrFromCy(CY cyIn, BSTR * pbstrOut)"))
        # LONGLONG is two DWORDs too.
        self.assertTrue(prototypes_agree(
            "DWORD SynthFn(DWORD a0, DWORD a1)",
            "void SynthFn(LONGLONG x)"))
        self.assertFalse(prototypes_agree(
            "DWORD SynthFn(DWORD a0)",
            "void SynthFn(LONGLONG x)"))

    def test_varargs_matches_on_fixed_arg_minimum(self):
        # wsprintf-style: the reference's fixed args are a minimum.
        self.assertTrue(prototypes_agree(
            "DWORD SynthPrintf(DWORD a0, DWORD a1, DWORD a2)",
            "int SynthPrintf(LPCWSTR fmt, ...)"))
        self.assertTrue(prototypes_agree(
            "DWORD SynthPrintf(DWORD a0, DWORD a1)",
            "int SynthPrintf(LPCWSTR fmt, ...)"))
        self.assertFalse(prototypes_agree(
            "DWORD SynthPrintf(DWORD a0)",
            "int SynthPrintf(LPCWSTR fmt, DWORD x, ...)"))
        # Without varargs the counts must be exactly equal.
        self.assertFalse(prototypes_agree(
            "DWORD SynthFn(DWORD a0, DWORD a1, DWORD a2)",
            "void SynthFn(DWORD x, DWORD y)"))

    def test_unknown_return_never_conflicts(self):
        # The inferred DWORD return is the engine's placeholder for
        # an unknown return: it agrees with any reference return.
        self.assertTrue(prototypes_agree(
            "DWORD SynthFn(DWORD a0)", "void SynthFn(HANDLE h)"))
        self.assertTrue(prototypes_agree(
            "DWORD SynthFn(DWORD a0)", "LPVOID SynthFn(HANDLE h)"))
        self.assertTrue(prototypes_agree(
            "DWORD SynthFn(DWORD a0)", "BOOL SynthFn(HANDLE h)"))

    def test_known_return_compared_by_coarse_class(self):
        # Pointer-like inference agrees with pointer-like reference
        # types (HANDLE, HWND, ...), integer-like with integer-like
        # (BOOL, LONG, HRESULT, ...); cross-class disagrees.
        self.assertTrue(prototypes_agree(
            "LPVOID SynthFn(DWORD a0)", "HANDLE SynthFn(HANDLE h)"))
        self.assertTrue(prototypes_agree(
            "BOOL SynthFn(DWORD a0)", "HRESULT SynthFn(HANDLE h)"))
        self.assertFalse(prototypes_agree(
            "LPVOID SynthFn(DWORD a0)", "DWORD SynthFn(HANDLE h)"))
        self.assertFalse(prototypes_agree(
            "void SynthFn(DWORD a0)", "DWORD SynthFn(HANDLE h)"))
        self.assertFalse(prototypes_agree(
            "void SynthFn(DWORD a0)", "LPVOID SynthFn(HANDLE h)"))

    def test_param_names_and_spelling_do_not_matter(self):
        # Placeholder names/types in the inferred form must not
        # block agreement: only the DWORD count + return class do.
        self.assertTrue(prototypes_agree(
            "HANDLE CreateFileW(DWORD a0, DWORD a1, DWORD a2, "
            "DWORD a3, DWORD a4, DWORD a5, DWORD a6)",
            "HANDLE CreateFileW(LPCWSTR lpFileName, "
            "DWORD dwDesiredAccess, DWORD dwShareMode, "
            "LPSECURITY_ATTRIBUTES lpSecurityAttributes, "
            "DWORD dwCreationDisposition, "
            "DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)"))

    def test_glued_star_return_is_preserved(self):
        # _sanitize_proto_name must not eat the '*' glued to the
        # function name in a pointer return (SafeArrayCreate /
        # inet_ntoa): the star belongs to the return type.
        self.assertEqual(
            _sanitize_proto_name(
                "SAFEARRAY *SafeArrayCreate(VARTYPE vt, UINT cDims, "
                "SAFEARRAYBOUND *rgsabound)", "SafeArrayCreate"),
            "SAFEARRAY *SafeArrayCreate(VARTYPE vt, UINT cDims, "
            "SAFEARRAYBOUND *rgsabound)")
        self.assertEqual(
            _sanitize_proto_name("char *inet_ntoa(struct in_addr in)",
                                 "inet_ntoa"),
            "char *inet_ntoa(struct in_addr in)")
        # ... and a genuinely mangled name is still replaced, with
        # any leading star kept.
        self.assertEqual(
            _sanitize_proto_name("DWORD ??2@YAPAXI@Z(DWORD a0)",
                                 "Ordinal_1094"),
            "DWORD Ordinal_1094(DWORD a0)")
        # End to end: the SafeArrayCreate prototype resolves
        # inferred with its pointer return intact.
        inf = {"oleaut32.dll": {"SafeArrayCreate": {
            "prototype": "SAFEARRAY *SafeArrayCreate(VARTYPE vt, "
                         "UINT cDims, SAFEARRAYBOUND *rgsabound);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["owncode:prologue-3args",
                             "callsites:2-agree", "retval:checked-null",
                             "retval:stored"]}}}
        r = resolve_export("oleaut32.dll", _exp(25, "SafeArrayCreate"),
                           inf)
        self.assertEqual(r.sig_source, "inferred")
        self.assertTrue(r.prototype.startswith("SAFEARRAY *"))

    def test_forwarder_prototype_name_replaced_with_real_name(self):
        # A forwarder's inferred prototype carries its TARGET's key
        # as the function name (coredll atan -> FPCRT.#1029 arrives
        # as "DWORD Ordinal_1029(...)"). The header must declare
        # the export under its own real name: declaring it under
        # the target's name both hides the real export and
        # collides with the target module's own Ordinal_1029
        # declaration in wince.h (found wiring the naming engine
        # in: the per-evidence renaming made the two Ordinal_1029
        # declarations differ, and wince.h stopped compiling).
        # A non-forwarder's valid-identifier token is still
        # trusted (an ordinal-only export may carry a real name
        # recovered from debug info -- see
        # test_inference_by_ordinal_key).
        self.assertEqual(
            _sanitize_proto_name(
                "DWORD Ordinal_1029(DWORD a0, DWORD a1)", "atan",
                force_c_name=True),
            "DWORD atan(DWORD a0, DWORD a1)")
        self.assertEqual(
            _sanitize_proto_name(
                "DWORD Ordinal_1029(DWORD a0, DWORD a1)", "atan"),
            "DWORD Ordinal_1029(DWORD a0, DWORD a1)")
        inf = {"coredll.dll": {"atan": {
            "prototype": "DWORD Ordinal_1029(DWORD a0, DWORD a1);",
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["owncode:prologue-2args",
                             "forwarder:FPCRT.#1029"]}}}
        r = resolve_export("coredll.dll",
                           _exp(991, "atan", "FPCRT.#1029"), inf)
        self.assertEqual(r.prototype,
                         "DWORD atan(DWORD a0, DWORD a1)")
        self.assertEqual(r.c_name, "atan")


class TestNormalizeDuplicates(unittest.TestCase):
    def test_shared_name_gets_one_prototype(self):
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        # b.dll has no inference entry for SharedFn: unknown form.
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        # Give b a *different* prototype by hand (simulating an
        # inference that disagrees), then normalise.  The inferred
        # form (higher priority) is canonical, so the unknown side
        # (a) is rewritten to it.
        b.exports[0].prototype = "DWORD SharedFn(DWORD x)"
        b.exports[0].sig_source = "inferred"
        n = normalize_duplicate_names([a, b])
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype, b.exports[0].prototype)
        self.assertIn("dup-normalized-from:unknown",
                      a.exports[0].sig_evidence)
        self.assertEqual(a.exports[0].sig_source, "inferred")

    def test_inferred_beats_unknown(self):
        # DESIGN.md §6.5 rule 1: an inferred form for a shared name
        # wins over an unknown placeholder, even when the unknown
        # side's prototype is lexicographically smaller.
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "DWORD SharedFn(DWORD a0)"
        a.exports[0].sig_source = "unknown"
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0, DWORD a1)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "low"
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype,
                         "DWORD SharedFn(DWORD a0, DWORD a1)")
        self.assertEqual(len(choices), 1)
        self.assertEqual(choices[0]["chosen_module"], "b.dll")
        self.assertEqual(choices[0]["reason"],
                         "higher source priority")
        self.assertEqual(choices[0]["rewritten"][0]["module"], "a.dll")

    def test_manifest_counts_count_post_normalisation_forms(self):
        # Round 10, worker F (manifest sig_source question): the
        # manifest's sig_inferred / sig_unknown are EMITTED-KIT
        # counts, counted after duplicate-name normalisation, NOT
        # the inference file's raw sig_source counts. An unknown
        # loser promoted to its twin's inferred form counts as
        # inferred in the manifest. Pin the arithmetic: pre-
        # normalisation 2 inferred / 2 unknown, post-normalisation
        # 3 inferred / 1 unknown, with exactly one unknown ->
        # inferred promotion recorded in the choices.
        from collections import Counter
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        c = KitModule(name="c.dll", path="\\Windows\\c.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {}),
                     resolve_export("a.dll", _exp(2, "SoloFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(1, "SharedFn"), {})]
        c.exports = [resolve_export("c.dll", _exp(1, "OtherFn"), {})]
        a.exports[0].prototype = "void* SharedFn(void)"
        a.exports[0].sig_source = "unknown"
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "low"
        c.exports[0].prototype = "DWORD OtherFn(DWORD a0)"
        c.exports[0].sig_source = "inferred"
        c.exports[0].sig_confidence = "low"
        modules = [a, b, c]
        pre = Counter(r.sig_source for km in modules for r in km.exports)
        self.assertEqual(dict(pre), {"unknown": 2, "inferred": 2})
        choices = []
        normalize_duplicate_names(modules, choices)
        post = Counter(r.sig_source for km in modules for r in km.exports)
        self.assertEqual(dict(post), {"unknown": 1, "inferred": 3})
        promotions = [(ch, rw) for ch in choices for rw in ch["rewritten"]
                      if rw["old_source"] == "unknown"
                      and ch["chosen_source"] == "inferred"]
        self.assertEqual(len(promotions), 1)
        self.assertEqual(promotions[0][1]["module"], "a.dll")
        self.assertEqual(promotions[0][0]["name"], "SharedFn")
        # The untouched unknown export stays unknown.
        self.assertEqual(a.exports[1].sig_source, "unknown")
        self.assertEqual(a.exports[1].prototype, "void* SoloFn(void)")

    def test_real_implementation_beats_forwarder(self):
        # DESIGN.md §6.5 rule 2: at equal source + confidence, the
        # real implementation's form wins over a forwarder's.
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export(
            "a.dll", _exp(1, "SharedFn", forwarder="OTHER.SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "DWORD SharedFn(DWORD a0, DWORD a1)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "medium"
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "medium"
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype,
                         "DWORD SharedFn(DWORD a0)")
        self.assertEqual(choices[0]["chosen_module"], "b.dll")
        self.assertEqual(choices[0]["reason"],
                         "real implementation beats forwarder")

    def test_no_ghidra_disagree_beats_higher_confidence(self):
        # DESIGN.md §6.5 rule 3 (2026-12-06): a form Ghidra's
        # decompilation disagrees with ranks below one it does not,
        # even when the disagreed form has higher confidence.
        # (GetLastError: coredll's low 0-arg form must beat
        # k.coredll's medium 4-arg form, which carries
        # ghidra:disagree.)
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "DWORD SharedFn(void)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "low"
        a.exports[0].sig_evidence = ["owncode:thunk-kernel"]
        b.exports[0].prototype = \
            "DWORD SharedFn(DWORD a0, DWORD a1, DWORD a2, DWORD a3)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "medium"
        b.exports[0].sig_evidence = ["callsites:9-agree",
                                      "ghidra:disagree"]
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype, "DWORD SharedFn(void)")
        self.assertEqual(b.exports[0].prototype, "DWORD SharedFn(void)")
        self.assertEqual(len(choices), 1)
        self.assertEqual(choices[0]["chosen_module"], "a.dll")
        self.assertEqual(choices[0]["reason"], "no ghidra disagreement")
        # The loser keeps its disagreement tag (transparency).
        self.assertIn("ghidra:disagree", b.exports[0].sig_evidence)

    def test_ghidra_disagree_loses_prototype_tie_break(self):
        # DESIGN.md §6.5 rule 3 (2026-12-06): at equal source +
        # confidence, a form carrying ghidra:disagree loses even
        # though its prototype string is lexicographically larger
        # (the old tie-break would have picked it).
        # (DeleteFileW: cachefilt's 2-arg form must lose to the
        # 1-arg forms, which carry no ghidra:disagree.)
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "DWORD SharedFn(DWORD a0)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "medium"
        a.exports[0].sig_evidence = ["ghidra:agree"]
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0, DWORD a1)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "medium"
        b.exports[0].sig_evidence = ["ghidra:disagree"]
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype,
                         "DWORD SharedFn(DWORD a0)")
        self.assertEqual(b.exports[0].prototype,
                         "DWORD SharedFn(DWORD a0)")
        self.assertEqual(len(choices), 1)
        self.assertEqual(choices[0]["chosen_module"], "a.dll")
        self.assertEqual(choices[0]["reason"], "no ghidra disagreement")

    def test_device_evidence_beats_prototype_tie_break(self):
        # DESIGN.md §6.5 rule 5 (round 17): at equal source +
        # confidence + no ghidra disagreement, the device-evidenced
        # form wins over the engine-only form even though its
        # prototype string is lexicographically smaller (the old
        # tie-break would have picked the other one).
        # (SystemTimeToFileTime: coredll's BOOL form --
        # confidence-basis:device, QEMU test4 pass, ir:463-voidptr
        # body types -- must beat k.coredll's DWORD form, which
        # rests on engine-type tags; 'D' > 'B' picked DWORD before.)
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "BOOL SharedFn(void* a0, void* a1)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "medium"
        a.exports[0].sig_evidence = [
            "confidence-basis:device", "ghidra:agree",
            "ir:463-voidptr-a0", "ir:463-voidptr-a1",
            "v5:source:qemu:test4:pass"]
        b.exports[0].prototype = "DWORD SharedFn(LPVOID a0, LPVOID a1)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "medium"
        b.exports[0].sig_evidence = [
            "ir:context-caller-r0-stackptr:1",
            "v5:engine-type:LPVOID:a0:T1",
            "v5:source:engine:type"]
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype,
                         "BOOL SharedFn(void* a0, void* a1)")
        self.assertEqual(b.exports[0].prototype,
                         "BOOL SharedFn(void* a0, void* a1)")
        self.assertEqual(len(choices), 1)
        self.assertEqual(choices[0]["chosen_module"], "a.dll")
        self.assertEqual(choices[0]["reason"],
                         "stronger device evidence")

    def test_body_ir_beats_engine_only(self):
        # Rule 5, level 2 > level 0: a form derived from the
        # function's own lifted body (ir:function-*) beats a form
        # with only engine-invented types, at equal confidence.
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "void SharedFn(DWORD a0, DWORD a1)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "medium"
        a.exports[0].sig_evidence = [
            "ir:function-retval-written:call",
            "ir:context-caller-r0-unknown:3"]
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0, DWORD a1)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "medium"
        b.exports[0].sig_evidence = [
            "v5:engine-type:LPVOID:a0:T1", "v5:source:engine:type"]
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(b.exports[0].prototype,
                         "void SharedFn(DWORD a0, DWORD a1)")
        self.assertEqual(choices[0]["chosen_module"], "a.dll")
        self.assertEqual(choices[0]["reason"],
                         "stronger device evidence")

    def test_device_evidence_does_not_outrank_confidence(self):
        # Rule 5 sits BELOW confidence (rule 4) on purpose: it is a
        # tie-break, not a promotion. A high inference-only form
        # still beats a medium device-evidenced form.
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "BOOL SharedFn(void* a0)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "medium"
        a.exports[0].sig_evidence = [
            "confidence-basis:device", "v5:source:qemu:test4:pass"]
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "high"
        b.exports[0].sig_evidence = ["v5:source:engine:type"]
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype,
                         "DWORD SharedFn(DWORD a0)")
        self.assertEqual(choices[0]["chosen_module"], "b.dll")
        self.assertEqual(choices[0]["reason"], "higher confidence")

    def test_via_twin_qemu_pass_does_not_count(self):
        # Rule 5, level 3: a QEMU pass inherited from the twin
        # (qemu-pass-via-twin marker) is the twin's evidence, not
        # this copy's, so it must not outrank the other copy's
        # own-body IR. (RectVisible: k.coredll's via-twin test9
        # pass must not beat coredll's ir:function-* body evidence.)
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "void SharedFn(DWORD a0, DWORD a1)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "medium"
        a.exports[0].sig_evidence = ["ir:function-retval-written:call"]
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0, DWORD a1)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "medium"
        b.exports[0].sig_evidence = [
            "confidence-basis:name-matched", "ghidra:name-matched",
            "round9:qemu-pass-via-twin:a.dll",
            "v5:source:round9:qemu:test9:pass"]
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(b.exports[0].prototype,
                         "void SharedFn(DWORD a0, DWORD a1)")
        self.assertEqual(choices[0]["chosen_module"], "a.dll")
        self.assertEqual(choices[0]["reason"],
                         "stronger device evidence")

    def test_withdrawn_callsite_does_not_count(self):
        # Rule 5, level 1: a withdrawn call-site tag
        # (callsites:N-agree-withdrawn-round10) is inert -- a form
        # carrying only it ties with a form carrying no device
        # evidence at all, and the prototype string decides.
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "DWORD SharedFn(DWORD a0)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "medium"
        a.exports[0].sig_evidence = ["v5:source:round8:stub-target"]
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0, DWORD a1)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "medium"
        b.exports[0].sig_evidence = [
            "callsites:1-agree-withdrawn-round10"]
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype,
                         "DWORD SharedFn(DWORD a0, DWORD a1)")
        self.assertEqual(choices[0]["chosen_module"], "b.dll")
        self.assertEqual(choices[0]["reason"], "prototype tie-break")

    def test_ghidra_only_does_not_count_as_device_evidence(self):
        # Rule 5: Ghidra tags never count -- a Ghidra-only form
        # must not outrank an inference-only form on this
        # criterion (policy: Ghidra name-match is NOT a clue).
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1, "SharedFn"), {})]
        b.exports = [resolve_export("b.dll", _exp(2, "SharedFn"), {})]
        a.exports[0].prototype = "DWORD SharedFn(DWORD a0)"
        a.exports[0].sig_source = "inferred"
        a.exports[0].sig_confidence = "medium"
        a.exports[0].sig_evidence = ["v5:source:round8:stub-target"]
        b.exports[0].prototype = "DWORD SharedFn(DWORD a0, DWORD a1)"
        b.exports[0].sig_source = "inferred"
        b.exports[0].sig_confidence = "medium"
        b.exports[0].sig_evidence = ["ghidra:agree",
                                      "ghidra:name-matched",
                                      "ghidra:decompile-ok"]
        choices = []
        n = normalize_duplicate_names([a, b], choices)
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype,
                         "DWORD SharedFn(DWORD a0, DWORD a1)")
        self.assertEqual(choices[0]["chosen_module"], "b.dll")
        self.assertEqual(choices[0]["reason"], "prototype tie-break")

    def test_shared_ordinal_placeholder_gets_one_prototype(self):
        # Two modules both declaring Ordinal_1647 (e.g. twin DLLs)
        # with different inferred prototypes must normalise too,
        # or wince.h will not compile.
        a = KitModule(name="a.dll", path="\\Windows\\a.dll", pe_bytes=b"",
                      origin="rom-toc")
        b = KitModule(name="b.dll", path="\\Windows\\b.dll", pe_bytes=b"",
                      origin="rom-toc")
        a.exports = [resolve_export("a.dll", _exp(1647, None), {})]
        b.exports = [resolve_export("b.dll", _exp(1647, None), {})]
        b.exports[0].prototype = "DWORD Ordinal_1647(DWORD a0)"
        b.exports[0].sig_source = "inferred"
        n = normalize_duplicate_names([a, b])
        self.assertEqual(n, 1)
        self.assertEqual(a.exports[0].prototype, b.exports[0].prototype)


def _ts(year, month, day):
    return int(datetime(year, month, day, tzinfo=timezone.utc).timestamp())


class TestNandPeRule(unittest.TestCase):
    """DESIGN.md §7.6: the NAND-PE shipped-content rule (synthetic)."""

    ROM_TS_MIN = _ts(2007, 1, 1)
    ROM_TS_MAX = _ts(2019, 12, 31)
    ROM = {"coredll.dll", "sharplib.dll"}

    def test_shipped_in_era_imports_only_rom(self):
        shipped, ev, reason = nand_pe_shipped_decision(
            _ts(2019, 8, 20), 0x1C2, {"coredll.dll"}, 0x1C2,
            self.ROM_TS_MIN, self.ROM_TS_MAX, self.ROM)
        self.assertTrue(shipped, reason)
        self.assertIn("nand:imports-only-rom", ev)

    def test_post_era_timestamp_rejected(self):
        shipped, ev, _ = nand_pe_shipped_decision(
            _ts(2026, 1, 1), 0x1C2, {"coredll.dll"}, 0x1C2,
            self.ROM_TS_MIN, self.ROM_TS_MAX, self.ROM)
        self.assertFalse(shipped)
        self.assertIn("nand:pe-timestamp-outside-rom-span", ev)

    def test_staging_window_after_rom_max_accepted(self):
        # A shipped NAND binary may postdate the newest ROM module:
        # the NAND content is assembled after the OS image is built
        # (on this image the system launcher postdates it by 14 days).
        shipped, ev, reason = nand_pe_shipped_decision(
            _ts(2019, 8, 20), 0x1C2, {"coredll.dll"}, 0x1C2,
            _ts(2007, 1, 23), _ts(2019, 8, 6), self.ROM)
        self.assertTrue(shipped, reason)
        self.assertIn("nand:timestamp-tolerance-365d", ev)

    def test_beyond_staging_window_rejected(self):
        # 2021-06-01 is past the ROM span max (2019-12-31) plus the
        # 365-day staging window (up to 2020-12-30).
        shipped, ev, _ = nand_pe_shipped_decision(
            _ts(2021, 6, 1), 0x1C2, {"coredll.dll"}, 0x1C2,
            self.ROM_TS_MIN, self.ROM_TS_MAX, self.ROM)
        self.assertFalse(shipped)
        self.assertIn("nand:pe-timestamp-outside-rom-span", ev)

    def test_zero_timestamp_rejected(self):
        shipped, ev, _ = nand_pe_shipped_decision(
            0, 0x1C2, {"coredll.dll"}, 0x1C2,
            self.ROM_TS_MIN, self.ROM_TS_MAX, self.ROM)
        self.assertFalse(shipped)
        self.assertIn("nand:pe-timestamp-outside-rom-span", ev)

    def test_wrong_machine_rejected(self):
        shipped, ev, _ = nand_pe_shipped_decision(
            _ts(2019, 8, 20), 0x14C, {"coredll.dll"}, 0x1C2,
            self.ROM_TS_MIN, self.ROM_TS_MAX, self.ROM)
        self.assertFalse(shipped)
        self.assertIn("nand:pe-machine-mismatch", ev)

    def test_foreign_import_rejected(self):
        shipped, ev, _ = nand_pe_shipped_decision(
            _ts(2019, 8, 20), 0x1C2, {"coredll.dll", "foreign.dll"},
            0x1C2, self.ROM_TS_MIN, self.ROM_TS_MAX, self.ROM)
        self.assertFalse(shipped)
        self.assertTrue(any(e.startswith("nand:imports-foreign-")
                            for e in ev), ev)

    def test_no_imports_rejected(self):
        shipped, ev, _ = nand_pe_shipped_decision(
            _ts(2019, 8, 20), 0x1C2, set(), 0x1C2,
            self.ROM_TS_MIN, self.ROM_TS_MAX, self.ROM)
        self.assertFalse(shipped)
        self.assertIn("nand:no-imports", ev)


class TestDisambiguateNandStems(unittest.TestCase):
    def _km(self, name, path):
        return KitModule(name=name, path=path, pe_bytes=b"",
                         origin="nand-fat")

    def test_colliding_names_numbered_in_sorted_path_order(self):
        mods = [
            self._km("AppMain.exe",
                     "\\NAND\\ToolsApp\\CDTimer\\AppMain.exe"),
            self._km("AppMain.exe",
                     "\\NAND\\ToolsApp\\Calc\\AppMain.exe"),
            self._km("appmain.exe",
                     "\\NAND\\\u30a2\u30d7\u30ea\\cekanken\\appmain.exe"),
            self._km("wceprj.exe", "\\NAND\\wceprj.exe"),
        ]
        disambiguate_nand_stems(mods)
        by_path = {m.path: m.stem for m in mods}
        # Sorted (lower-cased) paths: Calc < CDTimer < cekanken.
        self.assertEqual(by_path["\\NAND\\ToolsApp\\Calc\\AppMain.exe"],
                         "AppMain")
        self.assertEqual(by_path["\\NAND\\ToolsApp\\CDTimer\\AppMain.exe"],
                         "AppMain_2")
        self.assertEqual(
            by_path["\\NAND\\\u30a2\u30d7\u30ea\\cekanken\\appmain.exe"],
            "appmain_3")
        self.assertEqual(by_path["\\NAND\\wceprj.exe"], "wceprj")
        # Def/header names are unique now.
        self.assertEqual(len({m.def_name for m in mods}), 4)
        self.assertEqual(len({m.header_name for m in mods}), 4)

    def test_rom_modules_untouched(self):
        rom = KitModule(name="coredll.dll", path="\\Windows\\coredll.dll",
                        pe_bytes=b"", origin="rom-toc")
        disambiguate_nand_stems([rom])
        self.assertEqual(rom.stem_override, "")
        self.assertEqual(rom.stem, "coredll")


class TestFilterKitModules(unittest.TestCase):
    def _ai(self, modules):
        return AnalyzedImage(
            modules=modules, rom_files=[], image_sha256="x" * 64,
            image_size=1, image_kind="synthetic", cpu_type=0x1C2,
            load_base=0, ram_start=0, ram_end=0, build_date=None,
            fat_files=[], fat_inventory_path=None)

    def test_same_name_different_paths_filtered_by_path(self):
        # A name-keyed filter would apply one row's verdict to both
        # AppMain.exe modules; path-keying must keep them separate.
        shipped = KitModule(
            name="AppMain.exe",
            path="\\NAND\\ToolsApp\\Calc\\AppMain.exe",
            pe_bytes=b"", origin="nand-fat")
        unknown = KitModule(
            name="AppMain.exe",
            path="\\NAND\\ToolsApp\\Other\\AppMain.exe",
            pe_bytes=b"", origin="nand-fat")
        prov = {"modules": [
            {"name": "AppMain.exe",
             "path": "\\NAND\\ToolsApp\\Calc\\AppMain.exe",
             "class": "SHIPPED", "exports": 0,
             "evidence": ["nand:imports-only-rom"], "in_kit": True},
            {"name": "AppMain.exe",
             "path": "\\NAND\\ToolsApp\\Other\\AppMain.exe",
             "class": "UNKNOWN", "exports": 0,
             "evidence": ["nand:mixed-path-not-decisive"],
             "in_kit": False},
        ]}
        kit, excluded = _filter_kit_modules(
            self._ai([shipped, unknown]), prov)
        self.assertEqual(kit, [shipped])
        self.assertEqual(len(excluded), 1)
        self.assertEqual(excluded[0]["path"], unknown.path)


class TestApplyNandPeDecisions(unittest.TestCase):
    def _map(self):
        table = InMemoryImageFileTable([], source_kind="ROM-TOC")
        files = [
            ImageFile(path="\\ToolsApp\\Calc\\AppMain.exe", size=100),
            ImageFile(path="\\Program Files\\UserApp\\AppMain.exe",
                      size=100),
        ]
        modules = [
            ModelModule(name="AppMain.exe",
                        path="\\NAND\\ToolsApp\\Calc\\AppMain.exe",
                        size=100, sha256="a" * 64, exports=0,
                        source="nand-fat"),
            ModelModule(name="AppMain.exe",
                        path="\\NAND\\Program Files\\UserApp\\AppMain.exe",
                        size=100, sha256="b" * 64, exports=0,
                        source="nand-fat"),
        ]
        return build_provenance_map(
            files, modules, image_table=table, registry_records=[],
            image_info={"kind": "synthetic"}, image_build_date=None)

    def _dec(self, fat_path, device_path, cls="SHIPPED"):
        return {fat_path.lower(): {
            "fat_path": fat_path, "device_path": device_path,
            "class": cls, "evidence": ["nand:imports-only-rom"],
            "reason": "test"}}

    def test_shipped_decision_promotes_file_and_module_rows(self):
        prov = self._map()
        dec = self._dec("\\ToolsApp\\Calc\\AppMain.exe",
                        "\\NAND\\ToolsApp\\Calc\\AppMain.exe")
        _apply_nand_pe_decisions(prov, dec)
        frow = next(r for r in prov["files"]
                    if r["path"] == "\\ToolsApp\\Calc\\AppMain.exe")
        mrow = next(r for r in prov["modules"]
                    if r["path"] == "\\NAND\\ToolsApp\\Calc\\AppMain.exe")
        self.assertEqual(frow["class"], "SHIPPED")
        self.assertTrue(frow["in_kit"])
        self.assertIn("nand:imports-only-rom", frow["evidence"])
        self.assertEqual(mrow["class"], "SHIPPED")
        self.assertTrue(mrow["in_kit"])
        self.assertEqual(prov["counts"]["shipped"], 1)
        self.assertEqual(prov["counts"]["unknown"], 0)
        self.assertEqual(prov["counts"]["user_added"], 1)
        self.assertEqual(prov["counts"]["excluded"], 2)

    def test_engine_user_added_verdict_wins(self):
        prov = self._map()
        dec = self._dec("\\Program Files\\UserApp\\AppMain.exe",
                        "\\NAND\\Program Files\\UserApp\\AppMain.exe")
        _apply_nand_pe_decisions(prov, dec)
        frow = next(r for r in prov["files"]
                    if r["path"] == "\\Program Files\\UserApp\\AppMain.exe")
        mrow = next(r for r in prov["modules"]
                    if r["path"]
                    == "\\NAND\\Program Files\\UserApp\\AppMain.exe")
        self.assertEqual(frow["class"], "USER_ADDED")
        self.assertFalse(frow["in_kit"])
        self.assertIn("nand:engine-verdict-wins:USER_ADDED",
                      frow["evidence"])
        # The module must not enter the kit either.
        self.assertEqual(mrow["class"], "UNKNOWN")
        self.assertFalse(mrow["in_kit"])
        self.assertEqual(prov["counts"]["shipped"], 0)

    def test_unknown_decision_annotates_file_row(self):
        prov = self._map()
        dec = self._dec("\\ToolsApp\\Calc\\AppMain.exe",
                        "\\NAND\\ToolsApp\\Calc\\AppMain.exe",
                        cls="UNKNOWN")
        dec["\\toolsapp\\calc\\appmain.exe"]["evidence"] = [
            "nand:pe-timestamp-outside-rom-span"]
        _apply_nand_pe_decisions(prov, dec)
        frow = next(r for r in prov["files"]
                    if r["path"] == "\\ToolsApp\\Calc\\AppMain.exe")
        self.assertEqual(frow["class"], "UNKNOWN")
        self.assertFalse(frow["in_kit"])
        self.assertIn("nand:pe-timestamp-outside-rom-span",
                      frow["evidence"])
        self.assertEqual(prov["counts"]["unknown"], 1)


if __name__ == "__main__":
    unittest.main()


class TestImageKindFromModel(unittest.TestCase):
    def test_model_string_derives_kind(self):
        # Runtime-derived, never hardcoded: the kit label follows the
        # ROM's own model record.
        self.assertEqual(
            _image_kind_from_model("SHARP ED-AA2 V030 ED-SH6"),
            "emmc-sharp-ed-aa2-v030-ed-sh6")

    def test_other_model_derives_own_kind(self):
        self.assertEqual(
            _image_kind_from_model("ACME ZX-99 V010 ZX-PLAT"),
            "emmc-acme-zx-99-v010-zx-plat")

    def test_empty_model_falls_back_generic(self):
        self.assertEqual(_image_kind_from_model(""),
                         "emmc-unknown-model")


class TestNamingWiring(unittest.TestCase):
    """Phase B: the naming engine wired into the kit generator.

    Synthetic records only. A generated header must carry
    Hungarian names + NAMING-GENERATED comments by default, the
    own-dialect switch must change labels only (same types,
    arity and evidence), unknown exports must keep placeholders
    with their placeholder naming comment, and a frozen v3
    record must be kept unchanged with NAMING-PENDING.
    """

    def _km(self, inference):
        from types import SimpleNamespace
        km = KitModule(name="synth.dll", path="\\Windows\\synth.dll",
                       pe_bytes=b"", origin="rom-toc")
        km.pe = SimpleNamespace(named_count=2, ordinal_only_count=0,
                                forwarder_count=0)
        km.exports = [
            resolve_export("synth.dll", _exp(1, "SynthFn"), inference),
            resolve_export("synth.dll", _exp(2, "SynthUnknownFn"), {}),
        ]
        return km

    def _inference(self):
        return {"synth.dll": {
            "SynthFn": {
                "prototype": "DWORD SynthFn(DWORD a0, DWORD a1);",
                "sig_confidence": "medium",
                "sig_evidence": [
                    "ir:function-dataflow-r0-read",
                    "ir:context-caller-r0-strptr:1",
                    "ir:function-dataflow-r1-deref"],
                "sig_source": "inferred"},
        }}

    def test_hungarian_header_has_names_and_comments(self):
        hdr = _module_header(self._km(self._inference()), "hungarian")
        # Hungarian names + types in the declaration.
        self.assertIn("extern DWORD SynthFn(LPCTSTR psz, LPVOID lpBuf);",
                      hdr)
        # NAMING-GENERATED comment with one line per renamed param.
        self.assertIn("/* NAMING-GENERATED (medium): SynthFn -- names "
                      "are evidence-derived, NOT documented names.", hdr)
        self.assertIn("a0 -> psz [string-pointer, strong: "
                      "ir:context-caller-r0-strptr]", hdr)
        self.assertIn("a1 -> lpBuf [buffer-pointer, strong: "
                      "ir:function-dataflow-r1-deref]", hdr)
        # The §6.3 INFERRED comment still precedes it.
        self.assertIn("/* INFERRED (medium, ", hdr)

    def test_unknown_keeps_placeholder_with_naming_comment(self):
        hdr = _module_header(self._km(self._inference()), "hungarian")
        self.assertIn("extern void *SynthUnknownFn(void);", hdr)
        # The comment says placeholder (and points at the §6.3
        # evidence line above); it must NOT claim "no device
        # evidence" -- an unknown-source record can still carry
        # evidence, which the §6.3 line preserves.
        self.assertIn("/* NAMING-GENERATED (none): SynthUnknownFn -- "
                      "placeholder prototype kept as-is; device "
                      "evidence, if any, is listed above.", hdr)
        self.assertNotIn("no device evidence", hdr)

    def test_own_dialect_switch_differs_in_labels_only(self):
        km = self._km(self._inference())
        hun = _module_header(km, "hungarian")
        own = _module_header(km, "own-dialect")
        self.assertIn("extern DWORD SynthFn(LPCTSTR str, LPVOID buf);",
                      own)
        self.assertIn("a0 -> str [string-pointer, strong: "
                      "ir:context-caller-r0-strptr]", own)
        self.assertIn("a1 -> buf [buffer-pointer, strong: "
                      "ir:function-dataflow-r1-deref]", own)
        # Same §6.3 evidence comment in both: only the label map
        # switches, never the evidence analysis.
        hun_inf = [l for l in hun.splitlines()
                   if l.startswith("/* INFERRED")]
        own_inf = [l for l in own.splitlines()
                   if l.startswith("/* INFERRED")]
        self.assertEqual(hun_inf, own_inf)
        # Same types and arity in the declarations; only the
        # parameter names differ.
        import re

        def _decl_params(header):
            m = re.search(r"extern DWORD SynthFn\((.*)\);", header)
            return [tuple(p.strip().rsplit(" ", 1)) for p in
                    m.group(1).split(", ")]
        hun_params = _decl_params(hun)
        own_params = _decl_params(own)
        self.assertEqual([t for t, _ in hun_params],
                         [t for t, _ in own_params])
        self.assertNotEqual([n for _, n in hun_params],
                            [n for _, n in own_params])
        # The only other difference is the convention named in the
        # module prologue.
        hun_rest = [l for l in hun.splitlines()
                    if not l.startswith("/* NAMING")
                    and "-> " not in l
                    and not l.startswith("extern ")
                    and "convention:" not in l]
        own_rest = [l for l in own.splitlines()
                    if not l.startswith("/* NAMING")
                    and "-> " not in l
                    and not l.startswith("extern ")
                    and "convention:" not in l]
        self.assertEqual(hun_rest, own_rest)

    def test_pending_v3_kept_unchanged(self):
        from types import SimpleNamespace
        inf = {"synth.dll": {
            "SynthFrozen": {
                "prototype": "DWORD SynthFrozen(DWORD a0);",
                "sig_confidence": "medium",
                "sig_evidence": ["v3:dict-confirmed",
                                 "owncode:prologue-1args"],
                "sig_source": "inferred"}}}
        km = KitModule(name="synth.dll", path="\\Windows\\synth.dll",
                       pe_bytes=b"", origin="rom-toc")
        km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                forwarder_count=0)
        km.exports = [resolve_export("synth.dll", _exp(1, "SynthFrozen"),
                                     inf)]
        hdr = _module_header(km, "hungarian")
        self.assertIn("/* NAMING-PENDING (v3:dict-confirmed): "
                      "SynthFrozen", hdr)
        self.assertIn("extern DWORD SynthFrozen(DWORD a0);", hdr)

    def test_unknown_convention_rejected(self):
        with self.assertRaises(ValueError):
            _module_header(self._km(self._inference()), "bogus")

    def test_resolve_export_carries_ghidra_prototype(self):
        inf = {"synth.dll": {
            "SynthFn": {
                "prototype": "DWORD SynthFn(DWORD a0);",
                "sig_confidence": "medium",
                "sig_evidence": ["ghidra:agree"],
                "sig_source": "inferred",
                "ghidra_prototype": "DWORD SynthFn(HANDLE h);"}}}
        r = resolve_export("synth.dll", _exp(1, "SynthFn"), inf)
        self.assertEqual(r.ghidra_prototype,
                         "DWORD SynthFn(HANDLE h);")


class TestNamedDuplicateNormalization(unittest.TestCase):
    """Phase B: two modules' copies of one function can come out
    of the naming engine with different named forms (each named
    from its own evidence), which would make wince.h uncompilable.
    apply_naming() must rewrite the losers to one canonical named
    form (same _dup_rank rule as the inference-level pass, WITHOUT
    criterion 5 device evidence -- DESIGN.md §6.5 rule 5 SCOPE), with
    the comment matching the shown declaration, and record the
    choice. Synthetic records only.
    """

    def _kms(self):
        from types import SimpleNamespace

        def _km(name, evidence):
            km = KitModule(name=name, path=f"\\Windows\\{name}",
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            inf = {name.lower(): {"SharedFn": {
                "prototype": "void SharedFn(DWORD a0);",
                "sig_confidence": "medium",
                "sig_evidence": evidence,
                "sig_source": "inferred"}}}
            km.exports = [resolve_export(name, _exp(1, "SharedFn"), inf)]
            return km

        # a.dll's copy has caller-const evidence -> the engine
        # names a0 BOOL fValue; b.dll's copy has only a bare read
        # -> DWORD dwVal. Different named forms, same C name.
        a = _km("a.dll", ["ir:function-dataflow-r0-read",
                          "ir:context-caller-r0-const:0",
                          "ir:context-caller-r0-const:1"])
        b = _km("b.dll", ["ir:function-dataflow-r0-read"])
        return a, b

    def test_apply_naming_unifies_shared_name(self):
        from wince_analyzer.sdk.generate import apply_naming
        a, b = self._kms()
        choices = []
        stats = apply_naming([a, b], "hungarian", choices)
        self.assertEqual(stats["named_normalized"], 1)
        self.assertEqual(a.exports[0].named_declaration,
                         b.exports[0].named_declaration)
        # The canonical form is a.dll's (first seen at equal rank).
        self.assertEqual(a.exports[0].named_declaration,
                         "extern void SharedFn(BOOL fValue);")
        # Comment and declaration agree on the rewritten export.
        self.assertIn("a0 -> fValue [bool, guess:",
                      b.exports[0].naming_comment)
        self.assertEqual(len(choices), 1)
        self.assertEqual(choices[0]["name"], "SharedFn")
        self.assertEqual(choices[0]["chosen_module"], "a.dll")
        self.assertEqual(choices[0]["rewritten"][0]["module"], "b.dll")
        self.assertEqual(choices[0]["rewritten"][0]["old_declaration"],
                         "extern void SharedFn(DWORD dwVal);")

    def test_named_stage_ignores_device_evidence(self):
        # DESIGN.md §6.5 rule 5 SCOPE (round 17): the named stage
        # ranks WITHOUT the device-evidence criterion. Device
        # evidence measures how well the PROTOTYPE is grounded,
        # not how well the copy's parameters are NAMED: a
        # device-evidenced copy can name its parameters worse than
        # a twin whose names come from its stored Ghidra prototype.
        # (ClearCommBreak: k.coredll's body-IR copy names a0
        # LPVOID pv; coredll's name-matched copy names it HANDLE h
        # from its stored Ghidra form. The named canonical must
        # stay coredll's, as before the rule change.)
        from types import SimpleNamespace

        def _km(name, evidence, ghidra_prototype=""):
            km = KitModule(name=name, path=f"\\Windows\\{name}",
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            inf = {name.lower(): {"SharedFn": {
                "prototype": "DWORD SharedFn(DWORD a0);",
                "sig_confidence": "medium",
                "sig_evidence": evidence,
                "sig_source": "inferred",
                "ghidra_prototype": ghidra_prototype}}}
            km.exports = [resolve_export(name, _exp(1, "SharedFn"), inf)]
            return km

        a = _km("a.dll", ["confidence-basis:device",
                          "v5:source:qemu:test4:pass",
                          "ir:function-retval-written:call"])
        b = _km("b.dll", ["ghidra:agree", "ghidra:name-matched",
                          "confidence-basis:name-matched"],
                ghidra_prototype="DWORD SharedFn(HANDLE h);")
        # The two copies name a0 differently before normalisation.
        from wince_analyzer.sdk.generate import _named_parts
        self.assertIn("HANDLE h",
                      _named_parts(b.exports[0], "hungarian")[2])
        self.assertNotIn("HANDLE h",
                         _named_parts(a.exports[0], "hungarian")[2])
        # Control: with device evidence ON, a.dll's rank is strictly
        # higher -- so if the named stage used it, a.dll would win.
        from wince_analyzer.sdk.generate import _dup_rank
        self.assertGreater(_dup_rank(a.exports[0]),
                           _dup_rank(b.exports[0]))
        self.assertEqual(_dup_rank(a.exports[0],
                                   device_evidence=False),
                         _dup_rank(b.exports[0],
                                   device_evidence=False))
        from wince_analyzer.sdk.generate import apply_naming
        choices = []
        # b.dll first: first-seen at equal rank, as before round 17.
        stats = apply_naming([b, a], "hungarian", choices)
        self.assertEqual(stats["named_normalized"], 1)
        # Canonical stays b.dll's -- the device-evidenced copy's
        # thinner naming must not win the named stage.
        self.assertEqual(choices[0]["chosen_module"], "b.dll")
        self.assertIn("HANDLE h", a.exports[0].named_declaration)
        self.assertEqual(a.exports[0].named_declaration,
                         b.exports[0].named_declaration)

    def test_determined_return_beats_placeholder_return(self):
        # DESIGN.md §6.5 criterion 6 (round 24): when two copies of
        # one name tie on criteria 1-5, a determined return beats
        # the DWORD / void * placeholder. The string tie-break is
        # arbitrary here: it already picks every other determined
        # return over DWORD (HANDLE, int, void all sort above 'D'),
        # so DWORD-beats-BOOL ('D' > 'B') was the one inconsistent
        # direction -- WSAGetOverlappedResult rendered DWORD in all
        # 3 headers although ws2/ws2k determine BOOL (boolish body
        # return + a null-checking caller) and DWORD is the
        # engine's explicit "cannot tell" placeholder. The
        # criterion is prototype-stage only (gated on
        # device_evidence, like criterion 5): it measures how well
        # the PROTOTYPE is grounded, not how the copy names its
        # parameters.
        from types import SimpleNamespace
        from wince_analyzer.sdk.generate import _dup_rank, _dup_reason

        def _km(name, prototype):
            km = KitModule(name=name, path=f"\\Windows\\{name}",
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            inf = {name.lower(): {"SharedFn": {
                "prototype": prototype,
                "sig_confidence": "medium",
                "sig_evidence": ["owncode:prologue-1args",
                                 "ghidra:agree"],
                "sig_source": "inferred"}}}
            km.exports = [resolve_export(name, _exp(1, "SharedFn"), inf)]
            return km

        dword = _km("a.dll", "DWORD SharedFn(DWORD a0);")
        boolean = _km("b.dll", "BOOL SharedFn(DWORD a0);")
        # Control: the two copies tie on every criterion except
        # the new one -- same source, confidence, device level.
        self.assertGreater(_dup_rank(boolean.exports[0]),
                           _dup_rank(dword.exports[0]))
        self.assertEqual(
            _dup_reason(boolean.exports[0], dword.exports[0]),
            "determined return beats placeholder")
        # Gated off for the named stage: with device evidence off,
        # the only difference left is the prototype string itself.
        self.assertEqual(
            _dup_reason(boolean.exports[0], dword.exports[0],
                        device_evidence=False),
            "prototype tie-break")
        # The placeholder forms tie with each other on the new
        # criterion (DWORD vs void * both undetermined): the
        # string tie-break still decides those, unchanged.
        from wince_analyzer.sdk.generate import _dup_reason as _dr
        unknown = _km("c.dll", "void *SharedFn(void);")
        self.assertEqual(_dr(dword.exports[0], unknown.exports[0]),
                         "prototype tie-break")

    def test_headers_compile_together_after_normalization(self):
        from wince_analyzer.sdk.generate import apply_naming
        a, b = self._kms()
        apply_naming([a, b], "hungarian")
        ha = _module_header(a, "hungarian")
        hb = _module_header(b, "hungarian")
        self.assertIn("extern void SharedFn(BOOL fValue);", ha)
        self.assertIn("extern void SharedFn(BOOL fValue);", hb)
        # Each header still carries its own §6.3 evidence comment
        # (b's has no caller-const tags); the NAMING comment on the
        # rewritten export is the canonical module's, so comment
        # and declaration agree there too.
        ha_inf = [l for l in ha.splitlines()
                  if l.startswith("/* INFERRED")]
        hb_inf = [l for l in hb.splitlines()
                  if l.startswith("/* INFERRED")]
        self.assertEqual(len(ha_inf), 1)
        self.assertEqual(len(hb_inf), 1)
        self.assertIn("ir:context-caller-r0-const:0", ha_inf[0])
        self.assertNotIn("ir:context-caller-r0-const:0", hb_inf[0])
        self.assertIn("a0 -> fValue [bool, guess:",
                      hb)

    def test_named_tie_break_ignores_pair_order(self):
        # Round 18: the named-stage tie-break is the EARLIEST
        # module in kit order, stated as a rule (_named_canonical),
        # not the incidental order of the candidate list. Shuffling
        # the pairs must not change the winner; and apply_naming
        # must pick the winner by the modules list it is given in
        # either orientation (the winner follows kit order, not
        # hash/dict order).
        from wince_analyzer.sdk.generate import (
            _named_canonical, apply_naming)
        a, b = self._kms()
        order = {id(a): 0, id(b): 1}
        pairs = [(a, a.exports[0]), (b, b.exports[0])]
        self.assertEqual(_named_canonical(pairs, order)[0], a)
        self.assertEqual(_named_canonical(list(reversed(pairs)),
                                          order)[0], a)
        # apply_naming, both orientations: winner follows the
        # modules list order (a first -> a wins; b first -> b wins),
        # the same as the old first-seen behaviour on the tree.
        choices = []
        apply_naming([a, b], "hungarian", choices)
        self.assertEqual(choices[0]["chosen_module"], "a.dll")
        self.assertEqual(choices[0]["reason"],
                         "identical rank (earliest module in kit order)")
        a2, b2 = self._kms()
        choices2 = []
        apply_naming([b2, a2], "hungarian", choices2)
        self.assertEqual(choices2[0]["chosen_module"], "b.dll")
        self.assertEqual(choices2[0]["reason"],
                         "identical rank (earliest module in kit order)")

    def test_named_tie_break_golden_dllgetclassobject_shape(self):
        # Round 18 golden tie: DllGetClassObject -- oleaut32's copy
        # names all three parameters from its stored Ghidra form
        # (LPVOID pv, LPVOID pv2, LPVOID * pv3) while imaging's
        # copy names none (DWORD a0, DWORD a1, DWORD a2). Same
        # prototype, tied rank (no device evidence in the named
        # stage): the earliest module in kit order wins, so in the
        # real kit order (oleaut32 before imaging) the named form
        # stays oleaut32's -- the unscoped round-17 generator's
        # flip to the DWORD form must not recur.
        from types import SimpleNamespace
        from wince_analyzer.sdk.generate import _named_parts, apply_naming

        def _km(name, evidence, ghidra_prototype=""):
            km = KitModule(name=name, path=f"\\Windows\\{name}",
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            inf = {name.lower(): {"DllGetClassObject": {
                "prototype":
                    "HRESULT DllGetClassObject(DWORD a0, DWORD a1, "
                    "DWORD a2);",
                "sig_confidence": "medium",
                "sig_evidence": evidence,
                "sig_source": "inferred",
                "ghidra_prototype": ghidra_prototype}}}
            km.exports = [resolve_export(
                name, _exp(1, "DllGetClassObject"), inf)]
            return km

        ole = _km("oleaut32.dll",
                  ["ghidra:agree", "ghidra:name-matched",
                   "confidence-basis:name-matched"],
                  ghidra_prototype="HRESULT DllGetClassObject("
                  "LPVOID pv, LPVOID pv2, LPVOID * pv3);")
        img = _km("imaging.dll", ["ir:function-dataflow-r0-read"])
        self.assertIn("LPVOID * pv3",
                      _named_parts(ole.exports[0], "hungarian")[2])
        self.assertIn("DWORD a2",
                      _named_parts(img.exports[0], "hungarian")[2])
        choices = []
        apply_naming([ole, img], "hungarian", choices)
        self.assertEqual(choices[0]["chosen_module"], "oleaut32.dll")
        self.assertEqual(choices[0]["chosen_declaration"],
                         "extern HRESULT DllGetClassObject(LPVOID pv, "
                         "LPVOID pv2, LPVOID * pv3);")
        self.assertEqual(choices[0]["reason"],
                         "identical rank (earliest module in kit order)")
        # Reversed list order: imaging is now earliest, so it wins
        # -- the rule is the modules list order, stated explicitly.
        ole2 = _km("oleaut32.dll",
                   ["ghidra:agree", "ghidra:name-matched",
                    "confidence-basis:name-matched"],
                   ghidra_prototype="HRESULT DllGetClassObject("
                   "LPVOID pv, LPVOID pv2, LPVOID * pv3);")
        img2 = _km("imaging.dll", ["ir:function-dataflow-r0-read"])
        choices2 = []
        apply_naming([img2, ole2], "hungarian", choices2)
        self.assertEqual(choices2[0]["chosen_module"], "imaging.dll")


class TestNandAddonClass(unittest.TestCase):
    def test_root_pe_is_base_os_launcher(self):
        add_on, tags = nand_addon_class("\\NAND\\wceprj.exe")
        self.assertEqual(add_on, "base-os")
        self.assertIn("nand:addon-base-os", tags)
        self.assertIn("nand:folder-root", tags)

    def test_subfolder_pe_is_manufacturer_add_on(self):
        add_on, tags = nand_addon_class(
            "\\NAND\\ToolsApp\\Calc\\AppMain.exe")
        self.assertEqual(add_on, "manufacturer")
        self.assertIn("nand:addon-manufacturer", tags)
        self.assertIn("nand:folder-\\NAND\\ToolsApp\\Calc", tags)

    def test_support_dll_under_app_folder_is_add_on(self):
        add_on, _tags = nand_addon_class(
            "\\NAND\\\u30a2\u30d7\u30ea\\ATR\\Res\\dll\\"
            "ACfB_PAPPS.dll")
        self.assertEqual(add_on, "manufacturer")


class TestApplyNandPeAddOn(unittest.TestCase):
    def test_promoted_rows_carry_add_on_flag(self):
        table = InMemoryImageFileTable([], source_kind="ROM-TOC")
        files = [ImageFile(path="\\ToolsApp\\Calc\\AppMain.exe",
                           size=100)]
        modules = [ModelModule(
            name="AppMain.exe",
            path="\\NAND\\ToolsApp\\Calc\\AppMain.exe",
            size=100, sha256="a" * 64, exports=0, source="nand-fat")]
        prov = build_provenance_map(
            files, modules, image_table=table, registry_records=[],
            image_info={"kind": "synthetic"}, image_build_date=None)
        dec = {"\\toolsapp\\calc\\appmain.exe": {
            "fat_path": "\\ToolsApp\\Calc\\AppMain.exe",
            "device_path": "\\NAND\\ToolsApp\\Calc\\AppMain.exe",
            "class": "SHIPPED", "evidence": ["nand:imports-only-rom"],
            "reason": "test", "add_on": "manufacturer"}}
        _apply_nand_pe_decisions(prov, dec)
        frow = next(r for r in prov["files"]
                    if r["path"] == "\\ToolsApp\\Calc\\AppMain.exe")
        mrow = next(r for r in prov["modules"]
                    if r["path"] == "\\NAND\\ToolsApp\\Calc\\AppMain.exe")
        self.assertEqual(frow["add_on"], "manufacturer")
        self.assertEqual(mrow["add_on"], "manufacturer")


class TestLoadNandCallsites(unittest.TestCase):
    def test_loads_per_module_and_inverts_targets(self):
        import json
        doc = {
            "per_module": [
                {"path": "\\NAND\\Alpha\\AppMain.exe",
                 "callsites": 10, "callsites_to_rom": 9},
                {"path": "\\NAND\\Beta\\AppMain.exe",
                 "callsites": 5, "callsites_to_rom": 5},
            ],
            "rom_caller_evidence": [
                {"module": "coredll.dll", "export": "CreateFileW",
                 "callers": ["\\NAND\\Alpha\\AppMain.exe",
                             "\\NAND\\Beta\\AppMain.exe"]},
                {"module": "commctrl.dll", "export": "CommandBar_GetMenu",
                 "callers": ["\\NAND\\Alpha\\AppMain.exe"]},
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "nand-evidence.json"
            p.write_text(json.dumps(doc))
            got = _load_nand_callsites(p)
        self.assertEqual(got["\\nand\\alpha\\appmain.exe"],
                         {"callsites": 10, "callsites_to_rom": 9,
                          "targets": 2})
        self.assertEqual(got["\\nand\\beta\\appmain.exe"],
                         {"callsites": 5, "callsites_to_rom": 5,
                          "targets": 1})

    def test_missing_file_returns_none(self):
        self.assertIsNone(_load_nand_callsites(None))
        self.assertIsNone(_load_nand_callsites("/nonexistent/x.json"))


class TestDataExport(unittest.TestCase):
    """Round 25: EAT entries pointing into .data are data, not
    functions. The generator emits the record's data_declaration
    (an untyped byte array), never the kept function prototype,
    and data records never converge onto a function form."""

    def _data_inf(self, proto="DWORD uxpl_opterr(DWORD a0, DWORD a1);"):
        return {"edwopt.dll": {"uxpl_opterr": {
            "prototype": proto,
            "sig_source": "inferred", "sig_confidence": "low",
            "sig_evidence": ["section:data",
                             "owncode:prologue-2args"],
            "export_kind": "data", "data_section": ".data",
            "data_declaration": "extern unsigned char uxpl_opterr[];"}}}

    def test_resolve_carries_data_kind_and_declaration(self):
        r = resolve_export("edwopt.dll", _exp(12, "uxpl_opterr"),
                           self._data_inf())
        self.assertEqual(r.export_kind, "data")
        self.assertEqual(r.data_declaration,
                         "extern unsigned char uxpl_opterr[];")
        # The kept function prototype travels for audit only.
        self.assertEqual(r.prototype,
                         "DWORD uxpl_opterr(DWORD a0, DWORD a1)")
        self.assertEqual(r.sig_confidence, "low")

    def test_resolve_synthesizes_declaration_when_missing(self):
        inf = self._data_inf()
        del inf["edwopt.dll"]["uxpl_opterr"]["data_declaration"]
        r = resolve_export("edwopt.dll", _exp(12, "uxpl_opterr"), inf)
        self.assertEqual(r.data_declaration,
                         "extern unsigned char uxpl_opterr[];")

    def test_named_parts_emit_data_declaration(self):
        from wince_analyzer.sdk.generate import _named_parts
        r = resolve_export("edwopt.dll", _exp(12, "uxpl_opterr"),
                           self._data_inf())
        named, comment, decl = _named_parts(r)
        self.assertEqual(decl, "extern unsigned char uxpl_opterr[];")
        self.assertEqual(named.status, "data")
        self.assertTrue(comment.startswith("/* NAMING-GENERATED (low):"))
        self.assertIn("data export, not a function", comment)
        self.assertNotIn("uxpl_opterr(DWORD", decl)

    def test_header_comment_marks_data_export(self):
        r = resolve_export("edwopt.dll", _exp(12, "uxpl_opterr"),
                           self._data_inf())
        text = _header_comment(r)
        self.assertIn("/* INFERRED (low,", text)
        self.assertIn("/* DATA EXPORT:", text)
        self.assertEqual(text.count("/* INFERRED"), 1)

    def test_module_header_emits_data_declaration(self):
        from types import SimpleNamespace
        km = KitModule(name="edwopt.dll",
                       path="\\\\Windows\\\\edwopt.dll",
                       pe_bytes=b"", origin="rom-toc")
        km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                forwarder_count=0)
        km.exports = [resolve_export("edwopt.dll",
                                     _exp(12, "uxpl_opterr"),
                                     self._data_inf())]
        apply_naming([km])
        text = _module_header(km)
        self.assertIn("extern unsigned char uxpl_opterr[];", text)
        self.assertNotIn("uxpl_opterr(DWORD", text)
        self.assertIn("/* DATA EXPORT:", text)

    def test_duplicate_normalisation_exempts_data(self):
        # A data record and a function sharing one name must both
        # keep their own forms -- no convergence either way.
        from types import SimpleNamespace
        inf = self._data_inf()
        inf["other.dll"] = {"uxpl_opterr": {
            "prototype": "DWORD uxpl_opterr(DWORD a0);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["callsites:2-agree"]}}
        modules = []
        for mod, ordinal in (("edwopt.dll", 12), ("other.dll", 3)):
            km = KitModule(name=mod, path="\\\\Windows\\\\" + mod,
                           pe_bytes=b"", origin="rom-toc")
            km.pe = SimpleNamespace(named_count=1, ordinal_only_count=0,
                                    forwarder_count=0)
            km.exports = [resolve_export(mod, _exp(ordinal,
                                                   "uxpl_opterr"), inf)]
            modules.append(km)
        rewritten = normalize_duplicate_names(modules)
        self.assertEqual(rewritten, 0)
        self.assertEqual(modules[0].exports[0].export_kind, "data")
        self.assertEqual(modules[0].exports[0].prototype,
                         "DWORD uxpl_opterr(DWORD a0, DWORD a1)")
        self.assertEqual(modules[1].exports[0].prototype,
                         "DWORD uxpl_opterr(DWORD a0)")


class TestForwarderNameMap(unittest.TestCase):
    """Round 25: ordinal-only exports whose real name the image's
    forwarder table knows (FPCRT) resolve by that name and are
    declared under it -- the lever-2a rename broke the Ordinal_N
    lookup and dropped 182 records to unknown until this landed."""

    def _km(self, name, exports):
        from types import SimpleNamespace
        km = KitModule(name=name, path="\\\\Windows\\\\" + name,
                       pe_bytes=b"", origin="rom-toc")
        km.pe = SimpleNamespace(named_count=0, ordinal_only_count=0,
                                forwarder_count=0, exports=exports)
        return km

    def test_map_from_forwarders(self):
        from wince_analyzer.sdk.generate import _forwarder_name_map
        mods = [
            self._km("coredll.dll", [
                _exp(989, "acos", forwarder="FPCRT.#1027"),
                _exp(998, "_cabs", forwarder="FPCRT.#1000")]),
            self._km("fpcrt.dll", [
                _exp(1027, None), _exp(1000, None)]),
        ]
        got = _forwarder_name_map(mods)
        self.assertEqual(got["fpcrt.dll"], {1027: "acos",
                                            1000: "_cabs"})

    def test_conflicting_sources_drop_entry(self):
        from wince_analyzer.sdk.generate import _forwarder_name_map
        mods = [
            self._km("coredll.dll", [
                _exp(989, "acos", forwarder="FPCRT.#1027")]),
            self._km("k.coredll.dll", [
                _exp(989, "other", forwarder="FPCRT.#1027")]),
            self._km("fpcrt.dll", [_exp(1027, None)]),
        ]
        got = _forwarder_name_map(mods)
        self.assertEqual(got.get("fpcrt.dll", {}), {})

    def test_kernel_twin_inherits_map(self):
        from wince_analyzer.sdk.generate import _forwarder_name_map
        mods = [
            self._km("coredll.dll", [
                _exp(998, "_cabs", forwarder="FPCRT.#1000")]),
            self._km("fpcrt.dll", [_exp(1000, None)]),
            self._km("k.fpcrt.dll", [_exp(1000, None)]),
        ]
        got = _forwarder_name_map(mods)
        self.assertEqual(got["fpcrt.dll"], {1000: "_cabs"})
        self.assertEqual(got["k.fpcrt.dll"], {1000: "_cabs"})

    def test_resolve_by_forwarder_name(self):
        inf = {"fpcrt.dll": {"_cabs": {
            "prototype": "DWORD _cabs(DWORD a0, DWORD a1);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["ir:function-retval-written:call"]}}}
        fwd = {"fpcrt.dll": {1000: "_cabs"}}
        r = resolve_export("fpcrt.dll", _exp(1000, None), inf,
                           forwarder_names=fwd)
        self.assertEqual(r.sig_source, "inferred")
        self.assertEqual(r.sig_confidence, "medium")
        self.assertEqual(r.c_name, "_cabs")
        self.assertFalse(r.c_name_is_placeholder)
        self.assertEqual(r.prototype,
                         "DWORD _cabs(DWORD a0, DWORD a1)")

    def test_resolve_without_map_stays_unknown(self):
        # Old behaviour preserved: without the forwarder map an
        # ordinal-only export keyed by real name is not found.
        inf = {"fpcrt.dll": {"_cabs": {
            "prototype": "DWORD _cabs(DWORD a0, DWORD a1);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["ir:function-retval-written:call"]}}}
        r = resolve_export("fpcrt.dll", _exp(1000, None), inf)
        self.assertEqual(r.sig_source, "unknown")
        self.assertEqual(r.sig_confidence, "none")
        self.assertEqual(r.c_name, "Ordinal_1000")

    def test_module_def_real_name_noname(self):
        from wince_analyzer.sdk.generate import _module_def
        from types import SimpleNamespace
        inf = {"fpcrt.dll": {"_cabs": {
            "prototype": "DWORD _cabs(DWORD a0, DWORD a1);",
            "sig_source": "inferred", "sig_confidence": "medium",
            "sig_evidence": ["ir:function-retval-written:call"]}}}
        fwd = {"fpcrt.dll": {1000: "_cabs"}}
        km = self._km("fpcrt.dll", [_exp(1000, None)])
        km.pe.machine = 0x01C2
        km.pe.timestamp = 0
        km.pe.image_base = 0x400A0000
        km.exports = [resolve_export("fpcrt.dll", _exp(1000, None),
                                     inf, forwarder_names=fwd)]
        text = _module_def(km)
        self.assertIn("_cabs @1000 NONAME", text)
        self.assertNotIn("Ordinal_1000", text)
        self.assertIn("/* real export name: _cabs (from the "
                      "forwarder table;", _module_header(km))
