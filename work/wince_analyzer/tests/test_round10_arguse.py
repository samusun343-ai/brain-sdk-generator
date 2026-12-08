"""Round-10 arg-use engine rules (regression tests).

These pin the engine rules built for the round-9-held 48 records
(work/inference/round10_arguse.py). Unlike test_infer.py (synthetic
fixtures only), these run against the EXTRACTED Brain PEs under
work/ir-experiment/pe/ and the emmc copy -- the rules under test are
about real instruction shapes in this image (vtable forwards, GWES
dispatch stubs, dynamic stack frames, import jump stubs), which no
synthetic fixture would exercise faithfully. No test here writes to
the image, the kit, or any final file.

Rules pinned:
- callsite look-back stops at ANY call (BL, BLX, `mov lr,pc; bx reg):
  round 8 swept past an indirect call and mis-attributed its setup
  to ReinitLocale (claimed 4, real 0).
- vtable-forward detection: a rofilter-style wrapper that loads its
  target through an arg-derived struct pointer forwards the live
  args; a GWES gate load (target from a global dispatch table) is
  NOT a forward.
- fp-based stack-arg reads: [fp,#k] slots map to incoming stack
  args (DeviceIoControl forwards 4 stack args -> argc 8).
- dynamic stack frames: `add sp,sp,reg` makes the entry-relative SP
  unknowable; later [sp,#k] reads are locals, not stack args
  (afd Init: static used_max must be -1, not 6).
- DSK_ prefix contract lookup: DSK_Deinit -> 1, DSK_IOControl -> 7.
- import-stub resolution, both shapes: 2-insn
  (ldr ip,[pc,#k]; ldr pc,[ip]) and 3-insn
  (ldr ip,[pc,#k]; ldr ip,[ip]; bx ip).
- transitive thunk chains: ??_V -> ??3@YAXPAX@Z -> LocalFree.
- verdict rule 5 is GATED: static=-1 + angr=-1 on a thunk/stub
  must never become a "correction to 0 args" (the first angr run
  produced 27 bogus corrections this way).
- family_live: same-name image-wide counting (Init is live, the
  FSD_UnmountDisk family is not).
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

import importlib.util

_WORK = os.path.join(os.path.dirname(__file__), "..", "..")
_R10 = os.path.join(_WORK, "inference", "round10_arguse.py")
_spec = importlib.util.spec_from_file_location("round10_arguse",
                                              os.path.abspath(_R10))
R10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R10)

from wince_analyzer.formats.pe import parse_pe_file  # noqa: E402

PE_DIR = os.path.join(_WORK, "ir-experiment", "pe")
FINAL10 = os.path.join(_WORK, "inference",
                       "inference-v4.1-v5-final10.json")


def _load(mod):
    path = os.path.join(PE_DIR, mod)
    pe = parse_pe_file(path)
    with open(path, "rb") as f:
        data = f.read()
    starts = sorted({(e.rva & ~1) for e in pe.exports
                     if e.forwarder is None})
    return pe, data, starts


def _exp(pe, name):
    hits = [e for e in pe.exports if e.name == name]
    assert hits, name
    return hits[0]


class TestStackArgReads(unittest.TestCase):
    def test_rofilter_deviceiocontrol_forwards_stack_args(self):
        pe, data, starts = _load("RoFilter.dll")
        e = _exp(pe, "DeviceIoControl")
        au = R10.static_arguse(pe, data, e.rva, False, starts)
        self.assertTrue(au["vtable_forward"])
        self.assertEqual(au["used_stack"], [0, 1, 2, 3])
        # argc = highest used arg index + 1 = 8
        self.assertEqual(R10.used_max(au), 7)

    def test_rofilter_readfile_and_lockfileex(self):
        pe, data, starts = _load("RoFilter.dll")
        for name, want in (("ReadFile", 4), ("LockFileEx", 5)):
            e = _exp(pe, name)
            au = R10.static_arguse(pe, data, e.rva, False, starts)
            self.assertEqual(R10.used_max(au), want, name)

    def test_gwes_gate_load_is_not_a_forward(self):
        pe, data, starts = _load("k.coredll.dll")
        e = _exp(pe, "GetCursorPos")
        au = R10.static_arguse(pe, data, e.rva, False, starts)
        self.assertFalse(au["vtable_forward"])
        self.assertEqual(R10.used_max(au), -1)

    def test_dynamic_sp_frame_locals_are_not_stack_args(self):
        # afd Init allocates a ~0x700 frame with `add sp,sp,ip`;
        # the later [sp,#k] reads are locals in that frame.
        pe, data, starts = _load("afd.dll")
        e = _exp(pe, "Init")
        au = R10.static_arguse(pe, data, e.rva, False, starts)
        self.assertIn("dynamic-sp-frame", au["shape_notes"])
        self.assertEqual(R10.used_max(au), -1)
        self.assertEqual(au["used_stack"], [])


class TestContractLookup(unittest.TestCase):
    def test_dsk_prefix_stripped(self):
        self.assertEqual(R10.contract_argc_for("DSK_Deinit"), 1)
        self.assertEqual(R10.contract_argc_for("DSK_IOControl"), 7)
        self.assertEqual(R10.contract_argc_for("DSK_Init"), 1)

    def test_plain_names(self):
        self.assertEqual(R10.contract_argc_for("Deinit"), 1)
        self.assertEqual(R10.contract_argc_for("Init"), 1)
        self.assertIsNone(R10.contract_argc_for("GetCursorPos"))


class TestImportStubs(unittest.TestCase):
    def test_two_insn_shape_ws2k(self):
        # ws2k.dll helper at 0xc040b1f0 is the 2-insn import stub for
        # COREDLL SetLastError (ordinal 517).
        pe, data, _ = _load("ws2k.dll")
        self.assertEqual(R10.resolve_import_stub(pe, data, 0xc040b1f0),
                         ("COREDLL.dll", "Ordinal_517"))

    def test_three_insn_shape_kwinsock(self):
        # k.winsock.dll helper at 0xc05e1670 is the 3-insn import
        # stub for WS2.dll sethostname.
        pe, data, _ = _load("k.winsock.dll")
        self.assertEqual(R10.resolve_import_stub(pe, data, 0xc05e1670),
                         ("WS2.dll", "sethostname"))


class TestThunkChains(unittest.TestCase):
    def test_delete_array_chains_to_localfree(self):
        pe, data, starts = _load("k.coredll.dll")
        e = _exp(pe, "??_V@YAXPAXABUnothrow_t@std@@@Z")
        term, chain = R10.resolve_thunk_chain(pe, data, e.rva, False,
                                              starts)
        self.assertEqual(term.get("target_export"), "LocalFree")
        self.assertIn("??3@YAXPAX@Z", chain)

    def test_sethostname_resolves_cross_module(self):
        pe, data, starts = _load("k.winsock.dll")
        e = _exp(pe, "sethostname")
        term, _chain = R10.resolve_thunk_chain(pe, data, e.rva, False,
                                               starts)
        self.assertEqual(term.get("kind"), "import")
        self.assertEqual(term.get("import"), ("WS2.dll", "sethostname"))


class TestVerdictRule5Gate(unittest.TestCase):
    def test_thunk_no_reads_is_not_a_correction(self):
        # static=-1 + angr=-1 on a thunk means "no reads observed",
        # not "0 args": must hold, never correct to 0.
        v, _why = R10.verdict("k.ws2.dll!getprotobyname", 1, 1, -1, -1,
                              1, "thunk-import?", False, None, None,
                              None)
        self.assertNotEqual(v, "correction")
        self.assertEqual(v, "hold")

    def test_real_body_agreement_still_corrects(self):
        v, why = R10.verdict("x!f", 3, 3, 0, 0, 1, "real", False,
                             None, None, None)
        self.assertEqual(v, "correction")
        self.assertIn("1 != kept 3", why)

    def test_rofilter_body_plus_ghidra_promotes(self):
        v, _why = R10.verdict("rofilter.dll!DeviceIoControl", 8, 8, 7,
                              None, 8, "real", False, None, None, None)
        self.assertEqual(v, "promote-ready-body")


class TestFamilyLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(FINAL10) as f:
            cls.final10 = json.load(f)

    def test_init_contract_is_live_image_wide(self):
        live, n_mod, n_same, _d = R10.family_live(
            "afd.dll", "Init", self.final10)
        self.assertTrue(live)
        self.assertGreaterEqual(n_same, 3)

    def test_fsd_unmountdisk_family_is_not_live(self):
        live, _n_mod, _n_same, _d = R10.family_live(
            "filesys.dll", "FSD_UnmountDisk", self.final10)
        self.assertFalse(live)

    def test_dsk_deinit_family_is_live_in_module(self):
        live, n_mod, _n_same, _d = R10.family_live(
            "nand00.dll", "DSK_Deinit", self.final10)
        self.assertTrue(live)
        self.assertGreaterEqual(n_mod, 2)


class TestCallsiteLookback(unittest.TestCase):
    """Integration: the corrected look-back against the emmc copy."""

    def test_reinitlocale_setup_is_zero_not_four(self):
        # Round 8 claimed setup 4 by sweeping past the preceding
        # indirect call (`mov lr,pc; bx r4`); the barrier-aware
        # recomputation must give 0 (the body reads no args).
        got = R10.verify_callsites(["k.coredll.dll!ReinitLocale"])
        self.assertIn("k.coredll.dll!ReinitLocale", got)
        self.assertEqual(got["k.coredll.dll!ReinitLocale"]["setup"], 0)

    def test_halgetbusdata_setup_is_six(self):
        got = R10.verify_callsites(
            ["k.ceddk.dll!HalGetBusDataByOffset"])
        self.assertIn("k.ceddk.dll!HalGetBusDataByOffset", got)
        self.assertEqual(
            got["k.ceddk.dll!HalGetBusDataByOffset"]["setup"], 6)

    def test_raiseexception_setup_is_four(self):
        got = R10.verify_callsites(["coredll.dll!RaiseException"])
        self.assertIn("coredll.dll!RaiseException", got)
        self.assertEqual(got["coredll.dll!RaiseException"]["setup"], 4)


if __name__ == "__main__":
    unittest.main()
