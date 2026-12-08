"""Tests for Round 6 (E) -- EXE call-site evidence for the kit.

All fixtures are synthetic: hand-assembled tiny ARM sequences in
minimal PEs built by test_infer.build_pe, with hand-built IAT maps
and global export-VA maps (build_pe has no import directory, so
those are injected directly). No device image, no dictionary, no
signature database. The tests pin:

- Form B stub resolution (ldr rX,[pc]; ldr rX,[rX]; bx rX) via bl,
  and Form A (ldr ip,[pc]; ldr pc,[ip]);
- slot-content -> global-VA canonical key (a name beats the ordinal
  the import directory records);
- direct-VA literal resolution for blx reg;
- mov/add/spill/stack forward typing from the caller's dyninv
  verdicts (fwd/strong/const kinds);
- the const:1 refutation of a pointer-typed kit argument;
- the pass-through upper-bound vote;
- the asymmetric argc rule (votes above kept never veto; votes
  below kept veto only with >=2 sites, else disagree-weak);
- classify(): low + arg clue + agree + typed observation ->
  candidate; none-tier -> first-clue; an open dispute blocks;
- vtable-style ldr reg,[rX]; bx reg resolving to nothing;
- tail-call `b` to a stub is a call site, `b` inside the function
  is control flow.
"""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..",
                                "inference"))
sys.path.insert(0, os.path.dirname(__file__))  # sibling test_infer

import round6_exe_callsite as R  # noqa: E402
from test_infer import (  # noqa: E402
    BX_LR, MOV_R0_1, MOV_R1_2, build_pe, bl_to, b_to, w,
)
from wince_analyzer.formats.pe import parse_pe  # noqa: E402

TEXT = 0x1000
IMAGE_BASE = 0x40000000
TARGET_VA = 0x40002000          # the kit export's VA (TestFunc)
SLOT_VA = 0x400010FC            # the synthetic IAT-slot VA (RVA 0x10FC)
SLOT_RVA = 0x10FC
STUB_RVA = 0x1010

# Hand-assembled ARM words.
MOV_R0_R1 = 0xE1A00001          # mov r0, r1
ADD_R0_R1_4 = 0xE2810004        # add r0, r1, #4
LDR_R3_PC_4 = 0xE59F3004        # ldr r3, [pc, #4]
LDR_R3_R3 = 0xE5933000          # ldr r3, [r3]
BX_R3 = 0xE12FFF13              # bx r3
BLX_R3 = 0xE12FFF33             # blx r3
LDR_IP_PC_4 = 0xE59FC004        # ldr ip, [pc, #4]
BLX_IP = 0xE12FFF3C             # blx ip
LDR_PC_IP = 0xE59CF000          # ldr pc, [ip]
LDR_R3_R0 = 0xE5903000          # ldr r3, [r0]   (vtable-style load)
PUSH_R4_LR = 0xE92D4010          # push {r4, lr}
POP_R4_PC = 0xE8BD8010          # pop {r4, pc}
LDR_R0_SP_8 = 0xE59D0008        # ldr r0, [sp, #8]

FORM_B_STUB = [LDR_R3_PC_4, LDR_R3_R3, BX_R3, SLOT_VA]
# Form A is two insns, so the literal sits one word later (0x101c).
FORM_A_STUB = [LDR_IP_PC_4, LDR_PC_IP, 0, SLOT_VA]

KIT_LOW_2 = {"prototype": "int TestFunc(DWORD a0, DWORD a1);",
             "sig_confidence": "low",
             "sig_evidence": ["owncode:prologue-2args"]}
KIT_LOW_2_PTR = {"prototype": "int TestFunc(LPVOID a0, DWORD a1);",
                 "sig_confidence": "low",
                 "sig_evidence": ["owncode:prologue-2args"]}
KIT_NONE = {"prototype": "void *TestFunc(void);",
            "sig_confidence": "none",
            "sig_evidence": ["v3:dict-only-retired"]}


def _cand(argc, verdicts):
    """A Round-5-style candidate record for the synthetic caller."""
    return {"key": "testexe.exe!func_0x1000", "module": "testexe.exe",
            "func_rva": "0x1000", "inferred_argc": argc,
            "dyninv_verdicts": {str(k): {"kind": v}
                                for k, v in verdicts.items()}}


def _site(argc, **kw):
    """A hand-built call-site record (aggregate_export shape)."""
    s = {"caller_key": "testexe.exe!func_0x1000",
         "caller_module": "testexe.exe",
         "call_rva": "0x1008", "call_va": "0x40001008",
         "target_dll": "testalpha.dll", "target_key": "TestFunc",
         "resolve_how": "stub", "is_tail_call": False,
         "argc": argc, "argc_source": "lookback", "argc_upper": None,
         "arg_types": {}, "arg_strong": {}, "arg_consts": {},
         "fwd_types": {}, "retval_checked_null": False,
         "retval_used_ptr": False, "retval_stored": False,
         "retval_returned": False, "retval_ignored": False,
         "strings": 0}
    s.update(kw)
    return s


def _assemble_pe(func_words, stub_words, slot_value=TARGET_VA):
    """Minimal PE: func at 0x1000, stub at 0x1010, IAT slot at 0x10FC.

    The slot word holds the bound target VA; the stub literal holds
    the slot VA. Returns (pe, data)."""
    buf = bytearray(0x100)  # 0x1000..0x1100 (export dir starts at 0x1100)
    struct.pack_into(f"<{len(func_words)}I", buf, 0, *func_words)
    struct.pack_into(f"<{len(stub_words)}I", buf, 0x10, *stub_words)
    struct.pack_into("<I", buf, 0xFC, slot_value)
    data = build_pe(bytes(buf), [("TestFunc", 0x2000, None)])
    return parse_pe(data), data


class TestStubResolution(unittest.TestCase):
    def _scan(self, func_words, stub_words, kit, cand, func_end=0x1010,
              slot_value=TARGET_VA):
        pe, data = _assemble_pe(func_words, stub_words, slot_value)
        sweeps = R.section_sweeps(pe, data)
        self.assertEqual(len(sweeps), 1)
        insns, base_rva = sweeps[0]
        iat = {SLOT_RVA: ("testalpha.dll", "Ordinal_7")}
        gva = {TARGET_VA: ("testalpha.dll", "TestFunc")}
        stub_map, sdiag = R.build_stub_map(pe, data, (insns, base_rva),
                                           iat, gva)
        func_insns = [t for t in insns
                      if TEXT <= base_rva + t[0] < func_end]
        sites, diag = R.scan_function(
            pe, data, func_insns, base_rva, TEXT, func_end, stub_map,
            iat, gva, kit, cand)
        return sites, diag, stub_map, sdiag

    def test_form_b_stub_slot_content_canonical_key(self):
        # The import directory says ordinal 7, but the bound slot
        # content (TestFunc's VA) yields the canonical name key.
        func = [MOV_R0_1, MOV_R1_2, bl_to(0x1008, STUB_RVA), BX_LR]
        cand = _cand(2, {"0": "scalar", "1": "scalar"})
        sites, diag, stub_map, sdiag = self._scan(
            func, FORM_B_STUB, {("testalpha.dll", "TestFunc"): KIT_LOW_2},
            cand)
        self.assertEqual(stub_map.get(STUB_RVA),
                         ("testalpha.dll", "TestFunc"))
        self.assertEqual(sdiag["form_b"], 1)
        self.assertEqual(sdiag["how"], {"slot-content": 1})
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["target_key"], "TestFunc")
        self.assertEqual(sites[0]["resolve_how"], "stub")
        self.assertEqual(sites[0]["argc"], 2)
        self.assertEqual(diag["unresolved"], 0)

    def test_form_b_full_path_to_candidate(self):
        # mov #1 / mov #2 give const observations; the kit args are
        # DWORD placeholders, so there is no conflict -> agree, and
        # low + existing arg clue + typed observations -> candidate.
        func = [MOV_R0_1, MOV_R1_2, bl_to(0x1008, STUB_RVA), BX_LR]
        cand = _cand(2, {"0": "scalar", "1": "scalar"})
        kit = {("testalpha.dll", "TestFunc"): KIT_LOW_2}
        sites, _d, _sm, _sd = self._scan(func, FORM_B_STUB, kit, cand)
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2, sites)
        self.assertEqual(ev["verdict"], "agree")
        self.assertEqual(ev["n_typed_positions"], 2)
        cls, tier, _r = R.classify(ev)
        self.assertEqual((cls, tier), ("candidate", "medium"))

    def test_form_a_stub_resolves(self):
        func = [MOV_R0_1, bl_to(0x1004, STUB_RVA), BX_LR]
        cand = _cand(1, {"0": "scalar"})
        sites, _d, stub_map, sdiag = self._scan(
            func, FORM_A_STUB, {("testalpha.dll", "TestFunc"): KIT_LOW_2},
            cand)
        self.assertEqual(stub_map.get(STUB_RVA),
                         ("testalpha.dll", "TestFunc"))
        self.assertEqual(sdiag["form_a"], 1)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 1)

    def test_direct_va_literal_via_blx_reg(self):
        # The literal holds the target VA directly (not a slot).
        # The literal is loaded into ip, not r0-r3: a literal load
        # into an argument register would itself be counted as arg
        # setup by the look-back (argc overcount).
        func = [MOV_R0_1, LDR_IP_PC_4, BLX_IP, BX_LR]
        cand = _cand(1, {"0": "scalar"})
        sites, _d, _sm, _sd = self._scan(
            func, [TARGET_VA],
            {("testalpha.dll", "TestFunc"): KIT_LOW_2}, cand)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["resolve_how"], "literal-direct-va")
        self.assertEqual(sites[0]["argc"], 1)

    def test_vtable_style_indirect_resolves_to_nothing(self):
        # ldr r3, [r0]; bx r3 -- an object/vtable call, not a kit
        # export: no site, counted as indirect.
        func = [LDR_R3_R0, BX_R3, BX_LR]
        cand = _cand(1, {"0": "ptr-struct"})
        sites, diag, _sm, _sd = self._scan(
            func, [], {("testalpha.dll", "TestFunc"): KIT_LOW_2}, cand)
        self.assertEqual(sites, [])
        self.assertEqual(diag["indirect"], 1)
        self.assertEqual(diag["unresolved"], 0)

    def test_tail_call_b_to_stub_is_a_site(self):
        func = [MOV_R0_1, b_to(0x1004, STUB_RVA)]
        cand = _cand(1, {"0": "scalar"})
        sites, diag, _sm, _sd = self._scan(
            func, FORM_B_STUB, {("testalpha.dll", "TestFunc"): KIT_LOW_2},
            cand, func_end=0x1008)
        self.assertEqual(len(sites), 1)
        self.assertTrue(sites[0]["is_tail_call"])
        self.assertEqual(sites[0]["argc"], 1)
        # A tail call never returns here: no retval evidence.
        self.assertFalse(sites[0]["retval_returned"])
        self.assertFalse(sites[0]["retval_used_ptr"])
        self.assertEqual(diag["tail_call_sites"], 1)

    def test_b_inside_function_is_control_flow(self):
        func = [b_to(0x1000, 0x1008), MOV_R0_1,
                bl_to(0x1008, STUB_RVA), BX_LR]
        cand = _cand(1, {"0": "scalar"})
        sites, diag, _sm, _sd = self._scan(
            func, FORM_B_STUB, {("testalpha.dll", "TestFunc"): KIT_LOW_2},
            cand)
        self.assertEqual(len(sites), 1)  # only the bl
        self.assertEqual(diag["local"], 1)  # the b


class TestForwardTyping(unittest.TestCase):
    def _scan(self, func_words, stub_words, kit, cand, func_end=0x1010):
        pe, data = _assemble_pe(func_words, stub_words)
        sweeps = R.section_sweeps(pe, data)
        insns, base_rva = sweeps[0]
        iat = {SLOT_RVA: ("testalpha.dll", "Ordinal_7")}
        gva = {TARGET_VA: ("testalpha.dll", "TestFunc")}
        stub_map, _sd = R.build_stub_map(pe, data, (insns, base_rva),
                                         iat, gva)
        func_insns = [t for t in insns
                      if TEXT <= base_rva + t[0] < func_end]
        sites, diag = R.scan_function(
            pe, data, func_insns, base_rva, TEXT, func_end, stub_map,
            iat, gva, kit, cand)
        return sites, diag

    def test_mov_forward_types_from_caller_arg(self):
        # mov r0, r1 forwards caller arg 1 (ptr-struct) into arg 0.
        func = [MOV_R0_R1, bl_to(0x1004, STUB_RVA), BX_LR]
        cand = _cand(2, {"1": "ptr-struct"})
        kit = {("testalpha.dll", "TestFunc"): KIT_LOW_2}
        sites, _d = self._scan(func, FORM_B_STUB, kit, cand)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 1)
        self.assertEqual(sites[0]["fwd_types"]["0"],
                         {"type": "LPVOID", "source": "caller-arg 1",
                          "kind": "fwd"})

    def test_add_imm_forward_types_from_caller_arg(self):
        # add r0, r1, #4 is still a forward of caller arg 1.
        func = [ADD_R0_R1_4, bl_to(0x1004, STUB_RVA), BX_LR]
        cand = _cand(2, {"1": "ptr16"})
        kit = {("testalpha.dll", "TestFunc"): KIT_LOW_2}
        sites, _d = self._scan(func, FORM_B_STUB, kit, cand)
        self.assertEqual(sites[0]["fwd_types"]["0"]["type"], "LPWSTR")
        self.assertEqual(sites[0]["fwd_types"]["0"]["kind"], "fwd")

    def test_stack_arg_forward_via_spill_reload(self):
        # push {r4, lr}; ldr r0, [sp, #8] reloads incoming stack
        # arg 0 (dyninv slot 4).
        func = [PUSH_R4_LR, LDR_R0_SP_8, bl_to(0x1008, STUB_RVA),
                POP_R4_PC]
        cand = _cand(5, {"4": "ptr-struct"})
        kit = {("testalpha.dll", "TestFunc"): KIT_LOW_2}
        sites, _d = self._scan(func, FORM_B_STUB, kit, cand)
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 1)
        self.assertEqual(sites[0]["fwd_types"]["0"],
                         {"type": "LPVOID",
                          "source": "caller-stack-arg 0",
                          "kind": "fwd"})

    def test_const_one_refutes_pointer_kit_arg(self):
        # mov r0, #1 against a kit LPVOID arg 0: a valid pointer is
        # never a small nonzero constant (rule R3b).
        func = [MOV_R0_1, bl_to(0x1004, STUB_RVA), BX_LR]
        cand = _cand(1, {"0": "scalar"})
        kit = {("testalpha.dll", "TestFunc"): KIT_LOW_2_PTR}
        sites, _d = self._scan(func, FORM_B_STUB, kit, cand)
        self.assertEqual(sites[0]["fwd_types"]["0"]["type"], "const:1")
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2_PTR, sites)
        self.assertEqual(ev["verdict"], "disagree")
        self.assertTrue(any("const:1" in c and "LPVOID" in c
                            for c in ev["conflicts"]))
        cls, _t, _r = R.classify(ev)
        self.assertEqual(cls, "no-promotion")

    def test_passthrough_upper_bound(self):
        # No setup at all: the caller's registers still hold its
        # incoming args, so the site votes an upper bound.
        func = [bl_to(0x1000, STUB_RVA), BX_LR]
        cand = _cand(2, {"0": "ptr-struct", "1": "scalar"})
        kit = {("testalpha.dll", "TestFunc"): KIT_LOW_2}
        sites, _d = self._scan(func, FORM_B_STUB, kit, cand)
        self.assertEqual(len(sites), 1)
        self.assertIsNone(sites[0]["argc"])
        self.assertEqual(sites[0]["argc_source"], "passthrough")
        self.assertEqual(sites[0]["argc_upper"], 2)
        self.assertEqual(sites[0]["fwd_types"]["0"]["type"], "LPVOID")
        self.assertEqual(sites[0]["fwd_types"]["1"]["type"], "DWORD")


class TestAggregateAndClassify(unittest.TestCase):
    def test_votes_above_kept_never_veto(self):
        # Stale-register overcount: three sites voting 4 against a
        # kept argc of 2 agree, they do not veto.
        sites = [_site(4), _site(4), _site(4)]
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2, sites)
        self.assertEqual(ev["verdict"], "agree")
        self.assertIn("stale-register", ev["reason"])

    def test_votes_below_kept_veto_with_two_sites(self):
        sites = [_site(1), _site(1)]
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2, sites)
        self.assertEqual(ev["verdict"], "disagree")

    def test_single_vote_below_kept_is_weak(self):
        sites = [_site(1)]
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2, sites)
        self.assertEqual(ev["verdict"], "disagree-weak")

    def test_split_votes_are_noise_not_veto(self):
        sites = [_site(2), _site(2), _site(4), _site(4)]
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2, sites)
        self.assertEqual(ev["verdict"], "agree")
        self.assertTrue(ev["argc_split"])

    def test_two_passthrough_uppers_below_kept_veto(self):
        s = _site(None, argc_source="passthrough", argc_upper=1)
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2, [s, s])
        self.assertEqual(ev["verdict"], "disagree")

    def test_first_evidence_for_none_tier(self):
        sites = [_site(2, fwd_types={
            "0": {"type": "LPVOID", "source": "caller-arg 0",
                  "kind": "fwd"}})]
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_NONE, sites)
        self.assertEqual(ev["verdict"], "first-evidence")
        self.assertEqual(ev["proposed_argc"], 2)
        cls, _t, _r = R.classify(ev)
        self.assertEqual(cls, "first-clue")

    def test_first_evidence_without_observation_is_not_a_clue(self):
        # A site that carries no argc or type observation is not
        # even a first clue (the GetDesktopWindow case).
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_NONE, [_site(None)])
        self.assertEqual(ev["verdict"], "first-evidence")
        self.assertIsNone(ev["proposed_argc"])
        cls, _t, reason = R.classify(ev)
        self.assertEqual(cls, "no-promotion")
        self.assertIn("not even a first clue", reason)

    def test_first_evidence_records_typed_observations(self):
        # A prototype parse_prototype cannot parse (a mangled C++
        # name) still records the sites' typed observations.
        kit = {"prototype": "DWORD ??2@YAPAXI@Z(DWORD a0);",
               "sig_confidence": "high", "sig_evidence": []}
        sites = [_site(1, fwd_types={
            "0": {"type": "const", "source": "const 16",
                  "kind": "const"}})]
        ev = R.aggregate_export("testalpha.dll", "??2@YAPAXI@Z",
                                kit, sites)
        self.assertEqual(ev["verdict"], "first-evidence")
        self.assertEqual(ev["n_typed_positions"], 1)
        self.assertEqual(ev["typed_positions"]["0"]["votes"],
                         {"const": 1})

    def test_const_alongside_pointer_does_not_refute(self):
        # GetProcAddress: arg1 receives string pointers (9 sites)
        # and small-integer ordinals (2 sites). The consts do not
        # refute the pointer kit type when pointer observations
        # exist for the same position.
        kit = {"prototype": "int TestFunc(DWORD a0, LPVOID a1);",
               "sig_confidence": "medium",
               "sig_evidence": ["owncode:prologue-2args"]}
        sites = [_site(2, fwd_types={
            "1": {"type": "LPWSTR", "source": "literal@11",
                  "kind": "strong"}}),
                 _site(2, fwd_types={
                     "1": {"type": "const", "source": "const 84",
                           "kind": "const"}})]
        ev = R.aggregate_export("testalpha.dll", "TestFunc", kit, sites)
        self.assertEqual(ev["verdict"], "agree")
        self.assertEqual(ev["conflicts"], [])

    def test_const_only_still_refutes_pointer(self):
        # ...but with no pointer observation for the position, a
        # nonzero const still refutes (CompareStringW arg0).
        kit = {"prototype": "int TestFunc(LPVOID a0, DWORD a1);",
               "sig_confidence": "medium",
               "sig_evidence": ["owncode:prologue-2args"]}
        sites = [_site(4, fwd_types={
            "0": {"type": "const", "source": "const 1536",
                  "kind": "const"}})]
        ev = R.aggregate_export("testalpha.dll", "TestFunc", kit, sites)
        self.assertEqual(ev["verdict"], "disagree")

    def test_classify_candidate_needs_typed_or_two_exact(self):
        # One argc-only site agreeing is too thin to promote.
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2, [_site(2)])
        self.assertEqual(ev["verdict"], "agree")
        cls, _t, _r = R.classify(ev)
        self.assertEqual(cls, "agree-thin")
        # Two exact sites are non-trivial.
        ev = R.aggregate_export("testalpha.dll", "TestFunc",
                                KIT_LOW_2, [_site(2), _site(2)])
        cls, tier, _r = R.classify(ev)
        self.assertEqual((cls, tier), ("candidate", "medium"))

    def test_classify_first_arg_clue_when_no_prior_arg_clue(self):
        kit = {"prototype": "int TestFunc(DWORD a0, DWORD a1);",
               "sig_confidence": "low",
               "sig_evidence": ["ghidra:agree"]}
        sites = [_site(2, fwd_types={
            "0": {"type": "LPVOID", "source": "caller-arg 0",
                  "kind": "fwd"}})]
        ev = R.aggregate_export("testalpha.dll", "TestFunc", kit, sites)
        cls, _t, _r = R.classify(ev)
        self.assertEqual(cls, "first-arg-clue")

    def test_classify_dispute_blocks_promotion(self):
        kit = {"prototype": "int TestFunc(DWORD a0, DWORD a1);",
               "sig_confidence": "low",
               "sig_evidence": ["owncode:prologue-2args",
                                "ghidra:disagree"]}
        sites = [_site(2), _site(2)]
        ev = R.aggregate_export("testalpha.dll", "TestFunc", kit, sites)
        cls, _t, _r = R.classify(ev)
        self.assertEqual(cls, "no-promotion")

    def test_classify_corroborated_for_medium(self):
        kit = {"prototype": "int TestFunc(DWORD a0, DWORD a1);",
               "sig_confidence": "medium",
               "sig_evidence": ["owncode:prologue-2args",
                                "callsites:3-agree"]}
        ev = R.aggregate_export("testalpha.dll", "TestFunc", kit,
                                [_site(2)])
        cls, _t, _r = R.classify(ev)
        self.assertEqual(cls, "corroborated")

    def test_type_conflict_helpers(self):
        # Sound only: pointer obs vs strict scalar, const vs pointer.
        self.assertTrue(R.type_observation_conflicts("LPVOID", "BOOL"))
        self.assertTrue(R.type_observation_conflicts("const:1",
                                                     "LPVOID"))
        self.assertTrue(R.type_observation_conflicts("const", "LPSTR"))
        # Neutral: DWORD placeholder, scalar obs, const:0.
        self.assertFalse(R.type_observation_conflicts("LPVOID", "DWORD"))
        self.assertFalse(R.type_observation_conflicts("DWORD", "LPVOID"))
        self.assertFalse(R.type_observation_conflicts("const:0",
                                                      "LPVOID"))
        self.assertFalse(R.type_observation_conflicts("const:1",
                                                      "DWORD"))


if __name__ == "__main__":
    unittest.main()
