"""Tests for the round-6 (P1-P7) engine rules (synthetic fixtures only).

All DLL/export names here are invented (TestAlpha...); all code
blobs are hand-assembled tiny ARM sequences; all PEs are built by
the helper below (adapted from tests/test_infer.py). Nothing comes
from any device image. Each rule is pinned by the SHAPE of a real
adjudicated function from work/inference/round5-disagreement-
report.md, never by its bytes:

- P1: wrapper bodies (thunk / tail-call alias / stub) disqualify
  body-measuring tools as witnesses.
- P2: a frame-restoring `add sp, sp, #imm` is not a spill-slot
  address-take (PSL marshal wrappers).
- P3: APCS stack-arg floor -- a stack arg implies 4 register slots.
- P4: tail-call aliases adopt their target's count (including
  through a jump-table `b` chain).
- P5: a single callsite is weak evidence (low cap + flag).
- P6: sealed bodies and stub/helper wrappers license a 0-arg
  record-level correction (with Ghidra corroboration).
- P7: an IR read tag the own-code scan does not support is flagged.
"""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract import infer as I  # noqa: E402
from wince_analyzer.extract import linked as L  # noqa: E402


def w(*words):
    return b"".join(struct.pack("<I", x) for x in words)


PUSH_R4_LR = 0xE92D4010    # push {r4, lr}
POP_R4_PC = 0xE8BD8010     # pop {r4, pc}
BX_LR = 0xE12FFF1E         # bx lr
MOV_R0_1 = 0xE3A00001      # mov r0, #1
MOV_R1_2 = 0xE3A01002      # mov r1, #2
CMP_R0_0 = 0xE3500000      # cmp r0, #0
SUB_SP_C = 0xE24DD00C      # sub sp, sp, #0xc


def bl_to(from_rva, to_rva):
    off = (to_rva - (from_rva + 8)) // 4
    return 0xEB000000 | (off & 0x00FFFFFF)


def b_to(from_rva, to_rva, cond=0xE):
    off = (to_rva - (from_rva + 8)) // 4
    return (cond << 28) | 0x0A000000 | (off & 0x00FFFFFF)


def build_pe(code: bytes, exports, dll_name="testalpha.dll",
             image_base=0x40000000):
    """Minimal PE32 (same layout as tests/test_infer.py)."""
    text_rva = 0x1000
    pos = (len(code) + 3) & ~3
    exp_off = pos
    exp_rva = text_rva + exp_off
    nfunc = len(exports)
    named = [(i, n) for i, (n, _r, _f) in enumerate(exports) if n]
    nnames = len(named)
    eat_off = exp_off + 40
    enpt_off = eat_off + 4 * nfunc
    eot_off = enpt_off + 4 * nnames
    str_off = (eot_off + 2 * nnames + 3) & ~3
    blobs = []
    fwd_rvas = {}
    cur = str_off
    for i, (name, _r, fwd) in enumerate(exports):
        if fwd is not None:
            b = fwd.encode() + b"\x00"
            blobs.append((cur, b))
            fwd_rvas[i] = text_rva + cur
            cur += len(b)
    name_rvas = {}
    for i, name in named:
        b = name.encode() + b"\x00"
        blobs.append((cur, b))
        name_rvas[i] = text_rva + cur
        cur += len(b)
    dll_b = dll_name.encode() + b"\x00"
    dll_off = cur
    blobs.append((cur, dll_b))
    cur += len(dll_b)
    total = (cur + 0x1FF) & ~0x1FF
    section = bytearray(total)
    section[0:len(code)] = code
    struct.pack_into("<IIHHIIIIIII", section, exp_off,
                     0, 0, 0, 0, text_rva + dll_off, 1, nfunc, nnames,
                     text_rva + eat_off, text_rva + enpt_off,
                     text_rva + eot_off)
    for i, (name, rva, fwd) in enumerate(exports):
        if fwd is not None:
            v = fwd_rvas[i]
        elif rva is None:
            v = 0
        else:
            v = rva
        struct.pack_into("<I", section, eat_off + 4 * i, v)
    for j, (i, name) in enumerate(named):
        struct.pack_into("<I", section, enpt_off + 4 * j, name_rvas[i])
        struct.pack_into("<H", section, eot_off + 2 * j, i)
    for off, b in blobs:
        section[off:off + len(b)] = b
    exp_size = cur - exp_off

    hdr_size = 0x200
    pe = bytearray(hdr_size + total)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    p = 0x80
    pe[p:p + 4] = b"PE\x00\x00"
    p += 4
    struct.pack_into("<HHIIIHH", pe, p, 0x1C0, 1, 0, 0, 0, 224, 0x0102)
    p += 20
    opt = p
    struct.pack_into("<H", pe, opt, 0x10B)
    struct.pack_into("<I", pe, opt + 16, text_rva)
    struct.pack_into("<I", pe, opt + 28, image_base)
    struct.pack_into("<II", pe, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", pe, opt + 56, 0x2000, hdr_size)
    struct.pack_into("<H", pe, opt + 68, 3)
    struct.pack_into("<I", pe, opt + 92, 16)
    struct.pack_into("<II", pe, opt + 96, exp_rva, exp_size)
    p += 224
    pe[p:p + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", pe, p + 8, total, text_rva, total, hdr_size)
    struct.pack_into("<I", pe, p + 36, 0x60000020)
    pe[hdr_size:hdr_size + total] = section
    return bytes(pe)


TEXT = 0x1000


class TestP1WrapperDisqualification(unittest.TestCase):
    """P1: wrapper bodies disqualify body-measuring tools."""

    def test_thunk_is_wrapper(self):
        code = w(0xE52DE004, 0xE59F300C, 0xE1A0E00F, 0xE12FFF13,
                 0xE49DE004, BX_LR, 0x40000000, 0x00000000)
        pe_bytes = build_pe(code, [("TestThunkFunc", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestThunkFunc"]
        self.assertEqual(I.classify_wrapper_shape(oc), "thunk")
        self.assertFalse(I.tools_evidence_admissible(oc))

    def test_stub_is_wrapper(self):
        # mov r0, #1; bx lr -- a constant-return stub.
        code = w(MOV_R0_1, BX_LR)
        pe_bytes = build_pe(code, [("TestStubFunc", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestStubFunc"]
        self.assertEqual(I.classify_wrapper_shape(oc), "stub")
        self.assertFalse(I.tools_evidence_admissible(oc))
        self.assertTrue(oc["sealed_zero"])

    def test_real_body_is_not_wrapper(self):
        # mov r4, r0; mov r0, #0; bx lr -- reads r0.
        code = w(0xE1A04000, 0xE3A00000, BX_LR)
        pe_bytes = build_pe(code, [("TestRealFunc", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestRealFunc"]
        self.assertEqual(I.classify_wrapper_shape(oc), "none")
        self.assertTrue(I.tools_evidence_admissible(oc))

    def test_empty_owncode_is_admissible(self):
        # No body information: absence of evidence is not a
        # disqualification (the gate only fires on a known shape).
        self.assertTrue(I.tools_evidence_admissible({}))
        self.assertTrue(I.tools_evidence_admissible(None))

    def test_wrapper_shape_fallback_for_old_owncode(self):
        # Own-code dicts produced before round 6 lack
        # wrapper_shape: the classifier derives it from flags.
        self.assertEqual(I.classify_wrapper_shape(
            {"is_thunk": True, "thunk_kind": "kernel"}), "thunk")
        self.assertEqual(I.classify_wrapper_shape(
            {"is_tailcall_alias": True}), "tailcall-alias")
        self.assertEqual(I.classify_wrapper_shape(
            {"argc": None, "saw_return": True, "n_insns": 3}), "stub")

    def test_linked_wrapper_predicate(self):
        rec = {"sig_evidence": ["owncode:thunk-kernel",
                                "callsites:1-agree"]}
        self.assertTrue(L.wrapper_disqualifies_tools(rec))
        rec2 = {"sig_evidence": ["owncode:prologue-2args"]}
        self.assertFalse(L.wrapper_disqualifies_tools(rec2))


class TestP2MarshalFrameRestore(unittest.TestCase):
    """P2: the epilogue frame restore is not a spill address-take."""

    def _psl_pe(self):
        # PSL-marshal wrapper shape: push {r0-r3}; push {r4,lr};
        # sub sp,#0x14; mov r1,#0x44; mov r3,#4 (size operand);
        # add r2,sp,#0x20 (marshal pointer -> spilled-r1 slot);
        # bl dispatcher; add sp,sp,#0x14 (epilogue restore);
        # pop {r4,pc}. Frame is 16+8+20 = 44, so the marshal
        # pointer's incoming offset is 32-44 = -12 (spilled r1)
        # and the restore's incoming offset after the frame
        # adjustment is 20-24 = -4 (spilled r3) -- the old code
        # counted the restore as an r3 read (4 args); the fixed
        # code counts only the addressed r1 slot (2 args).
        code = bytearray(0x100)
        body = w(0xE1A0C00D, 0xE92D000F, PUSH_R4_LR, 0xE24DD014,
                 0xE3A01044, 0xE3A03004, 0xE28D2020,
                 bl_to(TEXT + 0x1C, TEXT + 0x80), 0xE28DD014,
                 POP_R4_PC)
        code[0:len(body)] = body
        code[0x80:0x84] = w(BX_LR)
        return build_pe(bytes(code), [("TestPslFunc", TEXT, None)])

    def test_psl_wrapper_counts_two_not_four(self):
        pe_bytes = self._psl_pe()
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestPslFunc"]
        self.assertEqual(oc["rbw_regs"], [1])
        self.assertEqual(oc["argc_reg"], 2)
        self.assertEqual(oc["argc"], 2)
        self.assertTrue(oc["marshal_shape"])
        self.assertEqual(oc["spill_addrtake_slots"], [1])

    def test_marshal_pointer_to_r0_slot_is_one_arg(self):
        # push {r0-r3}; push {r4,lr}; sub sp,#0x10; mov r2,#4;
        # add r1,sp,#0x18 (incoming 24-40 = -16, spilled r0);
        # bl; add sp,sp,#0x10 (restore; old code read it as r2);
        # pop {r4,pc}. One marshaled arg (r0), not three.
        code = bytearray(0x100)
        body = w(0xE92D000F, PUSH_R4_LR, 0xE24DD010,
                 0xE3A02004, 0xE28D1018,
                 bl_to(TEXT + 0x14, TEXT + 0x80), 0xE28DD010,
                 POP_R4_PC)
        code[0:len(body)] = body
        code[0x80:0x84] = w(BX_LR)
        pe_bytes = build_pe(bytes(code), [("TestPslOneFunc", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestPslOneFunc"]
        self.assertEqual(oc["argc"], 1)
        self.assertEqual(oc["rbw_regs"], [0])

    def test_frame_restore_alone_counts_nothing(self):
        # push {r4,lr}; sub sp,#0x10; mov r0,#0; add sp,sp,#0x10;
        # pop {r4,pc} -- the restore must not invent an argument.
        code = w(PUSH_R4_LR, 0xE24DD010, 0xE3A00000, 0xE28DD010,
                 POP_R4_PC)
        pe_bytes = build_pe(code, [("TestRestoreFunc", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestRestoreFunc"]
        self.assertIsNone(oc["argc"])
        self.assertTrue(oc["sealed_zero"])


class TestP3ApcsFloor(unittest.TestCase):
    """P3: a stack argument implies four register slots."""

    def test_apcs_total_argc_unit(self):
        self.assertEqual(I.apcs_total_argc(3, 1), 5)
        self.assertEqual(I.apcs_total_argc(0, 1), 5)
        self.assertEqual(I.apcs_total_argc(None, 1), 5)
        self.assertEqual(I.apcs_total_argc(None, 3), 7)
        self.assertEqual(I.apcs_total_argc(2, 0), 2)
        self.assertEqual(I.apcs_total_argc(4, 2), 6)
        self.assertEqual(I.apcs_total_argc(None, 0), 0)

    def test_stack_arg_implies_four_reg_slots(self):
        # push {r4,lr}; sub sp,#0x10; cmp r0/r1/r2,#0;
        # ldr r4,[sp,#0x18] (frame 24, incoming 0 -> stack slot 0);
        # add sp,sp,#0x10; pop {r4,pc}. Reads r0-r2 plus one
        # stack slot: the old total was 3+1 = 4; APCS says 5
        # (a stack slot exists only past r0-r3, so r3 is a slot
        # even though this implementation never reads it).
        code = w(PUSH_R4_LR, 0xE24DD010, CMP_R0_0, 0xE3510000,
                 0xE3520000, 0xE59D4018, 0xE28DD010, POP_R4_PC)
        pe_bytes = build_pe(code, [("TestFloorFunc", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestFloorFunc"]
        self.assertEqual(oc["argc_reg"], 3)
        self.assertEqual(oc["argc_stack"], 1)
        self.assertEqual(oc["argc"], 5)

    def test_no_stack_no_floor(self):
        code = w(0xE1A04000, 0xE1A05001, 0xE3A00000, BX_LR)
        pe_bytes = build_pe(code, [("TestRegOnlyFunc", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestRegOnlyFunc"]
        self.assertEqual(oc["argc"], 2)


class TestP4TailCallAlias(unittest.TestCase):
    """P4: a tail-call alias adopts its target's count."""

    def test_alias_adopts_target_count(self):
        # Target at TEXT reads r0 and r1; alias at TEXT+0x40 is a
        # single `b` to it.
        code = bytearray(0x100)
        tgt = w(0xE1A04000, 0xE1A05001, 0xE3A00000, BX_LR)
        code[0:len(tgt)] = tgt
        code[0x40:0x44] = w(b_to(TEXT + 0x40, TEXT))
        pe_bytes = build_pe(bytes(code),
                            [("TestTargetFunc", TEXT, None),
                             ("TestAliasFunc", TEXT + 0x40, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        alias = analysis["owncode"]["TestAliasFunc"]
        self.assertTrue(alias["is_tailcall_alias"])
        self.assertEqual(alias["alias_target_key"], "TestTargetFunc")
        self.assertEqual(alias["alias_argc"], 2)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestAliasFunc"]
        _ret, _types, argc = I.parse_prototype(entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)
        self.assertIn("r6:p4:alias-resolved", entry["sig_evidence"])
        self.assertIn("r6:p1:tools-disqualified", entry["sig_evidence"])

    def test_alias_chain_via_jump_table(self):
        # Alias at TEXT+0x80: `b` to a jump-table entry at
        # TEXT+0x1C0, which is itself a `b` to the target at TEXT
        # (reads r0 and r2 -> 3 slots). The chain must be followed
        # to the real function, not stop at the table entry.
        code = bytearray(0x200)
        tgt = w(0xE1A04000, 0xE1A05002, 0xE3A00000, BX_LR)
        code[0:len(tgt)] = tgt
        code[0x80:0x84] = w(b_to(TEXT + 0x80, TEXT + 0x1C0))
        code[0xC4:0xC8] = w(BX_LR)  # dummy export bounds the alias
        code[0x1C0:0x1C4] = w(b_to(TEXT + 0x1C0, TEXT))
        pe_bytes = build_pe(bytes(code),
                            [("TestChainTarget", TEXT, None),
                             ("TestChainAlias", TEXT + 0x80, None),
                             ("TestDummy", TEXT + 0xC4, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        alias = analysis["owncode"]["TestChainAlias"]
        self.assertEqual(alias["alias_argc"], 3)
        self.assertEqual(alias["alias_target_key"], "TestChainTarget")

    def test_alias_cycle_does_not_hang(self):
        code = bytearray(0x100)
        code[0x40:0x44] = w(b_to(TEXT + 0x40, TEXT + 0x80))
        code[0x80:0x84] = w(b_to(TEXT + 0x80, TEXT + 0x40))
        pe_bytes = build_pe(bytes(code),
                            [("TestCycleA", TEXT + 0x40, None),
                             ("TestCycleB", TEXT + 0x80, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        self.assertIsNone(analysis["owncode"]["TestCycleA"]["alias_argc"])
        self.assertIsNone(analysis["owncode"]["TestCycleB"]["alias_argc"])
        results = I.infer_signatures([analysis])
        self.assertEqual(results["testalpha.dll"]["TestCycleA"]["sig_source"],
                         "unknown")

    def test_alias_to_thunk_adopts_nothing(self):
        # Alias `b` to a thunk export: the thunk's count lives in
        # its (external) target, so nothing is adopted here.
        code = bytearray(0x100)
        thunk = w(0xE52DE004, 0xE59F300C, 0xE1A0E00F, 0xE12FFF13,
                  0xE49DE004, BX_LR, 0x40000000, 0x00000000)
        code[0:len(thunk)] = thunk
        code[0x40:0x44] = w(b_to(TEXT + 0x40, TEXT))
        pe_bytes = build_pe(bytes(code),
                            [("TestThunkTarget", TEXT, None),
                             ("TestAliasToThunk", TEXT + 0x40, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        alias = analysis["owncode"]["TestAliasToThunk"]
        self.assertTrue(alias["is_tailcall_alias"])
        self.assertIsNone(alias["alias_argc"])

    def test_internal_b_is_not_alias(self):
        # `b` to a target INSIDE the function (over the next insn)
        # is an internal jump, not an alias.
        code = w(b_to(TEXT, TEXT + 8), MOV_R0_1, BX_LR)
        pe_bytes = build_pe(code, [("TestInternalB", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestInternalB"]
        self.assertFalse(oc["is_tailcall_alias"])
        self.assertIsNone(oc["argc"])


class TestP5SingleCallsite(unittest.TestCase):
    """P5: one callsite is weak evidence (low cap + flag)."""

    def _one(self, own, sites):
        exp = {"key": "TestFunc", "ordinal": 1, "rva": TEXT,
               "name": "TestFunc", "forwarder": None}
        return I._infer_one("testalpha.dll", "TestFunc", exp, own,
                            sites, None)

    def _site(self, argc):
        return {"target_dll": "testalpha.dll", "target_key": "TestFunc",
                "argc": argc, "arg_types": {},
                "retval_checked_null": False, "retval_used_ptr": False,
                "retval_stored": False, "retval_returned": False,
                "retval_ignored": False, "strings": 0}

    def _argc_of(self, entry):
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        return argc

    def test_single_site_is_low_and_tagged(self):
        entry = self._one({}, [self._site(4)])
        self.assertEqual(self._argc_of(entry), 4)
        self.assertEqual(entry["sig_confidence"], "low")
        self.assertIn("r6:p5:single-callsite", entry["sig_evidence"])

    def test_single_site_does_not_override_own_code(self):
        entry = self._one({"argc": 2}, [self._site(4)])
        self.assertEqual(self._argc_of(entry), 2)
        self.assertNotIn("r6:p5:single-callsite", entry["sig_evidence"])

    def test_many_sites_have_no_single_site_tag(self):
        entry = self._one({}, [self._site(2) for _ in range(5)])
        self.assertEqual(self._argc_of(entry), 2)
        self.assertNotIn("r6:p5:single-callsite", entry["sig_evidence"])
        # Five agreeing sites with no own-code count: medium (high
        # needs own-code agreement or >= 10 sites).
        self.assertEqual(entry["sig_confidence"], "medium")

    def test_own_code_agreeing_with_many_sites_is_high(self):
        entry = self._one({"argc": 2},
                          [self._site(2) for _ in range(5)])
        self.assertEqual(entry["sig_confidence"], "high")

    def test_linked_single_callsite_predicate(self):
        rec = {"sig_evidence": ["callsites:1-agree"]}
        self.assertTrue(L.single_callsite_only(rec))
        rec2 = {"sig_evidence": ["owncode:prologue-2args",
                                 "callsites:5-agree"]}
        self.assertFalse(L.single_callsite_only(rec2))
        rec3 = {"sig_evidence": ["nand:callsites:1-agree"]}
        self.assertTrue(L.single_callsite_only(rec3))


class TestP6SealedAndStub(unittest.TestCase):
    """P6: sealed bodies and stub/helper wrappers (record level)."""

    def _one(self, own, sites):
        exp = {"key": "TestFunc", "ordinal": 1, "rva": TEXT,
               "name": "TestFunc", "forwarder": None}
        return I._infer_one("testalpha.dll", "TestFunc", exp, own,
                            sites, None)

    def _site(self, argc):
        return {"target_dll": "testalpha.dll", "target_key": "TestFunc",
                "argc": argc, "arg_types": {},
                "retval_checked_null": False, "retval_used_ptr": False,
                "retval_stored": False, "retval_returned": False,
                "retval_ignored": False, "strings": 0}

    def _sealed_own(self):
        return {"argc": None, "argc_stack": 0, "sealed_zero": True,
                "n_insns": 10, "returns_value": True,
                "saw_return": True, "rbw_regs": []}

    def test_sealed_body_is_tagged_not_overridden(self):
        # A sealed body against one site: the site's count stands
        # in the fresh engine (the body-vs-site ambiguity needs a
        # second corroboration), but the record is tagged sealed
        # and capped at low.
        entry = self._one(self._sealed_own(), [self._site(4)])
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 4)
        self.assertEqual(entry["sig_confidence"], "low")
        self.assertIn("r6:p6:sealed-zero", entry["sig_evidence"])
        self.assertIn("r6:p5:single-callsite", entry["sig_evidence"])

    def test_sealed_body_vs_consensus_is_flagged(self):
        entry = self._one(self._sealed_own(),
                          [self._site(2), self._site(2)])
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)
        self.assertEqual(entry["sig_confidence"], "low")
        self.assertIn("r6:p6:sealed-vs-sites-conflict",
                      entry["sig_evidence"])

    def test_stream_entry_exempt_from_sealed_conflict(self):
        exp = {"key": "Test_Read", "ordinal": 1, "rva": TEXT,
               "name": "Test_Read", "forwarder": None}
        entry = I._infer_one("testalpha.dll", "Test_Read", exp,
                             self._sealed_own(),
                             [self._site(3), self._site(3)], None)
        self.assertNotIn("r6:p6:sealed-vs-sites-conflict",
                         entry["sig_evidence"])

    def test_record_sealed_plus_ghidra_void_is_zero(self):
        record = {"prototype": "DWORD TestFunc(DWORD a0, DWORD a1);",
                  "sig_confidence": "low",
                  "sig_evidence": ["callsites:1-agree"],
                  "ghidra_prototype": "void TestFunc(void);"}
        cand = I.round6_record_correction(record, self._sealed_own(),
                                          "TestFunc")
        self.assertIsNotNone(cand)
        self.assertEqual(cand["corrected_argc"], 0)
        self.assertEqual(cand["corrected_prototype"],
                         "DWORD TestFunc(void);")
        self.assertEqual(cand["rule"], "r6:p6:sealed-zero")

    def test_record_stub_plus_ghidra_invented_is_zero(self):
        record = {"prototype": "DWORD TestFunc(DWORD a0, DWORD a1);",
                  "sig_confidence": "low",
                  "sig_evidence": ["ghidra:decompile-ok"],
                  "ghidra_prototype":
                      "void TestFunc(undefined4 param_1,"
                      "undefined4 param_2);"}
        own = {"argc": None, "argc_stack": 0, "sealed_zero": False,
               "is_stub": True, "wrapper_shape": "stub", "n_insns": 6,
               "returns_value": True, "saw_return": True,
               "rbw_regs": [], "call_targets": []}
        cand = I.round6_record_correction(record, own, "TestFunc")
        self.assertIsNotNone(cand)
        self.assertEqual(cand["corrected_argc"], 0)
        self.assertEqual(cand["rule"], "r6:p6:stub-helper")

    def test_record_refuses_dispatch_thunk(self):
        # A dispatch-table call-through (str lr,[sp,#-4]!;
        # ldr r3,[pc]; ldr r3,[r3]; ldr r3,[r3,#off];
        # mov lr,pc; bx r3; pop {lr}; bx lr) forwards every
        # incoming register to a dynamically-resolved target:
        # it is a jump-through, not a 0-arg stub, even though
        # the body itself reads nothing and Ghidra says void.
        code = w(0xE52DE004, 0xE59F3014, 0xE5933000, 0xE59330C0,
                 0xE1A0E00F, 0xE12FFF13, 0xE8BD4000, BX_LR,
                 0x40000000, 0x00000000)
        pe_bytes = build_pe(code, [("TestDispatchThunk", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestDispatchThunk"]
        self.assertEqual(I.classify_wrapper_shape(oc), "stub")
        # r3 is written by the table loads, so only r0-r2 are
        # live at the call-through -- but that is enough: live
        # incoming values reach the dynamic target.
        self.assertEqual(oc["indirect_call_live"], [0, 1, 2])
        record = {"prototype": "DWORD TestDispatchThunk(DWORD a0);",
                  "sig_confidence": "low",
                  "sig_evidence": ["callsites:1-agree"],
                  "ghidra_prototype": "void TestDispatchThunk(void);"}
        self.assertIsNone(I.round6_record_correction(
            record, oc, "TestDispatchThunk"))

    def test_record_allows_direct_call_stub_with_live_args(self):
        # Contrast: a stub whose helper call is a DIRECT bl --
        # even with live incoming registers at the call -- stays
        # a P6 candidate (the round-5 _flushall / wdirlock
        # pattern: the callee is a specific function, and the
        # Ghidra void corroboration carries the 0-arg case).
        code = bytearray(0x100)
        body = w(bl_to(TEXT, TEXT + 0x40), 0xE3A00000, BX_LR)
        code[0:len(body)] = body
        code[0x40:0x48] = w(0xE3A00000, BX_LR)
        pe_bytes = build_pe(bytes(code),
                            [("TestDirectStub", TEXT, None),
                             ("TestHelperFunc", TEXT + 0x40, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestDirectStub"]
        self.assertEqual(oc["indirect_call_live"], [])
        record = {"prototype": "DWORD TestDirectStub(DWORD a0);",
                  "sig_confidence": "low",
                  "sig_evidence": ["callsites:1-agree"],
                  "ghidra_prototype": "void TestDirectStub(void);"}
        cand = I.round6_record_correction(record, oc, "TestDirectStub")
        self.assertIsNotNone(cand)
        self.assertEqual(cand["corrected_argc"], 0)
        # The helper is a real returning function, so the
        # candidate carries no jump-through warning.
        self.assertNotIn("note", cand)

    def test_record_flags_stub_calling_jumpthrough(self):
        # A stub whose helper call goes to an import jump stub
        # (ldr ip,[pc]; ldr ip,[ip]; bx ip) forwards live
        # incoming registers to a target this module cannot
        # verify (the WSACloseEvent shape): the candidate still
        # stands, but carries a warning note for the adjudicator.
        code = bytearray(0x100)
        body = w(bl_to(TEXT, TEXT + 0x40), 0xE3A00000, BX_LR)
        code[0:len(body)] = body
        code[0x40:0x4C] = w(0xE59FC004, 0xE59CC000, 0xE12FFF1C)
        code[0x4C:0x50] = w(0x40000000)
        pe_bytes = build_pe(bytes(code),
                            [("TestJtStub", TEXT, None),
                             ("TestImportStub", TEXT + 0x40, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestJtStub"]
        self.assertEqual(oc["jumpthrough_call_live"], [0, 1, 2, 3])
        record = {"prototype": "DWORD TestJtStub(DWORD a0);",
                  "sig_confidence": "low",
                  "sig_evidence": ["callsites:1-agree"],
                  "ghidra_prototype": "void TestJtStub(void);"}
        cand = I.round6_record_correction(record, oc, "TestJtStub")
        self.assertIsNotNone(cand)
        self.assertEqual(cand["corrected_argc"], 0)
        self.assertIn("jump-through", cand.get("note", ""))

    def test_record_allows_indirect_call_with_no_live_args(self):
        # An indirect call made only after every incoming
        # register was written forwards nothing incoming, so
        # the stub tier still applies.
        code = w(0xE3A00000, 0xE3A01000, 0xE3A02000, 0xE3A03000,
                 0xE59F3008, 0xE1A0E00F, 0xE12FFF13, BX_LR,
                 0x40000000, 0x00000000)
        pe_bytes = build_pe(code, [("TestIndirectNoLive", TEXT, None)])
        oc = I.analyze_module("testalpha.dll", pe_bytes)["owncode"]["TestIndirectNoLive"]
        self.assertEqual(oc["indirect_call_live"], [])
        record = {"prototype": "DWORD TestIndirectNoLive(DWORD a0);",
                  "sig_confidence": "low",
                  "sig_evidence": ["callsites:1-agree"],
                  "ghidra_prototype": "void TestIndirectNoLive(void);"}
        cand = I.round6_record_correction(record, oc, "TestIndirectNoLive")
        self.assertIsNotNone(cand)
        self.assertEqual(cand["corrected_argc"], 0)

    def test_record_refuses_caller_setup(self):
        # A caller deliberately setting up arguments refutes a
        # 0-arg contract even when the body ignores them (the
        # unimplemented-API-stub case: the AFS_* family returns
        # a constant while callers load r0-r3 and stack slots).
        base = {"prototype": "DWORD TestFunc(DWORD a0, DWORD a1);",
                "sig_confidence": "low",
                "ghidra_prototype": "void TestFunc(void);"}
        for tag in ("ir:context-caller-r0-load:1",
                    "ir:context-caller-r1-arg:1",
                    "ir:context-caller-stack0-load:1",
                    "ir:context-caller-stack2-unknown:1"):
            record = dict(base, sig_evidence=[tag])
            self.assertIsNone(
                I.round6_record_correction(record, self._sealed_own(),
                                           "TestFunc"),
                f"caller-setup tag {tag} should refuse the candidate")
        # An "unknown" register value may be stale (P5), so it
        # does not refute on its own.
        record = dict(base, sig_evidence=[
            "ir:context-caller-r0-unknown:1"])
        cand = I.round6_record_correction(record, self._sealed_own(),
                                          "TestFunc")
        self.assertIsNotNone(cand)
        self.assertEqual(cand["corrected_argc"], 0)

    def test_record_refuses_absent_ghidra(self):
        # An absent Ghidra prototype is not corroboration: a
        # sealed body alone is ambiguous (an unimplemented-API
        # stub also ignores its arguments), so no candidate.
        record = {"prototype": "DWORD TestFunc(DWORD a0, DWORD a1);",
                  "sig_confidence": "low",
                  "sig_evidence": ["callsites:1-agree"]}
        self.assertIsNone(I.round6_record_correction(
            record, self._sealed_own(), "TestFunc"))

    def test_record_refuses_named_ghidra(self):
        record = {"prototype": "DWORD TestFunc(DWORD a0, DWORD a1);",
                  "sig_confidence": "low",
                  "sig_evidence": ["callsites:1-agree"],
                  "ghidra_prototype":
                      "void TestFunc(HANDLE hFile, DWORD dwFlags);"}
        self.assertIsNone(I.round6_record_correction(
            record, self._sealed_own(), "TestFunc"))

    def test_record_refuses_two_agreeing_sites(self):
        record = {"prototype": "DWORD TestFunc(DWORD a0, DWORD a1);",
                  "sig_confidence": "low",
                  "sig_evidence": ["callsites:2-agree"],
                  "ghidra_prototype": "void TestFunc(void);"}
        self.assertIsNone(I.round6_record_correction(
            record, self._sealed_own(), "TestFunc"))

    def test_record_refuses_thunk_and_stream_entry(self):
        record = {"prototype": "DWORD TestFunc(DWORD a0);",
                  "sig_confidence": "low",
                  "sig_evidence": ["owncode:thunk-kernel"],
                  "ghidra_prototype": "void TestFunc(void);"}
        thunk_own = dict(self._sealed_own(), is_thunk=True,
                         wrapper_shape="thunk", sealed_zero=False)
        self.assertIsNone(I.round6_record_correction(
            record, thunk_own, "TestFunc"))
        self.assertIsNone(I.round6_record_correction(
            record, self._sealed_own(), "Test_Read"))

    def test_record_refuses_body_with_a_count(self):
        # P2/P3/P4 territory: a body count is handled by the fresh
        # inference diff, not by this record rule.
        record = {"prototype": "DWORD TestFunc(DWORD a0, DWORD a1);",
                  "sig_confidence": "low",
                  "sig_evidence": ["owncode:prologue-2args"],
                  "ghidra_prototype": "void TestFunc(void);"}
        own = dict(self._sealed_own(), argc=2)
        self.assertIsNone(I.round6_record_correction(
            record, own, "TestFunc"))

    def test_ghidra_kind(self):
        self.assertEqual(I._ghidra_kind("void Fn(void);"), "void")
        self.assertEqual(I._ghidra_kind(
            "void Fn(undefined4 param_1,undefined4 param_2);"),
            "invented")
        self.assertEqual(I._ghidra_kind(
            "BOOL Fn(HANDLE hFile,DWORD dwFlags);"), "named")
        self.assertIsNone(I._ghidra_kind(None))
        self.assertIsNone(I._ghidra_kind("not a prototype"))


class TestP7IrReadTag(unittest.TestCase):
    """P7: an IR read tag the body does not support is flagged."""

    def test_unsupported_read_tag(self):
        ev = ["ir:function-dataflow-r0-read",
              "ir:function-dataflow-r2-read"]
        own = {"rbw_regs": [0], "wrapper_shape": "none"}
        self.assertEqual(I.unsupported_ir_read_tags(ev, own),
                         ["ir:function-dataflow-r2-read"])

    def test_all_supported_when_body_reads_them(self):
        ev = ["ir:function-dataflow-r0-read",
              "ir:function-dataflow-r2-read"]
        own = {"rbw_regs": [0, 2], "wrapper_shape": "none"}
        self.assertEqual(I.unsupported_ir_read_tags(ev, own), [])

    def test_wrapper_tags_are_not_judged(self):
        # A wrapper's IR tags describe its target's reads.
        ev = ["ir:function-dataflow-r0-read"]
        own = {"rbw_regs": [], "is_thunk": True,
               "wrapper_shape": "thunk"}
        self.assertEqual(I.unsupported_ir_read_tags(ev, own), [])

    def test_no_rbw_info_is_unknown_not_unsupported(self):
        ev = ["ir:function-dataflow-r0-read"]
        self.assertEqual(I.unsupported_ir_read_tags(ev, {}), [])
        self.assertEqual(I.unsupported_ir_read_tags(ev, None), [])

    def test_record_correction_flags_unsupported_ir_read(self):
        record = {"prototype": "DWORD TestFunc(DWORD a0);",
                  "sig_confidence": "low",
                  "sig_evidence": ["ir:function-dataflow-r0-read"],
                  "ghidra_prototype": "bool TestFunc(void);"}
        # A sealed NON-wrapper body: the IR tag claims the body
        # reads r0, but the own-code scan never reads r0 -- the
        # tag is unsupported (for a wrapper the tag would describe
        # the target, so wrappers are not judged; see P7 tests).
        own = {"argc": None, "argc_stack": 0, "sealed_zero": True,
               "n_insns": 7, "returns_value": True,
               "saw_return": True, "rbw_regs": [],
               "wrapper_shape": "none"}
        cand = I.round6_record_correction(record, own, "TestFunc")
        self.assertIsNotNone(cand)
        self.assertEqual(cand["unsupported_ir_reads"],
                         ["ir:function-dataflow-r0-read"])
        self.assertIn("r6:p7:ir-read-unsupported",
                      cand["evidence_tags"])


class TestP6CalleeAwareSealing(unittest.TestCase):
    """P6 (depth-1 callee check): a body whose live registers reach
    only callees that neither read nor forward them is sealed."""

    def test_callee_check_seals(self):
        # Wrapper at TEXT: mov r0,#1 is NOT present -- the wrapper
        # reads nothing; it calls a helper at TEXT+0x40 that reads
        # nothing and forwards nothing (mov r0,#0; bx lr). The
        # helper's reads are empty, so the wrapper is sealed even
        # though r0-r3 are live at the call.
        code = bytearray(0x100)
        wrapper = w(bl_to(TEXT, TEXT + 0x40), BX_LR)
        code[0:len(wrapper)] = wrapper
        code[0x40:0x48] = w(0xE3A00000, BX_LR)
        pe_bytes = build_pe(bytes(code),
                            [("TestWrapperFunc", TEXT, None),
                             ("TestHelperFunc", TEXT + 0x40, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestWrapperFunc"]
        self.assertEqual(oc["live_at_call"], [0, 1, 2, 3])
        self.assertTrue(oc["sealed_zero"])
        self.assertTrue(oc["sealed_via_callee"])

    def test_callee_check_refuses_forwarding_callee(self):
        # Same wrapper, but the helper reads r0 (mov r4, r0):
        # the wrapper forwards r0 into it, so it is NOT sealed.
        code = bytearray(0x100)
        wrapper = w(bl_to(TEXT, TEXT + 0x40), BX_LR)
        code[0:len(wrapper)] = wrapper
        code[0x40:0x48] = w(0xE1A04000, BX_LR)
        pe_bytes = build_pe(bytes(code),
                            [("TestWrapperFunc", TEXT, None),
                             ("TestHelperFunc", TEXT + 0x40, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestWrapperFunc"]
        self.assertFalse(oc["sealed_zero"])
        self.assertFalse(oc["sealed_via_callee"])


if __name__ == "__main__":
    unittest.main()
