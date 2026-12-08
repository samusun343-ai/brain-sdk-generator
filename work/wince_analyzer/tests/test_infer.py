"""Tests for the signature inference engine (synthetic fixtures only).

All DLL/export names here are invented (TestAlpha/TestBeta...); all
code blobs are hand-assembled tiny ARM sequences; all PEs are built
by the helper below. Nothing comes from any device image. The tests
pin DESIGN.md SS6.1-SS6.3 behaviour:

- EAT holes (RVA 0) get NO inference entry at all;
- call-site argument counting (registers set up before a BL);
- return-value evidence (CMP r0,#0 after a BL);
- own-code stack-argument detection (prologue + [sp] reads);
- inference only, no dictionary: code evidence -> inferred, no
  evidence -> unknown (the dictionary was dropped from the tool
  in the 2026-12-05 redirect);
- forwarders resolve (or are honestly marked unknown).
"""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract import callsite_setup as CS  # noqa: E402
from wince_analyzer.extract import infer as I  # noqa: E402
from wince_analyzer.formats.pe import parse_pe  # noqa: E402


# ---------------------------------------------------------------------------
# Hand-assembled ARM encodings (little-endian words)
# ---------------------------------------------------------------------------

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
    """BL from from_rva (module VA space) to to_rva."""
    off = (to_rva - (from_rva + 8)) // 4
    return 0xEB000000 | (off & 0x00FFFFFF)


def b_to(from_rva, to_rva, cond=0xE):
    """B (cond) from from_rva to to_rva. cond 0xE = AL (b),
    0x0 = EQ (beq)."""
    off = (to_rva - (from_rva + 8)) // 4
    return (cond << 28) | 0x0A000000 | (off & 0x00FFFFFF)


# ---------------------------------------------------------------------------
# Minimal synthetic PE32 builder
# ---------------------------------------------------------------------------

def build_pe(code: bytes, exports, dll_name="testalpha.dll",
             image_base=0x40000000):
    """Build a minimal PE32.

    code: bytes placed at RVA 0x1000 (the .text section).
    exports: list of (name_or_None, rva_or_None, forwarder_or_None).
      rva None means an EAT hole (RVA 0). forwarder str means the EAT
      slot points at a forwarder string inside the export directory.
    Returns the PE bytes.
    """
    text_rva = 0x1000
    # Layout inside .text: code, then export dir + tables + strings.
    pos = len(code)
    pos = (pos + 3) & ~3
    exp_off = pos                       # offset within section
    exp_rva = text_rva + exp_off
    nfunc = len(exports)
    named = [(i, n) for i, (n, _r, _f) in enumerate(exports) if n]
    nnames = len(named)
    # Export dir (40) + EAT (4*nfunc) + name ptrs (4*nnames) +
    # ordinals (2*nnames) + forwarder strings + name strings + dll name.
    eat_off = exp_off + 40
    enpt_off = eat_off + 4 * nfunc
    eot_off = enpt_off + 4 * nnames
    str_off = (eot_off + 2 * nnames + 3) & ~3
    blobs = []  # (section offset, bytes)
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
    # Export directory.
    struct.pack_into("<IIHHIIIIIII", section, exp_off,
                     0, 0, 0, 0, text_rva + dll_off, 1, nfunc, nnames,
                     text_rva + eat_off, text_rva + enpt_off,
                     text_rva + eot_off)
    for i, (name, rva, fwd) in enumerate(exports):
        if fwd is not None:
            v = fwd_rvas[i]
        elif rva is None:
            v = 0  # HOLE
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
    struct.pack_into("<I", pe, opt + 16, text_rva)      # entry
    struct.pack_into("<I", pe, opt + 28, image_base)
    struct.pack_into("<II", pe, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", pe, opt + 56, 0x2000, hdr_size)
    struct.pack_into("<H", pe, opt + 68, 3)             # subsystem
    struct.pack_into("<I", pe, opt + 92, 16)
    struct.pack_into("<II", pe, opt + 96, exp_rva, exp_size)  # DD0 export
    p += 224
    pe[p:p + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", pe, p + 8, total, text_rva, total, hdr_size)
    struct.pack_into("<I", pe, p + 36, 0x60000020)
    pe[hdr_size:hdr_size + total] = section
    return bytes(pe)


TEXT = 0x1000


class TestHoleExclusion(unittest.TestCase):
    def test_hole_gets_no_export_and_no_inference(self):
        code = w(BX_LR)
        pe_bytes = build_pe(code, [("TestAlphaFunc", TEXT, None),
                                   (None, None, None),          # HOLE
                                   ("TestBetaFunc", TEXT + 4, None)])
        pe = parse_pe(pe_bytes)
        self.assertEqual([e.key if hasattr(e, "key") else
                          (e.name or f"Ordinal_{e.ordinal}")
                          for e in pe.exports],
                         ["TestAlphaFunc", "TestBetaFunc"])
        self.assertEqual(len(pe.exports), 2)
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        results = I.infer_signatures([analysis])
        self.assertEqual(set(results["testalpha.dll"]),
                         {"TestAlphaFunc", "TestBetaFunc"})
        # The hole ordinal (2) must not appear under any key.
        self.assertNotIn("Ordinal_2", results["testalpha.dll"])


class TestOwnCode(unittest.TestCase):
    def test_stack_args_from_prologue(self):
        # push {r4,lr}; sub sp,#0xc; ldr r4,[sp,#0x1c]; pop; bx lr
        # sp_delta at the ldr = 8+12 = 20; incoming = 0x1c-20 = 8
        # -> stack arg index 2 -> 3 stack args -> 7 total.
        code = w(PUSH_R4_LR, SUB_SP_C, 0xE59D401C, 0xE28DD00C, POP_R4_PC)
        pe_bytes = build_pe(code, [("TestStackFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestStackFunc"]
        self.assertEqual(oc["argc"], 7)
        self.assertEqual(oc["argc_stack"], 3)

    def test_thunk_detected(self):
        # str lr,[sp,#-4]!; ldr r3,[pc,#0xc]; mov lr,pc; bx r3; pop; bx lr
        code = w(0xE52DE004, 0xE59F300C, 0xE1A0E00F, 0xE12FFF13,
                 0xE49DE004, BX_LR, 0x40000000, 0x00000000)
        pe_bytes = build_pe(code, [("TestThunkFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestThunkFunc"]
        self.assertTrue(oc["is_thunk"])
        self.assertIsNone(oc["argc"])


class TestCallSites(unittest.TestCase):
    def _caller_callee_pe(self, caller_body):
        # Callee at TEXT (mov r0,#0; bx lr: returns a value in r0),
        # caller at TEXT+0x100.
        code = bytearray(0x200)
        code[0:8] = w(0xE3A00000, BX_LR)  # mov r0, #0; bx lr
        code[0x100:0x100 + len(caller_body)] = caller_body
        return build_pe(bytes(code), [("TestCalleeFunc", TEXT, None),
                                      ("TestCallerFunc", TEXT + 0x100, None)])

    def test_callsite_arg_counting(self):
        # caller: mov r0,#1; mov r1,#2; bl Callee; bx lr
        body = w(MOV_R0_1, MOV_R1_2, bl_to(TEXT + 0x108, TEXT), BX_LR)
        pe_bytes = self._caller_callee_pe(body)
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        sites = [c for c in analysis["callsites"]
                 if c["target_key"] == "TestCalleeFunc"]
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 2)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestCalleeFunc"]
        self.assertEqual(entry["sig_source"], "inferred")
        _ret, _types, argc = I.parse_prototype(entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)

    def test_return_value_checked_null(self):
        # caller: bl Callee; cmp r0,#0; bx lr
        body = w(bl_to(TEXT + 0x100, TEXT), CMP_R0_0, BX_LR)
        pe_bytes = self._caller_callee_pe(body)
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        sites = [c for c in analysis["callsites"]
                 if c["target_key"] == "TestCalleeFunc"]
        self.assertEqual(len(sites), 1)
        self.assertTrue(sites[0]["retval_checked_null"])
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestCalleeFunc"]
        self.assertIn("retval:checked-null", entry["sig_evidence"])

    def test_no_callsite_no_owncode_is_unknown(self):
        code = w(BX_LR)
        pe_bytes = build_pe(code, [("TestLonelyFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestLonelyFunc"]
        self.assertEqual(entry["sig_source"], "unknown")
        self.assertEqual(entry["sig_confidence"], "none")


class TestInferenceOnly(unittest.TestCase):
    """No dictionary: the engine's verdict comes from code evidence
    alone (2026-12-05 redirect)."""

    def _analysis_for_callee(self):
        body = w(MOV_R0_1, MOV_R1_2, bl_to(TEXT + 0x108, TEXT), BX_LR)
        code = bytearray(0x200)
        code[0:8] = w(0xE3A00000, BX_LR)  # mov r0, #0; bx lr
        code[0x100:0x100 + len(body)] = body
        pe_bytes = build_pe(bytes(code),
                            [("TestCalleeFunc", TEXT, None),
                             ("TestCallerFunc", TEXT + 0x100, None)])
        return I.analyze_module("testalpha.dll", pe_bytes)

    def test_code_evidence_is_inferred(self):
        analysis = self._analysis_for_callee()
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestCalleeFunc"]
        self.assertEqual(entry["sig_source"], "inferred")
        self.assertNotIn("dict:match", entry["sig_evidence"])
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)

    def test_no_conflict_tier(self):
        # Two backends disagreeing does not create a conflict tier
        # anymore: there is no dictionary form to conflict with.
        # The inferred 2-arg form stands, with no second form kept.
        analysis = self._analysis_for_callee()
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestCalleeFunc"]
        self.assertEqual(entry["sig_source"], "inferred")
        self.assertNotIn("documented_prototype", entry)
        self.assertNotIn("dict:conflict", entry["sig_evidence"])
        _ret, _types, argc = I.parse_prototype(entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)

    def test_no_code_evidence_is_unknown(self):
        code = w(BX_LR)
        pe_bytes = build_pe(code, [("TestLonelyFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestLonelyFunc"]
        self.assertEqual(entry["sig_source"], "unknown")
        self.assertEqual(entry["sig_confidence"], "none")


class TestForwarder(unittest.TestCase):
    def test_forwarder_unresolved_is_unknown(self):
        code = w(BX_LR)
        pe_bytes = build_pe(code, [("TestFwdFunc", None, "testbeta.dll.TestOtherFunc")])
        pe = parse_pe(pe_bytes)
        self.assertEqual(pe.exports[0].forwarder,
                         "testbeta.dll.TestOtherFunc")
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestFwdFunc"]
        self.assertEqual(entry["sig_source"], "unknown")
        self.assertTrue(any(e.startswith("forwarder:")
                            for e in entry["sig_evidence"]))

    def test_forwarder_copies_target(self):
        code = w(BX_LR)
        target_pe = build_pe(code, [("TestOtherFunc", TEXT, None)],
                             dll_name="testbeta.dll")
        fwd_pe = build_pe(code, [("TestFwdFunc", None,
                                  "testbeta.dll.TestOtherFunc")])
        a_tgt = I.analyze_module("testbeta.dll", target_pe)
        a_fwd = I.analyze_module("testalpha.dll", fwd_pe)
        # The target has no code evidence (bare bx lr), so it is
        # unknown — and the forwarder copies that unknown, honestly.
        results = I.infer_signatures([a_tgt, a_fwd])
        entry = results["testalpha.dll"]["TestFwdFunc"]
        self.assertEqual(entry["sig_source"], "unknown")
        self.assertTrue(any(e.startswith("forwarder:")
                            for e in entry["sig_evidence"]))


class TestPrototypeParsing(unittest.TestCase):
    def test_parse(self):
        ret, types, argc = I.parse_prototype(
            "HANDLE CreateFileW(LPCWSTR lpFileName, DWORD dwAccess)")
        self.assertEqual(ret, "HANDLE")
        self.assertEqual(argc, 2)
        self.assertEqual(types, ["LPCWSTR", "DWORD"])
        ret, types, argc = I.parse_prototype("void Sleep(DWORD dwMs)")
        self.assertEqual((ret, argc), ("void", 1))
        ret, types, argc = I.parse_prototype("DWORD GetTickCount(void)")
        self.assertEqual((ret, argc), ("DWORD", 0))
        # Pointer return with '*' glued to the name.
        ret, types, argc = I.parse_prototype(
            "struct hostent *gethostbyname(const char *name)")
        self.assertEqual(ret, "struct hostent *")
        self.assertEqual(types, ["const char *"])
        self.assertEqual(argc, 1)
        ret, types, argc = I.parse_prototype("void *GetProcessHeap(void)")
        self.assertEqual((ret, argc), ("void *", 0))


class TestOwnCodeV2(unittest.TestCase):
    """Phase-2 own-code fixes (disassembly-grounded, see infer.py)."""

    def test_prologue_spill_push_is_not_arg_use(self):
        # push {r0-r3}; push {r4,lr}; mov r3,r1; mov r0,#1; pop {r4,pc}
        # The push saves r0-r3; only r1 is actually read (mov r3, r1).
        # Old code counted the push as reading all four -> 4 args.
        code = w(0xE92D000F, PUSH_R4_LR, 0xE1A03001, MOV_R0_1, POP_R4_PC)
        pe_bytes = build_pe(code, [("TestSpillFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestSpillFunc"]
        self.assertEqual(oc["argc"], 2)
        self.assertEqual(oc["argc_reg"], 2)

    def test_spill_slot_read_back_counts(self):
        # push {r0-r3}; push {r4,lr}; ldr r4,[sp,#8] (r0's slot);
        # ldr r5,[sp,#12] (r1's slot); mov r0,#0; pop {r4,pc}
        code = w(0xE92D000F, PUSH_R4_LR, 0xE59D4008, 0xE59D500C,
                 0xE3A00000, POP_R4_PC)
        pe_bytes = build_pe(code, [("TestSpillReadFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestSpillReadFunc"]
        self.assertEqual(oc["argc_reg"], 2)

    def test_smull_second_dest_is_not_arg_read(self):
        # mov r3,#1; smull r3,r2,r1,r3; mov r0,r3; bx lr
        # smull writes r3 (RdLo) AND r2 (RdHi); r2 is not an argument.
        # Old code counted r2 as read -> 3 args.
        code = w(0xE3A03001, 0xE0C23391, 0xE1A00003, BX_LR)
        pe_bytes = build_pe(code, [("TestSmullFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestSmullFunc"]
        self.assertEqual(oc["argc"], 2)

    def test_return_kind_is_last_write_before_return(self):
        # add r0,sp,#4 (pointer setup); mov r0,#1; bx lr
        # Old code: ANY r0 write of pointer kind -> returns_ptr.
        code = w(0xE28D0004, MOV_R0_1, BX_LR)
        pe_bytes = build_pe(code, [("TestRetFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestRetFunc"]
        self.assertFalse(oc["returns_ptr"])
        self.assertTrue(oc["returns_boolish"])

    def test_frame_pointer_stack_args(self):
        # mov ip,sp; push {r4,r5,fp,ip,lr}; add fp,sp,#0x14;
        # sub sp,#0x10; ldr r4,[fp,#4]; ldr r5,[fp]; mov r0,#0; bx lr
        # fp == entry sp, so [fp] / [fp,#4] are stack args 5 and 6.
        code = w(0xE1A0C00D, 0xE92D5830, 0xE28DB014, 0xE24DD010,
                 0xE59B4004, 0xE59B5000, 0xE3A00000, BX_LR)
        pe_bytes = build_pe(code, [("TestFpFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestFpFunc"]
        self.assertEqual(oc["argc_stack"], 2)
        self.assertEqual(oc["argc"], 6)

    def test_reg_frame_alloc_does_not_create_phantom_stack_args(self):
        # ldr ip,[pc,#12] (frame size -0x40); add sp,sp,ip;
        # ldr r4,[sp,#0x14] (a local, NOT an incoming stack arg);
        # mov r0,r4; bx lr. Without tracking `add sp,sp,reg` the
        # local read looks like incoming stack arg index 2.
        code = w(0xE59FC00C, 0xE08DD00C, 0xE59D4014, 0xE1A00004, BX_LR,
                 0xFFFFFFC0)
        pe_bytes = build_pe(code, [("TestFrameFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestFrameFunc"]
        self.assertEqual(oc["argc_stack"], 0)


class TestOwnCodeRound4(unittest.TestCase):
    """Round-4 prologue re-derivation (see work/inference/
    round4-prologue-report.md): three general scan fixes, each
    pinned by the shape of a real adjudicated function. All code
    blobs are hand-assembled; all names invented."""

    def test_conditional_epilogue_does_not_corrupt_frame(self):
        # VT_TextToBuffer_JPN shape: push; sub sp,#0x20;
        # cmp r0,#0; addne sp,sp,#0x20; popne {...,pc} (conditional
        # epilogue); ldr r2,[sp,#0x40]; add sp,sp,#0x20; pop {..,pc}.
        # Frame is 20+32 = 52, so [sp,#0x40] is incoming 12 -> stack
        # slot 3 -> 4 stack args; plus r0 -> 5 total. Old code
        # applied the predicated add/pop (sp_delta 52 -> 0) and
        # counted slot 16 -> 17 stack args (18 total).
        code = w(0xE92D40F0, 0xE24DD020, CMP_R0_0, 0x128DD020,
                 0x18BD80F0, 0xE59D2040, 0xE28DD020, 0xE8BD80F0)
        pe_bytes = build_pe(code, [("TestCondEpiFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestCondEpiFunc"]
        self.assertEqual(oc["argc_stack"], 4)
        # Round-6 P3 (APCS stack-arg floor): 4 stack args imply 4
        # register slots, so the total is 4 + 4 = 8, not the old
        # reg-reads + stack (1 + 4 = 5). The F1 point stands: the
        # frame is not corrupted (the old buggy total was 18).
        self.assertEqual(oc["argc"], 8)

    def test_internal_unconditional_branch_does_not_truncate(self):
        # CTEIOControl shape: push; sub sp,#0x10; cmp r0,#1;
        # beq past; b past; mov r1,#2; ldr r2,[sp,#0x18]; add sp;
        # pop {..,pc}. Frame is 8+16 = 24, so [sp,#0x18] is
        # incoming 0 -> stack slot 0 -> 1 stack arg; plus r0 -> 2
        # total. Old code treated capstone's absolute `b` target as
        # a PC-relative offset, computed a nonsense target, and
        # stopped the scan at the `b` (argc 1, stack 0).
        code = w(0xE92D4010, 0xE24DD010, 0xE3500001,
                 b_to(TEXT + 12, TEXT + 24, cond=0x0),
                 b_to(TEXT + 16, TEXT + 24),
                 MOV_R1_2, 0xE59D2018, 0xE28DD010, 0xE8BD8010)
        pe_bytes = build_pe(code, [("TestBranchFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestBranchFunc"]
        self.assertEqual(oc["argc_stack"], 1)
        # Round-6 P3 (APCS stack-arg floor): 1 stack arg implies 4
        # register slots, so the total is 4 + 1 = 5, not the old
        # reg-reads + stack (1 + 1 = 2). The F2 point stands: the
        # scan does not truncate at the internal `b`.
        self.assertEqual(oc["argc"], 5)

    def test_scan_resumes_past_early_return(self):
        # papps_fram_norm_grmmr_scoring shape: push; sub sp,#0x14;
        # cmp r0,#0; beq past-return; mov r0,#1; add sp,sp,#0x14;
        # pop {..,pc} (early return); ldr r2,[sp,#0x28]; add sp;
        # pop {..,pc}. Frame is 12+20 = 32, so [sp,#0x28] is
        # incoming 8 -> stack slot 2 -> 3 stack args; plus r0 -> 4
        # total. Old code stopped at the early return (argc 1).
        code = w(0xE92D4030, 0xE24DD014, CMP_R0_0,
                 b_to(TEXT + 12, TEXT + 28, cond=0x0),
                 MOV_R0_1, 0xE28DD014, 0xE8BD8030, 0xE59D2028,
                 0xE28DD014, 0xE8BD8030)
        pe_bytes = build_pe(code, [("TestResumeFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestResumeFunc"]
        self.assertEqual(oc["argc_stack"], 3)
        # Round-6 P3 (APCS stack-arg floor): 3 stack args imply 4
        # register slots, so the total is 4 + 3 = 7, not the old
        # reg-reads + stack (1 + 3 = 4). The F3 point stands: the
        # scan resumes past the early return (the old total was 1).
        self.assertEqual(oc["argc"], 7)

    def test_no_resume_without_forward_branch_target(self):
        # Same body as the resume test but with an unconditional
        # `b` (not beq) over the return: no conditional branch
        # proves code past the return is reachable, so the scan
        # still stops there (argc 1) instead of attributing the
        # code after the return (a literal pool / next function).
        code = w(0xE92D4030, 0xE24DD014, CMP_R0_0,
                 b_to(TEXT + 12, TEXT + 28),
                 MOV_R0_1, 0xE28DD014, 0xE8BD8030, 0xE59D2028,
                 0xE28DD014, 0xE8BD8030)
        pe_bytes = build_pe(code, [("TestNoResumeFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestNoResumeFunc"]
        self.assertEqual(oc["argc_stack"], 0)
        self.assertEqual(oc["argc"], 1)


class TestCallSitesV2(unittest.TestCase):
    def _caller_callee_pe(self, caller_body):
        code = bytearray(0x200)
        code[0:8] = w(0xE3A00000, BX_LR)  # mov r0, #0; bx lr
        code[0x100:0x100 + len(caller_body)] = caller_body
        return build_pe(bytes(code), [("TestCalleeFunc", TEXT, None),
                                      ("TestCallerFunc", TEXT + 0x100, None)])

    def _sites(self, pe_bytes):
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        return [c for c in analysis["callsites"]
                if c["target_key"] == "TestCalleeFunc"]

    def test_stack_args_without_sub_sp(self):
        # mov r0..r3; str r0,[sp]; str r1,[sp,#4]; bl Callee; bx lr
        # Outgoing stack args live in [sp+0]/[sp+4] with no `sub sp`
        # in the window (frame allocated in the prologue).
        body = w(MOV_R0_1, MOV_R1_2, 0xE3A02003, 0xE3A03004,
                 0xE58D0000, 0xE58D1004, bl_to(TEXT + 0x118, TEXT), BX_LR)
        sites = self._sites(self._caller_callee_pe(body))
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 6)

    def test_stack_arg_run_stops_at_gap(self):
        # str r0,[sp,#0x10] is a LOCAL, not a stack arg: the
        # contiguous run from offset 0 is empty -> no stack args.
        body = w(MOV_R0_1, MOV_R1_2, 0xE58D0010,
                 bl_to(TEXT + 0x10c, TEXT), BX_LR)
        sites = self._sites(self._caller_callee_pe(body))
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 2)

    def test_conditional_branch_is_barrier(self):
        # mov r2,#3; cmp r0,#0; beq +8; mov r0,#1; bl Callee; bx lr
        # The r2 setup sits above the conditional branch and may
        # belong to a different path (stale for this call), so the
        # look-back stops at beq: only r0 counts. Deliberate
        # trade-off (see CALLSITE_BARRIER): stale-reg overcount
        # (free/malloc inferred with 4 args) is the worse failure.
        body = w(0xE3A02003, CMP_R0_0, 0x0A000001, MOV_R0_1,
                 bl_to(TEXT + 0x110, TEXT), BX_LR)
        sites = self._sites(self._caller_callee_pe(body))
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 1)

    def test_parse_imm_negative_hex(self):
        # `#-0x140` is -320, not 0 (the old regex matched "-0").
        # A misparse here turned [fp, #-0x140] locals into phantom
        # stack arguments.
        self.assertEqual(I._parse_imm("[fp, #-0x140]"), -320)
        self.assertEqual(I._parse_imm("[sp, #0x14]"), 20)
        self.assertEqual(I._parse_imm("r0, #1"), 1)


class TestInferOneRules(unittest.TestCase):
    """Direct _infer_one checks (no dictionary, 2026-12-05 redirect)."""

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

    def test_no_evidence_is_unknown(self):
        entry = self._one({}, [])
        self.assertEqual(entry["sig_source"], "unknown")
        self.assertEqual(entry["sig_confidence"], "none")

    def test_own_code_only_is_inferred_low(self):
        # Own code reads only r0 and no site agrees: inferred,
        # but a single uncorroborated source is low confidence.
        entry = self._one({"argc": 1}, [])
        self.assertEqual(entry["sig_source"], "inferred")
        self.assertEqual(self._argc_of(entry), 1)
        self.assertEqual(entry["sig_confidence"], "low")

    def test_sites_agree_with_own_is_high(self):
        # Own code and 5 agreeing sites: high confidence.
        sites = [self._site(1) for _ in range(5)]
        entry = self._one({"argc": 1}, sites)
        self.assertEqual(entry["sig_source"], "inferred")
        self.assertEqual(self._argc_of(entry), 1)
        self.assertEqual(entry["sig_confidence"], "high")

    def test_weak_single_site_is_low(self):
        entry = self._one({}, [self._site(4)])
        self.assertEqual(entry["sig_source"], "inferred")
        self.assertEqual(self._argc_of(entry), 4)
        self.assertEqual(entry["sig_confidence"], "low")

    def test_many_agreeing_sites_is_high(self):
        sites = [self._site(4) for _ in range(10)]
        entry = self._one({}, sites)
        self.assertEqual(entry["sig_source"], "inferred")
        self.assertEqual(self._argc_of(entry), 4)
        self.assertEqual(entry["sig_confidence"], "high")

    def test_split_sites_are_flagged(self):
        sites = [self._site(4), self._site(2)]
        entry = self._one({}, sites)
        self.assertEqual(entry["sig_source"], "inferred")
        self.assertIn("callsites:2-split", entry["sig_evidence"])

    def test_dword_count_eight_byte_params(self):
        # CY / DOUBLE / DATE occupy two argument DWORDs; pointers one.
        self.assertEqual(I._dword_count(["CY", "VARIANT_BOOL *"]), 3)
        self.assertEqual(I._dword_count(["DOUBLE", "LONG *"]), 3)
        self.assertEqual(I._dword_count(["LONG", "BSTR *"]), 2)
        self.assertEqual(I._dword_count(["DATE", "DWORD", "UDATE *"]), 4)
        self.assertEqual(I._dword_count(["LPCWSTR", "..."]), 1)


class TestResolutions(unittest.TestCase):
    """Resolution dicts now honor only "inferred": the retired
    "documented" resolution is ignored (no dictionary)."""

    def test_resolutions_inferred(self):
        code = w(MOV_R0_1, MOV_R1_2, bl_to(TEXT + 0x108, TEXT), BX_LR)
        code2 = bytearray(0x200)
        code2[0:8] = w(0xE3A00000, BX_LR)
        code2[0x100:0x100 + len(code)] = code
        pe_bytes = build_pe(bytes(code2),
                            [("TestCalleeFunc", TEXT, None),
                             ("TestCallerFunc", TEXT + 0x100, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        res = {("testalpha.dll", "TestCalleeFunc"):
               {"resolution": "inferred", "reason": "test"}}
        results = I.infer_signatures([analysis], res)
        entry = results["testalpha.dll"]["TestCalleeFunc"]
        self.assertEqual(entry["sig_source"], "inferred")
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)

    def test_resolutions_documented_is_ignored(self):
        code = w(MOV_R0_1, MOV_R1_2, bl_to(TEXT + 0x108, TEXT), BX_LR)
        code2 = bytearray(0x200)
        code2[0:8] = w(0xE3A00000, BX_LR)
        code2[0x100:0x100 + len(code)] = code
        pe_bytes = build_pe(bytes(code2),
                            [("TestCalleeFunc", TEXT, None),
                             ("TestCallerFunc", TEXT + 0x100, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        res = {("testalpha.dll", "TestCalleeFunc"):
               {"resolution": "documented",
                "reason": "test: retired tier must not be honored"}}
        results = I.infer_signatures([analysis], res)
        entry = results["testalpha.dll"]["TestCalleeFunc"]
        # The retired resolution is ignored: the entry stays the
        # inferred 2-arg form from call-site evidence.
        self.assertEqual(entry["sig_source"], "inferred")
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)


class TestShapeAStubs(unittest.TestCase):
    # Regression (round 24, exe-callers blind-spot audit): import
    # calls in this ROM go almost entirely through 3-instruction
    # stubs `ldr ip,[pc]; ldr ip,[ip]; bx ip` (shape A, 9,312 in
    # 146/151 modules), but _scan_callsites only recognised the
    # 2-instruction form `ldr ip,[pc]; ldr pc,[ip]` (shape B, 278),
    # dropping ~97% of import callers. A BL to either stub form
    # must resolve to the import its literal points at.
    LDR_IP_PC4 = 0xE59FC004    # ldr ip, [pc, #4]
    LDR_IP_IP = 0xE59CC000     # ldr ip, [ip]
    LDR_PC_IP = 0xE59CF000     # ldr pc, [ip]
    BX_IP = 0xE12FFF1C         # bx ip
    NOP = 0xE1A00000           # mov r0, r0

    def _fake_pe(self, data):
        import types
        sec = types.SimpleNamespace(
            characteristics=0x20000000, raw_size=len(data),
            raw_offset=0, virtual_address=0x1000,
            virtual_size=len(data))
        pe = types.SimpleNamespace(
            image_base=0x40000000, sections=[sec])
        pe.rva_to_offset = lambda rva: (
            rva - 0x1000 if 0x1000 <= rva < 0x1000 + len(data)
            else None)
        return pe

    def test_bl_to_shape_a_and_shape_b_stubs_resolve(self):
        # Section layout (offsets are RVA-0x1000):
        # 0x00 shape-A stub -> literal at 0x0c -> IAT slot 0x2000
        # 0x10 caller: mov r0,#1; bl stub-A; bx lr
        # 0x20 shape-B stub -> literal at 0x2c -> IAT slot 0x2000
        # 0x30 caller: mov r0,#1; bl stub-B; bx lr
        code = w(self.LDR_IP_PC4, self.LDR_IP_IP, self.BX_IP,
                 0x40002000,
                 MOV_R0_1, bl_to(0x1014, 0x1000), BX_LR, self.NOP,
                 self.LDR_IP_PC4, self.LDR_PC_IP, self.NOP,
                 0x40002000,
                 MOV_R0_1, bl_to(0x1034, 0x1020), BX_LR)
        data = bytearray(0x2004)
        data[0:len(code)] = code
        pe = self._fake_pe(bytes(data))
        sites = I._scan_callsites(
            pe, bytes(data), "testalpha.dll", {},
            {0x2000: ("testbeta.dll", "TestTarget", 0)},
            {}, set(), {})
        found = sorted((s.target_dll, s.target_key) for s in sites)
        self.assertEqual(
            found,
            [("testbeta.dll", "TestTarget"),
             ("testbeta.dll", "TestTarget")])


class TestDeadAtCallSetup(unittest.TestCase):
    """Round-25 lever 1: DEAD-AT-CALL filtering on raw setup argc.

    The old derivation counted ANY r0-r3 write in the look-back
    window as argument setup for the call. That manufactures the
    phantom 4-arg shape (DWORD, DWORD, DWORD, LPVOID) for 0-arg
    cleanup functions (round-24 §2): callers pre-set r0-r3 for
    other purposes -- a COM vtable dispatch, a null-check, struct
    field stores -- and the old rule counted those writes as this
    call's arguments. Round-10 callsite_setup R1 already classifies
    such writes USED-before-call; the raw derivation must apply
    that classification before a site can vote an argc. The
    windows below are the real phantom shapes (quartz / winsock /
    cplmain / diagapp / soundtempo), reduced to synthetic tuples.
    """

    def _site(self, window):
        # window: [(mnemonic, op_str)] before the call; the call is
        # a `bl` at idx, followed by `bx lr` (retval scan).
        insns = [(4 * i, mn, op, 4)
                 for i, (mn, op) in enumerate(window)]
        idx = len(insns)
        insns.append((4 * idx, "bl", "#0x40001000", 4))
        insns.append((4 * (idx + 1), "bx", "lr", 4))
        return I._callsite_evidence(
            None, b"", insns, idx, ("testbeta.dll", "TestTarget"),
            False, 0x1000)

    def test_vtable_bx_dispatch_setup_is_not_this_calls_setup(self):
        # quartz pattern: the r0/r3 writes feed `mov lr,pc; bx r3`
        # (a COM method call), not the cleanup call after it.
        cs = self._site([("ldr", "r0, [sp, #4]"),
                         ("ldr", "r3, [r0]"),
                         ("ldr", "r3, [r3, #8]"),
                         ("mov", "lr, pc"),
                         ("bx", "r3")])
        self.assertIsNone(cs.argc)

    def test_vtable_ldr_pc_dispatch_setup_is_not_this_calls_setup(self):
        # diagapp / soundtempo pattern: `mov lr,pc; ldr pc,[r3,#8]`
        # is an indirect call; its dispatch setup is not this
        # call's setup (and `ldr pc` ends the window: no
        # fall-through past a control transfer).
        cs = self._site([("ldr", "r0, [fp, #-0xac]"),
                         ("ldr", "r3, [r0]"),
                         ("mov", "lr, pc"),
                         ("ldr", "pc, [r3, #8]")])
        self.assertIsNone(cs.argc)

    def test_mov_pc_reg_dispatch_setup_is_not_this_calls_setup(self):
        # Round-31 (mov-pc barrier): `mov lr, pc; mov pc, r4` is an
        # indirect call through a register, the same idiom as
        # `mov lr, pc; ldr pc, [...]` with a different spelling.
        # The r0-r3 writes above it feed that indirect call (its
        # return value feeds the call after it), not this call:
        # the window must end at the `mov pc, r4`, so the vote is
        # silent. Old rule walked past it and said argc 4.
        cs = self._site([("mov", "r0, r5"),
                         ("mov", "r1, r6"),
                         ("mov", "r2, r0"),
                         ("mov", "r3, r1"),
                         ("mov", "lr, pc"),
                         ("mov", "pc, r4")])
        self.assertIsNone(cs.argc)

    def test_genuine_setup_after_mov_pc_call_still_counts(self):
        # Only the window above the indirect call is cut: genuine
        # setup written after `mov pc, r4` still votes.
        cs = self._site([("mov", "r0, r5"),
                         ("mov", "r1, r6"),
                         ("mov", "lr, pc"),
                         ("mov", "pc, r4"),
                         ("mov", "r0, #1"),
                         ("mov", "r1, #2")])
        self.assertEqual(cs.argc, 2)

    def test_mov_pc_lr_return_ends_window(self):
        # The plain-return spelling is a barrier too: writes above
        # a return belong to dead code, not to this call.
        cs = self._site([("mov", "r0, #1"),
                         ("mov", "r3, #4"),
                         ("mov", "pc, lr")])
        self.assertIsNone(cs.argc)

    def test_null_check_write_is_not_setup(self):
        # winsock / ceshell / cplmain pattern: r3 is loaded only to
        # be null-checked (`cmp r3,#0; beq ...`) before the call.
        cs = self._site([("ldr", "r3, [r4]"),
                         ("cmp", "r3, #0"),
                         ("beq", "#0x40002000")])
        self.assertIsNone(cs.argc)

    def test_struct_field_stores_are_not_setup(self):
        # cplmain pattern: r2/r3 are zeroed into struct fields
        # (`str r3,[r4]`, `str r2,[r4,#0x10]`) before the call.
        cs = self._site([("mov", "r3, #0"),
                         ("str", "r3, [r4, #0xc]"),
                         ("mov", "r3, #0"),
                         ("mov", "r2, #0"),
                         ("str", "r3, [r4]"),
                         ("str", "r2, [r4, #0x10]")])
        self.assertIsNone(cs.argc)

    def test_back_to_back_call_setup_does_not_leak(self):
        # A `bl` immediately before this call ends the window: the
        # setup above it belongs to that preceding call (a call
        # clobbers r0-r3, so it cannot survive into this one).
        cs = self._site([("mov", "r3, #1"),
                         ("bl", "#0x40002000")])
        self.assertIsNone(cs.argc)

    def test_genuine_setup_still_counts(self):
        cs = self._site([("mov", "r0, #1"),
                         ("mov", "r1, #2")])
        self.assertEqual(cs.argc, 2)

    def _bx_site(self, window, reg="r3"):
        # window: [(mnemonic, op_str)] before the call; the call is
        # `mov lr, pc; bx reg` at idx+1/idx+2, followed by `bx lr`.
        insns = [(4 * i, mn, op, 4)
                 for i, (mn, op) in enumerate(window)]
        idx = len(insns)
        insns.append((4 * idx, "mov", "lr, pc", 4))
        insns.append((4 * (idx + 1), "bx", reg, 4))
        insns.append((4 * (idx + 2), "bx", "lr", 4))
        return I._callsite_evidence(
            None, b"", insns, idx + 1, ("testbeta.dll", "TestTarget"),
            False, 0x1000)

    def _blx_site(self, window, reg="r3"):
        # window before a bare `blx reg` call (no `mov lr, pc`).
        insns = [(4 * i, mn, op, 4)
                 for i, (mn, op) in enumerate(window)]
        idx = len(insns)
        insns.append((4 * idx, "blx", reg, 4))
        insns.append((4 * (idx + 1), "bx", "lr", 4))
        return I._callsite_evidence(
            None, b"", insns, idx, ("testbeta.dll", "TestTarget"),
            False, 0x1000)

    def test_chained_bx_target_load_is_not_setup(self):
        # Round-30 lever 2: gwes __stod shape -- the `bx r3` call's
        # own target load (`ldr r3, [pc]` / `ldr r3, [r3]`) writes
        # r3 dead-at-call, but r3 holds the callee address, not
        # the 4th argument. Old rule said argc 4 (dead={3}); the
        # true vote is silent (the float arg rides in r0, passed
        # through from the caller, unwritten in the window).
        cs = self._bx_site([("ldr", "r3, [pc, #0x5a0]"),
                            ("ldr", "r3, [r3]")])
        self.assertIsNone(cs.argc)
        self.assertNotIn(3, cs.arg_types)

    def test_chained_bx_genuine_low_args_still_count(self):
        # Only the dispatch register is excluded: genuine r0/r1
        # setup below the previous chained call still votes.
        cs = self._bx_site([("mov", "r0, #1"),
                            ("mov", "r1, #2"),
                            ("ldr", "r3, [pc, #0x5a0]"),
                            ("ldr", "r3, [r3]")])
        self.assertEqual(cs.argc, 2)

    def test_blx_reg_target_load_is_not_setup(self):
        # Same rule for a bare `blx reg` indirect call.
        cs = self._blx_site([("mov", "r0, #1"),
                             ("ldr", "r3, [pc, #0x5a0]"),
                             ("ldr", "r3, [r3]")])
        self.assertEqual(cs.argc, 1)

    def test_direct_bl_r3_setup_still_counts(self):
        # No dispatch register on a direct `bl`: an r3 write in
        # the window is genuine setup (no regression from the
        # round-30 exclusion, which only fires on bx/blx-reg).
        cs = self._site([("mov", "r0, #1"),
                         ("mov", "r3, #4")])
        self.assertEqual(cs.argc, 4)

    def test_chained_setup_counts_only_the_live_arg(self):
        # coredll LocalFree pattern: r3 is loaded, null-checked and
        # moved into r0 -- r3 served the check/move, r0 is the one
        # real argument (old rule said 4; the true argc is 1).
        cs = self._site([("ldr", "r3, [r4, #4]"),
                         ("cmp", "r3, #0"),
                         ("movne", "r0, r3")])
        self.assertEqual(cs.argc, 1)

    def test_stack_args_survive_used_filter(self):
        # The existing stack-arg shape (TestCallSitesV2): r0/r1 are
        # consumed by their own stack stores, r2/r3 stay dead, and
        # the two stack slots still make argc 6. Register-position
        # hints come only from dead regs; stack-slot hints still
        # use the stored register's setup.
        cs = self._site([("mov", "r0, #1"),
                         ("mov", "r1, #2"),
                         ("mov", "r2, #3"),
                         ("mov", "r3, #4"),
                         ("str", "r0, [sp]"),
                         ("str", "r1, [sp, #4]")])
        self.assertEqual(cs.argc, 6)
        self.assertNotIn(0, cs.arg_types)
        self.assertNotIn(1, cs.arg_types)
        self.assertIn(2, cs.arg_types)
        self.assertIn(4, cs.arg_types)
        self.assertIn(5, cs.arg_types)

    def test_tuple_classifier_matches_round10_classes(self):
        # classify_tuple_window: same R1 classes as
        # callsite_setup.classify_window, for the (mnemonic,
        # op_str) tuples the _scan_callsites sweep yields.
        cls, dead = CS.classify_tuple_window(
            [("mov", "r0, #1"),
             ("ldr", "r3, [r0]"),
             ("mov", "r1, #2")])
        self.assertEqual(cls[0], "USED-before-call")
        self.assertEqual(cls[3], "DEAD-AT-CALL")
        self.assertEqual(cls[1], "DEAD-AT-CALL")
        self.assertEqual(dead, [1, 3])
        # A read in the writing instruction itself does not kill
        # the write (it reads the OLD value).
        cls, dead = CS.classify_tuple_window(
            [("sub", "r3, r3, #1")])
        self.assertEqual(cls[3], "DEAD-AT-CALL")
        self.assertEqual(dead, [3])
        # Two writes, last one dead: overwritten-then-dead.
        cls, dead = CS.classify_tuple_window(
            [("mov", "r0, #1"),
             ("mov", "r0, #2")])
        self.assertEqual(cls[0], "OVERWRITTEN-then-DEAD-AT-CALL")
        self.assertEqual(dead, [0])

    def test_prologue_stop_excludes_inter_function_padding(self):
        # k.coredll WaitForAPIReady shape (round-10 R7 leg): the
        # call sits a few insns past its own `push {r4, r5, lr}`
        # prologue, and above the prologue sits an `andgt r3, ...`
        # padding word from between the previous function's return
        # and this function. The padding write is not setup for
        # this call: argc is 2 (r0, r1), not 4.
        cs = self._site([("and", "r3, sb, r4, lsl #2"),
                         ("push", "{r4, r5, lr}"),
                         ("mov", "r1, #0"),
                         ("mov", "r0, #0x51")])
        self.assertEqual(cs.argc, 2)
        self.assertTrue(CS.is_prologue_tuple("push", "{r4, r5, lr}"))
        self.assertTrue(
            CS.is_prologue_tuple("str", "lr, [sp, #-4]!"))
        self.assertFalse(
            CS.is_prologue_tuple("push", "{r4, r5}"))
        self.assertFalse(
            CS.is_prologue_tuple("push", "{r0, r1, r2, r3}"))


if __name__ == "__main__":
    unittest.main()


class TestPassthroughArgc(unittest.TestCase):
    """Round-28 P8: wrapper pass-through argc.

    A thin wrapper that reads only r1 itself but forwards r0/r2 to
    an inner routine that reads r0/r1/r2 takes 3 arguments, not 2:
    the read-before-write scan alone undercounts it. The P8 pass
    records the callee's consumed set as a candidate; _infer_one
    adopts it only when call-site votes corroborate (mode == k,
    >= 2 sites, share >= 0.80). All fixtures are synthetic.
    """

    LDR_R3_R0 = 0xE5903000    # ldr r3, [r0]
    LDR_R3_R2 = 0xE5923000    # ldr r3, [r2]
    CMP_R1_0 = 0xE3510000      # cmp r1, #0
    MOV_R2_3 = 0xE3A02003      # mov r2, #3

    def _pe(self, inner, wrapper, callers=True):
        # inner at TEXT, wrapper at TEXT+0x100, callers at +0x200/+0x300.
        code = bytearray(0x400)
        code[0:len(inner)] = inner
        code[0x100:0x100 + len(wrapper)] = wrapper
        exports = [("TestInner", TEXT, None),
                   ("TestWrapper", TEXT + 0x100, None)]
        if callers:
            caller = w(MOV_R0_1, MOV_R1_2, self.MOV_R2_3,
                       bl_to(TEXT + 0x20C, TEXT + 0x100), BX_LR)
            code[0x200:0x200 + len(caller)] = caller
            caller2 = w(MOV_R0_1, MOV_R1_2, self.MOV_R2_3,
                        bl_to(TEXT + 0x30C, TEXT + 0x100), BX_LR)
            code[0x300:0x300 + len(caller2)] = caller2
            exports += [("TestCaller1", TEXT + 0x200, None),
                        ("TestCaller2", TEXT + 0x300, None)]
        return build_pe(bytes(code), exports)

    def _inner_reads_r012(self):
        return w(self.LDR_R3_R0, self.CMP_R1_0, self.LDR_R3_R2, BX_LR)

    def _wrapper_reads_r1_only(self):
        return w(self.CMP_R1_0, bl_to(TEXT + 0x104, TEXT), BX_LR)

    def test_wrapper_adopts_inner_argc_with_caller_agreement(self):
        pe_bytes = self._pe(self._inner_reads_r012(),
                            self._wrapper_reads_r1_only())
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestWrapper"]
        self.assertEqual(oc["argc"], 2)
        self.assertEqual(oc["passthrough_argc"], 3)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestWrapper"]
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 3)
        self.assertIn("owncode:passthrough-3args", entry["sig_evidence"])
        self.assertIn("owncode:prologue-2args", entry["sig_evidence"])
        self.assertEqual(entry["sig_confidence"], "medium")

    def test_no_adoption_without_caller_sites(self):
        pe_bytes = self._pe(self._inner_reads_r012(),
                            self._wrapper_reads_r1_only(), callers=False)
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestWrapper"]
        self.assertEqual(oc["passthrough_argc"], 3)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestWrapper"]
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)
        self.assertNotIn("owncode:passthrough-3args",
                         entry["sig_evidence"])

    def test_no_candidate_when_callee_consumes_nothing(self):
        # MapCallerPtr control: inner writes r0 and returns; it
        # reads no incoming register, so the wrapper's live r1-r3
        # are stale, not forwarded arguments.
        inner = w(0xE3A00000, BX_LR)  # mov r0, #0; bx lr
        pe_bytes = self._pe(inner, self._wrapper_reads_r1_only())
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestWrapper"]
        self.assertIsNone(oc["passthrough_argc"])

    def test_no_candidate_when_callee_consumed_set_has_gap(self):
        # Inner reads r0 and r2 only: consumed {0, 2} is not an
        # argument prefix, so no candidate is recorded.
        inner = w(self.LDR_R3_R0, self.LDR_R3_R2, BX_LR)
        pe_bytes = self._pe(inner, self._wrapper_reads_r1_only())
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestWrapper"]
        self.assertIsNone(oc["passthrough_argc"])

    def test_depth_two_passthrough_via_fixpoint(self):
        # Wrapper -> middle -> inner. Middle reads r0/r1 and
        # forwards r2 to inner (reads r0/r1/r2); the fixpoint gives
        # middle a consumed set of {0, 1, 2}, so the wrapper adopts 3.
        inner = self._inner_reads_r012()
        middle = w(self.CMP_R1_0, bl_to(TEXT + 0x104, TEXT), BX_LR)
        code = bytearray(0x500)
        code[0:len(inner)] = inner
        code[0x100:0x100 + len(middle)] = middle
        wrapper = w(self.CMP_R1_0, bl_to(TEXT + 0x204, TEXT + 0x100),
                    BX_LR)
        code[0x200:0x200 + len(wrapper)] = wrapper
        caller = w(MOV_R0_1, MOV_R1_2, self.MOV_R2_3,
                   bl_to(TEXT + 0x30C, TEXT + 0x200), BX_LR)
        code[0x300:0x300 + len(caller)] = caller
        caller2 = w(MOV_R0_1, MOV_R1_2, self.MOV_R2_3,
                    bl_to(TEXT + 0x40C, TEXT + 0x200), BX_LR)
        code[0x400:0x400 + len(caller2)] = caller2
        pe_bytes = build_pe(bytes(code),
                            [("TestInner", TEXT, None),
                             ("TestMiddle", TEXT + 0x100, None),
                             ("TestWrapper", TEXT + 0x200, None),
                             ("TestCaller1", TEXT + 0x300, None),
                             ("TestCaller2", TEXT + 0x400, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestWrapper"]
        self.assertEqual(oc["passthrough_argc"], 3)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestWrapper"]
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 3)


class TestOrdinalResolution(unittest.TestCase):
    """Round-29: ordinal-import callers resolve to the named export.

    A caller that imports by ordinal produces a call site keyed
    "Ordinal_N"; without remapping, that site never reaches the
    named export's population (StringCbCopyW had 0 raw sites vs
    16 filtered ones). infer_signatures remaps through the target
    module's ordinal table. Fixtures are hand-built analysis dicts
    (the port lives in infer_signatures, not in analyze_module).
    """

    def _site(self, dll, key, argc):
        return {"target_dll": dll, "target_key": key, "argc": argc,
                "arg_types": {}, "arg_strong": {}, "arg_consts": {},
                "retval_checked_null": False, "retval_used_ptr": False,
                "retval_stored": False, "retval_returned": False,
                "retval_ignored": False, "strings": 0}

    def _target(self):
        return {"module": "target.dll",
                "exports": [{"key": "TargetFunc", "ordinal": 7,
                             "rva": 0x1000, "name": "TargetFunc",
                             "forwarder": None}],
                "owncode": {"TargetFunc": {}},
                "callsites": [], "thunk_map": {}, "pdb": None,
                "n_funcs": 1}

    def _caller(self, key, argc=2, n=2):
        return {"module": "caller.dll",
                "exports": [{"key": "CallerFunc", "ordinal": 1,
                             "rva": 0x1000, "name": "CallerFunc",
                             "forwarder": None}],
                "owncode": {"CallerFunc": {}},
                "callsites": [self._site("target.dll", key, argc)
                              for _ in range(n)],
                "thunk_map": {}, "pdb": None, "n_funcs": 1}

    def test_ordinal_site_counts_for_named_export(self):
        results = I.infer_signatures(
            [self._target(), self._caller("Ordinal_7")])
        entry = results["target.dll"]["TargetFunc"]
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)
        self.assertEqual(entry["sig_source"], "inferred")
        self.assertIn("callsites:2-agree", entry["sig_evidence"])

    def test_named_site_still_counts(self):
        results = I.infer_signatures(
            [self._target(), self._caller("TargetFunc")])
        entry = results["target.dll"]["TargetFunc"]
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)

    def test_ordinal_only_export_is_identity(self):
        target = {"module": "target.dll",
                  "exports": [{"key": "Ordinal_7", "ordinal": 7,
                               "rva": 0x1000, "name": None,
                               "forwarder": None}],
                  "owncode": {"Ordinal_7": {}},
                  "callsites": [], "thunk_map": {}, "pdb": None,
                  "n_funcs": 1}
        results = I.infer_signatures(
            [target, self._caller("Ordinal_7")])
        entry = results["target.dll"]["Ordinal_7"]
        _ret, _types, argc = I.parse_prototype(
            entry["prototype"].rstrip(";"))
        self.assertEqual(argc, 2)

    def test_unknown_ordinal_stays_unmatched(self):
        results = I.infer_signatures(
            [self._target(), self._caller("Ordinal_99")])
        entry = results["target.dll"]["TargetFunc"]
        self.assertEqual(entry["sig_source"], "unknown")
        self.assertEqual(entry["sig_confidence"], "none")

    def test_resolve_helper(self):
        by_ord = {("target.dll", 7): {"key": "TargetFunc"},
                  ("target.dll", 8): {"key": "Ordinal_8"}}
        self.assertEqual(
            I._resolve_ordinal_key("target.dll", "Ordinal_7", by_ord),
            "TargetFunc")
        self.assertEqual(
            I._resolve_ordinal_key("target.dll", "Ordinal_8", by_ord),
            "Ordinal_8")
        self.assertEqual(
            I._resolve_ordinal_key("target.dll", "Ordinal_99", by_ord),
            "Ordinal_99")
        self.assertEqual(
            I._resolve_ordinal_key("target.dll", "TargetFunc", by_ord),
            "TargetFunc")
