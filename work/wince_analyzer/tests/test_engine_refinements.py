"""Tests for the v5 engine refinements (general rules, synthetic
fixtures only).

Each rule is stated generally, justified by its mechanism (ARM APCS
calling convention / instruction semantics), and encoded here with
synthetic fixtures -- nothing comes from any device image. The rules
are complete as shipped: the tool does not learn after delivery; the
learning from development is baked into these rules and this suite.

R1 REGISTER-PART AGREEMENT. A call-site argument count mixes up to 4
   register arguments (r0-r3) with stack arguments. A site showing
   only the 4 registers for an 8-argument function has not
   disagreed: its stack arguments are unobserved (forwarded from
   the caller's own stack, or stored outside the look-back window).
   Split detection compares REGISTER parts only.
R2 STACK ARGUMENTS CARRY TYPES. (R2a) A stack slot in the contiguous
   outgoing-args prefix is typed by the stored register's setup
   hint. (R2b) In the callee, a stack argument whose loaded value is
   used as a load/store BASE holds an address by construction, as
   does a register argument used as a base (never an index register:
   an index can be a plain integer).
R3 STRONG LITERALS AND THE CONST:1 REFUTATION. (R3a) A string
   literal, an image-address literal, a frame address (`add reg,
   sp, ...`) or a label address (`adr`) is an address by
   construction, so one agreeing site adopts it. (R3b) A position
   typed as a pointer from body dereference alone is refuted when
   every agreeing caller passes the nonzero small constant 1 (a
   valid pointer is never the literal 1); const:0 neither adopts
   nor refutes (NULL vs integer 0 are indistinguishable).

All DLL/export names here are invented (TestAlpha...); all code
blobs are hand-assembled tiny ARM sequences; PEs are built by the
helper in test_infer.
"""

import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.dirname(__file__))  # sibling test_infer

from test_infer import (  # noqa: E402
    BX_LR, MOV_R0_1, MOV_R1_2, POP_R4_PC, PUSH_R4_LR, SUB_SP_C, TEXT,
    bl_to, build_pe, w,
)
from wince_analyzer.extract import infer as I  # noqa: E402


def _site(argc, arg_types=None, arg_strong=None, arg_consts=None):
    return {"target_dll": "testalpha.dll", "target_key": "TestFunc",
            "argc": argc, "arg_types": arg_types or {},
            "arg_strong": arg_strong or {},
            "arg_consts": arg_consts or {},
            "retval_checked_null": False, "retval_used_ptr": False,
            "retval_stored": False, "retval_returned": False,
            "retval_ignored": False, "strings": 0}


def _one(own, sites):
    exp = {"key": "TestFunc", "ordinal": 1, "rva": TEXT,
           "name": "TestFunc", "forwarder": None}
    return I._infer_one("testalpha.dll", "TestFunc", exp, own, sites, None)


def _types(entry):
    _ret, types, _argc = I.parse_prototype(entry["prototype"].rstrip(";"))
    return types


class TestRegisterPartAgreement(unittest.TestCase):
    """R1: split detection compares register parts, not totals."""

    def test_stack_args_unobserved_is_not_a_split(self):
        # Own code says 8 args; five sites show only the 4 registers
        # (their stack arguments were forwarded, not observed).
        argc, _n, n_agree, split = I._choose_argc(8, [4, 4, 4, 4, 4])
        self.assertEqual(argc, 8)
        self.assertFalse(split)
        self.assertEqual(n_agree, 5)

    def test_mixed_reg_and_full_votes_agree_in_registers(self):
        # Votes 4, 4, 8 for a 5-argument function: register parts
        # 4, 4, 4 all match min(5, 4) == 4 -- no split.
        _argc, _n, n_agree, split = I._choose_argc(5, [4, 4, 8])
        self.assertFalse(split)
        self.assertEqual(n_agree, 3)

    def test_four_regs_for_one_arg_is_a_split(self):
        # The classic stale-r3 overcount: mode 4 vs true 1 disagrees
        # in registers, with >= 2 votes -- a genuine split.
        _argc, _n, _a, split = I._choose_argc(1, [4, 4])
        self.assertTrue(split)

    def test_four_regs_for_zero_args_is_a_split(self):
        # Callers of a 0-arg function leave r0-r3 set from their own
        # code (the rand / ReleaseCapture guard): mode 4 vs own 0.
        _argc, _n, _a, split = I._choose_argc(0, [4, 4])
        self.assertTrue(split)

    def test_genuine_register_disagreement_is_a_split(self):
        # Votes 4, 4, 3, 3 for a 3-argument function: the register
        # mode is 4 != 3 with >= 2 votes -- a real split.
        _argc, _n, _a, split = I._choose_argc(3, [4, 4, 3, 3])
        self.assertTrue(split)

    def test_register_agreement_predicate_grid(self):
        # Complete grid over the small cases: agreement holds exactly
        # when the register parts (min(count, 4)) are equal. This is
        # the ARM APCS bound, not a threshold fitted to any image:
        # at most 4 arguments arrive in registers, the rest on the
        # stack, so a count above 4 can only differ in its stack
        # part -- which a call site may not observe.
        for kept in range(0, 13):
            for site in range(0, 13):
                self.assertEqual(
                    I.callsite_register_agrees(site, kept),
                    min(site, 4) == min(kept, 4),
                    f"site={site} kept={kept}")
        self.assertFalse(I.callsite_register_agrees(None, 4))
        self.assertFalse(I.callsite_register_agrees(4, None))

    def test_stack_arg_function_reaches_high(self):
        # Own code 8 args + 5 sites showing 4 registers: under the
        # old total-count rule this was "split" and capped at medium;
        # under R1 it is high (many agreeing sites + own code).
        sites = [_site(4) for _ in range(5)]
        entry = _one({"argc": 8, "argc_stack": 4}, sites)
        self.assertEqual(entry["sig_confidence"], "high")
        self.assertNotIn("callsites:5-split", entry["sig_evidence"])

    def test_one_arg_function_stays_split(self):
        sites = [_site(4), _site(4)]
        entry = _one({"argc": 1}, sites)
        self.assertIn("callsites:2-split", entry["sig_evidence"])
        self.assertNotEqual(entry["sig_confidence"], "high")


class TestStackArgTypes(unittest.TestCase):
    """R2a: a stack slot is typed by its stored register's setup."""

    def _caller_callee_pe(self, caller_body):
        # The gap is filled with `bx lr` words, as a real function
        # boundary would be: zero padding decodes as `andeq r0, r0,
        # r0`, a phantom r0 write that would contaminate the
        # caller's look-back window.
        code = bytearray(w(BX_LR) * (0x200 // 4))
        code[0:8] = w(0xE3A00000, BX_LR)  # callee: mov r0, #0; bx lr
        code[0x100:0x100 + len(caller_body)] = caller_body
        return build_pe(bytes(code), [("TestCalleeFunc", TEXT, None),
                                      ("TestCallerFunc", TEXT + 0x100, None)])

    def test_stack_slot_typed_by_stored_register(self):
        # caller: add r0, sp, #0 (frame address -> LPVOID);
        # str r0, [sp, #0] (stack arg 4); mov r1/r2/r3, #imm;
        # bl Callee. The stack slot must be typed LPVOID, not DWORD.
        body = w(0xE28D0000, 0xE58D0000, 0xE3A01001, 0xE3A02002,
                 0xE3A03003, bl_to(TEXT + 0x114, TEXT), BX_LR)
        pe_bytes = self._caller_callee_pe(body)
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        sites = [c for c in analysis["callsites"]
                 if c["target_key"] == "TestCalleeFunc"]
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 5)
        self.assertEqual(sites[0]["arg_types"].get("4"), {"LPVOID": 1})
        results = I.infer_signatures([analysis])
        self.assertEqual(
            _types(results["testalpha.dll"]["TestCalleeFunc"])[4], "LPVOID")

    def test_stack_slot_outside_prefix_is_not_an_arg(self):
        # Only `str r0, [sp, #0x10]` (no [sp, #0]): a lone deep slot
        # is a local spill, not an outgoing argument -- no stack
        # argument is recorded at all.
        body = w(0xE28D0000, 0xE58D0010, 0xE3A01001, 0xE3A02002,
                 0xE3A03003, bl_to(TEXT + 0x114, TEXT), BX_LR)
        pe_bytes = self._caller_callee_pe(body)
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        sites = [c for c in analysis["callsites"]
                 if c["target_key"] == "TestCalleeFunc"]
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 4)
        self.assertNotIn("4", sites[0]["arg_types"])

    def test_forwarded_stack_value_carries_no_type(self):
        # `str r0, [sp, #0]` with r0 never written in the window:
        # the value is forwarded from the caller's own argument, so
        # the slot is a stack argument but has no type evidence.
        body = w(0xE58D0000, 0xE3A01001, 0xE3A02002, 0xE3A03003,
                 bl_to(TEXT + 0x110, TEXT), BX_LR)
        pe_bytes = self._caller_callee_pe(body)
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        sites = [c for c in analysis["callsites"]
                 if c["target_key"] == "TestCalleeFunc"]
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 5)
        self.assertNotIn("4", sites[0]["arg_types"])


class TestOwnCodeDeref(unittest.TestCase):
    """R2b: an argument used as a load/store base is a pointer."""

    def test_stack_arg_dereferenced_is_a_pointer(self):
        # push {r4,lr}; sub sp,#0xc; ldr r4,[sp,#0x14] (stack arg 0,
        # i.e. argument 4); ldr r0,[r4] (deref); pop {r4,pc}.
        code = w(PUSH_R4_LR, SUB_SP_C, 0xE59D4014, 0xE5940000, POP_R4_PC)
        pe_bytes = build_pe(code, [("TestStackPtrFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestStackPtrFunc"]
        self.assertEqual(oc["argc"], 5)
        self.assertEqual(oc["stack_ptr"], [0])
        results = I.infer_signatures([analysis])
        self.assertEqual(
            _types(results["testalpha.dll"]["TestStackPtrFunc"])[4], "LPVOID")

    def test_register_arg_dereferenced_is_a_pointer(self):
        # ldr r0, [r1]; bx lr -- r1 is read before any write and
        # used as a load base, so it is a pointer argument.
        code = w(0xE5910000, BX_LR)
        pe_bytes = build_pe(code, [("TestDerefFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestDerefFunc"]
        self.assertEqual(oc["arg_deref"], [1])
        results = I.infer_signatures([analysis])
        self.assertEqual(
            _types(results["testalpha.dll"]["TestDerefFunc"])[1], "LPVOID")

    def test_index_register_is_not_a_pointer(self):
        # ldr r0, [r2, r1, lsl #1]: r2 is the base (a pointer), r1
        # is only the scaled index (a plain integer). The engine
        # must not type the index as a pointer.
        code = w(0xE7920101, BX_LR)
        pe_bytes = build_pe(code, [("TestIndexFunc", TEXT, None)])
        analysis = I.analyze_module("testalpha.dll", pe_bytes)
        oc = analysis["owncode"]["TestIndexFunc"]
        self.assertEqual(oc["arg_deref"], [2])
        results = I.infer_signatures([analysis])
        types = _types(results["testalpha.dll"]["TestIndexFunc"])
        self.assertEqual(types[1], "DWORD")
        self.assertEqual(types[2], "LPVOID")


class TestStrongLiteralAndConst1(unittest.TestCase):
    """R3a/R3b: address literals adopt; const:1 refutes a deref."""

    def test_single_agreeing_string_literal_adopts(self):
        sites = [_site(1, arg_types={"0": {"LPWSTR": 1}},
                       arg_strong={"0": ["LPWSTR"]})]
        entry = _one({"argc": 1}, sites)
        self.assertEqual(_types(entry)[0], "LPWSTR")
        self.assertIn("callsites:addr-literal", entry["sig_evidence"])

    def test_string_literal_from_disagreeing_site_refused(self):
        # The site shows 2 registers for a 1-argument function: the
        # setup may be hoisted / conditional-path noise, so a single
        # disagreeing site does not adopt the literal.
        sites = [_site(2, arg_types={"0": {"LPWSTR": 1}},
                       arg_strong={"0": ["LPWSTR"]})]
        entry = _one({"argc": 1}, sites)
        self.assertEqual(_types(entry)[0], "DWORD")
        self.assertNotIn("callsites:addr-literal", entry["sig_evidence"])

    def test_agreeing_site_among_disagreeing_ones_adopts(self):
        # One agreeing site is enough even when another site
        # disagrees: the agreeing site's setup size matches the call.
        # (The disagreeing site votes DWORD, so the ordinary vote
        # threshold would refuse -- only the strong rule adopts.)
        sites = [_site(2, arg_types={"0": {"DWORD": 1}},
                       arg_strong={"0": ["LPWSTR"]}),
                 _site(1, arg_types={"0": {"LPWSTR": 1}},
                       arg_strong={"0": ["LPWSTR"]})]
        entry = _one({"argc": 1}, sites)
        self.assertEqual(_types(entry)[0], "LPWSTR")

    def test_const1_refutes_body_deref_pointer(self):
        # Body dereferences r1, but the only agreeing caller passes
        # the literal 1: r1 is an index, not a pointer (the
        # SafeArrayGetUBound pattern: the body computes
        # base + (index-1)*scale, and the lifter's any-operand deref
        # mistook the index for a pointer; the engine's base-only
        # rule would not even record it, but the refutation is the
        # second line of defence).
        sites = [_site(2, arg_consts={"1": {"const:1": 1}})]
        entry = _one({"argc": 2, "arg_deref": [1]}, sites)
        self.assertEqual(_types(entry)[1], "DWORD")
        self.assertIn("callsites:const1-refutes-ptr",
                      entry["sig_evidence"])

    def test_const0_does_not_refute_body_deref_pointer(self):
        # Passing 0 is consistent with a NULL pointer, so const:0
        # neither adopts nor refutes: the body deref stands.
        sites = [_site(2, arg_consts={"1": {"const:0": 1}})]
        entry = _one({"argc": 2, "arg_deref": [1]}, sites)
        self.assertEqual(_types(entry)[1], "LPVOID")
        self.assertIn("owncode:deref-ptr", entry["sig_evidence"])

    def test_caller_pointer_vote_beats_const1(self):
        # Agreeing callers that pass a real pointer for the position
        # outweigh a const:1 site: the pointer evidence is direct.
        sites = [_site(2, arg_types={"1": {"LPVOID": 2}},
                       arg_consts={"1": {"const:1": 1}})]
        entry = _one({"argc": 2, "arg_deref": [1]}, sites)
        self.assertEqual(_types(entry)[1], "LPVOID")
        self.assertNotIn("callsites:const1-refutes-ptr",
                         entry["sig_evidence"])

    def test_const_only_never_adopts_a_pointer(self):
        # const:0-only and const:1-only setups carry no pointer
        # evidence on their own: NULL and integer 0 are
        # indistinguishable, and 1 is never a valid pointer.
        for consts in ({"0": {"const:0": 3}}, {"0": {"const:1": 2}}):
            sites = [_site(1, arg_consts=consts)]
            entry = _one({"argc": 1}, sites)
            self.assertEqual(_types(entry)[0], "DWORD")


class TestEndToEndLiteral(unittest.TestCase):
    """R3a end to end: a real string literal at a call site."""

    def _pe_with_literal_caller(self, extra_mov):
        # Callee at TEXT: mov r1, r0; bx lr (reads only r0 -> 1 arg).
        # Caller at TEXT+0x100: ldr r0, [pc, #imm] (literal pool
        # holds the address of a UTF-16 "Test" string); optionally
        # mov r1, #5 (a hoisted setup for a later call); bl Callee.
        code = bytearray(0x200)
        code[0:8] = w(0xE1A01000, BX_LR)
        if extra_mov:
            # ldr r0,[pc,#0xc]; mov r1,#5; bl; bx lr; pad; literal; str
            body = w(0xE59F000C, 0xE3A01005, bl_to(TEXT + 0x108, TEXT),
                     BX_LR, 0x00000000)
            code[0x100:0x100 + len(body)] = body
            struct.pack_into("<I", code, 0x114, 0x40000000 + TEXT + 0x118)
            code[0x118:0x118 + 10] = "Test".encode("utf-16-le") + b"\x00\x00"
        else:
            # ldr r0,[pc,#8]; bl; bx lr; pad; literal; string
            body = w(0xE59F0008, bl_to(TEXT + 0x104, TEXT), BX_LR,
                     0x00000000)
            code[0x100:0x100 + len(body)] = body
            struct.pack_into("<I", code, 0x110, 0x40000000 + TEXT + 0x114)
            code[0x114:0x114 + 10] = "Test".encode("utf-16-le") + b"\x00\x00"
        return build_pe(bytes(code), [("TestCalleeFunc", TEXT, None),
                                      ("TestCallerFunc", TEXT + 0x100, None)])

    def test_agreeing_site_string_literal_adopts(self):
        analysis = I.analyze_module(
            "testalpha.dll", self._pe_with_literal_caller(False))
        sites = [c for c in analysis["callsites"]
                 if c["target_key"] == "TestCalleeFunc"]
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 1)
        self.assertEqual(sites[0]["arg_types"].get("0"), {"LPWSTR": 1})
        self.assertEqual(sites[0]["arg_strong"].get("0"), ["LPWSTR"])
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestCalleeFunc"]
        self.assertEqual(_types(entry)[0], "LPWSTR")

    def test_hoisted_setup_string_literal_refused(self):
        # The extra `mov r1, #5` makes the site show 2 registers for
        # a 1-argument callee: the string may belong to the later
        # call the setup was hoisted for, so it is not adopted.
        analysis = I.analyze_module(
            "testalpha.dll", self._pe_with_literal_caller(True))
        sites = [c for c in analysis["callsites"]
                 if c["target_key"] == "TestCalleeFunc"]
        self.assertEqual(len(sites), 1)
        self.assertEqual(sites[0]["argc"], 2)
        results = I.infer_signatures([analysis])
        entry = results["testalpha.dll"]["TestCalleeFunc"]
        self.assertEqual(_types(entry)[0], "DWORD")


class TestRuleVariantGrid(unittest.TestCase):
    """Synthetic-variant validation: the rules are checked over a
    grid of perturbed inputs, not just the cases that motivated
    them, so a rule that only fits one image's data cannot pass.

    Variants: kept argc 0..12 x site argc 0..12 (R1); strong-kind
    adoption with 0/1/2 agreeing vs disagreeing sites (R3a);
    const kinds const:0 / const:1 / const:2 / none against body
    deref (R3b); stack slots in/out of the contiguous prefix (R2a).
    """

    def test_r1_grid_split_matches_register_parts(self):
        # For every (own, votes) pair in the grid, split must be
        # exactly "register mode != own register part, with >= 2
        # votes for that mode" -- no total-count comparison anywhere.
        from collections import Counter
        for own in range(0, 13):
            for v1 in range(0, 13):
                for v2 in range(0, 13):
                    votes = [v1, v2]
                    _a, _n, _g, split = I._choose_argc(own, votes)
                    reg = Counter(min(v, 4) for v in votes)
                    mode, mode_n = reg.most_common(1)[0]
                    expect = mode != min(own, 4) and mode_n >= 2
                    self.assertEqual(split, expect,
                                     f"own={own} votes={votes}")

    def test_r3b_const_grid(self):
        # Body-deref pointer survives every const kind except an
        # all-const:1 agreeing setup.
        cases = [
            ({"const:0": 1}, "LPVOID"),
            ({"const:0": 2, "const:1": 1}, "LPVOID"),  # mixed: not all-1
            ({"const:1": 1}, "DWORD"),                  # all-1: refuted
            ({"const:1": 3}, "DWORD"),
            ({"const": 1}, "LPVOID"),                   # other const: no call
            ({}, "LPVOID"),                             # no callers: stands
        ]
        for consts, want in cases:
            sites = ([_site(2, arg_consts={"1": consts})] if consts
                     else [])
            entry = _one({"argc": 2, "arg_deref": [1]}, sites)
            self.assertEqual(_types(entry)[1], want, f"consts={consts}")

    def test_r3a_strong_grid(self):
        # Strong adoption depends only on whether >= 1 AGREEING
        # site carries the literal, for every kept argc 1..6. The
        # disagreeing site is chosen so its REGISTER part differs
        # (for kept >= 4 a site of kept-1 would still agree in
        # registers, so a 1-register site is used instead).
        for kept in range(1, 7):
            agree = _site(kept, arg_types={"0": {"LPWSTR": 1}},
                          arg_strong={"0": ["LPWSTR"]})
            dis_argc = kept + 1 if min(kept + 1, 4) != min(kept, 4) else 1
            disagree = _site(dis_argc, arg_types={"0": {"LPWSTR": 1}},
                             arg_strong={"0": ["LPWSTR"]})
            self.assertEqual(_types(_one({"argc": kept}, [agree]))[0],
                             "LPWSTR", f"kept={kept}")
            self.assertEqual(_types(_one({"argc": kept}, [disagree]))[0],
                             "DWORD", f"kept={kept}")
            self.assertEqual(
                _types(_one({"argc": kept}, [disagree, agree]))[0],
                "LPWSTR", f"kept={kept}")


if __name__ == "__main__":
    unittest.main()
