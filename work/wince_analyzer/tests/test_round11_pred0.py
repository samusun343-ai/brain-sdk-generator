"""Tests for the round-11 pred-0 rules (Worker A).

All fixtures are synthetic: hand-assembled tiny ARM sequences (each
encoding is verified by asserting the disassembled mnemonic/op_str
first, so a wrong encoding fails loudly rather than silently testing
the wrong instruction). No device image, no dictionary, no signature
database.

Rules pinned here:

- input_use F4 (round 11, added by a sibling worker; pinned here
  because the pred-0 body verdicts rest on it): a call clobbers
  r0-r3 (APCS caller-saved), so a read of r0 after a ``bl`` is the
  callee's return value, not an entry-arg read. The GWES 0-arg impl
  pattern is ``push; sub sp,#4; mov r3,#0; str r3,[sp]; bl <gate>;
  mov r3, r0`` -- the pre-fix scan reported that as an entry read
  of r0.
- callsite_setup R6 (round 11, this worker): the look-back window
  stops at EVERY control-flow barrier, not just at calls -- any call
  (incl. conditional ``blne``), any return (``pop {..., pc}``,
  ``bx lr``), any unconditional branch (``b #target``), and any
  skipdata gap. Walking back past one crosses into the previous
  function and its writes are not setup for this call. Conditional
  branches do NOT stop the window (fall-through is still a live
  path).
"""

import struct
import sys
import unittest
from types import SimpleNamespace

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

sys.path.insert(0, "work")

from wince_analyzer.extract import callsite_setup as cs
from wince_analyzer.extract import input_use as iu

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
MD.detail = True


def disasm(words, base=0x1000):
    code = b"".join(struct.pack("<I", w) for w in words)
    return list(MD.disasm(code, base))


def check_text(insns, expected):
    got = [f"{i.mnemonic} {i.op_str}" for i in insns]
    assert got == expected, f"fixture encoding wrong: {got} != {expected}"


# Encodings (ARM, little-endian words). Branch words are computed
# per fixture from the instruction address (PC reads addr + 8).
MOV_R0_0 = 0xE3A00000
MOV_R1_1 = 0xE3A01001
MOV_R2_2 = 0xE3A02002
MOV_R3_3 = 0xE3A03003
BX_LR = 0xE12FFF1E
BX_R3 = 0xE12FFF13
POP_R4_PC = 0xE8BD8010
STR_R3_SP = 0xE58D3000  # str r3, [sp]
SUB_SP_4 = 0xE24DD004   # sub sp, sp, #4
PUSH_R4_LR = 0xE92D4010  # push {r4, lr}
MOV_R3_R0 = 0xE1A03000  # mov r3, r0


def _br(cond, addr, tgt):
    return cond | (((tgt - (addr + 8)) // 4) & 0xFFFFFF)


def BL(addr, tgt=0x1030):
    return _br(0xEB000000, addr, tgt)


def BLNE(addr, tgt=0x1030):
    return _br(0x1B000000, addr, tgt)


def B(addr, tgt=0x1020):
    return _br(0xEA000000, addr, tgt)


def BEQ(addr, tgt=0x1020):
    return _br(0x0A000000, addr, tgt)


class TestInputUseCallClobber(unittest.TestCase):
    def test_post_call_r0_read_is_not_entry_read(self):
        # F4: the GWES 0-arg impl pattern. Entry r0 is never read
        # before the gate call; `mov r3, r0` after it reads the
        # gate's return value.
        insns = disasm([PUSH_R4_LR, SUB_SP_4, 0xE3A03000, STR_R3_SP,
                        BL(0x1010), MOV_R3_R0, BX_LR])
        check_text(insns, ["push {r4, lr}", "sub sp, sp, #4",
                           "mov r3, #0", "str r3, [sp]",
                           "bl #0x1030", "mov r3, r0", "bx lr"])
        self.assertEqual(iu.input_reads(insns), {})
        kind, reads, _stack, calls = iu.classify_body(insns)
        self.assertEqual(kind, "CALLS")
        self.assertEqual(reads, {})
        self.assertEqual(len(calls), 1)

    def test_pre_call_read_still_counts(self):
        # F4 does not erase genuine entry reads: `mov r3, r0`
        # BEFORE the call is an entry read of r0.
        insns = disasm([MOV_R3_R0, BL(0x1004)])
        check_text(insns, ["mov r3, r0", "bl #0x1030"])
        self.assertIn("r0", iu.input_reads(insns))

    def test_conditional_call_clobbers_too(self):
        # F4: a conditional call clobbers r0-r3 just like `bl`.
        insns = disasm([BLNE(0x1000), MOV_R3_R0])
        check_text(insns, ["blne #0x1030", "mov r3, r0"])
        self.assertEqual(iu.input_reads(insns), {})

    def test_tail_call_ends_scan(self):
        # F4: `bx r3` is a tail call; bytes after it belong to
        # another function and must not be read as this body.
        insns = disasm([MOV_R3_R0, BX_R3, MOV_R3_R0])
        check_text(insns, ["mov r3, r0", "bx r3", "mov r3, r0"])
        kind, reads, _s, calls = iu.classify_body(insns)
        self.assertEqual(reads, {"r0": ["0x1000: mov r3, r0"]})
        self.assertEqual(len(calls), 1)


class TestBuildWindow(unittest.TestCase):
    def test_stops_at_conditional_call(self):
        # R6: `blne` is a call barrier like `bl` (round-10 D's
        # look-back swept past indirect/conditional calls).
        insns = disasm([MOV_R0_0, MOV_R1_1, BLNE(0x1008),
                        MOV_R2_2, BL(0x1010)])
        check_text(insns, ["mov r0, #0", "mov r1, #1",
                           "blne #0x1030", "mov r2, #2", "bl #0x1030"])
        win = cs.build_window(insns, 4)
        self.assertEqual([f"{i.mnemonic} {i.op_str}" for i in win],
                         ["mov r2, #2"])

    def test_stops_at_return_pop_pc(self):
        # R6: the mov before a `pop {r4, pc}` return belongs to the
        # previous function (NAND GetDesktopWindow / eNote
        # ReleaseCapture pattern).
        insns = disasm([MOV_R0_0, POP_R4_PC, MOV_R1_1, BL(0x100C)])
        check_text(insns, ["mov r0, #0", "pop {r4, pc}",
                           "mov r1, #1", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual([f"{i.mnemonic} {i.op_str}" for i in win],
                         ["mov r1, #1"])

    def test_stops_at_bx_lr(self):
        insns = disasm([MOV_R0_0, BX_LR, MOV_R1_1, BL(0x100C)])
        check_text(insns, ["mov r0, #0", "bx lr",
                           "mov r1, #1", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual([f"{i.mnemonic} {i.op_str}" for i in win],
                         ["mov r1, #1"])

    def test_stops_at_unconditional_branch(self):
        # R6: fall-through across an unconditional `b` is
        # impossible, so the mov before it is not on this path
        # (NAND eMemo ReleaseCapture pattern).
        insns = disasm([MOV_R0_0, B(0x1004), MOV_R1_1, BL(0x100C)])
        check_text(insns, ["mov r0, #0", "b #0x1020",
                           "mov r1, #1", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual([f"{i.mnemonic} {i.op_str}" for i in win],
                         ["mov r1, #1"])

    def test_conditional_branch_does_not_stop(self):
        # R6: fall-through past a conditional branch IS a live path.
        insns = disasm([MOV_R0_0, BEQ(0x1004), MOV_R1_1, BL(0x100C)])
        check_text(insns, ["mov r0, #0", "beq #0x1020",
                           "mov r1, #1", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual([f"{i.mnemonic} {i.op_str}" for i in win],
                         ["mov r0, #0", "beq #0x1020", "mov r1, #1"])

    def test_max_18_insns(self):
        insns = disasm([MOV_R0_0] * 20 + [BL(0x1050)])
        self.assertEqual(len(cs.build_window(insns, 20)), 18)

    def test_empty_at_function_start(self):
        insns = disasm([BL(0x1000)])
        self.assertEqual(cs.build_window(insns, 0), [])

    def test_stops_at_skipdata_gap(self):
        # R6: a skipdata gap (literal-pool bytes decoded as code)
        # breaks linearity. build_window only reads .mnemonic /
        # .op_str, so a stand-in object is enough for this leg.
        fake = [SimpleNamespace(mnemonic="mov", op_str="r0, #0"),
                SimpleNamespace(mnemonic="data", op_str="0x00000000"),
                SimpleNamespace(mnemonic="mov", op_str="r1, #1"),
                SimpleNamespace(mnemonic="bl", op_str="#0x1030")]
        win = cs.build_window(fake, 3)
        self.assertEqual([i.op_str for i in win], ["r1, #1"])

    def test_dead_write_before_return_is_not_setup(self):
        # R6 end-to-end: the previous function's `mov r0, #0`
        # must not count as setup for the call after the return.
        insns = disasm([MOV_R0_0, POP_R4_PC, MOV_R1_1, BL(0x100C)])
        win = cs.build_window(insns, 3)
        cls, _stores = cs.classify_window(win)
        self.assertNotIn("r0", cs.dead_regs(cls))
        self.assertEqual(cs.dead_regs(cls), ["r1"])


if __name__ == "__main__":
    unittest.main()
