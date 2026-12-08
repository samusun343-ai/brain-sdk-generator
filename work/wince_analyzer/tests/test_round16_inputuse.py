"""Tests for the round-16 input_use rule (Worker D).

The round-14 IR audit documented two shipped caller-audit gaps; round
15 fixed both in the caller-audit code (callsite_setup R7/R8). This
file pins the parallel blind spot in the forward-scanning body
analysis (``work/wince_analyzer/extract/input_use.py``): the scan
stopped at ``bx lr`` but NOT at ``mov pc, lr``, so a forward scan
could read past a ``mov pc, lr`` return into the next function and
attribute the next function's entry-register reads to this body.

Rule pinned here (round 16, F5):

- F5 — ``mov pc, lr`` IS A RETURN, exactly like ``bx lr``.
  ``input_reads`` / ``stack_arg_loads`` / ``classify_body`` stop
  there: entry values are not tracked past it and reads after it
  are not attributed to the entry. Conditional spellings
  (``moveq pc, lr``) and the SPSR-restoring form (``movs pc, lr``)
  are returns too: a return is a function boundary whatever its
  condition code, because fall-through past a return enters the
  next function (the same reason conditional calls are barriers
  under the caller-audit R6/R8). ``mov r4, lr`` (LR to a register)
  and ``mov lr, pc`` (the indirect-call half) are NOT returns and
  do not stop the scan.

Safety direction: each new stop can only SHRINK the scanned body.
Shrinking removes reads that sit after the return, so per-register
reads can only go present -> absent, never absent -> present; the
stack-load list can only shrink; ``classify_body`` can only move
towards ZERO/CALLS from READS, never the reverse. No new input
attribution can appear.

All fixtures are synthetic: hand-assembled tiny ARM sequences (each
encoding is verified by asserting the disassembled mnemonic/op_str
first, so a wrong encoding fails loudly rather than silently testing
the wrong instruction). No device image, no dictionary, no
signature database.
"""

import struct
import sys
import unittest

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

sys.path.insert(0, "work")

from wince_analyzer.extract import input_use as iu

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
MD.detail = True


def disasm(words, base=0x1000):
    code = b"".join(struct.pack("<I", w) for w in words)
    return list(MD.disasm(code, base))


def check_text(insns, expected):
    got = [f"{i.mnemonic} {i.op_str}" for i in insns]
    assert got == expected, f"fixture encoding wrong: {got} != {expected}"


def _br(cond, addr, tgt):
    return cond | (((tgt - (addr + 8)) // 4) & 0xFFFFFF)


def BL(addr, tgt=0x1030):
    return _br(0xEB000000, addr, tgt)


MOV_R0_0 = 0xE3A00000    # mov r0, #0
MOV_R1_1 = 0xE3A01001    # mov r1, #1
MOV_PC_LR = 0xE1A0F00E   # mov pc, lr
MOVEQ_PC_LR = 0x01A0F00E  # moveq pc, lr
MOVS_PC_LR = 0xE1B0F00E  # movs pc, lr
MOV_R4_LR = 0xE1A0400E   # mov r4, lr (lr to a register, not the stack)
MOV_LR_PC = 0xE1A0E00F   # mov lr, pc (indirect-call half, not a return)
BX_LR = 0xE12FFF1E      # bx lr
BX_R3 = 0xE12FFF13      # bx r3 (tail call)
LDR_R0_R1 = 0xE5910000   # ldr r0, [r1]   (reads entry r1 via mem base)
LDR_R2_R3 = 0xE5932000   # ldr r2, [r3]   (reads entry r3 via mem base)
LDR_R1_R0 = 0xE5901000   # ldr r1, [r0]   (reads entry r0 via mem base)
LDR_R0_SP4 = 0xE59D0004  # ldr r0, [sp, #4] (stack-arg load)
LDR_R1_SP0 = 0xE59D1000  # ldr r1, [sp]     (stack-arg load)


class TestMovPcLrReturn(unittest.TestCase):
    def test_mov_pc_lr_stops_input_reads(self):
        # F5: the r3 read after the return belongs to the next
        # function, not to this body.
        insns = disasm([LDR_R0_R1, MOV_PC_LR, LDR_R2_R3])
        check_text(insns, ["ldr r0, [r1]", "mov pc, lr",
                           "ldr r2, [r3]"])
        self.assertEqual(sorted(iu.input_reads(insns)), ["r1"])

    def test_mov_pc_lr_stops_stack_loads(self):
        insns = disasm([LDR_R0_SP4, MOV_PC_LR, LDR_R1_SP0])
        check_text(insns, ["ldr r0, [sp, #4]", "mov pc, lr",
                           "ldr r1, [sp]"])
        self.assertEqual(len(iu.stack_arg_loads(insns)), 1)

    def test_mov_pc_lr_zero_body(self):
        # Pred-0 shape: a body that writes r0, returns via
        # `mov pc, lr`, and whose successor reads r3 is a ZERO
        # body, not READS.
        insns = disasm([MOV_R0_0, MOV_PC_LR, LDR_R2_R3])
        check_text(insns, ["mov r0, #0", "mov pc, lr",
                           "ldr r2, [r3]"])
        kind, reads, stack, calls = iu.classify_body(insns)
        self.assertEqual(kind, "ZERO")
        self.assertEqual(reads, {})
        self.assertEqual(stack, [])

    def test_mov_pc_lr_reads_only_before_return(self):
        insns = disasm([LDR_R0_R1, MOV_PC_LR, LDR_R2_R3])
        check_text(insns, ["ldr r0, [r1]", "mov pc, lr",
                           "ldr r2, [r3]"])
        kind, reads, stack, _calls = iu.classify_body(insns)
        self.assertEqual(kind, "READS")
        self.assertEqual(sorted(reads), ["r1"])
        self.assertEqual(stack, [])

    def test_conditional_moveq_pc_lr_stops(self):
        insns = disasm([LDR_R0_R1, MOVEQ_PC_LR, LDR_R2_R3])
        check_text(insns, ["ldr r0, [r1]", "moveq pc, lr",
                           "ldr r2, [r3]"])
        self.assertEqual(sorted(iu.input_reads(insns)), ["r1"])
        kind, reads, _stack, _calls = iu.classify_body(insns)
        self.assertEqual(kind, "READS")
        self.assertEqual(sorted(reads), ["r1"])

    def test_movs_pc_lr_stops(self):
        insns = disasm([LDR_R0_R1, MOVS_PC_LR, LDR_R2_R3])
        check_text(insns, ["ldr r0, [r1]", "movs pc, lr",
                           "ldr r2, [r3]"])
        self.assertEqual(sorted(iu.input_reads(insns)), ["r1"])

    def test_stack_load_after_return_not_counted_for_class(self):
        insns = disasm([MOV_PC_LR, LDR_R0_SP4])
        check_text(insns, ["mov pc, lr", "ldr r0, [sp, #4]"])
        kind, reads, stack, _calls = iu.classify_body(insns)
        self.assertEqual(kind, "ZERO")
        self.assertEqual(reads, {})
        self.assertEqual(stack, [])

    def test_call_before_return_still_recorded(self):
        # A call before the return is still a call; the return
        # still ends the scan (the post-return read is suppressed
        # by the call clobber anyway, so this pins the call leg).
        # No-regression control: passes before and after the fix.
        insns = disasm([BL(0x1000), MOV_PC_LR, LDR_R1_R0, BX_LR])
        check_text(insns, ["bl #0x1030", "mov pc, lr",
                           "ldr r1, [r0]", "bx lr"])
        kind, reads, stack, calls = iu.classify_body(insns)
        # Tiny forwarder shape (<= 4 insns, one call, no reads):
        # FORWARDER in both engines; the call leg is what is pinned.
        self.assertEqual(kind, "FORWARDER")
        self.assertEqual(reads, {})
        self.assertEqual(stack, [])
        self.assertEqual(len(calls), 1)


class TestMovPcLrNegatives(unittest.TestCase):
    def test_mov_r4_lr_does_not_stop(self):
        # LR saved to a register is not a return.
        insns = disasm([LDR_R0_R1, MOV_R4_LR, LDR_R2_R3])
        check_text(insns, ["ldr r0, [r1]", "mov r4, lr",
                           "ldr r2, [r3]"])
        self.assertEqual(sorted(iu.input_reads(insns)), ["r1", "r3"])

    def test_mov_lr_pc_does_not_stop(self):
        # The indirect-call half is not a return; the scan reads
        # on past it (until a call/tail-call/return ends it).
        insns = disasm([LDR_R0_R1, MOV_LR_PC, LDR_R2_R3])
        check_text(insns, ["ldr r0, [r1]", "mov lr, pc",
                           "ldr r2, [r3]"])
        self.assertEqual(sorted(iu.input_reads(insns)), ["r1", "r3"])

    def test_bx_lr_still_stops(self):
        # Pre-existing behaviour, preserved by the fix.
        insns = disasm([LDR_R0_R1, BX_LR, LDR_R2_R3])
        check_text(insns, ["ldr r0, [r1]", "bx lr", "ldr r2, [r3]"])
        self.assertEqual(sorted(iu.input_reads(insns)), ["r1"])
        kind, reads, _stack, _calls = iu.classify_body(insns)
        self.assertEqual(kind, "READS")
        self.assertEqual(sorted(reads), ["r1"])

    def test_bx_reg_tail_call_still_stops(self):
        # A tail call still ends the scan (F4).
        insns = disasm([LDR_R0_R1, BX_R3, LDR_R2_R3])
        check_text(insns, ["ldr r0, [r1]", "bx r3", "ldr r2, [r3]"])
        self.assertEqual(sorted(iu.input_reads(insns)), ["r1"])
        kind, reads, _stack, calls = iu.classify_body(insns)
        self.assertEqual(kind, "READS")
        self.assertEqual(sorted(reads), ["r1"])
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
