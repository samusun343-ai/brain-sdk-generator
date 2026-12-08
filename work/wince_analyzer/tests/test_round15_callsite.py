"""Tests for the round-15 callsite_setup rules (Worker E).

Two shipped-rule gaps found by the round-14 IR audit (report §8),
reproduced here as failing fixtures BEFORE the fix and pinned AFTER it.
All fixtures are synthetic: hand-assembled tiny ARM sequences (each
encoding is verified by asserting the disassembled mnemonic/op_str
first, so a wrong encoding fails loudly rather than silently testing
the wrong instruction). No device image, no dictionary, no signature
database.

Rules pinned here:

- callsite_setup R7 (round 15, this worker) — PROLOGUE STOP. The
  look-back window stops (INCLUSIVE) at the first instruction that
  saves LR onto the stack: ``push {..., lr}`` / ``stmdb sp!,
  {..., lr}`` (capstone spells a single-register STMDB ``stmdb``,
  multi-register ``push``) or ``str lr, [sp, #-4]!``. Everything
  before that instruction belongs to another function (or to
  inter-function dead space) and its writes are not setup for this
  call. Proven in round 14: ceshell RegisterClipboardFormatW
  (window walked back past the ``push {...}`` prologue at
  0x4047c688 into the previous function's conditional tail) and
  exfat/filesys/romfsd FSDMGR_DeregisterVolume (``eorgt``/``andgt``
  dead-space writes before the enclosing ``push``/``str lr``).
  Mechanism: in ARM APCS a non-leaf function must preserve LR
  across the calls it makes, and the compiler-generated way is to
  save LR on the stack in the prologue; the first such save met
  walking back from a call is therefore the boundary of the
  current function's frame. The stop is inclusive — the prologue
  instruction itself belongs to the enclosing function. A push
  that does NOT save LR (``push {r0-r3}`` arg-block save,
  ``push {r4}``) is not a frame boundary and does NOT stop the
  window; neither does saving LR to a register (``mov r4, lr``).
- callsite_setup R8 (round 15, this worker) — ``mov pc, lr`` IS A
  RETURN BARRIER. The R6 barrier set stopped at ``bx lr`` /
  ``pop {..., pc}`` / ``ldm ..., pc`` / ``mov lr, pc`` but a return
  via ``mov pc, lr`` was invisible to it, so the window walked
  back past the return into the previous function's tail. Proven
  in round 14: cekanken RegisterWindowMessageW (``0x11d9c: mov pc,
  lr`` before the ``push`` prologue; the ``andeq r1, ...`` dead
  write above it contradicted). Mechanism: ``mov pc, lr`` branches
  to the link register — it IS a function return, exactly like
  ``bx lr``; the bytes above it execute in another activation (or
  never execute), so no write there can be setup for this call.
  Conditional spellings (``moveq pc, lr``) and the SPSR-restoring
  form (``movs pc, lr``) are barriers too: a return is a function
  boundary whatever its condition code, because fall-through past
  a return enters the next function.

Safety direction (both rules): each new stop can only SHRINK the
window. Shrinking removes low-address writes (never a use after a
surviving write, which sits at a higher address), so per-register
verdicts can only go DEAD/USED -> absent, never USED -> DEAD and
never absent -> DEAD. top_dead and the stack prefix can only stay
or fall, so no NEW contradict and no NEW support can appear: the
fix removes false contradicts (and at most turns genuine support
into silence if a mid-function lr-save truncates a window — the
conservative direction).
"""

import struct
import sys
import unittest

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

sys.path.insert(0, "work")

from wince_analyzer.extract import callsite_setup as cs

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


MOV_R0_0 = 0xE3A00000
MOV_R1_1 = 0xE3A01001
MOV_R2_2 = 0xE3A02002
MOV_PC_LR = 0xE1A0F00E    # mov pc, lr
MOVEQ_PC_LR = 0x01A0F00E  # moveq pc, lr
MOVS_PC_LR = 0xE1B0F00E   # movs pc, lr
PUSH_R4_LR = 0xE92D4010   # push {r4, lr}
PUSH_R4_R7_LR = 0xE92D40F0  # push {r4, r5, r6, r7, lr}
PUSH_R0_R3 = 0xE92D000F   # push {r0, r1, r2, r3} (no lr)
PUSH_R4 = 0xE92D0010      # stmdb sp!, {r4} (no lr; capstone spells stmdb)
STR_LR_SP = 0xE52DE004    # str lr, [sp, #-4]!
MOV_R4_LR = 0xE1A0400E    # mov r4, lr (lr to a register, not the stack)
MOV_LR_PC = 0xE1A0E00F    # mov lr, pc (R6 indirect-call half)


def win_text(win):
    return [f"{i.mnemonic} {i.op_str}" for i in win]


class TestMovPcLrBarrier(unittest.TestCase):
    def test_mov_pc_lr_stops_window(self):
        # R8, gap 1 (cekanken 0x11d9c shape): the `mov r1, #1`
        # above the return belongs to the previous function and
        # must not count as setup for the call below it.
        insns = disasm([MOV_R1_1, MOV_PC_LR, MOV_R0_0, BL(0x100C)])
        check_text(insns, ["mov r1, #1", "mov pc, lr",
                           "mov r0, #0", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual(win_text(win), ["mov r0, #0"])

    def test_mov_pc_lr_end_to_end(self):
        # R8 end-to-end: with the return as a barrier the site
        # supports K=1 (r0 dead) instead of contradicting it (r1).
        insns = disasm([MOV_R1_1, MOV_PC_LR, MOV_R0_0, BL(0x100C)])
        win = cs.build_window(insns, 3)
        cls, _stores = cs.classify_window(win)
        dead = cs.dead_regs(cls)
        self.assertEqual(dead, ["r0"])
        self.assertTrue(cs.site_supports(dead, 0, 1))
        self.assertFalse(cs.site_contradicts(dead, 0, 1))

    def test_conditional_moveq_pc_lr_stops_window(self):
        # R8: a conditional return is still a function boundary —
        # fall-through past it enters the next function.
        insns = disasm([MOV_R1_1, MOVEQ_PC_LR, MOV_R0_0, BL(0x100C)])
        check_text(insns, ["mov r1, #1", "moveq pc, lr",
                           "mov r0, #0", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual(win_text(win), ["mov r0, #0"])

    def test_movs_pc_lr_stops_window(self):
        # R8: the SPSR-restoring return form is a barrier too.
        insns = disasm([MOV_R1_1, MOVS_PC_LR, MOV_R0_0, BL(0x100C)])
        check_text(insns, ["mov r1, #1", "movs pc, lr",
                           "mov r0, #0", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual(win_text(win), ["mov r0, #0"])

    def test_mov_r4_lr_does_not_stop(self):
        # R8 negative control: `mov r4, lr` saves LR to a register,
        # it is not a return and must not stop the window.
        insns = disasm([MOV_R0_0, MOV_R4_LR, MOV_R1_1, BL(0x100C)])
        check_text(insns, ["mov r0, #0", "mov r4, lr",
                           "mov r1, #1", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual(win_text(win), ["mov r0, #0", "mov r4, lr",
                                         "mov r1, #1"])

    def test_mov_lr_pc_still_barrier(self):
        # R6 preserved: the `mov lr, pc` indirect-call half still
        # stops the window (guards the R8 "mov" change).
        insns = disasm([MOV_R0_0, MOV_LR_PC, MOV_R1_1, BL(0x100C)])
        check_text(insns, ["mov r0, #0", "mov lr, pc",
                           "mov r1, #1", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual(win_text(win), ["mov r1, #1"])


class TestPrologueStop(unittest.TestCase):
    def test_push_lr_stops_window_inclusive(self):
        # R7, gap 2 (RegisterClipboardFormatW shape): the window
        # walks back past the enclosing prologue's `push {r4, lr}`
        # no further. The stop is INCLUSIVE — the push itself is
        # part of the enclosing function and stays in the window.
        insns = disasm([MOV_R2_2, MOV_R1_1, PUSH_R4_LR, MOV_R0_0,
                        BL(0x1010)])
        check_text(insns, ["mov r2, #2", "mov r1, #1",
                           "push {r4, lr}", "mov r0, #0", "bl #0x1030"])
        win = cs.build_window(insns, 4)
        self.assertEqual(win_text(win), ["push {r4, lr}", "mov r0, #0"])

    def test_push_lr_end_to_end(self):
        # R7 end-to-end: the previous function's r1/r2 writes are
        # not setup; the site supports K=1 instead of contradicting.
        insns = disasm([MOV_R2_2, MOV_R1_1, PUSH_R4_LR, MOV_R0_0,
                        BL(0x1010)])
        win = cs.build_window(insns, 4)
        cls, _stores = cs.classify_window(win)
        dead = cs.dead_regs(cls)
        self.assertEqual(dead, ["r0"])
        self.assertTrue(cs.site_supports(dead, 0, 1))
        self.assertFalse(cs.site_contradicts(dead, 0, 1))

    def test_str_lr_sp_stops_window(self):
        # R7, str form (movie/filesys/romfsd FSDMGR shape):
        # `str lr, [sp, #-4]!` is the single-register lr push.
        insns = disasm([MOV_R1_1, STR_LR_SP, MOV_R0_0, BL(0x100C)])
        check_text(insns, ["mov r1, #1", "str lr, [sp, #-4]!",
                           "mov r0, #0", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual(win_text(win),
                         ["str lr, [sp, #-4]!", "mov r0, #0"])
        cls, _stores = cs.classify_window(win)
        self.assertEqual(cs.dead_regs(cls), ["r0"])

    def test_multi_register_push_lr_stops_window(self):
        # R7, cekanken 0x11da4 shape: `push {r4, r5, r6, r7, lr}`.
        # The `mov pc, lr` return above the prologue is never
        # reached — the prologue stop fires first.
        insns = disasm([MOV_R1_1, MOV_PC_LR, PUSH_R4_R7_LR, MOV_R0_0,
                        BL(0x1010)])
        check_text(insns, ["mov r1, #1", "mov pc, lr",
                           "push {r4, r5, r6, r7, lr}", "mov r0, #0",
                           "bl #0x1030"])
        win = cs.build_window(insns, 4)
        self.assertEqual(win_text(win),
                         ["push {r4, r5, r6, r7, lr}", "mov r0, #0"])
        cls, _stores = cs.classify_window(win)
        self.assertEqual(cs.dead_regs(cls), ["r0"])
        self.assertTrue(cs.site_supports(cs.dead_regs(cls), 0, 1))

    def test_push_without_lr_does_not_stop(self):
        # R7 negative control: `push {r0, r1, r2, r3}` (the
        # SipShowIM arg-block save) is a mid-function save, not a
        # frame boundary — the window must still reach past it.
        insns = disasm([MOV_R0_0, PUSH_R0_R3, MOV_R1_1, BL(0x100C)])
        check_text(insns, ["mov r0, #0", "push {r0, r1, r2, r3}",
                           "mov r1, #1", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual(win_text(win),
                         ["mov r0, #0", "push {r0, r1, r2, r3}",
                          "mov r1, #1"])

    def test_single_register_push_without_lr_does_not_stop(self):
        # R7 negative control: `stmdb sp!, {r4}` saves no LR, so
        # it is not a prologue marker (capstone spells the
        # single-register form `stmdb`, not `push`).
        insns = disasm([MOV_R0_0, PUSH_R4, MOV_R1_1, BL(0x100C)])
        check_text(insns, ["mov r0, #0", "stmdb sp!, {r4}",
                           "mov r1, #1", "bl #0x1030"])
        win = cs.build_window(insns, 3)
        self.assertEqual(win_text(win),
                         ["mov r0, #0", "stmdb sp!, {r4}", "mov r1, #1"])

    def test_prologue_stop_beats_max_back(self):
        # R7: the prologue stop fires even when the window would
        # otherwise run to the 18-instruction cap — the dead space
        # is excluded however long it is.
        insns = disasm([MOV_R1_1] * 10 + [PUSH_R4_LR, MOV_R0_0,
                        BL(0x1030)])
        win = cs.build_window(insns, 12)
        self.assertEqual(win_text(win), ["push {r4, lr}", "mov r0, #0"])


if __name__ == "__main__":
    unittest.main()
