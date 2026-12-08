"""Tests for the round-11 holds rules (Worker D).

All fixtures are synthetic: hand-assembled tiny ARM sequences (each
encoding is verified by asserting the disassembled mnemonic/op_str
first, so a wrong encoding fails loudly rather than silently testing
the wrong instruction). No device image, no dictionary, no signature
database.

Rules pinned here (input_use F4 -- round 11):

- Entry values die at calls. r0-r3 are caller-saved (APCS): after any
  call (``bl``, ``blx``, or the indirect form ``mov lr,pc; bx reg``)
  a later read of r0-r3 reads the callee's return value or scratch,
  not the entry value. Proven case: filesys LockEventLog
  ``mov r4,r0`` after ``mov lr,pc; bx r3`` is a return-value save,
  miscounted as an entry-slot-0 read by the round-9 static analyzer
  (round-10 C section 6); the same hole was in the shipped
  ``input_use`` module (it never killed entry liveness at any call).
- A tail call (``bx reg``, reg != lr) ends the linear scan: the bytes
  after it belong to another function.
- The branch-target register of ``blx reg`` / ``bx reg`` is control
  flow, not a data read.
- A pre-call save still counts: ``mov r4,r0`` BEFORE the call is a
  genuine entry read even when the value is used again after the call.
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


# Encodings (verified by check_text in each test):
MOV_R4_R0 = 0xE1A04000   # mov r4, r0
MOV_LR_PC = 0xE1A0E00F   # mov lr, pc
BX_R3 = 0xE12FFF13       # bx r3
BX_LR = 0xE12FFF1E       # bx lr
BL_NEXT = 0xEB000000     # bl to the next instruction (offset 0)
MOV_R5_R1 = 0xE1A05001   # mov r5, r1
MOV_R6_R0 = 0xE1A06000   # mov r6, r0
MOV_R2_R5 = 0xE1A02005   # mov r2, r5
MOV_R1_R6 = 0xE1A01006   # mov r1, r6
MOV_R0_R4 = 0xE1A00004   # mov r0, r4
CMP_R0_0 = 0xE3500000    # cmp r0, #0


class TestInputUseCallKill(unittest.TestCase):
    def test_post_indirect_call_mov_is_not_entry_read(self):
        # F4, the LockEventLog pattern: `mov lr,pc; bx r3` (vector
        # callback) then `mov r4,r0` saves the RETURN value. It must
        # not count as an entry-slot-0 read. (Five instructions precede
        # the tail call so the body classifies CALLS, not FORWARDER.)
        insns = disasm([0xE92D4010, 0xE3A05000, 0xE3A06001,
                        MOV_LR_PC, BX_R3, MOV_R4_R0, BX_LR])
        check_text(insns, ["push {r4, lr}", "mov r5, #0", "mov r6, #1",
                           "mov lr, pc", "bx r3", "mov r4, r0", "bx lr"])
        self.assertEqual(iu.input_reads(insns), {})
        kind, reads, _, _ = iu.classify_body(insns)
        self.assertEqual(reads, {})
        self.assertEqual(kind, "CALLS")

    def test_post_bl_mov_is_not_entry_read(self):
        # Same hole via a direct call: `bl` then `mov r4,r0`.
        insns = disasm([BL_NEXT, MOV_R4_R0, BX_LR])
        check_text(insns, ["bl #0x1008", "mov r4, r0", "bx lr"])
        self.assertEqual(iu.input_reads(insns), {})

    def test_pre_call_save_is_entry_read(self):
        # `mov r4,r0` BEFORE the call is a genuine entry read
        # (RegisterEventSourceW / StopDeviceNotifications pattern).
        insns = disasm([MOV_R4_R0, MOV_LR_PC, BX_R3, BX_LR])
        check_text(insns, ["mov r4, r0", "mov lr, pc", "bx r3", "bx lr"])
        reads = iu.input_reads(insns)
        self.assertIn("r0", reads)
        kind, reads2, _, _ = iu.classify_body(insns)
        self.assertIn("r0", reads2)
        self.assertEqual(kind, "READS")

    def test_save_both_args_before_vector_call(self):
        # RegisterEventSourceW pattern: save r0+r1 before the call,
        # forward them after. Both count; nothing after the call adds.
        insns = disasm([MOV_R5_R1, MOV_R6_R0, MOV_R2_R5, MOV_R1_R6,
                        MOV_LR_PC, BX_R3, BX_LR])
        check_text(insns, ["mov r5, r1", "mov r6, r0", "mov r2, r5",
                           "mov r1, r6", "mov lr, pc", "bx r3", "bx lr"])
        reads = iu.input_reads(insns)
        self.assertEqual(set(reads), {"r0", "r1"})

    def test_restore_after_call_does_not_add_read(self):
        # Pre-call save counts; a post-call restore (`mov r0,r4`) and
        # later use of r0 must not add a second, spurious entry read
        # (r0 is dead after the call; the save is the only entry read).
        insns = disasm([MOV_R4_R0, BL_NEXT, MOV_R0_R4, CMP_R0_0, BX_LR])
        check_text(insns, ["mov r4, r0", "bl #0x100c", "mov r0, r4",
                           "cmp r0, #0", "bx lr"])
        reads = iu.input_reads(insns)
        self.assertEqual(set(reads), {"r0"})
        self.assertEqual(len(reads["r0"]), 1)

    def test_tail_call_stops_scan(self):
        # Bytes after `bx r3` belong to another function: a later
        # `mov r4,r0` must not be scanned at all.
        insns = disasm([BX_R3, MOV_R4_R0, BX_LR])
        check_text(insns, ["bx r3", "mov r4, r0", "bx lr"])
        self.assertEqual(iu.input_reads(insns), {})
        kind, reads, _, _ = iu.classify_body(insns)
        self.assertEqual(kind, "FORWARDER")
        self.assertEqual(reads, {})

    def test_blx_target_reg_is_not_data_read(self):
        # `blx r3` reads r3 only as the branch target. If r3 was never
        # written, that must not count as an entry-arg read.
        insns = disasm([0xE12FFF33, BX_LR])  # blx r3; bx lr
        check_text(insns, ["blx r3", "bx lr"])
        self.assertEqual(iu.input_reads(insns), {})


if __name__ == "__main__":
    unittest.main()
