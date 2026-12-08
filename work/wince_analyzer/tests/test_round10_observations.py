"""Tests for the round-10 observation rules (Worker D).

All fixtures are synthetic: hand-assembled tiny ARM sequences (each
encoding is verified by asserting the disassembled mnemonic/op_str
first, so a wrong encoding fails loudly rather than silently testing
the wrong instruction). No device image, no dictionary, no signature
database.

Rules pinned here:

- input_use F1: capstone 5.x ARM leaves regs_read/regs_write empty;
  operand access flags are the only source.
- input_use F2: a register both read and written by one instruction
  reads its INPUT value (two-phase per instruction).
- input_use F3: MEM base/index registers are always read, including
  store-through-pointer uses.
- input_use ZERO: a body that reads no input register, makes no call
  and loads no stack arg before returning (the GetOwnerProcess
  pattern).
- callsite_setup R1: only a DEAD-AT-CALL write counts as setup; a
  write consumed before the call (null-check load) does not.
- callsite_setup R2/R3: prefix support and one-sided contradiction.
- callsite_setup R4: bare ``[sp]`` is offset 0 (the 5th stack arg).
- callsite_setup R5: import-stub discovery via the literal pool, not
  a linear .text sweep.
"""

import struct
import sys
import unittest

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


class TestInputUse(unittest.TestCase):
    def test_regs_read_empty_on_arm(self):
        # F1: capstone 5.x ARM leaves regs_read/regs_write empty.
        (ins,) = disasm([0xE5830038])
        check_text([ins], ["str r0, [r3, #0x38]"])
        self.assertEqual(list(ins.regs_read), [])
        self.assertEqual(list(ins.regs_write), [])

    def test_read_modify_write_reads_input(self):
        # F2: `lsl r1, r1, #0x10` reads input r1; `add r0, r1, r0, lsl
        # #16` reads input r0 and r1 (UpdateNLSInfoEx 0x8023b6f8).
        insns = disasm([0xE1A01801, 0xE0810800])
        check_text(insns, ["lsl r1, r1, #0x10",
                           "add r0, r1, r0, lsl #16"])
        reads = iu.input_reads(insns)
        self.assertIn("r1", reads)
        self.assertIn("r0", reads)

    def test_store_source_is_input_read(self):
        # `str r0, [r3, #0x38]` reads input r0 (stored value) and r3
        # (address base, F3). (SetLastError pattern.)
        insns = disasm([0xE5830038])
        reads = iu.input_reads(insns)
        self.assertIn("r0", reads)
        self.assertIn("r3", reads)

    def test_store_through_pointer_reads_base(self):
        # F3: `strh r3, [r0]` uses the r0 out-pointer (GetSystemInfo).
        insns = disasm([0xE1C030B0])
        check_text(insns, ["strh r3, [r0]"])
        reads = iu.input_reads(insns)
        self.assertIn("r0", reads)
        self.assertIn("r3", reads)

    def test_written_reg_is_not_an_input(self):
        # A register written before its first read is not an input:
        # `mov r0, #5` then `eor r0, r0, #0xff` reads only the local.
        insns = disasm([0xE3A00005, 0xE22000FF])
        check_text(insns, ["mov r0, #5", "eor r0, r0, #0xff"])
        self.assertEqual(iu.input_reads(insns), {})

    def test_zero_body_getownerprocess_pattern(self):
        # 6-insn TLS-chain body, no input read, no call, no stack load.
        insns = disasm([0xE59F3010, 0xE5933000, 0xE5933094,
                        0xE5933014, 0xE593000C, 0xE12FFF1E])
        check_text(insns, ["ldr r3, [pc, #0x10]", "ldr r3, [r3]",
                           "ldr r3, [r3, #0x94]", "ldr r3, [r3, #0x14]",
                           "ldr r0, [r3, #0xc]", "bx lr"])
        self.assertEqual(iu.input_reads(insns), {})
        self.assertEqual(iu.stack_arg_loads(insns), [])
        kind, _, _, _ = iu.classify_body(insns)
        self.assertEqual(kind, "ZERO")

    def test_stack_arg_load(self):
        # CeOpenCallerBuffer (k): `ldr r3, [sp, #0x1c]` is a stack load.
        insns = disasm([0xE59D301C, 0xE12FFF1E])
        check_text(insns, ["ldr r3, [sp, #0x1c]", "bx lr"])
        self.assertEqual(len(iu.stack_arg_loads(insns)), 1)

    def test_forwarder_body(self):
        # Pure thunk: push lr, load table cell, bx it -- no input reads.
        insns = disasm([0xE52DE004, 0xE59F300C, 0xE1A0E00F, 0xE12FFF13])
        check_text(insns, ["str lr, [sp, #-4]!", "ldr r3, [pc, #0xc]",
                           "mov lr, pc", "bx r3"])
        kind, _, _, _ = iu.classify_body(insns)
        self.assertEqual(kind, "FORWARDER")


class TestCallsiteSetup(unittest.TestCase):
    def test_dead_at_call_counts_as_setup(self):
        # R1: `mov r0, #5` immediately before the call is setup.
        insns = disasm([0xE3A00005])
        cls, stores = cs.classify_window(insns)
        self.assertEqual(cls, {"r0": "DEAD-AT-CALL"})
        self.assertEqual(stores, [])
        self.assertTrue(cs.site_supports(["r0"], 0, 1))

    def test_used_before_call_is_not_setup(self):
        # R1: null-check load `ldr r3, [r6]; cmp r3, #0x14` -- the r3
        # write is consumed before the call, so it is NOT setup.
        insns = disasm([0xE5963000, 0xE3530014])
        check_text(insns, ["ldr r3, [r6]", "cmp r3, #0x14"])
        cls, _ = cs.classify_window(insns)
        self.assertEqual(cls, {"r3": "USED-before-call"})
        self.assertEqual(cs.dead_regs(cls), [])
        self.assertFalse(cs.site_supports([], 0, 4))
        self.assertFalse(cs.site_contradicts([], 0, 4))  # silent, not contra

    def test_passthrough_top_register_supports(self):
        # R2: a site setting up only r1 (r0 passed through from the
        # caller's own args) supports argc 2, not 4.
        insns = disasm([0xE5963000, 0xE1B01003])
        check_text(insns, ["ldr r3, [r6]", "movs r1, r3"])
        cls, _ = cs.classify_window(insns)
        self.assertEqual(cls["r3"], "USED-before-call")
        self.assertEqual(cs.dead_regs(cls), ["r1"])
        self.assertTrue(cs.site_supports(["r1"], 0, 2))
        self.assertFalse(cs.site_supports(["r1"], 0, 4))

    def test_overwritten_then_dead(self):
        insns = disasm([0xE1A02006, 0xE3A02004])
        check_text(insns, ["mov r2, r6", "mov r2, #4"])
        cls, _ = cs.classify_window(insns)
        self.assertEqual(cls, {"r2": "OVERWRITTEN-then-DEAD-AT-CALL"})
        self.assertEqual(cs.dead_regs(cls), ["r2"])

    def test_stack_store_bare_sp_is_offset_zero(self):
        # R4: `str r0, [sp]` stores the 5th arg at offset 0.
        insns = disasm([0xE58D0000, 0xE58D3008])
        check_text(insns, ["str r0, [sp]", "str r3, [sp, #8]"])
        _, stores = cs.classify_window(insns)
        self.assertEqual(stores[0][1], 0)
        self.assertEqual(stores[0][2], "r0")
        self.assertEqual(stores[1][1], 8)

    def test_stack_prefix(self):
        self.assertEqual(cs.stack_prefix([0, 4, 8]), 3)
        self.assertEqual(cs.stack_prefix([0, 8]), 1)
        self.assertEqual(cs.stack_prefix([]), 0)
        self.assertEqual(cs.stack_prefix([4]), 0)

    def test_prefix_support_with_stack_args(self):
        # 5-arg call: r0-r3 dead + one contiguous stack slot.
        self.assertTrue(cs.site_supports(["r0", "r1", "r2", "r3"], 1, 5))
        self.assertFalse(cs.site_supports(["r0", "r1", "r2", "r3"], 0, 5))
        self.assertTrue(cs.site_supports(["r0", "r1", "r2", "r3"], 0, 4))
        self.assertTrue(cs.site_supports([], 0, 0))
        self.assertFalse(cs.site_supports(["r0"], 0, 0))

    def test_one_sided_contradiction(self):
        # R3: setting up MORE than K contradicts; setting up fewer
        # (or nothing) is silent.
        self.assertTrue(cs.site_contradicts(["r0", "r1", "r2", "r3"], 0, 2))
        self.assertFalse(cs.site_contradicts(["r0"], 0, 4))
        self.assertFalse(cs.site_contradicts([], 0, 4))
        self.assertFalse(cs.site_contradicts(["r0"], 0, 0))  # 0-arg: never
        self.assertTrue(cs.site_contradicts(["r0", "r1", "r2", "r3"], 2, 5))

    def test_find_import_stub(self):
        # R5: stub `ldr ip, [pc, #4]; ldr ip, [ip]; bx ip` with the
        # slot VA in the literal pool 12 bytes after the stub start.
        slot_va = 0xC00D391C
        stub = [0xE59FC004, 0xE59CC000, 0xE12FFF1C]
        blob = (b"\x00" * 0x100
                + b"".join(struct.pack("<I", w) for w in stub)
                + struct.pack("<I", slot_va)
                + b"\x00" * 0x100)
        va = cs.find_import_stub(blob, 0, len(blob), 0x1000, slot_va)
        self.assertEqual(va, 0x1100)
        self.assertIsNone(cs.find_import_stub(blob, 0, len(blob),
                                              0x1000, 0xDEADBEEF))


if __name__ == "__main__":
    unittest.main()
