"""Round 17 Worker D — tests for the R9 import-stub fix in
``callsite_setup.find_import_stub``.

R9: import stubs also come in the 2-instruction form
``ldr ip, [pc]; ldr pc, [ip]`` (literal 8 bytes after the stub
start) and ``ldr ip, [pc, #4]; ldr pc, [ip]`` (literal 12 bytes
after). The R5 search matched only the 3-instruction form, so call
sites routed through 2-instruction stubs were invisible to the
caller audit (edwecli.dll's edwopt stub table is entirely
2-instruction stubs). The fix tries both stub starts and verifies
the PC-relative load target equals the literal VA.

All fixtures are synthetic: hand-assembled tiny ARM sequences (each
encoding is verified by asserting the disassembled mnemonic/op_str
first, so a wrong encoding fails loudly rather than silently testing
the wrong instruction). No device image, no dictionary, no signature
database.
"""

import struct
import sys
import unittest

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

sys.path.insert(0, "work")

from wince_analyzer.extract import callsite_setup as cs  # noqa: E402

MD = Cs(CS_ARCH_ARM, CS_MODE_ARM)
MD.detail = True


def disasm(words, base=0x1000):
    code = b"".join(struct.pack("<I", w) for w in words)
    return list(MD.disasm(code, base))


def check_text(insns, expected):
    got = [f"{i.mnemonic} {i.op_str}" for i in insns]
    assert got == expected, f"fixture encoding wrong: {got} != {expected}"


def blob_with_stub(stub_words, slot_va, base=0x1000):
    """A .text blob: 0x100 zero bytes, the stub words, the literal,
    then 0x100 zero bytes. The stub starts at base + 0x100."""
    return (b"\x00" * 0x100
            + b"".join(struct.pack("<I", w) for w in stub_words)
            + struct.pack("<I", slot_va)
            + b"\x00" * 0x100)


class TestFindImportStubR9(unittest.TestCase):
    def test_shape_a_three_insn_still_found(self):
        # R5 preserved: ldr ip,[pc,#4]; ldr ip,[ip]; bx ip, literal +12.
        slot_va = 0xC00D391C
        stub = [0xE59FC004, 0xE59CC000, 0xE12FFF1C]
        check_text(disasm(stub),
                   ["ldr ip, [pc, #4]", "ldr ip, [ip]", "bx ip"])
        blob = blob_with_stub(stub, slot_va)
        self.assertEqual(cs.find_import_stub(blob, 0, len(blob),
                                             0x1000, slot_va), 0x1100)

    def test_shape_b_two_insn_offset0_found(self):
        # R9: ldr ip,[pc]; ldr pc,[ip], literal 8 bytes after stub.
        slot_va = 0x41A631F0
        stub = [0xE59FC000, 0xE59CF000]
        check_text(disasm(stub), ["ldr ip, [pc]", "ldr pc, [ip]"])
        blob = blob_with_stub(stub, slot_va)
        self.assertEqual(cs.find_import_stub(blob, 0, len(blob),
                                             0x1000, slot_va), 0x1100)

    def test_shape_c_two_insn_offset4_found(self):
        # R9: ldr ip,[pc,#4]; ldr pc,[ip], literal 12 bytes after stub.
        # The load reads stub+8+4, so one filler word sits between the
        # two stub insns and the literal.
        slot_va = 0x41A631EC
        stub = [0xE59FC004, 0xE59CF000]
        check_text(disasm(stub),
                   ["ldr ip, [pc, #4]", "ldr pc, [ip]"])
        blob = (b"\x00" * 0x100
                + b"".join(struct.pack("<I", w) for w in stub)
                + struct.pack("<I", 0xAAAAAAAA)
                + struct.pack("<I", slot_va)
                + b"\x00" * 0x100)
        self.assertEqual(cs.find_import_stub(blob, 0, len(blob),
                                             0x1000, slot_va), 0x1100)

    def test_wrong_slot_none_for_shape_b(self):
        slot_va = 0x41A631F0
        stub = [0xE59FC000, 0xE59CF000]
        blob = blob_with_stub(stub, slot_va)
        self.assertIsNone(cs.find_import_stub(blob, 0, len(blob),
                                              0x1000, 0xDEADBEEF))

    def test_register_mismatch_rejected(self):
        # First insn loads r0 but the second dereferences ip: not a
        # stub for this slot (the load target is right, the register
        # chain is broken).
        slot_va = 0x41A631F0
        stub = [0xE59F0000, 0xE59CF000]
        check_text(disasm(stub), ["ldr r0, [pc]", "ldr pc, [ip]"])
        blob = blob_with_stub(stub, slot_va)
        self.assertIsNone(cs.find_import_stub(blob, 0, len(blob),
                                              0x1000, slot_va))

    def test_pc_math_mismatch_rejected(self):
        # ldr ip,[pc,#8] reads the literal 16 bytes after the stub,
        # but the slot literal sits 12 bytes after: the load does
        # not read this literal, so it is not this slot's stub.
        slot_va = 0x41A631F0
        stub = [0xE59FC008, 0xE59CF000]
        check_text(disasm(stub),
                   ["ldr ip, [pc, #8]", "ldr pc, [ip]"])
        blob = blob_with_stub(stub, slot_va)
        self.assertIsNone(cs.find_import_stub(blob, 0, len(blob),
                                              0x1000, slot_va))

    def test_three_insn_register_mismatch_rejected(self):
        # ldr ip,[pc,#4]; ldr r0,[ip]; bx ip -- second insn loads the
        # wrong register, so the bx does not jump through the slot.
        slot_va = 0xC00D391C
        stub = [0xE59FC004, 0xE59C0000, 0xE12FFF1C]
        check_text(disasm(stub),
                   ["ldr ip, [pc, #4]", "ldr r0, [ip]", "bx ip"])
        blob = blob_with_stub(stub, slot_va)
        self.assertIsNone(cs.find_import_stub(blob, 0, len(blob),
                                              0x1000, slot_va))

    def test_literal_outside_text_ignored(self):
        # The slot VA occurs only past the end of .text: no stub.
        slot_va = 0x41A631F0
        stub = [0xE59FC000, 0xE59CF000]
        blob = blob_with_stub(stub, slot_va)
        # .text ends right before the literal (stub + 8 bytes).
        self.assertIsNone(cs.find_import_stub(blob, 0, 0x108,
                                              0x1000, slot_va))


if __name__ == "__main__":
    unittest.main()
