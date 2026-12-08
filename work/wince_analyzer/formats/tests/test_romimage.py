"""Synthetic-fixture tests for wince_analyzer.formats.romimage.

Builds a minimal XIP ROM image entirely from synthetic bytes (no real
device data, no real file/app names) and checks the parser end to end:
ECEC/ROMHDR location, TOC + file-table parsing, PE reconstruction, and
rejection of garbage input.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", ".."))
from wince_analyzer.formats.romimage import (
    RomImageError, parse_rom_image,
)

LOAD = 0x80200000


def _build_synth_rom() -> bytes:
    """One synthetic module + one synthetic file in a flat XIP region."""
    size = 0x10000
    img = bytearray(size)

    # Kernel startup stub: B #0x1000, then zeros up to the ECEC marker.
    struct.pack_into("<I", img, 0, 0xEA0003FE)
    romhdr_off = 0x8000
    ptoc_va = LOAD + romhdr_off
    struct.pack_into("<I", img, 0x40, 0x43454345)      # 'ECEC'
    struct.pack_into("<I", img, 0x44, ptoc_va)
    struct.pack_into("<I", img, 0x48, romhdr_off)

    # String area.
    def put_str(off, s):
        b = s.encode("ascii") + b"\x00"
        img[off:off + len(b)] = b
        return LOAD + off
    mod_name_va = put_str(0x9000, "synthmod.dll")
    file_name_va = put_str(0x9010, "synthfile.bin")

    # e32_rom (extended layout, DD array at +0x24) at 0x9100.
    e32_off = 0x9100
    e32_va = LOAD + e32_off
    struct.pack_into("<HHIIHHI", img, e32_off,
                     1,          # objcnt
                     0x2102,     # imgflags: DLL | 32BIT | EXECUTABLE
                     0x1000,     # entry RVA
                     0x40000000,  # vbase
                     6, 0,       # subsystem major/minor
                     0x10000)    # stack max
    struct.pack_into("<I", img, e32_off + 0x14, 0x2000)   # vsize
    struct.pack_into("<I", img, e32_off + 0x18, 0)        # sect14 rva
    struct.pack_into("<I", img, e32_off + 0x1C, 0)        # sect14 size
    struct.pack_into("<I", img, e32_off + 0x20, 0x12345678)  # timestamp field
    # 9 data directories at +0x24, all zero (no exports/imports in fixture).
    # Subsystem (u16) at +0x24+72 = +0x6C.
    struct.pack_into("<H", img, e32_off + 0x6C, 9)

    # o32_rom (one record) at 0x9200: .text, 0x100 bytes at 0x9300.
    o32_off = 0x9200
    o32_va = LOAD + o32_off
    sec_va = LOAD + 0x9300
    struct.pack_into("<6I", img, o32_off,
                     0x1000, 0x1000, 0x100, sec_va, 0x40001000, 0x60000020)
    img[0x9300:0x9400] = b"\x00\x00\xa0\xe1" * 64  # ARM: mov r0, r0

    # ROMHDR at 0x8000.
    struct.pack_into(
        "<17I2HI2I", img, romhdr_off,
        0x40000000, 0x40010000,      # dllfirst, dlllast
        LOAD, LOAD + 0xFFF0,         # physfirst, physlast
        1,                          # nummods
        LOAD + 0x10000, LOAD + 0x11000, 0x48000000,  # RAM start/free/end
        0, 0,                       # copy entries / offset
        0, 0,                       # profile len / offset
        1,                          # numfiles
        0, 0, 0, 0,                 # kernel flags, fs ram %, drivglob start/len
        0x01C2, 0,                  # cpu type (THUMB), misc flags
        0,                          # pExtensions
        0, 0)                       # tracking start/len

    # TOC (one module entry) right after the ROMHDR.
    toc_off = romhdr_off + 84
    struct.pack_into("<8I", img, toc_off,
                     0x7, 0, 0, 0x2000, mod_name_va, e32_va, o32_va, LOAD)
    # File table (one file entry) right after the TOC.
    file_off = toc_off + 32
    file_data_va = LOAD + 0x9500
    img[0x9500:0x9504] = b"\x01\x02\x03\x04"
    struct.pack_into("<7I", img, file_off,
                     0x7, 0, 0, 4, 4, file_name_va, file_data_va)
    return bytes(img)


def test_synth_rom():
    rom = parse_rom_image(_build_synth_rom())
    h = rom.header
    assert h.physfirst == LOAD, hex(h.physfirst)
    assert h.nummods == 1 and h.numfiles == 1
    assert h.cpu_type == 0x01C2
    assert len(rom.modules) == 1
    mod = rom.modules[0]
    assert mod.name == "synthmod.dll", mod.name
    assert mod.pe[:2] == b"MZ"
    pe_off = struct.unpack_from("<I", mod.pe, 0x3C)[0]
    assert mod.pe[pe_off:pe_off + 4] == b"PE\x00\x00"
    assert struct.unpack_from("<H", mod.pe, pe_off + 4)[0] == 0x01C2
    assert len(rom.files) == 1
    fl = rom.files[0]
    assert fl.name == "synthfile.bin" and fl.data == b"\x01\x02\x03\x04"
    print("test_synth_rom: PASS")


def test_garbage_rejected():
    for bad in (b"", b"\x00" * 0x10000, b"ECEC" + b"\x00" * 0x1000,
                bytes(range(256)) * 64):
        try:
            parse_rom_image(bad)
        except RomImageError:
            pass
        else:
            raise AssertionError("garbage input was accepted")
    print("test_garbage_rejected: PASS")


if __name__ == "__main__":
    test_synth_rom()
    test_garbage_rejected()
    print("ALL SYNTHETIC TESTS PASS")
