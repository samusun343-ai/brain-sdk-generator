"""Windows CE raw XIP ROM image parser (flat NB0 / raw XIP region).

Format (public knowledge: Microsoft romldr.h / romimage behaviour as
documented by the CE community, e.g. the CERF ROM-container reference
and the extract-wince-rom tool):

A Windows CE XIP ("execute in place") region is a flat span of bytes
whose modules run directly from their ROM addresses.  Its layout:

* The region starts at a load base ``physfirst`` (a kernel VA, e.g.
  ``0x80200000``).  The first bytes are the kernel startup code.
* At ``physfirst + 0x40`` sits the ``ECEC`` marker: the bytes
  ``45 43 45 43`` (the DWORD ``0x43454345``, ASCII ``"CECE"``), followed
  by two DWORDs (romldr.h ``ROM_TOC_POINTER_OFFSET`` / ``ROM_TOC_OFFSET_OFFSET``):
  ``+0x44`` the VA of the ROMHDR/TOC (``pTOC``) and ``+0x48`` the offset
  of the ROMHDR from ``physfirst``.  Hence
  ``physfirst == pTOC - romhdr_offset`` and the ROMHDR file offset is
  ``romhdr_offset``.
* The ROMHDR (84 bytes) records the region span (``dllfirst`` /
  ``dlllast`` / ``physfirst`` / ``physlast``), the module and file
  counts, the RAM layout, the copy table, the CPU type
  (``IMAGE_FILE_MACHINE_*``) and a pointer to an optional extension
  (ROMPID) chain::

      17 x DWORD   dllfirst, dlllast, physfirst, physlast, nummods,
                   ulRAMStart, ulRAMFree, ulRAMEnd, ulCopyEntries,
                   ulCopyOffset, ulProfileLen, ulProfileOffset,
                   numfiles, ulKernelFlags, ulFSRamPercent,
                   ulDrivglobStart, ulDrivglobLen
      2 x USHORT   usCPUType, usMiscFlags
      1 x DWORD    pExtensions
      2 x DWORD    ulTrackingStart, ulTrackingLen

* Immediately after the ROMHDR comes the TOC: ``nummods`` entries of
  32 bytes (8 DWORDs: attributes, FILETIME lo/hi, file size, filename
  VA, e32_rom VA, o32_rom VA, load VA), then ``numfiles`` entries of
  28 bytes (7 DWORDs: attributes, FILETIME lo/hi, real size,
  compressed size, filename VA, load VA).  All VAs convert to file
  offsets by subtracting the load base (``physfirst``).
* Each module is described by an ``e32_rom`` header (a compacted PE
  optional header: object count, image flags, entry RVA, image base,
  subsystem versions, stack max, virtual size, 9 data directories)
  plus ``objcnt`` ``o32_rom`` section records (24 bytes each:
  vsize, rva, psize, dataptr VA, realaddr VA, flags).  Section bytes
  live at ``dataptr - load_base``.  A section whose flags have bit
  ``0x2000`` set and whose ``psize < vsize`` is compressed (CE LZX /
  CE3 BIN scheme).  ``realaddr`` may differ from ``vbase + rva`` for
  sections the kernel maps to RAM at runtime ("split address"), and
  two records may share one RVA (a writable RAM section overlaying a
  read-only XIP section).
* The rebuilt PE is a reconstruction, not the original file: the ROM
  builder strips the base-relocation table, so emitted PEs are marked
  ``IMAGE_FILE_RELOCS_STRIPPED`` unless the ROM preserved a valid
  ``.reloc`` table.  CE metadata that PE cannot express (the full
  ``o32_rom`` array, shadow sections, TOC fields) is carried in an
  appended ``.cerom`` section (magic ``'CER1'``), which standard PE
  tools ignore.

Outer containers: a ``B000FF`` record file (``.bin``) is a list of
``(base, size, checksum)`` sections assembled into one flat span; this
module parses the flat span only -- a ``.bin`` is flattened first
(see ``formats.b000ff``) and :func:`parse_emmc` does that sniffing
before the MBR attempt.  An eMMC dump is handled by
:func:`parse_emmc`, which locates the type-``0x10`` OS-image partition
in the MBR and parses it as a flat span.

This module is pure Python 3 standard library.  It contains no
device-derived data: only format knowledge and code.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

from .b000ff import B000FF_MAGIC, flatten_b000ff  # noqa: E402

__all__ = [
    "RomImageError",
    "RomHeader",
    "TocModule",
    "RomFileEntry",
    "Module",
    "RomImage",
    "Partition",
    "parse_mbr",
    "find_os_partition",
    "parse_rom_image",
    "detect_model_string",
    "parse_emmc",
    "parse_file",
]

# ---------------------------------------------------------------------------
# Constants (struct sizes from loadbin_nb0.h / romldr.h conventions)
# ---------------------------------------------------------------------------

ROMHDR_SIZE = 84
TOCENTRY_SIZE = 32
FILEENTRY_SIZE = 28
O32_SIZE = 24

ECEC_SIGNATURE = b"ECEC"          # bytes 45 43 45 43 == DWORD 0x43454345
ECEC_OFFSET = 0x40                # marker sits at physfirst + 0x40

# Model identification record (Brain XIP ROM family layout): a
# fixed-width ASCII record in the ROM header area holding the
# manufacturer, model, version and platform, e.g.
# "VENDOR  MODEL9  V123            PLATFORM9".
# Found by SCAN (never a hardcoded offset or model name) — see
# detect_model_string().
_MODEL_SCAN_WINDOW = 0x10000       # ROM header area to scan for the record
_MODEL_RUN = re.compile(rb'[A-Z0-9][A-Z0-9 \-]{31,}')
_MODEL_VERSION = re.compile(rb'V\d+$')

IMAGE_FILE_RELOCS_STRIPPED = 0x0001
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_SCN_COMPRESSED = 0x2000     # CE o32 flag: section is compressed

# IMAGE_FILE_MACHINE_* values romimage emits in ROMHDR.usCPUType.
KNOWN_MACHINES = (
    0x01C0, 0x01C2, 0x01C4, 0x014C,
    0x01A2, 0x01A3, 0x01A6,
    0x0162, 0x0166, 0x0168, 0x0169, 0x0266, 0x0366, 0x0466,
)

# CE e32 data-directory index -> PE data-directory index.
CE_TO_PE_DD = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5, 6: 6, 7: 12, 8: 14}
_DD_NAMES_SHORT = [".edata", ".idata", ".rsrc", ".pdata", ".certs",
                   ".reloc", ".debug", ".imd", ".msp"]

# .cerom section (CE ROM extension; see module docstring).
CEROM_SECTION_NAME = b".cerom\x00\x00"
CEROM_MAGIC = 0x31524543            # 'CER1' little-endian
CEROM_VERSION = 1
CEROM_HDR_SIZE = 0x18
CEROM_OBJ_SIZE = 0x2C
CEROM_TOC_SIZE = 0x24
CEROM_SECTION_FLAGS = 0x42000040    # CNT_INITIALIZED_DATA | MEM_DISCARDABLE | MEM_READ


class RomImageError(Exception):
    """The bytes are not a recognisable / supported CE ROM image."""


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Partition:
    """One MBR partition entry."""
    index: int
    type: int
    lba: int
    sectors: int

    @property
    def offset(self) -> int:
        return self.lba * 512

    @property
    def size(self) -> int:
        return self.sectors * 512


@dataclass
class RomHeader:
    dllfirst: int
    dlllast: int
    physfirst: int
    physlast: int
    nummods: int
    ram_start: int
    ram_free: int
    ram_end: int
    copy_entries: int
    copy_offset: int
    profile_len: int
    profile_offset: int
    numfiles: int
    kernel_flags: int
    fs_ram_percent: int
    drivglob_start: int
    drivglob_len: int
    cpu_type: int
    misc_flags: int
    extensions: int
    tracking_start: int
    tracking_len: int
    offset: int = 0            # file offset of the ROMHDR in the region
    ptoc_va: int = 0           # VA from the ECEC marker (0 if structural)


@dataclass
class TocModule:
    """One TOC entry: a module (executable that runs from ROM)."""
    index: int
    name: str
    attributes: int
    filetime: int              # FILETIME (100ns ticks since 1601)
    file_size: int
    e32_va: int
    o32_va: int
    load_va: int


@dataclass
class RomFileEntry:
    """One file-table entry: a non-module file stored in the ROM."""
    index: int
    name: str
    attributes: int
    filetime: int
    real_size: int
    comp_size: int
    load_va: int
    data: bytes = b""
    compressed: bool = False


@dataclass
class Module:
    """A reconstructed module: PE bytes plus its ROM origin."""
    name: str
    pe: bytes
    origin: str = "rom-toc"    # provenance tag for the provenance map
    toc_index: int = 0
    e32_va: int = 0
    o32_va: int = 0
    load_va: int = 0
    file_size: int = 0
    attributes: int = 0
    filetime: int = 0
    machine: int = 0
    image_base: int = 0
    entry_rva: int = 0
    sections: list = field(default_factory=list)  # [(name, rva, vsize, flags)]


@dataclass
class RomImage:
    """A parsed XIP ROM region: header, modules and files."""
    header: RomHeader
    load_base: int
    romhdr_offset: int
    modules: list              # list[Module]
    files: list                # list[RomFileEntry]
    copy_table: list = field(default_factory=list)  # [(src, dst, copy_len, dest_len)]
    extensions: list = field(default_factory=list)  # [(type, name, data)]
    # Model identification string from the ROM's own header record
    # (e.g. "VENDOR MODEL9 V123 PLATFORM9"), detected at parse time by
    # detect_model_string(); "" when the image carries no record.
    model: str = ""
    # Outer-container provenance (None for a flat span / eMMC dump):
    # a JSON-able dict from the container parser, e.g. the B000FF
    # summary (kind, ImageStart/ImageLength, entry point, gaps).
    container: dict | None = None
    # File offset of the XIP region start (0 for a region at file
    # offset 0 — the eMMC / flat / B000FF cases).  Nonzero for a
    # WM6-style image whose XIP partition sits after an MBR-style
    # partition table; parse_rom_image parses the region's own
    # slice, and this records where that slice came from.
    xip_file_offset: int = 0


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------

def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _read_ascii(data: bytes, off: int, maxlen: int = 256) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + maxlen)
    if end < 0:
        end = min(off + maxlen, len(data))
    return data[off:end].decode("ascii", "replace")


def _align(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


# ---------------------------------------------------------------------------
# MBR
# ---------------------------------------------------------------------------

def parse_mbr(data: bytes) -> list:
    """Parse the MBR partition table (first sector). Returns [Partition]."""
    if len(data) < 512 or data[510:512] != b"\x55\xaa":
        raise RomImageError("no valid MBR signature (55 AA) at sector 0")
    parts = []
    for i in range(4):
        e = 0x1BE + i * 16
        ptype = data[e + 4]
        lba, sectors = struct.unpack_from("<II", data, e + 8)
        if ptype == 0 or sectors == 0:
            continue
        parts.append(Partition(index=i, type=ptype, lba=lba, sectors=sectors))
    return parts


def find_os_partition(parts: list) -> Partition | None:
    """The Windows CE OS image lives in the type-0x10 partition."""
    for p in parts:
        if p.type == 0x10:
            return p
    return None


# ---------------------------------------------------------------------------
# ROMHDR location
# ---------------------------------------------------------------------------

def _find_ecec(data: bytes) -> list:
    """All ECEC markers whose pTOC VA looks like a CE kernel VA.

    Returns [(ecec_offset, ptoc_va, romhdr_offset_field)].
    """
    out = []
    pos = 0
    while True:
        idx = data.find(ECEC_SIGNATURE, pos)
        if idx < 0:
            break
        pos = idx + 4
        if idx + 12 <= len(data):
            ptoc_va, roff = struct.unpack_from("<II", data, idx + 4)
            if 0x80000000 <= ptoc_va < 0xC0000000 and 0 <= roff < 0x10000000:
                out.append((idx, ptoc_va, roff))
    return out


def _parse_romhdr(data: bytes, off: int) -> RomHeader | None:
    """Parse and validate a ROMHDR at ``off``; None when implausible."""
    if off < 0 or off + ROMHDR_SIZE > len(data):
        return None
    f = struct.unpack_from("<17I2HI2I", data, off)
    hdr = RomHeader(
        dllfirst=f[0], dlllast=f[1], physfirst=f[2], physlast=f[3],
        nummods=f[4], ram_start=f[5], ram_free=f[6], ram_end=f[7],
        copy_entries=f[8], copy_offset=f[9], profile_len=f[10],
        profile_offset=f[11], numfiles=f[12], kernel_flags=f[13],
        fs_ram_percent=f[14], drivglob_start=f[15], drivglob_len=f[16],
        cpu_type=f[17], misc_flags=f[18], extensions=f[19],
        tracking_start=f[20], tracking_len=f[21], offset=off,
    )
    if hdr.dllfirst > hdr.dlllast:
        return None
    if hdr.physfirst > hdr.physlast:
        return None
    if hdr.physlast - hdr.physfirst > 0x10000000:
        return None
    if hdr.nummods > 10000 or hdr.numfiles > 50000:
        return None
    return hdr


def _resolve_regions(data: bytes) -> list:
    """Locate every XIP region: [(hdr, romhdr_off, load_base)].

    Primary path: the ECEC marker's own fields close the loop
    (``physfirst + (romhdr_off - region_start) == pTOC``, where
    ``region_start`` is the XIP region's file offset — 0 for a
    region at file offset 0).  Fallback: a structural scan for a
    ROMHDR whose TOC resolves printable module names including
    ``nk.exe`` (pre-CE3 images carry no ECEC marker).
    """
    regions = []
    for ecec_off, ptoc_va, roff_field in _find_ecec(data):
        xip_base = max(ecec_off - ECEC_OFFSET, 0)
        candidates = []
        if roff_field:
            # The ROMHDR sits roff_field bytes past physfirst, and
            # the XIP region starts xip_base bytes into the file, so
            # its file offset is xip_base + roff_field and the load
            # base (physfirst) is pTOC - roff_field.  (For a region
            # at file offset 0 this is the old candidate: romhdr_off
            # == roff_field, load_base == pTOC - roff_field.)
            # A WM6-style image carries the XIP region at a nonzero
            # file offset (an MBR-style partition table up front,
            # the XIP partition after it); the old form
            # (load_base = pTOC - romhdr_off) silently assumed
            # xip_base == 0 and rejected such a region.
            romhdr_off = xip_base + roff_field
            candidates.append((romhdr_off, ptoc_va - roff_field))
        # Alternates when the +0x48 field is absent/zero: the externally
        # implied base, its kernel-VA mirror, and high-bit masks of pTOC.
        candidates.append((ptoc_va - xip_base, xip_base))
        mirror = xip_base | 0x80000000
        if mirror != xip_base:
            candidates.append((ptoc_va - mirror, mirror))
        for mask in (0xFF000000, 0xF0000000):
            cand_load = ptoc_va & mask
            candidates.append((ptoc_va - cand_load, cand_load))
        for romhdr_off, load_base in candidates:
            hdr = _parse_romhdr(data, romhdr_off)
            if hdr is None or not (1 <= hdr.nummods <= 4096):
                continue
            # Strong check: the ROMHDR's own physfirst must reproduce
            # pTOC — the ROMHDR sits (romhdr_off - xip_base) bytes
            # past the region start.  (For a region at file offset 0
            # this is the old check.)
            if (hdr.physfirst + (romhdr_off - xip_base)) \
                    & 0xFFFFFFFF != ptoc_va:
                continue
            hdr.ptoc_va = ptoc_va
            regions.append((hdr, romhdr_off, load_base))
            break

    if not regions:
        structural = _find_romhdr_structural(data)
        if structural is not None:
            romhdr_off, load_base, ptoc_va = structural
            hdr = _parse_romhdr(data, romhdr_off)
            if hdr is not None:
                hdr.ptoc_va = ptoc_va
                regions.append((hdr, romhdr_off, load_base))
    return regions


def _find_romhdr_structural(data: bytes):
    """Slide a validating window for a ROMHDR without an ECEC marker.

    Returns (romhdr_off, load_base, ptoc_va) or None.  A candidate is
    accepted only when the following TOC resolves to printable module
    names including ``nk.exe``.
    """
    n = len(data)
    for off in range(0, n - ROMHDR_SIZE, 4):
        physfirst = _u32(data, off + 8)
        if physfirst < 0x80000000:
            continue
        physlast = _u32(data, off + 12)
        if not (physfirst < physlast <= physfirst + 0x10000000):
            continue
        hdr = _parse_romhdr(data, off)
        if hdr is None or not (1 <= hdr.nummods <= 4096):
            continue
        load_base = hdr.physfirst
        toc_start = off + ROMHDR_SIZE
        names_ok = True
        have_nk = False
        for i in range(min(hdr.nummods, 32)):
            e = toc_start + i * TOCENTRY_SIZE
            if e + TOCENTRY_SIZE > n:
                names_ok = False
                break
            fname_va = _u32(data, e + 0x10)
            fname_off = fname_va - load_base
            if not (0 <= fname_off < n - 1):
                names_ok = False
                break
            name = _read_ascii(data, fname_off)
            if not name or any(c < 0x20 or c > 0x7E for c in name):
                names_ok = False
                break
            if name.lower() == "nk.exe":
                have_nk = True
        if names_ok and have_nk:
            return off, load_base, (load_base + off) & 0xFFFFFFFF
    return None


# ---------------------------------------------------------------------------
# e32_rom header (compacted PE optional header in ROM)
# ---------------------------------------------------------------------------
#
# Two layouts in the wild:
#   legacy    data directories at +0x20
#   extended  a 4-byte field at +0x20 (kept as the PE TimeDateStamp),
#             data directories at +0x24  (CE5+ / CE6)
# (CE 2.x layouts put the directories at +0x1C / +0x18; handled by the
# same auto-detector for completeness.)

_E32_DD_LEGACY = 0x20
_E32_DD_EXTENDED = 0x24
_E32_DD_CE2 = 0x1C
_E32_DD_CE20 = 0x18


def _parse_e32_base(data: bytes, off: int, dd_offset: int):
    if off < 0 or off + dd_offset + 72 > len(data):
        return None
    objcnt = _u16(data, off)
    imgflags = _u16(data, off + 2)
    entry_rva = _u32(data, off + 4)
    vbase = _u32(data, off + 8)
    sub_maj = _u16(data, off + 0x0C)
    sub_min = _u16(data, off + 0x0E)
    stackmax = _u32(data, off + 0x10)
    if dd_offset == _E32_DD_CE20:
        vsize = _u32(data, off + 0x10)
        stackmax = 0
        subsys = _u16(data, off + 0x14)
        sect14_rva = sect14_size = ts = 0
    elif dd_offset == _E32_DD_CE2:
        vsize = _u32(data, off + 0x14)
        subsys = _u16(data, off + 0x18)
        sect14_rva = sect14_size = ts = 0
    else:
        vsize = _u32(data, off + 0x14)
        ts = _u32(data, off + 0x20) if dd_offset == _E32_DD_EXTENDED else 0
        subsys_off = dd_offset + 72
        subsys = _u16(data, off + subsys_off) if off + subsys_off + 2 <= len(data) else 9
        sect14_rva = _u32(data, off + 0x18)
        sect14_size = _u32(data, off + 0x1C)
    ce_dds = []
    for i in range(9):
        d = off + dd_offset + i * 8
        ce_dds.append((_u32(data, d), _u32(data, d + 4)))
    return dict(objcnt=objcnt, imgflags=imgflags, entry_rva=entry_rva,
                vbase=vbase, sub_maj=sub_maj, sub_min=sub_min,
                stackmax=stackmax, vsize=vsize, timestamp=ts,
                ce_dds=ce_dds, subsystem=subsys,
                sect14_rva=sect14_rva, sect14_size=sect14_size,
                is_ce2=(dd_offset in (_E32_DD_CE2, _E32_DD_CE20)))


def _e32_layout_valid(info) -> bool:
    if info is None:
        return False
    ok_subsys = (1, 2, 3, 4, 7, 9, 10, 11) if info["is_ce2"] else (1, 2, 3, 7, 9, 10, 11)
    if info["subsystem"] not in ok_subsys:
        return False
    vsize = info["vsize"]
    if vsize == 0 or vsize > 0x10000000:
        return False
    for rva, sz in info["ce_dds"]:
        if rva and rva > vsize:
            return False
        if sz and sz > vsize:
            return False
        if rva and sz and rva + sz > vsize + 0x1000:
            return False
        # Real directories sit in their own sections, never in the header.
        if rva and rva < 0x100:
            return False
    return True


def _e32_layout_score(info) -> int:
    if info is None:
        return -1
    score = 0
    for rva, sz in info["ce_dds"]:
        if rva and (rva & 0xFFF) == 0:
            score += 2
        if rva and sz:
            score += 1
    return score


def parse_e32_auto(data: bytes, off: int):
    """Detect the e32_rom data-directory layout; (info, dd_offset) or (None, None)."""
    candidates = []
    for dd_off in (_E32_DD_EXTENDED, _E32_DD_LEGACY, _E32_DD_CE2, _E32_DD_CE20):
        info = _parse_e32_base(data, off, dd_off)
        if _e32_layout_valid(info):
            candidates.append((_e32_layout_score(info), info, dd_off))
    if not candidates:
        return None, None
    candidates.sort(key=lambda c: -c[0])
    _, info, dd_off = candidates[0]
    return info, dd_off


# ---------------------------------------------------------------------------
# CE3 BIN decompression (pure Python; used for compressed sections/files)
# ---------------------------------------------------------------------------
#
# Block format: flag byte, 8 tokens LSB-first; bit 0 = literal, 1 = match.
# Match byte t: low = t & 0xF, high = (t >> 4) & 0xF.
#   low == 1 -> short match: length 2, src = di - high - 2.
#   low == 0 -> long match: read b1, src = (b1 << 4) | high; read b2,
#               length = b2 + 17.
#   low >  1 -> medium match: read b1, src = (b1 << 4) | high; length = low + 1.
# The stream is prefixed by a 3-byte uncompressed size and a table of
# 3-byte block end-offsets (one per block, block size 4 KB / 2 KB / 1 KB).

def _ce3_block(src: bytes, dst_max: int) -> bytes:
    out = bytearray(dst_max)
    si = 0
    di = 0
    slen = len(src)
    while si < slen and di < dst_max:
        flag = src[si]
        si += 1
        for bit in range(8):
            if si >= slen or di >= dst_max:
                break
            t = src[si]
            si += 1
            if not (flag & (1 << bit)):
                out[di] = t
                di += 1
            else:
                low = t & 0xF
                high = (t >> 4) & 0xF
                if low == 1:
                    length = 2
                    src_pos = di - high - 2
                else:
                    if si >= slen:
                        return bytes(out[:di])
                    b = src[si]
                    si += 1
                    src_pos = (b << 4) | high
                    if low == 0:
                        if si >= slen:
                            return bytes(out[:di])
                        length = src[si] + 17
                        si += 1
                    else:
                        length = low + 1
                for k in range(length):
                    if di >= dst_max:
                        break
                    p = src_pos + k
                    out[di] = out[p] if 0 <= p < dst_max else 0
                    di += 1
    return bytes(out[:di])


def ce3_bin_decompress(src: bytes, out_size: int):
    """Decompress one CE3 BIN stream; None when it does not parse."""
    if len(src) < 3:
        return None
    uncomp_size = src[0] | (src[1] << 8) | (src[2] << 16)
    for block_bits in (12, 11, 10):
        num_blocks = (uncomp_size >> block_bits) + 2
        if len(src) < 3 * num_blocks:
            continue
        block_size = 1 << block_bits
        out = bytearray()
        prev_end = 3 * num_blocks
        ok = True
        for i in range(1, num_blocks):
            end = src[i * 3] | (src[i * 3 + 1] << 8) | (src[i * 3 + 2] << 16)
            if end > len(src) or end < prev_end:
                ok = False
                break
            want = min(uncomp_size - len(out), block_size)
            block_out = _ce3_block(src[prev_end:end], want)
            if len(block_out) != want:
                ok = False
                break
            out.extend(block_out)
            prev_end = end
        if ok and prev_end == len(src) and len(out) == uncomp_size:
            if len(out) < out_size:
                out.extend(b"\x00" * (out_size - len(out)))
            return bytes(out[:out_size])
    return None


def _decompress_section(src: bytes, out_size: int) -> bytes:
    """Decompress a CE ROM compressed section/file payload.

    CE4+ ROMs use LZX, which needs an external decoder; the CE3 BIN
    scheme is implemented here.  Raises RomImageError when neither
    applies so a caller never silently ships zero-filled bytes.
    """
    dec = ce3_bin_decompress(src, out_size)
    if dec is not None:
        return dec
    raise RomImageError(
        "compressed ROM payload uses the CE4+ LZX scheme, which this "
        "parser does not implement (needs an LZX decoder); refusing to "
        "emit zero-filled bytes")


# ---------------------------------------------------------------------------
# PE32 assembly from e32_rom + o32_rom
# ---------------------------------------------------------------------------

def _section_name(flags: int, rva: int, ce_dds, vsize=None) -> bytes:
    # A data directory claims the section name only when the section's
    # vsize matches the directory size (guards shared-RVA overlays).
    for idx, (dd_rva, dd_sz) in enumerate(ce_dds):
        if dd_rva == rva and dd_sz > 0:
            if vsize is not None and vsize != dd_sz:
                continue
            if idx == 2:
                return b".rsrc\x00\x00\x00"
            if idx == 3:
                return b".pdata\x00\x00"
            if idx == 5:
                return b".reloc\x00\x00"
    if flags & 0x20:
        return b".text\x00\x00\x00"
    if flags & 0x80:
        return b".bss\x00\x00\x00\x00"
    if flags & 0x40:
        return b".data\x00\x00\x00" if flags & 0x80000000 else b".rdata\x00\x00"
    return b".sec\x00\x00\x00\x00"


def _pick_primary_indices(o32_records):
    """One section per RVA group goes in the PE table: prefer psize > 0,
    ties take the lowest index.  The rest become .cerom shadows."""
    by_rva = {}
    for i, rec in enumerate(o32_records):
        by_rva.setdefault(rec[1], []).append(i)
    primaries = set()
    for rva, indices in by_rva.items():
        with_bytes = [i for i in indices if o32_records[i][2] > 0]
        primaries.add(with_bytes[0] if with_bytes else indices[0])
    return primaries


def _build_cerom_blob(o32_records, extraction_state, primary_indices, toc,
                      get_shadow_bytes):
    """Build a `.cerom` blob (layout in the module docstring).

    ``o32_records`` are the verbatim (vsize, rva, psize, dataptr,
    realaddr, flags) tuples; ``extraction_state`` parallels them with
    (flags_after_extraction, psize_after_extraction).
    """
    n = len(o32_records)
    obj_off = CEROM_HDR_SIZE
    toc_off = obj_off + n * CEROM_OBJ_SIZE
    shadow_off = toc_off + CEROM_TOC_SIZE
    shadows = {}
    cur = shadow_off
    for i, rec in enumerate(o32_records):
        if i not in primary_indices and rec[2] > 0:
            data = get_shadow_bytes(i)
            shadows[i] = (cur, data)
            cur += len(data)
    blob = bytearray(cur)
    struct.pack_into("<6I", blob, 0, CEROM_MAGIC, CEROM_VERSION,
                     CEROM_HDR_SIZE, n, CEROM_OBJ_SIZE, toc_off)
    for i, (vsize, rva, psize, dataptr, realaddr, flags) in enumerate(o32_records):
        s_off, s_size = (shadows[i][0], len(shadows[i][1])) if i in shadows else (0, 0)
        flags_ae, psize_ae = extraction_state[i]
        struct.pack_into("<11I", blob, obj_off + i * CEROM_OBJ_SIZE,
                         vsize, rva, psize, dataptr, realaddr, flags,
                         0 if i in primary_indices else 1, s_off, s_size,
                         flags_ae, psize_ae)
    struct.pack_into("<9I", blob, toc_off,
                     toc.get("e32_offset", 0), toc.get("o32_offset", 0),
                     toc.get("name_offset", 0), toc.get("load_va", 0),
                     toc.get("file_size", 0), toc.get("attributes", 0),
                     toc.get("filetime_lo", 0), toc.get("filetime_hi", 0),
                     toc.get("e32_vsize", 0))
    for i, (off, data) in shadows.items():
        blob[off:off + len(data)] = data
    return bytes(blob)


def _is_valid_reloc_blob(blob: bytes, size: int) -> bool:
    """True iff ``blob`` parses as a base-relocation table."""
    if len(blob) < 8 or size < 8:
        return False
    pos = 0
    seen = 0
    while pos + 8 <= size and pos + 8 <= len(blob):
        page_rva, block_size = struct.unpack_from("<II", blob, pos)
        if block_size < 8 or block_size % 2 or block_size > size - pos:
            return False
        if page_rva >= 0x10000000:
            return False
        pos += block_size
        seen += 1
        if seen > 4096:
            return False
    return seen > 0 and pos == size


def _existing_reloc_valid(sections, ce_dds) -> bool:
    rel_rva, rel_sz = ce_dds[5]
    if not (rel_rva and rel_sz):
        return False
    for sec in sections:
        if not sec.get("data"):
            continue
        if sec["rva"] <= rel_rva < sec["rva"] + len(sec["data"]):
            off = rel_rva - sec["rva"]
            return _is_valid_reloc_blob(sec["data"][off:off + rel_sz], rel_sz)
    return False


def _build_pe(objcnt, imgflags, entry_rva, vbase, sub_maj, sub_min,
              stackmax, vsize, timestamp, ce_dds, sections, machine,
              subsystem=9, sect14_rva=0, sect14_size=0):
    """Assemble a PE32 file from parsed e32_rom fields + section list."""
    SA = 0x1000
    FA = 0x1000 if sub_maj >= 7 else 0x200
    PE_DDS = 16
    os_maj = sub_maj if sub_maj >= 7 else 4
    os_min = sub_min if sub_maj >= 7 else 0
    dll_chars = 0x0100 if sub_maj >= 6 else 0

    dos_sz, pe_sig_sz, coff_sz, opt_sz = 64, 4, 20, 224
    hdr_raw = dos_sz + pe_sig_sz + coff_sz + opt_sz + len(sections) * 40
    hdr_aligned = _align(hdr_raw, FA)

    foff = hdr_aligned
    for s in sections:
        s["foff"] = foff
        s["raw_a"] = _align(s["raw_size"], FA) if s["raw_size"] > 0 else 0
        foff += s["raw_a"]

    if sections:
        last = sections[-1]
        size_of_image = _align(last["rva"] + last["vsize"], SA)
    else:
        size_of_image = _align(hdr_aligned, SA)

    pe = bytearray(foff)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, dos_sz)
    p = dos_sz
    pe[p:p + 4] = b"PE\x00\x00"
    p += 4
    chars = imgflags | IMAGE_FILE_EXECUTABLE_IMAGE
    struct.pack_into("<HHIIIHH", pe, p, machine, len(sections), timestamp,
                     0, 0, opt_sz, chars)
    p += coff_sz

    o = p
    code_sz = sum(s["raw_a"] for s in sections if s["flags"] & 0x20)
    idata_sz = sum(s["raw_a"] for s in sections if s["flags"] & 0x40)
    udata_sz = sum(s["vsize"] for s in sections if s["flags"] & 0x80)
    base_code = sections[0]["rva"] if sections else SA
    base_data = next((s["rva"] for s in sections if s["flags"] & 0x40), 0)

    struct.pack_into("<H", pe, o, 0x10B)                       # Magic = PE32
    struct.pack_into("<III", pe, o + 4, code_sz, idata_sz, udata_sz)
    struct.pack_into("<I", pe, o + 16, entry_rva)
    struct.pack_into("<I", pe, o + 20, base_code)
    struct.pack_into("<I", pe, o + 24, base_data)
    struct.pack_into("<I", pe, o + 28, vbase)
    struct.pack_into("<II", pe, o + 32, SA, FA)
    struct.pack_into("<HH", pe, o + 40, os_maj, os_min)
    struct.pack_into("<HH", pe, o + 48, sub_maj, sub_min)
    struct.pack_into("<II", pe, o + 56, size_of_image, hdr_aligned)
    struct.pack_into("<H", pe, o + 68, subsystem)
    struct.pack_into("<H", pe, o + 70, dll_chars)
    struct.pack_into("<I", pe, o + 72, stackmax)
    struct.pack_into("<I", pe, o + 76, 0x1000)                 # StackCommit
    struct.pack_into("<I", pe, o + 80, 0x100000)               # HeapReserve
    struct.pack_into("<I", pe, o + 84, 0x1000)                 # HeapCommit
    struct.pack_into("<I", pe, o + 92, PE_DDS)

    dd_base = o + 96
    for ce_i, (dd_rva, dd_sz) in enumerate(ce_dds):
        pe_i = CE_TO_PE_DD.get(ce_i)
        if pe_i is not None and dd_rva:
            struct.pack_into("<II", pe, dd_base + pe_i * 8, dd_rva, dd_sz)
    if sect14_rva:
        struct.pack_into("<II", pe, dd_base + 14 * 8, sect14_rva, sect14_size)
    p += opt_sz

    for i, s in enumerate(sections):
        h = p + i * 40
        pe[h:h + 8] = s["name"][:8].ljust(8, b"\x00")
        struct.pack_into("<IIIIII", pe, h + 8, s["vsize"], s["rva"],
                         s["raw_a"], s["foff"], 0, 0)
        struct.pack_into("<HH", pe, h + 32, 0, 0)
        struct.pack_into("<I", pe, h + 36, s["flags"] & ~0x2002)

    for s in sections:
        if s["data"]:
            pe[s["foff"]:s["foff"] + len(s["data"])] = s["data"]
    return bytes(pe)


def _populate_iat_directory(pe_data: bytes) -> bytes:
    """Populate DataDirectory[12] (IAT) from the import-descriptor walk.

    In a CE ROM the IAT is already bound (entries hold absolute kernel
    addresses, not hint/name pointers).  This only fills in the
    directory entry covering the union of the FirstThunk arrays; the
    IAT bytes themselves are left exactly as the ROM had them, so an
    import reader uses the ILT/descriptors as usual.
    """
    if not pe_data or len(pe_data) < 0x80:
        return pe_data
    pe = bytearray(pe_data)
    pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
    if pe_off + 24 > len(pe) or pe[pe_off:pe_off + 4] != b"PE\x00\x00":
        return pe_data
    num_sec = struct.unpack_from("<H", pe, pe_off + 6)[0]
    opt_off = pe_off + 24
    opt_sz = struct.unpack_from("<H", pe, pe_off + 20)[0]
    dd_base = opt_off + 96
    if dd_base + 16 > len(pe):
        return pe_data
    imp_rva, imp_sz = struct.unpack_from("<II", pe, dd_base + 8)
    if imp_rva == 0 or imp_sz == 0:
        return pe_data
    sec_off = opt_off + opt_sz
    sec_map = []
    for i in range(num_sec):
        h = sec_off + i * 40
        s_vsize, s_rva, s_rawsz, s_rawptr = struct.unpack_from("<IIII", pe, h + 8)
        sec_map.append((s_rva, max(s_vsize, s_rawsz), s_rawptr))

    def rva_to_foff(rva):
        for s_rva, s_sz, s_foff in sec_map:
            if s_rva <= rva < s_rva + s_sz:
                return s_foff + (rva - s_rva)
        return -1

    imp_foff = rva_to_foff(imp_rva)
    if imp_foff < 0:
        return pe_data
    pos = imp_foff
    iat_min_rva = None
    iat_max_end = 0
    while pos + 20 <= len(pe):
        ilt_rva, _ts, _fwd, _name_rva, iat_rva = struct.unpack_from("<IIIII", pe, pos)
        if ilt_rva == 0 and iat_rva == 0:
            break
        pos += 20
        if ilt_rva == 0 or iat_rva == 0:
            continue
        ilt_foff = rva_to_foff(ilt_rva)
        iat_foff = rva_to_foff(iat_rva)
        if ilt_foff < 0 or iat_foff < 0:
            continue
        i = 0
        while True:
            if ilt_foff + i * 4 + 4 > len(pe) or iat_foff + i * 4 + 4 > len(pe):
                break
            val = struct.unpack_from("<I", pe, ilt_foff + i * 4)[0]
            i += 1
            if val == 0:
                break
        if i > 0:
            if iat_min_rva is None or iat_rva < iat_min_rva:
                iat_min_rva = iat_rva
            iat_max_end = max(iat_max_end, iat_rva + i * 4)
    if iat_min_rva is not None and iat_max_end > iat_min_rva:
        struct.pack_into("<II", pe, dd_base + 12 * 8,
                         iat_min_rva, iat_max_end - iat_min_rva)
    return bytes(pe)


# ---------------------------------------------------------------------------
# Module reconstruction
# ---------------------------------------------------------------------------

def _read_xip_sections(data: bytes, load_base: int, o32_off: int, n: int,
                       ce_dds, vbase: int):
    """Decode ``n`` o32_rom records at file offset ``o32_off``.

    Returns (sections, realaddr_map).  ``realaddr_map`` tracks
    split-address sections (``realaddr != vbase + rva``).
    """
    sections = []
    realaddr_map = []
    for s in range(n):
        so = o32_off + s * O32_SIZE
        sv, sr, sp, sd, sa, sf = struct.unpack_from("<6I", data, so)
        raw = b""
        if sp > 0 and sd >= load_base:
            d = sd - load_base
            if 0 <= d and d + sp <= len(data):
                raw = bytes(data[d:d + sp])
                if (sf & IMAGE_SCN_COMPRESSED) and sp < sv and raw:
                    raw = _decompress_section(raw, sv)
        sections.append(dict(
            name=_section_name(sf, sr, ce_dds, vsize=sv),
            vsize=sv, rva=sr, raw_size=len(raw) if raw else sp,
            flags=sf, data=raw))
        if sa != 0 and sa != vbase + sr:
            realaddr_map.append((sr, sa, sv))
    return sections, realaddr_map


def _add_dd_sections(data: bytes, load_base: int, sections, ce_dds, vbase: int):
    """Add synthetic sections for data directories no section covers.

    Bytes are fetched from the flat image at ``vbase + dd_rva``; when
    they are not available the directory entry is cleared so PE tools
    do not follow a dangling pointer.
    """
    SA = 0x1000
    for dd_i in range(len(ce_dds)):
        dd_rva, dd_sz = ce_dds[dd_i]
        if dd_rva == 0 or dd_sz == 0:
            continue
        covered = any(sec["rva"] <= dd_rva < sec["rva"] + max(sec["vsize"], sec["raw_size"])
                      for sec in sections)
        if covered:
            continue
        dd_flat = vbase + dd_rva - load_base
        if 0 <= dd_flat and dd_flat + dd_sz <= len(data):
            dd_data = bytes(data[dd_flat:dd_flat + dd_sz])
            sec_rva = _align(dd_rva, SA)
            if dd_rva % SA != 0:
                pad = dd_rva - sec_rva
                dd_data = b"\x00" * pad + dd_data
                sec_rva = dd_rva - pad
            sname = _DD_NAMES_SHORT[dd_i] if dd_i < len(_DD_NAMES_SHORT) else f".dd{dd_i}"
            sections.append(dict(
                name=sname.encode("ascii").ljust(8, b"\x00")[:8],
                vsize=_align(len(dd_data), SA),
                rva=sec_rva,
                raw_size=len(dd_data),
                flags=0x40000040,  # CNT_INITIALIZED_DATA | MEM_READ
                data=dd_data))
        else:
            ce_dds[dd_i] = (0, 0)


def reconstruct_module(data: bytes, load_base: int, toc: TocModule,
                       machine: int) -> Module | None:
    """Rebuild one module's PE from its e32_rom / o32_rom records."""
    e32_off = toc.e32_va - load_base
    o32_off = toc.o32_va - load_base
    if not (0 <= e32_off < len(data)) or not (0 <= o32_off < len(data)):
        return None
    info, _dd_off = parse_e32_auto(data, e32_off)
    if info is None:
        return None
    n = info["objcnt"]
    if o32_off + n * O32_SIZE > len(data):
        return None
    vbase = info["vbase"]
    ce_dds = list(info["ce_dds"])
    imgflags = info["imgflags"]

    o32_records = [struct.unpack_from("<6I", data, o32_off + s * O32_SIZE)
                   for s in range(n)]
    primary_indices = _pick_primary_indices(o32_records)
    has_shared_rva = len(set(o[1] for o in o32_records)) != len(o32_records)
    has_split_addr = any(sa != 0 and sa != vbase + sr
                         for _sv, sr, _sp, _sd, sa, _sf in o32_records)
    needs_cerom = has_shared_rva or has_split_addr

    sections, _realaddr_map = _read_xip_sections(
        data, load_base, o32_off, n, info["ce_dds"], vbase)
    _add_dd_sections(data, load_base, sections, ce_dds, vbase)

    # One section per RVA group in the visible PE table; the rest are
    # shadows carried in .cerom.  Entries past ``n`` are synthetic
    # data-directory sections and always stay.
    pe_sections = [sections[i] for i in range(n) if i in primary_indices]
    pe_sections.extend(sections[n:])
    sections = pe_sections

    reloc_is_ground_truth = _existing_reloc_valid(sections, ce_dds)
    if not reloc_is_ground_truth:
        sections = [s for s in sections
                    if not s.get("name", b"").startswith(b".reloc")]
        ce_dds[5] = (0, 0)
        imgflags |= IMAGE_FILE_RELOCS_STRIPPED

    toc_dict = dict(
        e32_offset=toc.e32_va, o32_offset=toc.o32_va,
        name_offset=getattr(toc, "_fname_va", 0),
        load_va=toc.load_va, file_size=toc.file_size,
        attributes=toc.attributes,
        filetime_lo=toc.filetime & 0xFFFFFFFF,
        filetime_hi=(toc.filetime >> 32) & 0xFFFFFFFF,
        e32_vsize=info["vsize"],
    )

    if needs_cerom:
        def get_shadow_bytes(i, _data=data, _lb=load_base):
            sv, _sr, sp, sd, _sa, sf = o32_records[i]
            if sp == 0:
                return b""
            d = sd - _lb
            if d < 0 or d + sp > len(_data):
                return b""
            raw = bytes(_data[d:d + sp])
            if (sf & IMAGE_SCN_COMPRESSED) and sp < sv and raw:
                raw = _decompress_section(raw, sv)
            return raw

        extraction_state = [
            ((sf & ~IMAGE_SCN_COMPRESSED, sv) if (sf & IMAGE_SCN_COMPRESSED) and sp < sv
             else (sf, sp))
            for sv, _sr, sp, _sd, _sa, sf in o32_records
        ]
        cerom_blob = _build_cerom_blob(o32_records, extraction_state,
                                       primary_indices, toc_dict,
                                       get_shadow_bytes)
    else:
        cerom_blob = _build_cerom_blob([], [], set(), toc_dict, lambda i: b"")

    # Append .cerom past the highest section.
    SA = 0x1000
    sections.sort(key=lambda s: s["rva"])
    if sections:
        last = sections[-1]
        cerom_rva = _align(last["rva"] + max(last["vsize"], last["raw_size"]), SA)
    else:
        cerom_rva = SA
    sections.append(dict(
        name=CEROM_SECTION_NAME,
        vsize=len(cerom_blob),
        rva=cerom_rva,
        raw_size=len(cerom_blob),
        flags=CEROM_SECTION_FLAGS,
        data=cerom_blob,
    ))
    sections.sort(key=lambda s: s["rva"])

    pe_data = _build_pe(n, imgflags, info["entry_rva"], vbase,
                        info["sub_maj"], info["sub_min"], info["stackmax"],
                        info["vsize"], info["timestamp"], ce_dds,
                        sections, machine, info.get("subsystem", 9),
                        info.get("sect14_rva", 0), info.get("sect14_size", 0))
    if not pe_data:
        return None
    pe_data = _populate_iat_directory(pe_data)
    return Module(
        name=toc.name, pe=pe_data, toc_index=toc.index,
        e32_va=toc.e32_va, o32_va=toc.o32_va, load_va=toc.load_va,
        file_size=toc.file_size, attributes=toc.attributes,
        filetime=toc.filetime, machine=machine, image_base=vbase,
        entry_rva=info["entry_rva"],
        sections=[(s["name"].rstrip(b"\x00").decode("ascii", "replace"),
                   s["rva"], s["vsize"], s["flags"]) for s in sections],
    )


def _parse_copy_table(data: bytes, load_base: int, copy_va: int, n_entries: int):
    if not copy_va or not n_entries or n_entries > 4096:
        return []
    base_off = copy_va - load_base
    if base_off < 0 or base_off + n_entries * 16 > len(data):
        return []
    return [struct.unpack_from("<4I", data, base_off + i * 16)
            for i in range(n_entries)]


def _parse_extensions(data: bytes, load_base: int, head_va: int):
    """Walk the ROMPID extension chain (20-byte nodes); [] when absent."""
    chain = []
    seen = set()
    node_va = head_va
    while node_va and node_va not in seen and len(chain) < 64:
        seen.add(node_va)
        node_off = node_va - load_base
        if not (0 <= node_off and node_off + 20 <= len(data)):
            break
        type_, next_va, pdata_va, length, name_va = struct.unpack_from("<5I", data, node_off)
        if length > 0x10000000:
            break
        if type_ == 0 and length == 0 and name_va == 0 and pdata_va == 0:
            break
        name = ""
        if name_va:
            name_off = name_va - load_base
            if 0 <= name_off < len(data) - 1:
                name = _read_ascii(data, name_off)
        blob = b""
        if length and pdata_va:
            pdata_off = pdata_va - load_base
            if 0 <= pdata_off and pdata_off + length <= len(data):
                blob = bytes(data[pdata_off:pdata_off + length])
        chain.append((type_, name, blob))
        node_va = next_va
    return chain


def detect_model_string(data: bytes) -> str:
    """Model identification string from the ROM's own header record.

    The Brain XIP ROM family carries a fixed-width ASCII record in
    the ROM header area holding manufacturer, model, version and
    platform (e.g. "VENDOR  MODEL9  V123            PLATFORM9").
    Found by SCAN, never by a hardcoded offset or model name: the
    first run of uppercase/digits/spaces/dashes (>= 32 chars) in the
    header area that splits into >= 3 fields with a version field
    (``V`` + digits).  Returns the fields joined with single spaces
    (e.g. "VENDOR MODEL9 V123 PLATFORM9"), or "" when the image carries
    no such record.  Family-level format knowledge only — the
    returned string comes from the input image at runtime.
    """
    for m in _MODEL_RUN.finditer(data[:_MODEL_SCAN_WINDOW]):
        fields = m.group(0).split()
        if len(fields) >= 3 and any(_MODEL_VERSION.match(f)
                                    for f in fields):
            return b' '.join(fields).decode('ascii')
    return ''


def parse_rom_image(data: bytes, machine_override: int | None = None) -> RomImage:
    """Parse a flat XIP ROM region (bytes) into header, modules, files.

    Raises RomImageError when no XIP region is found.  When the XIP
    region starts at a nonzero offset in ``data`` (a WM6-style image
    with an MBR-style partition table up front), the region's own
    slice is parsed and the offset is recorded as
    ``RomImage.xip_file_offset``.
    """
    regions = _resolve_regions(data)
    if not regions:
        raise RomImageError("no XIP region found (no ECEC marker resolves "
                            "to a valid ROMHDR, structural scan failed)")
    hdr, romhdr_off, load_base = regions[0]
    # The XIP region may start at a nonzero file offset (a WM6-style
    # image: an MBR-style partition table up front, the XIP
    # partition after it).  Every VA→offset conversion below assumes
    # the region starts at file offset 0, so parse the region's own
    # slice instead.  xip_base = romhdr_off - (pTOC - physfirst):
    # the ROMHDR sits (pTOC - physfirst) bytes past the region
    # start.  For a region at file offset 0 this is 0 and nothing
    # changes; the structural-scan path also yields 0 (its pTOC is
    # load_base + romhdr_off with load_base == physfirst).  A
    # negative value would contradict the ECEC invariant the region
    # just passed, so it is refused loudly rather than parsed.
    if hdr.ptoc_va:
        xip_base = romhdr_off - (hdr.ptoc_va - hdr.physfirst)
        if xip_base > 0:
            sub = parse_rom_image(data[xip_base:], machine_override)
            sub.xip_file_offset = xip_base
            return sub
        if xip_base < 0:
            raise RomImageError(
                "ROMHDR location is inconsistent with its ECEC "
                "marker (the XIP region would start at a negative "
                "file offset) — refusing to parse")
    machine = machine_override
    if machine is None:
        if hdr.cpu_type in KNOWN_MACHINES:
            machine = hdr.cpu_type
        else:
            raise RomImageError(
                f"ROMHDR usCPUType 0x{hdr.cpu_type:04X} names no known CPU; "
                "pass machine_override (an IMAGE_FILE_MACHINE value)")

    toc_start = romhdr_off + ROMHDR_SIZE
    files_start = toc_start + hdr.nummods * TOCENTRY_SIZE
    if files_start + hdr.numfiles * FILEENTRY_SIZE > len(data):
        raise RomImageError("TOC/file table runs past the end of the image")

    toc_modules = []
    for i in range(hdr.nummods):
        off = toc_start + i * TOCENTRY_SIZE
        attrs, ft_lo, ft_hi, fsize, fname_va, e32_va, o32_va, loadoff = \
            struct.unpack_from("<8I", data, off)
        name = _read_ascii(data, fname_va - load_base) or f"mod_{i}"
        m = TocModule(index=i, name=name, attributes=attrs,
                      filetime=(ft_hi << 32) | ft_lo, file_size=fsize,
                      e32_va=e32_va, o32_va=o32_va, load_va=loadoff)
        m._fname_va = fname_va  # noqa: SLF001  (kept for the .cerom TOC block)
        toc_modules.append(m)

    modules = []
    for toc in toc_modules:
        mod = reconstruct_module(data, load_base, toc, machine)
        if mod is None:
            raise RomImageError(
                f"module {toc.name!r} (TOC #{toc.index}) failed to reconstruct")
        modules.append(mod)

    files = []
    for i in range(hdr.numfiles):
        off = files_start + i * FILEENTRY_SIZE
        attrs, ft_lo, ft_hi, real_size, comp_size, fname_va, loadoff = \
            struct.unpack_from("<7I", data, off)
        name = _read_ascii(data, fname_va - load_base) or f"file_{i}"
        load_foff = loadoff - load_base
        raw = b""
        compressed = comp_size < real_size
        if 0 <= load_foff < len(data) and comp_size > 0:
            raw = bytes(data[load_foff:load_foff + comp_size])
            if compressed:
                raw = _decompress_section(raw, real_size)
        files.append(RomFileEntry(
            index=i, name=name, attributes=attrs,
            filetime=(ft_hi << 32) | ft_lo, real_size=real_size,
            comp_size=comp_size, load_va=loadoff, data=raw,
            compressed=compressed))

    return RomImage(
        header=hdr, load_base=load_base, romhdr_offset=romhdr_off,
        modules=modules, files=files,
        copy_table=_parse_copy_table(data, load_base, hdr.copy_offset,
                                     hdr.copy_entries),
        extensions=_parse_extensions(data, load_base, hdr.extensions),
        model=detect_model_string(data),
    )


# ---------------------------------------------------------------------------
# eMMC entry points
# ---------------------------------------------------------------------------

# Largest file the no-MBR fallback in parse_emmc() will load whole
# into memory as a flat ROM image.  A flat .nb0 is tens of MB; a
# multi-GB dump with no MBR (raw NAND dump, damaged MBR) must be
# rejected, not slurped into RAM.
_FLAT_FALLBACK_MAX_BYTES = 512 << 20


def parse_emmc(path: str, machine_override: int | None = None) -> RomImage:
    """Parse the OS image out of an eMMC dump (MBR -> type-0x10 partition).

    A B000FF record file (``.bin``) is sniffed by magic at offset 0
    *before* the MBR attempt, flattened to its raw XIP span, and
    parsed as a flat ROM image; the container facts (entry point,
    gaps, checksum scheme) are attached to the result as
    ``RomImage.container``.  Falls back to treating the whole file as
    a flat ROM image when it carries no MBR / no type-0x10 partition
    and is small enough to load whole (see _FLAT_FALLBACK_MAX_BYTES).
    """
    with open(path, "rb") as f:
        f.seek(0)
        head = f.read(512)
        if head.startswith(B000FF_MAGIC):
            # B000FF container: unwrap, then parse the flat span the
            # existing XIP parser already handles.  Only the first
            # XIP region is parsed (parse_rom_image's contract); the
            # count is recorded so the policy stays visible.
            f.seek(0)
            flat, container = flatten_b000ff(f.read())
            rom = parse_rom_image(flat, machine_override)
            rom.container = container.summary(
                xip_regions=len(_resolve_regions(flat)))
            return rom
        try:
            parts = parse_mbr(head)
        except RomImageError:
            parts = []
        os_part = find_os_partition(parts)
        if os_part is not None:
            # Read only the OS-image partition, never the whole dump.
            f.seek(os_part.offset)
            region = f.read(os_part.size)
            return parse_rom_image(region, machine_override)
        # No MBR / no type-0x10 partition: treat the whole file as a
        # flat ROM image — but only for small files such as .nb0.  A
        # multi-GB dump with no MBR (a raw NAND dump, or a damaged
        # MBR) must not be loaded whole into RAM: refuse and say how
        # to proceed instead.
        f.seek(0, 2)
        size = f.tell()
        if size > _FLAT_FALLBACK_MAX_BYTES:
            raise RomImageError(
                f"image has no MBR / type-0x10 OS partition and is "
                f"{size} bytes, over the {_FLAT_FALLBACK_MAX_BYTES}-byte "
                "flat-ROM fallback limit — refusing to load it whole "
                "into memory; extract the OS-image partition (or pass "
                "the flat .nb0) instead")
        f.seek(0)
        return parse_rom_image(f.read(), machine_override)


def parse_file(path: str, machine_override: int | None = None) -> RomImage:
    """Parse a file that is itself a flat ROM image (e.g. a ``.nb0``)."""
    with open(path, "rb") as f:
        return parse_rom_image(f.read(), machine_override)


# ---------------------------------------------------------------------------
# CLI (summary / extraction helper)
# ---------------------------------------------------------------------------

def _cli(argv=None):
    import argparse
    import os
    ap = argparse.ArgumentParser(
        description="Parse a Windows CE XIP ROM image (flat region or eMMC dump).")
    ap.add_argument("image", help="eMMC dump or flat ROM image file")
    ap.add_argument("--out", help="extract modules/files into this directory")
    ap.add_argument("--list", action="store_true", help="list module/file names")
    ap.add_argument("--machine", type=lambda x: int(x, 0),
                    help="IMAGE_FILE_MACHINE override (e.g. 0x1C2)")
    args = ap.parse_args(argv)

    try:
        rom = parse_emmc(args.image, args.machine)
    except RomImageError as exc:
        print(f"error: {exc}")
        return 1
    h = rom.header
    print(f"XIP region: load_base=0x{rom.load_base:08X} "
          f"physfirst=0x{h.physfirst:08X} physlast=0x{h.physlast:08X}")
    print(f"ROMHDR @ file offset 0x{rom.romhdr_offset:X}  "
          f"cpu=0x{h.cpu_type:04X}  dlls 0x{h.dllfirst:08X}..0x{h.dlllast:08X}")
    print(f"RAM 0x{h.ram_start:08X}..0x{h.ram_end:08X}  "
          f"copy_entries={h.copy_entries}  extensions={len(rom.extensions)}")
    print(f"modules: {len(rom.modules)}  files: {len(rom.files)}")
    if args.list:
        for m in rom.modules:
            print(f"  MOD  {m.name}")
        for fl in rom.files:
            print(f"  FILE {fl.name}  ({fl.real_size} bytes"
                  f"{', compressed' if fl.compressed else ''})")
    if args.out:
        mod_dir = os.path.join(args.out, "modules")
        file_dir = os.path.join(args.out, "files")
        os.makedirs(mod_dir, exist_ok=True)
        os.makedirs(file_dir, exist_ok=True)
        for m in rom.modules:
            safe = m.name.replace("\\", "_").replace("/", "_")
            with open(os.path.join(mod_dir, safe), "wb") as f:
                f.write(m.pe)
        for fl in rom.files:
            safe = fl.name.replace("\\", "_").replace("/", "_")
            with open(os.path.join(file_dir, safe), "wb") as f:
                f.write(fl.data)
        print(f"wrote {len(rom.modules)} modules + {len(rom.files)} files to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
