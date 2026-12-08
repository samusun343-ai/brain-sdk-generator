"""Shared PE32 parser (Windows CE / Win32 PE files).

Used by the SDK generator (export tables are the primary source of
truth for the kit, DESIGN.md §6) and by the signature-inference
engine, which imports this module too.  Keep the API clean and
documented; this file is written ONCE, here.

Parsing rules (PE specification, public format knowledge):
- DOS header ``MZ`` + ``e_lfanew`` -> COFF header -> PE32 optional
  header (magic 0x10B).  PE32+ (0x20B) is rejected: WinCE modules
  are PE32.
- Sections map RVAs to file offsets via (VirtualAddress, SizeOfRawData,
  PointerToRawData); ``VirtualSize`` is used only as a fallback when
  raw size is 0.
- Export directory (data directory 0): ``NumberOfFunctions`` is the
  SIZE OF THE EXPORT ADDRESS TABLE, not an export count.  **An EAT
  slot whose RVA is 0 is a gap in the ordinal range, NOT an export**
  (corrected counting rule, logs/format-discovery.md coordinator
  note).  A real export is a non-zero EAT slot only.  Named exports
  come from the name-pointer / ordinal tables; an export with no
  name is ordinal-only.  An RVA inside the export directory's own
  range is a forwarder: the bytes there are the ASCII target
  ``DLL.Name`` / ``DLL.#ordinal``.
- Import directory (data directory 1): thunks are read from the
  Import Lookup Table; a thunk with the high bit set is an ordinal
  import, otherwise the hint/name RVA points at a hint/name entry.
- Resources (dir 2) and debug (dir 6) presence are reported only as
  booleans / directory ranges; the parser does not walk resource
  trees.

CLEAN-SOURCE RULE: this module contains only format knowledge and
code.  No file names, hashes or binary fragments from any device
image appear here.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

__all__ = [
    "PEError",
    "Export",
    "Import",
    "Section",
    "PEFile",
    "parse_pe",
    "parse_pe_file",
    "machine_name",
]

IMAGE_FILE_MACHINE_THUMB = 0x01C2
IMAGE_FILE_MACHINE_ARM = 0x01C0
IMAGE_FILE_MACHINE_ARMNT = 0x01C4
IMAGE_FILE_MACHINE_I386 = 0x014C

# IMAGE_FILE_MACHINE value -> COFF name (generic PE knowledge, not
# device data). Used to label a parsed cpu_type in profile.txt
# instead of hardcoding one machine's name.
MACHINE_NAMES = {
    0x014C: "IMAGE_FILE_MACHINE_I386",
    0x0162: "IMAGE_FILE_MACHINE_R3000",
    0x0166: "IMAGE_FILE_MACHINE_R4000",
    0x0168: "IMAGE_FILE_MACHINE_R10000",
    0x0169: "IMAGE_FILE_MACHINE_WCEMIPSV2",
    0x01A2: "IMAGE_FILE_MACHINE_SH3",
    0x01A3: "IMAGE_FILE_MACHINE_SH3DSP",
    0x01A6: "IMAGE_FILE_MACHINE_SH4",
    0x01C0: "IMAGE_FILE_MACHINE_ARM",
    0x01C2: "IMAGE_FILE_MACHINE_THUMB",
    0x01C4: "IMAGE_FILE_MACHINE_ARMNT",
    0x0266: "IMAGE_FILE_MACHINE_MIPS16",
    0x0366: "IMAGE_FILE_MACHINE_MIPSFPU",
    0x0466: "IMAGE_FILE_MACHINE_MIPSFPU16",
}


def machine_name(machine: int) -> str:
    """COFF name for a machine value, or the hex value when unknown."""
    return MACHINE_NAMES.get(machine, f"0x{machine:04X}")

PE32_MAGIC = 0x10B
_DD_EXPORT = 0
_DD_IMPORT = 1
_DD_RESOURCE = 2
_DD_DEBUG = 6
_DD_IAT = 12


class PEError(ValueError):
    """Raised when bytes are not a parseable PE32 image."""


@dataclass
class Export:
    """One real export: a NON-ZERO EAT slot (holes excluded)."""

    ordinal: int                 # absolute ordinal (base + index)
    name: str | None             # None for ordinal-only exports
    rva: int                     # function RVA (or forwarder-string RVA)
    forwarder: str | None = None  # "DLL.Name" / "DLL.#n" when forwarded

    @property
    def is_forwarder(self) -> bool:
        return self.forwarder is not None

    @property
    def is_named(self) -> bool:
        return self.name is not None


@dataclass
class Import:
    """One imported function (by name or by ordinal)."""

    dll: str
    name: str | None             # None for ordinal imports
    ordinal: int | None          # None for name imports
    hint: int = 0


@dataclass
class Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    raw_offset: int
    characteristics: int


@dataclass
class PEFile:
    """Parsed PE32 image."""

    machine: int
    characteristics: int
    timestamp: int
    image_base: int
    entry_rva: int
    subsystem: int
    # Optional-header version fields (PE32, from the optional header):
    # the subsystem version is the OS version the module was linked
    # against (e.g. 6.0 for WinCE 6.0 modules); the image version is
    # the module's own version (usually 0.0). Both are runtime facts
    # from the input image — the kit's profile.txt derives its OS /
    # build lines from the modal values across the ROM modules.
    subsystem_major: int = 0
    subsystem_minor: int = 0
    image_major: int = 0
    image_minor: int = 0
    sections: list[Section] = field(default_factory=list)
    exports: list[Export] = field(default_factory=list)
    export_base: int = 1         # ordinal base from the export directory
    export_dll_name: str = ""
    imports: list[Import] = field(default_factory=list)
    has_resources: bool = False
    has_debug: bool = False
    data_directories: list[tuple[int, int]] = field(default_factory=list)

    # -- derived counts (holes already excluded at parse time) --------
    @property
    def export_count(self) -> int:
        return len(self.exports)

    @property
    def named_count(self) -> int:
        return sum(1 for e in self.exports if e.name is not None)

    @property
    def ordinal_only_count(self) -> int:
        return sum(1 for e in self.exports if e.name is None)

    @property
    def forwarder_count(self) -> int:
        return sum(1 for e in self.exports if e.forwarder is not None)

    def rva_to_offset(self, rva: int) -> int | None:
        """File offset for an RVA, or None if unmapped."""
        for s in self.sections:
            span = max(s.raw_size, s.virtual_size)
            if s.virtual_address <= rva < s.virtual_address + span:
                return s.raw_offset + (rva - s.virtual_address)
        return None

    def read_at_rva(self, data: bytes, rva: int, size: int) -> bytes:
        off = self.rva_to_offset(rva)
        if off is None:
            raise PEError(f"RVA {rva:#x} not mapped to any section")
        return data[off:off + size]

    def read_cstring_at_rva(self, data: bytes, rva: int,
                            maxlen: int = 512) -> str:
        off = self.rva_to_offset(rva)
        if off is None:
            raise PEError(f"RVA {rva:#x} not mapped to any section")
        end = data.find(b"\x00", off, off + maxlen)
        if end < 0:
            raise PEError(f"unterminated string at RVA {rva:#x}")
        return data[off:end].decode("ascii", "replace")


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def parse_pe(data: bytes) -> PEFile:
    """Parse PE32 bytes.  Raises :class:`PEError` on malformed input."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PEError("not a PE file (missing MZ signature)")
    pe_off = _u32(data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise PEError("not a PE file (missing PE signature)")
    coff = pe_off + 4
    machine = _u16(data, coff)
    n_sections = _u16(data, coff + 2)
    timestamp = _u32(data, coff + 4)
    characteristics = _u16(data, coff + 18)
    opt_size = _u16(data, coff + 16)
    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 96:
        raise PEError("truncated optional header")
    if _u16(data, opt) != PE32_MAGIC:
        raise PEError("not a PE32 image (optional-header magic "
                      f"{_u16(data, opt):#x}; PE32+ is not a WinCE module)")

    entry_rva = _u32(data, opt + 16)
    image_base = _u32(data, opt + 28)
    image_major = _u16(data, opt + 44)
    image_minor = _u16(data, opt + 46)
    subsystem_major = _u16(data, opt + 48)
    subsystem_minor = _u16(data, opt + 50)
    subsystem = _u16(data, opt + 68)
    n_dirs = _u32(data, opt + 92)
    dd_off = opt + 96
    directories: list[tuple[int, int]] = []
    for i in range(min(n_dirs, 16)):
        if dd_off + 8 * i + 8 > len(data):
            break
        directories.append((_u32(data, dd_off + 8 * i),
                            _u32(data, dd_off + 8 * i + 4)))
    while len(directories) < 16:
        directories.append((0, 0))

    sec_off = opt + opt_size
    sections: list[Section] = []
    for i in range(n_sections):
        o = sec_off + 40 * i
        if o + 40 > len(data):
            raise PEError("truncated section table")
        name = data[o:o + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vsize, vaddr, raw_size, raw_off = struct.unpack_from("<IIII", data, o + 8)
        chars = _u32(data, o + 36)
        sections.append(Section(name, vaddr, vsize, raw_size, raw_off, chars))

    pe = PEFile(machine=machine, characteristics=characteristics,
                timestamp=timestamp, image_base=image_base,
                entry_rva=entry_rva, subsystem=subsystem,
                subsystem_major=subsystem_major,
                subsystem_minor=subsystem_minor,
                image_major=image_major, image_minor=image_minor,
                sections=sections, data_directories=directories,
                has_resources=directories[_DD_RESOURCE] != (0, 0),
                has_debug=directories[_DD_DEBUG] != (0, 0))
    _parse_exports(data, pe)
    _parse_imports(data, pe)
    return pe


def _parse_exports(data: bytes, pe: PEFile) -> None:
    """Fill ``pe.exports``.  Only non-zero EAT slots are exports."""
    exp_rva, exp_size = pe.data_directories[_DD_EXPORT]
    if exp_rva == 0:
        return
    off = pe.rva_to_offset(exp_rva)
    if off is None:
        raise PEError("export directory RVA not mapped")
    if off + 40 > len(data):
        raise PEError("truncated export directory")
    (_flags, _ts, _maj, _min, dll_name_rva, base, n_funcs,
     n_names, eat_rva, enpt_rva, eot_rva) = struct.unpack_from(
        "<IIHHIIIIIII", data, off)
    pe.export_base = base
    try:
        pe.export_dll_name = pe.read_cstring_at_rva(data, dll_name_rva)
    except PEError:
        pe.export_dll_name = ""

    # Name -> EAT index (via the ordinal table).
    name_by_index: dict[int, str] = {}
    for i in range(n_names):
        name_rva = _u32(data, pe.rva_to_offset(enpt_rva) + 4 * i)
        ord_idx = _u16(data, pe.rva_to_offset(eot_rva) + 2 * i)
        name_by_index[ord_idx] = pe.read_cstring_at_rva(data, name_rva)

    for i in range(n_funcs):
        eat_off = pe.rva_to_offset(eat_rva)
        if eat_off is None:
            break
        rva = _u32(data, eat_off + 4 * i)
        if rva == 0:
            continue  # HOLE in the ordinal range: not an export.
        forwarder = None
        if exp_rva <= rva < exp_rva + exp_size:
            # RVA points inside the export directory: forwarder string.
            try:
                forwarder = pe.read_cstring_at_rva(data, rva)
            except PEError:
                forwarder = ""
        pe.exports.append(Export(ordinal=base + i,
                                 name=name_by_index.get(i),
                                 rva=rva, forwarder=forwarder))
    pe.exports.sort(key=lambda e: e.ordinal)


def _parse_imports(data: bytes, pe: PEFile) -> None:
    """Fill ``pe.imports`` from the import directory + ILT."""
    imp_rva, _imp_size = pe.data_directories[_DD_IMPORT]
    if imp_rva == 0:
        return
    off = pe.rva_to_offset(imp_rva)
    if off is None:
        return
    idx = 0
    while True:
        d_off = off + 20 * idx
        if d_off + 20 > len(data):
            break
        ilt_rva, _ts, _fwd, dll_rva, _iat_rva = struct.unpack_from(
            "<IIIII", data, d_off)
        idx += 1
        if ilt_rva == 0 and dll_rva == 0:
            break  # null descriptor terminates the table
        try:
            dll = pe.read_cstring_at_rva(data, dll_rva)
        except PEError:
            continue
        thunk_off = pe.rva_to_offset(ilt_rva)
        if thunk_off is None:
            continue
        j = 0
        while True:
            t_off = thunk_off + 4 * j
            if t_off + 4 > len(data):
                break
            thunk = _u32(data, t_off)
            j += 1
            if thunk == 0:
                break
            if thunk & 0x80000000:
                pe.imports.append(Import(dll=dll, name=None,
                                         ordinal=thunk & 0xFFFF))
            else:
                hn_off = pe.rva_to_offset(thunk & 0x7FFFFFFF)
                if hn_off is None or hn_off + 2 > len(data):
                    continue
                hint = _u16(data, hn_off)
                end = data.find(b"\x00", hn_off + 2, hn_off + 258)
                if end < 0:
                    continue
                name = data[hn_off + 2:end].decode("ascii", "replace")
                pe.imports.append(Import(dll=dll, name=name,
                                         ordinal=None, hint=hint))


def parse_pe_file(path: str) -> PEFile:
    """Parse a PE32 file from disk."""
    with open(path, "rb") as f:
        return parse_pe(f.read())
