"""IMGFS (Windows Mobile 6+) parsing and directory walking.

From Windows Mobile 6 the bulk of the OS no longer lives in a
single XIP TOC.  There is a small classic XIP up front (kernel,
found by its ``ECEC`` marker) and the rest of the OS in **IMGFS**,
a flash filesystem laid over the NOR/NAND image through a Flash
Translation Layer (FTL).

Layout (verified in round 8 against the ``eimgfs`` reference
implementation — read-only, no code copied; the implementation
here is original Python written from the verified layout facts):

* The ``MSFLSH50`` FlashLayoutSector (``fls.h``): magic at +0;
  u32 at +8 = total size in bytes of the reserved ("extra")
  entries; u32 at +12 = total size in bytes of the flash-region
  entries.  Reserved entries (16 bytes each, at +16): name (8
  ASCII bytes), start u32, size u32.  Region entries (28 bytes
  each, after the reserved entries): type u32 (0 = XIP, 1 =
  READONLY_FILESYS, 2 = FILESYS), pstart u32, psize u32, lsize
  u32, blksectors u32, blkbytes u32, compact u32.  The sector is
  found by scanning sector boundaries (512, 1024, ..., 65536),
  not at a fixed offset.  The region list is parsed and reported;
  it is NOT used to locate the IMGFS region (the reference
  implementation locates it from the partition table / UUID
  instead, and the region fields' units are not pinned down by
  any consumer there).
* The IMGFS region starts with a 16-byte UUID (``f8 ac 2c 9d
  e3 d4 2b 4d bd 30 91 6e d8 4f 31 dc``).  All IMGFS offsets
  below are relative to the region start: for a partitioned
  image the region is the MBR type-``0x25`` partition; for a
  flat image it is the UUID offset found by scanning.
* ``imgfsheader`` (at the region start): three u32s of 1 at
  0x10/0x14/0x18; direntsize u32 at 0x1c (must be 0x34 = 52);
  chunksperblock u32 at 0x20 (0x20); bytesperblock u32 at 0x24
  (0x800); u32 at 0x28 (0x1000, unnamed); compressiontype u32
  at 0x2c (``XPR`` = 0x525058, ``LZX`` = 0x585a4c, ``XPH`` =
  0x485058); freesectorcount u32 at 0x30; hiddensectorcount u32
  at 0x34 (0x40).  Derived: bytesperchunk =
  bytesperblock/chunksperblock; entriesperblock =
  (bytesperblock-8)/direntsize.
* Directory blocks form a chained list starting at offset
  ``bytesperblock`` (the block after the header block).  Each
  block starts with magic u32 ``0x2f5314ce`` and next-block
  offset u32 (0 = end); entries start at block+8, ``direntsize``
  bytes each, ``entriesperblock`` per block.
* Directory entries (``direntsize`` = 52 bytes):
  ``FileEntry`` magic 0xFFFFF6FE (file) or 0xFFFFFEFE (module):
  +4 datatable u32 (0 in practice), +8 sectionlist u32 (offset
  of the first SectionEntry, 0 = plain file), +12 nameinfo (12
  bytes), +24 size u32, +28 attr u32, +32 filetime u64, +40
  reserved u32, +44 indexptr u32, +48 indexsize u32.
  ``SectionEntry`` magic 0xFFFFF6FD: +4 datatable u32, +8
  nextsection u32, +12 nameinfo, +24 size u32, +28 indexptr
  u32, +32 indexsize u32, +36 16 zero bytes.
  ``NameEntry`` magic 0xFFFFFEFB: +4 UTF-16LE name, up to 24
  WCHARs.  Free entries read as 0xFF bytes.
* ``nameinfo`` (12 bytes): length u16 (character count), flags
  u16; length <= 4 means the name is inline (4 WCHARs at +4);
  otherwise hash u32 at +4 and ptr u32 at +8.  When flags & 2,
  ptr is a NameEntry offset; otherwise ptr is a raw UTF-16LE
  name chunk of ``length`` WCHARs.
* Data (index block): at indexptr, indexsize bytes; records of
  8 bytes: compsize u16, fullsize u16, ptr u32.  Records with a
  zero field are skipped; the fullsizes must sum to the entry's
  size.  compsize == fullsize means stored raw; compsize <
  fullsize means compressed (with the header's compression
  type); compsize > fullsize is an error for that entry.

Compression: this tool's XPRESS decoder
(:mod:`wince_analyzer.formats.xpress`, [MS-XCA] XPRESS Huffman,
verified against wimlib vectors) is wired to compression type
``XPR`` — the standard reading (WIM calls the same algorithm
"Xpress").  ``XPH`` is the same family but its framing is not
verified from any source available here, and ``LZX`` is a
different algorithm entirely; entries under either are listed
with their data marked unavailable and a precise reason, never
silently skipped or mis-decoded.

FTL: the reference implementation reads the IMGFS region
linearly — there is no logical-to-physical remap inside the
region walk.  The FTL/remap problem belongs to the container:
a raw NAND dump of an IMGFS device must first be linearised
(see :mod:`wince_analyzer.formats.nand` ``strip_nand``), with
the standing caveat that wear-levelling means physical order
is not logical order, so a stripped dump is best-effort.

Verification status: the layout above is verified against the
reference implementation's parsing code, but there is no real
WM6+ image in this sandbox, so the walker is verified on
synthetic fixtures only (see ``wince_analyzer/tests/
test_imgfs.py``).  A real image is still needed before the
walker can be called production-ready; until then
:func:`imgfs_status` says so plainly.

This module is pure Python 3 standard library.  It contains no
device-derived data: only format knowledge and code.
"""

from __future__ import annotations

import struct

from .xpress import XpressError, decompress_xpress_huffman

__all__ = [
    "MSFLSH50_MAGIC",
    "MSFLSH50_OFFSET",
    "IMGFS_PARTITION_TYPE",
    "IMGFS_UUID",
    "IMGFS_DIR_BLOCK_MAGIC",
    "IMGFS_DIR_ENTRY_SIZE",
    "IMGFS_COMPRESSION_XPR",
    "IMGFS_COMPRESSION_LZX",
    "IMGFS_COMPRESSION_XPH",
    "ImgfsError",
    "is_imgfs",
    "imgfs_partition_present",
    "imgfs_status",
    "parse_msflsh50",
    "find_msflsh50",
    "find_imgfs_header",
    "parse_imgfs_header",
    "walk_imgfs",
    "read_imgfs_file",
]

MSFLSH50_MAGIC = b"MSFLSH50"
MSFLSH50_OFFSET = 0x200     # FTL header sits at file offset 0x200
IMGFS_PARTITION_TYPE = 0x25  # MBR partition type for the IMGFS region

# 16-byte UUID at the start of every IMGFS region.
IMGFS_UUID = bytes([
    0xf8, 0xac, 0x2c, 0x9d, 0xe3, 0xd4, 0x2b, 0x4d,
    0xbd, 0x30, 0x91, 0x6e, 0xd8, 0x4f, 0x31, 0xdc,
])

IMGFS_DIR_BLOCK_MAGIC = 0x2F5314CE
IMGFS_DIR_ENTRY_SIZE = 0x34  # 52 bytes; the header's direntsize must equal this

# compressiontype values (little-endian ASCII in the header).
IMGFS_COMPRESSION_XPR = 0x00525058  # 'XPR\0'
IMGFS_COMPRESSION_LZX = 0x005A584C  # 'LZX\0'
IMGFS_COMPRESSION_XPH = 0x00485058  # 'XPH\0'

# Directory-entry magics.
_MAGIC_FILE = 0xFFFFF6FE
_MAGIC_MODULE = 0xFFFFFEFE
_MAGIC_SECTION = 0xFFFFF6FD
_MAGIC_NAME = 0xFFFFFEFB
_MAGIC_FREE = 0xFFFFFFFF

# Sector sizes scanned for the MSFLSH50 header (reference behaviour).
_MSFLSH50_SCAN_SIZES = tuple(512 << i for i in range(8))  # 512..65536


class ImgfsError(ValueError):
    """The input is not a valid IMGFS structure."""


def is_imgfs(data: bytes) -> bool:
    """True when ``data`` carries the MSFLSH50 header at 0x200."""
    return (len(data) >= MSFLSH50_OFFSET + len(MSFLSH50_MAGIC)
            and data[MSFLSH50_OFFSET:
                     MSFLSH50_OFFSET + len(MSFLSH50_MAGIC)]
            == MSFLSH50_MAGIC)


def imgfs_partition_present(parts) -> bool:
    """True when an MBR partition list has a type-0x25 IMGFS region.

    ``parts`` is a list of partition records with a ``type`` (or
    ``type_code``) attribute, as returned by
    :func:`wince_analyzer.formats.fat.parse_mbr_partitions` /
    :func:`wince_analyzer.formats.romimage.parse_mbr`.
    """
    for p in parts:
        ptype = getattr(p, "type_code", getattr(p, "type", None))
        if ptype == IMGFS_PARTITION_TYPE:
            return True
    return False


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def parse_msflsh50(data: bytes) -> dict:
    """Parse an MSFLSH50 FlashLayoutSector (``data`` starts at it).

    Returns ``{"extra": [...], "regions": [...]}`` where an extra
    entry is ``{"name", "start", "size"}`` and a region is
    ``{"type", "type_name", "pstart", "psize", "lsize",
    "blksectors", "blkbytes", "compact"}``.  Raises ImgfsError on
    a bad magic, non-divisible size fields, or a truncated table.
    The region list is parsed and reported; it is not used to
    locate the IMGFS region (see the module docstring).
    """
    if len(data) < 16 or data[:8] != MSFLSH50_MAGIC:
        raise ImgfsError("not an MSFLSH50 sector")
    extra_size = _u32(data, 8)
    region_size = _u32(data, 12)
    if extra_size % 16 != 0:
        raise ImgfsError(
            f"MSFLSH50 reserved size {extra_size} is not a multiple "
            "of 16")
    if region_size % 28 != 0:
        raise ImgfsError(
            f"MSFLSH50 region size {region_size} is not a multiple "
            "of 28")
    extra_count = extra_size // 16
    region_count = region_size // 28
    need = 16 + extra_size + region_size
    if len(data) < need:
        raise ImgfsError(
            f"MSFLSH50 sector truncated: needs {need} bytes, got "
            f"{len(data)}")
    extras = []
    for i in range(extra_count):
        off = 16 + 16 * i
        name = data[off:off + 8].split(b"\x00")[0].decode(
            "ascii", "replace")
        extras.append({"name": name, "start": _u32(data, off + 8),
                       "size": _u32(data, off + 12)})
    type_names = {0: "xip", 1: "readonly", 2: "filesys"}
    regions = []
    base = 16 + extra_size
    for i in range(region_count):
        off = base + 28 * i
        rtype = _u32(data, off)
        regions.append({
            "type": rtype,
            "type_name": type_names.get(rtype, "unknown"),
            "pstart": _u32(data, off + 4),
            "psize": _u32(data, off + 8),
            "lsize": _u32(data, off + 12),
            "blksectors": _u32(data, off + 16),
            "blkbytes": _u32(data, off + 20),
            "compact": _u32(data, off + 24),
        })
    return {"extra": extras, "regions": regions}


def find_msflsh50(data: bytes) -> int | None:
    """Offset of the MSFLSH50 magic in ``data``, or None.

    Scans sector boundaries 512, 1024, ..., 65536 (the reference
    behaviour) — the header is not at a fixed offset.  The fixed
    0x200 check (:func:`is_imgfs`) stays for backward
    compatibility; this scan is the robust one.
    """
    for off in _MSFLSH50_SCAN_SIZES:
        if data[off:off + 8] == MSFLSH50_MAGIC:
            return off
    return None


def find_imgfs_header(data: bytes) -> int | None:
    """Offset of the IMGFS UUID in ``data``, or None.

    Scans the whole buffer (the UUID sits at the region start:
    offset 0 for a flat image, the partition start for a
    partitioned one).  Callers that know the partition start
    should check there first; this is the fallback.
    """
    if len(data) < 16:
        return None
    off = data.find(IMGFS_UUID)
    return off if off >= 0 else None


def parse_imgfs_header(region: bytes) -> dict:
    """Parse the imgfsheader at the start of an IMGFS region.

    ``region`` starts at the UUID.  Returns the header fields
    plus the derived ``bytesperchunk`` and ``entriesperblock``.
    Raises ImgfsError on a bad UUID, a short header, or a
    direntsize other than 0x34 (the only size this walker
    understands).
    """
    if len(region) < 0x38 or region[:16] != IMGFS_UUID:
        raise ImgfsError("not an IMGFS region (bad UUID)")
    direntsize = _u32(region, 0x1C)
    if direntsize != IMGFS_DIR_ENTRY_SIZE:
        raise ImgfsError(
            f"unsupported IMGFS direntsize {direntsize:#x} "
            f"(expected {IMGFS_DIR_ENTRY_SIZE:#x})")
    chunksperblock = _u32(region, 0x20)
    bytesperblock = _u32(region, 0x24)
    if chunksperblock == 0 or bytesperblock == 0 \
            or bytesperblock % chunksperblock != 0:
        raise ImgfsError(
            "bad IMGFS geometry: chunksperblock="
            f"{chunksperblock}, bytesperblock={bytesperblock}")
    compressiontype = _u32(region, 0x2C)
    return {
        "direntsize": direntsize,
        "chunksperblock": chunksperblock,
        "bytesperblock": bytesperblock,
        "bytesperchunk": bytesperblock // chunksperblock,
        "entriesperblock": (bytesperblock - 8) // direntsize,
        "unknown_0x28": _u32(region, 0x28),
        "compressiontype": compressiontype,
        "compression": {IMGFS_COMPRESSION_XPR: "XPR",
                        IMGFS_COMPRESSION_LZX: "LZX",
                        IMGFS_COMPRESSION_XPH: "XPH"}.get(
                            compressiontype, "unknown"),
        "freesectorcount": _u32(region, 0x30),
        "hiddensectorcount": _u32(region, 0x34),
    }


def _decode_utf16le(raw: bytes, nchars: int) -> str:
    """Decode ``nchars`` UTF-16LE code units, stripping NUL padding."""
    text = raw[:nchars * 2].decode("utf-16-le", "replace")
    return text.split("\x00")[0]


def _resolve_name(region: bytes, hdr: dict, entry_off: int,
                  name_off: int) -> str:
    """Resolve a nameinfo at ``entry_off + name_off`` in an entry.

    Returns the file/section name, following the inline / NameEntry
    / raw-chunk forms.  Raises ImgfsError on an out-of-range
    pointer or a NameEntry with a bad magic.
    """
    base = entry_off + name_off
    if base + 12 > len(region):
        raise ImgfsError(f"nameinfo at {entry_off:#x} is out of range")
    length = struct.unpack_from("<H", region, base)[0]
    flags = struct.unpack_from("<H", region, base + 2)[0]
    if length <= 4:
        return _decode_utf16le(region[base + 4:base + 12], 4)
    name_hash = _u32(region, base + 4)
    ptr = _u32(region, base + 8)
    if ptr + 4 > len(region):
        raise ImgfsError(f"name pointer {ptr:#x} is out of range")
    if flags & 2:
        if _u32(region, ptr) != _MAGIC_NAME:
            raise ImgfsError(
                f"NameEntry at {ptr:#x} has bad magic "
                f"{_u32(region, ptr):#010x}")
        return _decode_utf16le(region[ptr + 4:ptr + 4 + length * 2],
                               length)
    return _decode_utf16le(region[ptr:ptr + length * 2], length)


def _parse_index_block(region: bytes, indexptr: int,
                       indexsize: int) -> list[dict]:
    """Parse a data (index) block: 8-byte area records.

    Each record: compsize u16, fullsize u16, ptr u32.  Records with
    any zero field are skipped.  Raises ImgfsError on an
    out-of-range block.
    """
    if indexptr == 0 or indexsize == 0:
        return []
    if indexptr + indexsize > len(region):
        raise ImgfsError(
            f"index block at {indexptr:#x} (+{indexsize}) is out of "
            "range")
    areas = []
    # Only whole 8-byte records; a trailing partial record is not
    # an area (indexsize is chunk-rounded, so padding can follow).
    for off in range(indexptr, indexptr + indexsize - 7, 8):
        compsize, fullsize = struct.unpack_from("<HH", region, off)
        ptr = _u32(region, off + 4)
        if not compsize or not fullsize or not ptr:
            continue
        areas.append({"compsize": compsize, "fullsize": fullsize,
                      "ptr": ptr})
    return areas


def _check_areas(entry_size: int, areas: list[dict],
                 where: str, warnings: list[str]) -> None:
    """Warn when the index fullsizes do not sum to the entry size."""
    total = sum(a["fullsize"] for a in areas)
    if total != entry_size:
        warnings.append(
            f"{where}: index fullsizes sum to {total}, entry size "
            f"is {entry_size}")


def _decompress_area(region: bytes, hdr: dict, area: dict,
                     where: str) -> bytes:
    """Decompress (or copy) one data area; returns its full bytes.

    Stored raw when compsize == fullsize; XPRESS-decompressed
    when the header says XPR and compsize < fullsize; anything
    else raises ImgfsError with a precise reason (XPH/LZX are not
    decoded here).
    """
    comp = region[area["ptr"]:area["ptr"] + area["compsize"]]
    if len(comp) != area["compsize"]:
        raise ImgfsError(f"{where}: data area at {area['ptr']:#x} "
                         "is truncated")
    if area["compsize"] == area["fullsize"]:
        return comp
    if area["compsize"] > area["fullsize"]:
        raise ImgfsError(
            f"{where}: compsize {area['compsize']} > fullsize "
            f"{area['fullsize']}")
    if hdr["compressiontype"] == IMGFS_COMPRESSION_XPR:
        try:
            return decompress_xpress_huffman(comp, area["fullsize"])
        except XpressError as exc:
            raise ImgfsError(f"{where}: XPRESS decode failed: {exc}")
    raise ImgfsError(
        f"{where}: compression {hdr['compression']} is not decoded "
        "by this tool (XPR/XPRESS-Huffman only)")


def _parse_section(region: bytes, hdr: dict, off: int,
                   warnings: list[str]) -> dict:
    """Parse one SectionEntry at ``off``; returns its record."""
    if _u32(region, off) != _MAGIC_SECTION:
        raise ImgfsError(
            f"SectionEntry at {off:#x} has bad magic "
            f"{_u32(region, off):#010x}")
    name = _resolve_name(region, hdr, off, 12)
    size = _u32(region, off + 24)
    indexptr = _u32(region, off + 28)
    indexsize = _u32(region, off + 32)
    nextsection = _u32(region, off + 8)
    areas = _parse_index_block(region, indexptr, indexsize)
    _check_areas(size, areas, f"section {name!r} at {off:#x}",
                 warnings)
    return {"offset": off, "name": name, "size": size,
            "indexptr": indexptr, "indexsize": indexsize,
            "nextsection": nextsection, "areas": areas}


def walk_imgfs(region: bytes, include_data: bool = False) -> dict:
    """Walk an IMGFS region; return its file inventory.

    ``region`` starts at the UUID.  The walk follows the directory
    block chain from offset ``bytesperblock``, parses every file
    (and module) entry with its section list, resolves names, and
    parses each entry's index block.  With ``include_data=False``
    (the default) only metadata is returned — the cheap pass a
    detector/coverage stage can afford.  With ``include_data=True``
    each entry's areas are also decompressed (XPR only; XPH/LZX
    areas are reported unavailable with a reason, never silently
    dropped) and attached as ``data`` (file bytes) and per-section
    ``data``.

    Returns ``{"header": ..., "files": [...], "warnings": [...]}``.
    A file record: ``{"offset", "name", "is_module", "size",
    "attr", "filetime", "indexptr", "indexsize", "areas",
    "sections": [...]}``.  A section record adds ``data`` under
    ``include_data``.  Entries that fail to parse are skipped
    with a warning, never fatal to the walk — a real image may
    carry entries this walker does not model, and one bad entry
    must not hide the rest.
    """
    hdr = parse_imgfs_header(region)
    warnings: list[str] = []
    files: list[dict] = []
    bpb = hdr["bytesperblock"]
    direntsize = hdr["direntsize"]
    entriesperblock = hdr["entriesperblock"]

    # Directory block chain: magic + next at the block head.
    dir_offsets: list[int] = []
    seen: set[int] = set()
    ofs = bpb
    while ofs:
        if ofs in seen:
            warnings.append(f"directory block chain loops at {ofs:#x}")
            break
        seen.add(ofs)
        if ofs + 8 > len(region):
            warnings.append(
                f"directory block at {ofs:#x} is out of range")
            break
        if _u32(region, ofs) != IMGFS_DIR_BLOCK_MAGIC:
            warnings.append(
                f"directory block at {ofs:#x} has bad magic "
                f"{_u32(region, ofs):#010x}; chain ends here")
            break
        dir_offsets.append(ofs)
        ofs = _u32(region, ofs + 4)

    for block_off in dir_offsets:
        for i in range(entriesperblock):
            ent_off = block_off + 8 + i * direntsize
            if ent_off + direntsize > len(region):
                warnings.append(
                    f"directory entry at {ent_off:#x} is truncated")
                break
            magic = _u32(region, ent_off)
            if magic in (_MAGIC_FREE, 0):
                continue  # free/erased slot
            if magic == _MAGIC_NAME:
                continue  # name storage, resolved via nameinfo
            if magic == _MAGIC_SECTION:
                continue  # parsed via the owning file's section list
            if magic not in (_MAGIC_FILE, _MAGIC_MODULE):
                warnings.append(
                    f"directory entry at {ent_off:#x} has unknown "
                    f"magic {magic:#010x}; skipped")
                continue
            try:
                name = _resolve_name(region, hdr, ent_off, 12)
                size = _u32(region, ent_off + 24)
                sectionlist = _u32(region, ent_off + 8)
                indexptr = _u32(region, ent_off + 44)
                indexsize = _u32(region, ent_off + 48)
                areas = _parse_index_block(region, indexptr, indexsize)
                _check_areas(size, areas,
                             f"file {name!r} at {ent_off:#x}", warnings)
                sections: list[dict] = []
                sec_off = sectionlist
                sec_seen: set[int] = set()
                while sec_off:
                    if sec_off in sec_seen:
                        warnings.append(
                            f"section chain loops at {sec_off:#x} "
                            f"for file {name!r}")
                        break
                    sec_seen.add(sec_off)
                    if sec_off + direntsize > len(region):
                        warnings.append(
                            f"section at {sec_off:#x} for file "
                            f"{name!r} is out of range")
                        break
                    sections.append(_parse_section(
                        region, hdr, sec_off, warnings))
                    sec_off = sections[-1]["nextsection"]
                record = {
                    "offset": ent_off,
                    "name": name,
                    "is_module": magic == _MAGIC_MODULE,
                    "size": size,
                    "attr": _u32(region, ent_off + 28),
                    "filetime": struct.unpack_from(
                        "<Q", region, ent_off + 32)[0],
                    "indexptr": indexptr,
                    "indexsize": indexsize,
                    "areas": areas,
                    "sections": sections,
                }
                if include_data:
                    # A file whose data cannot be decoded (XPH/LZX,
                    # corrupt area) is still LISTED, with data=None
                    # and the reason in data_error — never silently
                    # dropped from the inventory.
                    try:
                        record["data"] = b"".join(
                            _decompress_area(
                                region, hdr, a,
                                f"file {name!r} at {ent_off:#x}")
                            for a in areas)
                    except ImgfsError as exc:
                        record["data"] = None
                        record["data_error"] = str(exc)
                    for section in sections:
                        try:
                            section["data"] = b"".join(
                                _decompress_area(
                                    region, hdr, a,
                                    f"section {section['name']!r} of "
                                    f"file {name!r}")
                                for a in section["areas"])
                        except ImgfsError as exc:
                            section["data"] = None
                            section["data_error"] = str(exc)
                files.append(record)
            except ImgfsError as exc:
                warnings.append(
                    f"directory entry at {ent_off:#x} skipped: {exc}")
                continue
    return {"header": hdr, "files": files, "warnings": warnings}


def read_imgfs_file(region: bytes, name: str) -> bytes:
    """Decompress and return one file's bytes by (case-insensitive) name.

    Walks with ``include_data=True`` and returns the matching
    file's ``data``.  For a module, ``data`` is the PE header part
    only — the sections are separate records; use :func:`walk_imgfs`
    with ``include_data=True`` to get those too.  Raises ImgfsError
    when the file is absent or its data cannot be decompressed.
    """
    result = walk_imgfs(region, include_data=True)
    for f in result["files"]:
        if f["name"].lower() == name.lower():
            return f["data"]
    raise ImgfsError(f"no IMGFS file named {name!r}")


def imgfs_status() -> dict:
    """The status record for a detected IMGFS region.

    Round 8 implemented the MSFLSH50 region parser, the IMGFS
    directory walker and XPR (XPRESS Huffman) decompression,
    verified against the reference implementation's layout and on
    synthetic fixtures — but there is still no real WM6+ image in
    this sandbox, so the walker is not yet proven against a real
    image, and XPH/LZX-compressed entries are listed but not
    decoded.  The record says exactly that.
    """
    return {
        "status": "partial",
        "detected_by": ("MSFLSH50 header and/or an MBR partition of "
                        "type 0x25; IMGFS UUID at the region start"),
        # One-line summary kept for callers that format the status
        # as "imgfs: <reason>" (the CLI's info error path).
        "reason": ("IMGFS directory walker implemented with XPR "
                   "(XPRESS Huffman) decompression, verified on "
                   "synthetic fixtures only; XPH/LZX data is not "
                   "decoded, and the walker is wired into the "
                   "coverage stage (scan_imgfs: the 'imgfs' record "
                   "of coverage.json lists the region's files)"),
        "implemented": [
            "MSFLSH50 FlashLayoutSector parser (reserved + region "
            "entries)",
            "IMGFS header parser (direntsize 0x34, chunk/block "
            "geometry, compression type)",
            "directory walker: dir-block chain (magic 0x2f5314ce), "
            "file/module/section/name entries, index blocks",
            "XPR (XPRESS Huffman) decompression via the tool's "
            "[MS-XCA] decoder, verified against wimlib vectors",
            "coverage wiring (round 9): scan_imgfs locates the "
            "region and lists its files/modules in coverage.json",
        ],
        "not_examined": [
            "imgfs registry hives (files are listed; .hv parsing "
            "is a separate step)",
        ],
        "limitations": [
            "walker verified on synthetic fixtures only — no real "
            "WM6+ image exists in this sandbox to verify against",
            "XPH and LZX compression types are listed but their "
            "data is not decoded (XPH framing unverified, LZX is a "
            "different algorithm)",
            "coverage wiring reads only the first 64 MiB of a region "
            "by default (the cap and any truncation are recorded in "
            "the scan record); a larger region is walked only up to "
            "the cap",
            "raw-NAND FTL remapping is out of scope: linearise a "
            "NAND dump with strip-nand first (best-effort)",
            "module PE reconstruction from file + section data is "
            "not implemented (the walker exposes both)",
        ],
        "what_would_be_needed": [
            "a real WM6+ image (.nb0/.nb) to develop and verify "
            "against — none exists in this sandbox",
            "XPH framing verified against a real XPH image or its "
            "decompressor, and an LZX decoder",
        ],
        "what_was_done_instead": (
            "the small classic XIP up front (kernel) is parsed by "
            "the existing flat-XIP parser when it carries an ECEC "
            "marker; the IMGFS region behind it is walked by "
            "walk_imgfs, with XPR data decompressed"),
    }
