"""B000FF record-file (``.bin``) container parser — flatten to a flat XIP ROM span.

Format (public knowledge: Microsoft Platform Builder output, as
documented by the CERF ROM-containers reference and the
``extract-wince-rom`` tool):

::

    BIN_HEADER (15 bytes)
      char[7]  Signature   "B000FF\\n"
      DWORD    ImageStart  lowest address (LE)
      DWORD    ImageLength span = highest address - lowest + 1 (LE)
    BIN_BLOCK x N, each followed by its data
      DWORD    Address   where the block is flashed (LE)
      DWORD    Size      block byte count (LE)
      DWORD    Checksum  (LE; semantics disputed — see below)
      bytes    Size bytes of raw data
    terminator block: Address == 0, Size == kernel entry point,
      Checksum == 0 (mandatory, last record)

Flattening allocates a buffer of ``ImageLength`` bytes and copies
each block's data to ``Address - ImageStart``.  Blocks may be
missing (unused flash areas are skipped): the flattened buffer's
gaps are *unknown* bytes, not zeros — erased flash reads back
``0xFF`` — so gaps are filled with ``0xFF`` and recorded in the
container's provenance, never silently zero-filled.

Checksum semantics are disputed between sources (the srec manpage
says a simple sum of unsigned bytes into a 32-bit accumulator; the
XDA B000FF thread says CRC32), so a checksum mismatch is a warning,
never a reason to refuse an otherwise well-formed file.  Both
schemes are computed per block and the container records which
scheme (if any) the file is consistent with.

A B000FF file can carry several XIP regions; this module only
unwraps the container.  The existing flat XIP parser
(:func:`wince_analyzer.formats.romimage.parse_rom_image`) takes the
first region; the container summary records how many XIP regions
the flattened span contains so that policy stays visible.

This module is pure Python 3 standard library.  It contains no
device-derived data: only format knowledge and code.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

__all__ = [
    "B000FF_MAGIC",
    "B000FFError",
    "B000FFBlock",
    "B000FFContainer",
    "is_b000ff",
    "parse_b000ff",
    "flatten_b000ff",
]

B000FF_MAGIC = b"B000FF\n"
HEADER_SIZE = 15            # 7-byte signature + ImageStart + ImageLength
BLOCK_HEADER_SIZE = 12      # Address + Size + Checksum
GAP_FILL = 0xFF             # erased flash reads back 0xFF
MAX_IMAGE_LENGTH = 0x10000000   # 256 MiB, same bound as the ROMHDR span


class B000FFError(Exception):
    """The bytes are not a well-formed B000FF record file."""


@dataclass
class B000FFBlock:
    """One data record: an address, a size, a checksum, and its bytes."""
    address: int
    size: int
    checksum: int
    data: bytes = b""
    checksum_bytesum_ok: bool = False   # sum(data) mod 2**32 == checksum
    checksum_crc32_ok: bool = False     # zlib.crc32(data) == checksum

    @property
    def end(self) -> int:
        """First address past this block."""
        return self.address + self.size


@dataclass
class B000FFContainer:
    """A parsed B000FF container (header + records + provenance)."""
    image_start: int
    image_length: int
    entry_point: int
    blocks: list = field(default_factory=list)   # list[B000FFBlock]
    gaps: list = field(default_factory=list)     # [(start, end)] absolute
    checksum_scheme: str = "unverified"
    checksum_warnings: list = field(default_factory=list)  # [str]
    trailing_padding: int = 0    # zero bytes after the terminator, if any

    @property
    def image_end(self) -> int:
        """First address past the declared span."""
        return self.image_start + self.image_length

    def summary(self, xip_regions: int | None = None) -> dict:
        """JSON-able provenance record for parse.json / the kit."""
        out = {
            "kind": "b000ff",
            "image_start": hex(self.image_start),
            "image_length": self.image_length,
            "image_end": hex(self.image_end),
            "entry_point": hex(self.entry_point),
            "blocks": [{"address": hex(b.address), "size": b.size}
                       for b in self.blocks],
            "gaps": [{"start": hex(s), "end": hex(e), "size": e - s}
                     for s, e in self.gaps],
            "gap_fill": hex(GAP_FILL),
            "checksum_scheme": self.checksum_scheme,
            "checksum_warnings": list(self.checksum_warnings),
            "trailing_padding": self.trailing_padding,
        }
        if xip_regions is not None:
            out["xip_regions"] = xip_regions
        return out


def is_b000ff(data: bytes) -> bool:
    """True when ``data`` starts with the B000FF signature."""
    return data[:len(B000FF_MAGIC)] == B000FF_MAGIC


def _checksum_bytesum(data: bytes) -> int:
    return sum(data) & 0xFFFFFFFF


def parse_b000ff(data: bytes) -> B000FFContainer:
    """Parse a B000FF record file; returns the container.

    Raises B000FFError on a malformed file (bad magic, truncated
    record, block outside the declared span, overlapping blocks, no
    terminator, trailing non-zero bytes).  Checksum mismatches and
    span-coverage shortfalls are warnings on the container, never
    errors.
    """
    if len(data) < HEADER_SIZE or not is_b000ff(data):
        raise B000FFError("not a B000FF container (no 'B000FF\\n' magic "
                          "at offset 0)")
    image_start, image_length = struct.unpack_from("<II", data, 7)
    if image_length == 0:
        raise B000FFError("B000FF ImageLength is 0")
    if image_length > MAX_IMAGE_LENGTH:
        raise B000FFError(
            f"B000FF ImageLength 0x{image_length:X} exceeds the "
            f"0x{MAX_IMAGE_LENGTH:X} sanity cap — refusing to allocate "
            "the flattened buffer")

    blocks: list[B000FFBlock] = []
    warnings: list[str] = []
    entry_point = 0
    pos = HEADER_SIZE
    seen_terminator = False
    trailing_padding = 0
    while pos < len(data):
        if pos + BLOCK_HEADER_SIZE > len(data):
            raise B000FFError(
                f"truncated B000FF record header at offset 0x{pos:X}")
        address, size, checksum = struct.unpack_from("<III", data, pos)
        pos += BLOCK_HEADER_SIZE
        if address == 0:
            # Terminator: Size is the kernel entry point, Checksum is 0.
            entry_point = size
            if checksum != 0:
                warnings.append(
                    f"terminator checksum is 0x{checksum:08X}, expected 0")
            seen_terminator = True
            break
        if size == 0:
            raise B000FFError(
                f"B000FF block at 0x{address:08X} has size 0")
        if address < image_start or address + size > image_start + image_length:
            raise B000FFError(
                f"B000FF block at 0x{address:08X} (+0x{size:X}) lies "
                f"outside the declared span 0x{image_start:08X}.."
                f"0x{image_start + image_length:08X}")
        if pos + size > len(data):
            raise B000FFError(
                f"truncated B000FF block at 0x{address:08X}: "
                f"0x{size:X} bytes declared, "
                f"0x{len(data) - pos:X} remain in the file")
        payload = bytes(data[pos:pos + size])
        pos += size
        blocks.append(B000FFBlock(
            address=address, size=size, checksum=checksum, data=payload,
            checksum_bytesum_ok=_checksum_bytesum(payload) == checksum,
            checksum_crc32_ok=zlib.crc32(payload) & 0xFFFFFFFF == checksum))
    if not seen_terminator:
        raise B000FFError("B000FF file ends without a terminator record")
    if pos < len(data):
        tail = data[pos:]
        if tail.strip(b"\x00"):
            raise B000FFError(
                f"{len(tail)} non-zero bytes after the B000FF terminator")
        trailing_padding = len(tail)

    if not blocks:
        raise B000FFError("B000FF file has a terminator but no data blocks")

    # Overlap check (records are placed by address, not file order).
    covered = sorted((b.address, b.end) for b in blocks)
    for (s1, e1), (s2, _e2) in zip(covered, covered[1:]):
        if s2 < e1:
            raise B000FFError(
                f"B000FF blocks overlap: 0x{s1:08X}..0x{e1:08X} and "
                f"a block starting at 0x{s2:08X}")

    # Gaps: address ranges inside the declared span no block covers.
    gaps: list[tuple[int, int]] = []
    cursor = image_start
    for start, end in covered:
        if start > cursor:
            gaps.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < image_start + image_length:
        gaps.append((cursor, image_start + image_length))

    # Integrity checks the format itself supports (warnings, not errors:
    # a file whose first block starts late just has a leading gap).
    if covered[0][0] != image_start:
        warnings.append(
            f"first block starts at 0x{covered[0][0]:08X}, not at "
            f"ImageStart 0x{image_start:08X} (leading gap)")
    if covered[-1][1] != image_start + image_length:
        warnings.append(
            f"last block ends at 0x{covered[-1][1]:08X}, not at "
            f"ImageStart+ImageLength 0x{image_start + image_length:08X} "
            "(trailing gap)")
    if not (image_start <= entry_point < image_start + image_length):
        warnings.append(
            f"entry point 0x{entry_point:08X} lies outside the declared "
            f"span 0x{image_start:08X}..0x{image_start + image_length:08X}")

    # Checksum scheme: which rule (if any) the file is consistent with.
    n_bytesum = sum(b.checksum_bytesum_ok for b in blocks)
    n_crc32 = sum(b.checksum_crc32_ok for b in blocks)
    if n_bytesum == len(blocks) and n_crc32 == len(blocks):
        scheme = "both"
    elif n_bytesum == len(blocks):
        scheme = "bytesum"
    elif n_crc32 == len(blocks):
        scheme = "crc32"
    elif n_bytesum or n_crc32:
        scheme = "mixed"
        warnings.append(
            f"checksum scheme mixed: {n_bytesum}/{len(blocks)} blocks "
            f"match the byte-sum rule, {n_crc32}/{len(blocks)} match CRC32")
    else:
        scheme = "unverified"
        warnings.append(
            f"no block checksum matches either rule (byte-sum or CRC32); "
            f"checksums treated as unverified, file accepted on structure")
    for b in blocks:
        if not b.checksum_bytesum_ok and not b.checksum_crc32_ok:
            warnings.append(
                f"block at 0x{b.address:08X} (0x{b.size:X} bytes): "
                f"checksum 0x{b.checksum:08X} matches neither the "
                f"byte-sum nor the CRC32 rule")

    return B000FFContainer(
        image_start=image_start, image_length=image_length,
        entry_point=entry_point, blocks=blocks, gaps=gaps,
        checksum_scheme=scheme, checksum_warnings=warnings,
        trailing_padding=trailing_padding)


def flatten_b000ff(data: bytes) -> tuple[bytes, B000FFContainer]:
    """Unwrap a B000FF container to (flat XIP span, container).

    The flat span is ``ImageLength`` bytes: each block copied to
    ``Address - ImageStart``, gaps filled with ``0xFF`` (erased
    flash) and recorded on the container.
    """
    container = parse_b000ff(data)
    flat = bytearray(b"\xFF" * container.image_length)
    for block in container.blocks:
        off = block.address - container.image_start
        flat[off:off + block.size] = block.data
    return bytes(flat), container
