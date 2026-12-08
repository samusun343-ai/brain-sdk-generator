"""STMP boot-blob parser (partition type 0x53, Freescale i.MX28 family).

The first partition of this image family is a raw boot stream, not a
filesystem and not a PE: it starts with a small header table whose
first word is the boot-stream signature ``0x00112233``, carries one
``STMP`` section marker inside the payload, and is otherwise a
high-entropy payload (encrypted and/or compressed bootloader code —
the ROM loader decrypts it with device keys the tool does not have),
followed by mostly-zero padding that repeats the device model record
found in the ROM header.

This module is honest about that limit: it parses what is parseable
(header table, magic markers, strings, per-block entropy, zero
ranges, code-like blocks) and records that the payload has no PE
header, no export/import table and no plaintext ARM code to analyse.
It never invents bootloader functions.  All offsets, sizes and
strings come from the input image at runtime; nothing device-specific
is hardcoded — the partition is found from the MBR by type (0x53),
never by a fixed offset.

Pure Python 3 standard library; capstone is used only opportunistically
for the code-like scan and the module works without it.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from dataclasses import dataclass, field

from wince_analyzer.formats.romimage import RomImageError, parse_mbr

__all__ = [
    "BOOT_PARTITION_TYPE",
    "BOOT_STREAM_SIGNATURE",
    "BootBlob",
    "BootBlobError",
    "ascii_strings",
    "block_entropy",
    "extract_strings",
    "find_boot_partition",
    "parse_boot_blob",
    "parse_boot_partition",
    "utf16_strings",
]

BOOT_PARTITION_TYPE = 0x53
BOOT_STREAM_SIGNATURE = 0x00112233
STMP_MAGIC = b"STMP"

_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


class BootBlobError(Exception):
    """The image has no parseable STMP boot partition."""


@dataclass
class BootBlob:
    """Parsed STMP boot blob (one MBR partition)."""

    partition_index: int
    partition_type: int
    offset: int
    size: int
    sha256: str
    signature: int
    signature_ok: bool
    header_words: list[int] = field(default_factory=list)
    stmp_offsets: list[int] = field(default_factory=list)
    ascii_strings: list[dict] = field(default_factory=list)
    utf16_strings: list[str] = field(default_factory=list)
    entropy_blocks: list[dict] = field(default_factory=list)
    zero_ranges: list[dict] = field(default_factory=list)
    code_like_blocks: list[dict] = field(default_factory=list)
    has_pe_header: bool = False
    payload_assessment: str = ""
    model_strings: list[str] = field(default_factory=list)


def find_boot_partition(mbr_data: bytes) -> dict | None:
    """Locate the boot partition from an MBR sector.

    Returns ``{"index", "type", "offset", "size"}`` for the first
    type-0x53 partition, or None.  No fixed offset is used.
    """
    try:
        parts = parse_mbr(mbr_data)
    except RomImageError:
        return None
    for p in parts:
        if p.type == BOOT_PARTITION_TYPE:
            return {"index": p.index, "type": p.type,
                    "offset": p.offset, "size": p.size}
    return None


def block_entropy(data: bytes) -> float:
    """Shannon entropy (bits/byte) of a block; 0.0 for empty/all-same."""
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def ascii_strings(data: bytes, min_len: int = 4) -> list[dict]:
    """Printable ASCII runs: [{"offset", "text"}]."""
    out = []
    for m in _ASCII_RUN.finditer(data):
        if len(m.group()) >= min_len:
            out.append({"offset": m.start(),
                        "text": m.group().decode("ascii")})
    return out


def utf16_strings(data: bytes, min_len: int = 4) -> list[str]:
    """Printable UTF-16LE runs (decoded text only)."""
    out = []
    for m in _UTF16_RUN.finditer(data):
        text = m.group().decode("utf-16-le")
        if len(text) >= min_len:
            out.append(text)
    return out


def extract_strings(data: bytes, min_len: int = 4) -> dict:
    """Both string tables for a blob."""
    return {"ascii": ascii_strings(data, min_len),
            "utf16": utf16_strings(data, min_len)}


def _zero_ranges(data: bytes) -> list[dict]:
    ranges = []
    i = 0
    n = len(data)
    while i < n:
        if data[i] == 0:
            j = i
            while j < n and data[j] == 0:
                j += 1
            if j - i >= 512:
                ranges.append({"offset": i, "length": j - i})
            i = j
        else:
            i += 1
    return ranges


def _code_like_blocks(data: bytes, block: int = 4096) -> list[dict]:
    """Blocks that plausibly contain ARM code.

    A block counts only when it is non-zero, holds many distinct
    words (so a repeated padding word or a zero block — which
    capstone would happily "decode" as ``andeq r0, r0, r0`` —
    does not count) and >=90% of its bytes decode as ARM
    instructions.  Returns [] without capstone.
    """
    try:
        from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
    except ImportError:
        return []
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = False
    out = []
    for off in range(0, len(data), block):
        chunk = data[off:off + block]
        if len(chunk) < 16 or not any(chunk):
            continue
        words = {struct.unpack_from("<I", chunk, i)[0]
                 for i in range(0, len(chunk) - 3, 4)}
        if len(words) < 16:
            continue  # repeated-word padding, not code
        insns = list(md.disasm(chunk, 0x40000000 + off))
        covered = sum(i.size for i in insns)
        if insns and covered >= 0.9 * len(chunk):
            out.append({"offset": off, "length": len(chunk),
                        "insns": len(insns),
                        "coverage": round(covered / len(chunk), 3)})
    return out


def _model_strings(strings: list[dict]) -> list[str]:
    """Model-like records among the ASCII strings.

    Generic shape only: a run of >=16 chars that splits into >=3
    fields with a version field (``V`` + digits).  The text itself
    always comes from the input image.
    """
    out = []
    for row in strings:
        text = row["text"].strip()
        fields = text.split()
        if len(text) >= 16 and len(fields) >= 3 and any(
                re.fullmatch(r"V\d+", f) for f in fields):
            out.append(text)
    return out


def parse_boot_blob(data: bytes, partition_index: int = -1,
                    partition_type: int = BOOT_PARTITION_TYPE,
                    offset: int = 0) -> BootBlob:
    """Parse boot-blob bytes (the whole partition)."""
    if len(data) < 64:
        raise BootBlobError(
            f"boot partition too small ({len(data)} bytes) to parse")
    words = [struct.unpack_from("<I", data, i)[0]
             for i in range(0, min(64, len(data) - 3), 4)]
    signature = words[0] if words else 0
    strings = ascii_strings(data, min_len=4)
    # Per-64 KiB entropy profile (chunked: never holds a second copy).
    entropy = []
    block = 65536
    for off in range(0, len(data), block):
        chunk = data[off:off + block]
        entropy.append({"offset": off, "length": len(chunk),
                        "entropy": round(block_entropy(chunk), 2),
                        "nonzero": sum(1 for b in chunk if b)})
    code_like = _code_like_blocks(data)
    # Payload assessment from the evidence, not from a guess:
    # high-entropy first blocks + no PE + no code-like blocks means
    # the bootloader code is not analysable in the clear.
    first = entropy[0]["entropy"] if entropy else 0.0
    if code_like:
        assessment = ("payload contains code-like ARM blocks; "
                      "header + strings parsed, no PE/import/export "
                      "tables present")
    elif first >= 7.5:
        assessment = ("payload is high-entropy (encrypted and/or "
                      "compressed bootloader code); no plaintext ARM "
                      "code, no PE header, no imports/exports "
                      "recoverable from this partition alone")
    else:
        assessment = ("payload is not high-entropy; no PE header, "
                      "no imports/exports found")
    return BootBlob(
        partition_index=partition_index,
        partition_type=partition_type,
        offset=offset, size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        signature=signature,
        signature_ok=signature == BOOT_STREAM_SIGNATURE,
        header_words=words,
        stmp_offsets=[m.start() for m in re.finditer(
            re.escape(STMP_MAGIC), data)],
        ascii_strings=strings,
        utf16_strings=utf16_strings(data),
        entropy_blocks=entropy,
        zero_ranges=_zero_ranges(data),
        code_like_blocks=code_like,
        has_pe_header=data[:2] == b"MZ",
        payload_assessment=assessment,
        model_strings=_model_strings(strings),
    )


def parse_boot_partition(image_path: str) -> BootBlob:
    """Read + parse the STMP boot partition out of an image file.

    Only the boot partition's bytes are read, never the whole dump.
    Raises BootBlobError when the image has no type-0x53 partition.
    """
    with open(image_path, "rb") as f:
        head = f.read(512)
        part = find_boot_partition(head)
        if part is None:
            raise BootBlobError(
                "no type-0x53 (STMP boot) partition in the MBR")
        f.seek(part["offset"])
        data = f.read(part["size"])
    if len(data) != part["size"]:
        raise BootBlobError(
            f"short read on boot partition: got {len(data)} of "
            f"{part['size']} bytes")
    return parse_boot_blob(data, partition_index=part["index"],
                           partition_type=part["type"],
                           offset=part["offset"])


def boot_blob_to_dict(blob: BootBlob) -> dict:
    """JSON-safe form of a BootBlob."""
    return {
        "origin": {"partition": blob.partition_index,
                   "partition_type": hex(blob.partition_type),
                   "offset": blob.offset, "size": blob.size},
        "sha256": blob.sha256,
        "signature": hex(blob.signature),
        "signature_ok": blob.signature_ok,
        "header_words": [hex(w) for w in blob.header_words],
        "stmp_offsets": blob.stmp_offsets,
        "model_strings": blob.model_strings,
        "ascii_strings": blob.ascii_strings,
        "utf16_strings": blob.utf16_strings,
        "entropy_blocks": blob.entropy_blocks,
        "zero_ranges": blob.zero_ranges,
        "code_like_blocks": blob.code_like_blocks,
        "has_pe_header": blob.has_pe_header,
        "payload_assessment": blob.payload_assessment,
    }
