"""Content-based input detection for the degraded-coverage mode.

The tool's v1 input is a Brain ``emmc.img`` (MBR-partitioned, with
a type-``0x10`` OS-image partition).  Other inputs used to stop the
pipeline: a B000FF ``.bin`` parsed (round 6-G) but the extract and
coverage stages then failed on the missing MBR, and an IMGFS or
raw-NAND input failed at parse with a bare ``no XIP region found``.

This module classifies an input **by magic bytes, never by file
extension** (``.bin`` is used for at least four different things:
flat NB0, B000FF record file, raw NAND dump, bootloader+NK blob),
in first-match order:

1. ``B000FF\\n`` at offset 0 → ``b000ff`` (flattened by
   :mod:`wince_analyzer.formats.b000ff`, then parsed as flat XIP).
2. MBR signature ``55 AA`` at offset 510 → an MBR image:
   a type-``0x25`` IMGFS partition and/or an ``MSFLSH50`` header
   at 0x200 → ``imgfs`` (WM6+; the XIP up front parses, the
   IMGFS filesystem does not — see :mod:`wince_analyzer.formats.imgfs`);
   a type-``0x10`` OS partition (and no IMGFS marker) →
   ``emmc-mbr`` (the full v1 path, not degraded); otherwise
   ``mbr-no-os`` (MBR present, OS image from the flat fallback).
3. ``MSFLSH50`` at 0x200 with no MBR → ``imgfs``.
4. A plausible ``ECEC`` marker in the first 64 MiB → ``flat-xip``
   (a flat NB0 / raw XIP span; the bound is stated in the report
   — a pre-CE3 image with no ECEC marker is not recognised here).
5. Otherwise the NAND geometry probe
   (:mod:`wince_analyzer.formats.nand`) runs: a file whose size
   divides by a known page+spare geometry *and* whose sampled
   spare areas look like flash spares → ``nand-probable``;
   anything else → ``unknown``.  The probe also runs a
   strip-and-sniff pass (strip the first megabyte under each
   dividing geometry, check for MBR/ECEC/PE markers) and reports
   a lone winner as evidence — a suggestion, never a selection.

Detection is advisory/reporting: the real parsers stay
authoritative (``parse_emmc`` still decides what parses).  The
detector only decides two things the pipeline needs *before* a
stage fails: whether a missing MBR is an expected property of a
recognised container (degrade honestly) or an unrecognised input
(keep failing, with a message naming everything that was tried),
and which evidence categories could not be examined
(``not_examined``) so every partial output labels itself.

``degraded`` is True for every kind except ``emmc-mbr`` (and
``mbr-no-os``, where every evidence category is still examinable
— the MBR is there, only the OS partition's type differs — so the
coverage is full and only a note records the fallback).  New
output keys are added **only** when degraded, so a valid
``emmc.img`` run stays byte-identical.

This module is pure Python 3 standard library.  It contains no
device-derived data: only format knowledge and code.
"""

from __future__ import annotations

import os

from .b000ff import B000FF_MAGIC
from .imgfs import (IMGFS_PARTITION_TYPE, MSFLSH50_OFFSET, imgfs_status,
                    is_imgfs)
from .nand import probe_nand_geometry
from .romimage import _find_ecec, parse_mbr

__all__ = [
    "ECEC_SCAN_LIMIT",
    "INPUT_KINDS",
    "DEGRADED_KINDS",
    "detect_input",
    "imgfs_detected",
]

# ECEC scan window for flat-XIP detection: a flat .nb0 is tens of
# MB and carries ECEC at 0x40; scanning further would mean reading
# a multi-GB whole-storage dump just to classify it.  The bound is
# stated in the detection report.
ECEC_SCAN_LIMIT = 64 << 20

INPUT_KINDS = ("emmc-mbr", "b000ff", "flat-xip", "imgfs", "mbr-no-os",
               "nand-probable", "unknown")

# Kinds whose inputs are recognised well enough to degrade instead
# of failing at the extract/coverage stages (a missing MBR is an
# expected property of the container, not a corrupt image).
DEGRADED_KINDS = ("b000ff", "flat-xip", "imgfs")

_FAT_NOT_EXAMINED = {
    "category": "fat-partitions",
    "reason": ("no MBR partition table in this input, so no FAT "
               "volumes could be enumerated; NAND PE files, \\BOOK "
               "content data and the FAT inventory were not examined"),
}
_BOOT_NOT_EXAMINED = {
    "category": "boot-blob",
    "reason": ("no MBR partition table in this input, so no "
               "type-0x53 STMP boot partition could be located"),
}
_IMGFS_NOT_EXAMINED = {
    "category": "imgfs",
    "reason": ("MSFLSH50 header / type-0x25 IMGFS partition found; "
               "detection only locates the region — the coverage "
               "stage walks it (scan_imgfs: files/modules listed in "
               "the 'imgfs' record of coverage.json, XPR data "
               "decodable, XPH/LZX data and registry hives not "
               "examined; walker verified on synthetic fixtures "
               "only)"),
}


def imgfs_detected(path: str) -> bool:
    """Head-only IMGFS check: MSFLSH50 at 0x200 or an MBR 0x25 part.

    Reads only the first 4 KiB.  Used by the coverage stage, which
    needs this one fact without paying for a full detection pass.
    """
    with open(path, "rb") as f:
        head = f.read(MSFLSH50_OFFSET + 64)
    if is_imgfs(head):
        return True
    if len(head) >= 512 and head[510:512] == b"\x55\xaa":
        try:
            parts = parse_mbr(head)
        except Exception:  # noqa: BLE001 - not a parseable MBR
            return False
        return any(p.type == IMGFS_PARTITION_TYPE for p in parts)
    return False


def _scan_ecec(path: str, size: int) -> bool:
    """True when a plausible ECEC marker sits in the first 64 MiB.

    Streams 1 MiB chunks with overlap (an ECEC marker + its two
    DWORDs span 12 bytes, so a 16-byte overlap cannot hide one).
    Plausibility is the same rule the XIP parser uses: the pTOC
    VA looks like a CE kernel VA.
    """
    limit = min(size, ECEC_SCAN_LIMIT)
    chunk = 1 << 20
    overlap = 16
    with open(path, "rb") as f:
        pos = 0
        tail = b""
        while pos < limit:
            f.seek(pos)
            data = tail + f.read(min(chunk, limit - pos))
            if _find_ecec(data):
                return True
            if len(data) <= overlap:
                break
            tail = data[-overlap:]
            pos += len(data) - overlap
    return False


def detect_input(path: str) -> dict:
    """Classify ``path`` by content; returns a JSON-able report.

    Always returns a dict, never raises for an unreadable container
    (a missing file raises OSError from the size check — the caller
    validates existence first, as the CLI does).  ``kind`` is one
    of :data:`INPUT_KINDS`; ``degraded`` is True unless the input
    is a full v1 eMMC image; ``not_examined`` lists the evidence
    categories that could not be examined, with reasons — empty
    for a full-coverage input.
    """
    size = os.path.getsize(path)
    tried: list[str] = []
    evidence: list[str] = []
    with open(path, "rb") as f:
        head = f.read(MSFLSH50_OFFSET + 64)

    result: dict = {"size": size, "tried": tried, "evidence": evidence}

    # 1. B000FF record file.
    tried.append("B000FF magic 'B000FF\\n' at offset 0")
    if head.startswith(B000FF_MAGIC):
        evidence.append("B000FF magic at offset 0")
        result.update(kind="b000ff", degraded=True,
                      mbr_partitions=None, imgfs=None, nand_probe=None,
                      not_examined=[dict(_FAT_NOT_EXAMINED),
                                    dict(_BOOT_NOT_EXAMINED)])
        return result

    # 2. MBR partition table.
    tried.append("MBR signature 55 AA at offset 510")
    mbr = len(head) >= 512 and head[510:512] == b"\x55\xaa"
    parts = None
    if mbr:
        try:
            parts = parse_mbr(head)
        except Exception:  # noqa: BLE001 - signature ok, table junk
            parts = []
        evidence.append(
            "MBR signature at offset 510; partition types: "
            + ", ".join(hex(p.type) for p in parts))
        result["mbr_partitions"] = [
            {"index": p.index, "type": hex(p.type),
             "offset": p.offset, "size": p.size} for p in parts]
        tried.append("MSFLSH50 header at offset 0x200; "
                     "MBR partition type 0x25 (imgfs)")
        if is_imgfs(head) or any(p.type == IMGFS_PARTITION_TYPE
                                 for p in parts):
            evidence.append("IMGFS marker: "
                            + ("MSFLSH50 header at offset 0x200"
                               if is_imgfs(head) else
                               "MBR partition of type 0x25"))
            result.update(kind="imgfs", degraded=True,
                          imgfs=imgfs_status(), nand_probe=None,
                          not_examined=[dict(_IMGFS_NOT_EXAMINED)])
            return result
        tried.append("MBR partition type 0x10 (OS image)")
        if any(p.type == 0x10 for p in parts):
            evidence.append("MBR partition of type 0x10 (OS image)")
            result.update(kind="emmc-mbr", degraded=False,
                          imgfs=None, nand_probe=None, not_examined=[])
            return result
        result.update(
            kind="mbr-no-os", degraded=False, imgfs=None,
            nand_probe=None, not_examined=[],
            note=("MBR present but no type-0x10 OS partition: the OS "
                  "image is parsed from the flat fallback, and the "
                  "FAT partitions in the MBR are still walked — "
                  "coverage is full, only the OS location differs"))
        return result

    # 3. MSFLSH50 with no MBR.
    tried.append("MSFLSH50 header at offset 0x200 (no MBR)")
    if is_imgfs(head):
        evidence.append("MSFLSH50 header at offset 0x200")
        result.update(kind="imgfs", degraded=True,
                      mbr_partitions=None, imgfs=imgfs_status(),
                      nand_probe=None,
                      not_examined=[dict(_IMGFS_NOT_EXAMINED),
                                    dict(_FAT_NOT_EXAMINED),
                                    dict(_BOOT_NOT_EXAMINED)])
        return result

    # 4. Flat XIP: a plausible ECEC marker in the first 64 MiB.
    tried.append(f"ECEC marker in the first {ECEC_SCAN_LIMIT >> 20} MiB")
    if _scan_ecec(path, size):
        evidence.append("plausible ECEC marker (pTOC VA in the CE "
                        "kernel range) within the first "
                        f"{ECEC_SCAN_LIMIT >> 20} MiB")
        result.update(kind="flat-xip", degraded=True,
                      mbr_partitions=None, imgfs=None, nand_probe=None,
                      not_examined=[dict(_FAT_NOT_EXAMINED),
                                    dict(_BOOT_NOT_EXAMINED)])
        return result

    # 5. Nothing recognised: NAND geometry probe (detection aid only).
    tried.append("raw-NAND geometry probe (page+spare divisibility "
                 "+ sampled spare-area structure)")
    probe = probe_nand_geometry(path)
    result["nand_probe"] = probe
    result["mbr_partitions"] = None
    result["imgfs"] = None
    if probe["verdict"] == "consistent-with":
        best = next(c for c in probe["candidates"]
                    if c["consistent_with_nand"])
        evidence.append(
            f"file size divides by the {best['geometry']} NAND "
            f"geometry ({best['pages']} pages) and "
            f"{best['spare_all_ff']}/{best['sampled_spares']} sampled "
            "spare areas are all-0xFF (erased flash)")
        # Strip-and-sniff disambiguation (round 8): if exactly one
        # geometry makes the stripped prefix parse as a real image,
        # say so — it is strong evidence for that geometry, though
        # the caller must still confirm it before stripping.
        winners = [s for s in probe.get("strip_sniff", [])
                   if s["hits"]]
        if len(winners) == 1:
            evidence.append(
                "strip-and-sniff: only the "
                f"{winners[0]['geometry']} geometry makes the "
                "stripped prefix parse as a real image ("
                + ", ".join(winners[0]["hits"]) + "); confirm with "
                "'strip-nand' and let the flat-XIP parser accept or "
                "reject the result")
        elif len(winners) > 1:
            evidence.append(
                "strip-and-sniff: several geometries make the "
                "stripped prefix parse ("
                + "; ".join(f"{w['geometry']}: "
                            + ", ".join(w["hits"]) for w in winners)
                + ") — geometry still ambiguous")
        result.update(kind="nand-probable", degraded=True,
                      not_examined=[{
                          "category": "everything",
                          "reason": ("raw NAND dump (probable): no "
                                     "container magic, no MBR, no "
                                     "ECEC marker — nothing in this "
                                     "file can be parsed without "
                                     "caller-supplied geometry and "
                                     "an OOB strip; see the "
                                     "'nand_probe' record")}])
        return result
    evidence.append("no container magic, no MBR, no ECEC marker, and "
                    "the NAND probe found no consistent geometry")
    result.update(kind="unknown", degraded=True, not_examined=[{
        "category": "everything",
        "reason": ("unrecognised input: no B000FF magic, no MBR, no "
                   "MSFLSH50 header, no ECEC marker in the first "
                   f"{ECEC_SCAN_LIMIT >> 20} MiB, and the NAND probe "
                   "found no consistent geometry")}])
    return result
