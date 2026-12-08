"""Raw NAND dump geometry probe — detection aid only, never a parser.

A raw NAND dump is **not** a disk image.  It is a linear read of a
flash chip: data pages (512 / 2048 / 4096 bytes) each followed by a
spare/OOB area (16 / 64 / 128 / 224 / 256 bytes) carrying ECC bytes
and bad-block markers, grouped into erase blocks.  A linear dump
includes the OOB bytes interleaved through the data — carving a
filesystem out of it without stripping OOB yields garbage every
few hundred bytes — and whether a given dump includes OOB depends
on how it was taken, which the file itself does not reliably say.
Bad blocks are marked in the spare area; their contents are
unusable and must be skipped, which shifts every later offset.
Wear-levelling / FTL remapping means physical page order is not
logical order.  (Round-5 multi-format study §4.)

The decisive point: **geometry (page size, spare size, pages per
block) is not stored in the dump**.  It must be probed or supplied
by the caller, and probing alone risks mis-detection — e.g.
2048+64 vs 4096+128 both divide common sizes, and a wrong guess
silently mis-aligns everything after the first page.  A
wrong-geometry mis-parse would produce a plausible-looking but
wrong kit — the exact failure mode this project judges itself
against.

So this module's probe does one thing: test a file for
*consistency* with known NAND geometries and report the evidence
(size divisibility + sampled spare-area structure), with the
numbers and the caveats.  The probe's verdict is
``consistent-with`` at best — never ``is`` — and the probe never
*chooses* a geometry: several geometries can divide one size,
and a wrong guess silently mis-aligns everything after the first
page.  A wrong-geometry mis-parse would produce a
plausible-looking but wrong kit — the exact failure mode this
project judges itself against.

Round 8 adds two opt-in, caller-driven operations on top of the
probe (they do not change what the probe claims):

* :func:`strip_nand` — strip the OOB/spare bytes out of a dump
  with **caller-supplied geometry** (``--nand-geometry
  PAGE+SPARE`` on the CLI), skipping bad blocks, and write a
  clean data image the existing flat-XIP parser can handle.  The
  geometry comes from the caller, never from the probe.
* :func:`sniff_stripped_geometry` — for each candidate geometry,
  strip the first megabyte and check whether the result parses
  as something recognisable (MBR signature, ECEC marker, PE
  header).  A hit under exactly one geometry is strong evidence
  *for* that geometry — much stronger than size divisibility
  alone — but it is still only a suggestion: the caller must
  confirm it before stripping.  The probe runs the sniff and
  reports it as ``strip_sniff``; detection quotes the winner
  when there is exactly one.

What neither operation does: identify the ECC algorithm, find
the FTL remap tables, or recover data from a bad block.  Wear
levelling means physical page order is not logical order, so a
stripped dump is a *best-effort* linear image, not a verified
filesystem — the flat-XIP parser stays authoritative about
whether the result parses, and a strip that yields no ECEC/MBR/
PE hit is reported as such, not forced.

This module is pure Python 3 standard library.  It contains no
device-derived data: only format knowledge and code.
"""

from __future__ import annotations

import os

from .romimage import _find_ecec

__all__ = [
    "NAND_GEOMETRIES",
    "PAGES_PER_BLOCK_DEFAULTS",
    "parse_nand_geometry",
    "probe_nand_geometry",
    "sniff_stripped_geometry",
    "strip_nand",
]

# (page_bytes, spare_bytes, label) — the common NAND geometries.
# Pages-per-block is deliberately not listed: size divisibility
# (the only thing a probe can test cheaply) depends on page+spare
# alone, and block size varies by chip even within one geometry.
NAND_GEOMETRIES = (
    (512, 16, "512+16"),
    (2048, 64, "2048+64"),
    (2048, 128, "2048+128"),
    (4096, 128, "4096+128"),
    (4096, 224, "4096+224"),
    (4096, 256, "4096+256"),
    (8192, 448, "8192+448"),
)

# Spare-area evidence thresholds.  A spare area that is all 0xFF is
# an erased/unused page's spare; a spare that is mostly 0xFF
# (>= 90% bytes 0xFF) is a live page's spare with ECC bytes plus
# 0xFF padding.  Random file bytes hit neither pattern, so a real
# dump scores high and a flat image / random file scores ~0.
# The threshold for calling a geometry "consistent with" a NAND
# dump is deliberately weak evidence stated as such (see below):
# at least a quarter of sampled spares all-0xFF, or at least half
# mostly-0xFF.
_SAMPLE_PAGES = 32
_ALL_FF_FRACTION = 0.25
_MOSTLY_FF_FRACTION = 0.50
_MOSTLY_FF_BYTES = 0.90


def _sample_spares(f, size: int, page: int, spare: int) -> dict:
    """Sample spare areas spread through the file; report their shape.

    Reads at most ``_SAMPLE_PAGES`` spare areas (never the whole
    file): the first page, the last page, and evenly spaced pages
    between them.  Returns counts, never a verdict.
    """
    unit = page + spare
    total_pages = size // unit
    if total_pages == 0:
        return {"sampled": 0, "all_ff": 0, "mostly_ff": 0, "all_zero": 0}
    if total_pages <= _SAMPLE_PAGES:
        indices = list(range(total_pages))
    else:
        step = total_pages / _SAMPLE_PAGES
        indices = sorted({min(int(i * step), total_pages - 1)
                          for i in range(_SAMPLE_PAGES)})
    all_ff = mostly_ff = all_zero = 0
    for idx in indices:
        f.seek(idx * unit + page)
        s = f.read(spare)
        if len(s) != spare:
            continue
        if all(b == 0xFF for b in s):
            all_ff += 1
        elif sum(1 for b in s if b == 0xFF) >= _MOSTLY_FF_BYTES * spare:
            mostly_ff += 1
        elif all(b == 0x00 for b in s):
            all_zero += 1
    return {"sampled": len(indices), "all_ff": all_ff,
            "mostly_ff": mostly_ff, "all_zero": all_zero}


# Typical pages per erase block for each known geometry.  Block
# size varies by chip even within one geometry, so these are
# defaults only: the caller may (and, when the chip is known,
# should) pass an explicit pages_per_block to strip_nand.
# They exist so that bad-block skipping works at all for the
# common chips; a geometry with no default here refuses to skip
# bad blocks rather than guessing.
PAGES_PER_BLOCK_DEFAULTS = {
    (512, 16): 32,
    (2048, 64): 64,
    (2048, 128): 64,
    (4096, 128): 64,
    (4096, 224): 64,
    (4096, 256): 64,
    (8192, 448): 64,
}

# How much stripped (post-OOB) data the sniff examines per
# geometry: the recognisers (MBR at 510, ECEC at 0x40, PE header)
# all sit at the very start of an image, so 1 MiB is generous.
_SNIFF_STRIPPED_BYTES = 1 << 20


def parse_nand_geometry(spec: str) -> tuple[int, int]:
    """Parse a caller-supplied geometry spec ``"PAGE+SPARE"``.

    ``"2048+64"`` -> ``(2048, 64)``.  Raises ValueError on anything
    else, including a geometry this tool does not know — the point
    of the caller-supplied strip is that the geometry is asserted,
    not guessed, so an unknown geometry is an error, not a probe.
    """
    try:
        page_s, spare_s = spec.strip().split("+")
        page, spare = int(page_s), int(spare_s)
    except ValueError:
        raise ValueError(
            f"bad NAND geometry {spec!r}: expected 'PAGE+SPARE', "
            f"e.g. '2048+64'") from None
    if (page, spare) not in { (p, s) for p, s, _ in NAND_GEOMETRIES }:
        known = ", ".join(label for _, _, label in NAND_GEOMETRIES)
        raise ValueError(
            f"unknown NAND geometry {spec!r}: known geometries are "
            f"{known}")
    return page, spare


def _is_bad_block_marker(spare: bytes) -> bool:
    """True when a first-page spare area marks its block bad.

    The common convention (small- and large-page NAND alike): the
    bad-block marker is the first byte of the spare area of the
    first page of a block, 0xFF = good, anything else = bad.  Some
    chips also mark the second page or the last page; this check
    looks at the first page only, and the strip report says so —
    a block whose first page is good but whose second page is
    marked bad is kept, and the flat-XIP parser is the backstop
    that notices if the result does not parse.
    """
    return len(spare) > 0 and spare[0] != 0xFF


def _iter_data_pages(f, page: int, spare: int, pages_total: int,
                     pages_per_block: int | None,
                     skip_bad_blocks: bool, stats: dict):
    """Yield (page_index, data_bytes) for the good pages of a dump.

    Reads ``pages_total`` (page, spare) units from the open binary
    file ``f``.  With bad-block skipping, a block whose first
    page's spare area marks it bad drops the WHOLE block — all
    ``pages_per_block`` pages — not just the marked page (a
    first-round bug here skipped only the marked page and kept
    the rest of the bad block, shifting nothing and keeping
    garbage).  ``stats["bad_blocks"]`` counts the blocks dropped.
    """
    stats["bad_blocks"] = 0
    skip_until = -1
    for idx in range(pages_total):
        data = f.read(page)
        spare_bytes = f.read(spare)
        if len(data) != page or len(spare_bytes) != spare:
            break
        if idx < skip_until:
            continue
        if skip_bad_blocks and pages_per_block \
                and idx % pages_per_block == 0 \
                and _is_bad_block_marker(spare_bytes):
            stats["bad_blocks"] += 1
            skip_until = idx + pages_per_block
            continue
        yield idx, data


def strip_nand(path: str, out_path: str, page: int, spare: int,
               pages_per_block: int | None = None,
               skip_bad_blocks: bool = True) -> dict:
    """Strip OOB/spare bytes from a raw NAND dump; write a clean image.

    ``page``/``spare`` are caller-supplied (see
    :func:`parse_nand_geometry`); nothing here probes or guesses.
    Pages are copied in order, spare bytes dropped.  With
    ``skip_bad_blocks`` (the default), whole erase blocks whose
    first page's spare area marks them bad are dropped — their
    contents are unusable, and keeping them would shift every
    later offset.  ``pages_per_block`` defaults to
    :data:`PAGES_PER_BLOCK_DEFAULTS` for the geometry; a geometry
    with no default and no explicit value raises ValueError when
    skipping is requested (pass ``skip_bad_blocks=False`` to strip
    without skipping instead — the report records that choice).

    A trailing partial unit (a dump cut mid-page) contributes its
    data bytes and is reported as ``trailing_partial_page``; a
    file smaller than one page raises ValueError.

    Returns a report: geometry, pages seen/written, bad blocks
    skipped, bytes written, and whether bad-block skipping ran.
    The report is the audit trail for the strip — the caller keeps
    it next to the stripped image.
    """
    size = os.path.getsize(path)
    unit = page + spare
    if size < unit:
        raise ValueError(
            f"file is {size} bytes, smaller than one NAND unit "
            f"({unit} bytes for {page}+{spare}); nothing to strip")
    if skip_bad_blocks:
        if pages_per_block is None:
            pages_per_block = PAGES_PER_BLOCK_DEFAULTS.get((page, spare))
        if pages_per_block is None:
            raise ValueError(
                f"no default pages-per-block for {page}+{spare}: pass "
                f"pages_per_block explicitly or strip with "
                f"skip_bad_blocks=False")
        if pages_per_block <= 0:
            raise ValueError("pages_per_block must be positive")
    pages_total = size // unit
    pages_written = 0
    bytes_written = 0
    stats: dict = {}
    trailing_partial = size % unit != 0
    with open(path, "rb") as f, open(out_path, "wb") as out:
        for _idx, data in _iter_data_pages(
                f, page, spare, pages_total, pages_per_block,
                skip_bad_blocks, stats):
            out.write(data)
            pages_written += 1
            bytes_written += len(data)
        if trailing_partial:
            tail = f.read(page)
            if tail:
                out.write(tail)
                pages_written += 1
                bytes_written += len(tail)
    return {
        "geometry": f"{page}+{spare}",
        "page_bytes": page,
        "spare_bytes": spare,
        "pages_per_block": pages_per_block,
        "skip_bad_blocks": skip_bad_blocks,
        "pages_total": pages_total,
        "pages_written": pages_written,
        "bad_blocks_skipped": stats.get("bad_blocks", 0),
        "trailing_partial_page": trailing_partial,
        "bytes_written": bytes_written,
        "input_size": size,
    }


def _sniff_prefix(data: bytes) -> list[str]:
    """Recognisers run on a stripped prefix; returns hit names.

    ``mbr-signature``: 55 AA at offset 510.  ``ecec-marker``: a
    plausible ECEC marker (same rule the XIP parser uses — pTOC VA
    in the CE kernel range).  ``pe-mz``: MZ at offset 0 with a PE
    signature at e_lfanew.  Each is cheap and independent; a
    prefix can hit more than one (e.g. an MBR image whose first
    partition is a flat XIP region would hit both).
    """
    hits = []
    if len(data) >= 512 and data[510:512] == b"\x55\xaa":
        hits.append("mbr-signature")
    if _find_ecec(data):
        hits.append("ecec-marker")
    if len(data) >= 64 and data[:2] == b"MZ":
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
        if 0 < e_lfanew < len(data) - 4 \
                and data[e_lfanew:e_lfanew + 4] == b"PE\0\0":
            hits.append("pe-mz")
    return hits


def _stripped_prefix(path: str, page: int, spare: int,
                     max_bytes: int,
                     pages_per_block: int | None,
                     skip_bad_blocks: bool) -> bytes:
    """Strip the first ``max_bytes`` of data from a dump (streaming)."""
    size = os.path.getsize(path)
    unit = page + spare
    out = bytearray()
    stats: dict = {}
    with open(path, "rb") as f:
        for _idx, data in _iter_data_pages(
                f, page, spare, size // unit, pages_per_block,
                skip_bad_blocks, stats):
            out += data
            if len(out) >= max_bytes:
                break
    return bytes(out[:max_bytes])


def sniff_stripped_geometry(path: str,
                            max_bytes: int = _SNIFF_STRIPPED_BYTES) -> list[dict]:
    """Strip-and-sniff: which geometries make the dump recognisable?

    For every known geometry the file size divides by, strip the
    first ``max_bytes`` of data (bad blocks skipped with the
    default pages-per-block) and run the recognisers in
    :func:`_sniff_prefix` on the result.  Returns one record per
    dividing geometry: ``{"geometry", "hits", "pages"}``.  A
    geometry with hits where the others have none is strong
    evidence for that geometry — the stripped bytes parse as a
    real image under it and as noise under the rest — but the
    function never picks a winner: callers treat a lone hit as a
    suggestion to confirm (e.g. by stripping fully and letting
    the flat-XIP parser accept or reject the result), and no
    hit at all as "geometry still unknown", never as a default.
    """
    size = os.path.getsize(path)
    results = []
    for page, spare, label in NAND_GEOMETRIES:
        unit = page + spare
        if size % unit != 0:
            continue
        ppb = PAGES_PER_BLOCK_DEFAULTS.get((page, spare))
        prefix = _stripped_prefix(path, page, spare, max_bytes, ppb,
                                  skip_bad_blocks=True)
        results.append({"geometry": label, "page_bytes": page,
                        "spare_bytes": spare,
                        "pages": size // unit,
                        "hits": _sniff_prefix(prefix)})
    return results


def probe_nand_geometry(path: str) -> dict:
    """Probe ``path`` for consistency with known NAND geometries.

    Returns a report, never a parse: ``{"size": ..., "candidates":
    [...], "verdict": "no-geometry-matches" | "inconclusive" |
    "consistent-with", "warning": ...}``.  Each candidate records
    its geometry, whether the file size divides evenly by
    page+spare, how many pages that implies, and the sampled
    spare-area counts.  ``consistent-with`` means the size divides
    AND the spare areas look like flash spares (erased pages read
    0xFF); it is weak evidence — several geometries can match one
    size, and the probe cannot tell a stripped-OOB dump (which
    looks like a flat image with bad-block holes) from a
    with-OOB dump, nor identify the ECC algorithm or the bad-block
    table.  No geometry is ever chosen from the probe alone.  The
    report also carries ``strip_sniff`` (see
    :func:`sniff_stripped_geometry`): which geometries make the
    stripped prefix parse as a real image.  A lone sniff hit is
    strong evidence for that geometry, but it is a suggestion for
    the caller to confirm, not a selection.
    """
    size = os.path.getsize(path)
    candidates = []
    best = None
    with open(path, "rb") as f:
        for page, spare, label in NAND_GEOMETRIES:
            unit = page + spare
            if size % unit != 0:
                continue
            spares = _sample_spares(f, size, page, spare)
            sampled = spares["sampled"]
            all_ff_frac = (spares["all_ff"] / sampled) if sampled else 0.0
            mostly_frac = ((spares["all_ff"] + spares["mostly_ff"])
                           / sampled) if sampled else 0.0
            # Weak-evidence rule, stated as such in the report: an
            # erased flash reads 0xFF, so a real dump's spares are
            # dominated by 0xFF; random bytes essentially never are.
            consistent = (all_ff_frac >= _ALL_FF_FRACTION
                          or mostly_frac >= _MOSTLY_FF_FRACTION)
            cand = {"geometry": label, "page_bytes": page,
                    "spare_bytes": spare, "size_divides": True,
                    "pages": size // unit,
                    "sampled_spares": sampled,
                    "spare_all_ff": spares["all_ff"],
                    "spare_mostly_ff": spares["mostly_ff"],
                    "spare_all_zero": spares["all_zero"],
                    "spare_all_ff_fraction": round(all_ff_frac, 3),
                    "consistent_with_nand": consistent}
            candidates.append(cand)
            if consistent and best is None:
                best = cand
    if best is not None:
        verdict = "consistent-with"
    elif candidates:
        verdict = "inconclusive"
    else:
        verdict = "no-geometry-matches"
    # Strip-and-sniff disambiguation (round 8): for each dividing
    # geometry, does the stripped prefix parse as a real image?
    # A lone hit is strong evidence for that geometry; it never
    # selects one by itself.  Runs only when at least one geometry
    # divides the size; the sniff reads at most 1 MiB per geometry.
    strip_sniff = sniff_stripped_geometry(path) if candidates else []
    return {
        "size": size,
        "candidates": candidates,
        "strip_sniff": strip_sniff,
        "verdict": verdict,
        "warning": (
            "A probe is not an identification: geometry is not "
            "stored in a NAND dump, several geometries can divide "
            "one size, and this probe cannot distinguish a dump "
            "with OOB stripped from one with OOB present, identify "
            "the ECC algorithm, or find the bad-block / FTL remap "
            "tables.  Parsing a raw NAND dump from a probe alone "
            "would silently mis-align everything after the first "
            "page on a wrong guess, so this tool refuses to parse "
            "raw NAND dumps.  What parsing would need: "
            "caller-supplied geometry, an OOB strip + bad-block "
            "skip, and a real dump with known geometry to verify "
            "against."),
    }
