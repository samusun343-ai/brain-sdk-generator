"""WinCE .pdata exception-directory reader (DESIGN.md SS1).

A CE ``.pdata`` entry is 8 bytes: ``BeginAddress`` (a VA, i.e.
``image_base + RVA``) plus a packed word:

- prologue length, bits 0-7 (instructions);
- function length, bits 8-29 (instructions);
- 32-bit flag, bit 30 (1 = ARM, 0 = Thumb);
- exception flag, bit 31.

The reader is the engine's source of exact function boundaries:
it replaces the old start-only scan (which guessed the next start
as the end and always assumed ARM mode). Callers get the exact
``end_rva`` and the mode per function, and an ``enclosing()``
lookup that attributes any RVA inside a module to its .pdata
function (used for caller attribution of internal call edges).

Measured facts about this image (see
work/inference/blindspot-measure/measure-report.md and
work/inference/pdata/pdata-report.md, re-verified by
work/inference/round25/lever2b-pdata/):

- the exception directory (data directory 3) exists in all 151
  ROM modules; ``BeginAddress`` is VA-form in all of them;
- ``kernel.dll``'s directory does not decode as CE 8-byte entries
  (zero entries, BeginAddress values below image_base, absurd
  prologue/function lengths) and is NEVER trusted -- it is excluded
  entirely (it has 0 exports, so no signature impact);
- trustworthy Thumb entries are 0 in this image (odd-RVA exports
  are FPCRT forwarders, not Thumb code); the mode flag is still
  honoured wherever it says Thumb;
- length-0 entries exist (70 across the image): they mark a real
  start but carry no usable end, so ``scan_bounds()`` falls back
  to the next-start bound for them.

HARD LIMITS (do not weaken): prologue register contact and
prologue LENGTH must never be used as argc evidence. MSVC-CE
emits ``push {r0-r3}`` unconditionally as a frame-building idiom,
so prologue shape says nothing about argument count (the
151 apparent contradictions in the 2026-12-08 prologue audit
were all that idiom, 0 real). The prologue length field is
exposed for boundary/frame use only.

CLEAN-SOURCE RULE: this module contains parsing logic only. No
export lists, names, hashes or binary fragments from any device
image are baked in. The kernel.dll exclusion is by module NAME
(a structural fact about this image's kernel, documented above),
not by content from the image.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field

from wince_analyzer.formats.pe import PEFile

__all__ = [
    "PdataFunction",
    "PdataResult",
    "UNTRUSTED_PDATA_MODULES",
    "DD_EXCEPTION",
    "parse_pdata",
]

#: Data-directory index of the exception directory (IMAGE_DIRECTORY_
#: ENTRY_EXCEPTION), the authoritative home of .pdata on WinCE.
DD_EXCEPTION = 3

#: Modules whose exception directory is known not to decode as CE
#: 8-byte .pdata entries. kernel.dll's directory holds zero entries,
#: BeginAddress values below image_base, and absurd prologue/function
#: lengths; it decodes neither as CE packed words, nor as ARMNT
#: RUNTIME_FUNCTIONs, nor as (Begin, End) pairs. Excluded entirely.
UNTRUSTED_PDATA_MODULES = frozenset({"kernel.dll"})

#: Maximum backward walk in enclosing(): entries are sorted by start
#: but ends are not monotonic, so an RVA can sit inside an earlier
#: entry when a later entry overlaps it (quartz.dll has one such
#: overlapping pair). 16 is far more than any overlap seen.
_MAX_ENCLOSING_WALK = 16


@dataclass(frozen=True)
class PdataFunction:
    """One .pdata function entry, decoded to RVAs."""

    start_rva: int
    end_rva: int
    prologue_len: int          # instructions (packed-word bits 0-7)
    length_insns: int          # instructions (packed-word bits 8-29)
    is_arm32: bool             # packed-word bit 30 (False = Thumb)
    has_exception: bool        # packed-word bit 31
    begin_va: int = 0

    @property
    def is_thumb(self) -> bool:
        return not self.is_arm32

    @property
    def length_bytes(self) -> int:
        return self.length_insns * (4 if self.is_arm32 else 2)

    @property
    def has_exact_end(self) -> bool:
        """True when end_rva is usable as a scan bound."""
        return self.end_rva > self.start_rva


@dataclass
class PdataResult:
    """Everything parse_pdata() learned about one module."""

    entries: list[PdataFunction] = field(default_factory=list)
    by_start: dict[int, PdataFunction] = field(default_factory=dict)
    source: str = "none"  # "exception-directory" | ".pdata-section" | "none"
    notes: list[str] = field(default_factory=list)
    n_raw: int = 0            # entries read before validation
    n_dropped: int = 0        # entries dropped (out-of-range BeginAddress)
    n_zero_length: int = 0
    n_thumb: int = 0
    n_exception: int = 0

    @property
    def starts(self) -> list[int]:
        """Sorted function-start RVAs."""
        return sorted(self.by_start)

    def enclosing(self, rva: int) -> PdataFunction | None:
        """The .pdata function containing ``rva``, or None.

        Picks the latest start <= rva; if that entry does not
        contain rva (gap, or an overlap where an earlier entry is
        the longer one), walks a few entries back. Returns None
        when no entry contains rva.
        """
        starts = self.starts
        if not starts:
            return None
        idx = bisect.bisect_right(starts, rva) - 1
        for _ in range(_MAX_ENCLOSING_WALK):
            if idx < 0:
                return None
            e = self.by_start[starts[idx]]
            if e.start_rva <= rva < e.end_rva:
                return e
            idx -= 1
        return None

    def scan_bounds(self, start_rva: int, next_start: int) -> tuple[int, bool]:
        """(end_rva, is_thumb) for scanning the function at start_rva.

        Uses the exact .pdata end + mode when available; falls back
        to ``next_start`` in ARM mode when there is no entry or the
        entry has no usable end (length-0 entry).
        """
        e = self.by_start.get(start_rva)
        if e is not None and e.has_exact_end:
            return e.end_rva, e.is_thumb
        return next_start, False


def _image_limit(pe: PEFile, data: bytes) -> int:
    """Upper bound for a plausible RVA: end of the last section."""
    limit = 0
    for s in pe.sections:
        end = s.virtual_address + max(s.raw_size, s.virtual_size)
        if end > limit:
            limit = end
    return limit or len(data)


def _decode_entries(raw: bytes, image_base: int, limit: int,
                    notes: list[str]) -> tuple[list[PdataFunction], int]:
    """Decode 8-byte entries from raw bytes.

    Returns (entries, n_dropped). BeginAddress is VA-form: the RVA
    is ``begin_va - image_base``. An entry whose VA-form RVA falls
    outside [0, limit) is dropped and counted -- on this image that
    happens only for corrupt directories (see kernel.dll).
    """
    entries: list[PdataFunction] = []
    n_dropped = 0
    for i in range(len(raw) // 8):
        begin_va, word = struct.unpack_from("<II", raw, i * 8)
        begin_rva = begin_va - image_base
        if not 0 <= begin_rva < limit:
            n_dropped += 1
            continue
        prolog = word & 0xFF
        flen = (word >> 8) & 0x3FFFFF
        is32 = (word >> 30) & 1
        exc = (word >> 31) & 1
        insn_bytes = 4 if is32 else 2
        entries.append(PdataFunction(
            start_rva=begin_rva,
            end_rva=begin_rva + flen * insn_bytes,
            prologue_len=prolog,
            length_insns=flen,
            is_arm32=bool(is32),
            has_exception=bool(exc),
            begin_va=begin_va,
        ))
    entries.sort(key=lambda e: e.start_rva)
    return entries, n_dropped


def parse_pdata(pe: PEFile, data: bytes,
                module_name: str | None = None) -> PdataResult:
    """Parse the .pdata exception directory of one module.

    ``module_name`` (e.g. "kernel.dll") is used only for the
    untrusted-module exclusion; pass None to skip it. The result
    is empty (with a note) when the module has no exception
    directory and no .pdata section.
    """
    res = PdataResult()
    if module_name is not None and module_name.lower() in UNTRUSTED_PDATA_MODULES:
        res.notes.append("untrusted-pdata-format:excluded")
        return res

    limit = _image_limit(pe, data)
    raw: bytes | None = None
    if len(pe.data_directories) > DD_EXCEPTION:
        dd_rva, dd_size = pe.data_directories[DD_EXCEPTION]
        if dd_rva and dd_size:
            off = pe.rva_to_offset(dd_rva)
            if off is not None:
                raw = data[off:off + dd_size]
                res.source = "exception-directory"
                if dd_size % 8:
                    res.notes.append(f"pdata-size-not-multiple-of-8:{dd_size}")
            else:
                res.notes.append("pdata-directory-rva-unmapped")
    if raw is None:
        # Fallback: the .pdata section itself (same 8-byte layout).
        for s in pe.sections:
            if s.name == ".pdata" and s.raw_size >= 8:
                raw = data[s.raw_offset:s.raw_offset + s.raw_size]
                res.source = ".pdata-section"
                break
    if raw is None:
        res.notes.append("no-exception-directory")
        return res

    res.n_raw = len(raw) // 8
    entries, n_dropped = _decode_entries(raw, pe.image_base, limit, res.notes)
    res.n_dropped = n_dropped
    if n_dropped:
        res.notes.append(f"dropped-out-of-range:{n_dropped}")
    # Duplicate starts (same function listed twice): keep the first.
    by_start: dict[int, PdataFunction] = {}
    for e in entries:
        by_start.setdefault(e.start_rva, e)
    if len(by_start) != len(entries):
        res.notes.append(f"duplicate-starts:{len(entries) - len(by_start)}")
    res.entries = [by_start[s] for s in sorted(by_start)]
    res.by_start = by_start
    res.n_zero_length = sum(1 for e in res.entries if not e.has_exact_end)
    res.n_thumb = sum(1 for e in res.entries if e.is_thumb)
    res.n_exception = sum(1 for e in res.entries if e.has_exception)
    return res
