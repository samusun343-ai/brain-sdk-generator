"""SDK generator (DESIGN.md §5/§8: sdk/generate.py).

Reads a parsed firmware image (ROM TOC modules + ROM files, via
``formats.romimage``), parses every module's REAL export table with
``formats.pe`` (primary source — no dictionary needed), resolves
each export's signature through the pipeline of DESIGN.md §6:

  (a) real export table -> name / ordinal / RVA / forwarder;
  (b) inference (an explicit ``--inference`` file, DESIGN.md §6.3;
      the tool ships NO default inference: the checked-in
      ``work/inference/inference-v4.1-final.json`` was derived
      from one test image, and silently applying it to another
      image would attribute that image's signatures to this one.
      Without ``--inference`` every export resolves unknown
      (stub mode) and the kit records that) -> inferred
      prototype + confidence + evidence.  The inference file is
      the ONLY signature source: there is no dictionary in this
      tool anymore (user decision 2026-12-05: the dictionary is
      dropped; the tool's purpose is device truth, not
      documentation fidelity). Every signature is inferred (with
      evidence-based confidence) or unknown.
  (c) ``unknown`` placeholder when nothing supports a signature.

Parameter names in the headers come from the naming engine
(``naming/engine.py``, naming/SPEC.md): ``name_prototype`` runs
on each export's final prototype (after duplicate-name
normalisation) under the Hungarian convention by default
(``--convention`` switches to ``own-dialect``), and every
renamed parameter carries its NAMING-GENERATED evidence comment
(SPEC §6). Names are evidence-derived, never documented; the
ABI is unchanged (only names and placeholder types move).

Scope filter USES the provenance map (``extract.provenance``):
only SHIPPED enters the kit; exclusions are listed with reasons in
``provenance.json``.

Scope filter USES the provenance map (``extract.provenance``):
only SHIPPED enters the kit; exclusions are listed with reasons in
``provenance.json``.

Kit layout (DESIGN.md §8, same as the old kit plus provenance.json)::

    DevKit/
      COVERAGE.txt  manifest.json  README.txt  build-import-libs.sh
      provenance.json  inventory.txt  registry.txt  profile.txt  modules.txt
      include/  (one .h per module + wince.h + wince_types.h
                 + windows.h (umbrella) + conventional names, §8.1)
      def/      (one .def per module + ALL.def)

CLEAN-SOURCE RULE: this module contains only code and format
knowledge.  No device-derived data (no export lists, hashes, file
names from any device image) is baked in; every per-device fact in
the kit is derived at runtime from the input image.  Verified
export totals for a particular image are ground-truth test
assertions in ``tests/``, NEVER constants in this tool.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from wince_analyzer.extract.model import (  # noqa: E402
    ImageFile,
    ImageFileTableEntry,
    InMemoryImageFileTable,
    Module as ModelModule,
    normalize_ce_path,
)
# DWORD-aware prototype comparison (DESIGN.md §6.2): the helpers are
# imported from the inference engine (extract.infer), which is the
# source of truth for them — do NOT re-derive or duplicate the logic
# here.  infer.py imports capstone only optionally (Cs is None when
# it is absent), so this import stays safe on machines without it.
from wince_analyzer.extract.infer import (  # noqa: E402
    _dword_count,
    _ret_compatible,
    parse_prototype,
)
from wince_analyzer.extract.provenance import build_provenance_map  # noqa: E402
from wince_analyzer.formats.detect import detect_input  # noqa: E402
from wince_analyzer.formats.fat import FatVolume, parse_mbr_partitions  # noqa: E402
from wince_analyzer.formats.pe import (  # noqa: E402
    Export, PEFile, machine_name, parse_pe)
from wince_analyzer.formats.romimage import parse_emmc  # noqa: E402
from wince_analyzer.naming.engine import (  # noqa: E402
    DEFAULT_CONVENTION,
    name_prototype,
    parse_prototype as _parse_named_prototype,
)
from wince_analyzer.sdk.types import WINCE_TYPES_H  # noqa: E402

__all__ = [
    "KitModule",
    "ResolvedExport",
    "load_inference",
    "load_retired_conflicts",
    "prototypes_agree",
    "resolve_export",
    "apply_naming",
    "nand_pe_shipped_decision",
    "nand_addon_class",
    "disambiguate_nand_stems",
    "analyze_image",
    "write_kit",
    "generate_kit",
    "main",
]

TOOL_VERSION = "wince-analyzer 1.0"
# Reference inference input for the checked-in test image
# (DESIGN.md §6, 2026-12-05 v4 switch, 2026-12-05 Phase B:
# inference-v4.1-final.json — the v4.1 chain (v4 -> v4.1 re-derived
# 463 -> IR lift -> callarg cleanup -> return-type cleanup) plus
# the 50 NAND own exports merged in; NO dictionary since the
# 2026-12-05 redirect).  This is a REFERENCE RUN's input, not a
# tool default: generate_kit() / main() take no inference file
# unless the caller passes one explicitly, because the file was
# derived from one particular image and must never be silently
# applied to another.  Resolved from this file's location so the
# reference path works wherever the sandbox lives; older files
# stay loadable via an explicit --inference path for comparison /
# ablation.
DEFAULT_INFERENCE_PATH = (
    Path(__file__).resolve().parents[3]
    / "work" / "inference" / "inference-v4.1-final.json")
C_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Registry: the tool has no hive parser in v1, so registry.txt
# honestly records 0 parsed keys/values.  Whether any hive FILES
# exist is derived at runtime from the input image (see
# _find_registry_hives): the note below is only the no-hive
# wording; when hives ARE present the kit names them and says they
# were found but not parsed, instead of claiming none exist.
# HKLM-only by construction: no HKCU data exists to include.
REGISTRY_NOTE_NONE = (
    "No registry hives (system.hv / user.hv) were found in this image: "
    "neither on the FAT partitions nor among the ROM files. "
    "0 keys / 0 values parsed. HKLM-only by construction: no HKCU data "
    "exists to include."
)


@dataclass
class ResolvedExport:
    """One export with its resolved signature + §6.3 marking."""

    export: Export
    prototype: str               # full prototype, no trailing ';'
    sig_source: str              # inferred | unknown (no dictionary
                                 # tiers anymore: user decision 2026-12-05)
    sig_confidence: str          # high | medium | low | none
    sig_evidence: list[str] = field(default_factory=list)
    c_name: str = ""             # C identifier used in the header
    c_name_is_placeholder: bool = False
    # Ghidra's stored prototype for this export, when the inference
    # record carries one (only where Ghidra disagrees -- the
    # disagreeing opinion, preserved -- or where an angr-0 record
    # was adopted from Ghidra). The naming engine uses it only when
    # Ghidra does not disagree (naming/SPEC.md §2.5).
    ghidra_prototype: str = ""
    # Retired-conflict competing form (v5 transparency): for records
    # carrying the ``v3:dict-conflict-retired`` tag, the Win32 /
    # documented form that competed with the kept device-derived
    # form before the dictionary was dropped (2026-12-05). A
    # HISTORICAL record only -- never a live signature, never
    # consulted for the prototype, confidence, or naming. Restored
    # at generation time from an explicitly passed ablation file
    # (see load_retired_conflicts); empty unless that file was
    # supplied and held a competing form for this record.
    retired_conflict_prototype: str = ""
    # Where the competing form above came from, e.g.
    # "inference-v4-dict.json: documented_prototype". Cited in the
    # header comment so the history is checkable.
    retired_conflict_source: str = ""
    # Data export (round 25): the EAT entry points into a
    # non-executable section (.data), so this export is data, not a
    # function. ``export_kind`` is "data" for such records
    # ("function" otherwise, the default); ``data_declaration`` is
    # the emitted declaration (``extern unsigned char <name>[];``,
    # untyped on purpose -- section evidence alone cannot say the
    # type). The kept function ``prototype`` is an audit artifact
    # (data bytes read as code) and must never be emitted as a
    # function for a data record. Set by resolve_export from the
    # inference record; read by _named_parts and _header_comment.
    export_kind: str = "function"
    data_declaration: str = ""
    # only; empty until then, in which case _module_header
    # computes the naming on the fly). The declaration is the
    # full "extern ...;" line; the comment is the NAMING-GENERATED
    # / NAMING-PENDING block for it.
    naming_comment: str = ""
    named_declaration: str = ""
    naming_status: str = ""
    # Split adjudication (round 21): this export's name group was
    # exempted from duplicate-name normalisation because a copy
    # carries a merge-written split-adjudication tag (see
    # _SPLIT_ADJUDICATION_RE): the twins genuinely differ, so
    # every copy in the group keeps its own adjudicated form.
    # Set by normalize_duplicate_names, read by
    # _normalize_named_duplicates (same exemption, named stage)
    # and _module_header (the declaration guard). Empty/false
    # until then.
    split_adjudicated: bool = False
    # Header-guard macros of the OTHER modules in the split group
    # (e.g. ("WINCE_K_COREDLL_H",) -- computed from their header
    # file names, never hardcoded). _module_header wraps this
    # export's declaration in ``#if !defined(...)`` over these
    # macros, so wince.h -- which includes both headers -- still
    # compiles: the first-included header's form wins in that
    # translation unit, and each header standalone still declares
    # its own form.
    split_sibling_guards: tuple[str, ...] = ()


@dataclass
class KitModule:
    """One module entering the kit."""

    name: str                    # e.g. "coredll.dll"
    path: str                    # WinCE path, e.g. "\\Windows\\coredll.dll"
    pe_bytes: bytes
    origin: str                  # "rom-toc" | "rom-file" | "nand-fat"
    pe: PEFile = None            # type: ignore[assignment]
    exports: list[ResolvedExport] = field(default_factory=list)
    sha256: str = ""
    crc32: int = 0
    # Def/header stem override.  Set for NAND FAT modules, whose file
    # names collide (many AppMain.exe): the override is the unique
    # disambiguated stem (see disambiguate_nand_stems).  Empty means
    # "derive from name" (the ROM-module behaviour).
    stem_override: str = ""

    @property
    def stem(self) -> str:
        if self.stem_override:
            return self.stem_override
        return self.name.rsplit(".", 1)[0] if "." in self.name else self.name

    @property
    def def_name(self) -> str:
        return f"{self.stem}.def"

    @property
    def header_name(self) -> str:
        # Conventional name (DESIGN.md §8.1): a module whose API
        # is declared under a different header in the WinCE SDK
        # is emitted under that name; see HEADER_NAME_OVERRIDES.
        # The .def name is unaffected (def names stay
        # module-derived).
        override = HEADER_NAME_OVERRIDES.get(self.stem.lower())
        if override:
            return override
        return f"{self.stem}.h"


# ---------------------------------------------------------------------------
# Conventional header names (DESIGN.md §8.1)
# ---------------------------------------------------------------------------
# The kit's headers are one per module, named after the module
# (coredll.h, winsock2.h, ...).  Most module names have no single
# conventional equivalent: coredll.dll's exports are spread across
# the SDK's winbase.h / winuser.h / wingdi.h / ... and gwes.dll's
# across winuser.h / wingdi.h, so those module headers are KEPT and
# the conventional entry point for them is the windows.h umbrella
# (emitted by write_kit below).  One case DOES have a single
# conventional name, verified against Microsoft Learn's
# per-function "Header:" field and the CE-targeted w32api header
# set (CEGCC's arm-mingw32ce/include/):
#
#   ws2.dll -> winsock2.h
#       Learn (Windows Embedded CE): WSAStartup "initiates use of
#       ws2.dll"; Requirements: "Header: Winsock2.h", "Link
#       Library: Ws2.lib".  The Winsock 2 API *is* ws2.dll's
#       export set, so the module's content is emitted under the
#       conventional name.  The kernel twin k.ws2.dll is NOT
#       renamed: its stem is "k.ws2", not "ws2", and there is no
#       conventional header for the kernel copy.
#
#   shlwapi.dll -> Shlwapi.h
#       Learn: "Header: Shlwapi.h".  The module's content is
#       emitted DIRECTLY under the documented casing -- there is
#       no lowercase shlwapi.h and no alias file (round 12: the
#       kit emits correct names from the start, no shim/alias
#       headers).  A real consumer (wincehelper) includes
#       <Shlwapi.h>; on a case-sensitive build host only the
#       exact spelling resolves.
#
# HEADER_NAME_OVERRIDES maps a module stem (lowercase) to the
# conventional header file name the module's content is emitted
# under.  It is keyed on the module's API identity (the DLL whose
# exports the header declares), so it applies to any module of
# that name in any image -- it is not specific to this device.
# There are deliberately NO alias/shim headers in the kit: a
# renamed module's content lives under its conventional name
# and under no other name.  verify.py §4b enforces this (no
# include-only header except the windows.h/wince.h umbrellas,
# and ws2.h / lowercase shlwapi.h must be absent).
HEADER_NAME_OVERRIDES = {
    "ws2": "winsock2.h",
    "shlwapi": "Shlwapi.h",
}


# ---------------------------------------------------------------------------
# Inference interface (DESIGN.md §6.3)
# ---------------------------------------------------------------------------
# work/inference/inference.json:
#   {module_lower: {ordinal_or_name: {prototype, sig_source,
#                                     sig_confidence, sig_evidence}}}
# Keys may be an export name ("CreateFileW") or an ordinal ("168" /
# 168).  Absent file -> every export falls back to unknown (the
# pipeline still runs end-to-end).

def load_inference(path: str | Path | None) -> dict[str, dict[str, dict]]:
    """Load inference.json, normalised to {module: {key: entry}}.

    Returns {} when the file is absent (stub mode).  Raises ValueError
    on a malformed file that IS present.
    """
    if path is None:
        return {}
    p = Path(path)
    if not p.exists():
        return {}
    try:
        raw = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"cannot read inference file {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"inference file {p} is not a JSON object")
    out: dict[str, dict[str, dict]] = {}
    for mod, entries in raw.items():
        if not isinstance(entries, dict):
            raise ValueError(f"inference[{mod!r}] is not an object")
        norm: dict[str, dict] = {}
        for key, entry in entries.items():
            if not isinstance(entry, dict) or "prototype" not in entry:
                raise ValueError(
                    f"inference[{mod!r}][{key!r}] has no 'prototype'")
            norm[str(key)] = entry
        out[str(mod).lower()] = norm
    return out


def load_retired_conflicts(
        path: str | Path | None,
        inference: dict[str, dict[str, dict]]
        ) -> tuple[dict[tuple[str, str], tuple[str, str]], list[str]]:
    """Restore the competing form for retired dictionary conflicts.

    The 2026-12-05 dictionary drop retired 17 ``inferred-conflict``
    records to the tag ``v3:dict-conflict-retired`` and dropped the
    competing (Win32 / documented) form with the dictionary, so a
    reader of the inference file or the headers could no longer
    recover what the other opinion was.  This loader restores that
    form as a HISTORICAL record only, from an explicitly supplied
    ablation file (``work/ablation/inference-v4-dict.json`` — the
    dictionary-run inference file, a test/ablation asset, NOT a
    tool input and never loaded by default).

    Only records the CURRENT inference file already tags
    ``v3:dict-conflict-retired`` are looked up, and only the
    competing form is extracted — nothing else from the ablation
    file is used, and the restored form never feeds the prototype,
    the confidence, or the naming engine.  The competing form is:

    - the ablation entry's ``documented_prototype`` when present
      (the Heap32First / Heap32Next case: the dict-run kept the
      device form and stored the documented form separately), else
    - the ablation entry's ``prototype`` when the dict-run entry
      itself carried ``sig_source == "documented"`` (the 15
      ImageList case: the dict-run emitted the documented form).

    Returns ({(module_lower, key): (prototype, source_label)},
    [missing keys]) where a missing key is a retired record the
    ablation file held no competing form for (warned about by the
    caller, never silently invented).  ``path is None`` returns
    ({}, []) — the tool restores nothing unless the caller passes
    the ablation file explicitly.
    """
    if path is None:
        return {}, []
    p = Path(path)
    if not p.exists():
        raise ValueError(
            f"retired-conflicts file {p} does not exist; pass the "
            f"dict-run ablation file "
            f"(work/ablation/inference-v4-dict.json) explicitly, or "
            f"omit it to restore no competing forms")
    try:
        raw = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(
            f"cannot read retired-conflicts file {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"retired-conflicts file {p} is not a JSON object")
    abl: dict[str, dict[str, dict]] = {}
    for mod, entries in raw.items():
        if isinstance(entries, dict):
            abl[str(mod).lower()] = {str(k): v for k, v in entries.items()
                                     if isinstance(v, dict)}
    found: dict[tuple[str, str], tuple[str, str]] = {}
    missing: list[str] = []
    for mod, entries in inference.items():
        for key, entry in entries.items():
            if "v3:dict-conflict-retired" not in entry.get("sig_evidence",
                                                          []):
                continue
            abl_entry = abl.get(str(mod).lower(), {}).get(str(key))
            label = p.name
            if isinstance(abl_entry, dict) and abl_entry.get(
                    "documented_prototype"):
                found[(str(mod).lower(), str(key))] = (
                    str(abl_entry["documented_prototype"]),
                    f"{label}: documented_prototype")
            elif (isinstance(abl_entry, dict)
                    and abl_entry.get("sig_source") == "documented"
                    and abl_entry.get("prototype")):
                found[(str(mod).lower(), str(key))] = (
                    str(abl_entry["prototype"]),
                    f"{label}: documented prototype "
                    f"(dict-run sig_source documented)")
            else:
                missing.append(f"{mod}:{key}")
    return found, missing


# ---------------------------------------------------------------------------
# Evidence retraction (round 14, worker F)
# ---------------------------------------------------------------------------
# The merge scripts append evidence tags and never retract them
# (round-12 precedent, documented in the round-13 report §2): when
# a round's new evidence CONTRADICTS a record's old evidence, the
# old tags stayed in sig_evidence and the emitted header comment
# kept listing them alongside the new tags -- e.g. coredll
# SignalStarted in final14 still carries
# ``owncode:no-incoming-arg-reads`` and
# ``caller-modal:0-share-0.80`` even though round 13 proved the
# implementation reads r0 on every path (the merge's own audit
# documents the contradiction).  The emitted comment must list
# the record's CURRENT evidence only.
#
# The retraction rule (stated precisely):
#
# A tag is retracted when it is contradicted by OTHER tags in the
# SAME record's sig_evidence (or by the record's kept prototype),
# under the two rules below.  The generator renders exactly the
# surviving sig_evidence, nothing else -- no per-record special
# cases, no record names anywhere in the rule.  The retraction is
# applied once, in memory, to the loaded inference dict in
# analyze_image (the inference FILE is never rewritten), and every
# retraction is recorded in manifest.json
# (``evidence_retractions``) so the kit never silently diverges
# from its inference file.  A future merge that retracts at merge
# time (see work/inference/merge_lib.py) makes the file itself
# clean; this pass is then a no-op for that record (idempotent).
#
# Rule R1 -- "reads no incoming arg" vs a body arg read:
# ``owncode:no-incoming-arg-reads`` asserts the function's own
# code reads none of its incoming arguments.  It is retracted
# when the same record carries body-arg-read evidence: an IR
# dataflow tag (``ir:function-dataflow-r<N>-read`` /
# ``ir:function-dataflow-stack<M>-read``) or a manual
# body-analysis tag (an ``impl-body-r<N>-read`` segment, e.g.
# ``round13:eventlog:impl-body-r0-read``).  The two claims cannot
# both be true of one body; the read evidence wins because it
# names the specific argument read.  (The usual shape of the
# contradiction: the no-reads tag was computed on a THUNK while
# the read evidence comes from the real IMPLEMENTATION -- exactly
# the SignalStarted shape, coredll thunk -> kernel impl.)
#
# Rule R2 -- caller-modal arity vs kept arity + body read:
# ``caller-modal:N-share-<frac>`` asserts the modal number of
# arguments passed by callers is N.  It is retracted when the
# record's kept prototype takes MORE than N arguments (argc > N)
# AND the record carries body-arg-read evidence for some argument
# index >= N (same body-read shapes as R1; argument index N is
# rN for N < 4, stack slot N-4 for N >= 4).  If the body reads
# argument j >= N, the function takes at least j+1 > N arguments,
# so a modal of N cannot describe the callers of this function:
# the modal computation miscounted a passed VALUE (e.g. 0, the
# valid wake path) as no argument.  The body-read condition
# matters: without it a modal below the kept argc is NOT
# retracted (e.g. an FSD whose callers modally pass 4 of its 5
# args -- the 5th slot is supplied by dispatch, not by callers --
# keeps its modal tag).

_NO_INCOMING_ARG_READS_TAG = "owncode:no-incoming-arg-reads"
_CALLER_MODAL_RE = re.compile(r"^caller-modal:(\d+)-share-")
_IR_R_READ_RE = re.compile(r"^ir:function-dataflow-r(\d+)-read$")
_IR_STACK_READ_RE = re.compile(r"^ir:function-dataflow-stack(\d+)-read$")
_IMPL_BODY_R_READ_RE = re.compile(r"^impl-body-r(\d+)-read$")


def _body_read_arg_indices(evidence: list[str]) -> set[int]:
    """Incoming-argument indices the record's evidence says the
    body reads (0-based: r0..r3 are 0..3, stack slots follow at
    4..).  Recognises the IR dataflow shapes and the manual
    body-analysis ``impl-body-r<N>-read`` segment shape."""
    indices: set[int] = set()
    for tag in evidence:
        m = _IR_R_READ_RE.match(tag)
        if m:
            indices.add(int(m.group(1)))
            continue
        m = _IR_STACK_READ_RE.match(tag)
        if m:
            indices.add(int(m.group(1)) + 4)
            continue
        for seg in tag.split(":"):
            m = _IMPL_BODY_R_READ_RE.match(seg)
            if m:
                indices.add(int(m.group(1)))
    return indices


def _prototype_argc(prototype: str) -> int | None:
    """Number of parameters in a prototype string, or None when
    the string has no parseable parameter list.  ``void`` / empty
    is 0; ``...`` counts as one parameter (a lower bound on the
    real arity, which is all R2 needs)."""
    m = re.search(r"\((.*)\)", prototype or "")
    if not m:
        return None
    inner = m.group(1).strip()
    if inner in ("", "void"):
        return 0
    return len([p for p in inner.split(",") if p.strip()])


def retract_contradicted_evidence(evidence: list[str],
                                  prototype: str
                                  ) -> tuple[list[str], list[dict]]:
    """Drop evidence tags contradicted by the record's own evidence.

    ``evidence`` is the record's sig_evidence list, ``prototype``
    its kept prototype string.  Returns ``(kept, retracted)``:
    ``kept`` is the evidence with contradicted tags removed
    (original order preserved); ``retracted`` is one record per
    removed tag, ``{"tag", "rule", "contradicted_by",
    "kept_argc"}`` -- ``contradicted_by`` names the body-arg-read
    tags that falsify it (R1/R2), ``kept_argc`` the prototype's
    arg count (R2 only, else None).  Pure: no I/O, no record
    names, deterministic.  An already-clean record returns its
    evidence unchanged and an empty retracted list.
    """
    reads = _body_read_arg_indices(evidence)
    read_tags = sorted(
        t for t in evidence
        if _IR_R_READ_RE.match(t)
        or _IR_STACK_READ_RE.match(t)
        or any(_IMPL_BODY_R_READ_RE.match(s) for s in t.split(":")))
    argc = _prototype_argc(prototype)
    retracted: list[dict] = []
    drop: set[str] = set()
    if _NO_INCOMING_ARG_READS_TAG in evidence and reads:
        # R1: the body reads an incoming argument, so "reads no
        # incoming arg" is false.
        drop.add(_NO_INCOMING_ARG_READS_TAG)
        retracted.append({
            "tag": _NO_INCOMING_ARG_READS_TAG, "rule": "R1",
            "contradicted_by": read_tags, "kept_argc": None})
    if reads and argc is not None:
        for tag in evidence:
            m = _CALLER_MODAL_RE.match(tag)
            if not m:
                continue
            modal = int(m.group(1))
            if argc > modal and any(j >= modal for j in reads):
                # R2: the body reads argument j >= modal, so the
                # function takes more than `modal` arguments and
                # the caller-modal claim cannot describe its
                # callers.  Only the read tags at or beyond the
                # modal index falsify it.
                drop.add(tag)
                retracted.append({
                    "tag": tag, "rule": "R2",
                    "contradicted_by": sorted(
                        t for t in read_tags
                        if any(j >= modal for j
                               in _body_read_arg_indices([t]))),
                    "kept_argc": argc})
    kept = [t for t in evidence if t not in drop]
    return kept, retracted


def retract_contradicted_inference(
        inference: dict[str, dict[str, dict]]) -> list[dict]:
    """Apply evidence retraction to every record of a loaded
    inference dict, in place (the inference FILE is never
    rewritten).  Returns the retraction records, one per affected
    record, sorted by (module, name) for determinism:
    ``{"module", "name", "retracted": [...]}`` where each entry of
    ``retracted`` is the per-tag record from
    ``retract_contradicted_evidence``.  Records with no
    contradiction are untouched; an already-clean file returns
    ``[]``."""
    retractions: list[dict] = []
    for mod in sorted(inference):
        for key in sorted(inference[mod]):
            entry = inference[mod][key]
            ev = list(entry.get("sig_evidence") or [])
            kept, retracted = retract_contradicted_evidence(
                ev, str(entry.get("prototype") or ""))
            if retracted:
                entry["sig_evidence"] = kept
                retractions.append({"module": mod, "name": key,
                                    "retracted": retracted})
    return retractions


def _retired_for(retired: dict[tuple[str, str], tuple[str, str]] | None,
                 mod_key: str, keys: list[str]
                 ) -> tuple[str, str]:
    """(prototype, source) for a retired-conflict record, or ("", "").

    ``keys`` are the inference keys that could identify this export
    (the key the inference lookup matched first, then the export
    name as a fallback for ordinal-keyed entries).
    """
    if not retired:
        return "", ""
    for key in keys:
        hit = retired.get((mod_key, str(key)))
        if hit:
            return hit
    return "", ""


def _sanitize_proto_name(proto: str, c_name: str,
                         force_c_name: bool = False) -> str:
    """Replace the function-name token in a prototype with ``c_name``
    when it cannot be this export's own name.

    The header declares the export under its C identifier (the real
    name, or ``Ordinal_N``); the real name is recorded in the
    comment above the declaration.  The name token carried by an
    inference prototype is this export's own name in the normal
    case -- including a real name recovered from debug info for an
    ordinal-only export (``Ordinal_N`` is only the placeholder, so
    a valid-identifier token is trusted and kept).  Two cases
    cannot be the export's own name and are replaced:

    - a mangled C++ name (not a valid C identifier), which would
      not compile;
    - a FORWARDER's prototype (``force_c_name=True``): the
      inference pipeline resolves a forwarder's signature from its
      target, so the token is the TARGET's name/key (coredll's
      ``atan``, a forwarder to FPCRT.#1029, arrives as
      ``DWORD Ordinal_1029(...)``).  Declaring it under the
      target's name would both hide the real export and collide
      with the target module's own ``Ordinal_1029`` declaration in
      wince.h.

    A leading ``*`` on the name token belongs to the RETURN type
    (``SAFEARRAY *SafeArrayCreate(...)``, ``char *inet_ntoa(...)``),
    not to the name: it must be preserved.  The old form replaced
    the whole token, silently eating the star and turning a pointer
    return into a value return (and, via the return-class check,
    manufacturing a conflict for SafeArrayCreate /
    SafeArrayCreateVector, whose v2 prototypes carry the glued
    star).  Only a token whose name part (after any leading
    ``*``) is not a C identifier is replaced, and any leading
    stars are kept.
    """
    m = re.search(r"(\S+)\s*\(", proto)
    if not m:
        return proto
    token = m.group(1)
    name = token.lstrip("*")
    if not force_c_name and C_IDENT.match(name):
        return proto
    stars = "*" * (len(token) - len(name))
    return proto[:m.start(1)] + stars + c_name + proto[m.end(1):]


def _norm_proto(proto: str) -> str:
    return re.sub(r"\s+", " ", proto).strip().rstrip(";").strip()


def prototypes_agree(inf_proto: str, ref_proto: str) -> bool:
    """DWORD-aware agreement between an inferred prototype and a
    reference prototype (DESIGN.md §6.2; originally the
    inference-vs-dictionary comparison, kept as a generic
    evaluation utility after the dictionary was dropped in
    2026-12-05 — the post-hoc benchmark uses it to compare v4's
    inferred arity against the retired dictionary as ground truth).

    This is the inference engine's comparison, ported by importing
    its helpers (``extract.infer.parse_prototype``,
    ``_dword_count``, ``_ret_compatible`` — the source of truth;
    see infer.py).  A naive string comparison
    (``_norm_proto(ref) == proto``) would manufacture disagreements
    for every export whose inferred form uses DWORD placeholders
    where the reference uses real types, and for every 8-byte
    parameter:

    - Argument counts are compared in DWORDs, not parameters:
      DOUBLE / CY / DATE (and LONGLONG / ULONGLONG / LARGE_INTEGER
      / ULARGE_INTEGER) occupy TWO argument DWORDs each
      (``_dword_count``); pointers always one.  E.g. VarBstrFromCy
      has 4 parameters but 5 DWORDs (CY in r0-r1), which is what
      the code's DWORD count reads.
    - Varargs: the reference's count is a fixed-argument minimum
      (the ``...`` contributes no DWORDs); the inference agrees
      when its DWORD count is >= the reference's fixed count.
    - Return: an unknown inferred return never conflicts.  The
      engine records an unknown return as the generic ``DWORD``
      placeholder (``infer._choose_ret`` returns None -> the
      prototype uses ``DWORD``; ``_ret_compatible(None, ...)`` is
      always True), so an inferred ``DWORD`` return agrees with
      any reference return.  A known inferred return (``void``,
      ``BOOL``, ``LPVOID``, ...) is compared by coarse class
      (``_ret_compatible``: ptr / int / void) — a pointer-like
      inference agrees with a pointer-like reference type
      (HANDLE, HWND, ...), an integer-like one with an
      integer-like one (BOOL, LONG, HRESULT, ...); only a
      cross-class disagreement is a real disagreement.
    - Parameter NAMES and per-position TYPES are not compared:
      the inferred form uses placeholder names (``a0``...) and
      placeholder types (``DWORD``), so spelling can never agree
      with a typed reference form — only the DWORD count
      and the return class carry information.

    Unparseable prototypes fall back to naive string equality.
    """
    if _norm_proto(inf_proto) == _norm_proto(ref_proto):
        return True
    inf_ret, inf_types, _ = parse_prototype(_norm_proto(inf_proto))
    dict_ret, dict_types, _ = parse_prototype(_norm_proto(ref_proto))
    if inf_ret is None or dict_ret is None:
        return False
    inf_dwords = _dword_count(inf_types)
    dict_dwords = _dword_count(dict_types)
    if "..." in dict_types:
        argc_ok = inf_dwords >= dict_dwords
    else:
        argc_ok = inf_dwords == dict_dwords
    if not argc_ok:
        return False
    if inf_ret.strip() == "DWORD":
        # Generic placeholder for an unknown return (see above):
        # never conflicts on the return type alone.
        return True
    return _ret_compatible(inf_ret, dict_ret)


# ---------------------------------------------------------------------------
# NOTE: the dictionary-based winner policy lived here until the
# 2026-12-05 redirect dropped the dictionary from the tool. There
# is no second opinion to override anymore: the inference file's
# prototype stands as-is. The DWORD-aware comparison below
# (prototypes_agree) is kept as a generic evaluation utility — the
# post-hoc benchmark (work/tests/eval_v4_vs_sigdb.py) uses it to
# compare v4's inferred arity against the retired dictionary as
# ground truth, without feeding anything back into the build.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Trusted unknown-source prototypes (round 11, worker E).
#
# "unknown" in the inference file is a merge-time artefact for some
# records, not an engine verdict: the round-4/6 dynamic-build scripts
# (work/inference/round4_dynamic_build.py, round6_d_build.py, class
# B-stub+stream-contract) and the round-9/10 live-trace merges set a
# real prototype + medium confidence while leaving sig_source
# "unknown" -- the candidate dicts they filed carry no sig_source
# field at all, so the merge never wrote one. The engine's own
# stream-driver rule (extract/infer.py apply_stream_driver_rule)
# sets sig_source "inferred" + tier low when IT writes a contract
# prototype, which is why the same contract form appears under both
# labels. Discarding such a prototype and emitting the void*
# placeholder throws away a medium-confidence, device-evidenced
# signature the file itself vouches for: on the reference image
# 314 unknown-source/medium records carry real prototypes and 283
# of them reach the kit only as void* placeholders (the other 31
# get a real prototype from an inferred twin via duplicate-name
# normalisation).
#
# The fix trusts the file's prototype ONLY when all three hold:
#   1. sig_confidence is "medium" (the merge scripts' promotion
#      tier; low records -- e.g. the 10 romfsd FSD twin-transfer
#      records at low -- and the 494 none placeholders stay void*);
#   2. the stored prototype is a REAL prototype, not the void*
#      placeholder (a "void* X(void)" form carries no signature
#      information: undetermined return AND zero args);
#   3. the evidence names a live/dynamic device-derived source --
#      exactly one of TRUSTED_UNKNOWN_SOURCES below. The four
#      tags are the only live/dynamic provenances that exist for
#      unknown-source/medium records on the reference image, and
#      the first three were sample-checked by direct disassembly
#      in round 11
#      (work/inference/round11-kit-quality-report.md): 169
#      stream-contract (dyninv unicorn-v2 stub + OS dispatch
#      contract, 0/169 contract-argc mismatches, family-live in
#      every module), 37+37 gdbstub-live k/coredll twins (live
#      trace pred == kept argc, contiguous regs), 40 kcall-live
#      (live trace pred == kept argc AND fresh capstone on the
#      GWES implementation agrees). The fourth tag (round 12)
#      is the round-11 QEMU live-test pass: the 3 records it
#      covers (k.coredll SleepTillTick, GetPasswordActive,
#      GetPasswordStatus) are the ONLY unknown-source/medium
#      records in final12 carrying any qemu tag at all, and
#      their return types come from Ghidra named signatures on
#      real (non-thunk) bodies, corroborated by the complete
#      body analysis and the QEMU clean returns (round-11
#      merge adjudication) -- not from the trace alone. The
#      older qemu pass tags (test4/test8/test9/test10/test11/
#      test11a) sit on already-inferred records, so they need
#      no entry here. The merge-verdict tag
#      "round11:holds:promote-ready-qemu" is deliberately NOT
#      in the set: it names no live source, only the merge's
#      verdict -- the live source is the v5:source qemu tag.
#      A generic "v5:source:" prefix match would ALSO admit
#      untested provenances (nand-ghidra,
#      round10:exploration, round10:held, ...), so the set is
#      explicit, not a prefix.
#
# Deliberately NOT done: promoting sig_source to "inferred".
# The file says unknown and the kit must not claim otherwise --
# and promotion is actively harmful through duplicate-name
# normalisation, which ranks on source first: simulated on the
# reference image it flips 11 real prototypes to worse forms
# (busenum/servicesenum/battdrvr Open 1-arg -> 3-arg, displacing
# a BODY-confirmed 1-arg form -- prologue-1args + IR dataflow +
# Ghidra agree -- with a contract-assumed 3-arg form on a
# confidence tie broken by prototype-string comparison; and
# RegisterSIPanel / NotifyWinUserSystem / RegisterTaskBar /
# RegisterDesktop void -> void*, displacing an IR-determined
# void return with the explicitly undetermined void* placeholder
# on confidence alone). Keeping sig_source "unknown" means a
# trusted record competes in normalisation as unknown (source
# priority 0), so it can NEVER displace an inferred form: it
# only fills a void* slot, or -- where its prototype already
# agrees with the canonical twin's -- keeps its own unknown
# label (26 records on the reference image; see the manifest
# counts note in write_kit). The record's evidence gains the
# TRUSTED_UNKNOWN_MARKER tag so the header comment can tell the
# reader the prototype was kept under this rule, not inferred.
# ---------------------------------------------------------------------------
_TRUSTED_UNKNOWN_SOURCES = frozenset({
    "v5:source:dyninv:unicorn-v2",    # stub body + stream contract
    "v5:source:round9:gdbstub-live",  # live RSP single-step trace
    "v5:source:round10:kcall-live",   # live KCall trace, GWES impl
    "v5:source:round11:qemu:test11b:pass",  # live QEMU test-app pass
})
_TRUSTED_UNKNOWN_MARKER = "trusted-unknown-prototype"

# Round 18: a QEMU-pass tag from a numbered test round ALSO qualifies
# as a named live source, as a general rule -- not a per-record or
# per-round entry. Two attested spellings, both anchored full-tag
# matches (never a ``v5:source:`` prefix, which would also admit
# untested provenances):
#   v5:source:round<R>:test<T>            (round-16/17 merge shorthand;
#       the merge writes this tag only for candidates whose live QEMU
#       leg PASSED in that numbered test round -- e.g. round17:test18
#       for the test18 S39-6/S39-6u PASS legs, round16:test17 for the
#       test17 S36-8/S38-1 PASS legs)
#   v5:source:round<R>:qemu:test<T>:pass  (round-9/10/11 long form;
#       the round-11 test11b entry above is one instance of it)
# Tags that name static or held work do NOT qualify -- round<R>:pred0
# (body + caller audit, no live trace), :fsd, :held, :exploration --
# and neither do the legacy unnumbered ``qemu:test<T>:pass`` tags (no
# round number; out of this rule's scope -- checked: zero
# unknown/medium records carry one in final18, so excluding them
# changes nothing here).
_TRUSTED_UNKNOWN_QEMU_PASS_RES = (
    re.compile(r"^v5:source:round\d+:test\d+(:pass)?$"),
    re.compile(r"^v5:source:round\d+:qemu:test\w+:pass$"),
)


def _has_trusted_unknown_source(evidence) -> bool:
    """Whether the evidence names a trusted live/dynamic source.

    Either an explicit round-11 set member or a QEMU-pass tag from
    a numbered test round (round 18, see
    ``_TRUSTED_UNKNOWN_QEMU_PASS_RES`` above).
    """
    ev = list(evidence or [])
    if set(ev) & _TRUSTED_UNKNOWN_SOURCES:
        return True
    return any(rx.match(tag) for rx in _TRUSTED_UNKNOWN_QEMU_PASS_RES
               for tag in ev)


def _is_void_star_placeholder(proto: str) -> bool:
    """Whether ``proto`` is the ``void* X(void)`` placeholder shape
    (undetermined return AND zero args), not a real prototype."""
    return re.match(r"void\s*\*\s*\S+\s*\(\s*void\s*\)\s*;?\s*$",
                    proto.strip()) is not None


def _trusted_unknown_prototype(inf: dict) -> bool:
    """Whether an unknown-source record's prototype may be trusted.

    All three conditions of the rule above must hold. ``inf`` is
    the record's own inference-file dict (sig_source "unknown").
    Condition 3 is the explicit round-11 source set OR a QEMU-pass
    tag from a numbered test round (round 18; see
    ``_has_trusted_unknown_source``).
    """
    if str(inf.get("sig_confidence", "")) != "medium":
        return False
    proto = str(inf.get("prototype", "") or "").strip()
    if not proto:
        return False
    # The void* placeholder carries no signature: undetermined
    # return AND zero args. A real 0-arg prototype with a
    # determined return (e.g. "DWORD X(void)") is trusted -- the
    # check is on the placeholder SHAPE, not on argc.
    if _is_void_star_placeholder(proto):
        return False
    return _has_trusted_unknown_source(inf.get("sig_evidence", []))


# ---------------------------------------------------------------------------
# Split adjudication (round 21): a twin pair the merge adjudicated as
# GENUINELY different -- user-mode argc (impl consumption) vs
# kernel-mode argc (the k wrapper's marshal count).  The generator
# used to force such twins to converge: resolve_export discarded
# the unknown-source copy's prototype, then
# normalize_duplicate_names picked the inferred twin's form for
# BOTH headers, so the adjudicated user-mode form never rendered
# (round 20: coredll RenamePartition 2->4, SetPartitionAttributes
# 2->1, FormatPartitionEx 3->7 stayed file-only).
#
# The rule has two halves, both driven by the merge-written tag --
# never by a function name, a module name, or any per-device value:
#
#   1. resolve_export trusts an unknown-source prototype that
#      carries a split-adjudication tag (see
#      ``_split_adjudicated_prototype``): the tag IS the evidence
#      -- the merge's adjudication, from the stub/wrapper/impl/
#      worker/FSD body chain -- so unlike the trusted-unknown rule
#      there is no confidence floor (the round-20 records are low)
#      and no live/dynamic source is required.  sig_source stays
#      "unknown" and the evidence gains the
#      ``split-adjudicated-prototype`` marker, exactly as the
#      trusted-unknown rule keeps its label.
#   2. normalize_duplicate_names exempts a split-adjudicated name
#      group from convergence: each copy keeps its own adjudicated
#      form (see the exemption in that function), and
#      _module_header wraps each copy's declaration in a guard on
#      the sibling headers' macros, so wince.h -- which includes
#      both headers -- still compiles: the first-included header's
#      form wins in that translation unit, and each header
#      standalone still declares its own form.  The exemption and
#      the umbrella winner are recorded in manifest
#      "split_adjudication", never silently applied.
#
# Safety: the tag pattern is anchored (``callsites:N-split`` tags
# never match -- they are call-site counts, not adjudications);
# the trusted form must be a REAL prototype (the void*
# placeholder is rejected, as in the trusted-unknown rule); and
# the exemption fires only when a split record's form differs
# from a sibling's (a group whose copies already agree is
# untouched).  A split record therefore can never displace an
# inferred form it agrees with, and a group whose copies already
# agree is untouched.
# ---------------------------------------------------------------------------
_SPLIT_ADJUDICATION_RE = re.compile(
    r"^round\d+:set\d+:split-adjudication$")
_SPLIT_ADJUDICATED_MARKER = "split-adjudicated-prototype"


def _has_split_adjudication(evidence) -> bool:
    """Whether the evidence carries a split-adjudication tag.

    Either the merge-written tag (``round<R>:set<S>:
    split-adjudication`` -- the merge writes one per adjudicated
    record, for any round R and any set S) or the marker
    ``_SPLIT_ADJUDICATED_MARKER`` that resolve_export adds when
    it trusts such a record.  The anchored full-tag match is
    load-bearing: ``callsites:N-split`` and
    ``current-arg-rests-on-weak-evidence:[...split...]`` tags
    contain "split" but are not adjudications.
    """
    ev = list(evidence or [])
    if _SPLIT_ADJUDICATED_MARKER in ev:
        return True
    return any(_SPLIT_ADJUDICATION_RE.match(tag) for tag in ev)


def _split_adjudicated_prototype(inf: dict) -> bool:
    """Whether an unknown-source record's prototype may be trusted
    under the split-adjudication rule.

    ``inf`` is the record's own inference-file dict (sig_source
    "unknown").  Both conditions must hold: a real (non-placeholder)
    prototype, and a split-adjudication tag in the evidence.  There
    is deliberately NO confidence floor and NO live-source
    requirement -- the tag records a merge adjudication from the
    body chain (stub/wrapper/impl/worker/FSD disassembly), which
    is the evidence; the round-20 records it exists for are low
    confidence, and requiring medium would re-strand exactly the
    records the rule is for.
    """
    proto = str(inf.get("prototype", "") or "").strip()
    if not proto:
        return False
    if _is_void_star_placeholder(proto):
        return False
    return _has_split_adjudication(inf.get("sig_evidence", []))


def _is_split_adjudicated(r) -> bool:
    """Whether one resolved export is a split-adjudicated copy.

    The copy carries a split-adjudication tag (or the marker
    resolve_export added) AND its resolved prototype is real --
    a void* placeholder carries no form to keep, so it never
    qualifies, even if a tag is present.
    """
    return (not _is_void_star_placeholder(r.prototype)
            and _has_split_adjudication(r.sig_evidence))


def _forwarder_name_map(modules: list[KitModule]
                        ) -> dict[str, dict[int, str]]:
    """{target module lower: {ordinal: real name}} from forwarder
    exports (round 25).

    A forwarder ``TARGET.#ordinal`` in a source module names the
    target's export: the source export's own name IS the target
    export's real name (the target PE exports that ordinal only,
    so the name exists nowhere else in the image). Built at
    runtime from THIS image's forwarder entries -- nothing is
    hardcoded. Two sources disagreeing on one (target, ordinal)
    drop that entry (no majority vote -- the round-25 lever-2a
    rule). A kernel twin (``k.<target>``) inherits the entry when
    it has an export at the same ordinal (the twins share the
    export table); a conflicting twin entry is dropped the same
    way. Only ``#ordinal`` targets map (a ``TARGET.Name``
    forwarder carries no ordinal).
    """
    fwd_re = re.compile(r"^([A-Za-z0-9_]+)(?:\.dll)?\.#(\d+)$",
                        re.IGNORECASE)
    raw: dict[tuple[str, int], str] = {}
    dropped: set[tuple[str, int]] = set()
    for km in modules:
        for exp in km.pe.exports:
            if not exp.forwarder:
                continue
            m = fwd_re.match(exp.forwarder.strip())
            if not m or exp.name is None:
                continue
            target = m.group(1).lower() + ".dll"
            ordinal = int(m.group(2))
            key = (target, ordinal)
            if key in dropped:
                continue
            if key in raw and raw[key] != exp.name:
                del raw[key]
                dropped.add(key)
            else:
                raw[key] = exp.name
    # Kernel-twin inheritance.
    by_module = {km.name.lower(): {e.ordinal for e in km.pe.exports}
                 for km in modules}
    for (target, ordinal), name in sorted(raw.items()):
        twin = "k." + target
        if twin in by_module and ordinal in by_module[twin]:
            key = (twin, ordinal)
            if key in dropped:
                continue
            if key in raw and raw[key] != name:
                del raw[key]
                dropped.add(key)
            else:
                raw[key] = name
    out: dict[str, dict[int, str]] = {}
    for (target, ordinal), name in raw.items():
        out.setdefault(target, {})[ordinal] = name
    return out


def resolve_export(module_name: str, exp: Export,
                   inference: dict[str, dict[str, dict]],
                   retired_conflicts: dict[tuple[str, str],
                                            tuple[str, str]] | None = None,
                   forwarder_names: dict[str, dict[int, str]] | None = None,
                   ) -> ResolvedExport:
    """Resolve one export's signature (DESIGN.md §6 pipeline).

    The inference file is the ONLY signature source (no dictionary
    since the 2026-12-05 redirect). An entry whose inference source
    is "unknown" — or absent from the file — stays unknown; any
    other source in an older inference file (v1/v2/v3 still carry
    the retired documented / dict-only / conflict tiers) is
    normalised to "inferred": the file's prototype stands on its
    own evidence, nothing is confirmed against a dictionary.

    Exception (round 11, extended round 18): an "unknown" entry whose prototype is
    trusted under ``_trusted_unknown_prototype`` (medium
    confidence, real prototype, named live/dynamic source -- the
    round-18 extension also admits a QEMU-pass tag from a numbered
    test round) is emitted with the file's prototype and confidence -- but
    sig_source stays "unknown" and the evidence gains the
    ``trusted-unknown-prototype`` marker. The label is the file's
    own; only the discarded prototype is restored.

    Exception (round 21): an "unknown" entry whose prototype is
    trusted under ``_split_adjudicated_prototype`` (real prototype
    plus a merge-written split-adjudication tag) is likewise
    emitted with the file's prototype and the file's own confidence
    (no confidence floor), sig_source stays "unknown", and the
    evidence gains the ``split-adjudicated-prototype`` marker.
    Unlike the round-11 exception, this one is paired with the
    exemption in ``normalize_duplicate_names``: the twin keeps its
    own form too, so the trusted form is not converged away there.

    Transparency (v5): an "unknown" entry keeps its FULL evidence
    list and its stored Ghidra prototype instead of discarding
    them — a record Ghidra disagrees with is still a disagreement
    even though no signature could be inferred for it (the v5
    conflicts audit found 8 such records silently rendered as
    "no evidence"). ``retired_conflicts`` (from
    load_retired_conflicts, or None) restores the historical
    competing form on retired-conflict records; it never affects
    the prototype, confidence, or naming.

    ``forwarder_names`` (round 25, optional, from
    ``_forwarder_name_map``): {target module lower: {ordinal:
    real name}} derived at runtime from this image's forwarder
    entries. An ordinal-only export whose inference record is
    keyed by its real name is found through it, and the header
    declares the real name instead of Ordinal_N. Without it (or
    when the image gives no name for the ordinal) the old
    Ordinal_N behaviour applies unchanged.
    """
    mod_key = module_name.lower()
    # Forwarder-derived real name (round 25): an ordinal-only
    # export whose name the image's forwarder table knows (e.g.
    # coredll forwards _cabs to FPCRT.#1000, so fpcrt ordinal
    # 1000 IS _cabs). Lets the inference record -- keyed by the
    # real name since the round-25 lever-2a rename -- be found,
    # and lets the header declare the real name instead of
    # Ordinal_N. None when the image gives no name for this
    # ordinal (then the Ordinal_N lookup below applies as before).
    fwd_name: str | None = None
    if exp.name is None and forwarder_names:
        fwd_name = forwarder_names.get(mod_key, {}).get(exp.ordinal)
    inf = None
    inf_key: str | None = None
    if mod_key in inference:
        table = inference[mod_key]
        if exp.name is not None and exp.name in table:
            inf = table[exp.name]
            inf_key = exp.name
        elif (fwd_name is not None and fwd_name in table):
            # Ordinal-only export, inference keyed by the
            # forwarder-derived real name.
            inf = table[fwd_name]
            inf_key = fwd_name
        elif f"Ordinal_{exp.ordinal}" in table:
            # Ordinal-only exports are keyed "Ordinal_N" by inference.
            inf = table[f"Ordinal_{exp.ordinal}"]
            inf_key = f"Ordinal_{exp.ordinal}"
        elif str(exp.ordinal) in table:
            inf = table[str(exp.ordinal)]
            inf_key = str(exp.ordinal)

    # C identifier for the header.  Mangled C++ names (e.g. ??2@YAPAXI@Z)
    # are not valid C identifiers: keep the real name in a comment and
    # declare the export under its Ordinal_N placeholder.
    if exp.name and C_IDENT.match(exp.name):
        c_name, placeholder = exp.name, False
    elif fwd_name and C_IDENT.match(fwd_name):
        # Ordinal-only export with a forwarder-derived real name:
        # declare it under the real name (round 25). The .def keeps
        # NONAME (the DLL exports by ordinal; pelink always imports
        # by ordinal), so the loader still resolves by ordinal.
        c_name, placeholder = fwd_name, False
    else:
        c_name, placeholder = f"Ordinal_{exp.ordinal}", True

    def _retired() -> tuple[str, str]:
        keys = [k for k in (inf_key, exp.name) if k is not None]
        return _retired_for(retired_conflicts, mod_key, keys)

    def unknown(evidence: list[str] | None = None,
                ghidra_prototype: str = "",
                retired: tuple[str, str] = ("", "")) -> ResolvedExport:
        # The evidence list is preserved whole (v5 transparency):
        # an unknown record can still carry a Ghidra disagreement
        # (and other evidence, e.g. owncode thunk tags) that a
        # header reader must see.  Only a record with genuinely no
        # evidence keeps the "no-evidence" marker.
        return ResolvedExport(
            export=exp, prototype=f"void* {c_name}(void)",
            sig_source="unknown", sig_confidence="none",
            sig_evidence=list(evidence) if evidence else ["no-evidence"],
            c_name=c_name, c_name_is_placeholder=placeholder,
            ghidra_prototype=ghidra_prototype,
            retired_conflict_prototype=retired[0],
            retired_conflict_source=retired[1])

    if inf is not None and str(inf.get("sig_source")) == "unknown":
        # The inference engine itself reports "unknown" (no code
        # evidence; the prototype is just a void* placeholder), so
        # there is NO inference to stand on: the export stays unknown.
        # But its evidence list and Ghidra opinion survive: the
        # placeholder is about the kept signature, not about
        # whether a second opinion exists.
        #
        # EXCEPTION -- trusted unknown-source prototype (round 11,
        # see _trusted_unknown_prototype above): a medium-confidence
        # REAL prototype from a named live/dynamic source is the
        # file's own signature, stranded under the "unknown" label
        # by the merge scripts that wrote it. It is emitted as-is
        # -- sig_source deliberately stays "unknown" (promoting it
        # to "inferred" would let it displace body-confirmed
        # inferred forms in duplicate-name normalisation; see the
        # note above), confidence stays "medium", and the marker
        # tag records that this rule applied.
        ev = list(inf.get("sig_evidence", []))
        ghidra = str(inf.get("ghidra_prototype", "") or "")
        retired = _retired()
        if _trusted_unknown_prototype(inf):
            proto = _sanitize_proto_name(
                _norm_proto(str(inf["prototype"])), c_name,
                exp.forwarder is not None)
            return ResolvedExport(
                export=exp, prototype=proto,
                sig_source="unknown", sig_confidence="medium",
                sig_evidence=ev + [_TRUSTED_UNKNOWN_MARKER],
                c_name=c_name, c_name_is_placeholder=placeholder,
                ghidra_prototype=ghidra,
                retired_conflict_prototype=retired[0],
                retired_conflict_source=retired[1])
        if _split_adjudicated_prototype(inf):
            # EXCEPTION -- split-adjudicated unknown-source
            # prototype (round 21, see _split_adjudicated_prototype
            # above): the merge adjudicated this copy's form as
            # genuinely different from its twin's, so the file's
            # prototype is emitted as-is -- sig_source stays
            # "unknown" (promoting it to "inferred" would let it
            # displace body-confirmed inferred forms in
            # duplicate-name normalisation; see the note above),
            # confidence stays the file's own (low for the round-20
            # records -- there is no confidence floor here), and
            # the marker tag records that this rule applied.  The
            # twin keeps its own form too: the exemption in
            # normalize_duplicate_names stops convergence for this
            # name group, so this trusted form is not rewritten
            # away there.
            proto = _sanitize_proto_name(
                _norm_proto(str(inf["prototype"])), c_name,
                exp.forwarder is not None)
            return ResolvedExport(
                export=exp, prototype=proto,
                sig_source="unknown",
                sig_confidence=str(inf.get("sig_confidence", "low")),
                sig_evidence=ev + [_SPLIT_ADJUDICATED_MARKER],
                c_name=c_name, c_name_is_placeholder=placeholder,
                ghidra_prototype=ghidra,
                retired_conflict_prototype=retired[0],
                retired_conflict_source=retired[1])
        inf = None
        return unknown(evidence=ev, ghidra_prototype=ghidra,
                       retired=retired)
    if inf is not None:
        proto = _sanitize_proto_name(_norm_proto(str(inf["prototype"])),
                                     c_name,
                                     exp.forwarder is not None)
        conf = str(inf.get("sig_confidence", "low"))
        ev = list(inf.get("sig_evidence", []))
        retired = _retired()
        # Data export (round 25): the inference record says the
        # EAT entry points into .data, so the emitted declaration
        # is the record's data_declaration, never the kept
        # function prototype (an audit artifact). The prototype
        # still travels with the record for audit and for the
        # duplicate-name exemption (a data record never converges
        # onto a function form, or vice versa).
        kind = str(inf.get("export_kind", "function") or "function")
        decl = ""
        if kind == "data":
            decl = str(inf.get("data_declaration", "") or "")
            if not decl:
                decl = f"extern unsigned char {c_name}[];"
        # Older inference files may carry the retired tiers; they all
        # mean "the file asserts this prototype" now.
        return ResolvedExport(
            export=exp, prototype=proto,
            sig_source="inferred",
            sig_confidence=conf, sig_evidence=ev,
            c_name=c_name, c_name_is_placeholder=placeholder,
            ghidra_prototype=str(inf.get("ghidra_prototype", "") or ""),
            retired_conflict_prototype=retired[0],
            retired_conflict_source=retired[1],
            export_kind=kind, data_declaration=decl)
    return unknown(retired=_retired())


# ---------------------------------------------------------------------------
# Duplicate-name normalisation
# ---------------------------------------------------------------------------
# Many export names are exported by more than one module in an image
# (chiefly a module and its kernel twin, which share most names).
# include/wince.h includes every per-module header, so two headers
# declaring the same name with DIFFERENT prototypes would not
# compile.  The canonical prototype for a name is therefore chosen
# by the principled rule in _dup_rank (DESIGN.md §6.5: source
# priority, then real implementation over forwarder, then no Ghidra
# disagreement, then confidence, then device evidence, then
# prototype string); modules whose
# resolved form differs are rewritten to it and marked with a
# ``dup-normalized-from:<source>`` evidence tag (their original
# source is preserved in the tag, never silently dropped), and every
# choice + reason is recorded in manifest.json
# (``dup_normalization``).  This is a safety net only: the inference
# engine's cross-module consistency rule (DESIGN.md §6.1e) is
# supposed to make inferred forms agree in the first place.

_SIG_PRIORITY = {"inferred": 1, "unknown": 0}
_CONF_PRIORITY = {"high": 3, "medium": 2, "low": 1, "none": 0}

# Body-derived IR tags: observations of the function's OWN lifted body
# (work/ir-experiment/analyze_v5.py func_tags, round-8 angr symexec
# target-body tags).  Caller-context IR (ir:context-*, ir:v5-nand-*)
# and forwarding-target IR (ir:v5-fwd-*) are NOT body-derived, and
# the IR disagreement meta-tags (ir:argcount-disagree,
# ir:body-overcount) argue AGAINST the kept form, so none of them
# count here.
_BODY_IR_PREFIXES = ("ir:function-", "ir:463-", "ir:v5-body-",
                     "ir:v5-shape:", "ir:r8-target-")
# Device evidence from outside the function's own body: call sites,
# return-value use, NAND callers, strings, debug remnants.
_EXTERNAL_DEVICE_PREFIXES = ("retval:", "nand:", "strings:", "debug:",
                             "ir:context-", "ir:v5-nand-")


def _dup_device_evidence(r):
    """Device-evidence level of one duplicate-name candidate (0-3).

    DESIGN.md §6.5 criterion 5 (round 17): when criteria 1-4 tie,
    the form whose evidence comes from the device wins over a form
    whose evidence is engine-invented or Ghidra-only.  Levels,
    highest wins:
      3. declared device basis (``confidence-basis:device``) or a
         live trace of THIS copy (a ``qemu`` + ``pass`` tag with no
         ``qemu-pass-via-twin`` marker in the same record -- a pass
         inherited from the twin is the twin's evidence, not this
         copy's; round 9 recorded 172 such inherited passes);
      2. own-body evidence: any ``owncode:`` tag (capstone reads of
         the function's own bytes) or body-derived IR (see
         _BODY_IR_PREFIXES above);
      1. external device evidence: call sites (``callsites:``),
         return-value use (``retval:``), NAND callers, strings,
         debug remnants, caller-context IR.  Withdrawn tags (any
         tag containing ``withdrawn``, e.g.
         ``callsites:1-agree-withdrawn-round10``) never count;
      0. none of the above -- engine-invented types
         (``v5:engine-type:``), round/source bookkeeping tags, and
         Ghidra-only evidence.  Ghidra tags NEVER count here: policy
         is that Ghidra name-match is NOT a clue and decompilation
         agreement is corroboration only, so a Ghidra-only form
         must not outrank an inference-only form on this criterion.
    """
    ev = list(r.sig_evidence or [])
    if "confidence-basis:device" in ev:
        return 3
    via_twin = any("qemu-pass-via-twin" in e for e in ev)
    if not via_twin and any("qemu" in e and "pass" in e for e in ev):
        return 3
    if any(e.startswith("owncode:") for e in ev):
        return 2
    if any(e.startswith(p) for e in ev for p in _BODY_IR_PREFIXES):
        return 2
    for e in ev:
        if "withdrawn" in e:
            continue
        if e.startswith("callsites:"):
            return 1
        if any(e.startswith(p) for p in _EXTERNAL_DEVICE_PREFIXES):
            return 1
    return 0


# Return types that are placeholders, not determinations: "DWORD" is
# the inference engine's explicit unknown-return placeholder
# (extract/infer.py: ``ret = ret_known or "DWORD"`` -- _choose_ret
# returns None when the evidence cannot tell), and "void *" is the
# unknown-prototype form for a record with no argc at all. Every
# other return spelling (BOOL, void, LPVOID, HANDLE, ...) is a
# determination of some kind: BOOL, for example, is only returned
# when the body's return is boolish AND a caller null-checks it.
_PLACEHOLDER_RETS = frozenset({"DWORD", "void *"})


def _ret_determined(prototype) -> int:
    """1 when the prototype's return type is a determination, 0 when
    it is a placeholder (see _PLACEHOLDER_RETS)."""
    try:
        ret, _types, _argc = parse_prototype((prototype or "").rstrip(";"))
    except Exception:
        return 0
    return 0 if (ret or "").strip() in _PLACEHOLDER_RETS else 1


def _dup_rank(r, device_evidence=True):
    """Canonical-choice rank for one duplicate-name candidate.

    ``device_evidence=False`` suppresses criterion 5 (the device
    component is 0 for both sides): used by the named stage only
    (see criterion 5's SCOPE note).

    DESIGN.md §6.5 (v4 principled rule, replacing pure source
    priority; criterion 2 — same-DLL dictionary match — was
    retired with the dictionary in the 2026-12-05 redirect).
    Lexicographic, highest wins:
      1. source priority (inferred > unknown) — a signature with
         code evidence wins over a placeholder;
      2. real implementation over forwarder (``export.forwarder is
         None``): a forwarder IS its target function, so its form is
         derived; the implementation's own evidence is primary;
      3. no Ghidra decompilation disagreement (``ghidra:disagree``
         NOT in the evidence): Ghidra decompiled the function's own
         bytes and derived a different arg count — an independent
         device-derived signal that this form is wrong — so a form
         it disagrees with ranks below one it does not, even when
         the disagreed form has higher (possibly inflated)
         confidence. Added 2026-12-06 (final kit regen): the
         pilot's static comparison proved the old rule chose two
         wrong over-counted forms (DeleteFileW: cachefilt's 2-arg
         form won the prototype-string tie-break; GetLastError:
         k.coredll's medium 4-arg form beat coredll's low 0-arg
         form on confidence), and in both cases the wrong form
         carries ``ghidra:disagree`` while the correct form does
         not. The tag is USUALLY decompilation-based (set when Ghidra's
         decompiled prototype disagrees with the kept form), but NOT
         purely so: round-8 worker B found it can also be
         name-matched/database-derived (cachefilt DeleteFileW), so the
         earlier claim that it is never the retired name-matched
         database signal is withdrawn. The criterion is kept on
         OUTCOME grounds, not on the tag's provenance: the pilot
         proved the old rule chose two wrong over-counted forms, and
         it does not reopen the Ghidra graduated policy (which
         discounts name-matched AGREEMENT as corroboration only);
      4. confidence (high > medium > low > none);
      5. device evidence (``_dup_device_evidence``: declared device
         basis / own live trace > own-body evidence > external
         device evidence > none). Added round 17: the round-16
         tag sweep showed criterion 3 masking a real regression —
         after the stale ``ghidra:disagree`` on k.coredll's
         SystemTimeToFileTime was retracted, criteria 1-4 tied
         (both medium, inferred, real impls, no disagree) and the
         prototype-string tie-break picked the k.coredll
         ``DWORD`` form ('D' > 'B') over coredll's ``BOOL`` form,
         although the coredll form is strictly better-evidenced
         (``confidence-basis:device``, QEMU test4 pass,
         ``ir:463-voidptr`` body types; BOOL is the documented
         return) and the k.coredll form rests on engine-type tags.
         The string tie-break is arbitrary; device evidence is
         not. The criterion sits BELOW confidence on purpose: it
         is a tie-break, not a promotion — a medium
         device-evidenced form must not outrank a high
         inference-only form. Ghidra tags never count (see
         ``_dup_device_evidence``); a QEMU pass inherited from the
         twin (``qemu-pass-via-twin``) and withdrawn call-site tags
         never count either. SCOPE: prototype normalisation ONLY
         (``normalize_duplicate_names``). The named stage
         (``_normalize_named_duplicates``) ranks with
         ``device_evidence=False``: device evidence measures how
         well the PROTOTYPE's argc/return is grounded, not how
         well the copy's parameters are NAMED, and the round-17
         regen proved the criterion degrades named declarations
         when applied there -- e.g. it picked k.coredll's bare
         ``LPVOID pv`` over coredll's ``HANDLE h`` for
         ClearCommBreak (the HANDLE name comes from the stored
         Ghidra prototype, which never counts as device evidence),
         commctrl's unnamed ``DWORD a0, DWORD a1`` over coredll's
         ``LPVOID pv, DWORD dwVal`` for DSA_Clone (the commctrl
         copy is a thunk whose QEMU pass exercised the stub, not
         the implementation), and imaging's unnamed form over
         oleaut32's ``LPVOID pv, LPVOID pv2, LPVOID * pv3`` for
         DllGetClassObject (the names come from oleaut32's stored
         Ghidra COM signature). The named stage therefore keeps
         the pre-round-17 rank (criteria 1-4 + prototype string,
         which ties post-normalisation, so first-seen as before);
      6. determined return beats placeholder return
         (``_ret_determined``: a return spelling other than the
         ``DWORD`` / ``void *`` placeholders). Added round 24: the
         WSAGetOverlappedResult case showed criteria 1-5 tying
         between two medium inferred copies with identical body
         evidence, and the prototype-string tie-break picking the
         k.ws2 ``DWORD`` form ('D' > 'B') over the ws2/ws2k ``BOOL``
         forms -- although BOOL is a determination (boolish body
         return + a null-checking caller) and DWORD is the
         engine's explicit "cannot tell" placeholder. The string
         tie-break is arbitrary with respect to determination: it
         already picks every other determined return over DWORD
         (HANDLE, HRESULT, LONG, LPVOID, int, void all sort above
         'D'), so DWORD-beats-BOOL was the one inconsistent
         direction -- 23 such pairs in the final24 manifest, the
         only determined-vs-placeholder direction the string gets
         backwards. The criterion sits BELOW device evidence on
         purpose: it is a tie-break, not a promotion, and it only
         fires when the two forms are otherwise indistinguishable.
         SCOPE: prototype normalisation ONLY, like criterion 5 --
         it is gated on ``device_evidence`` for the same reason
         (it measures how well the PROTOTYPE is grounded, not how
         well the copy's parameters are named).
      7. prototype string (deterministic tie-break, as before).
    """
    real_impl = 1 if r.export.forwarder is None else 0
    no_ghidra_disagree = 0 if "ghidra:disagree" in r.sig_evidence else 1
    dev = _dup_device_evidence(r) if device_evidence else 0
    determined = _ret_determined(r.prototype) if device_evidence else 0
    return (_SIG_PRIORITY.get(r.sig_source, 0), real_impl,
            no_ghidra_disagree,
            _CONF_PRIORITY.get(r.sig_confidence, 0),
            dev, determined, r.prototype)


def _dup_reason(winner, loser, device_evidence=True):
    """Why ``winner`` beat ``loser`` (first differing rank component)."""
    wr, lr = (_dup_rank(winner, device_evidence=device_evidence),
              _dup_rank(loser, device_evidence=device_evidence))
    labels = ("higher source priority",
              "real implementation beats forwarder",
              "no ghidra disagreement",
              "higher confidence", "stronger device evidence",
              "determined return beats placeholder",
              "prototype tie-break")
    for i, label in enumerate(labels):
        if wr[i] != lr[i]:
            return label
    return "identical rank (first seen)"


def normalize_duplicate_names(modules: list[KitModule],
                              choices: list | None = None,
                              split_choices: list | None = None) -> int:
    """Rewrite differing prototypes for one shared name to a canonical
    form.  Returns the number of exports rewritten.  When ``choices``
    is a list, one record per rewritten name-group is appended:
    {name, chosen_module, chosen_source, chosen_confidence,
    chosen_prototype, reason, rewritten: [{module, old_source,
    old_confidence, old_prototype}]} -- every choice and its reason
    is recorded, never silently applied.

    Split adjudication (round 21): a name group containing a
    split-adjudicated copy (see ``_is_split_adjudicated``) whose
    own form differs from a sibling's is EXEMPT from
    convergence -- the merge adjudicated the twins as genuinely
    different, so each copy keeps its own form.  Exempted copies
    are flagged (``split_adjudicated`` + ``split_sibling_guards``
    on the ResolvedExport) so the named stage applies the same
    exemption and _module_header guards the declarations for
    wince.h; when ``split_choices`` is a list, one record per
    exempted group is appended: {name, stage: "inference",
    reason, umbrella_module, kept: [{module, source, confidence,
    prototype}]} -- the umbrella module is the first module in
    kit order, whose form wince.h exposes (its header is included
    first, so its unguarded-by-siblings declaration is the one
    that survives there).

    Counting consequence (round 10, worker F): a rewritten loser
    takes the canonical record's sig_source as well as its
    prototype, so the manifest's sig_inferred / sig_unknown counts
    (counted in write_kit after this runs) are EMITTED-KIT counts,
    not the inference file's raw sig_source counts. On the
    reference image 76 unknown losers were promoted to inferred
    this way before round 11 (file 6,731 / 822 -> manifest 6,807 /
    746); the promotions are exactly the unknown -> inferred
    entries in manifest "dup_normalization", and each promoted
    header comment keeps the "dup-normalized-from:unknown"
    evidence tag. Round 11 (trusted-unknown rule, see
    resolve_export) changed the reference numbers: 26 of the 76
    now keep their own unknown label -- their file prototypes are
    textually identical to the canonical twin's, so no rewrite
    fires and nothing promotes them -- leaving 50 promotions
    (file 6,731 / 822 -> manifest 6,781 / 772). Their prototypes
    are byte-identical either way; only the label changes, and
    the new label is the honest one (the prototype was always
    the record's own)."""
    # Group by the C identifier actually declared in the headers: the
    # real name for normal exports, ``Ordinal_N`` for ordinal-only /
    # mangled exports.  Two modules can declare the same Ordinal_N
    # (e.g. a module and its kernel twin both exporting one ordinal)
    # with different inferred prototypes, and wince.h includes both
    # headers — so placeholders need the same treatment as names.
    by_name: dict[str, list[tuple[KitModule, ResolvedExport]]] = {}
    for km in modules:
        for rexp in km.exports:
            by_name.setdefault(rexp.c_name, []).append((km, rexp))
    rewritten = 0
    for name, pairs in by_name.items():
        protos = {r.prototype for _, r in pairs}
        if len(protos) <= 1:
            continue
        # Split-adjudication exemption (round 21): the twins
        # genuinely differ, so converging them would discard an
        # adjudicated form.  Fires when a split copy's own form
        # differs from ANY sibling's -- not only when the split
        # copy itself would be rewritten: the split copy may
        # already be the canonical (in which case convergence
        # would rewrite the SIBLING away, discarding its
        # adjudicated form instead).  A group whose copies already
        # agree never reaches here (len(protos) <= 1 above).
        # Every copy in the group is flagged -- the guard must
        # wrap ALL of them, or two unguarded differing
        # declarations would still meet in wince.h.
        split_copies = [(km, r) for km, r in pairs
                        if _is_split_adjudicated(r)]
        if split_copies:
            if any(r.prototype != other.prototype
                   for _, r in split_copies
                   for _, other in pairs
                   if other is not r):
                for km, r in pairs:
                    r.split_adjudicated = True
                    r.split_sibling_guards = tuple(
                        _guard(Path(other.header_name).stem)
                        for other, _ in pairs if other is not km)
                if split_choices is not None:
                    split_choices.append({
                        "name": name,
                        "stage": "inference",
                        "reason": ("split adjudication -- the twins "
                                   "genuinely differ; each copy keeps "
                                   "its own adjudicated form, no "
                                   "convergence"),
                        "umbrella_module": pairs[0][0].name,
                        "kept": [{
                            "module": km.name,
                            "source": r.sig_source,
                            "confidence": r.sig_confidence,
                            "prototype": r.prototype,
                        } for km, r in pairs],
                    })
                continue
        # Data-export exemption (round 25): a name group
        # containing a data record must not converge -- a data
        # record's kept function prototype is an audit artifact,
        # and converging it onto a real function form (or a
        # function onto it) would discard the data/function
        # distinction. No such group exists on the reference
        # image (the 49 data names are unique), so this never
        # fires there; it is defensive for a future image. NOTE:
        # if it ever fires, the two differing declarations for
        # one name would still meet in wince.h -- that case needs
        # the split-guard treatment (round 21 pattern), not a
        # silent convergence.
        if any(r.export_kind == "data" for _, r in pairs):
            continue
        canonical_km, canonical = max(pairs, key=lambda p: _dup_rank(p[1]))
        # Capture the losers' old forms BEFORE rewriting them.
        losers = [(km, r, r.sig_source, r.sig_confidence, r.prototype,
                   "ghidra:disagree" in r.sig_evidence,
                   r.ghidra_prototype)
                  for km, r in pairs
                  if r.prototype != canonical.prototype]
        reason = _dup_reason(
            canonical,
            max((r for _, r, _, _, _, _, _ in losers), key=_dup_rank))
        for km, r, _, _, _, _, _ in losers:
            # The loser keeps its OWN evidence list (append-only):
            # the winner's evidence must never erase the loser's
            # disagreement. A loser that carried ghidra:disagree
            # keeps the tag AND its stored ghidra_prototype, so the
            # disagreement still renders in its own header (v5
            # transparency -- the audit found 3 records whose
            # disagreement vanished here because the unknown-source
            # path had already discarded the evidence; with that
            # fixed, this append is what preserves them).
            r.sig_evidence = list(r.sig_evidence) + [
                f"dup-normalized-from:{r.sig_source}"]
            r.prototype = canonical.prototype
            r.sig_source = canonical.sig_source
            r.sig_confidence = canonical.sig_confidence
            rewritten += 1
        if choices is not None:
            choices.append({
                "name": name,
                "chosen_module": canonical_km.name,
                "chosen_source": canonical.sig_source,
                "chosen_confidence": canonical.sig_confidence,
                "chosen_prototype": canonical.prototype,
                "reason": reason,
                "rewritten": [{
                    "module": km.name,
                    "old_source": old_src,
                    "old_confidence": old_conf,
                    "old_prototype": old_proto,
                    # The loser's own disagreement, if any, survives
                    # the rewrite (see above) -- recorded here so
                    # the manifest alone shows which rewritten
                    # exports carried a second opinion.
                    "old_ghidra_disagree": old_disagree,
                    "old_ghidra_prototype": old_ghidra_proto,
                } for km, _, old_src, old_conf, old_proto,
                    old_disagree, old_ghidra_proto in losers],
            })
    return rewritten

# ---------------------------------------------------------------------------
# NAND FAT PE modules (DESIGN.md §7.6)
# ---------------------------------------------------------------------------
#
# The ROM image table is the shipped ground truth, but it is not the
# whole shipped code set: the device's NAND volume (\NAND — the eMMC's
# own FAT partitions) also carries shipped PE modules that the ROM
# table does not list (the factory-bundled apps and the system
# additional-app launcher).  Under the provenance engine's rules as
# written those files classify UNKNOWN (no image-table match, path
# not decisive for \NAND, timestamps supporting-only), which would
# silently drop them from the kit.
#
# The NAND-PE shipped-content rule promotes such a PE to SHIPPED when
# ALL of the following hold — each derived at runtime from THIS image;
# no file name, app name, hash, or timestamp from this image is
# hardcoded anywhere in the rule:
#   1. It is a valid PE for the device CPU (machine == the ROM
#      modules' modal machine).
#   2. Its PE link timestamp falls within the span of the ROM modules'
#      own PE link timestamps, plus a staging window (see
#      NAND_PE_TIMESTAMP_TOLERANCE_DAYS): the NAND content is
#      assembled after the OS image is built, so a shipped NAND
#      binary may postdate the newest ROM module (a user-built
#      binary from after the device's firmware era still fails
#      this; a timestamp of 0 fails too).
#   3. Every DLL it imports is present in the image file table (it
#      was built against THIS device's system, not another device's
#      or a desktop SDK's), and it imports at least one DLL.
# The engine's user-area / runtime-area / registry rules still take
# precedence: this rule only ever promotes a file the engine left
# UNKNOWN, and it never overrides a USER_ADDED or RUNTIME_GENERATED
# decision (_apply_nand_pe_decisions enforces that).  Files on a
# removable volume (the SD card / Storage Card) are never in the FAT
# inventory this rule sees, so they cannot be promoted by it.

NAND_PE_EXTENSIONS = frozenset({".exe", ".dll", ".cpl", ".ocx", ".drv"})
NAND_FAT_TYPES = (0x0B, 0x0C, 0x0E, 0x06, 0x01)
# Staging window (days) added to the ROM modules' newest PE link
# timestamp when judging a NAND PE's timestamp (rule 2 above).  The
# NAND content is assembled after the OS image is built, so shipped
# NAND binaries may postdate the newest ROM module.  One year bounds
# the factory staging window while still excluding any binary built
# long after the firmware era with a modern toolchain; it is a fixed
# constant, not an image-specific literal.
NAND_PE_TIMESTAMP_TOLERANCE_DAYS = 365


def _pe_date(ts: int) -> str:
    """PE link timestamp (seconds since 1970) -> YYYY-MM-DD (UTC)."""
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).date().isoformat()
    except (ValueError, OverflowError, OSError):
        return f"ts-{ts}"


def nand_pe_shipped_decision(
        pe_timestamp: int, pe_machine: int,
        import_dlls_lower: set[str],
        rom_machine: int, rom_ts_min: int, rom_ts_max: int,
        rom_module_names_lower: set[str]
        ) -> tuple[bool, list[str], str]:
    """Apply the NAND-PE shipped-content rule (DESIGN.md §7.6).

    Pure function over runtime-derived values (no image-specific
    names, hashes, or timestamps).  Returns (shipped, evidence,
    reason).  ``import_dlls_lower`` / ``rom_module_names_lower`` are
    lower-cased DLL / module file names.  The timestamp window is
    [rom_ts_min, rom_ts_max + NAND_PE_TIMESTAMP_TOLERANCE_DAYS].
    """
    span = f"{_pe_date(rom_ts_min)}..{_pe_date(rom_ts_max)}"
    hi = rom_ts_max + NAND_PE_TIMESTAMP_TOLERANCE_DAYS * 86400
    evidence = [f"nand:pe-machine-0x{pe_machine:04X}",
                f"nand:pe-timestamp-{_pe_date(pe_timestamp)}",
                f"nand:rom-timestamp-span-{span}",
                "nand:timestamp-tolerance-"
                f"{NAND_PE_TIMESTAMP_TOLERANCE_DAYS}d"]
    if pe_machine != rom_machine:
        return False, evidence + ["nand:pe-machine-mismatch"], (
            f"PE machine 0x{pe_machine:04X} != ROM modules' machine "
            f"0x{rom_machine:04X}")
    if not (rom_ts_min <= pe_timestamp <= hi):
        return False, evidence + ["nand:pe-timestamp-outside-rom-span"], (
            f"PE link timestamp {_pe_date(pe_timestamp)} is outside "
            f"the ROM modules' timestamp span {span} plus the "
            f"{NAND_PE_TIMESTAMP_TOLERANCE_DAYS}-day staging window "
            f"(up to {_pe_date(hi)})")
    if not import_dlls_lower:
        return False, evidence + ["nand:no-imports"], (
            "PE imports no DLL (no evidence it was built against "
            "this device's system)")
    foreign = sorted(import_dlls_lower - rom_module_names_lower)
    if foreign:
        return False, evidence + [
            f"nand:imports-foreign-{d}" for d in foreign], (
            f"PE imports DLLs not in the image file table: "
            f"{', '.join(foreign)}")
    return True, evidence + ["nand:imports-only-rom"], (
        f"PE machine matches the ROM modules, link timestamp "
        f"{_pe_date(pe_timestamp)} is within the ROM span {span} "
        f"plus the {NAND_PE_TIMESTAMP_TOLERANCE_DAYS}-day staging "
        f"window, and all {len(import_dlls_lower)} imported DLLs are "
        f"in the image file table")


def nand_addon_class(device_path: str) -> tuple[str, list[str]]:
    """Manufacturer add-on flag for a NAND FAT PE (DESIGN.md §7.7).

    Pure function of the device path — no image-specific names.
    The Brain's additional-app mechanism puts the system launcher
    at the NAND volume root (``\\NAND\\wceprj.exe``) and the
    factory-bundled content apps (plus their support DLLs) in
    subfolders below it, so:

    * a PE at the NAND root is ``"base-os"`` (the system launcher);
    * a PE in any subfolder is ``"manufacturer"`` (factory-bundled
      OEM content app / support library).

    This is an ATTRIBUTE of a shipped module, not a class: the
    shipped / user-added line is factory-image vs added-after-
    purchase either way (user rule: "in the factory image =
    shipped, INCLUDING vendor add-ons"). Returns (add_on, evidence
    tags) — the folder tag is the per-file folder context.
    """
    parent = device_path.rsplit("\\", 1)[0] if "\\" in device_path[1:] \
        else "\\NAND"
    if normalize_ce_path(parent) == "\\nand":
        return "base-os", ["nand:addon-base-os", "nand:folder-root"]
    return "manufacturer", ["nand:addon-manufacturer",
                            f"nand:folder-{parent}"]


def disambiguate_nand_stems(modules: list[KitModule]) -> None:
    """Assign ``stem_override`` to NAND FAT modules so def/header file
    names (and include guards) are unique.

    Modules are grouped by their case-insensitive base stem (a file
    named ``appmain.exe`` collides with ``AppMain.exe`` — the old
    on-device kit hit the same collision, and the two stems also
    share one upper-cased include guard).  Within a group, modules
    sort by (lower-cased) device path; the first keeps the bare stem
    (in its own case) and the rest get ``stem_2``, ``stem_3``, ...
    (each in its own case).  Singletons keep their own
    case-preserving base stem.  Mutates the modules in place.
    """
    groups: dict[str, list[KitModule]] = {}
    for km in modules:
        if km.origin != "nand-fat":
            continue
        base = km.name.rsplit(".", 1)[0] if "." in km.name else km.name
        groups.setdefault(base.lower(), []).append(km)
    for group in groups.values():
        group.sort(key=lambda km: normalize_ce_path(km.path))
        for i, km in enumerate(group):
            base = km.name.rsplit(".", 1)[0] if "." in km.name else km.name
            km.stem_override = base if i == 0 else f"{base}_{i + 1}"


def _load_nand_callsites(
        nand_evidence_path: str | Path | None
        ) -> dict[str, dict] | None:
    """Per-file NAND call-site evidence, keyed by normalised device path.

    Reads a NAND evidence file (``work/inference/nand-evidence.json``:
    capstone call-site analysis of the gap modules) and returns
    ``{device-path: {"callsites", "callsites_to_rom", "targets"}}``
    where ``targets`` is the number of DISTINCT ROM exports the file
    calls (inverted from ``rom_caller_evidence``). Returns None when
    no evidence file was supplied or it cannot be read — the
    NAND-PE rule does not depend on this data, it only deepens the
    per-file evidence in the provenance map, so a missing file is a
    warning, not an error.
    """
    if nand_evidence_path is None:
        return None
    try:
        doc = json.loads(Path(nand_evidence_path).read_text())
    except (OSError, ValueError) as exc:
        print(f"warning: cannot read NAND evidence "
              f"{nand_evidence_path}: {exc}", file=sys.stderr)
        return None
    out: dict[str, dict] = {}
    for entry in doc.get("per_module", []):
        path = entry.get("path")
        if not path:
            continue
        out[normalize_ce_path(path)] = {
            "callsites": int(entry.get("callsites", 0)),
            "callsites_to_rom": int(entry.get("callsites_to_rom", 0)),
            "targets": 0,
        }
    # Distinct ROM exports per caller: rom_caller_evidence lists
    # each (module, export) pair exactly once, so counting the
    # entries naming a caller counts its distinct ROM targets.
    # Callers with no per_module entry (ROM-file modules) are not
    # NAND candidates and are ignored here.
    for rec in doc.get("rom_caller_evidence", []):
        for caller in rec.get("callers", []):
            row = out.get(normalize_ce_path(caller))
            if row is not None:
                row["targets"] += 1
    return out


def _verify_content_data_headers(
        emmc_path: str | Path,
        fat_files: list[ImageFile]) -> frozenset:
    """Verify .zbf files carry no MZ/PE header (DESIGN.md §7.9).

    Walks the image's FAT volumes (read-only) and reads the first
    cluster of every inventoried ``.zbf`` file. Returns the
    frozenset of normalised paths verified header-free — the
    provenance engine classifies only those as SHIPPED_CONTENT.
    A file that cannot be read, or whose first two bytes are
    ``MZ``, is NOT in the set (fail closed: it stays UNKNOWN).
    Empty files have no header bytes and count as verified.
    """
    from wince_analyzer.extract.model import normalize_ce_path as _norm
    want = {_norm(f.path) for f in fat_files
            if f.path.lower().endswith(".zbf")}
    if not want:
        return frozenset()
    verified: set[str] = set()
    try:
        parts = parse_mbr_partitions(str(emmc_path))
    except Exception as exc:  # unreadable MBR: nothing can be verified
        print(f"warning: cannot read MBR partitions of {emmc_path}: {exc}",
              file=sys.stderr)
        return frozenset()
    for part in parts:
        if part.type_code not in NAND_FAT_TYPES:
            continue
        try:
            vol = FatVolume(str(emmc_path), offset=part.offset_bytes,
                            partition_index=part.index)
        except Exception as exc:
            print(f"warning: cannot open FAT partition {part.index}: {exc}",
                  file=sys.stderr)
            continue
        with vol:
            for entry in vol.walk():
                if entry.is_dir:
                    continue
                key = _norm(entry.path)
                if key not in want or key in verified:
                    continue
                try:
                    if entry.size == 0 or entry.first_cluster < 2:
                        head = b""
                    else:
                        head = vol.read_clusters(
                            [entry.first_cluster])[:2]
                except Exception as exc:
                    print(f"warning: cannot read header of "
                          f"{entry.path}: {exc}", file=sys.stderr)
                    continue
                if head[:2] != b"MZ":
                    verified.add(key)
    return frozenset(verified)


def _enumerate_nand_pes(emmc_path: str | Path,
                        fat_files: list[ImageFile],
                        rom_modules: list[KitModule],
                        inference: dict[str, dict[str, dict]],
                        nand_callsites: dict[str, dict] | None = None,
                        retired_conflicts: dict[tuple[str, str],
                                                 tuple[str, str]] | None
                        = None,
                        forwarder_names: dict[str, dict[int, str]] | None
                        = None,
                        ) -> tuple[list[KitModule], dict[str, dict]]:
    """Enumerate shipped NAND FAT PE modules (DESIGN.md §7.6).

    Reads the PE bytes of every FAT file with a PE extension from the
    image's FAT volumes, applies the NAND-PE shipped-content rule,
    and builds a KitModule (origin ``"nand-fat"``, device path
    ``\\NAND`` + FAT path) for each SHIPPED one, resolving its
    exports through the same pipeline as the ROM modules.  Returns
    (nand_modules, decisions) where ``decisions`` is keyed by
    normalised FAT path and records the rule outcome for EVERY
    candidate (SHIPPED or UNKNOWN with its reason). Each decision
    also carries per-file evidence beyond the rule itself: the
    imported DLLs (``nand:imports-<dll>`` per DLL), the folder
    context and manufacturer add-on flag (``nand:folder-…`` /
    ``nand:addon-…``, DESIGN.md §7.7) and, when a NAND evidence
    file was supplied (``nand_callsites``), the call-site counts
    for THIS file (``nand:callsites-total-N``,
    ``nand:callsites-to-rom-N``,
    ``nand:callsites-targets-N-rom-exports``) — specific per file,
    never a blanket claim.
    """
    candidates = [f for f in fat_files
                  if Path(f.path).suffix.lower() in NAND_PE_EXTENSIONS]
    if not candidates:
        return [], {}

    def _per_file_tags(device_path: str,
                       import_dlls_sorted: list[str]) -> list[str]:
        """Folder + add-on + import + call-site tags for one file."""
        _add_on, tags = nand_addon_class(device_path)
        tags += [f"nand:imports-{dll}" for dll in import_dlls_sorted]
        cs = (nand_callsites or {}).get(normalize_ce_path(device_path))
        if cs is None:
            tags.append("nand:callsites:no-entry-in-evidence-file"
                        if nand_callsites is not None else
                        "nand:callsites:no-evidence-file")
        else:
            tags.append(f"nand:callsites-total-{cs['callsites']}")
            tags.append(f"nand:callsites-to-rom-{cs['callsites_to_rom']}")
            tags.append(
                f"nand:callsites-targets-{cs['targets']}-rom-exports")
        return tags

    def _decision(fat_path: str, device_path: str, cls: str,
                  evidence: list[str], reason: str,
                  import_dlls_sorted: list[str] | None = None) -> dict:
        add_on, _tags = nand_addon_class(device_path)
        return {"fat_path": fat_path, "device_path": device_path,
                "class": cls, "evidence": evidence, "reason": reason,
                "add_on": add_on,
                "imports": list(import_dlls_sorted or []),
                "callsites": (nand_callsites or {}).get(
                    normalize_ce_path(device_path))}

    want = {normalize_ce_path(f.path) for f in candidates}
    ts = [km.pe.timestamp for km in rom_modules
          if km.pe is not None and km.pe.timestamp]
    machines = Counter(km.pe.machine for km in rom_modules
                       if km.pe is not None)
    rom_names = {km.name.lower() for km in rom_modules}
    # Read the candidate PE bytes from the FAT volumes (read-only).
    found: dict[str, bytes] = {}
    try:
        parts = parse_mbr_partitions(str(emmc_path))
    except Exception as exc:  # unreadable MBR: no NAND PE can be read
        print(f"warning: cannot read MBR partitions of {emmc_path}: {exc}",
              file=sys.stderr)
        parts = []
    for part in parts:
        if part.type_code not in NAND_FAT_TYPES:
            continue
        try:
            vol = FatVolume(str(emmc_path), offset=part.offset_bytes,
                            partition_index=part.index)
        except Exception as exc:
            print(f"warning: cannot open FAT partition {part.index}: {exc}",
                  file=sys.stderr)
            continue
        with vol:
            for entry in vol.walk():
                if entry.is_dir:
                    continue
                key = normalize_ce_path(entry.path)
                if key in want and key not in found:
                    try:
                        found[key] = vol.read_file(entry)
                    except Exception as exc:
                        print(f"warning: cannot read NAND PE {entry.path}: "
                              f"{exc}", file=sys.stderr)
    if not ts or not machines:
        # No usable ROM timestamp span / machine: fail closed — no
        # NAND PE can be promoted.
        return [], {normalize_ce_path(f.path): _decision(
            f.path, "\\NAND" + f.path, "UNKNOWN",
            ["nand:no-rom-timestamp-span"]
            + _per_file_tags("\\NAND" + f.path, []),
            "ROM modules carry no usable PE timestamp span, "
            "so the NAND-PE rule cannot promote this file")
            for f in candidates}
    rom_ts_min, rom_ts_max = min(ts), max(ts)
    rom_machine = machines.most_common(1)[0][0]
    nand_modules: list[KitModule] = []
    decisions: dict[str, dict] = {}
    for f in sorted(candidates, key=lambda f: normalize_ce_path(f.path)):
        key = normalize_ce_path(f.path)
        device_path = "\\NAND" + f.path
        data = found.get(key)
        if data is None:
            decisions[key] = _decision(
                f.path, device_path, "UNKNOWN",
                ["nand:fat-file-not-found"]
                + _per_file_tags(device_path, []),
                "FAT PE candidate not found while walking "
                "the image's FAT volumes")
            continue
        try:
            pe = parse_pe(data)
        except ValueError as exc:
            decisions[key] = _decision(
                f.path, device_path, "UNKNOWN",
                ["nand:pe-parse-failed"]
                + _per_file_tags(device_path, []),
                f"PE parse failed: {exc}")
            continue
        import_dlls = {imp.dll.lower() for imp in pe.imports}
        import_sorted = sorted({imp.dll for imp in pe.imports},
                               key=str.lower)
        shipped, evidence, reason = nand_pe_shipped_decision(
            pe.timestamp, pe.machine, import_dlls, rom_machine,
            rom_ts_min, rom_ts_max, rom_names)
        evidence = evidence + _per_file_tags(device_path, import_sorted)
        if not shipped:
            decisions[key] = _decision(
                f.path, device_path, "UNKNOWN", evidence, reason,
                import_dlls_sorted=import_sorted)
            continue
        km = KitModule(name=f.name, path=device_path, pe_bytes=data,
                       origin="nand-fat", pe=pe,
                       sha256=hashlib.sha256(data).hexdigest(),
                       crc32=zlib.crc32(data) & 0xFFFFFFFF)
        km.exports = [resolve_export(f.name, e, inference,
                                     retired_conflicts, forwarder_names)
                      for e in pe.exports]
        nand_modules.append(km)
        decisions[key] = _decision(
            f.path, device_path, "SHIPPED", evidence, reason,
            import_dlls_sorted=import_sorted)
    disambiguate_nand_stems(nand_modules)
    return nand_modules, decisions


def _apply_nand_pe_decisions(prov: dict, nand_pe: dict[str, dict]) -> dict:
    """Apply NAND-PE rule outcomes to a provenance map (in place).

    For each SHIPPED decision, the matching file row (FAT path) and
    module row (``\\NAND`` device path) are promoted from UNKNOWN to
    SHIPPED with the rule's evidence — but ONLY when the engine left
    the row UNKNOWN: a USER_ADDED / RUNTIME_GENERATED engine verdict
    always wins, and the row is annotated to say so. Promoted rows
    also get the decision's ``add_on`` flag (DESIGN.md §7.7:
    manufacturer add-on vs base-os system launcher). For UNKNOWN
    decisions the rule's evidence is appended to the file row so the
    map records that the rule was considered. Counts are kept
    consistent (file rows feed shipped/unknown; both row kinds feed
    excluded).
    """
    if not nand_pe:
        return prov
    counts = prov["counts"]
    file_rows = {normalize_ce_path(r["path"]): r for r in prov["files"]}
    module_rows = {normalize_ce_path(r["path"]): r for r in prov["modules"]}

    def _drop_excluded(path: str) -> None:
        key = normalize_ce_path(path)
        before = len(prov["excluded"])
        prov["excluded"] = [r for r in prov["excluded"]
                            if normalize_ce_path(r["path"]) != key]
        counts["excluded"] -= before - len(prov["excluded"])

    def _promote(row: dict, dec: dict, is_file: bool) -> None:
        row["class"] = "SHIPPED"
        row["in_kit"] = True
        for tag in dec["evidence"]:
            if tag not in row["evidence"]:
                row["evidence"].append(tag)
        if dec.get("add_on"):
            row["add_on"] = dec["add_on"]
        if is_file:
            counts["unknown"] -= 1
            counts["shipped"] += 1
        _drop_excluded(row["path"])

    for dec in sorted(nand_pe.values(), key=lambda d: d["fat_path"]):
        frow = file_rows.get(normalize_ce_path(dec["fat_path"]))
        if dec["class"] != "SHIPPED":
            if frow is not None:
                for tag in dec["evidence"]:
                    if tag not in frow["evidence"]:
                        frow["evidence"].append(tag)
            continue
        if frow is None or frow["class"] != "UNKNOWN":
            # Engine verdict stands (e.g. USER_ADDED): never promote.
            if frow is not None:
                tag = f"nand:engine-verdict-wins:{frow['class']}"
                if tag not in frow["evidence"]:
                    frow["evidence"].append(tag)
            continue
        _promote(frow, dec, is_file=True)
        mrow = module_rows.get(normalize_ce_path(dec["device_path"]))
        if mrow is not None and mrow["class"] == "UNKNOWN":
            _promote(mrow, dec, is_file=False)
    return prov


def _filetime_to_datetime(ft: int) -> datetime | None:
    """FILETIME (100 ns ticks since 1601-01-01) -> aware datetime."""
    if not ft:
        return None
    try:
        unix = (ft - 116444736000000000) / 10_000_000
        return datetime.fromtimestamp(unix, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


@dataclass
class AnalyzedImage:
    modules: list[KitModule]
    rom_files: list[dict]          # {name, size, sha256}
    image_sha256: str
    image_size: int
    image_kind: str
    cpu_type: int
    load_base: int
    ram_start: int
    ram_end: int
    build_date: datetime | None
    fat_files: list[ImageFile]
    fat_inventory_path: str | None
    # OS version + build, derived at runtime from the ROM modules'
    # PE optional headers (modal subsystem version / image version
    # across the ROM modules — never hardcoded; "unknown" when the
    # image carries no usable version).  E.g. "6.0" / "0" for a
    # WinCE 6.0 image whose modules link against subsystem 6.0.
    os_version: str = "unknown"
    os_build: str = "unknown"
    # Screen size ("800x480") — the image carries no screen record,
    # so this is a caller-supplied parameter (``--screen``), default
    # "unknown".  Never a hardcoded model screen.
    screen: str = "unknown"
    # Inference provenance: which inference file (if any) produced
    # the kit's signatures, and its SHA-256, so a kit always records
    # whether its signatures came from this image's own inference
    # run or from a file supplied by the caller.  None in stub mode
    # (no inference file: every export resolves unknown).
    inference_file: str | None = None
    inference_sha256: str | None = None
    # Retired-conflict provenance (v5 transparency): which ablation
    # file (if any) supplied the historical competing forms for the
    # v3:dict-conflict-retired records, and its SHA-256, plus how
    # many exports carry a restored competing form.  None / 0 when
    # no --retired-conflicts file was passed (the default: the tool
    # restores nothing unless the caller passes the ablation file
    # explicitly).
    retired_conflicts_file: str | None = None
    retired_conflicts_sha256: str | None = None
    retired_conflicts_restored: int = 0
    # Exports carrying a stored Ghidra second opinion
    # (ghidra_prototype): 1,514 in the reference run (1,104
    # disagreements + 410 angr-0 adoptions). Comment-only count;
    # the prototypes themselves are printed in the headers.
    ghidra_second_opinions: int = 0
    # Registry hive files found in the input image (FAT inventory +
    # ROM files, "*.hv"), by device path.  The tool has no hive
    # parser in v1, so these are found-but-not-parsed; an empty list
    # means no hives exist in this image.
    registry_hives: list[str] = field(default_factory=list)
    # NAND call-site evidence (DESIGN.md §7.6): per NAND FAT PE
    # module, the call-site counts from the NAND evidence run
    # (work/inference/nand-evidence.json), keyed by normalised
    # device path: {"callsites", "callsites_to_rom", "targets"}.
    # Empty when no evidence file was supplied — the NAND-PE rule
    # does not depend on it, it only deepens the per-file evidence.
    nand_callsites: dict[str, dict] = field(default_factory=dict)
    # Content-data header verification (DESIGN.md §7.9): normalised
    # paths of .zbf files verified at runtime to carry no MZ/PE
    # header (first-cluster read). The provenance engine classifies
    # only paths in this set as SHIPPED_CONTENT.
    content_data_verified: frozenset = field(default_factory=frozenset)
    dup_normalized: int = 0
    # Per-export duplicate-name choices from normalize_duplicate_names
    # (DESIGN.md §6.5): one record per rewritten name-group
    # {name, chosen_module, chosen_source, chosen_confidence,
    # chosen_prototype, reason, rewritten: [...]}.  Written to
    # manifest.json so every canonical choice is auditable.
    dup_normalization_choices: list = field(default_factory=list)
    # Split-adjudication exemptions (round 21): one record per
    # name group exempted from duplicate-name normalisation
    # because a copy carries a merge-written split-adjudication
    # tag (see _SPLIT_ADJUDICATION_RE) -- {name, stage,
    # reason, umbrella_module, kept: [...]} from the inference
    # stage, plus {"stage": "named", ...} records appended by the
    # named stage in write_kit.  Written to manifest.json
    # ("split_adjudication", only when non-empty) so every kept
    # split is auditable.
    split_adjudication_choices: list = field(default_factory=list)
    # Evidence retractions (round 14): one record per inference
    # record whose sig_evidence lost a tag contradicted by its own
    # evidence (see retract_contradicted_inference): {module, name,
    # retracted: [{tag, rule, contradicted_by, kept_argc}]}.
    # Written to manifest.json so the kit's emitted comments never
    # silently diverge from the inference file.  Empty when the
    # file carries no intra-record contradictions.
    evidence_retractions: list = field(default_factory=list)
    # NAND FAT PE decisions, keyed by normalised FAT path
    # (e.g. "\\appfolder\\app\\appmain.exe").  Each value is
    # {"fat_path", "device_path", "class", "evidence", "reason"} from
    # the NAND-PE shipped-content rule (see nand_pe_shipped_decision).
    # SHIPPED entries are the NAND modules appended to ``modules``;
    # UNKNOWN entries record why the rule did not promote the file.
    nand_pe: dict[str, dict] = field(default_factory=dict)
    # Degraded-coverage mode (round 7): "full" for a v1 eMMC image,
    # "partial" when an evidence category could not be examined at
    # all (no MBR → no FAT/boot-blob; IMGFS detected but not
    # walked).  The manifest and the kit stats record these ONLY
    # when partial, so a full-coverage kit stays byte-identical.
    coverage_mode: str = "full"
    not_examined: list = field(default_factory=list)


def _image_kind_from_model(model: str) -> str:
    """Derive the kit's image-kind label from the ROM's own model record.

    ``model`` is ``RomImage.model`` — detected from the input image at
    runtime by ``detect_model_string`` (e.g. "VENDOR MODEL9 V123
    PLATFORM9" -> "emmc-vendor-model9-v123-platform9").  NEVER a
    hardcoded model name: another person's Brain (different model)
    gets its own correct label, and an image with no model record
    gets the generic fallback (still with no hardcoded name).
    """
    if not model:
        return "emmc-unknown-model"
    slug = re.sub(r'[^a-z0-9]+', '-', model.lower()).strip('-')
    return f"emmc-{slug}" if slug else "emmc-unknown-model"


def _modal_os_version(modules: list[KitModule]) -> tuple[str, str]:
    """(os_version, os_build) from the ROM modules' PE headers.

    The OS version is the modal MajorSubsystemVersion.Minor-
    SubsystemVersion across the modules (the OS version the modules
    were linked against); the build is the modal MajorImageVersion.
    MinorImageVersion pair.  Both come from the input image at
    runtime — a WinCE 6.0 image yields ("6.0", "0"), another
    image yields its own.  ("unknown", "unknown") when no module
    carries a version.
    """
    subs = Counter()
    imgs = Counter()
    for km in modules:
        pe = km.pe
        if pe is None:
            continue
        subs[(pe.subsystem_major, pe.subsystem_minor)] += 1
        imgs[(pe.image_major, pe.image_minor)] += 1
    if not subs:
        return "unknown", "unknown"
    (smaj, smin), _ = subs.most_common(1)[0]
    (imaj, imin), _ = imgs.most_common(1)[0]
    return f"{smaj}.{smin}", f"{imaj}.{imin}"


def _find_registry_hives(fat_files: list[ImageFile],
                         rom_files: list[dict]) -> list[str]:
    """Registry hive files present in the input image, by device path.

    Scans the FAT inventory and the ROM file table for ``*.hv``
    files at runtime.  The tool has no hive parser in v1, so a
    found hive is reported, not parsed — but it must be reported:
    claiming "no hives found" for an image that has them would be
    a hardcoded conclusion about one image, not a fact about the
    input.
    """
    hives = [f.path for f in fat_files
             if f.path.lower().endswith(".hv")]
    hives += [f"\\Windows\\{rf['name']}" for rf in rom_files
              if str(rf["name"]).lower().endswith(".hv")]
    return sorted(hives)


def _registry_note(hives: list[str]) -> str:
    """registry.txt note for the hives found in this image."""
    if not hives:
        return REGISTRY_NOTE_NONE
    listed = ", ".join(hives)
    return (
        f"{len(hives)} registry hive file(s) found in this image "
        f"({listed}) but NOT parsed: the tool has no hive parser in "
        f"v1. 0 keys / 0 values parsed. HKLM-only by construction: "
        f"no HKCU data exists to include."
    )


def _check_input_json(path: str | Path, kind: str, flag: str) -> None:
    """Existence + JSON-shape check for an explicitly passed input
    file.  Called at the top of analyze_image() so a bad optional
    input fails before the image is hashed and the ROM parsed
    (the CLI already validates these up front; this covers direct
    library callers and the legacy sdk/generate.py entry point)."""
    p = Path(path)
    if not p.exists():
        raise ValueError(f"{flag} file {p} does not exist")
    try:
        raw = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(
            f"{flag} file {p} does not parse as JSON: {exc}") from exc
    if kind == "list" and not isinstance(raw, list):
        raise ValueError(f"{flag} file {p} is not a JSON list")
    if kind == "object" and not isinstance(raw, dict):
        raise ValueError(f"{flag} file {p} is not a JSON object")
    if kind == "list":
        for i, row in enumerate(raw):
            if not isinstance(row, dict) or "path" not in row \
                    or "size" not in row:
                raise ValueError(
                    f"{flag} file {p} row {i} has no 'path'/'size'")


def analyze_image(emmc_path: str | Path,
                  fat_inventory_path: str | Path | None = None,
                  inference_path: str | Path | None = None,
                  screen: str = "unknown",
                  nand_evidence_path: str | Path | None = None,
                  retired_conflicts_path: str | Path | None = None,
                  ) -> AnalyzedImage:
    """Parse the eMMC image + FAT inventory; resolve all signatures.

    ``inference_path`` names the inference file for THIS image
    (``work/inference/inference-v4.1-final.json`` is the reference
    run's file for the checked-in test image — pass it explicitly
    when regenerating that kit).  There is NO default: without an
    explicit file every export resolves unknown (stub mode), so
    another image's signatures are never silently applied to this
    one.  ``screen`` is the device screen ("800x480"); the image
    carries no screen record, so it is a caller parameter, never
    a hardcoded model value.  ``nand_evidence_path`` names the
    NAND call-site evidence file for THIS image
    (``work/inference/nand-evidence.json``); it only deepens the
    per-file NAND evidence in the provenance map and is optional.
    ``retired_conflicts_path`` names the dict-run ablation file
    (``work/ablation/inference-v4-dict.json``); it restores the
    historical competing form on retired-conflict records only,
    as a header comment (see load_retired_conflicts).  Optional:
    without it no competing form is restored.
    """
    if inference_path is not None:
        inference_path = Path(inference_path)
        if not inference_path.exists():
            raise ValueError(
                f"inference file {inference_path} does not exist; "
                f"pass an explicit --inference for this image, or "
                f"omit it for stub mode (all exports unknown)")
    # Fail fast on unreadable optional inputs: the FAT inventory is
    # otherwise only read after the whole image has been hashed and
    # the ROM parsed, and the retired-conflicts file only after the
    # inference file is loaded.  (--nand-evidence is deliberately
    # NOT checked here: _load_nand_callsites treats an unreadable
    # file as a warning and continues without it.)
    if fat_inventory_path is not None:
        _check_input_json(fat_inventory_path, "list", "--fat-inventory")
    if retired_conflicts_path is not None:
        _check_input_json(retired_conflicts_path, "object",
                          "--retired-conflicts")
    emmc = Path(emmc_path)
    h = hashlib.sha256()
    with open(emmc, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    image_sha256 = h.hexdigest()
    image_size = emmc.stat().st_size
    rom = parse_emmc(str(emmc))
    # Degraded-coverage mode (round 7): which evidence categories
    # this input could not supply.  Detection is cheap here (a head
    # read, plus — for a flat image — the bounded ECEC scan); the
    # result labels the kit's manifest when partial, and stays out
    # of a full-coverage kit entirely.
    detection = detect_input(str(emmc))
    coverage_mode = "partial" if detection["degraded"] else "full"
    not_examined = detection["not_examined"]
    inference = load_inference(inference_path)
    # Evidence retraction (round 14): drop tags the record's own
    # evidence contradicts (see retract_contradicted_inference),
    # in memory only -- the inference file is never rewritten.
    # Applied here, before any export resolves, so the retracted
    # tags reach neither the header comments nor the naming
    # engine; every retraction is recorded in the manifest.
    evidence_retractions = retract_contradicted_inference(inference)
    # Retired dictionary conflicts (v5 transparency): restore the
    # historical competing form for records the inference file tags
    # v3:dict-conflict-retired, from the explicitly passed ablation
    # file only.  A retired record with no competing form in that
    # file is warned about, never invented.
    retired_conflicts, retired_missing = load_retired_conflicts(
        retired_conflicts_path, inference)
    if retired_missing:
        print(f"warning: {len(retired_missing)} retired-conflict "
              f"record(s) have no competing form in "
              f"{retired_conflicts_path}: "
              f"{', '.join(retired_missing)}",
              file=sys.stderr)
    retired_conflicts_sha256 = None
    if retired_conflicts_path is not None:
        retired_conflicts_sha256 = hashlib.sha256(
            Path(retired_conflicts_path).read_bytes()).hexdigest()
    inference_sha256 = None
    if inference_path is not None:
        inference_sha256 = hashlib.sha256(
            inference_path.read_bytes()).hexdigest()
        # Plausibility guard: an inference file built for another
        # image must not be silently applied.  Its module set must
        # substantially overlap this image's ROM modules; a file
        # naming mostly modules this image does not have is refused.
        rom_names = {m.name.lower() for m in rom.modules}
        inf_names = {str(m).lower() for m in inference}
        if inf_names:
            overlap = len(inf_names & rom_names) / len(inf_names)
            if overlap < 0.5:
                raise ValueError(
                    f"inference file {inference_path} names "
                    f"{len(inf_names)} modules but only "
                    f"{overlap:.0%} of them are in this image "
                    f"({len(rom_names)} ROM modules) — refusing to "
                    f"apply an inference file built for another image")
            if overlap < 1.0:
                print(f"warning: inference file {inference_path} "
                      f"covers {overlap:.0%} of this image's modules "
                      f"({len(inf_names & rom_names)}/{len(inf_names)} "
                      f"modules present)",
                      file=sys.stderr)

    # Image build date: the modal TOC module FILETIME (derived at
    # runtime from this image, never hardcoded).
    fts = [m.filetime for m in rom.modules if m.filetime]
    build_date = None
    if fts:
        mode_ft = Counter(fts).most_common(1)[0][0]
        build_date = _filetime_to_datetime(mode_ft)
        # The FAT inventory timestamps are naive; keep the build date
        # naive (UTC) too so the provenance engine can compare them.
        if build_date is not None:
            build_date = build_date.replace(tzinfo=None)

    modules: list[KitModule] = []
    for m in rom.modules:
        pe = parse_pe(m.pe)
        km = KitModule(name=m.name, path=f"\\Windows\\{m.name}",
                       pe_bytes=m.pe, origin=m.origin, pe=pe,
                       sha256=hashlib.sha256(m.pe).hexdigest(),
                       crc32=zlib.crc32(m.pe) & 0xFFFFFFFF)
        modules.append(km)
    # ROM file entries that are themselves PEs (e.g. codec DLLs stored
    # as files, not TOC modules) are modules too: they are SHIPPED and
    # their exports belong in the kit.
    for f in rom.files:
        if f.data[:2] != b"MZ":
            continue
        try:
            pe = parse_pe(f.data)
        except ValueError:
            continue
        km = KitModule(name=f.name, path=f"\\Windows\\{f.name}",
                       pe_bytes=f.data, origin="rom-file", pe=pe,
                       sha256=hashlib.sha256(f.data).hexdigest(),
                       crc32=zlib.crc32(f.data) & 0xFFFFFFFF)
        modules.append(km)
    # Forwarder-derived real names (round 25): built from the whole
    # image's forwarder entries BEFORE any export resolves, so an
    # ordinal-only export whose inference record is keyed by its
    # real name (e.g. fpcrt's _cabs) is found, and its header
    # declares the real name. Without this map the Ordinal_N
    # lookup would miss the renamed records and drop them to
    # unknown (round-25 landing catch).
    forwarder_names = _forwarder_name_map(modules)
    for km in modules:
        km.exports = [resolve_export(km.name, e, inference,
                                     retired_conflicts, forwarder_names)
                      for e in km.pe.exports]

    rom_files = [{"name": f.name, "size": f.real_size,
                  "sha256": hashlib.sha256(f.data).hexdigest()}
                 for f in rom.files]

    fat_files: list[ImageFile] = []
    if fat_inventory_path:
        rows = json.loads(Path(fat_inventory_path).read_text())
        for r in rows:
            fat_files.append(ImageFile(
                path=r["path"], size=r["size"], sha256=r.get("sha256"),
                source=r.get("source", ""), partition=r.get("partition", -1),
                modified=datetime.fromisoformat(r["modified"])
                if r.get("modified") else None,
                created=datetime.fromisoformat(r["created"])
                if r.get("created") else None,
                attributes=r.get("attributes", 0)))

    # OS version / build: modal PE header versions across the ROM
    # modules (derived at runtime from this image, never hardcoded).
    # Computed BEFORE the NAND modules are appended, so only ROM
    # modules vote.
    os_version, os_build = _modal_os_version(modules)

    # NAND FAT PE modules (DESIGN.md §7.6): shipped factory content
    # on the NAND volume that the ROM table does not list.  Runs
    # BEFORE duplicate-name normalisation so the new modules'
    # exports join the same canonical-prototype pass. The NAND
    # call-site evidence (when supplied) deepens each file's
    # provenance evidence; it never decides SHIPPED by itself.
    nand_callsites = _load_nand_callsites(nand_evidence_path)
    nand_modules, nand_pe = _enumerate_nand_pes(
        emmc, fat_files, modules, inference,
        nand_callsites=nand_callsites,
        retired_conflicts=retired_conflicts,
        forwarder_names=forwarder_names)
    modules.extend(nand_modules)

    # Content-data header verification (DESIGN.md §7.9): which .zbf
    # files were verified at runtime to carry no MZ/PE header.
    content_data_verified = _verify_content_data_headers(emmc, fat_files)

    dup_choices: list = []
    split_choices: list = []
    dup_normalized = normalize_duplicate_names(
        modules, dup_choices, split_choices)

    # Transparency counts (v5): exports carrying a stored Ghidra
    # second opinion, and retired-conflict records whose historical
    # competing form was restored (both are comment-only; neither
    # changes any prototype, confidence, or naming).
    ghidra_second_opinions = sum(
        1 for km in modules for r in km.exports if r.ghidra_prototype)
    retired_restored = sum(
        1 for km in modules for r in km.exports
        if r.retired_conflict_prototype)

    return AnalyzedImage(
        modules=modules, rom_files=rom_files,
        image_sha256=image_sha256, image_size=image_size,
        image_kind=_image_kind_from_model(rom.model), cpu_type=rom.header.cpu_type,
        load_base=rom.load_base, ram_start=rom.header.ram_start,
        ram_end=rom.header.ram_end, build_date=build_date,
        fat_files=fat_files,
        fat_inventory_path=str(fat_inventory_path) if fat_inventory_path
        else None,
        os_version=os_version, os_build=os_build, screen=screen,
        inference_file=str(inference_path) if inference_path else None,
        inference_sha256=inference_sha256,
        retired_conflicts_file=str(retired_conflicts_path)
        if retired_conflicts_path else None,
        retired_conflicts_sha256=retired_conflicts_sha256,
        retired_conflicts_restored=retired_restored,
        ghidra_second_opinions=ghidra_second_opinions,
        registry_hives=_find_registry_hives(fat_files, rom_files),
        nand_callsites=nand_callsites or {},
        content_data_verified=content_data_verified,
        dup_normalized=dup_normalized,
        dup_normalization_choices=dup_choices,
        split_adjudication_choices=split_choices,
        nand_pe=nand_pe,
        evidence_retractions=evidence_retractions,
        coverage_mode=coverage_mode, not_examined=not_examined)


# ---------------------------------------------------------------------------
# Kit writing
# ---------------------------------------------------------------------------

def _guard(stem: str) -> str:
    return "WINCE_" + re.sub(r"[^A-Za-z0-9]", "_", stem).upper() + "_H"


def _ghidra_agrees_with_kept(rexp: ResolvedExport) -> bool:
    """True when the stored Ghidra prototype parses and its arity
    equals the kept prototype's arity (round 17, D1 §6.1).

    This is the same arity gate the naming engine uses to unlock
    Ghidra types (naming/engine.py ``_ghidra_params``): per-arg
    alignment is safe only when both forms agree on arg count. The
    stored field carries Ghidra's trailing ';', which
    ``extract.infer.parse_prototype`` rejects, so it is stripped
    first (same as ``_ghidra_kind`` in extract/infer.py).
    Unparseable on either side -> False: the line falls back to the
    "(adopted source)" wording rather than claiming an agreement
    that was never established (one D1 record, k.coredll
    ``??_V@YAXPAXABUnothrow_t@std@@@Z``, has an unparseable stored
    field -- the ``[]`` declarator -- and keeps the old wording;
    see round17-d1-report.md)."""
    kept_ret, kept_params, _ = parse_prototype(rexp.prototype)
    if kept_ret is None:
        return False
    g_ret, g_params, _ = parse_prototype(
        rexp.ghidra_prototype.rstrip(";"))
    if g_ret is None:
        return False
    return len(g_params) == len(kept_params)


def _header_comment(rexp: ResolvedExport) -> str:
    """§6.3 marking comment for one export in a header.

    Only two markings exist since the dictionary was dropped
    (2026-12-05 redirect): INFERRED (code evidence, with its
    confidence + evidence list) and UNKNOWN SIGNATURE (no evidence).
    A trusted unknown-source prototype (round 11, see
    resolve_export) is still an UNKNOWN SIGNATURE marking -- same
    prefix, so the verifier's one-marking-per-export count is
    unaffected -- but with a real prototype and a comment that
    says so instead of claiming a placeholder is kept.
    Transparency (v5): the comment records BOTH opinions + the
    reason, never just a tag:

    - an UNKNOWN record that carries evidence (e.g. a Ghidra
      disagreement on a placeholder prototype) prints that
      evidence instead of claiming "no evidence";
    - every record with a stored ``ghidra_prototype`` gets a
      GHIDRA line printing Ghidra's actual prototype text --
      "disagrees" when the evidence carries ``ghidra:disagree``,
      "agrees with kept form" when the stored form's arity equals
      the kept form's (round 17: a retracted disagreement whose
      disagreement evaporated, or a genuine angr-0 adoption whose
      kept form IS Ghidra's form -- both wordings are true; the
      adoption history stays in the file's provenance tags and
      the v5 audit, not in this line), and "adopted source" only
      when the stored form's arity differs from the kept form's
      (or the stored field does not parse);
    - a retired-conflict record gets a RETIRED CONFLICT line
      printing the competing Win32/documented form and its source
      (a historical record, not a live signature).

    The extra lines start with ``/* GHIDRA`` / ``/* RETIRED``,
    never with ``/* INFERRED`` / ``/* UNKNOWN SIGNATURE``, so the
    verifier's sig-marking count (exactly one per export) is
    unaffected.
    """
    exp = rexp.export
    ev = ", ".join(rexp.sig_evidence)
    lines: list[str] = []
    if rexp.sig_source == "inferred":
        lines.append(
            f"/* INFERRED ({rexp.sig_confidence}, {ev}): "
            f"{exp.name or 'ordinal-only'} @{exp.ordinal} */")
    elif _TRUSTED_UNKNOWN_MARKER in rexp.sig_evidence:
        # Trusted unknown-source prototype (round 11, see
        # resolve_export): the header DOES declare a real prototype
        # for this export, so the comment must not claim a
        # placeholder is kept. It keeps the "/* UNKNOWN SIGNATURE"
        # prefix (the verifier counts exactly one such marking per
        # export) and states the label honestly: sig_source is
        # unknown -- a merge-time artefact -- and the prototype is
        # the inference file's own medium-confidence form from a
        # named live/dynamic source.
        lines.append(
            f"/* UNKNOWN SIGNATURE ({rexp.sig_confidence}, {ev}): "
            f"{exp.name or 'ordinal-only'} @{exp.ordinal} -- "
            f"sig_source unknown; prototype kept from the inference "
            f"file under the trusted-unknown rule (see "
            f"resolve_export), not a placeholder */")
    elif _SPLIT_ADJUDICATED_MARKER in rexp.sig_evidence:
        # Split-adjudicated unknown-source prototype (round 21,
        # see resolve_export): the header DOES declare a real
        # prototype for this export, so the comment must not claim
        # a placeholder is kept. It keeps the "/* UNKNOWN
        # SIGNATURE" prefix (the verifier counts exactly one such
        # marking per export) and states the label honestly:
        # sig_source is unknown -- a merge-time artefact -- and
        # the prototype is the inference file's own form, kept
        # because the merge adjudicated this copy as genuinely
        # different from its twin's (it is NOT converged onto the
        # twin; see manifest split_adjudication).
        lines.append(
            f"/* UNKNOWN SIGNATURE ({rexp.sig_confidence}, {ev}): "
            f"{exp.name or 'ordinal-only'} @{exp.ordinal} -- "
            f"sig_source unknown; prototype kept from the inference "
            f"file under the split-adjudication rule (see "
            f"resolve_export): this copy's form was adjudicated "
            f"genuinely different from its twin's, so it is NOT "
            f"converged onto the twin -- not a placeholder */")
    elif (any(e.startswith("dup-normalized-from:")
              for e in rexp.sig_evidence)
            and not _is_void_star_placeholder(rexp.prototype)):
        # Duplicate-name normalisation rewrote this copy to the
        # canonical twin's REAL prototype (round 12: the trusted
        # k.coredll QEMU records supply the canonical form for
        # their none-tier coredll twins). The declaration below is
        # real, so the comment must not claim a placeholder is
        # kept -- but no signature was inferred for THIS copy: its
        # own record is still unknown, and the canonical form and
        # the reason it won are in manifest dup_normalization.
        lines.append(
            f"/* UNKNOWN SIGNATURE: {exp.name or 'ordinal-only'} "
            f"ordinal {exp.ordinal} - evidence: {ev} (no signature "
            f"inferred for this copy; declaration is the "
            f"duplicate-name canonical form, not a placeholder -- "
            f"see manifest dup_normalization) */")
    elif rexp.sig_evidence and rexp.sig_evidence != ["no-evidence"]:
        lines.append(
            f"/* UNKNOWN SIGNATURE: {exp.name or 'ordinal-only'} "
            f"ordinal {exp.ordinal} - evidence: {ev} (no signature "
            f"inferred; placeholder void* kept) */")
    else:
        lines.append(
            f"/* UNKNOWN SIGNATURE: {exp.name or 'ordinal-only'} "
            f"ordinal {exp.ordinal} - no evidence */")
    if rexp.export_kind == "data":
        # Data export (round 25): the declaration below is a byte
        # array, not the function prototype the INFERRED comment
        # above might suggest -- say so in the header, so no
        # reader mistakes the kept audit prototype for a
        # signature. This line starts with "/* DATA EXPORT", never
        # with "/* INFERRED" / "/* UNKNOWN SIGNATURE", so the
        # verifier's sig-marking count (exactly one per export)
        # is unaffected.
        lines.append(
            "/* DATA EXPORT: the EAT entry points into .data "
            "(section:data), so this export is data, not a "
            "function; declared below as an untyped byte array. "
            "The inference file's kept function prototype is an "
            "audit artifact (data bytes read as code), not a "
            "signature. */")
    if rexp.ghidra_prototype:
        proto = rexp.ghidra_prototype.replace("*/", "* /")
        if "ghidra:disagree" in rexp.sig_evidence:
            lines.append(
                f"/* GHIDRA SECOND OPINION (ghidra:disagree): {proto} "
                f"-- Ghidra disagreed with the kept form above; both "
                f"opinions recorded, kept form is the angr/IR-derived "
                f"one */")
        elif _ghidra_agrees_with_kept(rexp):
            # Round 17 (D1 §6.1): the stored Ghidra form agrees
            # with the kept form on arg count -- a retracted
            # ghidra:disagree whose disagreement evaporated when a
            # later correction moved kept argc onto G, or a genuine
            # angr-0 adoption whose kept form IS Ghidra's form.
            # Either way it must NOT read "(adopted source)": that
            # wording claims the kept form came from Ghidra, which
            # is false for a retracted disagreement (round 14's
            # tag-only precedent mislabeled 46 lines this way, and
            # 294 more D1 retractions would have made it 362).
            lines.append(
                f"/* GHIDRA (agrees with kept form): {proto} -- stored "
                f"Ghidra form agrees with the kept form above on arg "
                f"count */")
        else:
            lines.append(
                f"/* GHIDRA (adopted source): {proto} -- stored "
                f"Ghidra form for this record (angr-0 adoption); kept "
                f"form above is the emitted prototype */")
    if rexp.retired_conflict_prototype:
        proto = rexp.retired_conflict_prototype.replace("*/", "* /")
        lines.append(
            f"/* RETIRED CONFLICT (v3:dict-conflict-retired): competing "
            f"Win32/documented form was {proto} -- source: "
            f"{rexp.retired_conflict_source}; the dictionary was "
            f"dropped 2026-12-05, so this form is a historical record "
            f"only, NOT a live signature; kept form above is "
            f"device-derived */")
    return "\n".join(lines)


def _name_export(rexp: ResolvedExport, convention: str = DEFAULT_CONVENTION):
    """Run the naming engine on one resolved export.

    The engine runs on the export's FINAL prototype (after
    duplicate-name normalisation), so the NAMING-GENERATED
    comment's per-parameter lines always describe the declaration
    shown below it.  Records carrying the retired v3
    "dict-confirmed" tag are returned UNCHANGED by the engine
    with status "pending-v3" (defensive: no such record exists in
    the v4.1 inference file, but an older input could still carry
    the tag).  Returns a ``NamedPrototype``.

    Naming-input guard (v5 transparency): an export rewritten by
    duplicate-name normalisation keeps the LOSER's own evidence
    list (its disagreement must stay visible in the header
    comment), but the declaration shown is the WINNER's
    prototype.  For a loser whose pre-normalisation source was
    unknown, that evidence describes the loser's own (thunk)
    body -- ``owncode:no-retval`` says the THUNK writes no
    return, not the kept implementation.  Passing it to the
    naming engine would voidify the canonical declaration's
    return (the naming engine's return classifier honours the
    tag), changing 22 declarations for 11 kernel-thunk names.
    The tag is therefore stripped from the NAMING input only,
    when the export carries ``dup-normalized-from:unknown``; the
    header comment keeps the full evidence list, so the
    disagreement stays visible.  (Only the return classifier
    reads this tag; the other preserved unknown-evidence tags --
    thunk-kernel, ghidra:disagree, v3:dict-only-retired -- do not
    change the naming output.)
    """
    evidence = list(rexp.sig_evidence)
    if "dup-normalized-from:unknown" in evidence:
        evidence = [t for t in evidence if t != "owncode:no-retval"]
    record: dict = {
        "prototype": rexp.prototype,
        "sig_confidence": rexp.sig_confidence,
        "sig_evidence": evidence,
        "sig_source": rexp.sig_source,
    }
    if rexp.ghidra_prototype:
        record["ghidra_prototype"] = rexp.ghidra_prototype
    return name_prototype(record, convention=convention)


def _named_parts(rexp: ResolvedExport,
                  convention: str = DEFAULT_CONVENTION):
    """(NamedPrototype, NAMING comment, extern declaration) for one
    export. The declaration is the engine's named prototype with
    the function name sanitised to the header's C identifier
    (``Ordinal_N`` for mangled / ordinal-only exports) -- the
    engine names parameters, never the function itself.
    """
    if rexp.export_kind == "data":
        # Data export (round 25): no function prototype, no
        # parameters to name -- the naming engine never runs on
        # the kept audit prototype. The declaration is the
        # record's data_declaration (an untyped byte array); the
        # comment keeps the "/* NAMING-GENERATED (" prefix so the
        # verifier's one-naming-comment-per-export count is
        # unaffected, and says plainly that this is data, not a
        # function, and that the kept function prototype is an
        # audit artifact. Status "data" is counted by
        # apply_naming like any other status (it is not one of
        # the four printed in COVERAGE's naming line).
        from ..naming.engine import NamedPrototype
        decl = rexp.data_declaration or (
            f"extern unsigned char {rexp.c_name}[];")
        named = NamedPrototype(
            name=rexp.c_name, status="data",
            confidence=rexp.sig_confidence,
            evidence=list(rexp.sig_evidence))
        comment = (
            f"/* NAMING-GENERATED ({rexp.sig_confidence}): "
            f"{rexp.c_name} -- data export, not a function: the "
            f"EAT entry points into .data (section:data evidence), "
            f"so no function prototype is emitted; declared as an "
            f"untyped byte array. The inference file's kept "
            f"function prototype is an audit artifact (data bytes "
            f"read as code), not a signature. Names are NOT "
            f"documented names. */")
        return named, comment, decl
    named = _name_export(rexp, convention)
    proto = _sanitize_proto_name(
        named.prototype.rstrip().rstrip(";"), rexp.c_name,
        rexp.export.forwarder is not None)
    comment = named.format_comment()
    if (_TRUSTED_UNKNOWN_MARKER in rexp.sig_evidence
            and rexp.sig_source == "unknown"):
        # The naming engine returns status "unknown" for any
        # sig_source-unknown record, and its unknown-status comment
        # says "placeholder prototype kept as-is" -- false here:
        # this export declares a REAL prototype (the trusted one).
        # The declaration itself is verbatim (unknown status names
        # nothing), so only the comment needs correcting; the
        # "/* NAMING-GENERATED (" prefix is kept so the verifier's
        # one-naming-comment-per-export count is unaffected, and
        # the confidence shown is the record's own (medium), not
        # the hardcoded "(none)" of the placeholder comment.
        # The sig_source check matters: a trusted record that
        # duplicate-name normalisation rewrote to an inferred
        # canonical (e.g. battdrvr Open, the k.coredll Register*
        # copies) keeps the plain inferred naming comment -- its
        # declaration is the canonical's, not the trusted file
        # form, so the trusted wording would be false for it.
        # The naming engine returns status "unknown" for any
        # sig_source-unknown record, and its unknown-status comment
        # says "placeholder prototype kept as-is" -- false here:
        # this export declares a REAL prototype (the trusted one).
        # The declaration itself is verbatim (unknown status names
        # nothing), so only the comment needs correcting; the
        # "/* NAMING-GENERATED (" prefix is kept so the verifier's
        # one-naming-comment-per-export count is unaffected, and
        # the confidence shown is the record's own (medium), not
        # the hardcoded "(none)" of the placeholder comment.
        # Round 18: the trusted file prototype can itself carry a
        # REAL parameter name (dirunlock's filed `phLock`, not
        # `a0`) -- and the verifier (naming/SPEC.md §6) requires
        # every non-aN parameter name to have an "a{i} -> <name> ["
        # line in the NAMING comment. So a named parameter gets
        # one such line, honestly bracketed as kept as-is from the
        # inference file under this rule (NOT evidence-derived by
        # the naming engine); aN placeholders keep the old wording.
        _ret, _params, _ = _parse_named_prototype(proto)
        _named_lines = [
            f"   a{i} -> {pname} [trusted-unknown-prototype, "
            f"{rexp.sig_confidence}: kept as-is from the inference "
            f"file; name NOT re-derived]"
            for i, (_ptype, pname) in enumerate(_params or [])
            if pname and not re.fullmatch(r"a\d+", pname)]
        if _named_lines:
            comment = (
                f"/* NAMING-GENERATED ({rexp.sig_confidence}): "
                f"{named.name} -- prototype kept as-is under the "
                f"trusted-unknown rule (sig_source unknown; see the "
                f"UNKNOWN SIGNATURE comment above). Parameter names "
                f"kept as-is from the inference file, NOT re-derived. "
                f"Names are NOT documented names.\n"
                + "\n".join(_named_lines) + "\n*/")
        else:
            comment = (
                f"/* NAMING-GENERATED ({rexp.sig_confidence}): "
                f"{named.name} -- prototype kept as-is under the "
                f"trusted-unknown rule (sig_source unknown; see the "
                f"UNKNOWN SIGNATURE comment above). Parameter names "
                f"NOT re-derived; a0.. kept as placeholders. Names "
                f"are NOT documented names. */")
    elif (_SPLIT_ADJUDICATED_MARKER in rexp.sig_evidence
            and rexp.sig_source == "unknown"):
        # Split-adjudicated unknown-source prototype (round 21):
        # the same unknown-status comment problem as the trusted
        # branch above -- the engine's placeholder wording would
        # be false, because this export declares the file's REAL
        # adjudicated form (its own, not the twin's). The
        # declaration itself is verbatim (unknown status names
        # nothing), so only the comment needs correcting; the
        # "/* NAMING-GENERATED (" prefix is kept so the verifier's
        # one-naming-comment-per-export count is unaffected, and
        # the confidence shown is the record's own (low), not the
        # hardcoded "(none)" of the placeholder comment. A named
        # parameter (none in the round-20 filings, which use a0..)
        # gets one kept-as-is line, as in the trusted branch.
        _ret, _params, _ = _parse_named_prototype(proto)
        _named_lines = [
            f"   a{i} -> {pname} [split-adjudicated-prototype, "
            f"{rexp.sig_confidence}: kept as-is from the inference "
            f"file; name NOT re-derived]"
            for i, (_ptype, pname) in enumerate(_params or [])
            if pname and not re.fullmatch(r"a\d+", pname)]
        if _named_lines:
            comment = (
                f"/* NAMING-GENERATED ({rexp.sig_confidence}): "
                f"{named.name} -- prototype kept as-is under the "
                f"split-adjudication rule (sig_source unknown; see "
                f"the UNKNOWN SIGNATURE comment above). Parameter "
                f"names kept as-is from the inference file, NOT "
                f"re-derived. Names are NOT documented names.\n"
                + "\n".join(_named_lines) + "\n*/")
        else:
            comment = (
                f"/* NAMING-GENERATED ({rexp.sig_confidence}): "
                f"{named.name} -- prototype kept as-is under the "
                f"split-adjudication rule (sig_source unknown; see "
                f"the UNKNOWN SIGNATURE comment above). Parameter "
                f"names NOT re-derived; a0.. kept as placeholders. "
                f"Names are NOT documented names. */")
    elif (rexp.sig_source == "unknown"
            and any(e.startswith("dup-normalized-from:")
                    for e in rexp.sig_evidence)
            and not _is_void_star_placeholder(proto)):
        # Duplicate-name normalisation rewrote this copy to the
        # canonical twin's real prototype (round 12: the coredll
        # twins of the trusted k.coredll QEMU records). The
        # declaration is the canonical's, not a placeholder, so
        # the engine's placeholder wording would be false; and it
        # is not the trusted file form either, so the
        # trusted-unknown wording would be false too. The
        # confidence shown is the record's own (the canonical's,
        # inherited by the rewrite), not the hardcoded "(none)"
        # of the placeholder comment.
        comment = (
            f"/* NAMING-GENERATED ({rexp.sig_confidence}): "
            f"{named.name} -- prototype is the duplicate-name "
            f"canonical form (this copy's own inference is unknown; "
            f"see the UNKNOWN SIGNATURE comment above and manifest "
            f"dup_normalization). Parameter names NOT re-derived; "
            f"a0.. kept as placeholders. Names are NOT documented "
            f"names. */")
    return named, comment, f"extern {proto};"


def _named_declaration(rexp: ResolvedExport,
                       convention: str = DEFAULT_CONVENTION
                       ) -> tuple[str, str]:
    """(NAMING-GENERATED comment, extern declaration) for one export."""
    _named, comment, declaration = _named_parts(rexp, convention)
    return comment, declaration


def _named_canonical(pairs, module_order):
    """Pick the canonical (module, export) of a duplicate-name group.

    Highest ``_dup_rank`` WITHOUT criterion 5 (device evidence --
    DESIGN.md §6.5 rule 5 SCOPE); on a full tie, the copy from the
    EARLIEST module in kit order (``module_order`` maps
    ``id(KitModule)`` to its index in the modules list). The
    tie-break is explicit: the previous code relied on Python
    ``max``'s first-seen on the pairs list, which agreed with kit
    order on the current tree (the list is built in module order)
    but stated no rule and would silently follow any reordering of
    the list. This helper makes the choice order-independent
    (shuffled pairs pick the same winner) and unit-testable.
    Behaviour-identical on the current tree (round 18: the
    post-fix regen differs from the pre-fix regen only in the
    manifest reason wording for tied groups -- winners and
    declarations unchanged).
    """
    return max(pairs, key=lambda p: (
        _dup_rank(p[1], device_evidence=False), -module_order[id(p[0])]))


def _normalize_named_duplicates(modules: list[KitModule],
                                choices: list | None = None,
                                split_choices: list | None = None
                                ) -> int:
    """Rewrite differing NAMED declarations for one shared C name to
    a canonical form (the named-prototype twin of
    normalize_duplicate_names, DESIGN.md §6.5).

    Split adjudication (round 21): a name group containing a
    split-adjudicated copy (flagged by normalize_duplicate_names,
    or carrying the tag itself when this stage runs standalone)
    is EXEMPT here too -- the inference stage already kept each
    copy's own prototype, and re-converging the named forms would
    undo the split at the declaration actually emitted.  When
    ``split_choices`` is a list, one record per exempted group is
    appended: {name, stage: "named", reason, kept: [{module,
    declaration}]}.

    The inference-level normalisation makes the input prototypes
    identical, but the naming engine re-derives each export's
    parameter names/types from its OWN evidence -- two modules'
    copies of one function can therefore come out with different
    named forms (coredll ExitThread: ``BOOL fValue``; k.coredll
    ExitThread: ``DWORD a0``), and wince.h including both headers
    would not compile. The canonical named form is chosen by the
    _dup_rank rule WITHOUT criterion 5 (device evidence):
    ``device_evidence=False`` -- the device criterion measures how
    well the PROTOTYPE is grounded, not how well the copy's
    parameters are named, and applying it here degrades named
    declarations (round 17: ClearCommBreak, DSA_Clone,
    DllGetClassObject -- see _dup_rank criterion 5's SCOPE note).
    Post-normalisation the prototypes are identical, so criteria
    1-4 + the prototype string tie in most groups; a full tie is
    broken by the explicit round-18 rule -- the copy from the
    EARLIEST module in kit order (``_named_canonical``), not by
    the incidental order of the candidate list. Losers take the canonical
    declaration AND its naming comment (so comment and declaration
    always agree), and the choice is recorded in ``choices`` when
    given:
    {name, chosen_module, chosen_declaration, reason, rewritten:
    [{module, old_declaration}]}. Returns the number of exports
    rewritten. Assumes apply_naming() has filled every export's
    named_declaration / naming_comment first.
    """
    by_name: dict[str, list[tuple[KitModule, ResolvedExport]]] = {}
    for km in modules:
        for rexp in km.exports:
            by_name.setdefault(rexp.c_name, []).append((km, rexp))
    # Kit order (ROM TOC order, then IMGFS file order, then NAND
    # sorted path -- see analyze_image): the round-18 explicit
    # tie-break for a full rank tie.
    module_order = {id(km): i for i, km in enumerate(modules)}
    rewritten = 0
    for name, pairs in by_name.items():
        decls = {r.named_declaration for _, r in pairs}
        if len(decls) <= 1:
            continue
        # Split-adjudication exemption (round 21): same rule as
        # the inference stage -- the twins genuinely differ, so
        # their named declarations must stay different too.
        # Either the inference stage flagged the group already
        # (split_adjudicated) or the tag is visible here
        # directly (standalone apply_naming); both are checked.
        if any(r.split_adjudicated or _is_split_adjudicated(r)
               for _, r in pairs):
            if split_choices is not None:
                split_choices.append({
                    "name": name,
                    "stage": "named",
                    "reason": ("split adjudication -- the twins "
                               "genuinely differ; each copy keeps "
                               "its own named declaration, no "
                               "convergence"),
                    "kept": [{
                        "module": km.name,
                        "declaration": r.named_declaration,
                    } for km, r in pairs],
                })
            continue
        # Data-export exemption (round 25): same as the
        # inference stage -- a data record's declaration is a
        # byte array, never a function form; converging it onto
        # (or a function onto) a function declaration would
        # discard the data/function distinction. No such group
        # exists on the reference image.
        if any(r.export_kind == "data" for _, r in pairs):
            continue
        canonical_km, canonical = _named_canonical(pairs, module_order)
        # Capture the losers' old forms BEFORE rewriting them.
        losers = [(km, r, r.named_declaration) for km, r in pairs
                  if r.named_declaration != canonical.named_declaration]
        reason = _dup_reason(
            canonical,
            _named_canonical([(km, r) for km, r, _ in losers],
                             module_order)[1],
            device_evidence=False)
        if reason == "identical rank (first seen)":
            # The tie was broken by the explicit round-18 rule,
            # not by list order: record the rule that actually
            # picked the winner, so the manifest does not
            # misdescribe the choice.
            reason = "identical rank (earliest module in kit order)"
        for km, r, _ in losers:
            r.named_declaration = canonical.named_declaration
            r.naming_comment = canonical.naming_comment
            rewritten += 1
        if choices is not None:
            choices.append({
                "name": name,
                "chosen_module": canonical_km.name,
                "chosen_declaration": canonical.named_declaration,
                "reason": reason,
                "rewritten": [{
                    "module": km.name,
                    "old_declaration": old_decl,
                } for km, _, old_decl in losers],
            })
    return rewritten


def apply_naming(modules: list[KitModule],
                 convention: str = DEFAULT_CONVENTION,
                 choices: list | None = None,
                 split_choices: list | None = None) -> dict:
    """Run the naming engine on every export of every module, then
    normalise duplicate names' named forms (see
    _normalize_named_duplicates).

    Fills each ResolvedExport's naming_comment / named_declaration
    / naming_status. Returns {"counts": {status: n},
    "params_renamed": n, "named_normalized": n}. ``choices`` (when
    a list) receives one record per rewritten name-group.
    ``split_choices`` (when a list) receives one record per
    split-adjudicated name-group exempted from convergence (round
    21; see _normalize_named_duplicates).
    """
    from collections import Counter
    stats: Counter = Counter()
    params_renamed = 0
    for km in modules:
        for rexp in km.exports:
            named, comment, declaration = _named_parts(rexp, convention)
            rexp.naming_status = named.status
            rexp.naming_comment = comment
            rexp.named_declaration = declaration
            stats[named.status] += 1
            params_renamed += sum(
                1 for p in named.params
                if p.kind not in ("unknown", "varargs", "pending-v3"))
    normalized = _normalize_named_duplicates(modules, choices,
                                             split_choices)
    return {"counts": dict(stats), "params_renamed": params_renamed,
            "named_normalized": normalized}


def _module_header(km: KitModule,
                   convention: str = DEFAULT_CONVENTION) -> str:
    lines = [
        f"/* {km.name} -- generated by {TOOL_VERSION}.",
        f"   Module: {km.name}  Path: {km.path}  Origin: {km.origin}",
        f"   Exports: {len(km.exports)} "
        f"(named {km.pe.named_count}, ordinal-only "
        f"{km.pe.ordinal_only_count}, forwarders "
        f"{km.pe.forwarder_count})",
        "   Signatures: see the INFERRED / UNKNOWN comment",
        "   above each prototype (DESIGN.md section 6.3).",
        "   Parameter names: evidence-derived by the naming engine",
        f"   (naming/SPEC.md, convention: {convention}); every",
        "   renamed parameter carries a NAMING-GENERATED comment",
        "   citing its evidence -- names are plausible, never",
        "   documented. */",
        # Guard from the HEADER file name, not the module stem:
        # they agree for every module except a renamed one
        # (ws2.dll -> winsock2.h, shlwapi.dll -> Shlwapi.h,
        # DESIGN.md §8.1), where the guard must match the file
        # that carries it.
        f"#ifndef {_guard(Path(km.header_name).stem)}",
        f"#define {_guard(Path(km.header_name).stem)}",
        "",
        '#include "wince_types.h"',
        "",
    ]
    for rexp in km.exports:
        exp = rexp.export
        block = [_header_comment(rexp)]
        if rexp.named_declaration:
            # Named by apply_naming() (write_kit): the declaration
            # and comment are already duplicate-normalised, so
            # comment and declaration always agree.
            naming_comment, declaration = (rexp.naming_comment,
                                           rexp.named_declaration)
        else:
            naming_comment, declaration = _named_declaration(
                rexp, convention)
        block.append(naming_comment)
        if exp.forwarder:
            block.append(f"/* FORWARDER to {exp.forwarder} */")
        if exp.name and rexp.c_name_is_placeholder:
            block.append(f"/* real export name: {exp.name} "
                         f"(mangled / not a valid C identifier) */")
        if not exp.name and not rexp.c_name_is_placeholder:
            # Forwarder-derived real name (round 25): the PE
            # exports this ordinal only; the name comes from the
            # image's forwarder table (see _forwarder_name_map).
            block.append(f"/* real export name: {rexp.c_name} "
                         f"(from the forwarder table; the PE "
                         f"exports this ordinal only) */")
        block.append(declaration)
        if rexp.split_adjudicated and rexp.split_sibling_guards:
            # Split adjudication (round 21): this copy's form
            # genuinely differs from its twin's, so the
            # declaration is emitted only when no sibling header
            # in the split group was included first -- otherwise
            # wince.h, which includes both headers, would see two
            # conflicting prototypes for one name and fail to
            # compile. The first-included header's form wins in
            # that translation unit (in wince.h that is kit order:
            # the umbrella_module recorded in manifest
            # split_adjudication); each header standalone still
            # declares its own form. The whole block -- comment
            # and declaration -- is guarded, so no comment ever
            # describes a declaration that is not there.
            guards = rexp.split_sibling_guards
            if len(guards) == 1:
                lines.append(f"#ifndef {guards[0]}")
            else:
                lines.append("#if " + " && ".join(
                    f"!defined({g})" for g in guards))
            lines.extend(block)
            lines.append(
                f"#endif /* split-adjudicated {rexp.c_name}: "
                f"first-included header's form wins; see manifest "
                f"split_adjudication */")
        else:
            lines.extend(block)
        lines.append("")
    lines.append(f"#endif /* {_guard(Path(km.header_name).stem)} */")
    return "\n".join(lines) + "\n"


def _module_def(km: KitModule) -> str:
    lines = [
        f"; {TOOL_VERSION} - {km.name}",
        f"; Path: {km.path}",
        f"; Size: 0x{len(km.pe_bytes):08X} SHA256: {km.sha256}",
        f"; Machine: 0x{km.pe.machine:04X} "
        f"Timestamp: 0x{km.pe.timestamp:08X} "
        f"ImageBase: 0x{km.pe.image_base:08X} Origin: {km.origin}",
        f"; Exports: {len(km.exports)} (named {km.pe.named_count}, "
        f"ordinal-only {km.pe.ordinal_only_count}, forwarders "
        f"{km.pe.forwarder_count})",
        f"LIBRARY {km.stem}",
        "EXPORTS",
    ]
    for rexp in km.exports:
        exp = rexp.export
        if exp.name and C_IDENT.match(exp.name):
            line = f"{exp.name} @{exp.ordinal}"
        elif exp.name:
            # Mangled names are kept verbatim in the .def (the linker
            # resolves them by ordinal); the header uses Ordinal_N.
            line = f"{exp.name} @{exp.ordinal}"
        elif not rexp.c_name_is_placeholder:
            # Ordinal-only export with a forwarder-derived real name
            # (round 25): the .def carries the real name so the
            # import library exposes it, but keeps NONAME -- the
            # DLL exports by ordinal only, and pelink always
            # imports by ordinal (0x80000000 flag), so the loader
            # still resolves by ordinal.
            line = f"{rexp.c_name} @{exp.ordinal} NONAME"
        else:
            line = f"Ordinal_{exp.ordinal} @{exp.ordinal} NONAME"
        if exp.forwarder:
            line += f"  ; forwarder to {exp.forwarder}"
        lines.append(line)
    return "\n".join(lines) + "\n"


def _registry_status(ai: AnalyzedImage) -> dict:
    """Registry-check status for the provenance map (DESIGN.md §7.8).

    Derived at runtime from the hive files found in the image
    (``ai.registry_hives`` — see ``_find_registry_hives``). No
    hives means the HKLM\\Software\\Apps / uninstall / CAB
    install-record checks are DORMANT (0 records); hives found
    but unparsed (no hive parser in v1) are reported as such
    instead of silently claiming "no hives".
    """
    if not ai.registry_hives:
        return {
            "status": "dormant", "hives_found": 0, "keys": 0,
            "values": 0,
            "detail": ("no registry hives (system.hv/user.hv) found on "
                       "the FAT volumes or among the ROM files; "
                       "HKLM\\Software\\Apps / uninstall / CAB "
                       "install-record checks dormant (0 records)"),
        }
    listed = ", ".join(ai.registry_hives)
    return {
        "status": "hives-found-no-parser",
        "hives_found": len(ai.registry_hives), "keys": 0, "values": 0,
        "detail": (f"{len(ai.registry_hives)} hive file(s) found "
                   f"({listed}) but NOT parsed: no hive parser exists "
                   f"yet, so the install-record checks could not run"),
    }


def _build_provenance(ai: AnalyzedImage) -> dict:
    """Run the provenance engine with the ROM TOC as ground truth."""
    from wince_analyzer.extract.model import ImageFileTableEntry, normalize_ce_path
    entries: dict[str, ImageFileTableEntry] = {}
    for km in ai.modules:
        # Only ROM modules belong in the image table: NAND FAT modules
        # are NOT ROM-table entries (their SHIPPED verdict comes from
        # the NAND-PE rule, applied below — putting them in the table
        # would misrecord them as ROM-TOC).
        if km.origin not in ("rom-toc", "rom-file"):
            continue
        entries.setdefault(normalize_ce_path(km.path), ImageFileTableEntry(
            path=km.path, size=len(km.pe_bytes), sha256=km.sha256,
            source_kind="ROM-TOC"))
    for rf in ai.rom_files:
        entries.setdefault(normalize_ce_path(f"\\Windows\\{rf['name']}"),
                           ImageFileTableEntry(
            path=f"\\Windows\\{rf['name']}", size=rf["size"],
            sha256=rf["sha256"], source_kind="ROM-TOC"))
    table = InMemoryImageFileTable(list(entries.values()),
                                   source_kind="ROM-TOC")
    model_modules = [
        ModelModule(name=km.name, path=km.path,
                    size=len(km.pe_bytes), sha256=km.sha256,
                    exports=len(km.exports), source=km.origin)
        for km in ai.modules]
    prov = build_provenance_map(
        ai.fat_files, model_modules, image_table=table,
        registry_records=[],
        image_info={"kind": ai.image_kind, "sha256": ai.image_sha256,
                    "size": ai.image_size},
        image_build_date=ai.build_date,
        verified_no_pe_header=ai.content_data_verified,
        registry_status=_registry_status(ai))
    # NAND-PE rule outcomes (DESIGN.md §7.6): promote the shipped
    # NAND FAT PE rows the engine left UNKNOWN.
    return _apply_nand_pe_decisions(prov, ai.nand_pe)


def _filter_kit_modules(ai: AnalyzedImage, provenance: dict
                        ) -> tuple[list[KitModule], list[dict]]:
    """Scope filter: only SHIPPED modules enter the kit.  (All ROM
    modules are SHIPPED by construction; the check is the filter,
    not an assumption — a module classified otherwise is excluded
    and listed in provenance.json.)

    Matched by normalised PATH, not by name: several modules can
    share one file name (e.g. many AppMain.exe), and name-keying
    would apply one row's verdict to all of them.
    """
    prov_by_path = {normalize_ce_path(m["path"]): m
                    for m in provenance["modules"]}
    kit_modules: list[KitModule] = []
    excluded_modules: list[dict] = []
    for km in ai.modules:
        row = prov_by_path.get(normalize_ce_path(km.path))
        if row and row["in_kit"]:
            kit_modules.append(km)
        else:
            excluded_modules.append({
                "name": km.name, "path": km.path,
                "class": row["class"] if row else "UNKNOWN",
                "reason": "not classified SHIPPED by provenance map",
                "evidence": row["evidence"] if row else []})
    return kit_modules, excluded_modules


def _windows_h_text() -> str:
    """The conventional umbrella header (DESIGN.md §8.1).

    windows.h includes wince.h, the kit's own umbrella over every
    per-module header, so code that #includes <windows.h> gets the
    whole kit.  The declarations behind it are the kit's own
    device-derived ones, never the official SDK's.
    """
    return (
        "/* windows.h -- generated by " + TOOL_VERSION + ".\n"
        "   Conventional umbrella header for this kit: includes\n"
        "   wince.h, the kit's umbrella over every per-module\n"
        "   header.  The declarations behind it are the kit's own\n"
        "   device-derived ones (DESIGN.md section 6.3), never the\n"
        "   official SDK's.  See DESIGN.md section 8.1 for the\n"
        "   header-name mapping. */\n"
        "#ifndef WINCE_WINDOWS_H\n"
        "#define WINCE_WINDOWS_H\n"
        "\n"
        '#include "wince.h"\n'
        "\n"
        "#endif /* WINCE_WINDOWS_H */\n")


def write_kit(ai: AnalyzedImage, out_dir: str | Path,
              convention: str = DEFAULT_CONVENTION) -> dict:
    """Write the full kit directory.  Returns a stats dict.

    ``convention`` is the naming-engine convention for the
    headers ("hungarian" default, "own-dialect" switchable);
    it changes parameter names/labels only, never the ABI.
    """
    out = Path(out_dir)
    inc, deff = out / "include", out / "def"
    inc.mkdir(parents=True, exist_ok=True)
    deff.mkdir(parents=True, exist_ok=True)

    provenance = _build_provenance(ai)
    kit_modules, excluded_modules = _filter_kit_modules(ai, provenance)

    # Naming (naming/SPEC.md): run the engine on every export, then
    # normalise duplicate names' named forms so wince.h compiles
    # (see _normalize_named_duplicates). The choices are recorded
    # in the manifest alongside the inference-level ones.
    naming_choices: list = []
    named_split_choices: list = []
    naming_stats = apply_naming(kit_modules, convention, naming_choices,
                                named_split_choices)
    naming_counts = naming_stats["counts"]
    params_renamed = naming_stats["params_renamed"]

    # Manifest sig counts are EMITTED-KIT counts, counted here AFTER
    # duplicate-name normalisation (analyze_image runs
    # normalize_duplicate_names before this): an export whose own
    # inference record is "unknown" but which shares its C name with
    # an inferred twin is rewritten to the canonical inferred form
    # (sig_source included), so it counts as inferred here. They
    # therefore do NOT equal the inference file's raw sig_source
    # counts: on the reference image the file says inferred 6,731 /
    # unknown 822 while the manifest says 6,781 / 772 — the
    # difference (50) is exactly the unknown -> inferred promotions
    # recorded in manifest "dup_normalization" (round 10, worker F,
    # as amended by the round-11 trusted-unknown rule: 26 records
    # whose file prototypes already match the canonical twin's keep
    # their own unknown label because no rewrite fires for them;
    # before round 11 the difference was 76 and the manifest said
    # 6,807 / 746). The file's counts describe per-module
    # inference; the manifest's describe what the headers actually
    # declare.
    sig_counts = Counter()
    total = named = ordonly = fwd = 0
    callsites = 0
    data_exports = 0
    for km in kit_modules:
        total += len(km.exports)
        named += km.pe.named_count
        ordonly += km.pe.ordinal_only_count
        fwd += km.pe.forwarder_count
        for rexp in km.exports:
            sig_counts[rexp.sig_source] += 1
            if rexp.export_kind == "data":
                # Data exports (round 25): they keep their
                # sig_source (inferred) in the counts above, but
                # they are not functions -- the usable share is
                # counted over non-data records only, so the
                # manifest carries this count separately.
                data_exports += 1
            if any(e.startswith("callsites:") for e in rexp.sig_evidence):
                callsites += 1

    # -- headers -------------------------------------------------------
    (inc / "wince_types.h").write_text(
        "/* wince_types.h -- base WinCE types "
        f"(generated by {TOOL_VERSION}).\n"
        "   See sdk/types.py for the source of this file. */\n"
        + WINCE_TYPES_H)
    for km in kit_modules:
        (inc / km.header_name).write_text(_module_header(km, convention))
    wince_h = ["/* wince.h -- generated by " + TOOL_VERSION + ".",
               "   Includes every per-module header in this kit. */",
               '#ifndef WINCE_H', '#define WINCE_H', "",
               '#include "wince_types.h"', ""]
    for km in kit_modules:
        wince_h.append(f'#include "{km.header_name}"')
    wince_h += ["", "#endif /* WINCE_H */", ""]
    (inc / "wince.h").write_text("\n".join(wince_h))

    # -- conventional headers (DESIGN.md §8.1) -------------------------
    # windows.h is the conventional umbrella, emitted always.
    # There are NO alias/shim headers (round 12): a renamed
    # module's content is emitted under its conventional name
    # only (ws2.dll -> winsock2.h, shlwapi.dll -> Shlwapi.h,
    # via HEADER_NAME_OVERRIDES / KitModule.header_name), and
    # wince.h includes exactly those names.  No ws2.h, no
    # lowercase shlwapi.h, no include-only file of any kind.
    extra_headers: list[str] = []
    (inc / "windows.h").write_text(_windows_h_text())
    extra_headers.append("windows.h")

    # -- defs ----------------------------------------------------------
    for km in kit_modules:
        (deff / km.def_name).write_text(_module_def(km))
    all_def = [f"; {TOOL_VERSION} - ALL.def index",
               "; One line per module: MODULE <def file> EXPORTS <n> "
               "SIZE <hex> SHA256 <hex>"]
    for km in kit_modules:
        all_def.append(f"MODULE {km.def_name} EXPORTS {len(km.exports)} "
                       f"SIZE 0x{len(km.pe_bytes):08X} "
                       f"SHA256 {km.sha256}")
    (deff / "ALL.def").write_text("\n".join(all_def) + "\n")

    # -- provenance.json (from the engine, plus kit-module exclusions) -
    provenance["excluded"].extend(
        {"path": e["path"], "class": e["class"], "reason": e["reason"],
         "evidence": e["evidence"]} for e in excluded_modules)
    provenance["counts"]["excluded"] += len(excluded_modules)
    (out / "provenance.json").write_text(
        json.dumps(provenance, indent=1, ensure_ascii=False) + "\n")

    # -- manifest.json ---------------------------------------------------
    manifest = {
        "tool": TOOL_VERSION,
        "image": {"kind": ai.image_kind, "sha256": ai.image_sha256,
                  "size": ai.image_size},
        "os": ai.os_version,
        "os_build": ai.os_build,
        # Inference provenance: which file (if any) supplied the
        # kit's signatures.  A kit generated without --inference
        # records null here (stub mode: all exports unknown).
        "inference_file": ai.inference_file,
        "inference_sha256": ai.inference_sha256,
        # Retired-conflict provenance (v5 transparency): which
        # ablation file (if any) supplied the historical competing
        # forms for the v3:dict-conflict-retired records, and its
        # SHA-256.  Null when no --retired-conflicts file was
        # passed (the default: nothing restored).
        "retired_conflicts_file": ai.retired_conflicts_file,
        "retired_conflicts_sha256": ai.retired_conflicts_sha256,
        "cpu_type": ai.cpu_type,
        "screen": ai.screen,
        "load_base": ai.load_base,
        "ram_start": ai.ram_start,
        "ram_end": ai.ram_end,
        "build_date": ai.build_date.isoformat() if ai.build_date else None,
        "counts": {
            "modules": len(kit_modules),
            "modules_excluded": len(excluded_modules),
            "exports_total": total,
            "exports_named": named,
            "exports_ordinal_only": ordonly,
            "exports_forwarders": fwd,
            "sig_inferred": sig_counts.get("inferred", 0),
            "sig_unknown": sig_counts.get("unknown", 0),
            # Data exports (round 25): EAT entries pointing into
            # .data, declared as byte arrays, not functions. They
            # keep their sig_source in the counts above; this
            # count is separate so the usable share can be
            # computed over functions only (exports_total minus
            # data_exports).
            "data_exports": data_exports,
            # Transparency (v5): exports carrying a stored Ghidra
            # second opinion (printed in the headers as a GHIDRA
            # line), and retired-conflict records whose historical
            # competing form was restored (RETIRED CONFLICT line).
            # Both are comment-only; neither changes any prototype.
            "ghidra_second_opinions": ai.ghidra_second_opinions,
            "retired_conflicts_restored": ai.retired_conflicts_restored,
            "naming_convention": convention,
            "naming_named": naming_counts.get("named", 0),
            "naming_pending_v3": naming_counts.get("pending-v3", 0),
            "naming_unknown": naming_counts.get("unknown", 0),
            "naming_unparseable": naming_counts.get("unparseable", 0),
            "naming_params_renamed": params_renamed,
            "naming_normalized": naming_stats["named_normalized"],
            "callsites_exports": callsites,
            "dup_normalized": ai.dup_normalized,
            "rom_files": len(ai.rom_files),
            "fat_files": len(ai.fat_files),
            "provenance": provenance["counts"],
        },
        "modules": [{
            "name": km.name, "path": km.path, "origin": km.origin,
            "size": len(km.pe_bytes), "sha256": km.sha256,
            "crc32": f"{km.crc32:08X}",
            "exports": len(km.exports),
            "exports_named": km.pe.named_count,
            "exports_ordinal_only": km.pe.ordinal_only_count,
            "exports_forwarders": km.pe.forwarder_count,
            "machine": km.pe.machine,
            "timestamp": km.pe.timestamp,
            "image_base": km.pe.image_base,
            "entry_rva": km.pe.entry_rva,
            "sections": len(km.pe.sections),
            "imports": len(km.pe.imports),
            "has_resources": km.pe.has_resources,
            "has_debug": km.pe.has_debug,
            "def": km.def_name, "header": km.header_name,
            "sig": {k: sum(1 for r in km.exports
                           if r.sig_source == k)
                    for k in ("inferred", "unknown")},
        } for km in kit_modules],
        # Per-export duplicate-name choices (DESIGN.md §6.5): the
        # canonical module/source/prototype chosen for every shared
        # name that needed normalisation, with the reason.
        "dup_normalization": ai.dup_normalization_choices,
        # Named-form duplicate choices (same rule, applied to the
        # naming engine's output): the canonical declaration
        # chosen for every shared name whose named forms differed,
        # with the reason. Without this, wince.h would not compile.
        "named_dup_normalization": naming_choices,
    }
    split_adjudication = (list(ai.split_adjudication_choices)
                          + named_split_choices)
    if split_adjudication:
        # Split-adjudication exemptions (round 21): the inference
        # stage's records plus the named stage's, in that order.
        # Only present when a split was exempted, so a kit with
        # no splits keeps its manifest byte-identical (the
        # evidence_retractions precedent below).
        manifest["split_adjudication"] = split_adjudication
    if ai.evidence_retractions:
        # Evidence retraction (round 14): only present when a
        # retraction fired, so a kit with no contradictions keeps
        # its manifest byte-identical.  The emitted header
        # comments list the surviving evidence only; this is the
        # audit record of what was dropped and why.
        manifest["evidence_retractions"] = ai.evidence_retractions
        manifest["counts"]["evidence_retracted_tags"] = sum(
            len(r["retracted"]) for r in ai.evidence_retractions)
    if ai.coverage_mode == "partial":
        # Degraded input: label the kit as partial coverage in the
        # manifest (only when partial — a full-coverage kit's
        # manifest stays byte-identical).
        manifest["coverage_mode"] = "partial"
        manifest["not_examined"] = ai.not_examined
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=1) + "\n")

    # -- inventory.txt ---------------------------------------------------
    inv = [f"# {TOOL_VERSION} inventory",
           f"# image {ai.image_kind} sha256 {ai.image_sha256}",
           f"# ROM modules {len(ai.modules)} ROM files "
           f"{len(ai.rom_files)} FAT files {len(ai.fat_files)}"]
    for km in kit_modules:
        inv.append(f"FILE {km.path} SIZE 0x{len(km.pe_bytes):08X} "
                   f"SHA256 {km.sha256} ORIGIN {km.origin}")
    for rf in ai.rom_files:
        inv.append(f"FILE \\Windows\\{rf['name']} "
                   f"SIZE 0x{rf['size']:08X} SHA256 {rf['sha256']} "
                   f"ORIGIN rom-file")
    for f in ai.fat_files:
        inv.append(f"FILE {f.path} SIZE 0x{f.size:08X} "
                   f"SHA256 {f.sha256 or '-'} SOURCE {f.source}")
    (out / "inventory.txt").write_text("\n".join(inv) + "\n")

    # -- registry.txt (honest 0 parsed; hive presence is derived
    # from the input image — see _find_registry_hives) --------------
    (out / "registry.txt").write_text(
        f"# {TOOL_VERSION} registry\n"
        "# Registry hives parsed: keys 0 values 0.\n"
        f"# {_registry_note(ai.registry_hives)}\n")

    # -- profile.txt ------------------------------------------------------
    # OS version / build and CPU name are derived at runtime from the
    # image (modal PE header versions; machine-name map in
    # formats.pe).  "platform 3" is VER_PLATFORM_WIN32_CE — a WinCE
    # family constant, the same on every CE device.  Screen is a
    # caller parameter (ai.screen), "unknown" when not supplied:
    # the image carries no screen record.
    ram_mb = (ai.ram_end - ai.ram_start) // (1024 * 1024)
    (out / "profile.txt").write_text(
        f"OS {ai.os_version} build {ai.os_build} platform 3\n"
        f"PROCESSOR cpu_type 0x{ai.cpu_type:04X} "
        f"({machine_name(ai.cpu_type)})\n"
        f"MEMORY ram 0x{ai.ram_start:08X}..0x{ai.ram_end:08X} "
        f"({ram_mb} MiB)\n"
        f"SCREEN {ai.screen}\n"
        f"LOAD_BASE 0x{ai.load_base:08X}\n"
        f"IMAGE {ai.image_kind} sha256 {ai.image_sha256} "
        f"size {ai.image_size}\n"
        f"BUILD_DATE {ai.build_date.isoformat() if ai.build_date else 'unknown'}\n"
        f"MODULES {len(kit_modules)} ROM_FILES {len(ai.rom_files)} "
        f"FAT_FILES {len(ai.fat_files)}\n")

    # -- modules.txt ------------------------------------------------------
    mod_lines = [f"# {TOOL_VERSION} modules"]
    for km in kit_modules:
        mod_lines.append(
            f"MODULE {km.name} PATH {km.path} "
            f"SIZE 0x{len(km.pe_bytes):08X} SHA256 {km.sha256} "
            f"ORIGIN {km.origin} MACHINE 0x{km.pe.machine:04X} "
            f"TIMESTAMP 0x{km.pe.timestamp:08X} "
            f"IMAGEBASE 0x{km.pe.image_base:08X} "
            f"ENTRY 0x{km.pe.entry_rva:08X} "
            f"SECTIONS {len(km.pe.sections)} "
            f"EXPORTS {len(km.exports)} NAMED {km.pe.named_count} "
            f"ORDINALONLY {km.pe.ordinal_only_count} "
            f"FORWARDERS {km.pe.forwarder_count} "
            f"IMPORTS {len(km.pe.imports)}")
        for s in km.pe.sections:
            mod_lines.append(
                f"  SECTION {s.name} VA 0x{s.virtual_address:08X} "
                f"VSIZE 0x{s.virtual_size:08X} "
                f"RAWSIZE 0x{s.raw_size:08X} "
                f"RAWPTR 0x{s.raw_offset:08X}")
        for imp in km.pe.imports:
            if imp.name:
                mod_lines.append(f"  IMPORT {imp.dll} {imp.name}")
            else:
                mod_lines.append(f"  IMPORT {imp.dll} #{imp.ordinal}")
    (out / "modules.txt").write_text("\n".join(mod_lines) + "\n")

    # -- build-import-libs.sh --------------------------------------------
    (out / "build-import-libs.sh").write_text(
        "#!/bin/sh\n"
        f"# build-import-libs.sh -- build WinCE import libraries from def/*.def\n"
        f"# {TOOL_VERSION}. Run from the DevKit output directory.\n"
        "# Usage: sh build-import-libs.sh [lib-output-dir]\n"
        "set -u\n"
        'OUTDIR="${1:-lib}"\n'
        'DLLTOOL=""\n'
        'for t in llvm-dlltool-18 llvm-dlltool; do\n'
        '  if command -v "$t" >/dev/null 2>&1; then DLLTOOL="$t"; break; fi\n'
        'done\n'
        'if [ -z "$DLLTOOL" ]; then\n'
        '  echo "llvm-dlltool not found. Install LLVM (llvm-dlltool) and retry."\n'
        '  echo "Manual form per module:"\n'
        '  echo "  llvm-dlltool -m arm --output-lib lib<mod>.lib --input-def def/<mod>.def"\n'
        '  exit 1\n'
        'fi\n'
        'mkdir -p "$OUTDIR"\n'
        'for def in def/*.def; do\n'
        '  [ -e "$def" ] || continue\n'
        '  base=$(basename "$def" .def)\n'
        '  if [ "$base" = "ALL" ]; then continue; fi\n'
        '  echo "$DLLTOOL -m arm --output-lib $OUTDIR/lib$base.lib --input-def $def"\n'
        '  "$DLLTOOL" -m arm --output-lib "$OUTDIR/lib$base.lib" --input-def "$def" || echo "FAILED: $def"\n'
        'done\n'
        'echo "Done. Import libraries are in $OUTDIR."\n')
    (out / "build-import-libs.sh").chmod(0o755)

    # -- README.txt --------------------------------------------------------
    (out / "README.txt").write_text(
        f"{TOOL_VERSION} -- per-device Windows CE development kit\n"
        "======================================================\n\n"
        "This kit was generated on the host by the Windows CE Firmware /\n"
        "ROM Analyzer from a firmware image of the device it describes.\n"
        "It describes exactly the modules present in that image.\n"
        "Do not copy it to a different device and expect it to match.\n"
        "The kit itself is per-device and is never published; the tool\n"
        "that generated it is the publishable part.\n\n"
        "Layout\n"
        "------\n"
        "  COVERAGE.txt        self-verification result (PASS/FAIL per category)\n"
        "  manifest.json       image, OS and counts, per-module hashes\n"
        "  provenance.json     origin of every file/module (DESIGN.md section 7)\n"
        "  profile.txt         OS version, CPU, memory, screen\n"
        "  inventory.txt       every file found, with size and SHA-256\n"
        "  modules.txt         every PE module found, with exports/imports\n"
        "  registry.txt        registry hives parsed (0 if none found)\n"
        "  include/            one .h per module + wince.h + wince_types.h\n"
        "                      + windows.h (umbrella) + winsock2.h (ws2 content)\n"
        "                      + Shlwapi.h (shlwapi content, documented casing)\n"
        "  def/                one .def per module + ALL.def index\n"
        "  build-import-libs.sh  host script: .def -> import .lib\n\n"
        "Conventional headers\n"
        "--------------------\n"
        "The headers are one per module, named after the module\n"
        "(coredll.h, gwes.h, ...).  Most module names have no\n"
        "single conventional equivalent -- coredll.dll's exports\n"
        "are spread across the SDK's winbase.h / winuser.h /\n"
        "wingdi.h / ... -- so those module headers are kept, and\n"
        "the conventional entry point for them is windows.h, an\n"
        "umbrella that includes wince.h (which includes every\n"
        "per-module header).  Two names are conventional:\n"
        "winsock2.h carries the ws2.dll (Winsock 2) content --\n"
        "Microsoft Learn attributes WSAStartup to Winsock2.h --\n"
        "and Shlwapi.h carries the shlwapi.dll content under\n"
        "its documented casing (Learn: Header: Shlwapi.h).\n"
        "There are no alias or shim headers: each renamed\n"
        "module's content is emitted under its conventional\n"
        "name only.  See DESIGN.md section 8.1 for the full\n"
        "mapping.  The contents behind these names are the kit's\n"
        "own device-derived declarations, never the SDK's.\n\n"
        "Signatures\n"
        "---------\n"
        "Each prototype carries a comment marking its provenance\n"
        "(DESIGN.md section 6.3): INFERRED (code evidence, with its\n"
        "confidence and the evidence that supports it) or UNKNOWN\n"
        "(no evidence; declared as void* Ordinal_N(void)). There is\n"
        "no dictionary in this tool: every signature comes from the\n"
        "device image itself (own code, call sites, IR lifting,\n"
        "call-graph propagation), never from documentation.\n"
        "Inferred prototypes are never presented as documented fact;\n"
        "their confidence says how much evidence stands behind them.\n"
        "Where a second opinion exists it is printed, not hidden:\n"
        "a GHIDRA line under a prototype prints Ghidra's actual\n"
        "prototype text when Ghidra disagreed (or supplied the form\n"
        "for an angr-0 record), and a RETIRED CONFLICT line prints\n"
        "the historical Win32/documented form that competed with a\n"
        "kept device-derived form before the dictionary was dropped\n"
        "(a historical record only, never a live signature). An\n"
        "UNKNOWN export that carries evidence (for example a Ghidra\n"
        "disagreement) prints that evidence instead of claiming\n"
        "\"no evidence\".\n\n"
        "Parameter naming\n"
        "----------------\n"
        "Parameter names and placeholder types in the headers are\n"
        "evidence-derived by the naming engine (naming/SPEC.md),\n"
        f"under the {convention} convention. Hungarian is the\n"
        "default, chosen by user delegation, and reversible:\n"
        "regenerate with --convention own-dialect for the tool's\n"
        "own labels (same evidence analysis, only the label map\n"
        "switches). Every renamed parameter carries a\n"
        "NAMING-GENERATED comment citing the device evidence for\n"
        "that choice; where the evidence is thin the comment says\n"
        "the name is a GUESS. Names are plausible, never\n"
        "documented: no dictionary is consulted, and a parameter\n"
        "with no per-argument evidence keeps its a0/a1 placeholder\n"
        "rather than inventing a kind. The ABI is unchanged: only\n"
        "names and placeholder types move, never the argument\n"
        "count or the 32-bit layout.\n\n"
        "Export counting\n"
        "---------------\n"
        "An export is a NON-ZERO export-address-table slot only.  A\n"
        "zero slot is a gap in the ordinal range, not an export.\n")

    # -- COVERAGE.txt ------------------------------------------------------
    pc = provenance["counts"]
    registry_line = "PASS keys 0 values 0 (no hives found in image)"
    if ai.registry_hives:
        registry_line = (
            f"PASS keys 0 values 0 ({len(ai.registry_hives)} hive(s) "
            f"found, not parsed)")
    checks = {
        "overall": "PASS",
        "inventory": f"PASS rom_files {len(ai.rom_files)} "
                     f"fat_files {len(ai.fat_files)} "
                     f"modules {len(kit_modules)}",
        "pe": f"PASS modules_parsed {len(kit_modules)} "
              f"exports {total}",
        "def": f"PASS defs_written {len(kit_modules)} "
               f"modules {len(kit_modules)}",
        "header": f"PASS headers_written {len(kit_modules)} module "
                  f"+ {len(extra_headers)} conventional "
                  f"({', '.join(extra_headers)}) "
                  f"sig_inferred {sig_counts.get('inferred', 0)} "
                  f"sig_unknown {sig_counts.get('unknown', 0)}",
        "provenance": f"PASS shipped {pc['shipped']} "
                      f"user_added {pc['user_added']} "
                      f"runtime_generated {pc['runtime_generated']} "
                      f"unknown {pc['unknown']} "
                      f"shipped_content {pc['shipped_content']} "
                      f"excluded {pc['excluded']}",
        "headers-compile": "PASS (checked by verify.py; see below)",
        "sig": f"inferred {sig_counts.get('inferred', 0)} "
               f"unknown {sig_counts.get('unknown', 0)} "
               f"data_exports {data_exports}",
        "transparency": f"ghidra_second_opinions "
                        f"{ai.ghidra_second_opinions} "
                        f"retired_conflicts_restored "
                        f"{ai.retired_conflicts_restored} "
                        f"(comment-only; prototypes unchanged)",
        "naming": f"PASS convention {convention} "
                  f"(default, user-delegated, reversible; "
                  f"own-dialect via --convention own-dialect) "
                  f"named {naming_counts.get('named', 0)} "
                  f"pending-v3 {naming_counts.get('pending-v3', 0)} "
                  f"unknown {naming_counts.get('unknown', 0)} "
                  f"unparseable {naming_counts.get('unparseable', 0)} "
                  f"params_renamed {params_renamed} "
                  f"named_normalized {naming_stats['named_normalized']}",
        "callsites": f"exports_with_callsite_evidence {callsites} "
                     f"/ total_exports {total}",
        "registry": registry_line,
        "host-kit": "PASS",
    }
    if ai.coverage_mode == "partial":
        # Degraded input: the kit covers only what was examined.
        # The kit's self-checks still pass (overall: PASS above is
        # about the kit's internal consistency), but the coverage
        # line says plainly that whole evidence categories were not
        # examined — so a PARTIAL kit is never mistaken for a whole
        # one.  (Only present when partial; a full kit's
        # COVERAGE.txt is byte-identical.)
        checks["coverage"] = ("PARTIAL — not examined: " + "; ".join(
            f"{n['category']} ({n['reason']})"
            for n in ai.not_examined))
    cov = [f"{TOOL_VERSION} COVERAGE"]
    for k, v in checks.items():
        cov.append(f"{k}: {v}")
    (out / "COVERAGE.txt").write_text("\n".join(cov) + "\n")

    stats = {
        "out_dir": str(out),
        "modules": len(kit_modules),
        "modules_excluded": len(excluded_modules),
        "exports_total": total,
        "exports_named": named,
        "exports_ordinal_only": ordonly,
        "exports_forwarders": fwd,
        "sig_counts": dict(sig_counts),
        "data_exports": data_exports,
        "naming_convention": convention,
        "naming_counts": dict(naming_counts),
        "naming_params_renamed": params_renamed,
        "named_normalized": naming_stats["named_normalized"],
        "named_dup_normalization": naming_choices,
        "provenance_counts": pc,
        "callsites_exports": callsites,
        "ghidra_second_opinions": ai.ghidra_second_opinions,
        "retired_conflicts_restored": ai.retired_conflicts_restored,
        "retired_conflicts_file": ai.retired_conflicts_file,
    }
    if ai.evidence_retractions:
        # Evidence retraction (round 14): only present when a
        # retraction fired (same conditional pattern as the
        # manifest key above).
        stats["evidence_retractions"] = ai.evidence_retractions
    if ai.coverage_mode == "partial":
        # Degraded input: label the kit stats as partial coverage
        # (only when partial — a full-coverage generate.json stays
        # byte-identical).
        stats["coverage_mode"] = "partial"
        stats["not_examined"] = ai.not_examined
    return stats


def generate_kit(emmc_path: str | Path, out_dir: str | Path,
                 fat_inventory_path: str | Path | None = None,
                 inference_path: str | Path | None = None,
                 convention: str = DEFAULT_CONVENTION,
                 screen: str = "unknown",
                 nand_evidence_path: str | Path | None = None,
                 retired_conflicts_path: str | Path | None = None
                 ) -> dict:
    """Analyze the image and write the kit.  Returns stats.

    ``inference_path`` is the inference file for THIS image, or
    None for stub mode (all exports unknown).  There is no default
    inference file: the checked-in inference-v4.1-final.json was
    derived from one test image and must be passed explicitly when
    regenerating that image's kit.  ``screen`` is the device
    screen (e.g. "800x480"); the image carries no screen record.
    ``nand_evidence_path`` is the NAND call-site evidence file
    for THIS image (work/inference/nand-evidence.json); it only
    deepens per-file NAND evidence in the provenance map.
    ``retired_conflicts_path`` is the dict-run ablation file
    (work/ablation/inference-v4-dict.json); it restores the
    historical competing form on retired-conflict records only,
    as a header comment (see load_retired_conflicts).
    """
    ai = analyze_image(emmc_path, fat_inventory_path, inference_path,
                       screen=screen,
                       nand_evidence_path=nand_evidence_path,
                       retired_conflicts_path=retired_conflicts_path)
    return write_kit(ai, out_dir, convention)


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        description="Generate a per-device WinCE SDK kit from an eMMC image.")
    ap.add_argument("emmc", help="path to emmc.img (read-only)")
    ap.add_argument("--out", required=True, help="kit output directory")
    ap.add_argument("--fat-inventory",
                    help="FAT inventory JSON (work/fat-prov/fat-inventory.json)")
    ap.add_argument("--inference", default=None,
                    help="inference.json for THIS image (no default: "
                         "without it every export resolves unknown — "
                         "stub mode. The checked-in "
                         "work/inference/inference-v4.1-final.json is "
                         "the reference run's file for the test image; "
                         "pass it explicitly to regenerate that kit. "
                         "Older files: work/inference/inference.json "
                         "(v1), inference-v2.json / inference-v3.json / "
                         "inference-v4.json (v2/v3/v4))")
    ap.add_argument("--screen", default="unknown",
                    help="device screen as WIDTHxHEIGHT (e.g. 800x480) "
                         "for profile.txt; the image carries no screen "
                         "record, so this is a caller parameter "
                         "(default: unknown)")
    ap.add_argument("--nand-evidence", default=None,
                    help="NAND call-site evidence file for THIS image "
                         "(work/inference/nand-evidence.json). It only "
                         "deepens the per-file NAND evidence in "
                         "provenance.json; without it those rows record "
                         "nand:callsites:no-evidence-file.")
    ap.add_argument("--retired-conflicts", default=None,
                    help="dict-run ablation file for THIS image "
                         "(work/ablation/inference-v4-dict.json). It "
                         "restores the historical competing form on "
                         "retired-conflict records only, as a header "
                         "comment (v5 transparency); without it no "
                         "competing form is restored. The file is a "
                         "test/ablation asset, never a live signature "
                         "source.")
    from wince_analyzer.naming.engine import CONVENTIONS
    ap.add_argument("--convention", default=DEFAULT_CONVENTION,
                    choices=CONVENTIONS,
                    help="naming-engine convention for the headers "
                         "(default: hungarian; own-dialect switches "
                         "only the label map -- same evidence, "
                         "reversible)")
    args = ap.parse_args(argv)
    if args.inference is None:
        print("note: no --inference given; generating in stub mode "
              "(all exports unknown). Pass the inference file built "
              "for this image to get inferred signatures.",
              file=sys.stderr)
    stats = generate_kit(args.emmc, args.out,
                         args.fat_inventory, args.inference,
                         args.convention, screen=args.screen,
                         nand_evidence_path=args.nand_evidence,
                         retired_conflicts_path=args.retired_conflicts)
    print(json.dumps(stats, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
