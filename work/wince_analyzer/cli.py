"""Unified CLI for the Windows CE Firmware / ROM Analyzer.

One command runs the whole pipeline end to end::

    python -m wince_analyzer analyze emmc.img --out kit/

Stages (each runnable alone, and resumable from a stage)::

    parse     parse the image (MBR, XIP ROM TOC, model string)
    extract   build the FAT inventory (all FAT partitions, hashed)
    infer     infer export signatures from the code (extract.infer)
    coverage  exhaustive binary inventory (boot blob, EXEs, ROM
              files, NAND PEs by real PE header, diag-NK search)
    generate  write the per-device SDK kit (sdk.generate)
    verify    verify the generated kit (sdk.verify)

Defaults are deliberately general: the inference stage is RUN
fresh for the input image by default (``--inference`` only skips
that work when the caller supplies a pre-computed file for THIS
image; ``--no-infer`` generates in stub mode with every export
unknown).  No inference file, model string, offset or module name
is ever baked in — everything is derived from the input image at
runtime.

Intermediate JSON files are written under ``<out>/intermediates/``
for debugging / audit / resume, but the default run never requires
them as inputs.  ``--only <stage,...>`` runs selected stages and
``--from <stage>`` resumes from saved intermediates.

Offline at runtime: no network, no API, no LLM.  The only optional
external tool is ``clang`` for the verify stage's header-compile
check (and ``mdir`` for the optional FAT cross-check); both are
reported as skipped, never silently faked, when absent.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wince_analyzer.formats.bootblob import (  # noqa: E402
    BootBlobError, parse_boot_partition)
from wince_analyzer.formats.detect import (  # noqa: E402
    DEGRADED_KINDS, detect_input)
from wince_analyzer.formats.fat import (  # noqa: E402
    FatError, FatVolume, parse_mbr_partitions)
from wince_analyzer.formats.romimage import (  # noqa: E402
    RomImageError, parse_emmc)
from wince_analyzer.naming.engine import (  # noqa: E402
    CONVENTIONS, DEFAULT_CONVENTION)

__all__ = ["STAGES", "build_fat_inventory", "main", "run_pipeline"]

TOOL_VERSION = "wince-analyzer 1.0"
STAGES = ("parse", "extract", "infer", "coverage", "generate", "verify")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, sort_keys=True,
                               ensure_ascii=False))


def _load_json(path: Path):
    return json.loads(path.read_text())


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# input validation (round 5 hardening)
#
# These checks run BEFORE any stage does work, so a typo'd path or a
# contradictory flag fails in seconds with a message naming the stage
# and the fix — instead of failing minutes later (after parse/extract)
# or silently doing the wrong thing.  They only reject inputs that
# would fail (or be silently ignored) later; every valid run passes
# them unchanged, so pipeline output is unaffected.
# ---------------------------------------------------------------------------

_SCREEN_RE = re.compile(r"^\d+x\d+$")


def _check_image(path: Path, stage: str) -> None:
    """The input must be an existing, non-empty file."""
    if not path.exists():
        raise ValueError(
            f"{stage}: image not found: {path} — pass the path to an "
            "eMMC dump, a flat ROM image, or a B000FF .bin")
    if not path.is_file():
        raise ValueError(
            f"{stage}: image is not a file: {path} — pass a file, not "
            "a directory")
    if path.stat().st_size == 0:
        raise ValueError(
            f"{stage}: image is empty (0 bytes): {path} — pass a real "
            "image file")


def _check_out_dir(out: Path, stage: str) -> None:
    """--out must be a directory (or a path that can become one)."""
    if out.exists() and not out.is_dir():
        raise ValueError(
            f"{stage}: --out {out} exists and is not a directory — "
            "pass a directory path")


def _check_limit(limit: int, stage: str) -> None:
    """--limit-modules must be 0 (all modules) or positive.

    A negative value used to slip through: ``modules[: -1]`` silently
    drops the last module(s) instead of limiting anything.
    """
    if limit < 0:
        raise ValueError(
            f"{stage}: --limit-modules {limit} is negative — use 0 "
            "(all modules) or a positive count")


def _check_screen(screen: str, stage: str) -> None:
    """--screen must be WIDTHxHEIGHT or 'unknown' (it is copied
    verbatim into the kit's profile.txt)."""
    if screen != "unknown" and not _SCREEN_RE.match(screen):
        raise ValueError(
            f"{stage}: --screen {screen!r} is not WIDTHxHEIGHT "
            "(e.g. 800x480) or 'unknown'")


def _check_file_arg(path: str, flag: str, stage: str, fix: str) -> Path:
    """An explicitly passed input file must exist and be a file."""
    p = Path(path)
    if not p.exists():
        raise ValueError(
            f"{stage}: {flag} file not found: {p} — {fix}")
    if not p.is_file():
        raise ValueError(
            f"{stage}: {flag} is not a file: {p} — {fix}")
    return p


def _validate_json_file(path: str, flag: str, stage: str,
                       kind: str, fix: str):
    """Check an explicitly passed JSON file parses to the expected
    top-level shape (``'object'`` or ``'list'``).  Returns the parsed
    value.  Raises ValueError naming the stage and the fix."""
    p = _check_file_arg(path, flag, stage, fix)
    try:
        raw = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(
            f"{stage}: {flag} file {p} does not parse as JSON: {exc} "
            f"— {fix}") from exc
    want = dict if kind == "object" else list
    if not isinstance(raw, want):
        raise ValueError(
            f"{stage}: {flag} file {p} is not a JSON {kind} — {fix}")
    return raw


def _validate_inference(path: str, stage: str) -> None:
    """--inference must exist and be a structurally valid inference
    file (checked with the generator's own loader, so a malformed
    file fails here instead of after the parse/extract stages)."""
    _check_file_arg(
        path, "--inference", stage,
        "pass the inference JSON built for THIS image, or omit "
        "--inference to run the infer stage fresh")
    from wince_analyzer.sdk.generate import load_inference
    try:
        load_inference(path)
    except ValueError as exc:
        raise ValueError(f"{stage}: --inference: {exc}") from exc


def _validate_fat_inventory(path: str, stage: str) -> None:
    """--fat-inventory must be a JSON list of rows with path/size
    (the shape the generator reads, checked before any stage runs)."""
    rows = _validate_json_file(
        path, "--fat-inventory", stage, "list",
        "pass the FAT inventory JSON from a previous extract stage, "
        "or omit --fat-inventory to rebuild it")
    for i, row in enumerate(rows):
        if not isinstance(row, dict) or "path" not in row \
                or "size" not in row:
            raise ValueError(
                f"{stage}: --fat-inventory row {i} has no 'path'/'size' "
                "— pass the FAT inventory JSON from a previous "
                "extract stage, or omit --fat-inventory to rebuild it")


def _validate_retired_conflicts(path: str, stage: str) -> None:
    """--retired-conflicts must be a JSON object (the ablation file)."""
    _validate_json_file(
        path, "--retired-conflicts", stage, "object",
        "pass the dict-run ablation file "
        "(work/ablation/inference-v4-dict.json), or omit it to "
        "restore no competing forms")


def _validate_common_inputs(stage: str, *, inference=None,
                            fat_inventory=None,
                            retired_conflicts=None,
                            screen=None) -> None:
    """Up-front checks shared by `analyze` and `generate`.

    Deliberately NOT checked here: --nand-evidence.  The generator
    treats an unreadable NAND evidence file as a warning and
    continues without it (sdk/generate.py: _load_nand_callsites),
    so failing fast on it here would change that behaviour.
    """
    if inference:
        _validate_inference(inference, stage)
    if fat_inventory:
        _validate_fat_inventory(fat_inventory, stage)
    if retired_conflicts:
        _validate_retired_conflicts(retired_conflicts, stage)
    if screen is not None:
        _check_screen(screen, stage)


# ---------------------------------------------------------------------------
# stage: parse
# ---------------------------------------------------------------------------

def _detailed_parse_error(image: Path, exc: Exception) -> str:
    """Append input-detection facts to a parse failure (round 7).

    A bare ``no XIP region found`` tells the caller nothing about
    what the file actually is.  The detector names what was tried
    (B000FF magic, MBR, MSFLSH50, ECEC, NAND probe), what matched,
    and what the tool handles — so an IMGFS-only dump, a raw NAND
    dump, or random bytes each fail with their own reason instead
    of the same generic message.  Detection failures fall back to
    the original error, never mask it.
    """
    try:
        det = detect_input(str(image))
    except Exception:  # noqa: BLE001 - detection must not mask the error
        return str(exc)
    lines = [str(exc), f"input detection: kind={det['kind']}"]
    if det.get("evidence"):
        lines.append("evidence: " + "; ".join(det["evidence"]))
    lines.append("tried: " + "; ".join(det["tried"]))
    if det.get("imgfs"):
        lines.append("imgfs: " + det["imgfs"]["reason"])
    probe = det.get("nand_probe")
    if probe:
        for cand in probe["candidates"]:
            lines.append(
                f"nand probe: {cand['geometry']}: file size divides "
                f"({cand['pages']} pages); sampled spare areas: "
                f"{cand['spare_all_ff']}/{cand['sampled_spares']} "
                f"all-0xFF — consistent_with_nand="
                f"{cand['consistent_with_nand']}")
        if not probe["candidates"]:
            lines.append("nand probe: file size divides by no known "
                         "page+spare geometry")
        lines.append("nand probe: geometry is not stored in a raw "
                     "NAND dump and a probe alone cannot be trusted; "
                     "raw NAND dumps are refused (see "
                     "formats/nand.py)")
    lines.append("this tool handles: an eMMC dump (MBR, type-0x10 OS "
                 "partition), a B000FF .bin, a flat .nb0 / XIP ROM "
                 "(ECEC marker in the first 64 MiB); a WM6+ image's "
                 "XIP part up front is parsed, and its IMGFS "
                 "filesystem is walked by the coverage stage "
                 "(scan_imgfs) once the XIP part parses")
    return "\n".join(lines)


def stage_parse(image: Path, workdir: Path) -> dict:
    """Parse MBR + XIP ROM; write parse.json. Returns the summary."""
    try:
        rom = parse_emmc(str(image))
    except RomImageError as exc:
        # Unparseable input: fail with what the file actually is,
        # not just what the parser could not find.
        raise RomImageError(_detailed_parse_error(image, exc)) from exc
    try:
        parts = parse_mbr_partitions(str(image))
        partitions = [{"index": p.index, "type": hex(p.type_code),
                       "offset": p.offset_bytes,
                       "size": p.size_bytes} for p in parts]
    except Exception as exc:  # noqa: BLE001 - MBR unreadable: record it
        partitions = []
        mbr_error = str(exc)
    else:
        mbr_error = None
    try:
        boot = parse_boot_partition(str(image))
        boot_info = {"present": True,
                     "partition": boot.partition_index,
                     "offset": boot.offset, "size": boot.size,
                     "sha256": boot.sha256,
                     "signature_ok": boot.signature_ok,
                     "stmp_offsets": boot.stmp_offsets,
                     "model_strings": boot.model_strings,
                     "assessment": boot.payload_assessment}
    except BootBlobError as exc:
        boot_info = {"present": False, "error": str(exc)}
    summary = {
        "stage": "parse",
        "image": {"path": str(image), "size": image.stat().st_size,
                  "sha256": _sha256_file(image)},
        "model": rom.model,
        "cpu_type": hex(rom.header.cpu_type),
        "load_base": hex(rom.load_base),
        "ram_start": hex(rom.header.ram_start),
        "ram_end": hex(rom.header.ram_end),
        "rom_modules": len(rom.modules),
        "rom_files": len(rom.files),
        "partitions": partitions,
        "mbr_error": mbr_error,
        "boot_blob": boot_info,
    }
    if rom.container is not None:
        # B000FF input: record the container facts (entry point,
        # gaps, checksum scheme) alongside the ROM summary.
        summary["container"] = rom.container
    # Degraded-coverage mode (round 7): a non-v1 input labels
    # itself here — kind, what was detected, and which evidence
    # categories could not be examined.  Added ONLY when the input
    # is not a full v1 eMMC image, so a valid emmc.img parse.json
    # stays byte-identical.
    detection = detect_input(str(image))
    if detection["kind"] != "emmc-mbr":
        summary["input"] = detection
    if rom.xip_file_offset:
        # WM6-style image: the XIP region parsed from a nonzero
        # file offset (after the MBR-style partition table).
        summary["xip_file_offset"] = hex(rom.xip_file_offset)
    _write_json(workdir / "parse.json", summary)
    return summary


# ---------------------------------------------------------------------------
# stage: extract (FAT inventory, in-process port of
# work/fat-prov/run_inventory.py — same walk + hash, no mtools
# dependency, no reference to any other sandbox)
# ---------------------------------------------------------------------------

def build_fat_inventory(image: Path, out_json: Path,
                        cross_check: bool = False) -> dict:
    """Walk all FAT partitions, hash every file.

    Returns {"rows": [...], "summary": {...}}.  Writes the full
    inventory JSON to ``out_json`` and returns the summary dict
    (also written next to it as ``fat-inventory-summary.json``).
    """
    from collections import Counter
    try:
        parts = parse_mbr_partitions(str(image))
    except FatError:
        # Degraded-coverage mode (round 7): a recognised non-MBR
        # container (B000FF .bin, flat XIP ROM, IMGFS image) has no
        # FAT partitions to walk, so the inventory is empty — and
        # says so, with the reason, instead of failing.  An
        # *unrecognised* input still raises: degrading there would
        # hide a corrupt/unsupported file behind an empty result
        # (the 512-zero-byte test pins this: it must stay an error).
        det = detect_input(str(image))
        if det["kind"] not in DEGRADED_KINDS:
            raise
        summary: dict = {"partitions": {}, "files": 0,
                         "pe_files_by_header": None,
                         "coverage_mode": "partial",
                         "input_kind": det["kind"],
                         "not_examined": det["not_examined"]}
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps([], indent=1, ensure_ascii=False))
        (out_json.parent / "fat-inventory-summary.json").write_text(
            json.dumps(summary, indent=1, sort_keys=True))
        return {"rows": [], "summary": summary}
    fat_types = (0x0B, 0x0C, 0x0E, 0x06, 0x01)
    rows: list[dict] = []
    summary: dict = {"partitions": {}}
    for part in parts:
        if part.type_code not in fat_types:
            continue
        stats: Counter = Counter()
        with FatVolume(str(image), offset=part.offset_bytes,
                       partition_index=part.index) as vol:
            stats["fat_type"] = vol.boot.fat_type
            stats["volume_label"] = vol.boot.volume_label
            stats["cluster_count"] = vol.boot.cluster_count
            for entry in vol.walk():
                if entry.is_dir:
                    stats["dirs"] += 1
                    continue
                stats["files"] += 1
                stats["bytes"] += entry.size
                ext = Path(entry.name).suffix.lower()
                stats[f"ext:{ext or '(none)'}"] += 1
                rows.append({
                    "path": entry.path, "name": entry.name,
                    "size": entry.size,
                    "sha256": vol.hash_file(entry),
                    "created": entry.created.isoformat()
                    if entry.created else None,
                    "modified": entry.modified.isoformat()
                    if entry.modified else None,
                    "attributes": entry.attributes,
                    "partition": part.index,
                    "fat_type": vol.boot.fat_type,
                    "source": f"FAT{vol.boot.fat_type}",
                })
        summary["partitions"][str(part.index)] = dict(stats)
    summary["files"] = len(rows)
    summary["pe_files_by_header"] = None  # filled by coverage stage
    if cross_check:
        summary["cross_check"] = _mtools_cross_check(image, parts)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(rows, indent=1, ensure_ascii=False))
    (out_json.parent / "fat-inventory-summary.json").write_text(
        json.dumps(summary, indent=1, sort_keys=True))
    return {"rows": rows, "summary": summary}


def _mtools_cross_check(image: Path, parts) -> dict:
    """Optional mtools totals per FAT partition (skipped if absent)."""
    import re
    import subprocess
    if shutil.which("mdir") is None:
        return {"status": "skipped", "reason": "mdir not installed"}
    out: dict = {}
    for part in parts:
        if part.type_code not in (0x0B, 0x0C, 0x0E, 0x06, 0x01):
            continue
        try:
            r = subprocess.run(
                ["mdir", "-i", f"{image}@@{part.offset_bytes}",
                 "-/", "::/"], capture_output=True, text=True,
                timeout=600)
        except Exception as exc:  # noqa: BLE001
            out[str(part.index)] = {"status": "error", "error": str(exc)}
            continue
        files = total = 0
        for line in r.stdout.splitlines():
            m = re.search(r"(\d[\d ]*)\s+files\s+([\d ]+)\s+bytes", line)
            if m:
                files = int(m.group(1).replace(" ", ""))
                total = int(m.group(2).replace(" ", ""))
        out[str(part.index)] = {"status": "ok", "files": files,
                                "bytes": total}
    return out


def stage_extract(image: Path, workdir: Path,
                  cross_check: bool = False) -> dict:
    result = build_fat_inventory(
        image, workdir / "fat-inventory.json", cross_check=cross_check)
    summary = {"stage": "extract",
               "fat_inventory": str(workdir / "fat-inventory.json"),
               "files": result["summary"]["files"],
               "partitions": result["summary"]["partitions"],
               "cross_check": result["summary"].get("cross_check")}
    if result["summary"].get("coverage_mode") == "partial":
        # Degraded input: label the empty inventory as partial.
        # (Only present when degraded, so the eMMC extract.json is
        # byte-identical.)
        summary["coverage_mode"] = "partial"
        summary["not_examined"] = result["summary"]["not_examined"]
    _write_json(workdir / "extract.json", summary)
    return summary


# ---------------------------------------------------------------------------
# stage: infer
# ---------------------------------------------------------------------------

def stage_infer(image: Path, workdir: Path,
                inference_path: str | None,
                no_infer: bool, limit_modules: int = 0,
                cache_dir: str | None = None) -> dict:
    """Run fresh inference, or record an explicit override / stub."""
    from wince_analyzer.extract.infer import run_inference
    if no_infer:
        if limit_modules:
            print("warning: --limit-modules is ignored in stub mode "
                  "(--no-infer: every export resolves unknown)",
                  file=sys.stderr)
        summary = {"stage": "infer", "mode": "stub",
                   "inference": None,
                   "note": "stub mode: every export resolves unknown"}
        _write_json(workdir / "infer.json", summary)
        return summary
    if inference_path:
        if limit_modules:
            print("warning: --limit-modules is ignored with a "
                  "precomputed --inference file (the file is used "
                  "as-is)", file=sys.stderr)
        p = Path(inference_path)
        if not p.exists():
            raise ValueError(f"inference file {p} does not exist")
        summary = {"stage": "infer", "mode": "precomputed",
                   "inference": str(p),
                   "sha256": _sha256_file(p)}
        _write_json(workdir / "infer.json", summary)
        return summary
    out_dir = workdir / "inference"
    cache = cache_dir or str(out_dir / "cache")
    _results, inf_summary = run_inference(
        str(image), str(out_dir), cache, limit_modules,
        progress=lambda s: print(f"  infer: {s}", flush=True))
    summary = {"stage": "infer", "mode": "fresh",
               "inference": str(out_dir / "inference.json"),
               **inf_summary}
    _write_json(workdir / "infer.json", summary)
    return summary


# ---------------------------------------------------------------------------
# stage: coverage
# ---------------------------------------------------------------------------

def stage_coverage(image: Path, workdir: Path,
                   fat_inventory_path: str | None) -> dict:
    from wince_analyzer.extract.coverage import (
        build_exhaustive_inventory)
    inv = build_exhaustive_inventory(
        str(image), fat_inventory_path,
        progress=lambda s: print(f"  coverage: {s}", flush=True))
    cov_dir = workdir / "coverage"
    cov_dir.mkdir(parents=True, exist_ok=True)
    _write_json(cov_dir / "coverage.json", inv)
    _write_json(cov_dir / "boot-blob.json", inv.get("boot_blob"))
    _write_json(cov_dir / "rom-files.json", inv.get("rom_files"))
    _write_json(cov_dir / "exe-modules.json", inv.get("exe_modules"))
    _write_json(cov_dir / "nand-pe.json",
                inv.get("fat_scan", {}).get("pe_files"))
    _write_json(cov_dir / "diag-nk-search.json",
                inv.get("diag_nk_search"))
    summary = {"stage": "coverage",
               "coverage": str(cov_dir / "coverage.json"),
               "counts": inv["counts"],
               "diag_nk_found": inv["diag_nk_search"]
               ["diagnostic_nk_found"]}
    if inv.get("coverage_mode") == "partial":
        # Degraded input: label the partial inventory as partial.
        # (Only present when degraded, so the eMMC
        # coverage-summary.json is byte-identical.)
        summary["coverage_mode"] = "partial"
        summary["not_examined"] = inv["not_examined"]
    _write_json(workdir / "coverage-summary.json", summary)
    return summary


# ---------------------------------------------------------------------------
# stage: generate
# ---------------------------------------------------------------------------

def stage_generate(image: Path, kit_dir: Path, workdir: Path,
                   fat_inventory: str | None,
                   inference: str | None, convention: str,
                   screen: str, nand_evidence: str | None,
                   retired_conflicts: str | None) -> dict:
    from wince_analyzer.sdk.generate import generate_kit
    stats = generate_kit(
        image, kit_dir, fat_inventory, inference, convention,
        screen=screen, nand_evidence_path=nand_evidence,
        retired_conflicts_path=retired_conflicts)
    summary = {"stage": "generate", "kit": str(kit_dir), **stats}
    _write_json(workdir / "generate.json", summary)
    return summary


# ---------------------------------------------------------------------------
# stage: verify
# ---------------------------------------------------------------------------

def stage_verify(kit_dir: Path, workdir: Path,
                 clang: str = "clang-18",
                 old_kit: str | None = None) -> dict:
    from wince_analyzer.sdk.verify import verify_kit
    try:
        passed, failures = verify_kit(kit_dir, old_kit, clang)
        summary: dict = {"stage": "verify", "status":
                         "pass" if passed else "fail",
                         "failures": failures}
    except FileNotFoundError as exc:
        # clang (or another external tool) is absent: the check
        # cannot run here.  Record it as skipped, never as a pass.
        summary = {"stage": "verify", "status": "skipped",
                   "reason": f"external tool missing: {exc}",
                   "failures": []}
    _write_json(workdir / "verify.json", summary)
    return summary


# ---------------------------------------------------------------------------
# pipeline driver
# ---------------------------------------------------------------------------

def _resolve_stages(only, from_stage) -> list[str]:
    if only:
        wanted = [s.strip() for s in only.split(",") if s.strip()]
        bad = [s for s in wanted if s not in STAGES]
        if bad:
            raise ValueError(f"unknown stage(s): {bad}; "
                             f"stages are {list(STAGES)}")
        return [s for s in STAGES if s in wanted]
    if from_stage:
        if from_stage not in STAGES:
            raise ValueError(f"unknown stage: {from_stage}; "
                             f"stages are {list(STAGES)}")
        return list(STAGES[STAGES.index(from_stage):])
    return list(STAGES)


def _need(workdir: Path, name: str, stage: str) -> Path:
    p = workdir / name
    if not p.exists():
        raise ValueError(
            f"cannot resume at/after {stage!r}: missing intermediate "
            f"{p} — run the earlier stages first or drop --from/--only")
    return p


def run_pipeline(image: Path, out: Path, *,
                 only: str | None = None,
                 from_stage: str | None = None,
                 inference: str | None = None,
                 no_infer: bool = False,
                 convention: str = DEFAULT_CONVENTION,
                 screen: str = "unknown",
                 nand_evidence: str | None = None,
                 retired_conflicts: str | None = None,
                 fat_inventory: str | None = None,
                 limit_modules: int = 0,
                 cache_dir: str | None = None,
                 cross_check: bool = False,
                 skip_verify: bool = False,
                 clang: str = "clang-18",
                 old_kit: str | None = None,
                 workdir: Path | None = None) -> dict:
    """Run the selected stages; returns the run manifest."""
    stages = _resolve_stages(only, from_stage)
    if skip_verify and "verify" in stages:
        stages.remove("verify")
    work = workdir or (out / "intermediates")
    work.mkdir(parents=True, exist_ok=True)
    kit_dir = out / "kit"
    manifest: dict = {"tool": TOOL_VERSION, "started": _utcnow(),
                      "image": str(image), "out": str(out),
                      "stages_requested": stages, "stages": {}}
    # Resume: keep the earlier stages of a previous run in the
    # manifest instead of overwriting the record with only the
    # resumed stages.
    _old_manifest_path = out / "run-manifest.json"
    _old_manifest = None
    if _old_manifest_path.exists() and (only or from_stage):
        try:
            _old_manifest = _load_json(_old_manifest_path)
        except Exception:  # noqa: BLE001 - corrupt old manifest: start fresh
            _old_manifest = None
    if _old_manifest and isinstance(_old_manifest.get("stages"), dict):
        manifest["stages"] = dict(_old_manifest["stages"])
        manifest["started"] = _old_manifest.get("started",
                                                manifest["started"])
        manifest["resumed"] = _utcnow()
    fat_inv = fat_inventory
    inference_file = inference
    # A stage only demands the intermediates it actually consumes:
    # parse.json is audit output (no stage reads it); the FAT
    # inventory is needed only by coverage/generate; a saved
    # inference is needed only by generate.  Demanding all of them
    # for every --only/--from run made single-stage runs fail —
    # e.g. `--only parse` failed AFTER doing the parse, and
    # `--only verify` demanded parse/extract/infer intermediates
    # the verify stage never reads.
    needs_fat = "coverage" in stages or "generate" in stages
    needs_infer = "generate" in stages

    if "parse" in stages:
        manifest["stages"]["parse"] = stage_parse(image, work)
        print(f"parse: model={manifest['stages']['parse']['model']!r} "
              f"modules={manifest['stages']['parse']['rom_modules']} "
              f"rom_files={manifest['stages']['parse']['rom_files']}")
    # parse.json is audit output; no later stage reads it, so a
    # --only/--from run is not required to have it.

    if "extract" in stages:
        manifest["stages"]["extract"] = stage_extract(
            image, work, cross_check=cross_check)
        fat_inv = str(work / "fat-inventory.json")
        print(f"extract: {manifest['stages']['extract']['files']} "
              "FAT files inventoried")
    elif fat_inv is None and needs_fat:
        # The FAT inventory is only consumed by coverage/generate; a
        # run that selects neither (e.g. --only parse) must not fail
        # for want of it.
        fat_inv = str(_need(work, "fat-inventory.json", "extract"))

    if "infer" in stages:
        manifest["stages"]["infer"] = stage_infer(
            image, work, inference_file, no_infer,
            limit_modules=limit_modules, cache_dir=cache_dir)
        mode = manifest["stages"]["infer"]["mode"]
        if mode == "fresh":
            inference_file = manifest["stages"]["infer"]["inference"]
        elif mode == "precomputed":
            inference_file = manifest["stages"]["infer"]["inference"]
        else:
            inference_file = None
        print(f"infer: mode={mode}")
    elif inference_file is None and needs_infer:
        # infer.json is only consumed by generate; a run that does
        # not generate (e.g. --only parse) must not fail for want
        # of it.
        inf = _load_json(_need(work, "infer.json", "infer"))
        if inf.get("mode") == "fresh":
            inference_file = inf.get("inference")
        elif inf.get("mode") == "precomputed":
            inference_file = inf.get("inference")

    if "coverage" in stages:
        manifest["stages"]["coverage"] = stage_coverage(
            image, work, fat_inv)
        print(f"coverage: {manifest['stages']['coverage']['counts']}")

    if "generate" in stages:
        manifest["stages"]["generate"] = stage_generate(
            image, kit_dir, work, fat_inv, inference_file, convention,
            screen, nand_evidence, retired_conflicts)
        print(f"generate: kit in {kit_dir}")

    if "verify" in stages:
        manifest["stages"]["verify"] = stage_verify(
            kit_dir, work, clang=clang, old_kit=old_kit)
        print(f"verify: {manifest['stages']['verify']['status']}")

    manifest["finished"] = _utcnow()
    _write_json(out / "run-manifest.json", manifest)
    return manifest


# ---------------------------------------------------------------------------
# argparse
# ---------------------------------------------------------------------------

def _common_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("image", help="eMMC dump, flat ROM image, or "
                                  "B000FF .bin")
    ap.add_argument("--out", required=True,
                    help="output directory (kit goes to <out>/kit, "
                         "intermediates to <out>/intermediates)")
    ap.add_argument("--work-dir", default=None,
                    help="intermediates directory "
                         "(default: <out>/intermediates)")
    ap.add_argument("--inference", default=None,
                    help="pre-computed inference JSON for THIS image; "
                         "omit to run the infer stage fresh")
    ap.add_argument("--no-infer", action="store_true",
                    help="skip inference (stub mode: all exports unknown)")
    ap.add_argument("--convention", default=DEFAULT_CONVENTION,
                    choices=CONVENTIONS)
    ap.add_argument("--screen", default="unknown",
                    help="device screen WIDTHxHEIGHT for profile.txt")
    ap.add_argument("--nand-evidence", default=None)
    ap.add_argument("--retired-conflicts", default=None)
    ap.add_argument("--fat-inventory", default=None,
                    help="existing FAT inventory JSON (else built by "
                         "the extract stage)")
    ap.add_argument("--limit-modules", type=int, default=0,
                    help="infer only the first N ROM modules (testing)")
    ap.add_argument("--cache", default=None,
                    help="per-module inference cache directory")
    ap.add_argument("--cross-check", action="store_true",
                    help="cross-check FAT totals with mtools (optional)")
    ap.add_argument("--skip-verify", action="store_true")
    ap.add_argument("--clang", default="clang-18")
    ap.add_argument("--old-kit", default=None)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="wince-analyzer",
        description="Windows CE Firmware / ROM Analyzer: image -> "
                    "per-device SDK kit, in one command.")
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyze", help="run the whole pipeline")
    _common_args(p)
    p.add_argument("--only", default=None,
                   help="comma-separated stages to run, e.g. "
                        "parse,extract (default: all)")
    p.add_argument("--from", dest="from_stage", default=None,
                   help="resume from this stage using saved "
                        "intermediates, e.g. --from generate")

    p = sub.add_parser("extract", help="build the FAT inventory only")
    p.add_argument("image", help="eMMC dump (or flat ROM image)")
    p.add_argument("--out", required=True,
                   help="directory for fat-inventory.json")
    p.add_argument("--cross-check", action="store_true")

    p = sub.add_parser("infer", help="infer signatures only")
    p.add_argument("image", help="eMMC dump (or flat ROM image)")
    p.add_argument("--out", required=True,
                   help="directory for inference.json")
    p.add_argument("--cache", default=None)
    p.add_argument("--limit-modules", type=int, default=0)

    p = sub.add_parser("generate",
                       help="generate a kit (sdk.generate interface)")
    p.add_argument("image", help="eMMC dump (or flat ROM image)")
    p.add_argument("--out", required=True, help="kit output directory")
    p.add_argument("--fat-inventory", default=None)
    p.add_argument("--inference", default=None)
    p.add_argument("--convention", default=DEFAULT_CONVENTION,
                   choices=CONVENTIONS)
    p.add_argument("--screen", default="unknown")
    p.add_argument("--nand-evidence", default=None)
    p.add_argument("--retired-conflicts", default=None)

    p = sub.add_parser("verify", help="verify a generated kit")
    p.add_argument("kit", help="kit directory to verify")
    p.add_argument("--out", default=None,
                   help="directory for verify.json (default: kit dir)")
    p.add_argument("--old-kit", default=None)
    p.add_argument("--clang", default="clang-18")

    p = sub.add_parser("coverage",
                       help="exhaustive binary inventory only")
    p.add_argument("image", help="eMMC dump (or flat ROM image)")
    p.add_argument("--out", required=True,
                   help="directory for coverage.json")
    p.add_argument("--fat-inventory", default=None)

    p = sub.add_parser("info", help="parse the image and summarise it")
    p.add_argument("image", help="eMMC dump, flat ROM image, or "
                                "B000FF .bin")
    p.add_argument("--out", default=None,
                   help="directory for parse.json (default: print only)")

    p = sub.add_parser(
        "strip-nand",
        help="strip OOB/spare bytes from a raw NAND dump (opt-in, "
             "caller-supplied geometry)")
    p.add_argument("image", help="raw NAND dump")
    p.add_argument("--out", required=True,
                   help="clean data image to write")
    p.add_argument("--nand-geometry", required=True,
                   help="caller-supplied geometry, e.g. '2048+64' "
                        "(never probed or guessed)")
    p.add_argument("--pages-per-block", type=int, default=None,
                   help="erase-block size in pages (default: the "
                        "typical value for the geometry)")
    p.add_argument("--keep-bad-blocks", action="store_true",
                   help="do not skip bad blocks (default: skip them)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "analyze":
        image = Path(args.image)
        out = Path(args.out)
        try:
            # Fail fast, before any stage runs: a bad path, a
            # contradictory flag pair, or a malformed optional file
            # must not cost a parse+extract run to discover.
            _check_image(image, "analyze")
            _check_out_dir(out, "analyze")
            if args.work_dir:
                _check_out_dir(Path(args.work_dir), "analyze")
            if args.only and args.from_stage:
                raise ValueError(
                    "analyze: --only and --from conflict — use one: "
                    "--only runs selected stages, --from resumes "
                    "from a stage")
            if args.no_infer and args.inference:
                raise ValueError(
                    "analyze: --no-infer and --inference conflict — "
                    "stub mode uses no inference file; drop one of them")
            _check_limit(args.limit_modules, "analyze")
            _validate_common_inputs(
                "analyze", inference=args.inference,
                fat_inventory=args.fat_inventory,
                retired_conflicts=args.retired_conflicts,
                screen=args.screen)
            stages = _resolve_stages(args.only, args.from_stage)
            if args.skip_verify and stages == ["verify"]:
                raise ValueError(
                    "analyze: --only verify with --skip-verify runs "
                    "no stages — drop --skip-verify or pick another "
                    "stage")
            if "infer" in stages and not args.inference \
                    and not args.no_infer \
                    and importlib.util.find_spec("capstone") is None:
                raise ValueError(
                    "analyze: the infer stage needs capstone "
                    "(pip install -r requirements.txt) — or pass "
                    "--inference <file> for this image, or --no-infer "
                    "for stub mode")
            manifest = run_pipeline(
                image, out, only=args.only,
                from_stage=args.from_stage,
                inference=args.inference, no_infer=args.no_infer,
                convention=args.convention, screen=args.screen,
                nand_evidence=args.nand_evidence,
                retired_conflicts=args.retired_conflicts,
                fat_inventory=args.fat_inventory,
                limit_modules=args.limit_modules,
                cache_dir=args.cache, cross_check=args.cross_check,
                skip_verify=args.skip_verify, clang=args.clang,
                old_kit=args.old_kit,
                workdir=Path(args.work_dir) if args.work_dir else None)
        except Exception as exc:  # noqa: BLE001 - bad image/stage input
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(manifest["stages"], indent=1, sort_keys=True))
        verify = manifest["stages"].get("verify", {})
        if verify.get("status") == "fail":
            return 1
        return 0

    if args.command == "extract":
        image = Path(args.image)
        out = Path(args.out)
        try:
            _check_image(image, "extract")
            _check_out_dir(out, "extract")
            result = build_fat_inventory(
                image, out / "fat-inventory.json",
                cross_check=args.cross_check)
        except Exception as exc:  # noqa: BLE001 - bad image/volume
            print(f"error: extract: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result["summary"], indent=1, sort_keys=True))
        return 0

    if args.command == "infer":
        from wince_analyzer.extract.infer import run_inference
        try:
            _check_image(Path(args.image), "infer")
            _check_limit(args.limit_modules, "infer")
            out = Path(args.out)
            _check_out_dir(out, "infer")
            _results, summary = run_inference(
                args.image, str(out), args.cache or str(out / "cache"),
                args.limit_modules,
                progress=lambda s: print(s, flush=True))
        except Exception as exc:  # noqa: BLE001 - bad image / no capstone
            print(f"error: infer: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(summary, indent=1, sort_keys=True))
        return 0

    if args.command == "generate":
        from wince_analyzer.sdk.generate import generate_kit
        try:
            _check_image(Path(args.image), "generate")
            _check_out_dir(Path(args.out), "generate")
            _validate_common_inputs(
                "generate", inference=args.inference,
                fat_inventory=args.fat_inventory,
                retired_conflicts=args.retired_conflicts,
                screen=args.screen)
            stats = generate_kit(args.image, args.out, args.fat_inventory,
                                 args.inference, args.convention,
                                 screen=args.screen,
                                 nand_evidence_path=args.nand_evidence,
                                 retired_conflicts_path=args.retired_conflicts)
        except Exception as exc:  # noqa: BLE001 - bad image/inputs
            print(f"error: generate: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(stats, indent=1))
        return 0

    if args.command == "verify":
        try:
            workdir = Path(args.out) if args.out else Path(args.kit)
            summary = stage_verify(Path(args.kit), workdir,
                                   clang=args.clang, old_kit=args.old_kit)
        except Exception as exc:  # noqa: BLE001 - tool error, not a fail
            print(f"error: verify: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(summary, indent=1))
        return 0 if summary["status"] in ("pass", "skipped") else 1

    if args.command == "coverage":
        from wince_analyzer.extract.coverage import (
            build_exhaustive_inventory)
        try:
            _check_image(Path(args.image), "coverage")
            if args.fat_inventory:
                _check_file_arg(
                    args.fat_inventory, "--fat-inventory", "coverage",
                    "pass the FAT inventory JSON from a previous "
                    "extract stage, or omit it")
            out = Path(args.out)
            _check_out_dir(out, "coverage")
            inv = build_exhaustive_inventory(
                args.image, args.fat_inventory,
                progress=lambda s: print(f"  {s}", flush=True))
        except Exception as exc:  # noqa: BLE001 - bad image/inputs
            print(f"error: coverage: {exc}", file=sys.stderr)
            return 2
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        _write_json(out / "coverage.json", inv)
        _write_json(out / "boot-blob.json", inv.get("boot_blob"))
        _write_json(out / "rom-files.json", inv.get("rom_files"))
        _write_json(out / "exe-modules.json", inv.get("exe_modules"))
        _write_json(out / "nand-pe.json",
                    inv.get("fat_scan", {}).get("pe_files"))
        _write_json(out / "diag-nk-search.json",
                    inv.get("diag_nk_search"))
        print(json.dumps(inv["counts"], indent=1, sort_keys=True))
        return 0

    if args.command == "info":
        image = Path(args.image)
        workdir = Path(args.out) if args.out else Path(".wince-info")
        try:
            _check_image(image, "info")
            summary = stage_parse(image, workdir)
        except Exception as exc:  # noqa: BLE001 - not a CE image
            print(f"error: info: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(summary, indent=1, sort_keys=True))
        return 0

    if args.command == "strip-nand":
        from wince_analyzer.formats.nand import (
            parse_nand_geometry, strip_nand)
        try:
            _check_image(Path(args.image), "strip-nand")
            page, spare = parse_nand_geometry(args.nand_geometry)
            report = strip_nand(
                args.image, args.out, page, spare,
                pages_per_block=args.pages_per_block,
                skip_bad_blocks=not args.keep_bad_blocks)
        except Exception as exc:  # noqa: BLE001 - bad geometry/dump
            print(f"error: strip-nand: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=1, sort_keys=True))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
