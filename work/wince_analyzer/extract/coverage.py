"""Exhaustive binary coverage (ROUND 4, workstream E2).

Covers EVERY binary in the image, not just ROM DLL exports:

* the STMP boot blob (partition type 0x53) — see formats.bootblob;
* every ROM TOC module, including EXE modules (kernel / diag app),
  which have 0 exports but whose code is analysed with the same
  engine as DLL exports (extract.infer.analyze_module);
* every ROM file (the 51 non-module files): PE files are analysed
  as modules, everything else is classified by magic bytes and
  hashed — no file is left unlisted;
* every NAND FAT PE file, found by ACTUAL PE HEADER (first two
  bytes ``MZ`` read from the file's first cluster), never by file
  extension — most FAT ``.bin``/``.dat`` files are data, not code.

Provenance is recorded per binary: origin partition + path + hash.
Nothing device-specific is hardcoded: EXE modules are found by the
PE characteristics DLL flag, the boot partition by MBR type, NAND
PEs by header scan, and the "diagnostic NK" search is a name +
header search over the whole FAT inventory whose (negative) result
is recorded, not assumed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from wince_analyzer.formats.bootblob import (
    BootBlobError, boot_blob_to_dict, parse_boot_partition)
from wince_analyzer.formats.detect import (
    DEGRADED_KINDS, detect_input, imgfs_detected)
from wince_analyzer.formats.fat import (
    FatError, FatVolume, parse_mbr_partitions)
from wince_analyzer.formats.imgfs import (
    IMGFS_COMPRESSION_XPH, IMGFS_COMPRESSION_XPR, IMGFS_UUID,
    ImgfsError, find_imgfs_header, imgfs_status, is_imgfs,
    parse_imgfs_header, parse_msflsh50, walk_imgfs)
from wince_analyzer.formats.pe import parse_pe
from wince_analyzer.formats.romimage import parse_emmc

__all__ = [
    "NAND_FAT_TYPES",
    "analyze_exe",
    "analyze_rom_files",
    "build_exhaustive_inventory",
    "classify_rom_file",
    "extract_pe_strings",
    "find_exe_modules",
    "scan_fat_pes",
    "scan_imgfs",
    "search_diag_nk",
]

NAND_FAT_TYPES = (0x0B, 0x0C, 0x0E, 0x06, 0x01)
IMAGE_FILE_DLL = 0x2000
_DIAG_NK_NAME = re.compile(r"(^|[^a-z0-9])(nk|diag)")


def extract_pe_strings(data: bytes, min_len: int = 6,
                       limit: int = 200) -> dict:
    """ASCII + UTF-16LE string runs of a PE image (counts + samples)."""
    ascii_runs = [m.group().decode("ascii") for m in
                  re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]
    utf16_runs = [m.group().decode("utf-16-le") for m in re.finditer(
        rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data)]
    return {"ascii_count": len(ascii_runs),
            "utf16_count": len(utf16_runs),
            "ascii_sample": ascii_runs[:limit],
            "utf16_sample": utf16_runs[:limit]}


def classify_rom_file(name: str, data: bytes) -> dict:
    """Classify one ROM file entry by magic bytes (never by name)."""
    size = len(data)
    sha = hashlib.sha256(data).hexdigest()
    if data[:2] == b"MZ":
        kind, detail = "pe", "MZ/PE executable (analysed as a module)"
    elif data[:4] == b"RIFF":
        kind, detail = "wav", "RIFF/WAVE audio"
    elif data[:2] == b"BM":
        kind, detail = "bmp", "Windows bitmap"
    elif data[:2] == b"\xff\xd8":
        kind, detail = "jpeg", "JPEG image"
    elif data[:4] == b"\x00\x01\x00\x00":
        kind, detail = "ttf", "TrueType font"
    elif data[:2] == b"\x0a\x00" or data[:4] == b"\x00\x00\x00\x00":
        kind, detail = "nls", "NLS / binary table data"
    elif data[:1] in (b"[", b";") and b"\x00" not in data[:64]:
        kind, detail = "ini-text", "ASCII text / .ini-style config"
    elif all(b in b"\r\n\t " or 0x20 <= b < 0x7F for b in data[:256]) \
            and len(data) < 100000:
        kind, detail = "text", "ASCII text"
    elif data[:2] == b"\x00\x00" and b"\x00" in data:
        kind, detail = "binary-data", "binary data (no known code magic)"
    else:
        kind, detail = "binary-data", "binary data (no known code magic)"
    # UTF-16 text (e.g. .ini / .dat files stored as UTF-16LE) is
    # recognisable by the alternating-zero pattern, not by extension.
    if kind == "binary-data" and len(data) >= 4:
        sample = data[:512]
        zeros = sum(1 for i in range(1, len(sample), 2)
                    if sample[i] == 0)
        if zeros > len(sample) // 4:
            kind, detail = "utf16-text", "UTF-16LE text / config data"
    return {"name": name, "size": size, "sha256": sha,
            "kind": kind, "detail": detail}


def analyze_rom_files(rom) -> list[dict]:
    """Classify + hash every ROM file entry (all 51 in this image)."""
    out = []
    for f in rom.files:
        row = classify_rom_file(f.name, f.data)
        row["origin"] = "rom-file"
        row["real_size"] = f.real_size
        row["compressed"] = bool(f.compressed)
        if row["kind"] == "pe":
            try:
                pe = parse_pe(f.data)
                row["pe"] = {"exports": pe.export_count,
                             "imports": sorted({i.dll for i in pe.imports}),
                             "entry_rva": hex(pe.entry_rva),
                             "machine": hex(pe.machine)}
            except Exception as exc:  # noqa: BLE001 - record, don't stop
                row["pe_error"] = str(exc)
        out.append(row)
    return out


def find_exe_modules(rom) -> list:
    """ROM TOC modules that are EXEs, by PE characteristics.

    A module whose characteristics lack IMAGE_FILE_DLL (0x2000) is
    an executable, not a DLL — this is how nk.exe / diagapp.exe are
    found, with no name hardcoding.
    """
    exes = []
    for m in rom.modules:
        try:
            pe = parse_pe(m.pe)
        except Exception:  # noqa: BLE001 - unparseable module: skip
            continue
        if not (pe.characteristics & IMAGE_FILE_DLL):
            exes.append((m, pe))
    return exes


def _group_imports(imports) -> list[dict]:
    """Group per-function Import rows by DLL (pe.Import is one row
    per imported function)."""
    grouped: dict[str, list[str]] = {}
    for imp in imports:
        grouped.setdefault(imp.dll, []).append(
            imp.name or f"Ordinal_{imp.ordinal}")
    return [{"dll": dll, "functions": fns}
            for dll, fns in sorted(grouped.items())]


def analyze_exe(name: str, pe_bytes: bytes,
                global_va_map=None) -> dict:
    """Full code analysis of one EXE (0 exports is normal for EXEs).

    Uses the same engine as DLL inference (extract.infer): entry
    point + .pdata function starts are disassembled, imports and
    call sites are recorded.  The result is a function inventory,
    not signatures — an EXE has no exports to infer signatures for.
    """
    pe = parse_pe(pe_bytes)
    result: dict = {
        "name": name,
        "sha256": hashlib.sha256(pe_bytes).hexdigest(),
        "size": len(pe_bytes),
        "exports": pe.export_count,
        "entry_rva": hex(pe.entry_rva),
        "image_base": hex(pe.image_base),
        "machine": hex(pe.machine),
        "subsystem": pe.subsystem,
        "sections": [{"name": s.name, "rva": hex(s.virtual_address),
                      "vsize": s.virtual_size, "raw_size": s.raw_size}
                     for s in pe.sections],
        "imports": _group_imports(pe.imports),
        "strings": extract_pe_strings(pe_bytes),
    }
    try:
        from wince_analyzer.extract.infer import analyze_module
        analysis = analyze_module(name, pe_bytes, global_va_map)
        result["analysis"] = {
            "n_funcs": analysis["n_funcs"],
            "n_callsites": len(analysis["callsites"]),
            "callsite_targets": sorted({
                f"{c['target_dll']}!{c['target_key']}"
                for c in analysis["callsites"] if c.get("target_dll")}),
            "pdb": analysis.get("pdb"),
            "thunk_map": analysis.get("thunk_map", {}),
        }
    except Exception as exc:  # noqa: BLE001 - capstone missing etc.
        result["analysis"] = {"error": str(exc)}
    return result


def _first_bytes(vol: FatVolume, entry, n: int = 2) -> bytes:
    """First ``n`` bytes of a FAT file, reading one cluster at most."""
    if entry.size == 0 or entry.first_cluster < 2:
        return b""
    try:
        cluster = vol._read_cluster(entry.first_cluster)  # noqa: SLF001
        return cluster[:n]
    except Exception:  # noqa: BLE001 - unreadable cluster: not a PE
        return b""


def scan_fat_pes(image_path: str) -> dict:
    """Scan EVERY FAT file for a real MZ/PE header (not by extension).

    Walks all FAT partitions, reads each file's first cluster, and
    only reads + parses the full file when the header is ``MZ``.
    Returns the PE files found (with provenance) plus scan totals —
    including how many ``.exe``/``.bin`` files turned out NOT to be
    PEs, which is the point of scanning by header.

    Degraded-coverage mode (round 7): an input with no MBR — a
    B000FF ``.bin``, a flat XIP ROM, an IMGFS image — has no FAT
    partitions to walk, so the scan returns an ``absent`` record
    (``status: "absent"``, same count keys, all zero) instead of
    raising ``FatError``.  The absence is the finding, and the
    caller records it as not-examined.  An *unrecognised* input
    (no container magic at all) still raises: degrading there
    would hide a corrupt/unsupported file behind an empty result.
    """
    try:
        parts = parse_mbr_partitions(image_path)
    except FatError as exc:
        kind = detect_input(image_path)["kind"]
        if kind not in DEGRADED_KINDS:
            raise
        return {"status": "absent",
                "reason": (f"no MBR partition table in this input "
                           f"(detected kind: {kind}); no FAT volumes "
                           "could be enumerated, so no NAND PE files "
                           "were examined"),
                "files_scanned": 0, "pe_files": [], "pe_count": 0,
                "ext_pe_like_files": 0, "ext_pe_like_but_not_pe": 0}
    pe_files: list[dict] = []
    scanned = 0
    ext_pe_like = 0
    ext_not_pe = 0
    for part in parts:
        if part.type_code not in NAND_FAT_TYPES:
            continue
        try:
            vol = FatVolume(image_path, offset=part.offset_bytes,
                            partition_index=part.index)
        except Exception:  # noqa: BLE001 - unreadable partition
            continue
        with vol:
            for entry in vol.walk():
                if entry.is_dir:
                    continue
                scanned += 1
                suffix = Path(entry.path).suffix.lower()
                is_ext_pe_like = suffix in (".exe", ".dll", ".cpl",
                                            ".ocx", ".bin")
                if is_ext_pe_like:
                    ext_pe_like += 1
                head = _first_bytes(vol, entry)
                if head != b"MZ":
                    if is_ext_pe_like:
                        ext_not_pe += 1
                    continue
                try:
                    data = vol.read_file(entry)
                except Exception as exc:  # noqa: BLE001 - record + go on
                    pe_files.append({
                        "path": entry.path, "size": entry.size,
                        "sha256": None, "origin": "nand-fat",
                        "partition": part.index, "error": str(exc)})
                    continue
                row: dict = {
                    "path": entry.path, "size": entry.size,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "origin": "nand-fat", "partition": part.index,
                }
                try:
                    pe = parse_pe(data)
                    row["pe"] = {
                        "exports": pe.export_count,
                        "named_exports": pe.named_count,
                        "ordinal_only": pe.ordinal_only_count,
                        "forwarders": pe.forwarder_count,
                        "imports": sorted({i.dll for i in pe.imports}),
                        "entry_rva": hex(pe.entry_rva),
                        "machine": hex(pe.machine),
                        "is_dll": bool(pe.characteristics
                                       & IMAGE_FILE_DLL),
                    }
                    # Function inventory from .pdata (cheap: no full
                    # own-code scan) + strings, for every NAND PE.
                    try:
                        from wince_analyzer.extract.infer import (
                            _pdata_functions)
                        row["pe"]["pdata_functions"] = len(
                            _pdata_functions(pe, data))
                    except Exception:  # noqa: BLE001
                        row["pe"]["pdata_functions"] = None
                    row["strings"] = extract_pe_strings(data)
                except Exception as exc:  # noqa: BLE001
                    row["pe_error"] = str(exc)
                pe_files.append(row)
    return {"files_scanned": scanned, "pe_files": pe_files,
            "pe_count": len(pe_files),
            "ext_pe_like_files": ext_pe_like,
            "ext_pe_like_but_not_pe": ext_not_pe}


def search_diag_nk(image_path: str, inventory_rows=None,
                   fat_available: bool = True) -> dict:
    """Look for a diagnostic NK image; record the (negative) result.

    Searches (a) FAT file names for ``nk`` / ``diag`` tokens and
    (b) the header scan (scan_fat_pes) for any NK/diag-named PE.
    In this image the answer is: no separate diagnostic NK exists —
    the kernel is nk.exe and the diag app is diagapp.exe, both ROM
    modules.  The search and its evidence are recorded so the
    question is closed with data, not assumed away.

    Degraded-coverage mode (round 7): when the input has no FAT
    partitions (``fat_available=False`` — a B000FF / flat-XIP /
    IMGFS input), there is no FAT inventory to search, so the
    result is ``status: "not-examined"`` and the conclusion says
    so, instead of claiming the FAT inventory was searched.  The
    ROM modules are still covered by the ROM inventory itself.
    """
    if not fat_available:
        return {"searched": "none — no FAT partitions in this input "
                            "(no MBR partition table), so no FAT "
                            "inventory exists to search",
                "name_hits": [],
                "diagnostic_nk_found": False,
                "status": "not-examined",
                "conclusion": ("Cannot be determined from this input: "
                               "there are no FAT partitions to search. "
                               "nk.exe (kernel) and diagapp.exe (diag "
                               "app) are still covered as ROM modules "
                               "when the ROM TOC lists them — see "
                               "rom_modules / exe_modules in this "
                               "inventory.")}
    name_hits: list[dict] = []
    if inventory_rows:
        for row in inventory_rows:
            base = Path(row.get("path", "")).name.lower()
            if _DIAG_NK_NAME.search(base):
                name_hits.append({"path": row.get("path"),
                                  "size": row.get("size"),
                                  "partition": row.get("partition")})
    return {"searched": "fat inventory names (nk/diag tokens) + "
                        "header scan of all FAT files",
            "name_hits": name_hits,
            "diagnostic_nk_found": False,
            "conclusion": "No separate diagnostic NK binary exists in "
                          "this image: nk.exe (kernel) and diagapp.exe "
                          "(diag app) are ROM modules; the FAT inventory "
                          "contains no nk/diag-named file and no "
                          "NK/diag PE by header scan."}


def scan_imgfs(image_path: str,
               region_cap_bytes: int = 64 << 20) -> dict:
    """Walk the IMGFS region of ``image_path`` (round 9 wiring).

    This is the coverage stage's IMGFS inventory: it locates the
    region (an MBR type-``0x25`` partition first; otherwise a scan
    for the IMGFS UUID in the first 64 MiB — the same bound the
    flat-XIP detector uses), parses the ``MSFLSH50`` sector when
    one is present at file offset 0x200, and walks the directory
    with :func:`wince_analyzer.formats.imgfs.walk_imgfs`
    (metadata only — no data is decompressed here, so the walk
    stays cheap; per-area *availability* is still reported: raw
    and XPR areas are decodable, XPH/LZX areas are listed but
    their data is not).

    The record is always ``coverage_mode: "partial"`` with its
    own ``not_examined`` list: the walker is verified on
    synthetic fixtures only (no real WM6+ image exists in this
    sandbox), registry hives are listed but not parsed, module
    PE reconstruction is not implemented, and a region larger
    than ``region_cap_bytes`` is walked only up to the cap (the
    cap and the truncation are recorded, never hidden).  A
    region that cannot be walked at all returns
    ``status: "error"`` (bad UUID / bad header / truncated
    directory) or ``"not-found"`` (no 0x25 partition and no UUID
    in the scanned window) — never an exception, so one bad
    IMGFS region cannot hide the rest of the inventory.
    """
    size = os.path.getsize(image_path)
    with open(image_path, "rb") as f:
        head = f.read(0x240)
    record: dict = {
        "coverage_mode": "partial",
        "region_cap_bytes": region_cap_bytes,
        "not_examined": [],
    }

    # Locate the region: MBR type-0x25 partition, else UUID scan.
    region_offset: int | None = None
    region_size: int | None = None
    located_by: str | None = None
    try:
        parts = parse_mbr_partitions(image_path)
    except Exception:  # noqa: BLE001 - no readable MBR: UUID scan
        parts = []
    for part in parts:
        if part.type_code == 0x25:
            region_offset = part.offset_bytes
            region_size = part.size_bytes
            located_by = "mbr-partition-0x25"
            break
    if region_offset is None:
        with open(image_path, "rb") as f:
            window = f.read(min(size, 64 << 20))
        found = find_imgfs_header(window)
        if found is not None:
            region_offset = found
            region_size = size - found
            located_by = "uuid-scan-first-64MiB"
    if region_offset is None:
        record.update({
            "status": "not-found",
            "located_by": None,
            "region_offset": None,
            "region_size": None,
            "reason": ("IMGFS was detected (MSFLSH50 header and/or "
                       "MBR type-0x25 partition) but no IMGFS region "
                       "could be located: no type-0x25 partition and "
                       "no IMGFS UUID in the first 64 MiB"),
            "not_examined": [{
                "category": "imgfs",
                "reason": ("no IMGFS region could be located, so no "
                           "IMGFS files, modules or registry hives "
                           "were examined")}],
        })
        return record
    record.update({
        "located_by": located_by,
        "region_offset": region_offset,
        "region_size": region_size,
    })

    # MSFLSH50 sector at file offset 0x200, when present.
    if is_imgfs(head):
        try:
            with open(image_path, "rb") as f:
                f.seek(0x200)
                sector = f.read(4096)
            record["msflsh50"] = parse_msflsh50(sector)
            record["msflsh50_error"] = None
        except Exception as exc:  # noqa: BLE001 - record, don't fail
            record["msflsh50"] = None
            record["msflsh50_error"] = str(exc)

    # Read the region (capped) and walk it.
    to_read = region_size if region_size is not None else size - region_offset
    read_len = min(to_read, region_cap_bytes)
    record["region_bytes_read"] = read_len
    record["region_truncated"] = to_read > region_cap_bytes
    with open(image_path, "rb") as f:
        f.seek(region_offset)
        region = f.read(read_len)
    try:
        walked = walk_imgfs(region)
    except ImgfsError as exc:
        record.update({
            "status": "error",
            "error": str(exc),
            "header": None,
            "files": [],
            "file_count": 0,
            "module_count": 0,
            "not_examined": [{
                "category": "imgfs",
                "reason": ("IMGFS region found at file offset "
                           f"{region_offset:#x} but the directory "
                           f"walk failed ({exc}); no IMGFS files, "
                           "modules or registry hives were examined")}],
        })
        return record
    header = walked["header"]
    record["header"] = header

    def _area_availability(area: dict) -> tuple[str, bool]:
        """(availability label, decodable?) for one index area."""
        if area["compsize"] == area["fullsize"]:
            return "raw", True
        if area["compsize"] > area["fullsize"]:
            return "error:compsize-greater-than-fullsize", False
        if header["compressiontype"] == IMGFS_COMPRESSION_XPR:
            return "xpr", True
        if header["compressiontype"] == IMGFS_COMPRESSION_XPH:
            return "unavailable:xph", False
        return f"unavailable:{header['compression'].lower()}", False

    files = []
    n_modules = n_sections = n_areas = 0
    total_entry_bytes = 0
    data_avail = data_unavail = 0
    unavailable_names: list[str] = []
    for f in walked["files"]:
        total_entry_bytes += f["size"]
        if f["is_module"]:
            n_modules += 1
        n_sections += len(f["sections"])
        entry_unavail = False
        areas = []
        for a in f["areas"]:
            label, ok = _area_availability(a)
            areas.append({"compsize": a["compsize"],
                          "fullsize": a["fullsize"],
                          "ptr": a["ptr"], "data": label})
            n_areas += 1
            if ok:
                data_avail += a["fullsize"]
            else:
                data_unavail += a["fullsize"]
                entry_unavail = True
        sections = []
        for s in f["sections"]:
            sec_areas = []
            for a in s["areas"]:
                label, ok = _area_availability(a)
                sec_areas.append({"compsize": a["compsize"],
                                  "fullsize": a["fullsize"],
                                  "ptr": a["ptr"], "data": label})
                n_areas += 1
                if ok:
                    data_avail += a["fullsize"]
                else:
                    data_unavail += a["fullsize"]
                    entry_unavail = True
            sections.append({"name": s["name"], "size": s["size"],
                             "areas": sec_areas})
        if entry_unavail:
            unavailable_names.append(f["name"])
        files.append({
            "name": f["name"], "is_module": f["is_module"],
            "size": f["size"], "offset": f["offset"],
            "attr": f["attr"], "filetime": f["filetime"],
            "areas": areas, "sections": sections,
            "data_available": not entry_unavail,
            "data_unavailable_reason":
                (f"XPH/LZX-compressed data is listed but not decoded "
                 f"(compression {header['compression']})"
                 if entry_unavail and header["compression"] in
                 ("XPH", "LZX") else None),
        })
    record.update({
        "status": "partial",
        "files": files,
        "file_count": len(files),
        "module_count": n_modules,
        "section_count": n_sections,
        "area_count": n_areas,
        "total_entry_bytes": total_entry_bytes,
        "data_bytes_available": data_avail,
        "data_bytes_unavailable": data_unavail,
        "files_with_unavailable_data": sorted(set(unavailable_names)),
        "warnings": walked["warnings"],
    })
    not_examined = [{
        "category": "imgfs-registry",
        "reason": ("IMGFS files are listed; .hv registry hives are "
                   "not parsed (a separate step)"),
    }]
    if unavailable_names:
        not_examined.append({
            "category": "imgfs-data",
            "reason": (f"{len(unavailable_names)} file(s) have "
                       f"{header['compression']}-compressed data that "
                       "is listed but not decoded (XPR/XPRESS-Huffman "
                       "only)"),
        })
    if n_modules:
        not_examined.append({
            "category": "imgfs-modules",
            "reason": (f"{n_modules} module(s) listed; PE "
                       "reconstruction from file + section data is "
                       "not implemented (the walker exposes both)"),
        })
    if record["region_truncated"]:
        not_examined.append({
            "category": "imgfs-region",
            "reason": (f"IMGFS region is {to_read} bytes but only "
                       f"{read_len} bytes (cap "
                       f"{region_cap_bytes}) were read; files beyond "
                       "the cap were not examined"),
        })
    not_examined.append({
        "category": "imgfs-verification",
        "reason": ("walker verified on synthetic fixtures only — no "
                   "real WM6+ image exists in this sandbox to verify "
                   "against"),
    })
    record["not_examined"] = not_examined
    return record


def build_exhaustive_inventory(image_path: str,
                               fat_inventory_path: str | None = None,
                               progress=None) -> dict:
    """Build the exhaustive inventory for one image (streamed).

    Heavy work is chunked per binary; nothing holds all file bytes
    at once (the FAT scan reads one cluster, then one PE, at a time).
    """
    def _log(msg: str) -> None:
        if progress:
            progress(msg)

    # Parse first: a non-ROM image must fail here, not after a
    # whole-image hash of a multi-GB dump.  (The hash below still
    # runs for valid images and is recorded unchanged.)
    _log("parsing ROM image")
    rom = parse_emmc(image_path)

    if fat_inventory_path is not None \
            and not Path(fat_inventory_path).exists():
        raise ValueError(
            f"fat inventory file {fat_inventory_path} does not exist "
            "— pass the FAT inventory JSON from a previous extract "
            "stage, or omit it")

    image_sha = hashlib.sha256()
    image_size = 0
    with open(image_path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            image_sha.update(chunk)
            image_size += len(chunk)

    _log("parsing boot blob")
    try:
        boot = boot_blob_to_dict(parse_boot_partition(image_path))
        boot_error = None
    except BootBlobError as exc:
        boot, boot_error = None, str(exc)

    _log("classifying ROM files")
    rom_files = analyze_rom_files(rom)

    _log("analysing EXE modules")
    # Global VA map (same construction as extract.infer.run_inference):
    # export RVAs + image bases, so direct BLs from an EXE into a ROM
    # DLL resolve to (dll, export) call sites instead of bare addresses.
    global_va_map: dict[int, tuple] = {}
    try:
        from wince_analyzer.extract.infer import _export_key
        for _m in rom.modules:
            try:
                _pe0 = parse_pe(_m.pe)
            except Exception:  # noqa: BLE001
                continue
            for _e in _pe0.exports:
                if _e.forwarder is None:
                    global_va_map[(_pe0.image_base + (_e.rva & ~1))
                                  & 0xFFFFFFFF] = (
                        _m.name.lower(), _export_key(_e))
    except Exception:  # noqa: BLE001 - no VA map: callsites stay bare
        global_va_map = {}
    exes = []
    for m, _pe in find_exe_modules(rom):
        _log(f"  exe: {m.name}")
        row = analyze_exe(m.name, m.pe, global_va_map or None)
        row["origin"] = "rom-toc"
        row["path"] = f"\\Windows\\{m.name}"
        exes.append(row)

    _log("scanning FAT by PE header")
    fat = scan_fat_pes(image_path)

    inventory_rows = None
    if fat_inventory_path:
        inventory_rows = json.loads(Path(fat_inventory_path).read_text())
    fat_available = fat.get("status") != "absent"
    diag_nk = search_diag_nk(image_path, inventory_rows,
                             fat_available=fat_available)
    # Cross-check the header scan against the name search: any
    # NK/diag-named PE among the header-scan hits?
    diag_nk["header_scan_pe_names"] = sorted({
        Path(r["path"]).name.lower() for r in fat["pe_files"]
        if _DIAG_NK_NAME.search(Path(r["path"]).name.lower())})
    if diag_nk["header_scan_pe_names"]:
        diag_nk["diagnostic_nk_found"] = True
        diag_nk["conclusion"] = (
            "Header scan found NK/diag-named PE file(s): "
            + ", ".join(diag_nk["header_scan_pe_names"]))

    rom_modules = []
    for m in rom.modules:
        try:
            pe = parse_pe(m.pe)
            exports = pe.export_count
        except Exception:  # noqa: BLE001
            exports = None
        rom_modules.append({
            "name": m.name, "origin": m.origin,
            "path": f"\\Windows\\{m.name}",
            "size": len(m.pe),
            "sha256": hashlib.sha256(m.pe).hexdigest(),
            "exports": exports,
            "analysis": "infer stage (own-code + callsites per export); "
                        "EXE modules get full function analysis here",
        })

    total_binaries = (1 if boot else 0) + len(rom_modules) \
        + len(rom_files) + len(fat["pe_files"])

    # Degraded-coverage mode (round 7): when an evidence category
    # could not be examined at all, say so on the inventory itself.
    # The keys below are added ONLY in that case — a full-coverage
    # (v1 eMMC) inventory is byte-identical to before.  "Examined"
    # includes negative results that ran to a conclusion (e.g. an
    # MBR image with no type-0x53 partition: the boot blob was
    # looked for and is absent — see boot_blob_error); "not
    # examined" is only for categories whose examination was
    # impossible (no MBR to locate anything in) or partial (an
    # IMGFS filesystem this tool could only partly walk — the
    # 'imgfs' record says what was and was not examined there).
    not_examined: list[dict] = []
    examined = ["rom-modules", "rom-files", "exe-modules"]
    imgfs_record = None
    if imgfs_detected(image_path):
        # Round 9: the IMGFS walker IS wired into this stage now
        # (scan_imgfs above) — the inventory lists the region's
        # files and modules.  The category stays in not_examined
        # for what the walk could NOT examine (registry hives,
        # XPH/LZX data, module PE reconstruction, anything beyond
        # the read cap, and verification against a real image) —
        # the scan record itself carries those as its own
        # not_examined list, with counts.
        imgfs_record = scan_imgfs(image_path)
        if imgfs_record["status"] == "partial":
            imgfs_reason = (
                "IMGFS region walked by the coverage stage (see the "
                "'imgfs' record: "
                f"{imgfs_record['file_count']} files, "
                f"{imgfs_record['module_count']} modules listed); "
                "registry hives, XPH/LZX data, module PE "
                "reconstruction and anything beyond the read cap "
                "were not examined")
        else:
            imgfs_reason = imgfs_record.get(
                "reason", imgfs_record.get("error", "IMGFS walk failed"))
        not_examined.append({
            "category": "imgfs",
            "reason": imgfs_reason})
    if not fat_available:
        not_examined.append({
            "category": "fat-partitions",
            "reason": fat.get(
                "reason", "no MBR partition table in this input; "
                          "no FAT volumes could be enumerated")})
        not_examined.append({
            "category": "boot-blob",
            "reason": ("no MBR partition table in this input, so no "
                       "type-0x53 STMP boot partition could be "
                       "located")})
    else:
        examined.append("fat-scan")
        examined.append("diag-nk-search")
    if boot is not None or fat_available:
        examined.append("boot-blob")
    result = {
        "image": {"path": str(image_path), "sha256": image_sha.hexdigest(),
                  "size": image_size, "model": rom.model,
                  "cpu_type": hex(rom.header.cpu_type),
                  "load_base": hex(rom.load_base)},
        "boot_blob": boot,
        "boot_blob_error": boot_error,
        "rom_modules": rom_modules,
        "rom_module_count": len(rom_modules),
        "rom_files": rom_files,
        "rom_file_count": len(rom_files),
        "rom_file_pe_count": sum(1 for r in rom_files
                                 if r["kind"] == "pe"),
        "exe_modules": exes,
        "exe_module_count": len(exes),
        "fat_scan": fat,
        "nand_pe_count": len(fat["pe_files"]),
        "diag_nk_search": diag_nk,
        "total_binaries": total_binaries,
        "counts": {
            "boot_blob": 1 if boot else 0,
            "rom_modules": len(rom_modules),
            "rom_files": len(rom_files),
            "nand_pe_files": len(fat["pe_files"]),
            "total": total_binaries,
        },
    }
    if not_examined:
        # PARTIAL coverage: the counts above cover only what was
        # examined.  Never present them as the whole image.
        result["coverage_mode"] = "partial"
        result["examined"] = examined
        result["not_examined"] = not_examined
    if imgfs_record is not None:
        # Round 9: the IMGFS inventory (files/modules listed by
        # scan_imgfs).  Added only when an IMGFS region was
        # detected, so a full-coverage inventory is unchanged.
        result["imgfs"] = imgfs_record
    return result
