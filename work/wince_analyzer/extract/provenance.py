"""Provenance map engine (DESIGN.md §7).

For every file / module, decide its origin and record the evidence.
The SDK scope filter USES this map: only ``SHIPPED`` enters the kit;
``USER_ADDED`` / ``RUNTIME_GENERATED`` / ``UNKNOWN`` are excluded and
listed with reasons.

Decision order (DESIGN.md §7.2 — evidence sources in order)
------------------------------------------------------------
1. Firmware image file table (ground truth). A file whose name
   matches an image-table entry — hash match preferred, then
   name+size, then name only — is SHIPPED regardless of where it
   also appears on a filesystem. If the table carries a hash and the
   file's hash is known and differs, that entry is NOT a match.
2. Filesystem-vs-image comparison. Present on a filesystem but
   absent from the image table = not shipped; the remaining sources
   decide between USER_ADDED / RUNTIME_GENERATED / UNKNOWN.
3. Standard user paths (supporting signal, never the rule alone):
   the generic WinCE user areas below. Combined with (2) they are
   sufficient for USER_ADDED. A registry install record (4) also
   forces USER_ADDED even outside a user path.
4. Registry install records (``HKLM\\Software\\Apps\\...``,
   uninstall / CAB records): a module named by one is USER_ADDED.
5. Timestamps / hashes: supporting evidence only, never decisive.
   A timestamp later than the image build date is recorded as an
   evidence tag; it never changes the class on its own.

The \\NAND problem (DESIGN.md §7.3)
------------------------------------
``\\NAND`` is MIXED on the Brain: shipped content lives there next
to user-added files. Path alone MUST NOT decide ``\\NAND`` — only
the image-vs-filesystem comparison (sources 1+2) decides. A
``\\NAND`` file absent from the image table and with no other
evidence is therefore UNKNOWN, and every ``\\NAND`` decision is
documented with an explicit ``nand:mixed-path-not-decisive`` tag.

Flash folders (DESIGN.md §7.8)
-------------------------------
The CE flash-folder convention (Symbol white paper): a top-level
``\\Platform`` folder is system content, a top-level
``\\Application`` folder is customer-installed content. Both are
supporting signals, never the rule alone: ``\\Application`` + absent
from the image table classifies USER_ADDED (like the other user
areas), while ``\\Platform`` + absent from the image table stays
UNKNOWN — path alone never proves SHIPPED. The check runs on every
file; the map's ``checks`` section records how many files fell
under each folder (0 on this image — neither folder exists here).

Registry install records (DESIGN.md §7.8)
------------------------------------------
``records_from_registry`` turns parsed hive keys (``RegistryKey``
trees, supplied by a hive parser when one exists) into
``RegistryInstallRecord``\\ s: every subkey of
``HKLM\\Software\\Apps\\<name>`` (the CE install record; wceload /
CAB installs land here too — an Apps subkey carrying a CAB source
value is kind ``"cab"``) and every uninstall / remove-programs
entry under ``HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\
Uninstall\\<name>`` (kind ``"uninstall"``). A record forces
USER_ADDED for the file it names (see ``classify_file`` source 4).
No hives exist in this image, so the check is DORMANT here: the
map records ``checks.registry.status == "dormant"`` with 0 records
and the code activates as soon as a hive parser supplies keys.

Content data (DESIGN.md §7.9)
------------------------------
Files with a known content-data extension (``.zbf`` — the Brain
dictionary / book format, model-level knowledge) that were
VERIFIED at runtime to carry no MZ/PE header (the caller supplies
``verified_no_pe_header`` — the set of normalised paths actually
checked and found header-free) are SHIPPED_CONTENT: shipped
factory content, data not code, out of scope for SDK generation
(no APIs) but in scope for inventory. Without the header
verification the rule does not fire — the file stays UNKNOWN with
a ``content:ext-zbf-header-not-verified`` tag. The rule never
overrides a registry record or a user/runtime-area verdict: those
are checked first. SHIPPED_CONTENT is never in the kit
(``in_kit`` False) but is listed in ``excluded`` with its class and
reason, so it is auditable instead of silently UNKNOWN.

Manufacturer add-ons (DESIGN.md §7.7)
--------------------------------------
``add_on`` is an ATTRIBUTE of a shipped module row, not a class:
``"base-os"`` (in the OS image / the system launcher) vs
``"manufacturer"`` (factory-bundled OEM content app). The shipped /
user-added line is factory-image vs added-after-purchase either
way. The engine sets ``"base-os"`` for ROM-image modules
(``rom-toc`` / ``rom-file`` sources); the NAND-PE rule in
``sdk/generate.py`` sets it for NAND modules (root-level PE =
system launcher, subfolder PE = manufacturer add-on).

Generic across Brain users (DESIGN.md §7.4)
-------------------------------------------
The map is derived PER INPUT IMAGE at runtime from that image's own
data only. Nothing specific to any one eMMC is hardcoded here: no
file names, app names, hashes or user data. The only baked-in
knowledge is generic WinCE path conventions (the user-area /
runtime-area lists below, taken from DESIGN.md §7.2(3)), the CE
flash-folder convention, the registry key paths above (documented
CE locations, not device data), the ``.zbf`` content-data
extension (Brain model-level fact) and Brain MODEL-level facts
(the ``\\NAND`` mixed-area rule). A file under ``\\Windows`` that
is absent from the image table is likewise UNKNOWN — path alone
never proves SHIPPED.

Runtime vs user areas
---------------------
``\\Temp`` and ``\\Application Data`` are where the OS and apps
write logs, caches and settings at runtime, so a file there that is
absent from the image table is RUNTIME_GENERATED — UNLESS a registry
install record names it, in which case it is USER_ADDED (the record
wins). These two areas are also listed among the user areas in
DESIGN.md §7.2(3); the distinction is recorded here and both classes
are excluded from the kit either way, so a mis-assignment between
them cannot leak user content into the kit — it only affects the
audit label. Files in the unambiguous user areas (``Program Files``,
``My Documents``, ``Documents and Settings``, ``profiles``,
``Storage Card``) are USER_ADDED.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, Optional, Sequence

from .model import (
    ImageFile,
    ImageFileTable,
    ImageFileTableEntry,
    Module,
    ProvenanceClass,
    RegistryInstallRecord,
    RegistryKey,
    ce_basename,
    normalize_ce_path,
)

__all__ = [
    "USER_AREAS",
    "RUNTIME_AREAS",
    "CONTENT_DATA_EXTENSIONS",
    "FLASH_SYSTEM_FOLDERS",
    "FLASH_CUSTOMER_FOLDERS",
    "ProvenanceDecision",
    "classify_file",
    "classify_module",
    "build_provenance_map",
    "records_from_registry",
    "TOOL_VERSION",
]

TOOL_VERSION = "wince-analyzer 1.0"

# Generic WinCE standard paths (DESIGN.md §7.2 source 3). First path
# component, normalised (lower-case, no leading backslash).
USER_AREAS = frozenset({
    "program files",
    "my documents",
    "documents and settings",
    "profiles",
    "storage card",
})
RUNTIME_AREAS = frozenset({
    "temp",
    "application data",
})

# The Brain's mixed flash area (DESIGN.md §7.3, model-level fact).
MIXED_AREAS = frozenset({"nand"})

# Content-data extensions (DESIGN.md §7.9, Brain model-level fact):
# the Brain dictionary / book format. A file with one of these
# extensions is SHIPPED_CONTENT only when the caller verified at
# runtime that it carries no MZ/PE header (see
# ``verified_no_pe_header`` in classify_file) — extension alone
# never classifies.
CONTENT_DATA_EXTENSIONS = frozenset({".zbf"})

# CE flash-folder convention (DESIGN.md §7.8): top-level folder
# names, normalised (lower-case, no leading backslash). "platform"
# is system content, "application" is customer-installed content.
FLASH_SYSTEM_FOLDERS = frozenset({"platform"})
FLASH_CUSTOMER_FOLDERS = frozenset({"application"})

# Registry locations scanned for install records (DESIGN.md §7.8):
# documented CE locations, not device data. Normalised (lower-case).
_REGISTRY_APPS_PREFIX = "hklm\\software\\apps"
_REGISTRY_UNINSTALL_PREFIX = (
    "hklm\\software\\microsoft\\windows\\currentversion\\uninstall")
# Value names that carry an install directory / source (checked
# case-insensitively).
_INSTALL_DIR_VALUES = ("installdir", "installpath", "path")
_UNINSTALL_DIR_VALUES = ("installlocation", "installdir")
_CAB_SOURCE_VALUES = ("cab", "cabfile", "sourcecab", "installsource")


def _first_component(path: str) -> str:
    norm = normalize_ce_path(path).lstrip("\\")
    return norm.split("\\", 1)[0] if norm else ""


def _timestamp_tag(modified: Optional[datetime],
                   image_build_date: Optional[datetime]) -> Optional[str]:
    if modified is None or image_build_date is None:
        return None
    rel = ">" if modified > image_build_date else "<="
    return (f"timestamp:{modified.date().isoformat()}{rel}"
            f"image-{image_build_date.date().isoformat()}")


@dataclass
class ProvenanceDecision:
    """Classification of one file/module, with its evidence."""

    path: str
    classification: ProvenanceClass
    evidence: list[str] = field(default_factory=list)
    in_kit: bool = False
    reason: str = ""
    match_strength: str = "none"  # none | name | name-size | hash

    def __post_init__(self) -> None:
        self.in_kit = self.classification is ProvenanceClass.SHIPPED
        if not self.reason:
            self.reason = self._default_reason()

    def _default_reason(self) -> str:
        c = self.classification
        if c is ProvenanceClass.SHIPPED:
            return "in firmware image file table"
        if c is ProvenanceClass.SHIPPED_CONTENT:
            return ("shipped content data (dictionary/book file), "
                    "not code; out of scope for SDK generation")
        if c is ProvenanceClass.USER_ADDED:
            return "not in image table; user-added evidence"
        if c is ProvenanceClass.RUNTIME_GENERATED:
            return "not in image table; runtime-generated evidence"
        return "not in image table; insufficient evidence to decide"


def _match_image_table(
    file: ImageFile,
    table: Optional[ImageFileTable],
) -> tuple[Optional[ImageFileTableEntry], str]:
    """Best image-table match for ``file``.

    Returns ``(entry, strength)`` with strength ``"hash"`` /
    ``"name-size"`` / ``"name"``, or ``(None, "none")``. An entry
    whose known hash or size contradicts the file is not a match.
    """
    if table is None:
        return None, "none"
    for entry in table.find(file.path):
        if entry.sha256 and file.sha256:
            if entry.sha256.lower() != file.sha256.lower():
                continue  # same name, different content: not the shipped file
            return entry, "hash"
        if entry.size is not None and file.size is not None:
            if entry.size != file.size:
                continue
            return entry, "name-size"
        return entry, "name"
    return None, "none"


def _registry_match(
    file: ImageFile,
    records: Sequence[RegistryInstallRecord],
) -> Optional[RegistryInstallRecord]:
    """Install record naming this file (by path, or by filename)."""
    fpath = normalize_ce_path(file.path)
    fname = ce_basename(file.path)
    for rec in records:
        candidates = [normalize_ce_path(rec.app_name)]
        if rec.install_path:
            candidates.append(normalize_ce_path(rec.install_path))
        for cand in candidates:
            if cand == fpath or ce_basename(cand) == fname:
                return rec
            # Install path may be a directory: file living under it.
            if fpath.startswith(cand.rstrip("\\") + "\\"):
                return rec
    return None


def _string_value(key: RegistryKey, names: Sequence[str]) -> Optional[str]:
    """First string value of ``key`` whose name matches (case-insens.)."""
    wanted = {n.lower() for n in names}
    for v in key.values:
        if v.name.lower() in wanted and isinstance(v.value, str):
            return v.value
    return None


def records_from_registry(
    root_keys: Sequence[RegistryKey],
) -> list[RegistryInstallRecord]:
    """Extract install records from parsed registry hive keys.

    Walks every key tree given (``RegistryKey`` objects as produced
    by a hive parser — none exists yet, see DESIGN.md §7.8) and
    returns one ``RegistryInstallRecord`` per installed app found:

    * every subkey of ``HKLM\\Software\\Apps\\<name>`` — the CE
      install record itself (kind ``"apps"``); an Apps subkey
      carrying a CAB source value (``CAB`` / ``CABFile`` /
      ``SourceCAB`` / ``InstallSource``) is a wceload / CAB install
      (kind ``"cab"``);
    * every subkey of ``HKLM\\Software\\Microsoft\\Windows\\
      CurrentVersion\\Uninstall\\<name>`` — an uninstall /
      remove-programs entry (kind ``"uninstall"``).

    The ``HKLM\\Software\\Apps`` key itself is not an app, and
    unrelated keys produce no records. No hives exist in this
    image, so this returns [] here and activates when a hive parser
    supplies keys.
    """
    records: list[RegistryInstallRecord] = []
    stack = list(root_keys)
    while stack:
        key = stack.pop()
        stack.extend(key.subkeys)
        norm = normalize_ce_path(key.path)
        parts = [p for p in norm.split("\\") if p]
        app_name = key.path.rsplit("\\", 1)[-1] if "\\" in key.path \
            else key.path
        if (len(parts) == 4 and norm.startswith(_REGISTRY_APPS_PREFIX + "\\")):
            install_path = _string_value(key, _INSTALL_DIR_VALUES)
            kind = ("cab" if _string_value(key, _CAB_SOURCE_VALUES)
                    is not None else "apps")
            records.append(RegistryInstallRecord(
                app_name=app_name, hive_key=key.path,
                install_path=install_path, kind=kind))
        elif (len(parts) == 7
                and norm.startswith(_REGISTRY_UNINSTALL_PREFIX + "\\")):
            install_path = _string_value(key, _UNINSTALL_DIR_VALUES)
            records.append(RegistryInstallRecord(
                app_name=app_name, hive_key=key.path,
                install_path=install_path, kind="uninstall"))
    return records


def classify_file(
    file: ImageFile,
    image_table: Optional[ImageFileTable] = None,
    registry_records: Sequence[RegistryInstallRecord] = (),
    image_build_date: Optional[datetime] = None,
    verified_no_pe_header: Optional[frozenset] = None,
) -> ProvenanceDecision:
    """Classify one file. See the module docstring for the rules.

    ``verified_no_pe_header`` is the set of normalised paths the
    caller actually checked at runtime and found to carry no MZ/PE
    header (DESIGN.md §7.9). The content-data rule fires only for
    paths in that set; ``None`` means no header check ran, so the
    rule stays off and content-data candidates stay UNKNOWN.
    """
    evidence: list[str] = []
    ts_tag = _timestamp_tag(file.modified, image_build_date)

    # -- Source 1: firmware image file table (ground truth). ----------
    entry, strength = _match_image_table(file, image_table)
    if entry is not None:
        kind = image_table.source_kind if image_table else "ROM-TOC"
        evidence.append(f"image-table:{kind}:{strength}")
        evidence.append("fs-vs-image:present")
        if ts_tag:
            evidence.append(ts_tag)
        return ProvenanceDecision(
            path=file.path, classification=ProvenanceClass.SHIPPED,
            evidence=evidence, match_strength=strength,
            reason=f"in firmware image file table ({kind}, {strength} match)")

    # -- Source 2: filesystem-vs-image comparison. --------------------
    if image_table is not None:
        evidence.append("fs-vs-image:absent")
    else:
        evidence.append("fs-vs-image:no-image-table")

    # -- Source 4: registry install records (beats path signals). -----
    rec = _registry_match(file, registry_records)
    if rec is not None:
        evidence.append(f"registry:{rec.hive_key}")
        if rec.kind == "cab":
            evidence.append("registry:cab-install")
        elif rec.kind == "uninstall":
            evidence.append("registry:uninstall-entry")
        if ts_tag:
            evidence.append(ts_tag)
        return ProvenanceDecision(
            path=file.path, classification=ProvenanceClass.USER_ADDED,
            evidence=evidence,
            reason=f"named by registry install record {rec.hive_key}")

    # -- Source 3: standard paths (supporting signal + source 2). ----
    area = _first_component(file.path)
    if area in USER_AREAS or area in FLASH_CUSTOMER_FOLDERS:
        if area in FLASH_CUSTOMER_FOLDERS:
            evidence.append("flash-folder:application-customer")
        else:
            evidence.append("path:user-area")
        if ts_tag:
            evidence.append(ts_tag)
        return ProvenanceDecision(
            path=file.path, classification=ProvenanceClass.USER_ADDED,
            evidence=evidence,
            reason=f"not in image table; under user area \\{area}")
    if area in RUNTIME_AREAS:
        evidence.append("path:runtime-area")
        if ts_tag:
            evidence.append(ts_tag)
        return ProvenanceDecision(
            path=file.path,
            classification=ProvenanceClass.RUNTIME_GENERATED,
            evidence=evidence,
            reason=f"not in image table; under runtime area \\{area}")
    if area in FLASH_SYSTEM_FOLDERS:
        # Supporting signal only: a Platform file absent from the
        # image table is still UNKNOWN — path alone never proves
        # SHIPPED. The tag records that the check ran.
        evidence.append("flash-folder:platform-system")

    # -- Content data (DESIGN.md §7.9): shipped factory data, not ----
    # code. Fires only for a known content-data extension whose
    # header-free status was VERIFIED at runtime (see the
    # verified_no_pe_header parameter). Registry / user-area /
    # runtime-area verdicts above already won if they applied.
    ext = ce_basename(file.path).rsplit(".", 1)[-1].lower() \
        if "." in ce_basename(file.path) else ""
    if f".{ext}" in CONTENT_DATA_EXTENSIONS:
        norm = normalize_ce_path(file.path)
        if verified_no_pe_header is not None and \
                norm in verified_no_pe_header:
            parent = file.path.rsplit("\\", 1)[0] if "\\" in \
                file.path[1:] else "\\"
            folder = parent.rsplit("\\", 1)[-1] \
                if parent not in ("", "\\") else "root"
            evidence.append(f"content:ext-{ext}")
            evidence.append("content:no-pe-header")
            evidence.append("content:in-factory-image")
            evidence.append(f"content:folder-{folder}")
            if ts_tag:
                evidence.append(ts_tag)
            return ProvenanceDecision(
                path=file.path,
                classification=ProvenanceClass.SHIPPED_CONTENT,
                evidence=evidence,
                reason=("shipped content data (dictionary/book file), "
                        "not code; out of scope for SDK generation"))
        evidence.append(f"content:ext-{ext}-header-not-verified")

    # -- The \NAND problem: path alone must not decide. ---------------
    if area in MIXED_AREAS:
        evidence.append("nand:mixed-path-not-decisive")
    if ts_tag:
        evidence.append(ts_tag)
    return ProvenanceDecision(
        path=file.path, classification=ProvenanceClass.UNKNOWN,
        evidence=evidence,
        reason=("not in image table; path alone cannot decide "
                "(mixed area)" if area in MIXED_AREAS else
                "not in image table; insufficient evidence to decide"))


def classify_module(
    module: Module,
    image_table: Optional[ImageFileTable] = None,
    registry_records: Sequence[RegistryInstallRecord] = (),
    image_build_date: Optional[datetime] = None,
    verified_no_pe_header: Optional[frozenset] = None,
) -> ProvenanceDecision:
    """Classify a module by treating it as the file at its path."""
    return classify_file(
        ImageFile(path=module.path, size=module.size, sha256=module.sha256,
                  source=module.source),
        image_table=image_table, registry_records=registry_records,
        image_build_date=image_build_date,
        verified_no_pe_header=verified_no_pe_header)


def build_provenance_map(
    files: Sequence[ImageFile],
    modules: Sequence[Module] = (),
    image_table: Optional[ImageFileTable] = None,
    registry_records: Sequence[RegistryInstallRecord] = (),
    image_info: Optional[dict] = None,
    image_build_date: Optional[datetime] = None,
    verified_no_pe_header: Optional[frozenset] = None,
    registry_status: Optional[dict] = None,
) -> dict:
    """Build the full provenance.json document (DESIGN.md §7.5).

    ``files`` are the filesystem inventory (FAT volumes etc.);
    image-table-only entries (ROM-only files) are added as SHIPPED.
    ``verified_no_pe_header`` enables the §7.9 content-data rule
    (see classify_file); ``registry_status`` describes the hive
    search the caller ran (``{"hives_found", "keys", "values",
    "status", "detail"}``) — it is recorded verbatim in the
    document's ``checks`` section so a dormant registry check is
    visible instead of silently absent. Returns a JSON-serialisable
    dict.
    """
    file_rows: list[dict] = []
    module_rows: list[dict] = []
    excluded: list[dict] = []
    counts = {"shipped": 0, "user_added": 0, "runtime_generated": 0,
              "unknown": 0, "excluded": 0, "shipped_content": 0}
    matched_table_ids: set[int] = set()
    platform_files = 0
    application_files = 0

    def _count(cls: ProvenanceClass) -> None:
        counts[{"SHIPPED": "shipped", "USER_ADDED": "user_added",
                "RUNTIME_GENERATED": "runtime_generated",
                "UNKNOWN": "unknown",
                "SHIPPED_CONTENT": "shipped_content"}[cls.value]] += 1

    for f in files:
        dec = classify_file(f, image_table, registry_records,
                            image_build_date, verified_no_pe_header)
        _count(dec.classification)
        area = _first_component(f.path)
        if area in FLASH_SYSTEM_FOLDERS:
            platform_files += 1
        if area in FLASH_CUSTOMER_FOLDERS:
            application_files += 1
        if image_table is not None:
            entry, _ = _match_image_table(f, image_table)
            if entry is not None:
                matched_table_ids.add(id(entry))
        file_rows.append({
            "path": f.path, "size": f.size, "sha256": f.sha256,
            "class": dec.classification.value, "evidence": dec.evidence,
            "in_kit": dec.in_kit,
        })
        if not dec.in_kit:
            counts["excluded"] += 1
            excluded.append({"path": f.path,
                             "class": dec.classification.value,
                             "reason": dec.reason,
                             "evidence": dec.evidence})

    # Image-table entries with no filesystem counterpart: ROM-only
    # shipped files (evidence tag "fs-vs-image:rom-only").
    if image_table is not None:
        for entry in image_table.entries:
            if id(entry) in matched_table_ids:
                continue
            counts["shipped"] += 1
            file_rows.append({
                "path": entry.path, "size": entry.size,
                "sha256": entry.sha256, "class": "SHIPPED",
                "evidence": [f"image-table:{image_table.source_kind}",
                             "fs-vs-image:rom-only"],
                "in_kit": True,
            })

    for m in modules:
        dec = classify_module(m, image_table, registry_records,
                              image_build_date, verified_no_pe_header)
        row: dict = {
            "name": m.name, "path": m.path,
            "class": dec.classification.value, "exports": m.exports,
            "evidence": dec.evidence, "in_kit": dec.in_kit,
        }
        # Manufacturer add-on attribute (DESIGN.md §7.7): ROM-image
        # modules are base-OS by construction; NAND modules get
        # their flag from the NAND-PE rule in sdk/generate.py.
        if m.source in ("rom-toc", "rom-file"):
            row["add_on"] = "base-os"
        module_rows.append(row)
        if not dec.in_kit:
            counts["excluded"] += 1
            excluded.append({"path": m.path,
                             "class": dec.classification.value,
                             "reason": dec.reason,
                             "evidence": dec.evidence})

    if registry_status is None:
        registry_status = {
            "status": "not-run", "hives_found": 0, "keys": 0,
            "values": 0, "records": len(registry_records),
            "detail": ("no registry hive search was run by the caller; "
                       "install-record checks did not run"),
        }
    else:
        registry_status = dict(registry_status)
        registry_status.setdefault("records", len(registry_records))
    checks = {
        "registry": registry_status,
        "flash_folders": {
            "status": "active",
            "platform_files": platform_files,
            "application_files": application_files,
            "detail": (f"{platform_files} file(s) under a \\Platform "
                       f"(system) folder, {application_files} under a "
                       f"\\Application (customer) folder; the check runs "
                       f"on every inventoried file"),
        },
        "content_data": {
            "status": ("active" if verified_no_pe_header is not None
                       else "dormant"),
            "extensions": sorted(CONTENT_DATA_EXTENSIONS),
            "verified_no_pe_header": (
                len(verified_no_pe_header)
                if verified_no_pe_header is not None else 0),
            "shipped_content": counts["shipped_content"],
            "detail": (
                f"{counts['shipped_content']} file(s) classified "
                f"SHIPPED_CONTENT (dictionary/book data, no PE header, "
                f"out of scope for SDK generation)"
                if verified_no_pe_header is not None else
                "no PE-header verification ran, so the content-data "
                "rule stayed off and .zbf candidates stay UNKNOWN"),
        },
    }

    return {
        "tool": TOOL_VERSION,
        "image": image_info or {},
        "files": file_rows,
        "modules": module_rows,
        "excluded": excluded,
        "counts": counts,
        "checks": checks,
    }
