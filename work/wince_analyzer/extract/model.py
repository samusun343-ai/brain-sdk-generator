"""Common data model for the Windows CE Firmware / ROM Analyzer.

Shared by the readers (eMMC, ROM image, ...), the extractor and the
SDK generator. See DESIGN.md §5/§6.

The firmware image file table is the provenance ground truth
(DESIGN.md §7.2 source 1). The ROM-image reader supplies it; this
module defines the interface so the provenance engine can be built
and tested against a stub / synthetic table before the real table
lands. The interface is deliberately minimal: a table is a list of
entries keyed by (normalised) name, with optional size and hash for
stronger matching.

CLEAN-SOURCE RULE: this module contains only format knowledge and
code. No file names, hashes or app names from any device image may
appear here (or anywhere in the tool source).

Path convention: WinCE-style backslash paths, e.g. ``\\Windows\\coredll.dll``.
Normalisation for matching is case-insensitive with ``/`` folded to
``\\`` and duplicate separators collapsed; leading ``\\`` is kept.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Iterable, Iterator, Optional, Protocol, Sequence

__all__ = [
    "normalize_ce_path",
    "ce_basename",
    "ImageFile",
    "ImageFileTableEntry",
    "ImageFileTable",
    "InMemoryImageFileTable",
    "Module",
    "RegistryKey",
    "RegistryValue",
    "RegistryInstallRecord",
    "DeviceProfile",
    "ProvenanceClass",
]


def normalize_ce_path(path: str) -> str:
    """Normalise a WinCE path for case-insensitive comparison."""
    p = path.replace("/", "\\")
    p = re.sub(r"\\+", r"\\", p)
    return p.lower()


def ce_basename(path: str) -> str:
    """Final component of a WinCE path, lower-cased."""
    return normalize_ce_path(path).rsplit("\\", 1)[-1]


class ProvenanceClass(str, Enum):
    """DESIGN.md §7.1 classifications."""

    SHIPPED = "SHIPPED"
    # Shipped factory content that is DATA, not code (DESIGN.md §7.9):
    # dictionary / book files (.zbf). In the factory image, out of
    # scope for SDK generation (no APIs) but in scope for inventory.
    # Never in the kit (in_kit False), never UNKNOWN.
    SHIPPED_CONTENT = "SHIPPED_CONTENT"
    USER_ADDED = "USER_ADDED"
    RUNTIME_GENERATED = "RUNTIME_GENERATED"
    UNKNOWN = "UNKNOWN"


@dataclass
class ImageFile:
    """One file found in an image: on a filesystem, or in the OS image.

    ``source`` names where it was found, e.g. ``"FAT32"``,
    ``"FAT16"``, ``"ROM-TOC"``, ``"BIN"``, ``"IMGFS"``.
    ``partition`` is the MBR partition index when applicable.
    """

    path: str
    size: int
    sha256: Optional[str] = None
    crc32: Optional[int] = None
    source: str = ""
    partition: int = -1
    created: Optional[datetime] = None
    accessed: Optional[datetime] = None
    modified: Optional[datetime] = None
    attributes: int = 0
    is_dir: bool = False

    @property
    def name(self) -> str:
        return self.path.rsplit("\\", 1)[-1]


@dataclass
class ImageFileTableEntry:
    """One entry of a firmware image's own file table (ground truth).

    ``source_kind`` records which table it came from, e.g.
    ``"ROM-TOC"``, ``"BIN"``, ``"IMGFS"``. Size/hash may be unknown
    for some table formats; matching strength degrades gracefully
    (hash > name+size > name only) — see provenance.py.
    """

    path: str
    size: Optional[int] = None
    sha256: Optional[str] = None
    source_kind: str = "ROM-TOC"

    @property
    def name(self) -> str:
        return self.path.rsplit("\\", 1)[-1]


class ImageFileTable(Protocol):
    """Interface the ROM-image / BIN / IMGFS reader must implement.

    The ROM-image agent supplies the concrete implementation; the
    provenance engine only ever uses this interface.
    """

    @property
    def source_kind(self) -> str:
        """Which table this is, e.g. ``"ROM-TOC"`` / ``"BIN"`` / ``"IMGFS"``."""
        ...

    @property
    def entries(self) -> Sequence[ImageFileTableEntry]:
        """All entries of the image's file table."""
        ...

    def find(self, path: str) -> list[ImageFileTableEntry]:
        """Entries whose normalised path (or basename) matches ``path``."""
        ...


class InMemoryImageFileTable:
    """In-memory :class:`ImageFileTable` (stub / synthetic tables / tests).

    Lookup is by normalised full path first, then by basename, so a
    table that only records bare filenames still matches files found
    under any directory on the filesystem.
    """

    def __init__(self, entries: Iterable[ImageFileTableEntry],
                 source_kind: str = "ROM-TOC") -> None:
        self._kind = source_kind
        self._entries: list[ImageFileTableEntry] = list(entries)
        self._by_path: dict[str, list[ImageFileTableEntry]] = {}
        self._by_name: dict[str, list[ImageFileTableEntry]] = {}
        for e in self._entries:
            self._by_path.setdefault(normalize_ce_path(e.path), []).append(e)
            self._by_name.setdefault(ce_basename(e.path), []).append(e)

    @property
    def source_kind(self) -> str:
        return self._kind

    @property
    def entries(self) -> Sequence[ImageFileTableEntry]:
        return list(self._entries)

    def find(self, path: str) -> list[ImageFileTableEntry]:
        hits = self._by_path.get(normalize_ce_path(path))
        if hits:
            return list(hits)
        return list(self._by_name.get(ce_basename(path), []))

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[ImageFileTableEntry]:
        return iter(self._entries)


@dataclass
class Module:
    """A PE module found in the image (from the OS image or a FAT volume)."""

    name: str
    path: str
    size: int
    sha256: Optional[str] = None
    exports: int = 0
    source: str = ""  # e.g. "ROM-TOC", "FAT32"
    provenance: Optional[ProvenanceClass] = None


@dataclass
class RegistryKey:
    path: str  # e.g. HKLM\Software\Apps\<name>
    values: list["RegistryValue"] = field(default_factory=list)
    subkeys: list["RegistryKey"] = field(default_factory=list)


@dataclass
class RegistryValue:
    name: str
    value: object = None  # str / int / bytes depending on type
    type_name: str = ""


@dataclass
class RegistryInstallRecord:
    """One installed-app record parsed from a registry hive.

    Produced by the hive parser (formats/hive.py, later) from entries
    such as ``HKLM\\Software\\Apps\\<name>``, uninstall / remove-
    programs entries and CAB install records. The provenance engine
    matches a file/module against these records by name or path.
    ``kind`` names where the record came from: ``"apps"`` (an
    ``HKLM\\Software\\Apps\\<name>`` subkey), ``"uninstall"`` (an
    uninstall / remove-programs entry) or ``"cab"`` (an Apps subkey
    carrying a CAB install source — wceload install).
    """

    app_name: str
    hive_key: str  # full key path, e.g. HKLM\Software\Apps\<name>
    install_path: Optional[str] = None
    kind: str = "apps"


@dataclass
class DeviceProfile:
    """Device facts for the kit manifest (model-level knowledge only)."""

    model: str = ""
    cpu_arch: str = ""
    os_version: str = ""
    ram_mb: int = 0
    screen: str = ""
    image_kind: str = ""
    image_sha256: str = ""
    image_size: int = 0
