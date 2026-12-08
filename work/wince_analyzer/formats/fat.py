"""Pure-Python FAT12/16/32 reader (stdlib only).

No mtools / OS dependency: the host tool must run on Windows, macOS and
Linux, so this module parses the boot sector, walks FAT cluster chains
and traverses directories (including long filenames) itself.

Validation cross-check (never a runtime dependency): ``mtools`` output
on the same image must agree with this reader's listings.

Public surface
--------------
``FatVolume(path, offset=0)`` -- open a FAT volume inside a file
    (e.g. an eMMC dump: ``offset`` is the partition start in bytes).
``FatVolume.walk()``            -> yields :class:`FatEntry` for every
    file and directory, depth-first, paths in WinCE style
    (``\\Dir\\File.ext``).
``FatVolume.read_file(entry)``  -> file bytes.
``FatVolume.iter_files()``      -> files only.
``parse_mbr_partitions(path)``  -> MBR partition table entries.

Design notes
------------
* FAT type is derived from the cluster count (Microsoft spec):
  < 4085 clusters -> FAT12, < 65525 -> FAT16, else FAT32.
* Long filenames: LFN entries (attr 0x0F) are assembled in sequence
  order and validated against the short-name checksum; on mismatch the
  short name is used. Deleted (0xE5) and end-of-directory (0x00)
  markers are honoured. ``.`` / ``..`` are skipped.
* FAT timestamps have no timezone; they are returned as naive
  ``datetime`` values exactly as stored (local time on the device).
* All reads go through one file handle with explicit seeks, so a
  6.6 GB image is never loaded into memory; only one cluster (or one
  directory sector run) is held at a time. File contents are read
  cluster-by-cluster and streamed into a single ``bytes`` object by
  the caller-facing ``read_file``; callers that only need hashes
  should use :meth:`FatVolume.hash_file` to avoid holding huge files.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from datetime import datetime
from typing import BinaryIO, Iterator, Optional, Union

__all__ = [
    "FatError",
    "BootSector",
    "FatEntry",
    "FatVolume",
    "MbrPartition",
    "parse_mbr_partitions",
    "fat_datetime",
]

SECTOR_SIZE_DEFAULT = 512

ATTR_READ_ONLY = 0x01
ATTR_HIDDEN = 0x02
ATTR_SYSTEM = 0x04
ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20
ATTR_LFN = ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_VOLUME_ID  # 0x0F

# FAT12/16/32 end-of-chain / bad-cluster markers (per type).
_EOC = {12: 0xFF8, 16: 0xFFF8, 32: 0x0FFFFFF8}
_BAD = {12: 0xFF7, 16: 0xFFF7, 32: 0x0FFFFFF7}


class FatError(Exception):
    """Raised for any malformed / unreadable FAT structure."""


def fat_datetime(date_word: int, time_word: int) -> Optional[datetime]:
    """Decode a FAT date+time word pair; None if either word is zero."""
    if not date_word or not time_word:
        return None
    try:
        return datetime(
            1980 + ((date_word >> 9) & 0x7F),
            (date_word >> 5) & 0x0F,
            date_word & 0x1F,
            (time_word >> 11) & 0x1F,
            (time_word >> 5) & 0x3F,
            (time_word & 0x1F) * 2,
        )
    except ValueError:
        return None


def _lfn_checksum(short_name_11: bytes) -> int:
    total = 0
    for b in short_name_11:
        total = (((total & 1) << 7) | (total >> 1)) + b
        total &= 0xFF
    return total


def _short_name(raw: bytes) -> str:
    name = raw[:8].decode("ascii", "replace").rstrip()
    ext = raw[8:11].decode("ascii", "replace").rstrip()
    return f"{name}.{ext}" if ext else name


@dataclass(frozen=True)
class MbrPartition:
    """One MBR partition-table entry."""

    index: int
    type_code: int
    lba_start: int
    sectors: int
    bootable: bool

    @property
    def offset_bytes(self) -> int:
        return self.lba_start * 512

    @property
    def size_bytes(self) -> int:
        return self.sectors * 512


def parse_mbr_partitions(path: Union[str, "os.PathLike[str]"]) -> list[MbrPartition]:
    """Parse the MBR partition table of a raw disk image file."""
    with open(path, "rb") as f:
        mbr = f.read(512)
    if len(mbr) < 512 or mbr[510:512] != b"\x55\xaa":
        raise FatError("not an MBR image (missing 0x55AA signature)")
    parts = []
    for i in range(4):
        e = mbr[446 + i * 16: 446 + (i + 1) * 16]
        ptype = e[4]
        lba, sectors = struct.unpack_from("<II", e, 8)
        if ptype == 0 and lba == 0 and sectors == 0:
            continue
        parts.append(MbrPartition(i, ptype, lba, sectors, bool(e[0] & 0x80)))
    return parts


@dataclass
class BootSector:
    bytes_per_sector: int
    sectors_per_cluster: int
    reserved_sectors: int
    num_fats: int
    root_entry_count: int
    total_sectors: int
    fat_size_sectors: int
    root_cluster: int  # FAT32 only; 0 for FAT12/16
    volume_label: str
    fs_type: str
    fat_type: int  # 12, 16 or 32
    cluster_count: int

    @property
    def cluster_size(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster

    @property
    def fat_start_sector(self) -> int:
        return self.reserved_sectors

    @property
    def root_dir_sectors(self) -> int:
        return (
            (self.root_entry_count * 32 + self.bytes_per_sector - 1)
            // self.bytes_per_sector
        )

    @property
    def first_data_sector(self) -> int:
        return (
            self.reserved_sectors
            + self.num_fats * self.fat_size_sectors
            + self.root_dir_sectors
        )

    def cluster_to_sector(self, cluster: int) -> int:
        return self.first_data_sector + (cluster - 2) * self.sectors_per_cluster


@dataclass
class FatEntry:
    """One file or directory found by walking a FAT volume."""

    path: str  # WinCE style, e.g. \SubDir\file.dll ; "\" is the root
    name: str  # final component (LFN when present, else short name)
    short_name: str
    is_dir: bool
    size: int
    first_cluster: int
    attributes: int
    created: Optional[datetime] = None
    accessed: Optional[datetime] = None  # date only in FAT
    modified: Optional[datetime] = None
    partition_index: int = -1  # MBR index, when known
    volume_offset: int = 0  # byte offset of the volume in the image

    @property
    def is_file(self) -> bool:
        return not self.is_dir


class FatVolume:
    """A FAT12/16/32 volume inside a file at a byte offset.

    ``source`` may be a path or an already-open binary file object
    (the latter is used by the synthetic test fixtures).
    """

    def __init__(
        self,
        source: Union[str, "os.PathLike[str]", BinaryIO],
        offset: int = 0,
        partition_index: int = -1,
    ) -> None:
        self._own_handle = False
        if hasattr(source, "read"):
            self._f: BinaryIO = source  # type: ignore[assignment]
        else:
            self._f = open(source, "rb")  # type: ignore[arg-type]
            self._own_handle = True
        self.offset = offset
        self.partition_index = partition_index
        try:
            self.boot = self._parse_boot_sector()
        except Exception:
            if self._own_handle:
                self._f.close()
            raise
        self._fat_cache: dict[int, bytes] = {}

    # -- context management -------------------------------------------------
    def close(self) -> None:
        if self._own_handle:
            self._f.close()

    def __enter__(self) -> "FatVolume":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- low-level reads ----------------------------------------------------
    def _read_at(self, volume_offset: int, length: int) -> bytes:
        self._f.seek(self.offset + volume_offset)
        data = self._f.read(length)
        if len(data) != length:
            raise FatError(
                f"short read at volume offset {volume_offset:#x}: "
                f"wanted {length}, got {len(data)}"
            )
        return data

    def _sector(self, sector: int) -> bytes:
        return self._read_at(sector * self.boot.bytes_per_sector,
                             self.boot.bytes_per_sector)

    # -- boot sector --------------------------------------------------------
    def _parse_boot_sector(self) -> BootSector:
        bs = self._read_at(0, 512)
        if bs[510:512] != b"\x55\xaa":
            raise FatError("missing boot-sector signature 0x55AA")
        bps = struct.unpack_from("<H", bs, 11)[0]
        if bps == 0 or (bps & (bps - 1)) != 0:
            raise FatError(f"implausible bytes-per-sector {bps}")
        spc = bs[13]
        if spc == 0 or (spc & (spc - 1)) != 0:
            raise FatError(f"implausible sectors-per-cluster {spc}")
        reserved = struct.unpack_from("<H", bs, 14)[0]
        nfats = bs[16]
        root_entries = struct.unpack_from("<H", bs, 17)[0]
        total16 = struct.unpack_from("<H", bs, 19)[0]
        total32 = struct.unpack_from("<I", bs, 32)[0]
        total = total16 or total32
        fat16 = struct.unpack_from("<H", bs, 22)[0]
        fat32 = struct.unpack_from("<I", bs, 36)[0]
        fat_size = fat16 or fat32
        root_cluster = struct.unpack_from("<I", bs, 44)[0] if fat32 else 0
        if not total or not fat_size or not nfats or not reserved:
            raise FatError("boot sector has zero geometry fields")
        root_sectors = (root_entries * 32 + bps - 1) // bps
        data_sectors = total - (reserved + nfats * fat_size + root_sectors)
        clusters = data_sectors // spc
        if clusters < 4085:
            fat_type = 12
        elif clusters < 65525:
            fat_type = 16
        else:
            fat_type = 32
        if fat_type == 32:
            label = bs[71:82].decode("ascii", "replace").strip()
            fs_type = bs[82:90].decode("ascii", "replace").strip()
        else:
            label = bs[43:54].decode("ascii", "replace").strip()
            fs_type = bs[54:62].decode("ascii", "replace").strip()
        return BootSector(
            bytes_per_sector=bps,
            sectors_per_cluster=spc,
            reserved_sectors=reserved,
            num_fats=nfats,
            root_entry_count=root_entries,
            total_sectors=total,
            fat_size_sectors=fat_size,
            root_cluster=root_cluster,
            volume_label=label,
            fs_type=fs_type,
            fat_type=fat_type,
            cluster_count=clusters,
        )

    # -- FAT table ----------------------------------------------------------
    def _fat_sector(self, fat_sector_index: int) -> bytes:
        if fat_sector_index not in self._fat_cache:
            sec = self.boot.fat_start_sector + fat_sector_index
            self._fat_cache[fat_sector_index] = self._sector(sec)
        return self._fat_cache[fat_sector_index]

    def fat_entry(self, cluster: int) -> int:
        """Raw next-cluster value for ``cluster`` (0 = free)."""
        ft = self.boot.fat_type
        if ft == 12:
            byte_off = cluster + cluster // 2
            sec = byte_off // self.boot.bytes_per_sector
            off = byte_off % self.boot.bytes_per_sector
            raw = self._fat_sector(sec)
            # 12-bit entry may straddle a sector boundary.
            if off == self.boot.bytes_per_sector - 1:
                nxt = self._fat_sector(sec + 1)
                val = raw[off] | (nxt[0] << 8)
            else:
                val = raw[off] | (raw[off + 1] << 8)
            return (val >> 4) & 0xFFF if cluster & 1 else val & 0xFFF
        if ft == 16:
            byte_off = cluster * 2
            sec = byte_off // self.boot.bytes_per_sector
            off = byte_off % self.boot.bytes_per_sector
            return struct.unpack_from("<H", self._fat_sector(sec), off)[0]
        byte_off = cluster * 4
        sec = byte_off // self.boot.bytes_per_sector
        off = byte_off % self.boot.bytes_per_sector
        return struct.unpack_from("<I", self._fat_sector(sec), off)[0] & 0x0FFFFFFF

    def cluster_chain(self, first: int) -> list[int]:
        """Follow a cluster chain; stops at EOC / bad / free / 0.

        Guards against loops (a corrupt FAT could cycle forever).
        """
        if first < 2:
            return []
        chain, seen = [], set()
        cur = first
        eoc = _EOC[self.boot.fat_type]
        while 2 <= cur < eoc:
            if cur in seen:
                raise FatError(f"cluster chain loops at cluster {cur}")
            seen.add(cur)
            chain.append(cur)
            nxt = self.fat_entry(cur)
            if nxt == 0 or nxt >= eoc:
                break
            if nxt in (_BAD[self.boot.fat_type],):
                break
            cur = nxt
            if len(chain) > self.boot.cluster_count + 1:
                raise FatError("cluster chain longer than volume")
        return chain

    def _read_cluster(self, cluster: int) -> bytes:
        sec = self.boot.cluster_to_sector(cluster)
        return self._read_at(sec * self.boot.bytes_per_sector,
                             self.boot.cluster_size)

    def read_clusters(self, chain: list[int]) -> bytes:
        return b"".join(self._read_cluster(c) for c in chain)

    # -- directory traversal ------------------------------------------------
    def _parse_dir_entries(self, raw: bytes, parent_path: str) -> list[FatEntry]:
        entries: list[FatEntry] = []
        lfn_parts: dict[int, str] = {}
        lfn_checksum: Optional[int] = None
        lfn_seq_ok = True
        for i in range(0, len(raw) - 31, 32):
            rec = raw[i:i + 32]
            first = rec[0]
            if first == 0x00:
                break  # end of directory
            if first == 0xE5:
                lfn_parts, lfn_checksum, lfn_seq_ok = {}, None, True
                continue  # deleted entry
            attr = rec[11]
            if attr == ATTR_LFN:
                seq = rec[0] & 0x1F
                is_last = bool(rec[0] & 0x40)
                if is_last:
                    lfn_parts, lfn_seq_ok = {}, True
                    lfn_checksum = rec[13]
                try:
                    chunk = rec[1:11] + rec[14:26] + rec[28:32]
                    text = chunk.decode("utf-16-le", "replace")
                except Exception:
                    lfn_seq_ok = False
                    continue
                # Strip trailing NULs / 0xFFFF padding inside this chunk.
                text = text.split("\x00")[0].rstrip("\uffff")
                lfn_parts[seq] = text
                continue
            # Regular 8.3 entry.
            short_raw = rec[0:11]
            short = _short_name(short_raw)
            if short in (".", ".."):
                lfn_parts, lfn_checksum = {}, None
                continue
            if attr & ATTR_VOLUME_ID:
                lfn_parts, lfn_checksum = {}, None
                continue  # volume label, not a file
            name = short
            if lfn_parts and lfn_checksum is not None:
                if _lfn_checksum(short_raw) == lfn_checksum and lfn_seq_ok:
                    ordered = "".join(
                        lfn_parts[k] for k in sorted(lfn_parts))
                    if ordered:
                        name = ordered
            lfn_parts, lfn_checksum, lfn_seq_ok = {}, None, True
            is_dir = bool(attr & ATTR_DIRECTORY)
            first_cluster = struct.unpack_from("<H", rec, 26)[0]
            if self.boot.fat_type == 32:
                first_cluster |= struct.unpack_from("<H", rec, 20)[0] << 16
            size = struct.unpack_from("<I", rec, 28)[0]
            cdate, ctime = struct.unpack_from("<HH", rec, 14)
            adate = struct.unpack_from("<H", rec, 18)[0]
            mdate, mtime = struct.unpack_from("<HH", rec, 22)
            accessed = None
            if adate:
                try:
                    accessed = datetime(1980 + ((adate >> 9) & 0x7F),
                                        (adate >> 5) & 0x0F, adate & 0x1F)
                except ValueError:
                    accessed = None
            path = (parent_path.rstrip("\\") + "\\" + name) \
                if parent_path != "\\" else "\\" + name
            entries.append(FatEntry(
                path=path, name=name, short_name=short, is_dir=is_dir,
                size=0 if is_dir else size,
                first_cluster=first_cluster, attributes=attr,
                created=fat_datetime(cdate, ctime),
                accessed=accessed,
                modified=fat_datetime(mdate, mtime),
                partition_index=self.partition_index,
                volume_offset=self.offset,
            ))
        return entries

    def _list_dir_cluster(self, first_cluster: int, parent_path: str) -> list[FatEntry]:
        if first_cluster < 2:
            return []
        return self._parse_dir_entries(
            self.read_clusters(self.cluster_chain(first_cluster)), parent_path)

    def list_root(self) -> list[FatEntry]:
        """Entries of the root directory."""
        if self.boot.fat_type == 32:
            return self._list_dir_cluster(self.boot.root_cluster, "\\")
        start = (self.boot.reserved_sectors
                 + self.boot.num_fats * self.boot.fat_size_sectors)
        raw = self._read_at(start * self.boot.bytes_per_sector,
                            self.boot.root_dir_sectors
                            * self.boot.bytes_per_sector)
        return self._parse_dir_entries(raw, "\\")

    def walk(self) -> Iterator[FatEntry]:
        """Depth-first walk of the whole volume (dirs and files)."""
        stack: list[tuple[FatEntry, list[FatEntry]]] = []
        root = self.list_root()
        # Yield in directory order; recurse into subdirectories.
        pending: list[FatEntry] = list(root)
        while pending:
            entry = pending.pop(0)
            yield entry
            if entry.is_dir and entry.first_cluster >= 2:
                try:
                    children = self._list_dir_cluster(
                        entry.first_cluster, entry.path)
                except FatError:
                    continue
                pending = children + pending
        return

    def iter_files(self) -> Iterator[FatEntry]:
        for entry in self.walk():
            if entry.is_file:
                yield entry

    # -- file contents ------------------------------------------------------
    def read_file(self, entry: FatEntry) -> bytes:
        """Full contents of a file entry (truncated to its recorded size)."""
        if entry.is_dir:
            raise FatError(f"{entry.path}: is a directory")
        if entry.size == 0 or entry.first_cluster < 2:
            return b""
        data = self.read_clusters(self.cluster_chain(entry.first_cluster))
        return data[:entry.size]

    def hash_file(self, entry: FatEntry, algo: str = "sha256") -> str:
        """Hash a file's contents without holding the whole file in RAM
        more than one cluster at a time (cluster-sized chunks)."""
        if entry.is_dir:
            raise FatError(f"{entry.path}: is a directory")
        h = hashlib.new(algo)
        remaining = entry.size
        if entry.size == 0 or entry.first_cluster < 2:
            return h.hexdigest()
        for cluster in self.cluster_chain(entry.first_cluster):
            if remaining <= 0:
                break
            chunk = self._read_cluster(cluster)[:remaining]
            h.update(chunk)
            remaining -= len(chunk)
        return h.hexdigest()
