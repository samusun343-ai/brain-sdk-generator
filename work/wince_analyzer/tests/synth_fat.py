"""Synthetic FAT image builder for tests.

Builds minimal, valid FAT12/16/32 images in memory / temp files from
an in-memory spec. ALL names and contents here are invented for
testing; nothing is derived from any device image.

Spec entries: dicts with keys
  path     -- e.g. "DIRA\\Long File Name.txt" (backslash-separated)
  content  -- bytes (files only)
  is_dir   -- bool
  deleted  -- bool (write a deleted 0xE5 entry; must be skipped)
  bad_lfn  -- bool (write an LFN entry with a wrong checksum; the
              short name must be used as a fallback)
"""

from __future__ import annotations

import io
import os
import struct
import tempfile


def _short_name(name: str) -> bytes:
    if "." in name:
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""
    base = "".join(c for c in base.upper() if c.isalnum() or c in "$%'-_@~`!(){}^#&")[:8]
    ext = "".join(c for c in ext.upper() if c.isalnum() or c in "$%'-_@~`!(){}^#&")[:3]
    return base.ljust(8).encode("ascii") + ext.ljust(3).encode("ascii")


def _lfn_checksum(short11: bytes) -> int:
    total = 0
    for b in short11:
        total = (((total & 1) << 7) | (total >> 1)) + b
        total &= 0xFF
    return total


def _lfn_entries(lfn: str, short11: bytes, bad_checksum: bool = False) -> list[bytes]:
    raw = lfn.encode("utf-16-le") + b"\x00\x00"
    chunks = [raw[i:i + 26] for i in range(0, len(raw), 26)]
    if not chunks:
        chunks = [b""]
    cksum = (_lfn_checksum(short11) ^ 0xFF) & 0xFF if bad_checksum \
        else _lfn_checksum(short11)
    out = []
    n = len(chunks)
    # On-disk order is reverse: the entry holding the LAST chunk comes
    # first (sequence n | 0x40), the entry holding the FIRST chunk last.
    for idx, chunk in enumerate(reversed(chunks)):
        seq = n - idx
        entry = bytearray(32)
        entry[0] = seq | (0x40 if idx == 0 else 0)
        entry[11] = 0x0F
        entry[13] = cksum
        padded = chunk.ljust(26, b"\xff")
        entry[1:11] = padded[0:10]
        entry[14:26] = padded[10:22]
        entry[28:32] = padded[22:26]
        out.append(bytes(entry))
    return out


def _dir_entry(short11: bytes, attr: int, cluster: int, size: int,
               fat32: bool = False) -> bytes:
    e = bytearray(32)
    e[0:11] = short11
    e[11] = attr
    # fixed timestamp: 2020-06-15 10:30:00
    e[14:16] = struct.pack("<H", (40 << 9) | (6 << 5) | 15)  # date
    e[16:18] = struct.pack("<H", (10 << 11) | (30 << 5) | 0)  # time
    e[18:20] = struct.pack("<H", (40 << 9) | (6 << 5) | 15)  # access date
    e[22:24] = struct.pack("<H", (40 << 9) | (6 << 5) | 15)
    e[24:26] = struct.pack("<H", (10 << 11) | (30 << 5) | 0)
    if fat32:
        e[20:22] = struct.pack("<H", (cluster >> 16) & 0xFFFF)
    e[26:28] = struct.pack("<H", cluster & 0xFFFF)
    e[28:32] = struct.pack("<I", size)
    return bytes(e)


class _Node:
    def __init__(self, name, is_dir, content=b"", deleted=False, bad_lfn=False):
        self.name = name
        self.is_dir = is_dir
        self.content = content
        self.deleted = deleted
        self.bad_lfn = bad_lfn
        self.children: list[_Node] = []
        self.cluster = 0


def build_fat_image(fat_type: int, spec: list[dict]) -> str:
    """Build a synthetic FAT image; return the path of a temp file.

    ``fat_type`` is 12, 16 or 32. The image is sparse on disk for
    FAT32 (large cluster count) so the file stays small.
    """
    assert fat_type in (12, 16, 32)
    bps, spc = 512, 1
    reserved = 32 if fat_type == 32 else 1
    nfats = 1
    root_entries = 0 if fat_type == 32 else 512
    # Geometry: enough clusters for the spec + headroom.
    n_files = sum(1 for s in spec if not s.get("is_dir"))
    n_dirs = sum(1 for s in spec if s.get("is_dir"))
    data_clusters = max(n_files + n_dirs + 2, 16)
    if fat_type == 12:
        total_clusters = max(data_clusters, 100)
        fat_sectors = 1
    elif fat_type == 16:
        total_clusters = max(data_clusters, 5000)
        fat_sectors = 20
    else:
        total_clusters = 66000
        fat_sectors = 512
    root_sectors = (root_entries * 32 + bps - 1) // bps
    total_sectors = reserved + nfats * fat_sectors + root_sectors + total_clusters
    first_data = reserved + nfats * fat_sectors + root_sectors

    # Tree.
    root = _Node("", True)
    for s in spec:
        parts = [p for p in s["path"].split("\\") if p]
        node = root
        for part in parts[:-1]:
            nxt = next((c for c in node.children
                        if c.name == part and c.is_dir), None)
            if nxt is None:
                nxt = _Node(part, True)
                node.children.append(nxt)
            node = nxt
        node.children.append(_Node(parts[-1], bool(s.get("is_dir")),
                                   s.get("content", b""),
                                   bool(s.get("deleted")),
                                   bool(s.get("bad_lfn"))))
    # Allocate clusters (2..). FAT32 reserves cluster 2 for the root dir.
    nxt_cluster = 3 if fat_type == 32 else 2
    all_nodes: list[_Node] = []

    def alloc(node):
        nonlocal nxt_cluster
        node.cluster = nxt_cluster
        nxt_cluster += 1
        all_nodes.append(node)
        for c in node.children:
            alloc(c)

    for c in root.children:
        alloc(c)
    for node in all_nodes:
        if not node.is_dir:
            # one cluster per file in these fixtures (content < 512)
            assert len(node.content) <= bps, "fixture file too large"
    root_cluster = 2 if fat_type == 32 else 0
    if fat_type == 32:
        root.cluster = 2

    def dir_bytes(node: _Node) -> bytes:
        out = bytearray()
        for child in node.children:
            short11 = _short_name(child.name)
            # LFN needed when the display name differs from the 8.3 form.
            short_disp = short11.decode("ascii")
            base = short_disp[:8].rstrip()
            ext = short_disp[8:].rstrip()
            short_form = f"{base}.{ext}" if ext else base
            if child.name != short_form:
                for e in _lfn_entries(child.name, short11, child.bad_lfn):
                    out += e
            ent = bytearray(_dir_entry(
                short11, 0x10 if child.is_dir else 0x20,
                child.cluster if (child.is_dir or child.content) else 0,
                0 if child.is_dir else len(child.content),
                fat_type == 32))
            if child.deleted:
                ent[0] = 0xE5
            out += ent
        out += b"\x00" * 32
        return bytes(out)

    # FAT contents.
    fat = bytearray(fat_sectors * bps)
    eoc = {12: 0xFFF, 16: 0xFFFF, 32: 0x0FFFFFFF}[fat_type]

    def set_fat(cluster: int, value: int) -> None:
        if fat_type == 12:
            off = cluster + cluster // 2
            if cluster & 1:
                fat[off] = (fat[off] & 0x0F) | ((value << 4) & 0xF0)
                fat[off + 1] = (value >> 4) & 0xFF
            else:
                fat[off] = value & 0xFF
                fat[off + 1] = (fat[off + 1] & 0xF0) | ((value >> 8) & 0x0F)
        elif fat_type == 16:
            struct.pack_into("<H", fat, cluster * 2, value)
        else:
            struct.pack_into("<I", fat, cluster * 4, value)

    set_fat(0, eoc)
    set_fat(1, eoc)
    if fat_type == 32:
        set_fat(2, eoc)
    for node in all_nodes:
        if node.is_dir or node.content:
            set_fat(node.cluster, eoc)

    # Boot sector.
    bs = bytearray(bps)
    bs[0:3] = b"\xeb\x3c\x90"
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bs, 11, bps)
    bs[13] = spc
    struct.pack_into("<H", bs, 14, reserved)
    bs[16] = nfats
    struct.pack_into("<H", bs, 17, root_entries)
    struct.pack_into("<H", bs, 19, total_sectors if total_sectors < 65536 else 0)
    bs[21] = 0xF8
    struct.pack_into("<H", bs, 22, fat_sectors if fat_type != 32 else 0)
    struct.pack_into("<I", bs, 32, total_sectors if total_sectors >= 65536 else 0)
    if fat_type == 32:
        struct.pack_into("<I", bs, 36, fat_sectors)
        struct.pack_into("<I", bs, 44, 2)
        bs[71:82] = b"SYNTHVOL   "
        bs[82:90] = b"FAT32   "
    else:
        bs[43:54] = b"SYNTHVOL   "
        bs[54:62] = b"FAT16   " if fat_type == 16 else b"FAT12   "
    bs[510:512] = b"\x55\xaa"

    fd, tmp = tempfile.mkstemp(prefix=f"synth-fat{fat_type}-", suffix=".img")
    f = os.fdopen(fd, "wb")
    try:
        f.write(bytes(bs))
        f.seek(reserved * bps)
        f.write(bytes(fat))
        if fat_type != 32:
            f.seek((reserved + fat_sectors) * bps)
            f.write(dir_bytes(root))
        else:
            f.seek(first_data * bps)
            f.write(dir_bytes(root))
        for node in all_nodes:
            if node.is_dir:
                f.seek((first_data + (node.cluster - 2)) * bps)
                f.write(dir_bytes(node))
            elif node.content:
                f.seek((first_data + (node.cluster - 2)) * bps)
                f.write(node.content.ljust(bps, b"\x00"))
        f.truncate(total_sectors * bps)
    finally:
        f.close()
    return tmp
