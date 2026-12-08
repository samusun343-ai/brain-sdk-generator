"""pelink -- minimal PE linker for SHARP Brain WinCE guest binaries.

Written FRESH in this sandbox from the documented format in the old
sandbox's ``work/repo-notes/pe-link47.py`` + host-tools README (the
old pelink.py was deleted; this is a clean re-implementation of the
documented algorithm, not a copy of the deleted file).

Links ONE ELF32-ARM object (clang -target armv5te-none-eabi -marm
-fshort-wchar, ARM state) into a fixed-base WinCE PE matching the
stock Brain app profile (machine 0x01C2 ARMV4T, subsystem CE GUI 9,
imports by ordinal, one import descriptor per DLL).

Import ordinals come from the GENERATED kit's def files at runtime
(``--def-dir <kit>/def``) — never from a baked-in table.  The tool
source therefore contains no device-derived data: ordinals are read
from the kit the user generated from their own image.  All ``*.def``
files in the dir are read (``k.*.def`` kernel-mode variants are
skipped: they describe the same names as the user-mode DLL and
must never be imported).  A symbol present in coredll.def is
imported from coredll (the historical behaviour); a symbol present
in exactly one other DLL is imported from that DLL; a symbol
present in several non-coredll DLLs is ambiguous and the link
fails unless ``--dll-override NAME=DLL.dll`` names the DLL
(e.g. DPA_Create exists in both coredll.dll and commctrl.dll).

Usage: pelink.py OBJ OUT [--dll] [--entry SYM] [--exports A,B]
         [--base N] [--def-dir DIR] [--dll-override NAME=DLL ...]
Outputs: OUT, OUT.imports.json, OUT.map.json
"""

from __future__ import annotations

import json
import os
import struct
import sys

__all__ = ["link", "load_def_ordinals", "load_def_map", "main"]

SECT_ALIGN = 0x1000
FILE_ALIGN = 0x200


def load_def_ordinals(def_path: str) -> dict[str, int]:
    """name -> ordinal from a generated .def file.

    Lines are ``Name @ordinal`` (named) or ``Ordinal_N @ordinal
    NONAME`` (ordinal-only, skipped: they have no name to import by).
    Since round 25 a NONAME line can also carry a REAL name (an
    ordinal-only export whose name comes from the forwarder
    table, e.g. ``_cabs @1000 NONAME``): that name IS importable
    -- pelink always imports by ordinal (0x80000000 flag), so the
    loader resolves by ordinal and the name is only the linker's
    symbol. Only the ``Ordinal_N`` placeholder is skipped.
    """
    import re
    ordinals: dict[str, int] = {}
    with open(def_path, errors="replace") as f:
        in_exports = False
        for raw in f:
            line = raw.strip()
            if line == "EXPORTS":
                in_exports = True
                continue
            if not in_exports or not line or line.startswith(";"):
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[1].startswith("@"):
                try:
                    ordinal = int(parts[1][1:])
                except ValueError:
                    continue
                if "NONAME" not in parts:
                    ordinals[parts[0]] = ordinal
                elif not re.fullmatch(r"Ordinal_\d+", parts[0]):
                    ordinals[parts[0]] = ordinal
    return ordinals


def _def_dll_name(def_path: str) -> str:
    """DLL file name for a generated .def file.

    Prefers the ``; Path: \\Windows\\<name>.dll`` header comment
    (the exact on-device name, including case); falls back to the
    LIBRARY name + ".dll", then to the file stem + ".dll".
    coredll is spelled "COREDLL.dll": the historical pelink
    spelling, which the test2 boot proved the loader accepts.
    """
    lib = None
    with open(def_path, errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("; Path:"):
                tail = line.rsplit("\\", 1)[-1].strip()
                if tail.lower().endswith(".dll"):
                    if tail.lower() == "coredll.dll":
                        return "COREDLL.dll"
                    return tail
            elif line.startswith("LIBRARY"):
                parts = line.split()
                if len(parts) >= 2:
                    lib = parts[1]
            elif line == "EXPORTS":
                break
    if lib:
        name = lib + ".dll"
        if name.lower() == "coredll.dll":
            return "COREDLL.dll"
        return name
    stem = os.path.splitext(os.path.basename(def_path))[0] + ".dll"
    if stem.lower() == "coredll.dll":
        return "COREDLL.dll"
    return stem


def load_def_map(def_dir: str):
    """Map every importable name to its (DLL file, ordinal).

    Returns ``(resolved, per_dll, ambiguous)``:

    - ``resolved``: name -> (dll_file, ordinal).  coredll.def is
      read first and wins on collision (the historical single-DLL
      behaviour); any other DLL wins only when it is the sole
      non-coredll owner of the name.
    - ``per_dll``: dll_file -> {name: ordinal}, for overrides.
    - ``ambiguous``: name -> sorted [dll_file, ...] for names owned
      by more than one non-coredll DLL (a link of such a name fails
      unless the caller overrides it).

    ``k.*.def`` files are skipped: they are kernel-mode variants of
    the same DLLs and must never be imported by a user-mode PE.
    """
    import glob
    import re

    def_paths = sorted(glob.glob(os.path.join(def_dir, "*.def")))
    core = os.path.join(def_dir, "coredll.def")
    if core in def_paths:
        def_paths.remove(core)
        def_paths.insert(0, core)
    per_dll: dict[str, dict[str, int]] = {}
    owners: dict[str, set[str]] = {}
    for path in def_paths:
        if os.path.basename(path).startswith("k."):
            continue
        dll = _def_dll_name(path)
        ords = load_def_ordinals(path)
        per_dll.setdefault(dll, {}).update(ords)
        for name in ords:
            owners.setdefault(name, set()).add(dll)
    resolved: dict[str, tuple[str, int]] = {}
    for name, dlls in owners.items():
        if "COREDLL.dll" in dlls:
            resolved[name] = ("COREDLL.dll",
                              per_dll["COREDLL.dll"][name])
        elif len(dlls) == 1:
            dll = next(iter(dlls))
            resolved[name] = (dll, per_dll[dll][name])
        else:
            # Ambiguous: pick the alphabetically first DLL so the
            # map is total, but record it — link() refuses such a
            # name unless the caller overrides it.
            dll = sorted(dlls)[0]
            resolved[name] = (dll, per_dll[dll][name])
    ambiguous = {n: sorted(d) for n, d in owners.items()
                 if len(d) > 1 and "COREDLL.dll" not in d}
    return resolved, per_dll, ambiguous


def _align(v: int, a: int) -> int:
    return (v + a - 1) // a * a


def link(obj_path: str, out_path: str, dll: bool = False,
         entry_sym: str = "WinMain", export_names: list[str] | None = None,
         base: int = 0x10000, def_dir: str | None = None,
         dll_overrides: dict[str, str] | None = None) -> dict:
    """Link one ELF32-ARM object into a WinCE PE.  Returns the map dict.

    ``dll_overrides`` maps an import name to the DLL file it must be
    imported from (e.g. ``{"DPA_Create": "commctrl.dll"}``); it is
    required for names owned by several non-coredll DLLs and may be
    used to prefer a non-coredll owner over coredll.
    """
    export_names = export_names or []
    if def_dir is None:
        raise ValueError("--def-dir is required (ordinals come from the "
                         "generated kit, never from a baked-in table)")
    coredll_def = os.path.join(def_dir, "coredll.def")
    if not os.path.exists(coredll_def):
        raise ValueError(f"coredll.def not found in --def-dir {def_dir}")
    resolved, per_dll, ambiguous = load_def_map(def_dir)
    dll_overrides = dll_overrides or {}

    d = open(obj_path, "rb").read()
    if d[:4] != b"\x7fELF" or d[4] != 1:
        raise ValueError("not an ELF32 object")
    (e_shoff,) = struct.unpack_from("<I", d, 0x20)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x2E)
    secs = []
    for i in range(e_shnum):
        name, typ, flags, addr, offset, size, link, info, align_, entsize = \
            struct.unpack_from("<IIIIIIIIII", d, e_shoff + i * e_shentsize)
        secs.append(dict(name=name, typ=typ, flags=flags, offset=offset,
                         size=size, link=link, info=info, align=align_,
                         data=d[offset:offset + size]))
    shstr = secs[e_shstrndx]["data"]

    def shname(s):
        z = shstr.index(b"\0", s["name"])
        return shstr[s["name"]:z].decode()

    for s in secs:
        s["sname"] = shname(s)
    symsec = next(s for s in secs if s["typ"] == 2)
    strsec = secs[symsec["link"]]

    def strget(off):
        z = strsec["data"].index(b"\0", off)
        return strsec["data"][off:z].decode()

    syms = []
    for i in range(symsec["size"] // 16):
        name, value, size, info, other, shndx = struct.unpack_from(
            "<IIIBBH", symsec["data"], i * 16)
        syms.append(dict(name=strget(name) if name else "", value=value,
                         bind=info >> 4, typ=info & 0xF, shndx=shndx))
    sym_by_name = {s["name"]: s for s in syms if s["name"]}

    text_sec = next(s for s in secs if s["sname"] == ".text")
    ro_secs = [s for s in secs if s["sname"].startswith(".rodata")]
    data_sec = next((s for s in secs
                     if s["sname"] == ".data" and s["typ"] == 1), None)
    bss_sec = next((s for s in secs if s["sname"] == ".bss"), None)

    imports = [s["name"] for s in syms if s["shndx"] == 0 and s["name"]]
    imports = list(dict.fromkeys(imports))
    # Resolve each import to (DLL file, ordinal).  An explicit
    # override wins; otherwise coredll wins, then a sole owner;
    # an ambiguous name without an override fails the link.
    import_dll: dict[str, tuple[str, int]] = {}
    for f in imports:
        if f in dll_overrides:
            want = dll_overrides[f]
            if want not in per_dll or f not in per_dll[want]:
                raise ValueError(
                    f"dll-override {f}={want}: {want} has no export "
                    f"{f} in --def-dir {def_dir}")
            import_dll[f] = (want, per_dll[want][f])
            continue
        if f not in resolved:
            raise ValueError(
                f"no ordinal known for import {f} "
                f"(not in any .def under {def_dir})")
        if f in ambiguous:
            raise ValueError(
                f"ambiguous import {f}: owned by "
                f"{', '.join(ambiguous[f])} — pass "
                f"--dll-override {f}=<DLL.dll> to choose")
        import_dll[f] = resolved[f]
    # Group imports by DLL, coredll first then alphabetical.  A
    # coredll-only link keeps the exact historical .idata layout.
    dll_groups: list[tuple[str, list[str]]] = []
    seen_dll: dict[str, list[str]] = {}
    for f in imports:
        _dllname = import_dll[f][0]
        if _dllname not in seen_dll:
            seen_dll[_dllname] = []
            dll_groups.append((_dllname, seen_dll[_dllname]))
        seen_dll[_dllname].append(f)
    dll_groups.sort(key=lambda g: (0, "") if g[0].lower() == "coredll.dll"
                    else (1, g[0].lower()))

    text_data = bytearray(text_sec["data"])
    thunk_size = len(imports) * 16

    # ---- RVA layout ----
    rva = SECT_ALIGN

    def place(size):
        nonlocal rva
        r = rva
        rva += _align(max(size, 1), SECT_ALIGN)
        return r

    text_rva = place(len(text_data) + thunk_size)
    ro_off: dict[int, int] = {}
    blob = bytearray()
    for s in ro_secs:
        while len(blob) % 4:
            blob += b"\0"
        ro_off[secs.index(s)] = len(blob)
        blob += s["data"]
    rodata_rva = place(len(blob)) if ro_secs else None
    # .data (initialised) followed virtually by .bss.  The RVA span
    # reserved MUST cover data+bss, or later sections land inside the
    # .data virtual range and the loader maps them over each other.
    data_blob = bytearray(data_sec["data"]) if data_sec else bytearray()
    bss_size = bss_sec["size"] if bss_sec else 0
    # BSS must start on its own alignment (the .o's .bss sh_addralign,
    # 4 here): an unaligned BSS start misaligns every BSS symbol, and
    # the ARMv5 CPU faults (Data Abort, FAR unset) on the first DWORD
    # access to one -- e.g. round-23 handlemap putc2's ldr r0,[g_len]
    # with g_len at VA % 4 == 2 (data_blob 0x19e). The .rodata blob
    # above already pads to 4 for the same reason; .data/.bss did not.
    bss_align = max(bss_sec["align"], 1) if bss_sec else 1
    data_vsize = _align(len(data_blob), bss_align) + bss_size
    data_rva = place(data_vsize) if (data_sec or bss_sec) else None
    # ---- .idata (one import descriptor per DLL) ----
    n_dll = len(dll_groups)
    idata_rva = rva
    desc_rva = idata_rva
    p = desc_rva + 20 * (n_dll + 1)
    group_rvas: list[tuple[str, int, int, int]] = []
    for _dll, gsyms in dll_groups:
        ilt_rva = p
        p += 4 * (len(gsyms) + 1)
        iat_rva = p
        p += 4 * (len(gsyms) + 1)
        name_rva = p
        p += len(_dll.encode()) + 1
        # Pad the name to a 4-byte boundary, not 2: the NEXT group's
        # ILT/IAT are DWORD arrays and the CE loader reads them with
        # DWORD loads (resolver coredll+0x289b4). A 2-byte pad left a
        # following group at RVA % 4 == 2 whenever this DLL's
        # name+NUL is odd-length (any 12-char DLL name); on the Brain
        # (alignment checking on) that faults with a Data Abort at
        # load and the process never reaches WinMain (Round-5
        # bisection B1/B4/B8).
        if p % 4:
            p += 4 - (p % 4)
        group_rvas.append((_dll, ilt_rva, iat_rva, name_rva))
    idata_size = p - idata_rva
    rva += _align(idata_size, SECT_ALIGN)
    # .edata (DLL exports)
    edata_rva = edata_size = 0
    exp_syms = []
    if export_names:
        for nm in export_names:
            if nm not in sym_by_name or sym_by_name[nm]["shndx"] == 0:
                raise ValueError(f"export {nm} not defined")
            exp_syms.append(nm)
        ne = len(exp_syms)
        edata_rva = rva
        q = edata_rva + 40 + 8 * ne + 2 * ne
        dllnm = os.path.basename(out_path).encode() + b"\0"
        q += len(dllnm)
        for nm in exp_syms:
            q += len(nm.encode()) + 1
        edata_size = q - edata_rva
        rva += _align(edata_size, SECT_ALIGN)
    size_of_image = rva

    sec_rva = {secs.index(text_sec): text_rva}
    for idx, off in ro_off.items():
        sec_rva[idx] = rodata_rva + off
    if data_sec is not None:
        sec_rva[secs.index(data_sec)] = data_rva
    if bss_sec is not None:
        sec_rva[secs.index(bss_sec)] = (data_rva + _align(len(data_blob), bss_align)) \
            if data_rva else None

    # ---- symbol resolution ----
    thunk_va: dict[str, int] = {}
    tp = text_rva + len(text_data)
    if tp % 4:
        tp += 4 - (tp % 4)
    for f in imports:
        thunk_va[f] = tp
        tp += 16
    iat_va: dict[str, int] = {}
    for _dll, _ilt, _iat, _name in group_rvas:
        for _i, _f in enumerate(seen_dll[_dll]):
            iat_va[_f] = _iat + 4 * _i

    def sym_va(s):
        if s["shndx"] == 0:
            return base + thunk_va[s["name"]]
        if s["typ"] == 3:
            return base + sec_rva[s["shndx"]]
        return base + sec_rva[s["shndx"]] + s["value"]

    # ---- relocations; record ABS32 sites for the .reloc section ----
    reloc_sites: list[int] = []

    def apply_relocs(sec_indices, buf, buf_rva, is_text):
        for s in secs:
            if s["typ"] != 9:
                continue
            tgt_idx = s["info"]
            if tgt_idx not in sec_indices:
                continue
            base_off = 0
            if not is_text and tgt_idx in ro_off:
                base_off = ro_off[tgt_idx]
            for j in range(s["size"] // 8):
                off, inf = struct.unpack_from("<II", s["data"], j * 8)
                sym, typ = syms[inf >> 8], inf & 0xFF
                S = sym_va(sym)
                site_rva = buf_rva + base_off + off
                if typ == 2:  # R_ARM_ABS32
                    (a,) = struct.unpack_from("<I", buf, base_off + off)
                    struct.pack_into("<I", buf, base_off + off,
                                     (S + a) & 0xFFFFFFFF)
                    reloc_sites.append(site_rva)
                elif typ in (28, 29) and is_text:  # R_ARM_CALL / JUMP24
                    (w,) = struct.unpack_from("<I", buf, base_off + off)
                    imm = w & 0xFFFFFF
                    if imm & 0x800000:
                        imm -= 1 << 24
                    A = (imm << 2) + 8
                    P = base + site_rva
                    newimm = ((S + A - P) - 8) >> 2
                    if ((S + A - P) - 8) % 4 != 0 or not \
                            (-(1 << 23) <= newimm < (1 << 23)):
                        raise ValueError(
                            f"CALL reloc out of range for {sym['name']}")
                    struct.pack_into("<I", buf, base_off + off,
                                     (w & 0xFF000000) | (newimm & 0xFFFFFF))
                else:
                    raise ValueError(
                        f"unhandled reloc type {typ} at {off:#x}")

    text_sec_idx = secs.index(text_sec)
    apply_relocs({text_sec_idx}, text_data, text_rva, True)
    if ro_secs:
        apply_relocs(set(ro_off.keys()), blob, rodata_rva, False)
    if data_sec is not None:
        apply_relocs({secs.index(data_sec)}, data_blob, data_rva, False)

    # Thunks appended to .text.  Each thunk's 4th word is an absolute
    # IAT address: it MUST be recorded as a base-relocation site, or a
    # DLL loaded away from its preferred base calls through garbage.
    if len(text_data) % 4:
        text_data += b"\0" * (4 - len(text_data) % 4)
    thunk_bytes = bytearray()
    for f in imports:
        reloc_sites.append(thunk_va[f] + 12)
        thunk_bytes += struct.pack("<IIII", 0xE59FC004, 0xE59CC000,
                                   0xE12FFF1C, base + iat_va[f])
    pad_to = thunk_va[imports[0]] - text_rva if imports else len(text_data)
    text_full = bytes(text_data).ljust(pad_to, b"\0") + bytes(thunk_bytes)

    # ---- .idata ----
    idata = bytearray()
    for _dll, ilt_rva, iat_rva, name_rva in group_rvas:
        idata += struct.pack("<IIIII", ilt_rva, 0, 0, name_rva, iat_rva)
    idata += b"\0" * 20
    for _dll, ilt_rva, iat_rva, name_rva in group_rvas:
        gsyms = seen_dll[_dll]
        ilt = b"".join(struct.pack("<I", 0x80000000 | import_dll[f][1])
                       for f in gsyms) + b"\0\0\0\0"
        idata += ilt
        idata += ilt
        idata += _dll.encode() + b"\0"
        # Keep in step with the layout phase above: pad the name to a
        # 4-byte boundary so the next group's ILT/IAT stay DWORD-aligned.
        while len(idata) % 4:
            idata += b"\0"
    assert len(idata) == idata_size

    # ---- .edata ----
    edata = bytearray()
    if export_names:
        ne = len(exp_syms)
        eat_rva = edata_rva + 40
        enpt_rva = eat_rva + 4 * ne
        eot_rva = enpt_rva + 4 * ne
        names_rva = eot_rva + 2 * ne
        dllnm = os.path.basename(out_path).encode() + b"\0"
        edata += struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, names_rva, 1,
                             ne, ne, eat_rva, enpt_rva, eot_rva)
        name_ptrs = []
        cur = names_rva + len(dllnm)
        for nm in exp_syms:
            name_ptrs.append(cur)
            cur += len(nm.encode()) + 1
        for nm in exp_syms:
            s = sym_by_name[nm]
            edata += struct.pack("<I", sec_rva[s["shndx"]] + s["value"])
        for ptr in name_ptrs:
            edata += struct.pack("<I", ptr)
        for k in range(ne):
            edata += struct.pack("<H", k)
        edata += dllnm
        for nm in exp_syms:
            edata += nm.encode() + b"\0"
        assert len(edata) == edata_size, (len(edata), edata_size)

    # ---- .reloc ----
    reloc = bytearray()
    reloc_rva = 0
    if reloc_sites:
        reloc_rva = rva
        sites = sorted(set(reloc_sites))
        pages: dict[int, list[int]] = {}
        for s_ in sites:
            pages.setdefault(s_ & ~0xFFF, []).append(s_ & 0xFFF)
        for page, offs in sorted(pages.items()):
            entries = sorted(offs)
            pad = len(entries) % 2  # pad entry must be type 0 (ABSOLUTE)
            reloc += struct.pack("<II", page, 8 + 2 * (len(entries) + pad))
            for o_ in entries:
                reloc += struct.pack("<H", (3 << 12) | o_)  # HIGHLOW
            if pad:
                reloc += struct.pack("<H", 0)  # ABSOLUTE: no-op padding
        rva += _align(len(reloc), SECT_ALIGN)
        size_of_image = rva

    # ---- headers ----
    esym = sym_by_name[entry_sym]
    entry_rva = sec_rva[esym["shndx"]] + esym["value"]
    if entry_rva % 2 != 0:
        raise ValueError("entry point is not ARM-state (compile -marm)")
    out_secs = [(b".text", text_rva, len(text_full), 0x60500020)]
    if ro_secs:
        out_secs.append((b".rdata", rodata_rva, len(blob), 0x40300040))
    if data_rva is not None:
        out_secs.append((b".data", data_rva, data_vsize, 0xC0300080))
    out_secs.append((b".idata", idata_rva, idata_size, 0xC0300040))
    if export_names:
        out_secs.append((b".edata", edata_rva, edata_size, 0x40300040))
    if reloc_rva:
        out_secs.append((b".reloc", reloc_rva, len(reloc), 0x42000040))

    chars = 0x2103 if dll else 0x103
    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\0\0"
    coff = struct.pack("<HHIIIHH", 0x01C2, len(out_secs), 0, 0, 0, 224,
                       chars)
    hdr[0x84:0x84 + 20] = coff
    o = 0x84 + 20
    code_size = len(text_full)
    init_data = (len(blob) if ro_secs else 0) + idata_size + edata_size \
        + len(data_blob)
    opt = struct.pack("<HBB" + "I" * 9 + "H" * 6 + "I" * 4 + "H" * 2
                      + "I" * 6,
                      0x10B, 11, 1, code_size, init_data, data_vsize,
                      entry_rva, text_rva, rodata_rva or idata_rva,
                      base, SECT_ALIGN, FILE_ALIGN,
                      4, 0, 0, 0, 6, 0, 0, size_of_image, 0x400, 0, 9, 0,
                      0x10000, 0x1000, 0x100000, 0x1000, 0, 16)
    assert len(opt) == 96, len(opt)
    hdr[o:o + 96] = opt
    dd = o + 96
    if export_names:
        struct.pack_into("<II", hdr, dd + 0, edata_rva, edata_size)
    struct.pack_into("<II", hdr, dd + 8, idata_rva,
                     20 * (len(dll_groups) + 1))
    if reloc_rva:
        struct.pack_into("<II", hdr, dd + 40, reloc_rva, len(reloc))
    sp = dd + 128
    file_off = 0x400
    rawmap = {text_rva: text_full, idata_rva: bytes(idata)}
    if ro_secs:
        rawmap[rodata_rva] = bytes(blob)
    if data_rva is not None:
        # BSS-only .data: emit real zero bytes — a zero raw size with
        # a nonzero PointerToRawData that aliases the next section's
        # raw data confuses the CE loader.
        rawmap[data_rva] = bytes(data_blob) if data_blob \
            else bytes(data_vsize)
    if export_names:
        rawmap[edata_rva] = bytes(edata)
    if reloc_rva:
        rawmap[reloc_rva] = bytes(reloc)
    sec_blobs = []
    for nm, vrva, vsz, ch in out_secs:
        raw = rawmap[vrva]
        rawsz = _align(len(raw), FILE_ALIGN)
        hdr[sp:sp + 40] = struct.pack("<8sIIIIIIHHI",
                                      nm.ljust(8, b"\0"), vsz, vrva,
                                      rawsz, file_off, 0, 0, 0, 0, ch)
        sec_blobs.append((file_off, raw, rawsz))
        file_off += rawsz
        sp += 40
    out = bytearray(hdr)
    for foff, raw, rawsz in sec_blobs:
        assert len(out) <= foff
        out += b"\0" * (foff - len(out))
        out += raw
        out += b"\0" * (rawsz - len(raw))
    with open(out_path, "wb") as f:
        f.write(bytes(out))
    json.dump({f: hex(base + thunk_va[f]) for f in imports},
              open(out_path + ".imports.json", "w"), indent=1)
    map_info = {"entry": hex(base + entry_rva), "entry_sym": entry_sym,
                "base": hex(base), "dll": dll, "exports": export_names,
                "text_rva": hex(text_rva),
                "size_of_image": hex(size_of_image),
                "reloc_sites": len(set(reloc_sites)),
                "import_dlls": {f: [import_dll[f][0], import_dll[f][1]]
                                for f in imports}}
    json.dump(map_info, open(out_path + ".map.json", "w"), indent=1)
    print(f"wrote {out_path}: {len(out)} bytes, "
          f"entry={hex(base + entry_rva)}, imports={len(imports)}, "
          f"exports={len(export_names)}, "
          f"relocs={len(set(reloc_sites))}")
    return map_info


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(
        description="Link one ELF32-ARM object into a WinCE PE.")
    ap.add_argument("obj")
    ap.add_argument("out")
    ap.add_argument("--dll", action="store_true")
    ap.add_argument("--entry", default="WinMain")
    ap.add_argument("--exports", default="")
    ap.add_argument("--base", default="0x10000")
    ap.add_argument("--def-dir", required=True,
                    help="generated kit def/ dir (ordinals source)")
    ap.add_argument("--dll-override", action="append", default=[],
                    metavar="NAME=DLL.dll",
                    help="import NAME from DLL.dll instead of the "
                         "default owner (repeatable)")
    args = ap.parse_args(argv)
    overrides: dict[str, str] = {}
    for item in args.dll_override:
        if "=" not in item:
            ap.error(f"--dll-override expects NAME=DLL.dll, got {item!r}")
        name, dllname = item.split("=", 1)
        overrides[name] = dllname
    link(args.obj, args.out, dll=args.dll, entry_sym=args.entry,
         export_names=[e for e in args.exports.split(",") if e],
         base=int(args.base, 0), def_dir=args.def_dir,
         dll_overrides=overrides)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
