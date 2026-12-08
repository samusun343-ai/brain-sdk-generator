"""Signature inference engine for the Windows CE Firmware / ROM Analyzer.

Heavy host-side analysis (DESIGN.md SS1, SS6.1-SS6.3). For EVERY real
export of every module the engine collects evidence from:

  a. the exported function's OWN code (prologue, stack-frame layout,
     register usage, return-value behaviour; ARM APCS: r0-r3 args,
     stack args, lr);
  b. CALL-SITE analysis across ALL modules (argument setup at every
     BL/BLX to the export, via import tables, IAT-literal loads and
     import thunks; argument count/types converged from many sites);
  c. return-value usage at call sites (checked against NULL? used as
     a pointer? stored? returned?);
  d. strings/constants and debug remnants (PDB paths, CodeView);
  e. cross-module consistency (one signature per export; split
     call-site votes are flagged, never silently averaged away).

There is no dictionary in this tool (user decision 2026-12-05:
the dictionary is dropped; the tool's purpose is device truth, not
documentation fidelity). Every signature is inferred from code
evidence or unknown. A wrong prototype that compiles is worse than
an honestly-marked ``unknown``: weak evidence yields low confidence
or ``unknown``, never a guess presented as fact.

Output (work/inference/inference.json):
  {module_lower: {key: {prototype, sig_source, sig_confidence,
                        sig_evidence}}}
where key is the export name or ``Ordinal_N``. Only REAL exports
(non-zero EAT slots; holes excluded by formats/pe.py) appear.

Per-module derived evidence is cached under work/inference/cache/
(keyed by SHA-256 of the module PE bytes) so a re-run does not redo
disassembly. The cache holds derived evidence only, never raw
disassembly listings.

CLEAN-SOURCE RULE: this module contains analysis logic only. No
export lists, names, hashes or binary fragments from any device
image are baked in. No external reference data is loaded: every
signature comes from the image under analysis.

Synthetic fixtures only in tests (see tests/test_infer.py).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pickle
import re
import struct
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs
except ImportError:  # pragma: no cover - capstone is a hard dependency
    Cs = None  # type: ignore

from wince_analyzer.formats.pdata import PdataResult, parse_pdata
from wince_analyzer.extract import callsite_setup
from wince_analyzer.formats.pe import PEFile, parse_pe

__all__ = [
    "load_resolutions",
    "parse_prototype",
    "infer_signatures",
    "analyze_module",
    "run_inference",
    "register_part",
    "callsite_register_agrees",
    # Round 6 (P1-P7) rules (see work/inference/round6-p1p7-report.md).
    "apcs_total_argc",
    "classify_wrapper_shape",
    "tools_evidence_admissible",
    "unsupported_ir_read_tags",
    "round6_record_correction",
    # Round 7: same-name twin transfer (see
    # work/inference/round6-zero-clue-report.md §2/§11.1 and
    # work/inference/round7-final8-report.md).
    "apply_twin_transfer_rule",
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Types the SDK generator's wince_types.h is expected to provide.
# Inferred prototypes use only the INFERRED_TYPES subset
# below; anything else an inferred prototype needs is reported in
# needed-types.txt.
BASIC_TYPES = {
    "void", "int", "char", "short", "long", "unsigned", "float", "double",
    "BYTE", "WORD", "DWORD", "UINT", "INT", "LONG", "ULONG", "BOOL",
    "HANDLE", "HMODULE", "HWND", "HDC", "HBITMAP", "HBRUSH", "HCURSOR",
    "HFONT", "HGDIOBJ", "HGLOBAL", "HICON", "HMENU", "HPEN", "HLOCAL",
    "HIMAGELIST", "HPROPSHEETPAGE", "HINTERNET", "HRESULT", "ATOM",
    "COLORREF", "DWORD_PTR", "FARPROC", "LPVOID", "LPCVOID", "LPSTR",
    "LPCSTR", "LPWSTR", "LPCWSTR", "LPBYTE", "LPWORD", "LPDWORD",
    "LPINT", "LPLONG", "LPUINT", "LPBOOL", "LPHANDLE", "LPARAM",
    "WPARAM", "LRESULT", "PVOID", "PSTR", "PCSTR", "PWSTR", "PCWSTR",
    "PDWORD", "PBYTE", "PLONG", "PULONG", "PUINT", "PHANDLE",
    "LPSECURITY_ATTRIBUTES", "LPOVERLAPPED", "LPSTARTUPINFOW",
    "LPPROCESS_INFORMATION", "LPWIN32_FIND_DATAW", "LPFILETIME",
    "LPBY_HANDLE_FILE_INFORMATION", "PULARGE_INTEGER", "LPTHREAD_START_ROUTINE",
    "LPITEMIDLIST", "INTERNET_STATUS_CALLBACK", "FILETIME", "SYSTEMTIME",
}
INFERRED_TYPES = {"void", "DWORD", "BOOL", "LPVOID", "LPCVOID", "LPCWSTR",
                  "LPCSTR", "LPWSTR", "LPSTR", "HANDLE", "int", "UINT",
                  "LONG", "FARPROC"}

# Return types that are pointer/handle-like: a generic DWORD inference
# does not conflict with these in a comparison (DWORD is the
# placeholder for "some 32-bit value", not a claim about the type).
POINTER_LIKE = {
    "HANDLE", "HMODULE", "HWND", "HDC", "HBITMAP", "HBRUSH", "HCURSOR",
    "HFONT", "HGDIOBJ", "HGLOBAL", "HICON", "HMENU", "HPEN", "HLOCAL",
    "HIMAGELIST", "HPROPSHEETPAGE", "HINTERNET", "LPVOID", "LPCVOID",
    "LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR", "LPBYTE", "LPWORD",
    "LPDWORD", "LPINT", "LPLONG", "LPUINT", "LPBOOL", "LPHANDLE",
    "LPSECURITY_ATTRIBUTES", "LPOVERLAPPED", "LPSTARTUPINFOW",
    "LPPROCESS_INFORMATION", "LPWIN32_FIND_DATAW", "LPFILETIME",
    "LPBY_HANDLE_FILE_INFORMATION", "PULARGE_INTEGER",
    "LPTHREAD_START_ROUTINE", "LPITEMIDLIST", "PVOID", "PSTR", "PCSTR",
    "PWSTR", "PCWSTR", "PDWORD", "PBYTE", "PLONG", "PULONG", "PUINT",
    "PHANDLE", "FARPROC", "LPITEMIDLIST",
}

REG_RE = re.compile(r"\br([0-9]|1[0-5])\b")
IMM_RE = re.compile(r"#(-?0x[0-9a-fA-F]+|-?\d+)")

# ARM condition codes (capstone appends them: moveq, bleq, blxne, ...).
_COND_CODES = {"eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs",
               "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"}
_BASE_OPS = {
    "b", "bl", "blx", "bx", "mov", "mvn", "ldr", "str", "ldrb", "strb",
    "ldrh", "strh", "ldrsb", "ldrsh", "add", "sub", "adc", "sbc", "rsc",
    "rsb", "and", "orr", "eor", "bic", "cmp", "cmn", "tst", "teq", "mul",
    "mla", "umull", "smull", "lsl", "lsr", "asr", "ror", "adr", "ldm",
    "stm", "ldmia", "ldmfd", "ldmdb", "ldmib", "ldmda", "stmia", "stmfd",
    "stmdb", "stmib", "stmda", "push", "pop", "nop", "clz", "swp", "mcr",
    "mrc", "cdp", "smlal", "smull", "umlal", "smlabb", "qadd", "bkpt",
}


def _base_mnemonic(mnemonic: str) -> str:
    """Strip an ARM condition-code suffix: moveq->mov, bleq->bl."""
    if len(mnemonic) > 2 and mnemonic[-2:] in _COND_CODES \
            and mnemonic[:-2] in _BASE_OPS:
        return mnemonic[:-2]
    return mnemonic


# ---------------------------------------------------------------------------
# Small PE helpers (built on formats/pe.py's PEFile; not a second parser)
# ---------------------------------------------------------------------------


def _export_key(exp) -> str:
    """inference.json key for an export: its name, or Ordinal_N."""
    return exp.name if exp.name else f"Ordinal_{exp.ordinal}"


def _rva_to_off(pe: PEFile, rva: int):
    return pe.rva_to_offset(rva)


def _read_u32(pe: PEFile, data: bytes, rva: int):
    off = _rva_to_off(pe, rva)
    if off is None or off + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, off)[0]


def _section_containing(pe: PEFile, rva: int):
    for s in pe.sections:
        span = max(s.raw_size, s.virtual_size)
        if s.virtual_address <= rva < s.virtual_address + span:
            return s
    return None


def _string_at_rva(pe: PEFile, data: bytes, rva: int):
    """("utf16"|"ascii", text) for a string literal at an RVA, else None."""
    off = _rva_to_off(pe, rva)
    if off is None:
        return None
    raw = data[off:off + 256]
    if len(raw) >= 6 and raw[1] == 0 and raw[3] == 0:
        chars = []
        for i in range(0, len(raw) - 1, 2):
            lo, hi = raw[i], raw[i + 1]
            if hi == 0 and 0x20 <= lo < 0x7F:
                chars.append(chr(lo))
            else:
                break
        if len(chars) >= 3:
            return ("utf16", "".join(chars))
    end = raw.find(b"\x00")
    if end >= 3:
        try:
            txt = raw[:end].decode("ascii")
        except UnicodeDecodeError:
            return None
        if all(0x20 <= ord(c) < 0x7F for c in txt):
            return ("ascii", txt)
    return None


def _pdata_functions(pe: PEFile, data: bytes,
                     module_name: str | None = None) -> PdataResult:
    """Function boundaries from the ARM .pdata exception directory.

    Returns the parsed directory (see formats/pdata.py): per-function
    start RVA, EXACT end RVA and ARM/Thumb mode, plus an enclosing()
    lookup. BeginAddress is VA-form (image_base + RVA) in every ROM
    module; kernel.dll's directory is corrupt and is excluded by
    the reader. Callers use result.scan_bounds() so a length-0
    entry (no usable end) falls back to the next-start bound.
    """
    return parse_pdata(pe, data, module_name=module_name)


def _pdb_path_from_blob(blob: bytes):
    """PDB path from an RSDS/NB10 debug-data blob, or None."""
    if blob[:4] == b"RSDS" and len(blob) > 24:
        end = blob.find(b"\x00", 24)
        if end > 24:
            return blob[24:end].decode("ascii", "replace")
    elif blob[:4] == b"NB10" and len(blob) > 16:
        end = blob.find(b"\x00", 16)
        if end > 16:
            return blob[16:end].decode("ascii", "replace")
    return None


def _debug_pdb(pe: PEFile, data: bytes):
    """PDB path from the CodeView debug directory, or None.

    Resolved via AddressOfRawData (RVA) first: in reconstructed PEs
    (ROM modules rebuilt from the image) PointerToRawData is stale
    -- often 0 -- so the old raw-offset read missed 128 of 151 ROM
    modules. PointerToRawData is kept as a fallback for PEs whose
    section table cannot map the RVA.
    """
    if len(pe.data_directories) <= 6:
        return None
    dr, ds = pe.data_directories[6]
    if dr == 0 or ds == 0:
        return None
    pos = _rva_to_off(pe, dr)
    if pos is None:
        return None
    for i in range(ds // 28):
        off = pos + i * 28
        if off + 28 > len(data):
            break
        (_c, _ts, _maj, _min, dtype, size_data, addr_raw, ptr_data) = \
            struct.unpack_from("<IIHHIIII", data, off)
        if dtype != 2 or size_data < 4:
            continue
        blob_off = _rva_to_off(pe, addr_raw)
        if blob_off is not None and blob_off + size_data <= len(data):
            path = _pdb_path_from_blob(data[blob_off:blob_off + size_data])
            if path:
                return path
        if ptr_data + size_data <= len(data):
            path = _pdb_path_from_blob(data[ptr_data:ptr_data + size_data])
            if path:
                return path
    return None


def _import_iat_map(pe: PEFile, data: bytes):
    """Map IAT-slot RVA -> (dll_lower, name or None, ordinal or None).

    Re-walks the import directory to recover the IAT RVAs (PEFile's
    Import records do not carry them).
    """
    out = {}
    if len(pe.data_directories) <= 1:
        return out
    ir, _ = pe.data_directories[1]
    if ir == 0:
        return out
    pos = _rva_to_off(pe, ir)
    if pos is None:
        return out
    while pos + 20 <= len(data):
        ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", data, pos)
        pos += 20
        if ilt_rva == 0 and iat_rva == 0 and name_rva == 0:
            break
        dll = ""
        try:
            dll = pe.read_cstring_at_rva(data, name_rva)
        except Exception:
            continue
        slot = 0
        while slot < 100000:
            thunk = _read_u32(pe, data, ilt_rva + slot * 4)
            if thunk is None or thunk == 0:
                break
            if thunk & 0x80000000:
                out[iat_rva + slot * 4] = (dll.lower(), None, thunk & 0xFFFF)
            else:
                off = _rva_to_off(pe, thunk)
                name = None
                if off is not None and off + 2 <= len(data):
                    end = data.find(b"\x00", off + 2, off + 258)
                    if end > off + 2:
                        name = data[off + 2:end].decode("ascii", "replace")
                out[iat_rva + slot * 4] = (dll.lower(), name, None)
            slot += 1
    return out


# ---------------------------------------------------------------------------
# Prototype parsing
# ---------------------------------------------------------------------------

def load_resolutions(path: str | None) -> dict[tuple[str, str], dict]:
    """Load per-case resolutions:
    {dll_lower: {name: {"resolution": "inferred", "reason": ...}}}.
    Applied after infer_signatures(); a resolution records a human
    per-case judgment, never a silent relabel. Only "inferred" is
    meaningful anymore (keep the engine's form): the "documented" /
    "conflict" resolutions were dictionary-based and are retired
    with the dictionary (2026-12-05); such entries are ignored."""
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    out: dict[tuple[str, str], dict] = {}
    for dll, names in raw.items():
        if not isinstance(names, dict):
            continue
        for name, rec in names.items():
            if isinstance(rec, dict) and rec.get("resolution"):
                out[(str(dll).lower(), name)] = rec
    return out


def _split_params(inner: str) -> list[str]:
    parts, depth, cur = [], 0, ""
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def parse_prototype(proto: str):
    """Parse 'RET Name(T1 a1, T2 a2)' -> (ret, [param types], argc).

    Returns (None, [], None) when unparseable. 'void' param list
    means 0 args. A function-pointer parameter keeps its full text
    as one parameter.
    """
    m = re.match(r"\s*(.+?)\s+(\*?\w+)\s*\((.*)\)\s*$", proto.strip(), re.S)
    if not m:
        return None, [], None
    ret = re.sub(r"\s+", " ", m.group(1).strip())
    name_token = m.group(2)
    if name_token.startswith("*"):
        # Pointer return with the '*' glued to the name, e.g.
        # "struct hostent *gethostbyname(...)": the '*' belongs to
        # the return type.
        ret = (ret + " *").strip()
    inner = m.group(3).strip()
    if inner == "" or inner == "void":
        return ret, [], 0
    params = _split_params(inner)
    types = []
    for p in params:
        p = p.strip()
        if p in ("...",):
            types.append("...")
            continue
        # Type is everything except the trailing identifier (and any
        # array / pointer declarator attached to the name).
        mm = re.match(r"^(.*?)\s*(?:\*\s*)?([A-Za-z_]\w*)(\s*\[[^\]]*\])?\s*$", p)
        if mm and mm.group(1).strip():
            t = re.sub(r"\s+", " ", mm.group(1).strip())
            # A trailing '*' belongs to the type, not the name.
            if "*" in p and not t.endswith("*"):
                t = (t + " *").strip()
            types.append(t)
        else:
            types.append(p)
    return ret, types, len(types)


def _norm_type(t: str) -> str:
    t = re.sub(r"\bconst\b", "", t)
    return re.sub(r"\s+", " ", t).strip().rstrip("*").strip()


# By-value types that occupy TWO argument DWORDs (two ARM registers
# / 8 stack bytes) under APCS: 64-bit scalars. Pointers are always
# one DWORD. A parameter count is NOT the argument DWORD count when
# a parameter is one of these: e.g. VarBoolFromCy has 2 parameters
# (CY, VARIANT_BOOL *) but 3 DWORDs (CY in r0-r1, the pointer in r2).
# Comparing a parameter count against the code's DWORD count
# manufactured disagreements for every Var* function taking a
# DOUBLE / CY / DATE by value.
_EIGHT_BYTE_TYPES = {
    "double", "DOUBLE", "CY", "DATE", "LONGLONG", "ULONGLONG",
    "__int64", "LARGE_INTEGER", "ULARGE_INTEGER", "long long",
    "unsigned long long",
}


def _dword_count(types: list[str]) -> int:
    """Argument DWORDs for a parameter-type list."""
    n = 0
    for t in types:
        if t == "...":
            continue  # varargs marker: no fixed argument
        if "*" in t:
            n += 1
            continue
        base = _norm_type(t).replace("struct ", "").strip()
        n += 2 if base in _EIGHT_BYTE_TYPES else 1
    return n


def _ret_class(t: str) -> str:
    """Coarse return-type class for prototype comparison."""
    raw = t.strip()
    if raw == "void":
        return "void"
    if raw.endswith("*"):
        return "ptr"  # e.g. "struct hostent *", "char *", "LPVOID"
    t = _norm_type(t)
    if t in POINTER_LIKE:
        return "ptr"
    return "int"


def _ret_compatible(inferred_ret, ref_ret: str) -> bool:
    """Reference return agrees with the inference.

    An UNKNOWN inferred return (None) never conflicts. Otherwise
    comparison is by coarse class: a pointer-like inference
    (LPVOID) agrees with a pointer-like reference type (HANDLE,
    HWND, ...), an integer-like inference (DWORD) agrees with an
    integer-like reference type (BOOL, LONG, HRESULT, ...). Only
    a cross-class disagreement (void vs non-void, pointer vs
    integer) is a real disagreement.
    """
    if inferred_ret is None:
        return True
    return _ret_class(inferred_ret) == _ret_class(ref_ret)


# ---------------------------------------------------------------------------
# Disassembly evidence
# ---------------------------------------------------------------------------

@dataclass
class OwnCode:
    argc_reg: int | None = None      # args in r0-r3 (read-before-write)
    argc_stack: int = 0              # stack args beyond r0-r3
    argc: int | None = None          # total (reg + stack) if known
    is_thunk: bool = False
    thunk_kind: str = ""             # "iat" | "kernel" | ""
    returns_value: bool = False      # r0 written before return
    returns_boolish: bool = False    # r0 set to 0/1 constants
    returns_ptr: bool = False        # r0 set from a load/address
    saw_return: bool = False         # reached bx lr / pop {.., pc}
    frame_bytes: int = 0
    n_insns: int = 0
    # Register args used as a load/store BASE while still holding
    # the incoming value (rule R2b): a base register holds an
    # address by construction. Only the base register counts, never
    # an index register (an index can be a plain integer, e.g. an
    # array subscript scaled into an address computation).
    arg_deref: list = field(default_factory=list)
    # Stack-arg slot indices (0-based from [sp,#0] at entry) whose
    # loaded value is used as a load/store base (rule R2b).
    stack_ptr: list = field(default_factory=list)
    # --- Round 6 (P1-P7) fields. ---
    # Registers read before any write (the RBW set itself, not just
    # its max: P7 needs to know WHICH registers were read).
    rbw_regs: list = field(default_factory=list)
    # Single-`b` tail-call alias (P4): the body is one unconditional
    # branch leaving the function; alias_target_va is its target.
    is_tailcall_alias: bool = False
    alias_target_va: int | None = None
    # Small body that reads no args and returns (P1 stub class).
    is_stub: bool = False
    # Wrapper class (P1): "thunk" | "tailcall-alias" | "stub" | "none".
    wrapper_shape: str = "none"
    # Sealed-zero (P6): the body reads no incoming argument, reads
    # no stack-argument slot, and no incoming register value is
    # live at any call or at return -- so no incoming value can
    # influence the function at all. A tail call out also unseals.
    sealed_zero: bool = False
    # Argument registers live (unwritten) at any call in the body.
    live_at_call: list = field(default_factory=list)
    # Argument registers live at a REGISTER-INDIRECT call
    # (`mov lr, pc; bx reg` / `blx reg`): the call target is
    # resolved at run time (a dispatch-table entry, a callback),
    # so live incoming values are forwarded to an unknown
    # function -- the count lives in that target, not here.
    # Round-6 P6: a stub body that forwards live arguments to a
    # dynamic target is a jump-through, not a 0-arg stub.
    indirect_call_live: list = field(default_factory=list)
    # Argument registers live at a call whose target this module
    # cannot verify: a direct call out of the image, or a call
    # to a jump-through (thunk / tail-call alias / a body that
    # never returns, e.g. an import jump stub). Round-6 P6: a
    # stub-tier candidate with a nonempty list rests on the stub
    # shape + Ghidra alone -- the forwarded arguments may be
    # real, so the candidate carries a warning note.
    jumpthrough_call_live: list = field(default_factory=list)
    # Per-call live sets: [[target_va_or_None, [live regs]], ...]
    # for every call in the body (round-6 P6 callee check: a
    # callee's leak is judged against the registers live at THAT
    # call, not against the union over all calls).
    call_live: list = field(default_factory=list)
    # Direct BL/BLX target VAs (absolute, as capstone prints them).
    call_targets: list = field(default_factory=list)
    # Calls whose target could not be resolved to an in-image VA
    # (register-indirect calls, cross-module direct calls): their
    # callee's reads are unverifiable, so they block callee-aware
    # sealing (see analyze_module).
    unresolved_calls: int = 0
    # Sealed via the depth-1 callee check (see analyze_module).
    sealed_via_callee: bool = False
    # PSL-marshal shape (P2): an add/sub computed a pointer into
    # the prologue spill area (a marshaled-argument block).
    marshal_shape: bool = False
    spill_addrtake_slots: list = field(default_factory=list)
    saw_tailcall: bool = False


@dataclass
class CallSite:
    target_dll: str                  # lower-case dll of the callee
    target_key: str                  # export name or Ordinal_N
    argc: int | None = None
    arg_types: dict = field(default_factory=dict)  # pos -> Counter-ish dict
    # Strong hints: pos -> set of types derived from an address
    # literal (a string literal or an image-address literal). Such a
    # hint is an address BY CONSTRUCTION (see _arg_setup_hint), so
    # one agreeing site is enough to adopt it (rule R3 below).
    arg_strong: dict = field(default_factory=dict)
    # Immediate-constant setups: pos -> Counter-ish dict of
    # "const:0" / "const:1" / "const". A nonzero small constant
    # refutes pointer-ness (rule R3-refute); const:0 is ambiguous.
    arg_consts: dict = field(default_factory=dict)
    retval_checked_null: bool = False
    retval_used_ptr: bool = False
    retval_stored: bool = False
    retval_returned: bool = False
    retval_ignored: bool = False
    strings: int = 0                 # string-literal args at this site


WRITE_MNEMONICS = {
    "mov", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "add", "sub", "adc",
    "sbc", "and", "orr", "eor", "bic", "mvn", "lsl", "lsr", "asr", "ror",
    "mul", "mla", "umull", "smull", "rsb", "rsc", "adr", "ldm", "ldmia",
    "ldmfd", "pop", "tst", "teq", "cmp", "cmn",
}
CALL_MNEMONICS = {"bl", "blx"}

# Instructions that write TWO destination registers (RdLo, RdHi).
MULTI_DEST_MNEMONICS = {"smull", "umull", "smlal", "umlal"}
# Call-site look-back barriers. Conditional branches ARE barriers:
# argument setup routinely sits above a cmp/beq that guards a
# different path, and the registers written there are STALE for
# this call (the classic overcount: free/malloc call sites picked
# up r1-r3 writes from above a branch and inferred 4 arguments).
# Last-write-wins per register does not save this, because the
# stale register is never re-written below the branch. The
# barrier costs genuinely straddled setup (a register set above a
# branch that IS an argument below it), but own-code evidence is
# the primary argc source and stale-reg overcount is the worse
# failure: a wrong 4-arg prototype for a 1-arg function.
CALLSITE_BARRIER = {"b", "bl", "blx", "bx", "pop", "ldm", "ldmia",
                    "ldmfd", "ldmib", "ldmda", "ldmdb"}

# Per-module evidence cache version. Bump whenever the derivation logic
# in analyze_module() changes, so a re-run never reuses stale pickles.
# v4: v5 engine refinements (stack-arg types, strong-literal hints,
# const tracking, own-code deref) change the derived-evidence shape.
# v5: round-6 (P1-P7) own-code fields (rbw_regs, alias/stub/sealed,
# marshal shape, live-at-call) change the derived-evidence shape.
# v8: round-24 shape-A import stubs (`ldr ip,[pc]; ldr ip,[ip]; bx ip`)
# recognised in _scan_callsites stub_map alongside shape B, so
# import callers via 3-instruction stubs are no longer dropped.
CACHE_VERSION = 13  # v9: body scans use exact .pdata end_rva + mode
# (round 25, lever 2b); v10: round-25 lever 1 (DEAD-AT-CALL setup
# argc): _callsite_evidence counts only DEAD-AT-CALL register
# writes toward argc, the look-back stops at a call/return/
# control-transfer even immediately before the call, `ldr pc, [...]`
# / `mov pc, <reg>` end the window, and the window stops (INCLUSIVE)
# at the enclosing prologue (round-10 R7). The old derivation
# manufactured phantom 4-arg shapes for 0-arg cleanup functions
# from vtable-dispatch / null-check / struct-store writes in the
# window; v9 pickles hold that overcount.
# v11: round-28 P8 (wrapper pass-through argc): analyze_module
# records a callee-leak candidate (passthrough_argc) for wrappers
# whose direct callee consumes registers the wrapper only forwards.
# v12: round-30 lever 2 (chained-bx phantom): _callsite_evidence
# excludes the dispatch register of a `mov lr, pc; bx reg` /
# `blx reg` call from the dead-write argc votes -- the register
# holds the callee address (loaded by `ldr reg, [pc]` /
# `ldr reg, [reg]` in the window), not an argument, and counting
# it manufactured a phantom argc 4 for 1-arg FP helpers (__stod).
# v11 pickles hold that overcount.
# v13: round-31 (mov-pc barrier): _is_setup_window_barrier treats
# any `mov pc, <reg>` as a barrier, not just `mov pc, lr` -- the
# function-pointer-call idiom `mov lr, pc; mov pc, reg` is a control
# transfer with no fall-through, and the window walking past it
# counted that call's setup as the next call's (phantom argc 4).
# v12 pickles hold that overcount.


def _reg_num(name: str | None):
    """Register number for a printed name (r0-r15, lr, pc, sp, ip,
    fp, sl, sb); None when the name is not a register."""
    if name is None:
        return None
    if name.startswith("r") and name[1:].isdigit():
        return int(name[1:])
    return {"lr": 14, "pc": 15, "sp": 13, "ip": 12,
            "fp": 11, "sl": 10, "sb": 9}.get(name)


def _parse_reg_list(op_str: str) -> list[int]:
    """Register numbers in a '{...}' list, e.g. '{r0, r1, lr}' -> [0,1,14]."""
    m = re.search(r"\{([^}]*)\}", op_str)
    if not m:
        return []
    out = []
    for part in m.group(1).split(","):
        part = part.strip()
        mm = re.match(r"(r\d+|lr|pc|sp)-(r\d+|lr|pc)", part)
        if mm:
            def _num(x):
                return {"lr": 14, "pc": 15, "sp": 13}.get(x, int(x[1:]))
            out.extend(range(_num(mm.group(1)), _num(mm.group(2)) + 1))
        elif part in ("lr", "pc", "sp", "ip", "fp", "sl", "sb"):
            out.append({"lr": 14, "pc": 15, "sp": 13, "ip": 12,
                        "fp": 11, "sl": 10, "sb": 9}[part])
        elif re.match(r"r\d+$", part):
            out.append(int(part[1:]))
    return out


def _dest_regs(mnemonic: str, op_str: str) -> set[int]:
    """All r0-r3 destination registers of an instruction.

    Multi-destination instructions (smull/umull/smlal/umlal write
    RdLo+RdHi; ldm/pop write every register in the list) write more
    than the first register: treating the second destination as a
    *read* of an argument register was a real overcount source
    (e.g. LocalFileTimeToFileTime: `smull r3, r2, lr, r3` was read
    as "r2 is an argument")."""
    mnemonic = _base_mnemonic(mnemonic)
    if mnemonic in ("str", "strb", "strh", "stm", "stmfd", "stmia",
                    "stmdb", "stmib", "stmda", "push", "cmp", "cmn",
                    "tst", "teq", "b", "bl", "bx"):
        return set()
    if mnemonic in ("ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb",
                    "pop"):
        return {r for r in _parse_reg_list(op_str) if r <= 3}
    if mnemonic in MULTI_DEST_MNEMONICS:
        # Operands are RdLo, RdHi, Rm, Rs: the first two are dests.
        parts = [p.strip() for p in op_str.split(",")]
        out = set()
        for p in parts[:2]:
            n = _reg_num(p)
            if n is not None and n <= 3:
                out.add(n)
        return out
    m = re.match(r"\s*(r\d+|lr|pc|sp|ip|fp|sl|sb)\s*(?:,|\])", op_str)
    if m:
        n = _reg_num(m.group(1))
        if n is not None and n <= 3:
            return {n}
    return set()


def _dest_reg(mnemonic: str, op_str: str):
    """First destination register (printed name: r0-r3, lr/pc/sp/ip/
    fp/sl/sb) or None.

    Kept for the literal-resolution helper; the scan loops use
    _dest_regs so multi-destination instructions are handled."""
    mnemonic = _base_mnemonic(mnemonic)
    if mnemonic in ("str", "strb", "strh", "stm", "stmfd", "stmia",
                    "stmdb", "stmib", "stmda", "push", "cmp", "cmn",
                    "tst", "teq", "b", "bl", "bx"):
        return None
    m = re.match(r"\s*(r\d+|lr|pc|sp|ip|fp|sl|sb)\s*(?:,|\])", op_str)
    if m:
        return m.group(1)
    if mnemonic in ("ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb", "pop"):
        m = re.search(r"\{([^}]*)\}", op_str)
        if m:
            regs = [r.strip() for r in m.group(1).split(",")]
            for r in regs:
                if r in ("r0", "r1", "r2", "r3"):
                    return r
    return None


def _all_dest_regs(mnemonic: str, op_str: str) -> set[int]:
    """All destination register numbers (any r0-r15).

    Unlike _dest_regs (r0-r3 only: the argument registers), this
    covers callee-saved registers too. It is used ONLY for the
    loaded-value tracking of rule R2b: an argument value is often
    held in r4-r7 after being loaded back from its slot, and a
    later write to such a register must invalidate the mapping --
    _dest_regs would never see the write."""
    mnemonic = _base_mnemonic(mnemonic)
    if mnemonic in ("str", "strb", "strh", "stm", "stmfd", "stmia",
                    "stmdb", "stmib", "stmda", "push", "cmp", "cmn",
                    "tst", "teq", "b", "bl", "bx"):
        return set()
    if mnemonic in ("ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb",
                    "pop"):
        return set(_parse_reg_list(op_str))
    if mnemonic in MULTI_DEST_MNEMONICS:
        parts = [p.strip() for p in op_str.split(",")]
        out = set()
        for p in parts[:2]:
            n = _reg_num(p)
            if n is not None:
                out.add(n)
        return out
    d = _dest_reg(mnemonic, op_str)
    n = _reg_num(d)
    return {n} if n is not None else set()


def _read_regs(mnemonic: str, op_str: str, dests):
    """r0-r3 registers read by an instruction (operand-based).

    The destination register is NOT automatically discarded: an
    instruction whose destination is also a source operand
    (`add r0, r0, #1`, `smull r3, r2, lr, r3`) genuinely reads it.
    Only the operand positions tell reads from writes:
    - stores / pushes / compares read every register they mention
      (their first operand is a source, not a destination);
    - ldm/pop read only their base register;
    - multi-destination multiplies read operands 3+ (RdLo/RdHi are
      operands 1-2);
    - everything else reads the operands after the first.
    Callers check reads against the `written` set, so a read only
    counts as argument evidence when the register has not been
    written (or clobbered by a call) since function entry."""
    mnemonic = _base_mnemonic(mnemonic)
    regs = set()
    if mnemonic in ("str", "strb", "strh", "stm", "stmfd", "stmia",
                    "stmdb", "stmib", "stmda", "push", "cmp", "cmn",
                    "tst", "teq", "b", "bl", "blx", "bx"):
        for m in REG_RE.finditer(op_str):
            r = int(m.group(1))
            if r <= 3:
                regs.add(r)
        return regs
    if mnemonic in ("ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb",
                    "pop"):
        # Only the base register (before '{') is read.
        head = op_str.split("{")[0]
        for m in REG_RE.finditer(head):
            r = int(m.group(1))
            if r <= 3:
                regs.add(r)
        return regs
    parts = op_str.split(",")
    if mnemonic in MULTI_DEST_MNEMONICS:
        src = ",".join(parts[2:])
    else:
        src = ",".join(parts[1:])
    for m in REG_RE.finditer(src):
        r = int(m.group(1))
        if r <= 3:
            regs.add(r)
    return regs


def _sp_offset(op_str: str):
    """Immediate offset of a `[sp, #off]` / `[sp]` (or `[fp...]`)
    operand. Capstone omits the `#0` for a zero offset
    (`str r0, [sp]`), so a bare `[sp]` / `[fp]` means offset 0.
    Returns None when the offset is a register, not an immediate."""
    imm = _parse_imm(op_str)
    if imm is not None:
        return imm
    if re.search(r"\[(sp|r13|fp|r11)\]\s*$", op_str):
        return 0
    return None


def _parse_imm(op_str: str):
    m = IMM_RE.search(op_str)
    if not m:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def _image_end_va(pe: PEFile) -> int:
    """One-past-the-end VA of the image (from section extents)."""
    end = 0
    for s in pe.sections:
        end = max(end, s.virtual_address + s.virtual_size)
    return pe.image_base + end


def apcs_total_argc(argc_reg: int | None, argc_stack: int) -> int:
    """Total argument slots under APCS (round-6 rule P3).

    Argument slots are a PREFIX: r0, r1, r2, r3, then stack slots.
    A stack argument can only exist past all four register slots,
    so any stack-argument read implies four register slots even
    when a middle register (say r3) is never read -- the caller
    still passes four register values and the 5th argument lives
    on the stack. ``total = max(argc_reg, 4 if argc_stack else 0)
    + argc_stack``. The old formula (``argc_reg + argc_stack``)
    under-counted exactly this shape (a function reading r0-r2
    plus one stack slot was counted 4, not 5)."""
    reg = argc_reg or 0
    if argc_stack:
        reg = max(reg, 4)
    return reg + argc_stack


def _branch_target(pe: PEFile, rva: int, op_str: str):
    """Absolute target VA of a branch operand, or None.

    Capstone prints ARM branch targets as ABSOLUTE addresses
    (``b #0x40047f7c``), not PC-relative offsets -- but the old
    ``b`` handler added the operand to ``image_base + rva + 8``,
    so every unconditional branch computed a nonsense target and
    ended the scan (round-4 fix F2: CTEIOControl read only 4 of 6
    args because the scan stopped at the first internal ``b``).
    An operand inside the image is an absolute VA; anything else
    is treated as a PC-relative offset (the old convention).
    """
    imm = _parse_imm(op_str)
    if imm is None:
        return None
    if pe.image_base <= imm < _image_end_va(pe):
        return imm
    return pe.image_base + rva + 8 + imm


def _disasm(md, code: bytes, base_va: int):
    """Yield (rva_offset, mnemonic, op_str, size) with lowercase mnemonics."""
    for ins in md.disasm(code, base_va):
        yield (ins.address - base_va, ins.mnemonic.lower(), ins.op_str, ins.size)


def _classify_arg_setup(pe: PEFile, data: bytes, insns, idx: int):
    """Classify how register rN was set up at insns[idx].

    Returns a type hint: 'LPWSTR' | 'LPSTR' | 'LPVOID' | 'DWORD' |
    'FARPROC' | 'fwd' (forwarded from caller) | None.
    """
    _off, mnemonic, op_str, _sz = insns[idx]
    mnemonic = _base_mnemonic(mnemonic)
    if mnemonic == "ldr" and "[pc" in op_str:
        imm = _parse_imm(op_str)
        if imm is None:
            return None
        # Literal address: caller address + 8 (ARM) / +4 (Thumb) + imm.
        # The caller passes its own VA; recompute from the insn VA.
        return ("__literal__", imm)
    if mnemonic in ("add", "sub") and ", sp" in op_str:
        return "LPVOID"
    if mnemonic == "mov":
        if "#" in op_str:
            return "DWORD"
        return "fwd"
    if mnemonic == "ldr":
        if "[sp" in op_str:
            return "fwd"
        if "[" in op_str:
            return "LPVOID"
        return "DWORD"
    if mnemonic in ("adr",):
        return "LPVOID"
    if mnemonic in ("and", "orr", "eor", "add", "sub", "lsl", "lsr", "mvn"):
        return "DWORD"
    return None


def _arg_setup_hint(pe: PEFile, data: bytes, insns, j: int,
                    is_thumb: bool, base_rva: int):
    """(hint, is_strong, const_kind) for the instruction at insns[j]
    as an argument setup.

    This unifies the two setup classifications a call site needs:

    - a literal load (`ldr reg, [pc, #imm]`): the pooled value is
      resolved. A string literal is a string pointer and an address
      inside a section is a generic pointer, and both are STRONG:
      the value is an address BY CONSTRUCTION -- the compiler only
      emits a literal-pool address for a pointer value (a string, a
      global, a function). A pooled 0/1 is a small constant instead.
    - anything else: _classify_arg_setup, plus immediate-constant
      tracking (mov/mvn #imm): const_kind is "const:0" / "const:1"
      / "const". The hint stays "DWORD" for constants; the kind is
      recorded separately because a nonzero small constant REFUTES
      pointer-ness while const:0 is ambiguous (NULL vs integer 0).

    A "fwd" hint (value forwarded from the caller's own argument)
    carries no type information and no const kind.
    """
    _off, raw_mne, op_str, _sz = insns[j]
    if raw_mne == "ldr" and "[pc" in op_str:
        word = _literal_word(pe, data, base_rva + _off, op_str, is_thumb)
        if word is not None and word in (0, 1):
            return "DWORD", False, f"const:{word}"
        _lit, val_rva = _literal_target_rva(
            pe, data, base_rva + _off, op_str, is_thumb)
        if val_rva is not None:
            s = _string_at_rva(pe, data, val_rva)
            if s is not None:
                return ("LPWSTR" if s[0] == "utf16" else "LPSTR"), True, None
            if _section_containing(pe, val_rva) is not None:
                return "LPVOID", True, None
            return "DWORD", False, None
        return "DWORD", False, None
    mne = _base_mnemonic(raw_mne)
    # A computed address is an address by construction, hence
    # strong: `add/sub reg, sp, ...` is a frame address, `adr` is a
    # label address. A value LOADED from memory (`ldr reg, [..]`)
    # is not: it may be a plain integer read out of a struct.
    if mne == "adr":
        return "LPVOID", True, None
    if mne in ("add", "sub") and ", sp" in op_str:
        return "LPVOID", True, None
    hint = _classify_arg_setup(pe, data, insns, j)
    if isinstance(hint, tuple):
        return "DWORD", False, None
    if hint == "DWORD":
        if mne in ("mov", "mvn") and "#" in op_str:
            imm = _parse_imm(op_str)
            if imm is not None:
                if mne == "mvn":
                    imm = _s32((~imm) & 0xFFFFFFFF)
                if imm in (0, 1):
                    return "DWORD", False, f"const:{imm}"
                return "DWORD", False, "const"
    return hint, False, None

# ---------------------------------------------------------------------------
# Per-module analysis (disassembly -> derived evidence)
# ---------------------------------------------------------------------------

def _literal_target_rva(pe: PEFile, data: bytes, insn_rva: int,
                        op_str: str, is_thumb: bool):
    """Resolve `LDR reg, [pc, #imm]`: the literal-pool RVA, and the
    32-bit value stored there (as an RVA, or None)."""
    imm = _parse_imm(op_str)
    if imm is None:
        return None, None
    lit_rva = insn_rva + (4 if is_thumb else 8) + imm
    val = _read_u32(pe, data, lit_rva)
    if val is None:
        return lit_rva, None
    return lit_rva, val - pe.image_base


def _s32(w: int) -> int:
    """Interpret a 32-bit word as signed."""
    return w - (1 << 32) if w >= (1 << 31) else w


def _literal_word(pe: PEFile, data: bytes, insn_rva: int, op_str: str,
                  is_thumb: bool):
    """Raw 32-bit word at the literal-pool entry for `LDR reg, [pc, #imm]`."""
    imm = _parse_imm(op_str)
    if imm is None:
        return None
    lit_rva = insn_rva + (4 if is_thumb else 8) + imm
    return _read_u32(pe, data, lit_rva)


def _sp_reg_operand(op_str: str):
    """Register number of the last operand of `add/sub sp, sp, reg`, else None."""
    m = re.match(r"sp, sp, (r\d+|ip|sl|sb|fp|lr)\s*$", op_str)
    if not m:
        return None
    name = m.group(1)
    if name.startswith("r"):
        return int(name[1:])
    return {"ip": 12, "sl": 10, "sb": 9, "fp": 11, "lr": 14}[name]


def _scan_function_owncode(pe: PEFile, data: bytes, start_rva: int,
                           end_rva: int, is_thumb: bool) -> OwnCode:
    """Own-code evidence for one function [start_rva, end_rva).

    Argument registers are counted from READS before any write, with
    three corrections over a naive read-before-write scan:
    - a prologue `push {r0-r3}` (or `stmfd sp!, {...}`) is a SAVE,
      not a use: the pushed registers only count when their spill
      slot is later read back ([sp, #off], `add reg, sp, #off`, or
      an ldm/pop from the slot), or when the frame pointer points
      at them ([fp, #off]);
    - multi-destination instructions (smull/umull/...) write two
      registers; the second destination is not an argument read;
    - after a call (BL/BLX/BX-to-register) r0-r3 are CLOBBERED per
      APCS: a later read of an unwritten r0-r3 cannot be an incoming
      argument (a compiler would have saved it first).
    Round-4 re-derivation adds three more (see work/inference/
    round4-prologue-report.md for the adjudicated cases):
    - F1: a PREDICATED sp adjustment (conditional-epilogue
      `addne`/`popne`) does not change the tracked frame: it
      belongs to a returning path, and applying it corrupts every
      later [sp] read (stack-arg over-count);
    - F2: capstone prints branch targets as ABSOLUTE addresses, so
      an internal unconditional `b` must not end the scan (it used
      to, truncating the body and hiding later argument reads);
    - F3: an unconditional return ends one path, not the function:
      when an earlier conditional branch targets code beyond the
      return, the scan resumes there with the branch-time frame
      (early returns otherwise hide later stack-argument reads).
    Stack arguments are read from [sp, #off] (incoming offsets
    relative to entry sp, so a correct frame size matters: `add sp,
    sp, reg` frame allocations are tracked via literal-loaded
    constants) and from [fp, #off] when the function establishes a
    frame pointer (`add fp, sp, #imm`).
    Return-value evidence comes from the value live in r0 AT each
    return point (the last r0 write since the last call), not from
    ANY r0 write in the body (an `add r0, sp, #x` that sets up a
    call argument is not a pointer return). The scan continues past
    conditional returns so later paths are still counted; it stops
    at an unconditional return (see below).
    """
    oc = OwnCode()
    off = _rva_to_off(pe, start_rva & ~1)
    if off is None:
        return oc
    size = min(end_rva - (start_rva & ~1), 8192)
    if size <= 0:
        return oc
    code = data[off:off + size]
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB if is_thumb else CS_MODE_ARM)
    md.detail = False
    # skipdata: literal pools / jump tables inside a function must not
    # truncate the disassembly (capstone stops at the first undecodable
    # word without it).
    md.skipdata = True
    insns = list(_disasm(md, code, pe.image_base + (start_rva & ~1)))
    oc.n_insns = len(insns)
    if not insns:
        return oc
    # Thunk: a tiny jump-through body: [push/str lr] + ldr reg,[pc]
    # + [mov lr,pc] + bx reg, with nothing else before the branch.
    # (A tail call deep inside a real function body is NOT a thunk.)
    head = insns[:6]
    bx_idx = None
    for i, (_o, m, s, _z) in enumerate(head):
        if _base_mnemonic(m) == "bx" and s.strip() != "lr":
            bx_idx = i
            break
    if bx_idx is not None and bx_idx <= 4:
        prior = head[:bx_idx]
        if (any(_base_mnemonic(m) == "ldr" and "[pc" in s for _o, m, s, _z in prior)
                and all(_base_mnemonic(m) in ("str", "push", "stmfd", "stmdb",
                                              "ldr", "mov")
                        and not (m == "mov" and "lr, pc" not in s)
                        for _o, m, s, _z in prior)
                and not any(_base_mnemonic(m) in ("bl", "blx")
                            for _o, m, _s, _z in prior)):
            oc.is_thunk = True
            oc.wrapper_shape = "thunk"
            # Literal value points at an IAT slot (import) or a kernel VA.
            for rva_off, m, op, _z in prior:
                if _base_mnemonic(m) == "ldr" and "[pc" in op:
                    _lit, val_rva = _literal_target_rva(
                        pe, data, (start_rva & ~1) + rva_off, op, is_thumb)
                    if val_rva is not None and 0 <= val_rva < 0x1000000:
                        oc.thunk_kind = "iat"
                    else:
                        oc.thunk_kind = "kernel"
                    break
            return oc
    if head and _base_mnemonic(head[0][1]) == "ldr" \
            and head[0][2].startswith("pc,"):
        # `ldr pc, [...]`: direct jump-through stub.
        oc.is_thunk = True
        oc.thunk_kind = "iat"
        oc.wrapper_shape = "thunk"
        return oc
    # Round-6 rule P4: a single unconditional `b` that LEAVES the
    # function is a tail-call alias, not a body: the argument count
    # lives in the branch target, and the bytes after the branch
    # (a jump table / the next function) must not be scanned as
    # this function's code. A `b` to a target INSIDE the function
    # is an internal jump (e.g. over an embedded literal pool) and
    # is not an alias: the scan below handles it.
    if insns and _base_mnemonic(insns[0][1]) == "b" \
            and insns[0][1] == "b":
        tgt = _branch_target(pe, (start_rva & ~1), insns[0][2])
        if tgt is not None and not (
                pe.image_base + (start_rva & ~1)
                <= tgt < pe.image_base + end_rva):
            oc.is_tailcall_alias = True
            oc.alias_target_va = tgt
            oc.wrapper_shape = "tailcall-alias"
            return oc

    sp_delta = 0
    written: set[int] = set()
    read_before_write: set[int] = set()
    max_stack_arg = -1
    live_at_call: set[int] = set()
    indirect_call_live: set[int] = set()
    call_live: list = []
    call_targets: list[int] = []
    unresolved_calls = 0
    # Round-6 (P1): n_insns counts the instructions the scan
    # actually processed, not the instructions decoded in the
    # (possibly unbounded) range -- a function at the end of a
    # section would otherwise look hundreds of insns long because
    # of the trailing padding / next-section bytes decoded after
    # its return, and the stub test (n_insns <= 8) would never
    # fire for it. Skipdata pseudo-insns (".byte") are data, not
    # instructions, and are not counted.
    scanned = 0
    marshal_shape = False
    spill_addrtake_slots: set[int] = set()
    saw_tailcall = False
    known_const: dict[int, int] = {}   # reg -> value (ldr-literal/mov/mvn #imm)
    spill_slots: dict[int, int] = {}   # incoming offset -> arg reg number
    spill_insn_idx: int | None = None  # prologue spill: a save, not a use
    fp_base: int | None = None         # incoming offset of fp (r11)
    r0_last_kind = "other"             # value live in r0 ('const01'|'ptr'|'other')
    r0_written_any = False
    return_kinds: list[str] = []       # r0_last_kind at each return point
    # Rule R2b tracking: which registers currently hold an incoming
    # argument value loaded back from its spill slot (spill_loaded:
    # reg -> arg reg) or from a stack-argument slot (stack_loaded:
    # reg -> stack slot index), and which argument registers / stack
    # slots have been used as a load/store base (arg_deref /
    # stack_ptr). A base register holds an address by construction;
    # an index register does not (it can be a plain integer).
    arg_deref: set[int] = set()
    stack_ptr: set[int] = set()
    stack_loaded: dict[int, int] = {}
    spill_loaded: dict[int, int] = {}
    prev_raw_mnemonic: str | None = None
    prev_op_str: str | None = None
    # Round-4 (prologue re-derivation) resume state (fix F3):
    # targets of conditional branches seen so far (proof that code
    # beyond an unconditional return is reachable on some path),
    # the set of decoded instruction VAs (a resume target must land
    # on one -- a branch never targets into a literal pool), and a
    # snapshot of the fall-through scan state at the most recent
    # conditional branch, restored when the scan resumes past a
    # return.
    insn_vas = {pe.image_base + (start_rva & ~1) + o
                for (o, _m, _s, _z) in insns}
    cond_targets: set[int] = set()
    resume_snap = None
    for idx, (rva_off, raw_mnemonic, op_str, _sz) in enumerate(insns):
        mnemonic = _base_mnemonic(raw_mnemonic)
        if mnemonic not in (".byte", "data"):
            scanned += 1
        rva = (start_rva & ~1) + rva_off
        sp_delta_before = sp_delta
        written_before = set(written)
        just_loaded: set[int] = set()  # regs loaded from arg slots here
        # Conditional branch: record its target and snapshot the
        # fall-through state (frame as it stands here). The snapshot
        # is the state the code after an early return executes with.
        if raw_mnemonic != mnemonic and mnemonic == "b":
            btgt = _branch_target(pe, rva, op_str)
            if btgt is not None:
                cond_targets.add(btgt)
            resume_snap = (sp_delta, set(written), dict(known_const),
                           dict(spill_loaded), dict(stack_loaded))
        # --- prologue spill: first push/stmfd with sp writeback. ---
        if idx < 3 and spill_insn_idx is None and mnemonic in (
                "push", "stmfd", "stmdb", "stmia", "stmib", "stmda"):
            regs = _parse_reg_list(op_str)
            wb = mnemonic == "push" or "!" in op_str
            if regs and wb:
                spill_size = 4 * len(regs)
                for rank, r in enumerate(sorted(regs)):
                    if r <= 3:
                        spill_slots[-spill_size + 4 * rank] = r
                spill_insn_idx = idx
        # --- frame tracking (sp adjustments). ---
        # Round-4 fix F1: a PREDICATED adjustment (``addne sp, sp,
        # #x`` / ``popne {..., pc}`` in a conditional epilogue)
        # belongs to a path that returns; the fall-through path keeps
        # its frame. Applying it corrupts every later [sp] read:
        # in VT_TextToBuffer_JPN the conditional epilogue moved
        # sp_delta 64 -> 0, so the next branch's loads mapped to
        # stack slots 16-24 instead of 0-8 (29 args instead of 13).
        # Only unconditional instructions adjust the tracked frame.
        if raw_mnemonic == mnemonic:
            if mnemonic in ("push", "stmfd", "stmdb", "stmia", "stmib",
                            "stmda"):
                regs = _parse_reg_list(op_str)
                wb = mnemonic == "push" or "!" in op_str
                if regs and wb:
                    sp_delta += 4 * len(regs)
            elif mnemonic in ("pop", "ldm", "ldmia", "ldmfd", "ldmib",
                              "ldmda", "ldmdb"):
                regs = _parse_reg_list(op_str)
                wb = mnemonic == "pop" or "!" in op_str
                if regs and wb:
                    sp_delta -= 4 * len(regs)
            elif mnemonic == "sub" and op_str.startswith("sp, sp, #"):
                imm = _parse_imm(op_str)
                if imm is not None:
                    sp_delta += imm
            elif mnemonic == "add" and op_str.startswith("sp, sp, #"):
                imm = _parse_imm(op_str)
                if imm is not None:
                    sp_delta -= imm
            elif mnemonic in ("add", "sub") and op_str.startswith("sp, sp, "):
                reg = _sp_reg_operand(op_str)
                if reg is not None and reg in known_const:
                    v = known_const[reg]
                    sp_delta += v if mnemonic == "sub" else -v
        # --- known constants (literal loads / mov/mvn #imm). ---
        const_set: set[int] = set()
        if mnemonic == "ldr" and "[pc" in op_str:
            dest = _dest_reg("ldr", op_str)
            dnum = _reg_num(dest)
            if dnum is not None:
                w = _literal_word(pe, data, rva, op_str, is_thumb)
                if w is not None:
                    known_const[dnum] = _s32(w)
                    const_set.add(dnum)
        elif mnemonic == "mov" and "#" in op_str:
            dests0 = _dest_regs(mnemonic, op_str)
            imm0 = _parse_imm(op_str)
            if len(dests0) == 1 and imm0 is not None:
                r0d = next(iter(dests0))
                known_const[r0d] = imm0
                const_set.add(r0d)
        elif mnemonic == "mvn" and "#" in op_str:
            dests0 = _dest_regs(mnemonic, op_str)
            imm0 = _parse_imm(op_str)
            if len(dests0) == 1 and imm0 is not None:
                r0d = next(iter(dests0))
                known_const[r0d] = _s32((~imm0) & 0xFFFFFFFF)
                const_set.add(r0d)
        # --- frame pointer establishment. ---
        if mnemonic == "add" and (op_str.startswith("fp, sp, #")
                                  or op_str.startswith("r11, sp, #")):
            imm = _parse_imm(op_str)
            if imm is not None:
                fp_base = imm - sp_delta
        elif mnemonic == "mov" and op_str.strip() in ("fp, sp", "r11, sp"):
            fp_base = -sp_delta
        # --- register reads / writes. ---
        dests = _dest_regs(mnemonic, op_str)
        reads = _read_regs(mnemonic, op_str, dests)
        if idx != spill_insn_idx:
            for r in reads:
                if r not in written:
                    read_before_write.add(r)
        # Spill-slot and stack-argument reads. The load destination
        # is taken with _dest_reg (any register): argument values
        # are often held in r4-r7 after being loaded back, and
        # _dest_regs only reports r0-r3.
        if mnemonic in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh"):
            dreg = _reg_num(_dest_reg(mnemonic, op_str))
            if "[sp" in op_str:
                imm = _sp_offset(op_str)
                if imm is not None:
                    incoming = imm - sp_delta
                    if incoming in spill_slots:
                        read_before_write.add(spill_slots[incoming])
                        if dreg is not None:
                            spill_loaded[dreg] = spill_slots[incoming]
                            just_loaded.add(dreg)
                    elif 0 <= incoming < 256 and incoming % 4 == 0:
                        max_stack_arg = max(max_stack_arg, incoming // 4)
                        if dreg is not None:
                            stack_loaded[dreg] = incoming // 4
                            just_loaded.add(dreg)
            elif ("[fp" in op_str or "[r11" in op_str) and fp_base is not None:
                imm = _sp_offset(op_str)
                if imm is not None and imm >= 0:
                    incoming = fp_base + imm
                    if incoming in spill_slots:
                        read_before_write.add(spill_slots[incoming])
                        if dreg is not None:
                            spill_loaded[dreg] = spill_slots[incoming]
                            just_loaded.add(dreg)
                    elif 0 <= incoming < 256 and incoming % 4 == 0:
                        max_stack_arg = max(max_stack_arg, incoming // 4)
                        if dreg is not None:
                            stack_loaded[dreg] = incoming // 4
                            just_loaded.add(dreg)
        elif mnemonic in ("add", "sub") and ", sp, #" in op_str:
            # `add reg, sp, #off`: a pointer INTO the frame; when it
            # points at a spill slot, the spilled argument is used.
            # Round-6 rule P2: this is an address-take ONLY when the
            # destination is a real register. `add sp, sp, #imm` /
            # `sub sp, sp, #imm` is a FRAME adjustment (the epilogue
            # restoring sp): it produces no pointer value, and the
            # old code misread the epilogue restore as a spill-slot
            # address-take -- in a PSL marshal wrapper the restore
            # `add sp, sp, #0x14` was counted as the spilled-r2 slot
            # (3 args instead of 2). The frame tracking above
            # already handles sp-destination adjustments.
            dest_m = re.match(r"\s*(r\d+|sp|r13|lr|pc|ip|fp|sl|sb)\s*,",
                              op_str)
            dest_name = dest_m.group(1) if dest_m else None
            if dest_name not in ("sp", "r13"):
                imm = _parse_imm(op_str)
                if imm is not None:
                    incoming = (imm if mnemonic == "add" else -imm) - sp_delta
                    if incoming in spill_slots:
                        read_before_write.add(spill_slots[incoming])
                        marshal_shape = True
                        spill_addrtake_slots.add(spill_slots[incoming])
        elif mnemonic in ("ldm", "ldmia", "ldmfd", "ldmib", "ldmda",
                          "ldmdb", "pop"):
            # Loads happen from the pre-writeback sp: use the
            # sp_delta from before this instruction's adjustment.
            if mnemonic == "pop":
                base = "sp"
            else:
                base = op_str.split("{")[0].strip().rstrip(",").strip()
                base = base.rstrip("!")
            if base in ("sp", "r13"):
                for i, r in enumerate(sorted(_parse_reg_list(op_str))):
                    slot = 4 * i - sp_delta_before
                    if slot in spill_slots:
                        read_before_write.add(spill_slots[slot])
                        spill_loaded[r] = spill_slots[slot]
                        just_loaded.add(r)
        # A write invalidates a stale known constant for that register.
        for r in dests:
            if r not in const_set:
                known_const.pop(r, None)
        written |= dests
        # --- rule R2b: base-register dereference + loaded-value flow.
        # A load/store BASE register holds an address by construction
        # (an index register after the comma does not). Only a base
        # that still holds an incoming argument value counts: the
        # register must not have been written earlier in this
        # function, or must hold a value loaded back from an argument
        # slot (spill / stack). A `mov rD, rS` forwards such a value.
        if mnemonic in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh",
                        "str", "strb", "strh"):
            bm = re.search(r"\[([a-z]+\d*|lr|sp|pc|ip|fp|sl|sb)", op_str)
            if bm:
                base = _reg_num(bm.group(1))
                if base is not None:
                    if base not in written_before and base <= 3:
                        arg_deref.add(base)
                    if base in stack_loaded:
                        stack_ptr.add(stack_loaded[base])
                    if base in spill_loaded:
                        arg_deref.add(spill_loaded[base])
        if mnemonic == "mov":
            mm = re.match(r"\s*(r\d+)\s*,\s*(r\d+)\s*$", op_str)
            if mm:
                dst_r, src_r = int(mm.group(1)[1:]), int(mm.group(2)[1:])
                if src_r in stack_loaded:
                    stack_loaded[dst_r] = stack_loaded[src_r]
                    just_loaded.add(dst_r)
                if src_r in spill_loaded:
                    spill_loaded[dst_r] = spill_loaded[src_r]
                    just_loaded.add(dst_r)
        # A write (other than this instruction's own argument-slot
        # load / forward) invalidates a stale loaded-value mapping.
        # All destinations count here, not just r0-r3: a write to r4
        # must invalidate a value held in r4.
        for r in _all_dest_regs(mnemonic, op_str):
            if r not in just_loaded:
                stack_loaded.pop(r, None)
                spill_loaded.pop(r, None)
        # --- return-value tracking: kind of the value live in r0. ---
        if 0 in dests:
            r0_written_any = True
            if mnemonic == "mov" and "#" in op_str:
                imm = _parse_imm(op_str)
                r0_last_kind = "const01" if imm in (0, 1) else "other"
            elif mnemonic == "adr":
                r0_last_kind = "ptr"
            elif mnemonic == "add" and (", sp" in op_str or ", pc" in op_str):
                r0_last_kind = "ptr"
            else:
                r0_last_kind = "other"
        # --- calls clobber r0-r3 (APCS caller-saved). ---
        is_call = False
        if mnemonic in ("bl", "blx"):
            is_call = True
        elif mnemonic == "bx" and op_str.strip() != "lr":
            # `mov lr, pc; bx reg` is a call; a bare `bx reg` is a
            # tail call out of this function (control leaves).
            if prev_raw_mnemonic == "mov" and prev_op_str is not None \
                    and prev_op_str.strip() == "lr, pc":
                is_call = True
            else:
                # Tail call out: the function's incoming registers
                # leave live with control (round-6 P6: this unseals
                # the body -- the count lives in the target, P4).
                saw_tailcall = True
                for r in (0, 1, 2, 3):
                    if r not in written:
                        live_at_call.add(r)
                break
        if is_call:
            # Round-6 P6: record which incoming argument registers
            # are still live (unwritten) at this call -- they may be
            # forwarded to the callee, so the body is not sealed.
            # The live set is recorded PER CALL: a callee is judged
            # against the registers live at its own call, not
            # against the union over all calls (a later call may
            # happen after every register was written).
            live_here = sorted(r for r in (0, 1, 2, 3)
                               if r not in written)
            for r in live_here:
                live_at_call.add(r)
            # Round-6 P6: a register-indirect call (`mov lr, pc;
            # bx reg` call-through, or `blx reg`) resolves its
            # target at run time -- a dispatch-table entry, a
            # callback. Incoming registers live at such a call are
            # forwarded to an unknown function, so the body is a
            # jump-through, not a 0-arg stub (contrast a direct
            # BL, whose callee is a specific function even when
            # its reads are unverifiable here).
            is_indirect = (mnemonic == "bx") or (
                mnemonic == "blx" and _parse_imm(op_str) is None)
            if is_indirect:
                for r in live_here:
                    indirect_call_live.add(r)
            tgt_here = None
            if mnemonic in ("bl", "blx"):
                tgt_imm = _parse_imm(op_str)
                if tgt_imm is not None and pe.image_base <= tgt_imm \
                        < _image_end_va(pe):
                    tgt_here = tgt_imm
                    call_targets.append(tgt_imm)
                else:
                    # Register-indirect BLX, or a direct call out
                    # of the image (cross-module): the callee's
                    # reads are unverifiable from this module.
                    unresolved_calls += 1
            elif mnemonic == "bx":
                # A `mov lr, pc; bx reg` call-through: register
                # target, unverifiable here.
                unresolved_calls += 1
            call_live.append([tgt_here, live_here])
            written |= {0, 1, 2, 3}
            for r in (0, 1, 2, 3):
                known_const.pop(r, None)
            r0_last_kind = "other"
            r0_written_any = True
        # --- returns: record the live r0 kind. A CONDITIONAL return
        # (bxeq lr, popeq {.., pc}) is just a branch: the fall-through
        # path continues, so keep scanning. An UNCONDITIONAL return
        # ends the reachable body -- code after it in layout order is
        # the next function (or a literal pool), so stop: scanning it
        # would attribute foreign code to this function (a lone
        # `bx lr` followed by data decoded as 128 phantom insns was
        # exactly such a misattribution). EXCEPTION (round-4 fix F3):
        # when an earlier conditional branch targets code beyond the
        # return, the code after it IS this function (another path),
        # so the scan resumes there with the branch-time frame; the
        # .pdata function bound keeps the range honest.
        is_return = False
        if mnemonic == "bx" and op_str.strip() == "lr":
            is_return = True
        elif mnemonic in ("pop", "ldm", "ldmia", "ldmfd", "ldmib",
                          "ldmda", "ldmdb") and 15 in _parse_reg_list(op_str):
            is_return = True
        elif mnemonic == "mov" and op_str.strip() == "pc, lr":
            is_return = True
        if is_return:
            oc.saw_return = True
            return_kinds.append(r0_last_kind)
            if raw_mnemonic in ("bx", "pop", "ldm", "ldmia", "ldmfd",
                                "ldmib", "ldmda", "ldmdb", "mov"):
                # Round-4 fix F3: an unconditional return ends ONE
                # path, not the function. When an earlier conditional
                # branch targets code beyond this return (and that
                # target lands on a decoded instruction, so it is
                # real code and not a literal pool), resume the
                # linear scan with the fall-through state as it was
                # at that branch. An early `if (cond) return`
                # otherwise cuts the scan short and hides later
                # stack-argument reads (papps_fram_norm_grmmr_
                # scoring read its 7th argument at [sp, #0x30] past
                # such a return: kept 6, true 7).
                if resume_snap is not None and any(
                        pe.image_base + rva < t < pe.image_base + end_rva
                        and t in insn_vas for t in cond_targets):
                    (sp_delta, written, known_const,
                     spill_loaded, stack_loaded) = (
                        resume_snap[0], set(resume_snap[1]),
                        dict(resume_snap[2]), dict(resume_snap[3]),
                        dict(resume_snap[4]))
                    prev_raw_mnemonic, prev_op_str = raw_mnemonic, op_str
                    continue
                prev_raw_mnemonic, prev_op_str = raw_mnemonic, op_str
                break
            prev_raw_mnemonic, prev_op_str = raw_mnemonic, op_str
            continue
        if raw_mnemonic == "b" and rva_off > 0:
            # Unconditional branch: only stop if it leaves the
            # function body (tail call / jump out); an internal
            # branch stays inside the scan. (Round-4 fix F2: the
            # target comes from _branch_target -- capstone prints
            # absolute VAs, and the old PC-relative math made every
            # internal `b` look like a jump out.)
            tgt = _branch_target(pe, rva, op_str)
            if tgt is None or not (pe.image_base + (start_rva & ~1)
                                   <= tgt < pe.image_base + end_rva):
                break
        prev_raw_mnemonic, prev_op_str = raw_mnemonic, op_str
    oc.frame_bytes = sp_delta
    oc.arg_deref = sorted(arg_deref)
    oc.stack_ptr = sorted(stack_ptr)
    if read_before_write:
        oc.argc_reg = max(read_before_write) + 1
    oc.argc_stack = max_stack_arg + 1 if max_stack_arg >= 0 else 0
    if oc.argc_reg is not None or oc.argc_stack:
        # Round-6 rule P3 (APCS stack-arg floor): see apcs_total_argc.
        oc.argc = apcs_total_argc(oc.argc_reg, oc.argc_stack)
    # Round-6 P1/P6/P7 bookkeeping.
    oc.rbw_regs = sorted(read_before_write)
    oc.live_at_call = sorted(live_at_call)
    oc.indirect_call_live = sorted(indirect_call_live)
    # jumpthrough_call_live is filled in by analyze_module (it
    # needs the per-start sweep); the scan leaves it empty.
    oc.call_live = call_live
    oc.call_targets = sorted(set(call_targets))
    oc.unresolved_calls = unresolved_calls
    oc.marshal_shape = marshal_shape
    oc.spill_addrtake_slots = sorted(spill_addrtake_slots)
    oc.saw_tailcall = saw_tailcall
    # n_insns is the body actually scanned (see `scanned` above),
    # not the decoded range length set at the top of this function.
    oc.n_insns = scanned
    oc.sealed_zero = (
        not read_before_write and max_stack_arg < 0
        and not oc.is_thunk and not oc.is_tailcall_alias
        and not live_at_call and not saw_tailcall
        and oc.saw_return)
    oc.is_stub = (
        not oc.is_thunk and not oc.is_tailcall_alias
        and not read_before_write and max_stack_arg < 0
        and oc.saw_return and oc.n_insns <= 8)
    oc.wrapper_shape = (
        "thunk" if oc.is_thunk
        else "tailcall-alias" if oc.is_tailcall_alias
        else "stub" if oc.is_stub else "none")
    # Return value: only the value live at a return point counts,
    # and only when all observed return points agree on its kind.
    oc.returns_value = r0_written_any
    if return_kinds:
        oc.returns_boolish = all(k == "const01" for k in return_kinds)
        oc.returns_ptr = all(k == "ptr" for k in return_kinds)
    return oc


def _owncode_dict(oc: OwnCode) -> dict:
    """OwnCode -> the JSON/pickle-safe dict analyze_module stores."""
    return {
        "argc_reg": oc.argc_reg, "argc_stack": oc.argc_stack,
        "argc": oc.argc, "is_thunk": oc.is_thunk,
        "thunk_kind": oc.thunk_kind, "returns_value": oc.returns_value,
        "returns_boolish": oc.returns_boolish,
        "returns_ptr": oc.returns_ptr, "saw_return": oc.saw_return,
        "frame_bytes": oc.frame_bytes,
        "n_insns": oc.n_insns,
        "arg_deref": oc.arg_deref, "stack_ptr": oc.stack_ptr,
        # Round 6 (P1-P7).
        "rbw_regs": oc.rbw_regs,
        "is_tailcall_alias": oc.is_tailcall_alias,
        "alias_target_va": oc.alias_target_va,
        "alias_target_rva": None,
        "alias_target_key": None,
        "alias_argc": None,
        "alias_argc_reg": None,
        "alias_argc_stack": None,
        "alias_returns_value": None,
        "alias_returns_boolish": None,
        "alias_returns_ptr": None,
        "alias_saw_return": None,
        "alias_arg_deref": None,
        "alias_stack_ptr": None,
        "is_stub": oc.is_stub,
        "wrapper_shape": oc.wrapper_shape,
        "sealed_zero": oc.sealed_zero,
        "live_at_call": oc.live_at_call,
        "indirect_call_live": oc.indirect_call_live,
        "jumpthrough_call_live": oc.jumpthrough_call_live,
        "call_live": oc.call_live,
        "call_targets": oc.call_targets,
        "unresolved_calls": oc.unresolved_calls,
        "sealed_via_callee": oc.sealed_via_callee,
        "marshal_shape": oc.marshal_shape,
        "spill_addrtake_slots": oc.spill_addrtake_slots,
        "saw_tailcall": oc.saw_tailcall,
        # Round-28 P8 (wrapper pass-through argc; filled in by
        # analyze_module, not by the per-function scan).
        "passthrough_argc": None,
        "passthrough_target_rva": None,
        "passthrough_forwarded": None,
        "passthrough_consumed": None,
    }


def _decode_alias_step(pe: PEFile, data: bytes, va: int, is_thumb: bool):
    """One alias-chain step at VA: the next VA in the chain, or None.

    A jump-table entry is either a single unconditional `b` to the
    real function, or a jump-through (`ldr pc, [pc, #imm]` / `ldr
    reg, [pc, #imm]; bx reg`) whose literal holds the real
    function's VA. Anything else is not a chain step: the chain
    ends here (the target is a real function body, an import stub
    whose literal points outside the image, or data).
    """
    off = _rva_to_off(pe, va - pe.image_base)
    if off is None:
        return None
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB if is_thumb else CS_MODE_ARM)
    md.detail = False
    insns = list(_disasm(md, data[off:off + 16], va))
    if not insns:
        return None
    _o, raw_mne, op_str, _sz = insns[0]
    if raw_mne == "b":
        return _branch_target(pe, va - pe.image_base, op_str)
    if _base_mnemonic(raw_mne) == "ldr" and "[pc" in op_str:
        if op_str.startswith("pc,"):
            _lit, val_rva = _literal_target_rva(
                pe, data, va - pe.image_base, op_str, is_thumb)
            if val_rva is None:
                return None
            val_va = pe.image_base + val_rva
            return val_va if pe.image_base <= val_va < _image_end_va(pe) \
                else None
        if len(insns) >= 2 and _base_mnemonic(insns[1][1]) == "bx":
            _lit, val_rva = _literal_target_rva(
                pe, data, va - pe.image_base, op_str, is_thumb)
            if val_rva is None:
                return None
            val_va = pe.image_base + val_rva
            return val_va if pe.image_base <= val_va < _image_end_va(pe) \
                else None
    return None


def _resolve_alias_chain(pe: PEFile, data: bytes, target_va: int,
                         sorted_starts: list, exports_by_rva: dict,
                         is_thumb: bool, max_depth: int = 4):
    """Follow an alias chain to a real function start.

    Returns (target_rva, target_export_key_or_None) where the
    target is an export (key set) or an internal function start
    (key None), or None when the chain leaves the image, cycles,
    or ends at something that is not a function start. Depth is
    capped and visited VAs guard against cycles: a chain is a
    `b` / jump-through sequence, never a loop. A function start
    whose first instruction is itself an unconditional `b` (or
    jump-through) leaving that function is another chain step,
    not a terminus: jump-table entries chain (`b` -> `b` -> real
    function), and stopping at the middle entry would adopt the
    entry's (empty) count instead of the real function's.
    """
    func_starts = set(sorted_starts)
    seen: set[int] = set()
    cur = target_va
    for _ in range(max_depth):
        if cur in seen:
            return None
        seen.add(cur)
        rva = (cur - pe.image_base) & ~1
        exp = exports_by_rva.get(rva)
        if exp is not None or rva in func_starts:
            step = _decode_alias_step(pe, data, cur, is_thumb)
            if step is not None and step != cur:
                end = _next_start(sorted_starts, rva)
                if not (pe.image_base + rva
                        <= step < pe.image_base + end):
                    cur = step
                    continue
            return (rva, _export_key(exp) if exp is not None else None)
        nxt = _decode_alias_step(pe, data, cur, is_thumb)
        if nxt is None:
            return None
        cur = nxt
    return None


def _scan_callsites(pe: PEFile, data: bytes, module_lower: str,
                    exports_by_rva: dict, iat_map: dict,
                    thunk_map: dict, func_starts: set,
                    global_va_map) -> list[CallSite]:
    """Find every call site in this module and resolve its target.

    Returns CallSite records whose target is identified (same-module
    export via direct BL, or an import via IAT literal / thunk).
    """
    sites: list[CallSite] = []
    if Cs is None:
        return sites
    md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md_arm.detail = False
    md_arm.skipdata = True  # literal pools must not truncate the sweep
    md_thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md_thumb.detail = False
    md_thumb.skipdata = True

    # Sweep plan: whole executable sections in ARM mode, plus the
    # byte ranges of odd-RVA (Thumb) exports in Thumb mode.
    sweeps = []  # (mode, code, base_rva, is_thumb)
    exec_secs = [s for s in pe.sections
                 if s.characteristics & 0x20000000 and s.raw_size > 0]
    for s in exec_secs:
        sweeps.append(("arm", data[s.raw_offset:s.raw_offset + s.raw_size],
                       s.virtual_address, False))
    thumb_ranges = []
    for exp in exports_by_rva.values():
        if exp.rva & 1:
            thumb_ranges.append(exp.rva & ~1)
    thumb_ranges.sort()
    for i, start in enumerate(thumb_ranges):
        end = thumb_ranges[i + 1] if i + 1 < len(thumb_ranges) else None
        # Bound by the next function start after this one.
        nxt = [f for f in func_starts if f > start]
        cand = min([e for e in [end] + nxt if e is not None], default=None)
        if cand is None or cand - start > 4096:
            cand = start + 1024
        off = _rva_to_off(pe, start)
        if off is None or cand <= start:
            continue
        sweeps.append(("thumb", data[off:off + (cand - start)], start, True))

    seen_targets: set[tuple[int, str, str]] = set()
    for _mode, code, base_rva, is_thumb in sweeps:
        md = md_thumb if is_thumb else md_arm
        insns = list(_disasm(md, code, pe.image_base + base_rva))
        # Import jump stubs in this sweep: `ldr ip, [pc, #x]; ldr pc, [ip]`
        # (8-byte entries, usually at the start of .text), and the
        # 3-instruction form `ldr ip, [pc, #x]; ldr ip, [ip]; bx ip`
        # (12-byte entries; shape A). A BL to a stub is a call to
        # the import its literal points at. Shape A is the common
        # form in this ROM (9,312 stubs in 146/151 modules vs 278
        # shape-B stubs); only recognising shape B dropped ~97% of
        # import callers (round 24, exe-callers blind-spot audit).
        stub_map: dict[int, tuple] = {}
        for si in range(len(insns) - 1):
            rva_off, mne, op, _sz = insns[si]
            n_off, n_mne, n_op, _nsz = insns[si + 1]
            hit = None
            if (_base_mnemonic(mne) == "ldr" and op.startswith("ip, [pc")
                    and _base_mnemonic(n_mne) == "ldr"
                    and n_op.startswith("pc, [ip")):
                _lit, val_rva = _literal_target_rva(
                    pe, data, base_rva + rva_off, op, is_thumb)
                hit = iat_map.get(val_rva) if val_rva is not None else None
            elif (si + 2 < len(insns)
                    and _base_mnemonic(mne) == "ldr"
                    and op.startswith("ip, [pc")
                    and _base_mnemonic(n_mne) == "ldr"
                    and n_op.startswith("ip, [ip")):
                _t_off, t_mne, t_op, _tsz = insns[si + 2]
                if _base_mnemonic(t_mne) == "bx" \
                        and t_op.strip() == "ip":
                    _lit, val_rva = _literal_target_rva(
                        pe, data, base_rva + rva_off, op, is_thumb)
                    hit = iat_map.get(val_rva) \
                        if val_rva is not None else None
            if hit is not None:
                dll, nm, ordinal = hit
                stub_map[base_rva + rva_off] = (
                    dll, nm if nm else f"Ordinal_{ordinal}")
        # Index by position for look-back / look-ahead.
        for idx, (rva_off, raw_mnemonic, op_str, _sz) in enumerate(insns):
            mnemonic = _base_mnemonic(raw_mnemonic)
            rva = base_rva + rva_off
            target = None  # (dll_lower, key)
            is_call = False
            if mnemonic == "bl":
                imm = _parse_imm(op_str)
                if imm is not None:
                    # Capstone prints BL targets as absolute addresses.
                    target = _resolve_direct_target(
                        imm, pe, module_lower, exports_by_rva, global_va_map,
                        stub_map)
                    is_call = target is not None
            elif mnemonic == "blx":
                if op_str.startswith("#"):
                    imm = _parse_imm(op_str)
                    if imm is not None:
                        target = _resolve_direct_target(
                            imm, pe, module_lower, exports_by_rva, global_va_map,
                            stub_map)
                        is_call = target is not None
                else:
                    # BLX reg: resolve via a recent LDR reg,[pc] literal.
                    reg = op_str.strip()
                    lit = _find_literal_for_reg(insns, idx, reg, pe, data,
                                                base_rva, is_thumb)
                    if lit is not None:
                        target = _resolve_literal_target(lit, iat_map, thunk_map)
                        is_call = target is not None
            elif mnemonic == "bx":
                # Call-through: `mov lr, pc; bx rX` preceded by LDR rX,[pc].
                reg = op_str.strip()
                if idx >= 1 and insns[idx - 1][1] == "mov" and "lr, pc" in insns[idx - 1][2]:
                    lit = _find_literal_for_reg(insns, idx, reg, pe, data,
                                                base_rva, is_thumb)
                    if lit is not None:
                        target = _resolve_literal_target(lit, iat_map, thunk_map)
                        is_call = target is not None
            if not is_call or target is None:
                continue
            key = (rva, target[0], target[1])
            if key in seen_targets:
                continue
            seen_targets.add(key)
            sites.append(_callsite_evidence(
                pe, data, insns, idx, target, is_thumb, base_rva))
    return sites


def _resolve_direct_target(tgt_va: int, pe: PEFile, module_lower: str,
                           exports_by_rva: dict, global_va_map,
                           stub_map: dict | None = None):
    """Resolve a direct branch target VA to (dll_lower, export key)."""
    tgt_rva = tgt_va - pe.image_base
    exp = exports_by_rva.get(tgt_rva & ~1) or exports_by_rva.get(tgt_rva)
    if exp is not None:
        return (module_lower, _export_key(exp))
    if stub_map:
        hit = stub_map.get(tgt_rva & ~1) or stub_map.get(tgt_rva)
        if hit is not None:
            return hit
    if global_va_map:
        hit = global_va_map.get(tgt_va & ~1) or global_va_map.get(tgt_va)
        if hit is not None:
            return hit
    return None


def _find_literal_for_reg(insns, idx: int, reg: str, pe: PEFile,
                          data: bytes, base_rva: int, is_thumb: bool):
    """Walk back <= 8 insns for `LDR reg, [pc, #imm]`; return the
    literal VALUE as an RVA (value - image_base), or None."""
    for j in range(idx - 1, max(idx - 9, -1), -1):
        rva_off, mnemonic, op_str, _sz = insns[j]
        if _base_mnemonic(mnemonic) in ("bl", "blx", "bx", "b"):
            break
        if _base_mnemonic(mnemonic) == "ldr" and "[pc" in op_str:
            dest = _dest_reg("ldr", op_str)
            if _reg_num(dest) is not None and _reg_num(dest) == _reg_num(reg):
                _lit, val_rva = _literal_target_rva(
                    pe, data, base_rva + rva_off, op_str, is_thumb)
                return val_rva
    return None


def _resolve_literal_target(val_rva, iat_map: dict, thunk_map: dict):
    """A literal value (as RVA) -> (dll_lower, export key) via the IAT
    map, or None when it is not an import slot."""
    if val_rva is None:
        return None
    hit = iat_map.get(val_rva)
    if hit is not None:
        dll, name, ordinal = hit
        key = name if name else f"Ordinal_{ordinal}"
        return (dll, key)
    return None


def _is_setup_window_barrier(raw_mnemonic: str, mnemonic: str,
                             op_str: str, immediate: bool) -> bool:
    """True if the look-back in _callsite_evidence must stop here.

    Round-25 lever 1 (DEAD-AT-CALL): the window ends at ANY call,
    return or control transfer (round-10 R1/R6/R8) -- including one
    IMMEDIATELY before this call. The old code exempted the
    instruction at idx-1 (`j != idx - 1`), so the window walked
    past a back-to-back `bl` or a `mov lr, pc; bx r3` vtable call
    and counted that call's setup as this call's (the phantom-4
    mechanism: a call clobbers r0-r3, so setup above it cannot
    survive into this one; past a return the writes belong to
    another function entirely). Two fall-through-live shapes keep
    the exemption, and only at idx-1: a CONDITIONAL branch (R6:
    fall-through past it is a live path to this call) and a plain
    load (pop/ldm WITHOUT pc: not a return). `ldr pc, [...]` and
    `mov pc, lr` (any condition spelling) are control transfers
    with no fall-through at all, so they are never exempt: `ldr pc`
    after `mov lr, pc` is the COM vtable-call idiom, and without
    it a jump whose fall-through is unreachable. The same idiom is
    also spelled `mov pc, reg` (a function-pointer call through a
    register): the setup above it feeds THAT indirect call, and its
    return value -- not the writes above it -- feeds this call, so
    any `mov pc, <reg>` is a barrier too, not just `mov pc, lr`.
    """
    if mnemonic == "ldr" and op_str.startswith("pc,"):
        return True
    if mnemonic == "mov" and op_str.strip().startswith("pc,"):
        return True
    if mnemonic not in CALLSITE_BARRIER:
        return False
    if immediate:
        if mnemonic == "b" and raw_mnemonic != "b":
            return False
        if mnemonic in ("pop", "ldm", "ldmia", "ldmfd", "ldmib",
                        "ldmda", "ldmdb") and "pc" not in op_str:
            return False
    return True


def _callsite_evidence(pe: PEFile, data: bytes, insns, idx: int,
                       target, is_thumb: bool, base_rva: int) -> CallSite:
    """Argument + return-value evidence around one call site."""
    dll, key = target[0], target[1]
    cs = CallSite(target_dll=dll, target_key=key)
    # --- argument setup: scan back <= 18 insns to a barrier. ---
    written: dict[int, int] = {}   # reg -> insn index that set it
    stack_offs: set[int] = set()
    stack_writers: dict[int, int] = {}  # stack offset -> stored reg
    window: list[tuple[str, str]] = []  # (mnemonic, op_str), address order
    for j in range(idx - 1, max(idx - 19, -1), -1):
        _off, raw_mnemonic, op_str, _sz = insns[j]
        mnemonic = _base_mnemonic(raw_mnemonic)
        # Conditional branches ARE barriers (see CALLSITE_BARRIER):
        # setup above a cmp/beq may belong to a different path, and
        # its registers are stale for this call.
        if _is_setup_window_barrier(raw_mnemonic, mnemonic, op_str,
                                    j == idx - 1):
            break
        if mnemonic == "str" and "[sp" in op_str:
            imm = _sp_offset(op_str)
            if imm is not None and 0 <= imm < 256 and imm % 4 == 0:
                stack_offs.add(imm)
                # Nearest writer wins: the loop runs backwards, so
                # the first `str` seen for a slot is the value live
                # at the call.
                if imm not in stack_writers:
                    sm = re.match(r"\s*(r\d+)\s*,", op_str)
                    if sm:
                        stack_writers[imm] = int(sm.group(1)[1:])
        for r in sorted(_dest_regs(mnemonic, op_str)):
            if r not in written:
                written[r] = j
        window.append((mnemonic, op_str))
        # Round-25 lever 1, R7 leg: stop (INCLUSIVE) at the first
        # instruction that saves LR onto the stack -- the enclosing
        # function's prologue. Everything above it belongs to
        # inter-function dead space or another function, and its
        # writes are not setup for this call.
        if callsite_setup.is_prologue_tuple(mnemonic, op_str):
            break
    window.reverse()
    # Stack arguments: `str reg, [sp, #off]` slots contiguous from
    # offset 0. Callers write outgoing stack args into [sp+0],
    # [sp+4], ...; a local written at a higher offset (e.g.
    # [sp, #0x10]) is NOT a stack argument. (The old code required
    # a `sub sp, sp, #n` in the window; real callers allocate the
    # outgoing-args area in the prologue and just store into it, so
    # that requirement missed most stack arguments.)
    stack_n = 0
    while 4 * stack_n in stack_offs:
        stack_n += 1
    # Round-25 lever 1 (DEAD-AT-CALL, round-10 R1): only a write
    # whose value is still live at the call counts as setup for
    # THIS call. A write read after its last write (USED-before-
    # call: null-check, deref base, struct-field store, vtable
    # dispatch target, ...) served another purpose and votes
    # neither an argc nor a register-position type hint. Stack
    # slots are different: the store itself IS the stack argument's
    # setup, so a slot still counts (and its stored register's hint
    # still types the slot) even when that register was read by
    # the store -- hence stack hints keep the unfiltered `written`
    # map below, while register hints use only the dead writes.
    _cls, _dead = callsite_setup.classify_tuple_window(window)
    # Round-30 lever 2 (chained-bx phantom): when THIS call is itself
    # a register-indirect call (`mov lr, pc; bx reg` / `blx reg`),
    # the dispatch register holds the CALLEE ADDRESS, not an
    # argument: its value at the call IS the target, so it cannot
    # simultaneously be an argument. The target-load sequence in
    # the window (`ldr reg, [pc]` / `ldr reg, [reg]`) writes that
    # register dead-at-call, and the old rule counted it as setup
    # -- dead={3} -> phantom argc 4 for 1-arg FP helpers such as
    # __stod called through chained bx (39 sites across 5 caller
    # modules; the filtered modal 4 with hint slot 3 at 0.87 was
    # entirely this load). Exclude the dispatch register from
    # the dead-write votes (and from stack-slot typing below: a
    # stored dispatch value is the target address, not an
    # argument). Genuine r0-r2 setup below the previous chained
    # call still votes: only the dispatch register is removed,
    # never the whole window. Direct `bl`
    # calls and `blx #imm` have no dispatch register (op is an
    # immediate, _reg_num is None) and are unaffected.
    _call_mnemonic = _base_mnemonic(insns[idx][1])
    _call_op = insns[idx][2]
    dispatch_reg = None
    if _call_mnemonic in ("bx", "blx"):
        _rn = _reg_num(_call_op.strip())
        if _rn is not None and _rn <= 3:
            dispatch_reg = _rn
    dead_written = {r: j for r, j in written.items()
                    if r in _dead and r != dispatch_reg}
    if dead_written:
        argc = max(dead_written) + 1
        if stack_n:
            argc = max(argc, 4 + stack_n)
        cs.argc = argc
        for r, j in dead_written.items():
            hint, strong, const_kind = _arg_setup_hint(
                pe, data, insns, j, is_thumb, base_rva)
            if hint:
                cs.arg_types.setdefault(r, Counter())[hint] += 1
            if strong:
                cs.arg_strong.setdefault(r, set()).add(hint)
                if hint in ("LPWSTR", "LPSTR"):
                    cs.strings += 1
            if const_kind:
                cs.arg_consts.setdefault(r, Counter())[const_kind] += 1
        # Rule R2a: stack arguments carry types too. A stack slot in
        # the contiguous outgoing-args prefix holds the value its
        # stored register was set up with, so the stored register's
        # setup hint types the stack position (4 + slot/4). A slot
        # whose stored register was never written in the window is a
        # pass-through (forwarded from the caller's own argument) and
        # carries no type evidence; a slot outside the contiguous
        # prefix is a local spill, not an argument, and is ignored.
        for off in sorted(stack_offs):
            if off // 4 >= stack_n:
                continue
            pos = 4 + off // 4
            reg = stack_writers.get(off)
            if reg is None or reg not in written or reg == dispatch_reg:
                continue
            hint, strong, const_kind = _arg_setup_hint(
                pe, data, insns, written[reg], is_thumb, base_rva)
            if hint:
                cs.arg_types.setdefault(pos, Counter())[hint] += 1
            if strong:
                cs.arg_strong.setdefault(pos, set()).add(hint)
                if hint in ("LPWSTR", "LPSTR"):
                    cs.strings += 1
            if const_kind:
                cs.arg_consts.setdefault(pos, Counter())[const_kind] += 1
    elif stack_n:
        cs.argc = 4 + stack_n
    # --- return-value usage: scan forward <= 10 insns. ---
    for j in range(idx + 1, min(idx + 11, len(insns))):
        _off, mnemonic, op_str, _sz = insns[j]
        mnemonic = _base_mnemonic(mnemonic)
        if mnemonic in ("cmp", "tst", "teq") and op_str.startswith("r0"):
            cs.retval_checked_null = True
        elif mnemonic in ("beq", "bne", "bhi", "blo", "bcs", "bcc") and j <= idx + 3:
            if cs.retval_checked_null:
                pass
        elif mnemonic == "ldr" and "[r0" in op_str:
            cs.retval_used_ptr = True
        elif mnemonic == "str" and "[r0" in op_str:
            cs.retval_used_ptr = True
        elif mnemonic == "str" and op_str.startswith("r0"):
            cs.retval_stored = True
        elif mnemonic == "mov" and op_str.startswith(("r4, r0", "r5, r0", "r6, r0",
                                                       "r7, r0", "r1, r0", "r2, r0",
                                                       "r3, r0")):
            cs.retval_stored = True
        elif mnemonic in ("bx", "pop") and ("lr" in op_str or "pc" in op_str):
            cs.retval_returned = True
            break
        elif mnemonic in ("bl", "blx"):
            break
        elif mnemonic == "mov" and op_str.startswith("r0,"):
            cs.retval_ignored = True
            break
        # If r0 is overwritten before any use, later uses belong to
        # the new value, not to this call's return value: stop.
        dest = _dest_reg(mnemonic, op_str)
        if dest == "r0":
            break
    return cs

# ---------------------------------------------------------------------------
# Per-module driver + cache
# ---------------------------------------------------------------------------

def analyze_module(name: str, pe_bytes: bytes, global_va_map=None):
    """Disassemble one module; return derived evidence (cacheable).

    Result dict (all JSON/pickle-safe):
      module, exports: [{key, ordinal, rva, name, forwarder}],
      owncode: {key: OwnCode-as-dict},
      callsites: [CallSite-as-dict],
      thunk_map: {rva: (dll, key)},
      pdb: str|None, n_insns, n_funcs
    """
    pe = parse_pe(pe_bytes)
    module_lower = name.lower()
    exports = pe.exports
    exports_by_rva = {}
    for e in exports:
        if e.forwarder is None:
            exports_by_rva.setdefault(e.rva & ~1, e)
    pdata = _pdata_functions(pe, pe_bytes, name)
    func_starts = set(pdata.starts)
    for e in exports:
        if e.forwarder is None:
            func_starts.add(e.rva & ~1)
    if pe.entry_rva:
        func_starts.add(pe.entry_rva & ~1)
    sorted_starts = sorted(func_starts)
    iat_map = _import_iat_map(pe, pe_bytes)
    pdb = _debug_pdb(pe, pe_bytes)

    # --- thunk map: functions that jump through an IAT slot. ---
    # The same sweep also records every function start's read-
    # before-write set and live-at-call set (round-6 P6): the
    # callee-aware sealing pass below needs them, and re-scanning
    # every start a second time would double the analyze cost.
    thunk_map: dict[int, tuple] = {}
    rbw_by_start: dict[int, dict] = {}
    for start in sorted_starts:
        # Exact .pdata end + mode when available; otherwise the next
        # start in ARM mode (the old behaviour). An exact end stops
        # the scan at the true function end instead of bleeding into
        # the next function (padding / literal pools in between).
        end, is_thumb = pdata.scan_bounds(
            start, _next_start(sorted_starts, start))
        oc0 = _scan_function_owncode(pe, pe_bytes, start, end, is_thumb)
        rbw_by_start[start] = {
            "rbw": oc0.rbw_regs, "live": oc0.live_at_call,
            "saw_return": oc0.saw_return,
            "wrapper_shape": oc0.wrapper_shape,
            "is_thunk": oc0.is_thunk,
            "is_tailcall_alias": oc0.is_tailcall_alias,
            # Round-28 P8: per-call (target VA, regs live at the
            # call) for the consumed-set fixpoint below. Stored
            # per start (not per export) so internal helpers count.
            "calls": oc0.call_live,
        }
        if oc0.is_thunk and oc0.thunk_kind == "iat":
            # Resolve the literal to an IAT slot.
            off = _rva_to_off(pe, start)
            if off is None:
                continue
            code = pe_bytes[off:off + 32]
            md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
            md.detail = False
            for rva_off, mne, op, _sz in _disasm(md, code, pe.image_base + start):
                if mne == "ldr" and "[pc" in op:
                    _lit, val_rva = _literal_target_rva(
                        pe, pe_bytes, start + rva_off, op, False)
                    hit = iat_map.get(val_rva) if val_rva is not None else None
                    if hit is not None:
                        dll, nm, ordinal = hit
                        thunk_map[start] = (dll, nm if nm else f"Ordinal_{ordinal}")
                    break

    # --- Round-28 P8: consumed-set fixpoint. consumed[s] is the set
    # of incoming argument registers whose value can affect the
    # function at s: its own read-before-write set, plus any
    # register live at a direct call whose value the callee in turn
    # consumes. Least fixpoint from the RBW seeds (sets only grow,
    # bounded by {r0..r3}); a register forwarded to an
    # unverifiable target (unresolved, thunk, alias, no return,
    # Thumb export) is NOT counted -- the safe direction for an
    # arity claim is to under-count, unlike the P6 sealing pass,
    # whose leak (RBW UNION live-at-call) deliberately
    # over-counts: a callee that merely leaves a register
    # untouched (CatW-inner's r3 at its strlen call) would
    # otherwise invent a phantom argument.
    for _round in range(64):
        changed = False
        for start, info in rbw_by_start.items():
            cur = info.setdefault("consume", set(info.get("rbw") or []))
            for tgt_va, live_regs in (info.get("calls") or []):
                if tgt_va is None:
                    continue
                trva = (tgt_va - pe.image_base) & ~1
                exp = exports_by_rva.get(trva)
                if exp is not None and (exp.rva & 1):
                    continue
                tgt = rbw_by_start.get(trva)
                if tgt is None or tgt.get("is_thunk") \
                        or tgt.get("is_tailcall_alias"):
                    continue
                # NOTE: no saw_return requirement here, unlike the
                # P6 sealing pass and the P8 direct step below. A
                # callee that exits by tail call (the vsnprintf core
                # is one: it reads r0/r2/r3 up front and never
                # reaches a `bx lr` in the scanned range) still
                # consumes the registers its prologue reads; its
                # read-before-write set is measured from the
                # function start and does not depend on reaching a
                # return. Requiring a return here would blind the
                # fixpoint one hop too early and lose genuine
                # depth-2 pass-through (StringCchVPrintfW's r2/r3
                # flow wrapper -> inner -> engine -> core).
                add = set(live_regs) & set(tgt.get("consume") or [])
                if not add <= cur:
                    cur |= add
                    changed = True
        if not changed:
            break

    # --- own-code evidence per export. ---
    owncode: dict[str, dict] = {}
    for e in exports:
        if e.forwarder is not None:
            continue
        start = e.rva & ~1
        # Exact .pdata end + mode when the export has an entry with
        # a usable end; otherwise the next start, with Thumb from
        # the odd RVA (the old behaviour).
        entry = pdata.by_start.get(start)
        if entry is not None and entry.has_exact_end:
            end, is_thumb = entry.end_rva, entry.is_thumb
        else:
            end = _next_start(sorted_starts, start)
            is_thumb = bool(e.rva & 1)
        oc = _scan_function_owncode(pe, pe_bytes, start, end, is_thumb)
        owncode[_export_key(e)] = _owncode_dict(oc)

    # --- Round-6 rule P4: resolve tail-call aliases to their target's
    # count. An alias's own body is one branch, so its own argc is
    # None; the target (an export in this module, or an internal
    # function start reached through a jump-table `b` chain) is
    # scanned in the alias's mode and its count adopted. A target
    # that is itself an alias contributes its own adopted count
    # (one more indirection, depth-limited by the chain walk). A
    # target that is a thunk / has no count adopts nothing.
    # Resolution runs to a fixpoint (bounded rounds): an alias may
    # point at another alias that is resolved later in export order,
    # and one round would miss it.
    for _round in range(4):
        progress = False
        for e in exports:
            if e.forwarder is not None:
                continue
            key = _export_key(e)
            entry = owncode[key]
            if not entry.get("is_tailcall_alias"):
                continue
            if entry.get("alias_argc") is not None:
                continue
            tgt_va = entry.get("alias_target_va")
            if tgt_va is None:
                continue
            res = _resolve_alias_chain(
                pe, pe_bytes, tgt_va, sorted_starts, exports_by_rva,
                bool(e.rva & 1))
            if res is None:
                continue
            tgt_rva, tgt_key = res
            entry["alias_target_rva"] = tgt_rva
            entry["alias_target_key"] = tgt_key
            if tgt_key is not None and tgt_key in owncode:
                tgt = owncode[tgt_key]
            else:
                # Exact .pdata end + mode for the internal target when
                # available; otherwise the next start in the alias's
                # mode (the old behaviour).
                tgt_entry = pdata.by_start.get(tgt_rva)
                if tgt_entry is not None and tgt_entry.has_exact_end:
                    tgt_end, tgt_thumb = (tgt_entry.end_rva,
                                          tgt_entry.is_thumb)
                else:
                    tgt_end = _next_start(sorted_starts, tgt_rva)
                    tgt_thumb = bool(e.rva & 1)
                tgt = _owncode_dict(_scan_function_owncode(
                    pe, pe_bytes, tgt_rva, tgt_end, tgt_thumb))
            tgt_argc = tgt.get("argc")
            if tgt_argc is None and tgt.get("alias_argc") is not None:
                tgt_argc = tgt.get("alias_argc")
                entry["alias_argc_reg"] = tgt.get("alias_argc_reg")
                entry["alias_argc_stack"] = tgt.get("alias_argc_stack")
                entry["alias_returns_value"] = tgt.get("alias_returns_value")
                entry["alias_returns_boolish"] = tgt.get("alias_returns_boolish")
                entry["alias_returns_ptr"] = tgt.get("alias_returns_ptr")
                entry["alias_saw_return"] = tgt.get("alias_saw_return")
                entry["alias_arg_deref"] = tgt.get("alias_arg_deref")
                entry["alias_stack_ptr"] = tgt.get("alias_stack_ptr")
            else:
                entry["alias_argc_reg"] = tgt.get("argc_reg")
                entry["alias_argc_stack"] = tgt.get("argc_stack")
                entry["alias_returns_value"] = tgt.get("returns_value")
                entry["alias_returns_boolish"] = tgt.get("returns_boolish")
                entry["alias_returns_ptr"] = tgt.get("returns_ptr")
                entry["alias_saw_return"] = tgt.get("saw_return")
                entry["alias_arg_deref"] = tgt.get("arg_deref")
                entry["alias_stack_ptr"] = tgt.get("stack_ptr")
            entry["alias_argc"] = tgt_argc
            if tgt_argc is not None:
                progress = True
        if not progress:
            break

    # --- Round-6 rule P6: callee-aware sealing. A body that reads
    # no argument itself is sealed outright only when nothing is
    # live at any call. When registers ARE live at a call, the
    # body may still be sealed if every direct callee provably
    # neither reads nor forwards THOSE registers: for each call,
    # the callee's read-before-write set UNION its own live-at-call
    # set (what it forwards onward) must be disjoint from the
    # registers live at THAT call (a later call may happen after
    # every register was written, so the check is per-call, not
    # over the union). The check is depth-1 (a callee's callees
    # are not checked, so a sealed-via-callee verdict is weaker
    # than a direct seal and is recorded as such), ARM-only (the
    # per-start sweep above now scans each start in its .pdata
    # mode, but the sealing logic was validated ARM-only, so Thumb
    # callers and Thumb callees still fail the check), and it refuses
    # jump-through callees (a thunk's real reads live in its
    # external target; an alias's in its in-image target, whose
    # leak this pass does not follow) and any call whose target
    # could not be resolved in-image. A STUB callee is allowed:
    # it has no target, so its own scan is the whole story -- its
    # leak is rbw UNION live-at-call, checked as usual (a stub
    # that forwards live registers onward still leaks them).
    for e in exports:
        if e.forwarder is not None:
            continue
        key = _export_key(e)
        entry = owncode[key]
        if entry.get("sealed_zero"):
            continue
        if entry.get("argc") is not None \
                or entry.get("alias_argc") is not None:
            continue
        if entry.get("is_thunk") or entry.get("is_tailcall_alias"):
            continue
        if entry.get("saw_tailcall"):
            continue
        if not entry.get("saw_return") or entry.get("argc_stack"):
            continue
        if entry.get("rbw_regs") or not entry.get("live_at_call"):
            continue
        if e.rva & 1:
            continue  # Thumb caller: callee scans are ARM-mode
        if not entry.get("call_live"):
            continue
        sealed = True
        for tgt_va, live_regs in entry["call_live"]:
            live = set(live_regs)
            if not live:
                continue
            if tgt_va is None:
                sealed = False
                break
            trva = (tgt_va - pe.image_base) & ~1
            exp = exports_by_rva.get(trva)
            if exp is not None and (exp.rva & 1):
                sealed = False
                break
            info = rbw_by_start.get(trva)
            if info is None or not info.get("saw_return") \
                    or info.get("is_thunk") \
                    or info.get("is_tailcall_alias"):
                sealed = False
                break
            leak = set(info.get("rbw") or []) | set(info.get("live") or [])
            if leak & live:
                sealed = False
                break
        if sealed:
            entry["sealed_zero"] = True
            entry["sealed_via_callee"] = True

    # --- Round-28 P8: wrapper pass-through argc. A thin wrapper
    # (validate one argument, then BL to an inner routine) never
    # READS the registers it forwards, so the read-before-write
    # scan undercounts it: the wrapper's own argc is the count of
    # registers it reads itself, but the API's arity is the count
    # its inner routine consumes. For each direct BL target, the
    # callee's CONSUMED set (the fixpoint above: its own
    # read-before-write set plus registers it forwards to a
    # callee that consumes them) is the arity the callee
    # consumes. When that set is a contiguous prefix {0..k-1}
    # with k greater than the wrapper's own argc, and the wrapper
    # forwards at least one register in [own_argc, k) to that
    # callee -- i.e. the forwarded register is live at the call
    # AND consumed by the callee -- the wrapper's effective argc
    # is k, recorded here as a CANDIDATE (passthrough_argc).
    # _infer_one adopts it only when the call-site votes
    # corroborate (their register-part mode equals k with >= 2
    # sites and share >= 0.80); without that corroboration the
    # candidate is inert.
    # Guards (mirroring the P6 sealing pass): ARM callers only
    # (the per-start sweep's callee scans were validated ARM-only),
    # no thunks / tail-call aliases / tail calls (their count lives
    # in the target), no stack arguments (the consumed set is
    # register-only and must not disturb the APCS stack floor),
    # and a callee is usable only when its own scan is complete
    # (saw_return, not a thunk/alias, not Thumb). A callee whose
    # consumed set is empty consumes no incoming register -- the
    # MapCallerPtr control: its live r1-r3 are stale, not
    # forwarded arguments, so no candidate is recorded. A callee
    # whose consumed set has a gap (e.g. {0, 2}) is not a prefix
    # and is refused: a real argument list has no holes.
    for e in exports:
        if e.forwarder is not None:
            continue
        key = _export_key(e)
        entry = owncode[key]
        if entry.get("is_thunk") or entry.get("is_tailcall_alias"):
            continue
        if entry.get("saw_tailcall"):
            continue
        if not entry.get("saw_return") or entry.get("argc") is None:
            continue
        if entry.get("argc_stack"):
            continue
        if e.rva & 1:
            continue  # Thumb caller: callee scans are ARM-mode
        if not entry.get("call_live"):
            continue
        own_argc = entry["argc"]
        best_k = None
        best_tgt = None
        best_fwd = None
        best_consumed = None
        for tgt_va, live_regs in entry["call_live"]:
            if tgt_va is None:
                continue
            trva = (tgt_va - pe.image_base) & ~1
            exp = exports_by_rva.get(trva)
            if exp is not None and (exp.rva & 1):
                continue  # Thumb callee: skip this call
            info = rbw_by_start.get(trva)
            if info is None or not info.get("saw_return") \
                    or info.get("is_thunk") \
                    or info.get("is_tailcall_alias"):
                continue
            consumed = set(info.get("consume") or [])
            if not consumed:
                continue
            k = max(consumed) + 1
            if consumed != set(range(k)):
                continue  # gapped consumed set: not an argument prefix
            if k <= own_argc:
                continue
            forwarded = set(live_regs) & consumed
            if not (forwarded & set(range(own_argc, k))):
                continue  # forwards no NEW register to this callee
            if best_k is None or k > best_k:
                best_k, best_tgt = k, trva
                best_fwd = sorted(forwarded)
                best_consumed = sorted(consumed)
        if best_k is not None:
            entry["passthrough_argc"] = best_k
            entry["passthrough_target_rva"] = best_tgt
            entry["passthrough_forwarded"] = best_fwd
            entry["passthrough_consumed"] = best_consumed

    # --- Round-6 P6: jump-through call liveness. For each export,
    # record which incoming registers are live at a call whose
    # target this module cannot verify: a call out of the image,
    # or a call to a jump-through (a thunk, a tail-call alias, or
    # a body that never returns, e.g. an import jump stub). A
    # stub-tier candidate with a nonempty list forwards live
    # arguments to such a target, so its 0-arg proposal rests on
    # the stub shape + Ghidra alone and carries a warning note
    # (see round6_record_correction). A callee whose own scan is
    # complete (shape "stub" with a return, or a real function)
    # is verifiable and does not count here, even when it
    # forwards live registers onward -- that is the known
    # _flushall pattern, covered by the Ghidra corroboration.
    for e in exports:
        if e.forwarder is not None:
            continue
        key = _export_key(e)
        entry = owncode[key]
        jtl: set[int] = set()
        for tgt_va, live_regs in entry.get("call_live", []):
            live = set(live_regs)
            if not live:
                continue
            if tgt_va is None:
                jtl |= live
                continue
            trva = (tgt_va - pe.image_base) & ~1
            info = rbw_by_start.get(trva)
            if info is None or not info.get("saw_return") \
                    or info.get("is_thunk") \
                    or info.get("is_tailcall_alias") \
                    or info.get("wrapper_shape") in (
                        "thunk", "tailcall-alias"):
                jtl |= live
        entry["jumpthrough_call_live"] = sorted(jtl)

    # --- call sites in this module. ---
    raw_sites = _scan_callsites(pe, pe_bytes, module_lower, exports_by_rva,
                                iat_map, thunk_map, func_starts, global_va_map)
    # BL to a thunk resolves via thunk_map (target is the thunk's import).
    # _scan_callsites only resolves direct BLs to exports; add thunk calls:
    # they appear as direct BLs to a thunk RVA, which _resolve_direct_target
    # maps to the thunk export itself -- retarget those here.
    sites = []
    for cs in raw_sites:
        sites.append({
            "target_dll": cs.target_dll, "target_key": cs.target_key,
            "argc": cs.argc,
            "arg_types": {str(k): dict(v) for k, v in cs.arg_types.items()},
            "arg_strong": {str(k): sorted(v)
                           for k, v in cs.arg_strong.items()},
            "arg_consts": {str(k): dict(v)
                           for k, v in cs.arg_consts.items()},
            "retval_checked_null": cs.retval_checked_null,
            "retval_used_ptr": cs.retval_used_ptr,
            "retval_stored": cs.retval_stored,
            "retval_returned": cs.retval_returned,
            "retval_ignored": cs.retval_ignored,
            "strings": cs.strings,
        })
    return {
        "module": module_lower,
        "exports": [{"key": _export_key(e), "ordinal": e.ordinal, "rva": e.rva,
                     "name": e.name, "forwarder": e.forwarder}
                    for e in exports],
        "owncode": owncode,
        "callsites": sites,
        "thunk_map": {str(k): list(v) for k, v in thunk_map.items()},
        "pdb": pdb,
        "n_funcs": len(sorted_starts),
    }


def _next_start(sorted_starts: list[int], start: int) -> int:
    for s in sorted_starts:
        if s > start:
            return s
    return start + 4096


def _cache_path(cache_dir: str, module_lower: str, pe_bytes: bytes) -> str:
    h = hashlib.sha256(pe_bytes).hexdigest()[:12]
    safe = re.sub(r"[^a-z0-9_.-]", "_", module_lower)
    return os.path.join(cache_dir, f"{safe}-v{CACHE_VERSION}-{h}.pkl")


def analyze_module_cached(name: str, pe_bytes: bytes, cache_dir: str,
                          global_va_map=None):
    """analyze_module with a per-module pickle cache (derived evidence)."""
    path = _cache_path(cache_dir, name.lower(), pe_bytes)
    if cache_dir and os.path.exists(path):
        try:
            with open(path, "rb") as f:
                return pickle.load(f)
        except Exception:
            pass
    result = analyze_module(name, pe_bytes, global_va_map)
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            pickle.dump(result, f, protocol=4)
        os.replace(tmp, path)
    return result


# ---------------------------------------------------------------------------
# Aggregation: evidence -> prototype + provenance
#
# v5 engine-refinement rules (general rules, each justified by its
# mechanism; see the report work/inference/v5-engine-refinements-
# report.md for the per-rule justification, synthetic test and
# variant validation):
#
# R1 REGISTER-PART AGREEMENT. A call-site argument count is two
#    counts in one: up to 4 register arguments (r0-r3, the ARM APCS
#    limit) plus stack arguments. A site that shows only the 4
#    registers for an 8-argument function has NOT disagreed with the
#    function: its stack arguments are simply unobserved (forwarded
#    from the caller's own stack, or stored outside the look-back
#    window). So a vote agrees with own-code argc when their
#    REGISTER parts agree (min(vote, 4) == min(own, 4)); only a
#    register-part disagreement is a split. The old rule compared
#    totals, so every stack-argument function looked "split" and
#    could never reach high confidence.
# R2 STACK ARGUMENTS CARRY TYPES. (R2a) At a call site the stored
#    register's setup hint types the stack slot it is stored into.
#    (R2b) In the callee, a stack argument whose loaded value is
#    used as a load/store base holds an address by construction.
#    The old engine counted stack arguments but always typed them
#    DWORD: 2,583 stack positions in inference-v4.1-final.json were
#    all DWORD, none typed.
# R3 STRONG LITERALS AND THE CONST:1 REFUTATION. (R3a) A string
#    literal or image-address literal is an address by
#    construction, so one agreeing site adopts it (a site agrees
#    when its register part matches the kept argc -- the
#    corroboration guards against conditional-path attribution
#    noise in the look-back). (R3b) A position typed as a pointer
#    from body dereference alone is REFUTED when every agreeing
#    caller passes the nonzero small constant 1: a valid pointer
#    is never the literal 1 (only 0/NULL is a valid constant
#    pointer). const:0 alone neither adopts nor refutes (NULL and
#    integer 0 are indistinguishable), and a base+offset arithmetic
#    value ("ptr") never adopts alone (its base may be an integer
#    or a pointer -- the two cases are indistinguishable locally).
#    By the ARM calling convention the value in r0-r(kept-1) at a
#    call IS that call's argument, so a mode disagreement never
#    blocks TYPE evidence for positions inside the kept argc; it
#    blocks COUNT evidence only (rule R1).
# ---------------------------------------------------------------------------

def register_part(argc: int | None) -> int | None:
    """The register part of an argument count (ARM APCS: at most 4
    arguments arrive in r0-r3; the rest arrive on the stack)."""
    if argc is None:
        return None
    return min(argc, 4)


def callsite_register_agrees(site_argc: int | None,
                             kept_argc: int | None) -> bool:
    """True when a call site's argument count agrees with the kept
    count in registers (rule R1). A site showing 4 registers for a
    5+-argument function agrees: its stack arguments are unobserved,
    not absent. A site showing 4 registers for a 1-argument function
    disagrees: registers r1-r3 were set up for something else."""
    s, k = register_part(site_argc), register_part(kept_argc)
    if s is None or k is None:
        return False
    return s == k


def _choose_argc(own_argc, cs_argcs):
    """Converge on an argument count from own-code + call-site votes.

    Own-code evidence ALWAYS outranks call sites when present: the
    function body shows which registers/stack slots it actually
    reads. A call site only ever sees the registers set up in its
    look-back window, so it both undercounts (stack arguments
    forwarded from the caller's own stack) and overcounts (stale
    r0-r3 writes left over from earlier computations in the caller).
    Call sites decide only when own code gives no count.

    Split detection is REGISTER-PART based (rule R1): a vote of 4
    for an 8-argument function agrees in registers (its stack
    arguments are unobserved, not contradicted); a vote of 4 for a
    1-argument function disagrees. n_agree counts votes whose
    register part matches own-code argc.

    Returns (argc_or_None, n_sites, n_agree, split_bool)."""
    votes = Counter(a for a in cs_argcs if a is not None)
    n_sites = len(cs_argcs)
    if own_argc is not None:
        if not votes:
            return own_argc, n_sites, 0, False
        own_reg = register_part(own_argc)
        reg_votes = Counter(min(a, 4) for a in cs_argcs if a is not None)
        reg_mode, reg_mode_n = reg_votes.most_common(1)[0]
        split = reg_mode != own_reg and reg_mode_n >= 2
        n_agree = sum(n for v, n in votes.items()
                      if min(v, 4) == own_reg)
        return own_argc, n_sites, n_agree, split
    if not votes:
        return None, 0, 0, False
    total = sum(votes.values())
    best, best_n = votes.most_common(1)[0]
    split = len(votes) > 1 and best_n <= total * 0.6
    return best, n_sites, best_n, split


def _choose_arg_type(votes: dict) -> str:
    """Pick a parameter type from per-position call-site hint votes."""
    if not votes:
        return "DWORD"
    # String evidence is the strongest signal (a literal string is
    # unambiguously a string pointer); pointer evidence next.
    total = sum(votes.values())
    for t in ("LPWSTR", "LPSTR"):
        if votes.get(t, 0) >= max(2, total // 2):
            return t
    if votes.get("LPVOID", 0) >= max(2, total // 2):
        return "LPVOID"
    if votes.get("FARPROC", 0) >= max(2, total // 2):
        return "FARPROC"
    return "DWORD"


def _choose_ret(own: dict, sites: list[dict]):
    """Return type from own-code + call-site return usage, or None
    when the evidence cannot tell (the prototype then uses the
    generic DWORD placeholder, and the return type alone never
    disagrees with a reference return).

    A 'void' claim requires actually reaching a return without
    writing r0; if the scan never reached a return (tail call, jump
    table, thunk), the return type is unknown -> None.
    """
    if not own.get("returns_value", False):
        if not own.get("saw_return", False):
            return None
        if any(s.get("retval_checked_null") or s.get("retval_used_ptr")
               or s.get("retval_stored") for s in sites):
            return "DWORD"
        return "void"
    if own.get("returns_boolish") and any(
            s.get("retval_checked_null") for s in sites):
        return "BOOL"
    if own.get("returns_ptr") or any(s.get("retval_used_ptr") for s in sites):
        return "LPVOID"
    return None
    if own.get("returns_boolish") and any(
            s.get("retval_checked_null") for s in sites):
        return "BOOL"
    if own.get("returns_ptr") or any(s.get("retval_used_ptr") for s in sites):
        return "LPVOID"
    return "DWORD"


def _build_inferred_prototype(name: str, argc, arg_types: dict, ret: str) -> str:
    if argc is None:
        return f"void *{name}(void);"
    if argc == 0:
        return f"{ret} {name}(void);"
    params = []
    for i in range(argc):
        t = arg_types.get(i, "DWORD")
        params.append(f"{t} a{i}")
    return f"{ret} {name}({', '.join(params)});"


# ---------------------------------------------------------------------------
# Stream-driver contract rule (round 4, adopted for final6).
#
# Mechanism (CE convention, not per-device fitting): a Windows CE stream
# driver exposes its interface through a dispatch table of entry points
# named XXX_<verb> (or the bare verb). The OS calls each entry with a
# FIXED arg count defined by the stream-driver interface, so when a
# module is demonstrably a stream driver (it exports many distinct
# stream-entry tails — the dispatch table, in effect) an export whose
# name is a stream entry may be given the contract arg count even
# though its own body is a stub that reads no args. The contract is
# ONE clue, so the result is tier "low", never "medium" (medium needs
# two agreeing clues); it never demotes anything, because it only
# touches records still tier "none".
#
# XXX_Cancel is NOT in the table: its arg count is unconfirmed, and no
# Cancel export exists in any image examined so far. The rule never
# assigns it.
#
# XXX_Init is version-dependent (Microsoft Learn): CE < 5 passes one
# arg (DWORD dwContext); CE >= 5 passes two (LPCTSTR pContext plus a
# bus context — DWORD dwBusContext on 5.0, LPCVOID lpvBusContext on
# 6.0). The version is read from the INPUT IMAGE at runtime (the
# modal MajorSubsystemVersion across the image's PE headers — the
# same mechanism sdk/generate.py uses for the kit's OS version), never
# hardcoded. When the version is unknown the Init branch cannot be
# evaluated, so Init records are left alone (conservative miss); the
# version-independent verbs are unaffected.
# ---------------------------------------------------------------------------

#: Stream-interface verbs (Cancel deliberately absent — see above).
STREAM_DRIVER_VERBS = ("Init", "Deinit", "PreDeinit", "Open", "Close",
                       "PreClose", "Read", "Write", "Seek", "IOControl",
                       "PowerUp", "PowerDown")

#: Contract arg counts for the version-independent verbs.
STREAM_DRIVER_ARGC = {"Deinit": 1, "PreDeinit": 1, "Open": 3, "Close": 1,
                      "PreClose": 1, "Read": 3, "Write": 3, "Seek": 3,
                      "IOControl": 7, "PowerUp": 1, "PowerDown": 1}

#: A module is driver-like when it exports at least this many DISTINCT
#: stream-entry tails (the dispatch-table shape). The threshold is the
#: D-report criterion (round 4): a module with >= 6 distinct tails is
#: a stream driver; fewer is not enough to infer the contract.
STREAM_DRIVER_MIN_TAILS = 6

#: CE major version at which XXX_Init gained its second argument.
STREAM_DRIVER_INIT_BRANCH_MAJOR = 5


def stream_entry_verb(export_name: str) -> str | None:
    """The stream-interface verb of an export name, or None.

    Matches the bare verb (``Open``) or a prefixed entry point
    (``CSP_Open``). Anything else — including ``XXX_Cancel`` — is not
    a stream entry.
    """
    for verb in STREAM_DRIVER_VERBS:
        if export_name == verb or export_name.endswith("_" + verb):
            return verb
    return None


def driver_init_argc(ce_version) -> int | None:
    """Contract arg count for XXX_Init for an image CE version.

    ``ce_version`` is a ``(major, minor)`` int pair read from the
    input image (modal PE subsystem version), or None when unknown.
    Returns 1 for CE < 5, 2 for CE >= 5, and None when the version is
    unknown (the branch cannot be evaluated — the caller leaves the
    record alone).
    """
    if ce_version is None:
        return None
    try:
        major = int(ce_version[0])
    except (TypeError, ValueError, IndexError):
        return None
    return 1 if major < STREAM_DRIVER_INIT_BRANCH_MAJOR else 2


def driver_init_prototype(export_name: str, ce_version) -> str | None:
    """Contract prototype for an XXX_Init entry, or None if unknown.

    CE < 5: ``DWORD XXX_Init(DWORD dwContext);``
    CE 5.x: ``DWORD XXX_Init(LPCTSTR pContext, DWORD dwBusContext);``
    CE >= 6: ``DWORD XXX_Init(LPCTSTR pContext, LPCVOID lpvBusContext);``
    Version unknown: None (no guess — the record stays ``none``).
    """
    argc = driver_init_argc(ce_version)
    if argc is None:
        return None
    if argc == 1:
        return f"DWORD {export_name}(DWORD dwContext);"
    major = int(ce_version[0])
    if major == STREAM_DRIVER_INIT_BRANCH_MAJOR:
        return (f"DWORD {export_name}(LPCTSTR pContext, "
                f"DWORD dwBusContext);")
    return (f"DWORD {export_name}(LPCTSTR pContext, "
            f"LPCVOID lpvBusContext);")


def _stream_driver_prototype(export_name: str, verb: str,
                             ce_version) -> str | None:
    """Contract prototype for a stream entry, or None if unassignable."""
    if verb == "Init":
        return driver_init_prototype(export_name, ce_version)
    argc = STREAM_DRIVER_ARGC[verb]
    if argc == 0:  # pragma: no cover - no zero-arg verb in the table
        return f"DWORD {export_name}(void);"
    params = ", ".join(f"DWORD a{i}" for i in range(argc))
    return f"DWORD {export_name}({params});"


def apply_stream_driver_rule(results: dict, ce_version) -> list[dict]:
    """Apply the stream-driver contract rule to inference results.

    ``results`` is the ``{module: {export: record}}`` inference
    structure (modified in place). ``ce_version`` is the image CE
    version as a ``(major, minor)`` int pair, or None when unknown.

    A record is rewritten only when it is still tier ``none`` in a
    driver-like module (``>= STREAM_DRIVER_MIN_TAILS`` distinct
    stream-entry tails across the module's exports) and its export
    name is a stream entry. The rewrite sets the contract prototype,
    tier ``low``, source ``inferred``, and appends the provenance
    tags ``v5:source:stream-contract`` and
    ``ce:stream-driver-<verb>`` to the record's evidence (any
    pre-existing evidence is kept). Returns the list of changes
    (one dict per rewritten record); the caller owns counting.
    """
    tails: dict[str, set] = defaultdict(set)
    for mod, mod_out in results.items():
        for key in mod_out:
            verb = stream_entry_verb(key)
            if verb is not None:
                tails[mod].add(verb)
    driver_like = {m for m, s in tails.items()
                   if len(s) >= STREAM_DRIVER_MIN_TAILS}
    changes = []
    for mod in sorted(results):
        if mod not in driver_like:
            continue
        for key in sorted(results[mod]):
            entry = results[mod][key]
            if entry.get("sig_confidence") != "none":
                continue
            verb = stream_entry_verb(key)
            if verb is None:
                continue
            proto = _stream_driver_prototype(key, verb, ce_version)
            if proto is None:
                continue  # e.g. Init with an unknown CE version
            tags = ["v5:source:stream-contract",
                    f"ce:stream-driver-{verb}"]
            evidence = list(entry.get("sig_evidence") or [])
            for tag in tags:
                if tag not in evidence:
                    evidence.append(tag)
            changes.append({
                "module": mod, "export": key, "verb": verb,
                "old_prototype": entry.get("prototype"),
                "new_prototype": proto,
                "old_tier": entry.get("sig_confidence"),
                "new_tier": "low", "tags_added": tags,
            })
            entry["prototype"] = proto
            entry["sig_confidence"] = "low"
            entry["sig_source"] = "inferred"
            entry["sig_evidence"] = evidence
    return changes


#: A (module, prefix) family is driver-like when it carries at least
#: this many DISTINCT stream-entry verbs. The threshold is the
#: round-4 worker-A family guard (see round4-final6-report.md): a
#: family such as dvfc.dll's DVF_* (5 verbs) or waveapi.dll's WAM_*
#: (5 verbs) is a stream driver even though its module has only 5
#: distinct tails and so fails the >= 6 module criterion above.
#: A 2-verb family (e.g. afd.dll's bare Init, usbmsfn.dll's bare
#: Deinit) is not enough to infer the contract.
STREAM_DRIVER_MIN_FAMILY_VERBS = 3


def stream_driver_family_prefix(export_name: str, verb: str) -> str:
    """The prefix of a stream entry: ``DVF`` for ``DVF_Open`` (the
    part before ``_<verb>``), ``""`` for a bare verb such as ``Open``.
    """
    if export_name == verb:
        return ""
    return export_name[:-(len(verb) + 1)]


def apply_stream_driver_family_rule(results: dict, ce_version) -> list[dict]:
    """Apply the stream-driver contract rule by (module, prefix) family.

    Same contract, same rewrite (tier ``none`` -> contract prototype,
    tier ``low``, source ``inferred``) as
    :func:`apply_stream_driver_rule`, but the driver-like test is the
    round-4 family guard: a (module, prefix) family carrying
    ``>= STREAM_DRIVER_MIN_FAMILY_VERBS`` distinct stream-entry verbs
    is a stream driver. This catches the 5-tail modules the module
    criterion misses (one prefix, five verbs: Init/Deinit/Open/Close/
    IOControl), without touching 2-verb families.

    Records already rewritten by the module rule are ``low`` by then,
    so this pass only ever adds the records the module rule missed.
    An extra provenance tag (``v5:source:stream-family``) records
    that the basis was the family guard, not the module count.
    Returns the list of changes (one dict per rewritten record, with
    a ``family`` entry naming the qualifying family); the caller owns
    counting.
    """
    fams: dict[tuple[str, str], set] = defaultdict(set)
    for mod, mod_out in results.items():
        for key in mod_out:
            verb = stream_entry_verb(key)
            if verb is not None:
                fams[(mod, stream_driver_family_prefix(key, verb))].add(verb)
    driver_fams = {fam for fam, verbs in fams.items()
                   if len(verbs) >= STREAM_DRIVER_MIN_FAMILY_VERBS}
    changes = []
    for mod in sorted(results):
        for key in sorted(results[mod]):
            entry = results[mod][key]
            if entry.get("sig_confidence") != "none":
                continue
            verb = stream_entry_verb(key)
            if verb is None:
                continue
            fam = (mod, stream_driver_family_prefix(key, verb))
            if fam not in driver_fams:
                continue
            proto = _stream_driver_prototype(key, verb, ce_version)
            if proto is None:
                continue  # e.g. Init with an unknown CE version
            tags = ["v5:source:stream-contract",
                    f"ce:stream-driver-{verb}",
                    "v5:source:stream-family"]
            evidence = list(entry.get("sig_evidence") or [])
            for tag in tags:
                if tag not in evidence:
                    evidence.append(tag)
            changes.append({
                "module": mod, "export": key, "verb": verb,
                "family": {"module": fam[0], "prefix": fam[1],
                           "n_verbs": len(fams[fam]),
                           "verbs": sorted(fams[fam])},
                "old_prototype": entry.get("prototype"),
                "new_prototype": proto,
                "old_tier": entry.get("sig_confidence"),
                "new_tier": "low", "tags_added": tags,
            })
            entry["prototype"] = proto
            entry["sig_confidence"] = "low"
            entry["sig_source"] = "inferred"
            entry["sig_evidence"] = evidence
    return changes


#: Evidence tag marking a twin-transfer rewrite (round 6, worker I;
#: adopted as an engine rule in round 7, final8).
TWIN_TRANSFER_TAG = "v5:source:round6:twin-transfer"


def apply_twin_transfer_rule(results: dict, exclude_keys=None) -> list[dict]:
    """Apply the same-name twin-transfer rule to inference results.

    ``results`` is the ``{module: {export: record}}`` inference
    structure (modified in place). Returns the list of changes (one
    dict per rewritten record); the caller owns counting.

    A record still tier ``none`` whose export name also exists in
    another module with a medium/high prototype takes the twin's
    prototype verbatim (same name => same API) -- but ONLY when
    every medium/high twin agrees on argc AND on the argument-type
    list (the unanimity guard; split twins are blocked, never
    modal-voted). Twins may differ in the RETURN type spelling
    only (e.g. ``DWORD`` vs ``BOOL`` for the same 32-bit return):
    the return type is not what the rule transfers, so the
    prototype copied is the first twin's in sorted module order
    and the variance is recorded in the change entry. Twins whose
    prototype does not parse (e.g. mangled C++ names, which carry
    no argc) cannot establish agreement and are ignored. The
    rewrite sets tier ``low`` (one clue: the twin's evidence is
    the clue; name identity is the bridge, not a second
    independent clue), source ``inferred``, and appends the
    provenance tags ``v5:source:round6:twin-transfer`` and
    ``round6:twin-agree:<n>`` (n = number of agreeing twins) to
    the record's evidence (any pre-existing evidence is kept).

    The twin index is built from the pre-pass tiers, so a record
    rewritten to ``low`` by this pass never becomes a twin for
    another record in the same pass. The rule only ever rewrites
    tier-``none`` records, so it never demotes.

    ``exclude_keys`` is an optional set of ``(module, export)``
    keys to skip. It is a merge-time hold (e.g. records awaiting
    QEMU verification before any promotion), not part of the rule
    itself: the rule is general, with no per-device or per-module
    special cases.

    Basis (round 6, worker I): same-name coredll/k.coredll pairs
    with both sides evidenced agree on argc 1,436/1,533 = 93.7%;
    across all modules, same-name medium/high pairs agree 2,209
    vs 135 disagree (94.2%). The unanimity guard removes the
    ambiguous remainder. The ~6% twin-disagreement rate is why
    the result stays at ``low``.
    """
    exclude = set(exclude_keys or ())
    # Twin index from the PRE-pass tiers: export name ->
    # [(module, argc, arg_types, prototype)] for medium/high
    # records with a parseable argc.
    twins: dict[str, list] = defaultdict(list)
    for mod, mod_out in results.items():
        for key, entry in mod_out.items():
            if entry.get("sig_confidence") not in ("medium", "high"):
                continue
            _ret, types, argc = parse_prototype(
                (entry.get("prototype") or "").rstrip(";"))
            if argc is None:
                continue
            twins[key].append((mod, argc, tuple(types),
                               entry.get("prototype")))
    changes = []
    for mod in sorted(results):
        for key in sorted(results[mod]):
            entry = results[mod][key]
            if entry.get("sig_confidence") != "none":
                continue
            if (mod, key) in exclude:
                continue
            cands = sorted(t for t in twins.get(key, [])
                           if t[0] != mod)
            if not cands:
                continue
            if len({(t[1], t[2]) for t in cands}) != 1:
                continue  # split twins (argc or arg types differ):
                # blocked, never modal-voted
            # Twins agree on argc and argument types; the return
            # type spelling may differ (DWORD vs BOOL). Copy the
            # first twin's prototype in sorted module order (a
            # deterministic, general tie-break) and record the
            # variance.
            proto = cands[0][3]
            ret_variants = sorted({parse_prototype(
                (t[3] or "").rstrip(";"))[0] for t in cands})
            tags = [TWIN_TRANSFER_TAG,
                    f"round6:twin-agree:{len(cands)}"]
            evidence = list(entry.get("sig_evidence") or [])
            for tag in tags:
                if tag not in evidence:
                    evidence.append(tag)
            change = {
                "module": mod, "export": key,
                "twin_modules": sorted(t[0] for t in cands),
                "twin_argc": cands[0][1],
                "old_prototype": entry.get("prototype"),
                "new_prototype": proto,
                "old_tier": entry.get("sig_confidence"),
                "new_tier": "low", "tags_added": tags,
            }
            if len(ret_variants) > 1:
                change["twin_return_variants"] = ret_variants
            changes.append(change)
            entry["prototype"] = proto
            entry["sig_confidence"] = "low"
            entry["sig_source"] = "inferred"
            entry["sig_evidence"] = evidence
    return changes


def infer_signatures(analyses: list[dict], resolutions=None,
                     ce_version=None) -> dict:
    """Aggregate per-module evidence into the inference.json structure.

    analyses: list of analyze_module() results (one per module).
    resolutions: {(dll_lower, name): {"resolution": "inferred",
        "reason": ...}} — explicit per-case human judgments applied
        AFTER aggregation; an "inferred" resolution keeps the
        inferred form. ("documented" / "conflict" resolutions were
        dictionary-based and are retired with the dictionary.)
    ce_version: (major, minor) int pair read from the input image
        (modal PE subsystem version), or None when unknown. When
        given, the stream-driver contract rules are applied as a
        final pass (see apply_stream_driver_rule and
        apply_stream_driver_family_rule); when None the rules are
        not applied, because their Init branch needs the image version.
        The same-name twin-transfer rule (see
        apply_twin_transfer_rule) runs unconditionally as a final
        pass: it needs no image version, and it only rewrites
        records still tier "none", so it never demotes.
    """
    # Global lookup: (dll_lower, key) -> export record, for forwarders
    # and for resolving import targets.
    by_dll_key: dict[tuple[str, str], dict] = {}
    by_dll_ord: dict[tuple[str, int], dict] = {}
    for a in analyses:
        mod = a["module"]
        for e in a["exports"]:
            by_dll_key[(mod, e["key"])] = e
            by_dll_ord[(mod, e["ordinal"])] = e

    # Collect call sites per target export.
    sites_by_target: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for a in analyses:
        for cs in a["callsites"]:
            dll, key = cs["target_dll"], cs["target_key"]
            if not dll:
                continue
            # Round-29: an ordinal-import caller resolves to an
            # "Ordinal_N" key that matches no named export, so it
            # was silently dropped from the target's population
            # (e.g. coredll!StringCbCopyW had 0 raw sites vs 16
            # filtered ones). Remap through the target module's
            # ordinal table; an ordinal-only export maps to its
            # own "Ordinal_N" key (identity), and an unknown
            # ordinal is left as-is (still unmatched).
            key = _resolve_ordinal_key(dll, key, by_dll_ord)
            sites_by_target[(dll, key)].append(cs)

    results: dict[str, dict[str, dict]] = {}
    # First pass: non-forwarders (forwarders copy their target below).
    for a in analyses:
        mod = a["module"]
        pdb = a.get("pdb")
        mod_out: dict[str, dict] = {}
        for e in a["exports"]:
            key = e["key"]
            own = a["owncode"].get(key, {})
            sites = sites_by_target.get((mod, key), [])
            entry = _infer_one(mod, key, e, own, sites, pdb)
            mod_out[key] = entry
        results[mod] = mod_out
    # Second pass: forwarders copy the resolved target's signature.
    for a in analyses:
        mod = a["module"]
        for e in a["exports"]:
            if not e.get("forwarder"):
                continue
            fwd = e["forwarder"]
            target = _parse_forwarder(fwd, by_dll_key, by_dll_ord)
            entry = results[mod][e["key"]]
            if target is not None:
                tgt_mod, tgt_key = target
                tgt = results.get(tgt_mod, {}).get(tgt_key)
                if tgt is not None:
                    entry = dict(tgt)
                    entry["sig_evidence"] = list(tgt.get("sig_evidence", [])) + [
                        f"forwarder:{fwd}"]
                    # A forwarder is not itself evidence; keep the
                    # target's source but note the indirection.
                    results[mod][e["key"]] = entry
                    continue
            entry["prototype"] = f"void *{e['key']}(void);"
            entry["sig_source"] = "unknown"
            entry["sig_confidence"] = "none"
            entry["sig_evidence"] = [f"forwarder:{fwd}", "forwarder:unresolved"]
            results[mod][e["key"]] = entry
    # Per-case resolutions (explicit human judgments; see docstring).
    # Only "inferred" is honored: the dictionary-based resolutions
    # are retired with the dictionary.
    for (mod, key), rec in (resolutions or {}).items():
        entry = results.get(mod, {}).get(key)
        if entry is None:
            continue
        resolution = rec.get("resolution")
        reason = rec.get("reason", "")
        if resolution == "inferred":
            entry["sig_source"] = "inferred"
            if reason:
                entry["resolution_reason"] = reason
    # Stream-driver contract rule (final pass; needs the image CE
    # version, so it runs only when ce_version was supplied — see
    # run_inference, which reads it from the input image). It only
    # rewrites records still tier "none", so it never demotes. The
    # module rule runs first (>= 6 distinct tails); the family rule
    # then catches the 5-tail single-prefix families the module rule
    # misses (round 6, final7).
    if ce_version is not None:
        apply_stream_driver_rule(results, ce_version)
        apply_stream_driver_family_rule(results, ce_version)
    # Same-name twin transfer (round 6, worker I; engine rule since
    # round 7, final8): needs no image version, so it runs
    # unconditionally, after the stream rules (a record the stream
    # rules already promoted to low is no longer tier "none" and is
    # therefore not a twin target). It only rewrites records still
    # tier "none", so it never demotes.
    apply_twin_transfer_rule(results)
    return results


def _resolve_ordinal_key(dll: str, key: str, by_dll_ord: dict) -> str:
    """Map an "Ordinal_N" call-site key to the target export's real
    key via the target module's ordinal table (round-29 port of the
    round26/joint7 filtered-setup normalization). Returns the key
    unchanged when it is not an ordinal key, the ordinal names no
    export in the target module, or the export is itself
    ordinal-only (identity: its key already is "Ordinal_N")."""
    if not key.startswith("Ordinal_"):
        return key
    try:
        ordinal = int(key.split("_", 1)[1])
    except ValueError:
        return key
    e = by_dll_ord.get((dll, ordinal))
    return e["key"] if e is not None else key


def _parse_forwarder(fwd: str, by_dll_key, by_dll_ord):
    """'DLL.Name' / 'DLL.#ord' -> (dll_lower, key) if present in the ROM."""
    low = fwd.lower()
    if ".dll." in low:
        idx = low.index(".dll.") + 4  # split after ".dll"
        dll, rest = fwd[:idx], fwd[idx + 1:]
    elif "." not in fwd:
        return None
    else:
        dll, _, rest = fwd.rpartition(".")
    dll = dll.lower()
    if not dll.endswith(".dll"):
        dll += ".dll"
    if rest.startswith("#"):
        try:
            ordinal = int(rest[1:])
        except ValueError:
            return None
        e = by_dll_ord.get((dll, ordinal))
        return (dll, e["key"]) if e else None
    e = by_dll_key.get((dll, rest))
    return (dll, e["key"]) if e else None


def _infer_one(mod: str, key: str, exp: dict, own: dict, sites: list[dict],
               pdb) -> dict:
    """One export: evidence -> {prototype, sig_source, sig_confidence,
    sig_evidence}.

    Only two sources exist (no dictionary since the 2026-12-05
    redirect): "inferred" (code evidence supports a prototype) and
    "unknown" (no code evidence). Argument counts are DWORD counts:
    a DOUBLE / CY / DATE parameter occupies two registers
    (see _dword_count).
    """
    evidence: list[str] = []
    if pdb:
        evidence.append("debug:pdb-path")
    cs_argcs = [s.get("argc") for s in sites if s.get("argc") is not None]
    n_sites = len(sites)
    n_arg_sites = len(cs_argcs)
    # Round-6 rule P4: a tail-call alias adopts its target's count
    # (the alias's own argc is None -- its body is one branch).
    own_argc = own.get("argc")
    alias_used = False
    eff_returns_value = own.get("returns_value", False)
    eff_saw_return = own.get("saw_return", False)
    if own_argc is None and own.get("alias_argc") is not None:
        own_argc = own.get("alias_argc")
        alias_used = True
        eff_returns_value = own.get("alias_returns_value", False)
        eff_saw_return = own.get("alias_saw_return", False)
    # Round-28 P8: adopt the wrapper pass-through candidate only
    # when the call-site votes corroborate it (register-part mode
    # == k, >= 2 sites, share >= 0.80 -- the round-27 pinning bar,
    # minus the caller-module count, which this function cannot
    # see). The raw own count is kept for the prologue tag below:
    # the wrapper's own body really does read only that many
    # registers; the forwarded ones are measured at the callee.
    prologue_argc = own_argc
    passthrough_adopted = False
    pt_k = own.get("passthrough_argc")
    if (not alias_used and pt_k is not None and own_argc is not None
            and pt_k > own_argc and cs_argcs):
        reg_votes = Counter(min(a, 4) for a in cs_argcs)
        reg_mode, reg_mode_n = reg_votes.most_common(1)[0]
        if reg_mode == pt_k and reg_mode_n >= 2 \
                and reg_mode_n / len(cs_argcs) >= 0.80:
            own_argc = pt_k
            passthrough_adopted = True
    argc, _n, n_agree, split = _choose_argc(own_argc, cs_argcs)
    # Round-6 rule P6 (sealed body): a sealed body provably ignores
    # every incoming argument (no read, no stack read, no incoming
    # value live at any call or at return). It is tagged here, but
    # it does NOT override call-site counts in the fresh engine:
    # without a second corroboration (a Ghidra void/invented
    # prototype -- see round6_record_correction) a sealed body
    # against a call site is ambiguous (a stub for an unimplemented
    # API also ignores its arguments), so the site's count stands
    # and the conflict is flagged instead. A sealed body against a
    # call-site consensus (>= 2 agreeing sites) is likewise
    # flagged, not vetoed. Stream-driver entries are exempt from
    # the conflict flag too: their arity is a contract.
    sealed = bool(own.get("sealed_zero"))
    sealed_conflict = False
    if sealed and own_argc is None and stream_entry_verb(key) is None:
        if n_arg_sites >= 2 and argc is not None:
            sealed_conflict = True
    # Own-code evidence tags.
    if own.get("is_thunk"):
        evidence.append(f"owncode:thunk-{own.get('thunk_kind') or 'unknown'}")
    elif alias_used:
        evidence.append(f"owncode:tailcall-alias-{own_argc}args")
        evidence.append("r6:p4:alias-resolved")
    elif prologue_argc is not None:
        evidence.append(f"owncode:prologue-{prologue_argc}args")
    if passthrough_adopted:
        evidence.append(f"owncode:passthrough-{own_argc}args")
    if own.get("argc_stack"):
        evidence.append(f"owncode:stack-{own['argc_stack']}args")
    elif alias_used and own.get("alias_argc_stack"):
        evidence.append(f"owncode:stack-{own['alias_argc_stack']}args")
    if own and not eff_returns_value and own.get("n_insns"):
        evidence.append("owncode:no-retval")
    # Round-6 rule P1: the body is a wrapper (thunk / tail-call
    # alias / stub), so any tool that measures the BODY (RetDec,
    # radare2) measures the wrapper, never the API: its count --
    # and its agreement with another body-measuring tool -- is not
    # evidence for or against this record's count.
    shape = classify_wrapper_shape(own)
    if shape != "none":
        evidence.append("r6:p1:tools-disqualified")
        if shape == "stub":
            evidence.append("owncode:stub")
        elif shape == "tailcall-alias":
            evidence.append("owncode:tailcall-alias")
    # Round-6 rule P5: the count rests on exactly one call site.
    if own_argc is None and n_arg_sites == 1:
        evidence.append("r6:p5:single-callsite")
    if sealed:
        evidence.append("r6:p6:sealed-zero")
    if sealed_conflict:
        evidence.append("r6:p6:sealed-vs-sites-conflict")

    # Call-site evidence tags.
    if n_sites:
        if split:
            evidence.append(f"callsites:{n_sites}-split")
        elif n_arg_sites:
            evidence.append(f"callsites:{n_arg_sites}-agree")
        else:
            evidence.append(f"callsites:{n_sites}-noargc")
    n_strings = sum(s.get("strings", 0) for s in sites)
    if n_strings:
        evidence.append(f"strings:{n_strings}")
    if any(s.get("retval_checked_null") for s in sites):
        evidence.append("retval:checked-null")
    if any(s.get("retval_used_ptr") for s in sites):
        evidence.append("retval:used-ptr")
    if any(s.get("retval_stored") for s in sites):
        evidence.append("retval:stored")
    if any(s.get("retval_returned") for s in sites):
        evidence.append("retval:returned")

    # Per-position argument types from call-site hints.
    arg_types: dict[int, str] = {}
    # Sites whose register part agrees with the kept argc (rule R1):
    # only their setups can corroborate a strong literal or refute a
    # body-deref pointer (rules R3a/R3b). A site that disagrees in
    # registers may still carry valid ordinary votes for positions
    # inside the kept argc (the value in r0-r(kept-1) at a call IS
    # that call's argument, by the calling convention), so the
    # ordinary vote aggregation below still uses all sites.
    agreeing = [s for s in sites
                if argc is not None and s.get("argc") is not None
                and callsite_register_agrees(s.get("argc"), argc)]

    def _agreeing_votes(pos: int) -> dict:
        votes: dict[str, int] = {}
        for s in agreeing:
            for k, v in s.get("arg_types", {}).items():
                if int(k) == pos:
                    for t, c in v.items():
                        votes[t] = votes.get(t, 0) + c
        return votes

    def _agreeing_strong(pos: int) -> set:
        out = set()
        for s in agreeing:
            for k, v in (s.get("arg_strong") or {}).items():
                if int(k) == pos:
                    out.update(v if isinstance(v, (list, set, tuple))
                               else [v])
        return out

    def _agreeing_consts(pos: int) -> Counter:
        consts: Counter = Counter()
        for s in agreeing:
            for k, v in (s.get("arg_consts") or {}).items():
                if int(k) == pos:
                    for t, c in v.items():
                        consts[t] += c
        return consts

    strong_adopted = False
    deref_adopted = False
    const1_refuted = False
    if argc:
        for pos in range(argc):
            votes: dict[str, int] = {}
            for s in sites:
                for k, v in s.get("arg_types", {}).items():
                    if int(k) == pos:
                        for t, c in v.items():
                            votes[t] = votes.get(t, 0) + c
            arg_types[pos] = _choose_arg_type(votes)
            # Rule R3a: an address literal (string literal or image
            # address) is an address by construction, so one
            # agreeing site adopts it -- the ordinary vote threshold
            # (>= 2) would refuse genuine single-site evidence.
            if arg_types[pos] == "DWORD":
                for t in ("LPWSTR", "LPSTR", "LPVOID"):
                    if t in _agreeing_strong(pos):
                        arg_types[pos] = t
                        strong_adopted = True
                        break
        # Rule R2b: an incoming argument used as a load/store base
        # holds an address by construction. Register args come from
        # own.get("arg_deref"); stack args from own.get("stack_ptr")
        # (slot index -> argument position 4 + slot).
        # Rule R2b (round-6 P4: for an alias, the target's deref
        # evidence types the alias's arguments, since the alias
        # executes the target's body).
        eff_deref = (own.get("alias_arg_deref")
                     if alias_used else own.get("arg_deref"))
        eff_stack_ptr = (own.get("alias_stack_ptr")
                         if alias_used else own.get("stack_ptr"))
        body_ptr = set(eff_deref or [])
        for slot in (eff_stack_ptr or []):
            body_ptr.add(4 + int(slot))
        for pos in sorted(body_ptr):
            if pos >= argc or arg_types.get(pos) != "DWORD":
                continue
            # Rule R3b (the SafeArray lesson): the body-deref
            # pointer is refuted when every agreeing caller passes
            # the nonzero small constant 1 for this position -- a
            # valid pointer is never the literal 1 -- and no
            # agreeing caller passes a pointer for it.
            consts = _agreeing_consts(pos)
            avotes = _agreeing_votes(pos)
            if (consts and set(consts) == {"const:1"}
                    and not any(t in avotes for t in
                                ("LPVOID", "LPWSTR", "LPSTR", "FARPROC"))):
                const1_refuted = True
                continue
            arg_types[pos] = "LPVOID"
            deref_adopted = True
    if strong_adopted:
        evidence.append("callsites:addr-literal")
    if deref_adopted:
        evidence.append("owncode:deref-ptr")
    if const1_refuted:
        evidence.append("callsites:const1-refutes-ptr")

    # For a tail-call alias the return evidence lives in the target:
    # _choose_ret reads the alias's own (empty) return fields unless
    # the target's are substituted here.
    eff_own = dict(own)
    if alias_used:
        eff_own["returns_value"] = own.get("alias_returns_value", False)
        eff_own["returns_boolish"] = own.get("alias_returns_boolish", False)
        eff_own["returns_ptr"] = own.get("alias_returns_ptr", False)
        eff_own["saw_return"] = own.get("alias_saw_return", False)
    ret_known = _choose_ret(eff_own, sites) if (argc is not None or sites or own) else None
    ret = ret_known or "DWORD"  # placeholder when the return is unknown

    # Code evidence means an argument count (own code or call sites)
    # or at least one call site. Merely having disassembled the
    # function body (n_insns > 0) is not evidence for a signature.
    has_code_evidence = argc is not None or bool(sites)

    # --- confidence (code evidence only). ---
    if not has_code_evidence:
        confidence = "none"
    elif n_arg_sites >= 5 and not split and own_argc == argc:
        confidence = "high"
    elif n_arg_sites >= 10 and not split:
        confidence = "high"
    elif n_arg_sites >= 2 and not split:
        confidence = "medium"
    elif n_arg_sites == 1 or own_argc is not None:
        confidence = "medium" if (own_argc is not None and n_arg_sites >= 1) else "low"
    else:
        confidence = "low"
    # Round-6 rules P5/P6: a count resting on exactly one call site,
    # and a sealed body standing against a call-site consensus, are
    # both capped at low -- a single site is stale-register noise
    # until corroborated, and a body-vs-sites conflict is unresolved
    # until adjudicated.
    if own_argc is None and n_arg_sites == 1:
        confidence = "low"
    if sealed_conflict:
        confidence = "low"

    # --- source + prototype (inference only; no dictionary). ---
    if not has_code_evidence:
        return {"prototype": f"void *{key}(void);", "sig_source": "unknown",
                "sig_confidence": "none", "sig_evidence": evidence}
    proto = _build_inferred_prototype(key, argc, arg_types, ret)
    return {"prototype": proto, "sig_source": "inferred",
            "sig_confidence": confidence, "sig_evidence": evidence}

# ---------------------------------------------------------------------------
# Round 6 (P1-P7) record-level rules.
#
# The scan rules above (P2 frame-restore, P3 APCS floor, P4 alias
# adoption, P6 sealed veto) change what a fresh inference run
# produces. The rules in this section operate one level up: they
# adjudicate an ALREADY-MERGED inference record (e.g. final6) --
# where the count may have come from a source the fresh engine
# never sees (an adopted Ghidra prototype, an IR tag, a single
# callsite) -- against the fresh own-code evidence for that export.
# They return CANDIDATES for a future merge (final8), never a
# verdict: the caller owns applying them.
#
# P1 (wrapper disqualification). A thunk, a tail-call alias and a
# stub all have bodies that read no arguments, so a tool that
# measures the body (RetDec, radare2) measures the wrapper, never
# the API -- and two such tools agree with each other because they
# share the same blind spot, not because they are right. Their
# agreement carries no evidential weight for these shapes; the
# count must come from the alias target, a named prototype, or
# callsites. classify_wrapper_shape() names the shape from an
# own-code dict; tools_evidence_admissible() is the gate future
# promotion/adjudication code must consult before counting a
# body-measuring tool's argc as evidence.
#
# P5 (single callsite). One caller setting up registers is weak
# evidence: callers routinely leave stale values in r0-r3, and a
# single look-back window cannot tell setup from leftovers. A
# count resting on exactly one site is capped at low confidence
# (see _infer_one) and is flagged here for adjudication; it never
# overrides body evidence on its own.
#
# P6 (Ghidra invents params / sealed bodies). Two body shapes
# license a 0-arg correction of a merged record:
#   - sealed-zero: the body reads no incoming argument, reads no
#     stack-argument slot, and no incoming value is live at any
#     call or at return (see OwnCode.sealed_zero). No incoming
#     value can influence the function, so its effective arity is
#     0 -- unless the arity is defined by an interface contract
#     (stream-driver entries are exempt) or >= 2 call sites agree
#     on a nonzero count (a consensus is not vetoed here; it is
#     left for adjudication).
#   - stub/helper wrapper: a small body that reads no args and
#     makes at most one local-helper call (P1's stub class). The
#     wrapper sets up its callee's arguments from constants and
#     stack addresses it computes itself; the incoming registers
#     are never read. This is a CANDIDATE-tier rule, not a proof:
#     the helper could in principle read a live-forwarded
#     register, so it fires only when Ghidra does not NAME any
#     parameter (void, invented param_N, or no Ghidra prototype
#     at all) and no >= 2 sites agree on a nonzero count.
#   Both tiers refuse thunk / tail-call-alias bodies (their count
#   lives in the target) and refuse when Ghidra NAMES parameters
#   (a named prototype is positive evidence the body rules do not
#   outweigh on their own).
#
# P7 (IR read-tag misread). The IR `function-dataflow-rN-read`
# tag is emitted by an IR pipeline this tool does not run (the
# user excluded IR work): a return-value WRITE has been observed
# emitted as an rN-READ. The emitter itself cannot be fixed here
# (that would be IR work); the consumer-side guard is
# unsupported_ir_read_tags(): a read tag for a register the
# own-code scan never reads before write is unsupported, and a
# lone unsupported tag can never sustain a nonzero argc. Tags on
# wrapper bodies are not judged at all: they describe the alias
# target's reads, not the wrapper's.
#
# What these rules deliberately do NOT do: no rule here derives a
# count from documentation (GetStdioPathW 4->3, SetBitmapBits
# 4->3) or from a multi-site callsite consensus that contradicts
# a thunk body (RectVisible 1->2): those need evidence this
# engine does not hold, so they stay adjudication items, not
# engine candidates. The PSL marshal size operand (P2's second
# half) is likewise not implemented: the size operand is a
# dispatcher argument whose meaning (marshal byte count) is a PSL
# convention, not an ARM-ABI fact, and extending the count by
# ceil(size/4) would misfire on wrappers whose size operand is a
# struct/buffer size. The addressed-slot + APCS-prefix rule
# already yields the correct count for every observed PSL
# wrapper, including the 1-byte TransmitCommChar case.
# ---------------------------------------------------------------------------

def classify_wrapper_shape(own: dict | None) -> str:
    """Wrapper shape (P1) of an own-code dict: "thunk" |
    "tailcall-alias" | "stub" | "none".

    Prefers the scan-computed ``wrapper_shape``; derives it from
    the stored flags for own-code dicts produced before round 6
    (which lack the field) so the classifier works on any
    own-code dict, old or new.
    """
    if not own:
        return "none"
    shape = own.get("wrapper_shape")
    if shape in ("thunk", "tailcall-alias", "stub", "none"):
        return shape
    if own.get("is_thunk"):
        return "thunk"
    if own.get("is_tailcall_alias"):
        return "tailcall-alias"
    if own.get("is_stub"):
        return "stub"
    if own.get("argc") is None and own.get("saw_return") \
            and (own.get("n_insns") or 0) <= 8 \
            and not (own.get("rbw_regs") or own.get("argc_reg") is not None):
        return "stub"
    return "none"


def tools_evidence_admissible(own: dict | None) -> bool:
    """P1 gate: may a body-measuring tool's argc count as evidence
    for this export's argument count?

    False for wrapper bodies (thunk / tail-call alias / stub):
    the tool measures the wrapper, never the API, and two such
    tools agreeing is one shared blind spot, not corroboration.
    True for real bodies (including bodies that read no args: a
    sealed real body is evidence about the API, a wrapper body is
    not -- the distinction is the shape, see classify_wrapper_shape).
    """
    return classify_wrapper_shape(own) == "none"


def unsupported_ir_read_tags(evidence, own: dict | None) -> list[str]:
    """P7 audit: `ir:function-dataflow-rN-read` tags the own-code
    scan does not support.

    A tag is supported only when the own-code scan reads that
    register before any write (``rbw_regs``). A tag for a register
    never read that way is unsupported -- the observed failure
    mode is a return-value write emitted as a read. Returns the
    unsupported tag strings (possibly empty). Returns [] when the
    body cannot be judged: wrapper bodies (their tags describe
    the alias target, not the wrapper) and own-code dicts without
    ``rbw_regs`` (no read set to check against -- unknown, not
    unsupported).
    """
    if not own or "rbw_regs" not in own:
        return []
    if classify_wrapper_shape(own) != "none":
        return []
    rbw = set(own.get("rbw_regs") or [])
    out = []
    for e in (evidence or []):
        m = re.match(r"ir:function-dataflow-r(\d+)-read$", e)
        if m and int(m.group(1)) not in rbw:
            out.append(e)
    return out


def _ghidra_kind(ghidra_prototype):
    """Ghidra prototype kind: "void" | "invented" | "named" | None.

    "invented" means every parameter is a positional ``param_N``
    (Ghidra assigned parameters it could not name -- the
    dirlock/wdirlock pattern); "named" means at least one
    parameter carries a real name; "void" is a 0-arg prototype;
    None is no Ghidra prototype at all (or unparseable).
    """
    if not ghidra_prototype:
        return None
    _ret, _types, argc = parse_prototype(ghidra_prototype.rstrip(";"))
    if argc is None:
        return None
    if argc == 0:
        return "void"
    inner = ghidra_prototype[ghidra_prototype.index("(") + 1:
                             ghidra_prototype.rindex(")")]
    names = []
    for part in _split_params(inner):
        m = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$", part.strip())
        if m:
            names.append(m.group(1))
    if names and all(re.fullmatch(r"param_\d+", n) for n in names):
        return "invented"
    return "named"


def _max_agreeing_sites(evidence) -> int:
    """Largest N in a `callsites:N-agree` tag (0 when none)."""
    best = 0
    for e in (evidence or []):
        m = re.match(r"(?:nand:)?callsites:(\d+)-agree$", e)
        if m:
            best = max(best, int(m.group(1)))
    return best


# IR context-caller setup kinds that are DELIBERATE argument
# setup: the caller loaded, computed, or forwarded a value into
# the register (or stored one to an outgoing stack slot). The
# "unknown" kind is excluded: a register holding a value the IR
# could not classify may be stale (the P5 single-site weakness),
# so it does not refute a 0-arg contract on its own. A stack
# slot is deliberate for ANY kind: storing to the outgoing stack
# area is an explicit act, so even an "unknown" stack value
# means the caller set that slot up.
_CALLER_SETUP_KINDS = frozenset({
    "load", "const", "arg", "arith", "globalptr", "stackptr",
})


def _has_caller_setup(evidence) -> bool:
    """True when a caller deliberately set up arguments (P6 guard).

    Consumes the IR context-caller tags ALREADY STORED in the
    record (no new IR analysis is performed -- the user excluded
    IR work; this only reads the stored evidence, as the P7 rule
    does for IR read tags). A caller setting up arguments
    refutes a 0-arg contract even when this body ignores them:
    the body may be an unimplemented-API stub that returns a
    constant while callers still pass the contract's arguments
    (the AFS_* family: stub bodies, Ghidra void, but callers
    loading r0-r3 and stack slots 0-6).
    """
    for e in (evidence or []):
        m = re.match(r"^ir:context-caller-stack\d+-([a-z]+)", e)
        if m:
            return True
        m = re.match(r"^ir:context-caller-r[0-3]-([a-z]+)", e)
        if m and m.group(1) in _CALLER_SETUP_KINDS:
            return True
    return False


def round6_record_correction(record: dict, own: dict | None,
                             export_name: str):
    """P6 record-level correction (0-arg candidate) or None.

    ``record`` is a merged inference record (prototype,
    sig_evidence, optional ghidra_prototype); ``own`` is the fresh
    own-code dict for the same export; ``export_name`` is the
    export's key (for the stream-driver contract guard).

    Returns a candidate dict (corrected_prototype,
    corrected_argc 0, rule, mechanism, evidence, evidence_tags,
    ghidra_kind, unsupported_ir_reads) when a P6 tier fires, else
    None. P2/P3/P4 corrections are NOT returned here: a body (or
    alias target) that gives a count is handled by the fresh
    inference run's diff instead, so this function returns None
    whenever own/alias argc is present. Thunks and tail-call
    aliases are refused (their count lives in the target); a
    named Ghidra prototype is refused (positive evidence the body
    rules do not outweigh); >= 2 agreeing call sites are refused
    (a consensus is not vetoed here); a caller deliberately
    setting up arguments (stored IR context-caller tags -- a
    stack slot, or a register loaded / forwarded / computed) is
    refused (the body may be an unimplemented-API stub whose
    contract still takes arguments); stream-driver entries are
    refused (their arity is a contract, not a body measurement).
    The Ghidra corroboration must be POSITIVE (void or invented
    param_N): an absent Ghidra prototype is not corroboration --
    it is the absence of a second witness, and the sealed-body
    ambiguity (a stub for an unimplemented API also ignores its
    arguments) means a sealed body alone is not enough. On the
    full image the absent branch fired 356 times with no second
    opinion at all, versus 204 with a positive Ghidra void /
    invented prototype, so the absent branch is refused.
    """
    if not record or not own:
        return None
    if own.get("argc") is not None or own.get("alias_argc") is not None:
        return None
    shape = classify_wrapper_shape(own)
    if shape in ("thunk", "tailcall-alias"):
        return None
    if stream_entry_verb(export_name) is not None:
        return None
    _ret, _types, cur_argc = parse_prototype(
        (record.get("prototype") or "").rstrip(";"))
    if cur_argc is None or cur_argc == 0:
        return None
    evidence = list(record.get("sig_evidence") or [])
    if _max_agreeing_sites(evidence) >= 2:
        return None
    if _has_caller_setup(evidence):
        # A caller deliberately setting up arguments refutes a
        # 0-arg contract even when this body ignores them (the
        # unimplemented-API-stub case: the stub returns a
        # constant, but callers still pass the contract's
        # arguments). See _has_caller_setup.
        return None
    kind = _ghidra_kind(record.get("ghidra_prototype"))
    if kind not in ("void", "invented"):
        # Positive corroboration only: a named prototype is
        # evidence against 0, and an absent prototype is no
        # witness at all (see the docstring).
        return None
    unsupported = unsupported_ir_read_tags(evidence, own)
    note = None
    if own.get("sealed_zero"):
        rule = "r6:p6:sealed-zero"
        mechanism = "p6-sealed-zero"
        why = ("body reads no incoming argument and no stack-argument "
               "slot, and no incoming value is live at any call or at "
               "return (sealed): no incoming value can influence the "
               "function, so its effective arity is 0")
        if own.get("sealed_via_callee"):
            why += (" (sealed via the depth-1 callee check: every "
                    "direct callee provably neither reads nor forwards "
                    "the registers live at the call)")
    elif shape == "stub":
        # A stub that forwards live incoming registers to a
        # register-indirect call is a jump-through, not a 0-arg
        # stub: the call target is resolved at run time (a
        # dispatch-table entry, a callback), so the forwarded
        # arguments' count lives in that unknown target. (A
        # direct BL to a specific helper does not refuse: the
        # callee is a fixed function, and the Ghidra void /
        # invented corroboration carries the 0-arg case, as
        # adjudicated for the round-5 stub cases.)
        if own.get("indirect_call_live"):
            return None
        rule = "r6:p6:stub-helper"
        mechanism = "p6-stub-helper"
        why = ("small wrapper body reads no incoming argument and "
               "makes at most one local-helper call, setting up the "
               "callee's arguments from constants / stack addresses "
               "it computes itself; the recorded parameter count "
               "rests on no body evidence")
        if own.get("jumpthrough_call_live"):
            # The helper call forwards live incoming registers to
            # a target this module cannot verify (an import jump
            # stub, a call out of the image): the forwarded
            # arguments may be real (the WSACloseEvent shape --
            # its helper is an import stub whose target reads the
            # event handle). The candidate stands on the stub
            # shape + Ghidra alone, so it is flagged for the
            # adjudicator to check the callee's contract.
            note = ("weak: the body's helper call forwards live "
                    "incoming registers "
                    f"{own.get('jumpthrough_call_live')} to a target "
                    "this module cannot verify (jump-through / "
                    "import stub / out-of-image call); the 0-arg "
                    "proposal rests on the stub shape + Ghidra "
                    "alone -- verify the callee's contract before "
                    "applying")
    else:
        return None
    ret, _t, _a = parse_prototype(
        (record.get("prototype") or "").rstrip(";"))
    corrected = f"{ret or 'DWORD'} {export_name}(void);"
    tags = ["v5:source:round6:p1p7", f"r6:mechanism:{mechanism}"]
    if unsupported:
        tags.append("r6:p7:ir-read-unsupported")
    cand = {
        "current_argc": cur_argc,
        "corrected_argc": 0,
        "corrected_prototype": corrected,
        "rule": rule,
        "mechanism": mechanism,
        "evidence": why,
        "evidence_tags": tags,
        "ghidra_kind": kind,
        "unsupported_ir_reads": unsupported,
    }
    if note is not None:
        cand["note"] = note
    return cand


# ---------------------------------------------------------------------------
# Full run: ROM image -> inference.json
# ---------------------------------------------------------------------------

def run_inference(emmc_path: str, out_dir: str,
                  cache_dir: str | None = None, limit_modules: int = 0,
                  progress=None, resolutions_path: str | None = None):
    """Parse the eMMC image, analyze every module, write outputs.

    Returns (results, summary_dict). Writes inference.json,
    needed-types.txt and summary.json into out_dir.
    """
    if Cs is None:
        raise RuntimeError("capstone is required (pip install capstone)")
    from wince_analyzer.formats.romimage import parse_emmc
    rom = parse_emmc(emmc_path)
    modules = rom.modules
    if limit_modules:
        modules = modules[:limit_modules]

    # Global VA map for direct cross-module branches: VA -> (dll, key).
    # Built from export RVAs + image bases (rebuilt PEs keep their ROM
    # image bases, so a direct BL into another module resolves here).
    # The same parse also yields the image CE version: the modal
    # MajorSubsystemVersion across the image's PE headers (the same
    # mechanism sdk/generate.py uses for the kit's OS version). The
    # stream-driver rule's Init branch reads it from here — it is
    # never hardcoded, so another image gets its own version.
    global_va_map: dict[int, tuple] = {}
    subsystem_versions: Counter = Counter()
    for m in modules:
        try:
            pe0 = parse_pe(m.pe)
        except Exception:
            continue
        subsystem_versions[(pe0.subsystem_major,
                            pe0.subsystem_minor)] += 1
        for e in pe0.exports:
            if e.forwarder is None:
                global_va_map[(pe0.image_base + (e.rva & ~1)) & 0xFFFFFFFF] = \
                    (m.name.lower(), _export_key(e))
    ce_version = (subsystem_versions.most_common(1)[0][0]
                  if subsystem_versions else None)

    resolutions = load_resolutions(resolutions_path)
    if progress:
        progress(f"resolutions: {len(resolutions)}; modules: {len(modules)}")
    analyses = []
    for i, m in enumerate(modules):
        if progress and (i % 10 == 0 or i == len(modules) - 1):
            progress(f"module {i + 1}/{len(modules)}: {m.name}")
        try:
            a = analyze_module_cached(m.name, m.pe, cache_dir or "",
                                      global_va_map)
        except Exception as exc:  # never lose the whole run to one module
            if progress:
                progress(f"  WARNING {m.name}: analysis failed ({exc!r}); "
                         "exports marked unknown")
            a = {"module": m.name.lower(),
                 "exports": [{"key": _export_key(e), "ordinal": e.ordinal,
                              "rva": e.rva, "name": e.name,
                              "forwarder": e.forwarder}
                             for e in parse_pe(m.pe).exports],
                 "owncode": {}, "callsites": [], "thunk_map": {},
                 "pdb": None, "n_funcs": 0}
        analyses.append(a)

    results = infer_signatures(analyses, resolutions,
                               ce_version=ce_version)

    # Types used by inferred prototypes that the shared wince_types set
    # does not already cover (SDK agent owns types.py).
    used_types: set[str] = set()
    for mod_out in results.values():
        for entry in mod_out.values():
            ret, types, _argc = parse_prototype(entry["prototype"].rstrip(";"))
            if ret:
                used_types.add(_norm_type(ret))
            used_types.update(_norm_type(t) for t in types)
    needed = sorted(t for t in used_types
                    if t and t not in BASIC_TYPES and t != "...")
    # Types used by inferred prototypes (all prototypes are inferred
    # now; there is no dictionary whose types are covered elsewhere).
    inferred_only = set()
    for mod_out in results.values():
        for entry in mod_out.values():
            if entry["sig_source"] == "inferred":
                ret, types, _a = parse_prototype(entry["prototype"].rstrip(";"))
                if ret:
                    inferred_only.add(_norm_type(ret))
                inferred_only.update(_norm_type(t) for t in types)
    needed_inferred = sorted(t for t in inferred_only
                             if t and t not in BASIC_TYPES and t != "...")

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "inference.json"), "w") as f:
        json.dump(results, f, indent=1, sort_keys=True)
    with open(os.path.join(out_dir, "needed-types.txt"), "w") as f:
        f.write("# Types used by inferred prototypes that are NOT in the\n"
                "# shared wince_types set (BASIC_TYPES in extract/infer.py).\n"
                "# The SDK generator (types.py owner) should add these.\n")
        if needed_inferred:
            for t in needed_inferred:
                f.write(t + "\n")
        else:
            f.write("# (none: all inferred prototypes use only types already\n"
                    "#  in the shared set)\n")
    counts = Counter()
    conf_counts = Counter()
    total = 0
    for mod_out in results.values():
        for entry in mod_out.values():
            total += 1
            counts[entry["sig_source"]] += 1
            conf_counts[entry["sig_confidence"]] += 1
    summary = {
        "total_exports": total,
        "modules": len(results),
        "by_source": dict(counts),
        "by_confidence": dict(conf_counts),
        "ce_version": (f"{ce_version[0]}.{ce_version[1]}"
                       if ce_version is not None else "unknown"),
        "resolutions_applied": len(resolutions),
        "needed_types_inferred": needed_inferred,
        "all_types_used": sorted(used_types),
    }
    with open(os.path.join(out_dir, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1, sort_keys=True)
    return results, summary


def _cli(argv=None):
    ap = argparse.ArgumentParser(
        description="Infer WinCE export signatures by heavy code analysis.")
    ap.add_argument("emmc", help="eMMC dump (or flat ROM image) to analyze")
    ap.add_argument("--out", default="work/inference",
                    help="output directory for inference.json etc.")
    ap.add_argument("--resolutions", default=None,
                    help="path to per-case resolutions JSON")
    ap.add_argument("--cache", default=None,
                    help="per-module evidence cache directory")
    ap.add_argument("--limit-modules", type=int, default=0,
                    help="analyze only the first N modules (testing)")
    args = ap.parse_args(argv)
    out_dir = args.out
    cache_dir = args.cache or os.path.join(out_dir, "cache")
    _results, summary = run_inference(
        args.emmc, out_dir, cache_dir, args.limit_modules,
        progress=lambda s: print(s, flush=True),
        resolutions_path=args.resolutions)
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli())
