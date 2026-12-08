"""Naming / readability engine (DESIGN.md SS12, SPEC work/naming/SPEC.md).

Turns an inference record (prototype + confidence + evidence tags +
optional ghidra_prototype) into a human-readable prototype WITHOUT the
retired dictionary: every name and type comes from device evidence
(IR dataflow, caller setup, return-value use, own code, Ghidra second
opinion where it agrees) or from the input prototype's own already
typed form. No per-function hand rules: the rules below are driven
only by evidence tags and types, so the engine works for every export.

Two switchable naming conventions share one evidence analysis; only
the final label map switches:

- "hungarian": convergent Win32 Hungarian (psz*, dw*, h*, pfn*, ...).
  These will often coincide with documented names by convergence;
  that is coincidence of evidence, not documentation lookup.
- "own-dialect": the tool's own labels (str, buf, buf_len, handle,
  callback, ...) that do not look like Microsoft's.

Honesty rule: every generated name carries a GENERATED evidence
comment (see format_comment). Names are evidence-derived and
plausible, never documented. Where evidence is thin the comment says
so (GUESS). Where there is no per-argument evidence the parameter
keeps its placeholder name (a0, a1, ...) -- a kind is NEVER invented.

Records carrying the "v3:dict-confirmed" tag are PENDING a user
decision (keep as-is vs re-derive from device evidence alone):
name_prototype() returns them UNCHANGED with status "pending-v3".
The engine never re-derives them.

Cleanliness: this module contains no device-derived data (no export
lists, hashes, strings, or binary fragments) and never imports the
retired dictionary test asset) or any device data.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field

__all__ = [
    "CONVENTIONS",
    "DEFAULT_CONVENTION",
    "ParamNaming",
    "NamedPrototype",
    "is_pending_v3",
    "name_prototype",
    "name_all",
    "parse_prototype",
    "map_ghidra_type",
]

CONVENTIONS = ("hungarian", "own-dialect")
DEFAULT_CONVENTION = "hungarian"

# ---------------------------------------------------------------------------
# Type vocabularies (generic Win32/CE type knowledge, NOT device data).
# These are the type names wince_types.h defines; the engine only ever
# emits types from this vocabulary (or types already present in the
# input prototype, or mapped Ghidra types below).
# ---------------------------------------------------------------------------

HANDLE_TYPES = {
    "HANDLE", "HWND", "HDC", "HKEY", "HINSTANCE", "HMODULE", "HBITMAP",
    "HBRUSH", "HFONT", "HPEN", "HCURSOR", "HICON", "HMENU", "HGDIOBJ",
    "HGLOBAL", "HLOCAL", "HRGN", "HIMAGELIST", "HINTERNET",
    "HPROPSHEETPAGE", "SOCKET",
}

STRING_TYPES = {
    "LPCWSTR", "LPCSTR", "LPWSTR", "LPSTR", "LPCTSTR", "LPTSTR",
    "LPCOLESTR", "LPOLESTR", "STRSAFE_LPWSTR",
}

# Pointer-to-scalar typedefs: a parameter of one of these types is
# (almost always) an OUT pointer the callee writes through.
OUT_POINTER_TYPES = {
    "LPDWORD", "LPLONG", "LPBOOL", "LPINT", "LPUINT", "LPWORD",
    "LPSHORT", "LPUSHORT", "LPBYTE", "LPHANDLE", "PHKEY", "LPDWORD",
    "PLONG", "PULONG", "PDWORD", "PBOOL", "PINT",
}

INT_TYPES = {
    "int", "INT", "UINT", "DWORD", "LONG", "ULONG", "SHORT", "USHORT",
    "WORD", "BYTE", "CHAR", "UCHAR", "WCHAR", "FLOAT", "DOUBLE",
    "HRESULT", "LCID", "LRESULT", "WPARAM", "LPARAM", "MMRESULT",
    "LSTATUS", "ULONG", "UINT_PTR", "DWORD_PTR",
}

# Ghidra decompiler types -> kit types (wince_types.h vocabulary).
# Ghidra's "undefinedN" is its way of saying "N bytes, unknown type":
# map to the unsigned kit scalar of that width. Pointer-ness is
# preserved separately. Anything unmapped falls back to DWORD.
_GHIDRA_SCALAR_MAP = {
    "undefined1": "BYTE", "undefined2": "WORD", "undefined4": "DWORD",
    "undefined8": "DWORD",  # no 64-bit scalar in the kit placeholder
    "undefined": "DWORD",
    "int": "int", "uint": "UINT", "short": "SHORT", "ushort": "USHORT",
    "char": "CHAR", "byte": "BYTE", "wchar_t": "WCHAR",
    "long": "LONG", "ulong": "ULONG", "float": "FLOAT",
    "double": "DOUBLE", "bool": "BOOL",
    "DWORD": "DWORD", "UINT": "UINT", "BOOL": "BOOL", "WORD": "WORD",
    "BYTE": "BYTE", "HANDLE": "HANDLE", "HWND": "HWND", "HDC": "HDC",
    "HKEY": "HKEY", "HINSTANCE": "HINSTANCE", "HMODULE": "HMODULE",
    "HBITMAP": "HBITMAP", "HBRUSH": "HBRUSH", "HFONT": "HFONT",
    "HPEN": "HPEN", "HCURSOR": "HCURSOR", "HICON": "HICON",
    "HMENU": "HMENU", "SOCKET": "SOCKET", "HRESULT": "HRESULT",
    "LCID": "LCID", "LRESULT": "LRESULT", "size_t": "DWORD",
    "errno_t": "int", "MMRESULT": "MMRESULT", "LSTATUS": "LSTATUS",
    "LPCWSTR": "LPCWSTR", "LPCSTR": "LPCSTR", "LPWSTR": "LPWSTR",
    "LPSTR": "LPSTR", "LPCTSTR": "LPCTSTR", "LPTSTR": "LPTSTR",
    "LPCOLESTR": "LPCOLESTR", "LPVOID": "LPVOID", "LPDWORD": "LPDWORD",
    "PVOID": "LPVOID", "LPCVOID": "LPCVOID", "LPBYTE": "LPBYTE",
    "LPWORD": "LPWORD", "LPBOOL": "LPBOOL", "LPLONG": "LPLONG",
    "LPINT": "LPINT", "LPUINT": "LPUINT", "LPARAM": "LPARAM",
    "WPARAM": "WPARAM", "LRESULT": "LRESULT",
    "void": "void",
}

# Ghidra parameter types that denote a callback (function pointer).
_CALLBACK_TYPE_RE = re.compile(r"_func_|_PtFunc|PROC[A-Z]*$|_CALLBACK", re.I)

# An inline function-pointer declarator: "RET (*name)(ARGS)" (the
# name may be absent: "RET (*)(ARGS)"). The parameter's name lives
# INSIDE the declarator, so a renderer that joins "ctype name"
# prints it twice -- "DWORD (*pfn)(DWORD) pfn" is not C. Any
# parameter whose type matches this is kind "function-pointer":
# the generated name is substituted into the (*name) slot and the
# declarator is rendered alone.
_FP_DECL_RE = re.compile(r"\(\s*\*\s*(\w*)\s*\)")


def _fp_with_name(ctype: str, name: str) -> str:
    """Substitute `name` into the (*name) slot of an inline
    function-pointer declarator, leaving the rest untouched."""
    return _FP_DECL_RE.sub(f"(*{name})", ctype, count=1)


def map_ghidra_type(gtype: str) -> str | None:
    """Map one Ghidra decompiler type to a kit type, or None if unknown.

    Pointer-ness is preserved: "int *" -> "int *", "char *" -> "LPSTR",
    "wchar_t *" -> "LPWSTR", "undefined4 *" -> "LPDWORD". A bare
    unmapped type returns None (caller keeps the input type).
    """
    t = re.sub(r"\s+", " ", gtype.strip())
    if not t:
        return None
    if t in ("char *", "char*"):
        return "LPSTR"
    if t in ("wchar_t *", "wchar_t*"):
        return "LPWSTR"
    if t in ("void *", "void*"):
        return "LPVOID"
    if t.endswith("*"):
        base = t.rstrip("*").strip()
        if base in ("undefined4", "undefined"):
            return "LPDWORD"
        mapped = _GHIDRA_SCALAR_MAP.get(base)
        if mapped is None:
            return "LPVOID"
        if mapped in ("void",):
            return "LPVOID"
        return mapped + " *"
    if t in ("undefined8", "ulonglong"):
        return "DWORD"  # 64-bit value: placeholder pair, see SPEC SS5
    return _GHIDRA_SCALAR_MAP.get(t)


# ---------------------------------------------------------------------------
# Prototype parsing (tolerant: trailing ';', pointer returns glued to
# the name, "..." varargs, function-pointer params kept whole).
# Deliberately independent of extract.infer.parse_prototype, which
# rejects the trailing ';' Ghidra prototypes carry.
# ---------------------------------------------------------------------------

_PROTO_RE = re.compile(
    r"\s*(.+?)\s+(\*?[A-Za-z_?@$][\w?@$]*)\s*\((.*)\)\s*;?\s*$", re.S)


def _split_params(inner: str) -> list[str]:
    parts, cur, depth = [], "", 0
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
    """Parse 'RET Name(T1 a1, T2 a2);' -> (ret, [(type, name)], name).

    Returns (None, [], None) when unparseable. 'void' param list means
    0 args. A function-pointer parameter keeps its full text as the
    type and its trailing identifier (if any) as the name.
    """
    m = _PROTO_RE.match(proto.strip())
    if not m:
        return None, [], None
    ret = re.sub(r"\s+", " ", m.group(1).strip())
    name_token = m.group(2)
    if name_token.startswith("*"):
        ret = (ret + " *").strip()
        name = name_token[1:]
    else:
        name = name_token
    # A return star glued to the type ("void* Foo(...)") must be
    # spaced ("void *") -- otherwise NamedPrototype.prototype
    # joins it to the name ("void*Foo(...)") and a later
    # sanitiser, seeing a non-identifier name token, eats the
    # return type with it (found wiring the engine into the kit
    # generator: every unknown export lost its "void*").
    if ret.endswith("*") and not ret.endswith(" *"):
        ret = ret[:-1].rstrip() + " *"
    inner = m.group(3).strip()
    if inner in ("", "void"):
        return ret, [], name
    params = []
    for p in _split_params(inner):
        p = p.strip()
        if p == "...":
            params.append(("...", "..."))
            continue
        if "(" in p:
            # Function-pointer parameter: keep whole text; the name
            # is the trailing identifier inside the declarator, if any.
            mm = re.search(r"\(\s*\*\s*(\w+)\s*\)", p)
            params.append((p, mm.group(1) if mm else ""))
            continue
        mm = re.match(r"^(.*?)\s*(?:\*\s*)?([A-Za-z_]\w*)\s*$", p)
        if mm and mm.group(1).strip():
            t = re.sub(r"\s+", " ", mm.group(1).strip())
            if "*" in p and not t.endswith("*"):
                t = (t + " *").strip()
            params.append((t, mm.group(2)))
        else:
            params.append((p, ""))
    return ret, params, name


# ---------------------------------------------------------------------------
# Evidence extraction: per-argument facts from the tag list.
# Slot for arg i: "r{i}" for i < 4 (ARM r0-r3), "stack{i-4}" for i >= 4.
# ---------------------------------------------------------------------------

@dataclass
class ArgFacts:
    read: bool = False
    deref: bool = False
    arith: bool = False
    nullcmp: bool = False
    neg1cmp: bool = False
    callarg: bool = False
    callarg_ptr_type: str | None = None  # e.g. HANDLE from callarg-ptr:HANDLE
    caller_strptr: bool = False
    caller_stackptr: bool = False
    caller_globalptr: bool = False
    caller_ptr: bool = False
    caller_load: bool = False
    caller_arg: bool = False
    caller_unknown: bool = False
    caller_call: bool = False
    caller_consts: set = field(default_factory=set)  # small const values seen
    ghidra_type: str | None = None  # mapped kit type, if Ghidra usable
    ghidra_raw_type: str | None = None

    def any(self) -> bool:
        return any((
            self.read, self.deref, self.arith, self.nullcmp, self.neg1cmp,
            self.callarg, self.callarg_ptr_type is not None,
            self.caller_strptr, self.caller_stackptr, self.caller_globalptr,
            self.caller_ptr, self.caller_load, self.caller_arg,
            self.caller_unknown, self.caller_call, self.caller_consts,
            self.ghidra_type is not None,
        ))


def _slot(i: int) -> str:
    return f"r{i}" if i < 4 else f"stack{i - 4}"


def _collect_facts(evidence: list[str], nargs: int,
                   ghidra_params: list[str] | None) -> list[ArgFacts]:
    """Collect per-argument facts from evidence tags.

    Tag shapes consumed (all from DESIGN.md SS6.3 / v4 evidence):
      ir:function-dataflow-<slot>-(read|deref|arith|nullcmp|neg1cmp)
      ir:context-dataflow-<slot>-callarg[-ptr:<Type>]
      ir:context-caller-<slot>-(arg|load|unknown|arith|stackptr|
        globalptr|strptr|ptr|call|const[:<value>])[:<votes>]
      callsite-gap:ir:context-caller-<slot>-... (same, gap phase)
      ghidra:ptr-arg (function-level: only usable for a 1-arg function)
    Caller tags carry an optional trailing ":<votes>" count; const
    tags carry the value: "const:0", "const:1", "const:19".
    """
    facts = [ArgFacts() for _ in range(nargs)]
    ghidra_ptr_arg = "ghidra:ptr-arg" in evidence
    for tag in evidence:
        # Strip the callsite-gap prefix; the inner tag is identical.
        inner = tag
        if inner.startswith("callsite-gap:"):
            inner = inner[len("callsite-gap:"):]
        m = re.match(r"ir:function-dataflow-(r\d+|stack\d+)-(.+)", inner)
        if m:
            slot, kind = m.group(1), m.group(2)
            idx = _slot_index(slot)
            if idx is not None and idx < nargs:
                _apply_func_fact(facts[idx], kind)
            continue
        m = re.match(r"ir:context-dataflow-(r\d+|stack\d+)-(.+)", inner)
        if m:
            slot, kind = m.group(1), m.group(2)
            idx = _slot_index(slot)
            if idx is not None and idx < nargs:
                _apply_context_fact(facts[idx], kind)
            continue
        m = re.match(r"ir:context-caller-(r\d+|stack\d+)-(.+)", inner)
        if m:
            slot, kind = m.group(1), m.group(2)
            idx = _slot_index(slot)
            if idx is not None and idx < nargs:
                _apply_caller_fact(facts[idx], kind)
            continue
    if ghidra_params is not None:
        for i, gt in enumerate(ghidra_params):
            if i < nargs and gt:
                facts[i].ghidra_raw_type = gt
                facts[i].ghidra_type = map_ghidra_type(gt)
    if ghidra_ptr_arg and nargs == 1:
        # Function-level pointer evidence, usable only when there is
        # exactly one argument to attribute it to (SPEC SS5 gap).
        facts[0].caller_ptr = True
    return facts


def _slot_index(slot: str) -> int | None:
    m = re.match(r"r(\d+)$", slot)
    if m:
        return int(m.group(1))
    m = re.match(r"stack(\d+)$", slot)
    if m:
        return 4 + int(m.group(1))
    return None


def _apply_func_fact(f: ArgFacts, kind: str) -> None:
    if kind == "read":
        f.read = True
    elif kind == "deref":
        f.deref = True
        f.read = True
    elif kind == "arith":
        f.arith = True
        f.read = True
    elif kind == "nullcmp":
        f.nullcmp = True
    elif kind == "neg1cmp":
        f.neg1cmp = True


def _apply_context_fact(f: ArgFacts, kind: str) -> None:
    # e.g. "callarg" or "callarg-ptr:HANDLE"
    if kind == "callarg":
        f.callarg = True
    elif kind.startswith("callarg-ptr:"):
        f.callarg = True
        f.callarg_ptr_type = kind[len("callarg-ptr:"):]
    elif kind.startswith("callarg"):
        f.callarg = True


def _apply_caller_fact(f: ArgFacts, kind: str) -> None:
    # kind may carry ":<votes>", const carries ":<value>[:<votes>]".
    base = kind.split(":")[0]
    if base == "strptr":
        f.caller_strptr = True
    elif base == "stackptr":
        f.caller_stackptr = True
    elif base == "globalptr":
        f.caller_globalptr = True
    elif base == "ptr":
        f.caller_ptr = True
    elif base == "load":
        f.caller_load = True
    elif base == "arg":
        f.caller_arg = True
    elif base == "unknown":
        f.caller_unknown = True
    elif base == "call":
        f.caller_call = True
    elif base == "arith":
        f.arith = True
    elif base == "const":
        parts = kind.split(":")
        if len(parts) >= 2:
            try:
                f.caller_consts.add(int(parts[1], 0))
            except ValueError:
                pass


def _ghidra_usable(evidence: list[str]) -> bool:
    """Ghidra's per-arg types are usable only when Ghidra does NOT
    disagree with the inference. On ghidra:disagree the stored
    ghidra_prototype is the *disagreeing* opinion: it is recorded in
    the comment but never used for a kind or type."""
    return "ghidra:disagree" not in evidence


def _ghidra_params(record: dict, nargs: int) -> list[str] | None:
    """Per-arg Ghidra types from ghidra_prototype, or None.

    Returns None when there is no ghidra_prototype, when Ghidra
    disagrees (see _ghidra_usable), or when the prototype does not
    parse / its arity differs from the inference prototype (the two
    opinions then disagree on arity, so per-arg alignment is unsafe).
    """
    gp = record.get("ghidra_prototype")
    if not gp:
        return None
    if not _ghidra_usable(record.get("sig_evidence", [])):
        return None
    ret, params, _name = parse_prototype(gp)
    if ret is None:
        return None
    if len(params) != nargs:
        return None
    return [t for (t, _n) in params]


# ---------------------------------------------------------------------------
# Naming: one shared evidence analysis, two label maps.
# Kinds: string-pointer, buffer-pointer, out-pointer, generic-pointer,
# handle, callback, function-pointer, count-size, flags, bool, int-uint,
# unknown.
# Strength: strong (direct per-arg evidence), plausible (relational /
# type-derived), guess (marked GUESS in the comment), none.
# ---------------------------------------------------------------------------

@dataclass
class ParamNaming:
    index: int
    kind: str
    name: str
    ctype: str
    evidence: list[str]  # tags/facts supporting this choice
    strength: str  # strong | plausible | guess | none
    guess_note: str = ""  # what is guessed, when strength == guess

    @property
    def is_guess(self) -> bool:
        return self.strength == "guess"


# Hungarian label map: kind -> (name stem, type when evidence is silent)
_HUNGARIAN = {
    "string-pointer": ("psz", None),
    "string-pointer-wide": ("pwsz", "LPCWSTR"),
    "string-pointer-narrow": ("psz", "LPCSTR"),
    "string-pointer-mutable": ("pwsz", None),
    "buffer-pointer": ("lpBuf", "LPVOID"),
    "out-pointer": ("pdwOut", "LPDWORD"),
    "generic-pointer": ("pv", "LPVOID"),
    "handle": ("h", "HANDLE"),
    "callback": ("pfn", None),
    "count-size": ("cb", "DWORD"),
    "count-size-chars": ("cch", "DWORD"),
    "flags": ("dwFlags", "DWORD"),
    "bool": ("fValue", "BOOL"),
    "int-uint": ("dwVal", "DWORD"),
    "unknown": ("a", "DWORD"),
}

_OWN_DIALECT = {
    "string-pointer": ("str", None),
    "string-pointer-wide": ("str", "LPCWSTR"),
    "string-pointer-narrow": ("str", "LPCSTR"),
    "string-pointer-mutable": ("out_str", None),
    "buffer-pointer": ("buf", "LPVOID"),
    "out-pointer": ("out_value", "LPDWORD"),
    "generic-pointer": ("ptr", "LPVOID"),
    "handle": ("handle", "HANDLE"),
    "callback": ("callback", None),
    "count-size": ("len", "DWORD"),
    "count-size-chars": ("str_len", "DWORD"),
    "flags": ("flags", "DWORD"),
    "bool": ("bool_value", "BOOL"),
    "int-uint": ("value", "DWORD"),
    "unknown": ("a", "DWORD"),
}

# Handle type -> Hungarian stem / own-dialect stem.
_HANDLE_STEMS = {
    "HANDLE": ("h", "handle"), "HWND": ("hWnd", "wnd"),
    "HDC": ("hdc", "dc"), "HKEY": ("hKey", "key"),
    "HINSTANCE": ("hInst", "inst"), "HMODULE": ("hModule", "module"),
    "HBITMAP": ("hbm", "bitmap"), "HBRUSH": ("hbr", "brush"),
    "HFONT": ("hFont", "font"), "HPEN": ("hPen", "pen"),
    "HCURSOR": ("hCursor", "cursor"), "HICON": ("hIcon", "icon"),
    "HMENU": ("hMenu", "menu"), "HGDIOBJ": ("hObj", "gdi_obj"),
    "HGLOBAL": ("hMem", "mem"), "HLOCAL": ("hMem", "mem"),
    "HRGN": ("hRgn", "region"), "HIMAGELIST": ("hIml", "image_list"),
    "HINTERNET": ("hNet", "internet"),
    "HPROPSHEETPAGE": ("hPage", "prop_page"),
    "SOCKET": ("s", "socket"),
}

# Out-pointer pointee -> Hungarian stem / own-dialect stem.
_OUT_STEMS = {
    "DWORD": ("pdwOut", "out_dword"), "LONG": ("plOut", "out_long"),
    "INT": ("pnOut", "out_int"), "int": ("pnOut", "out_int"),
    "UINT": ("puOut", "out_uint"), "BOOL": ("pfOut", "out_bool"),
    "BYTE": ("pbOut", "out_byte"), "WORD": ("pwOut", "out_word"),
    "SHORT": ("psOut", "out_short"), "USHORT": ("pusOut", "out_ushort"),
    "WCHAR": ("pwchOut", "out_wchar"), "CHAR": ("pchOut", "out_char"),
    "HANDLE": ("phOut", "out_handle"), "HWND": ("phWndOut", "out_wnd"),
    "HKEY": ("phKeyOut", "out_key"),
}

# Int type -> Hungarian stem (own-dialect always "value").
_INT_STEMS = {
    "int": "nVal", "INT": "nVal", "UINT": "uVal", "DWORD": "dwVal",
    "LONG": "lVal", "ULONG": "ulVal", "SHORT": "sVal",
    "USHORT": "usVal", "WORD": "wVal", "BYTE": "bVal",
    "CHAR": "chVal", "UCHAR": "uchVal", "WCHAR": "wchVal",
    "HRESULT": "hrVal", "LCID": "lcidVal", "FLOAT": "fVal",
    "DOUBLE": "dblVal", "LRESULT": "lresVal",
}


def _count_stem(kind: str, convention: str, prev_kind: str | None) -> str:
    """Name stem for a count/size argument: it belongs to the
    preceding pointer, so the name carries that pointer's role
    (cbBuf / cchStr / buf_len / str_len)."""
    if convention == "hungarian":
        if kind == "count-size-chars":
            return "cchStr"
        if prev_kind == "generic-pointer":
            return "cbPtr"
        if prev_kind == "out-pointer":
            return "cbOut"
        return "cbBuf"
    if kind == "count-size-chars":
        return "str_len"
    if prev_kind == "generic-pointer":
        return "ptr_len"
    if prev_kind == "out-pointer":
        return "out_len"
    return "buf_len"


def _label(kind: str, convention: str, ctype: str | None = None):
    """(stem, default type) for a kind under a convention.

    Handle / out-pointer / int / mutable-string kinds specialise
    the stem by type.
    """
    table = _HUNGARIAN if convention == "hungarian" else _OWN_DIALECT
    if kind == "string-pointer-mutable" and convention == "hungarian" \
            and ctype in ("LPSTR", "LPCSTR"):
        # A mutable string's width is in its type: narrow LPSTR is
        # "psz", not "pwsz" (the table stem labelled every mutable
        # string wide, so 21 narrow LPSTR params rendered e.g.
        # "LPSTR pwsz"). Wide (LPWSTR) keeps "pwsz" via the table;
        # unknown width (LPTSTR) keeps the table default too -- no
        # current prototype carries one.
        return "psz", ctype
    if kind == "handle" and ctype in _HANDLE_STEMS:
        stems = _HANDLE_STEMS[ctype]
        return (stems[0] if convention == "hungarian" else stems[1]), ctype
    if kind == "out-pointer" and ctype:
        base = ctype.rstrip("*").strip()
        # Pointee of "DWORD *" / "LPDWORD" is DWORD.
        if base in _OUT_STEMS:
            stems = _OUT_STEMS[base]
            return (stems[0] if convention == "hungarian" else stems[1]), ctype
        if ctype in ("LPDWORD", "LPLONG", "LPBOOL", "LPINT", "LPUINT",
                     "LPWORD", "LPBYTE", "LPHANDLE", "PHKEY"):
            pointee = {"LPDWORD": "DWORD", "LPLONG": "LONG",
                       "LPBOOL": "BOOL", "LPINT": "INT",
                       "LPUINT": "UINT", "LPWORD": "WORD",
                       "LPBYTE": "BYTE", "LPHANDLE": "HANDLE",
                       "PHKEY": "HKEY"}[ctype]
            stems = _OUT_STEMS[pointee]
            return (stems[0] if convention == "hungarian" else stems[1]), ctype
    if kind == "int-uint" and convention == "hungarian" and ctype in _INT_STEMS:
        return _INT_STEMS[ctype], ctype
    stem, default_type = table[kind]
    return stem, default_type


def _kind_from_input_type(ctype: str):
    """Kind implied by a non-placeholder input type alone.

    Returns (kind, strength) or None. Placeholder types (DWORD,
    LPVOID, void *) carry no kind information by themselves.
    """
    t = ctype.strip()
    if t in ("DWORD", "LPVOID", "void *", "void"):
        return None
    if t in HANDLE_TYPES:
        return ("handle", "plausible")
    if t in STRING_TYPES:
        if t in ("LPWSTR", "LPSTR", "LPTSTR", "LPOLESTR"):
            return ("string-pointer-mutable", "plausible")
        if t == "LPCWSTR":
            return ("string-pointer-wide", "plausible")
        if t == "LPCSTR":
            return ("string-pointer-narrow", "plausible")
        return ("string-pointer", "plausible")
    if t in OUT_POINTER_TYPES:
        return ("out-pointer", "plausible")
    if t == "FARPROC":
        return ("callback", "plausible")
    if t in INT_TYPES or t in ("BOOL",):
        return ("bool" if t == "BOOL" else "int-uint", "plausible")
    if "*" in t or t.startswith("LP") or t.startswith("P"):
        return ("generic-pointer", "plausible")
    return None


def _classify_arg(i: int, input_type: str, f: ArgFacts,
                  prev_kind: str | None) -> tuple[str, str, str, list[str], str]:
    """Classify one argument. Returns (kind, ctype, strength, evidence, guess_note).

    Priority order (SPEC SS3): callback, string, handle (typed
    callarg), out-pointer, buffer (deref), handle (pass-through),
    generic pointer, count/size (relational), flags/bool (consts),
    int/uint, unknown. Pointer evidence always beats a const:0
    (which may be a NULL pointer, not a zero flag).
    """
    ev: list[str] = []
    slot = _slot(i)

    def tag(suffix: str) -> str:
        return f"ir:function-dataflow-{slot}-{suffix}"

    gtype = f.ghidra_type
    graw = f.ghidra_raw_type or ""

    # --- callback: only identifiable from a Ghidra function-pointer type.
    if graw and _CALLBACK_TYPE_RE.search(graw):
        return ("callback", gtype or "FARPROC", "strong",
                [f"ghidra:{graw}"], "")
    if input_type == "FARPROC":
        return ("callback", "FARPROC", "plausible",
                ["input-type:FARPROC"], "")

    # --- inline function-pointer declarator from Ghidra: the raw
    # type is a full "RET (*name)(ARGS)" declarator (map_ghidra_type
    # returns None for it, so gtype is None here and the raw text
    # is the type). It is callback evidence; the caller substitutes
    # the generated name into the (*name) slot and renders the
    # declarator alone.
    if graw and _FP_DECL_RE.search(graw):
        return ("function-pointer", graw, "strong", [f"ghidra:{graw}"], "")

    # --- string pointer: caller passes a string literal address, or a
    # string type from a usable Ghidra type / typed callarg.
    if f.caller_strptr:
        if gtype in ("LPCWSTR",):
            return ("string-pointer-wide", "LPCWSTR", "strong",
                    [f"ir:context-caller-{slot}-strptr", f"ghidra:{graw}"], "")
        if gtype in ("LPCSTR",):
            return ("string-pointer-narrow", "LPCSTR", "strong",
                    [f"ir:context-caller-{slot}-strptr", f"ghidra:{graw}"], "")
        return ("string-pointer", "LPCTSTR", "strong",
                [f"ir:context-caller-{slot}-strptr"],
                "wide-vs-narrow unknown from strptr alone; LPCTSTR used")
    if gtype in ("LPCWSTR", "LPCSTR", "LPWSTR", "LPSTR", "LPCTSTR",
                 "LPTSTR", "LPCOLESTR", "STRSAFE_LPWSTR"):
        kind = ("string-pointer-wide" if gtype == "LPCWSTR" else
                "string-pointer-narrow" if gtype == "LPCSTR" else
                "string-pointer-mutable" if gtype in ("LPWSTR", "LPSTR", "LPTSTR") else
                "string-pointer")
        return (kind, gtype, "strong", [f"ghidra:{graw}"], "")
    if f.callarg_ptr_type in STRING_TYPES:
        t = f.callarg_ptr_type
        kind = ("string-pointer-wide" if t == "LPCWSTR" else
                "string-pointer-narrow" if t == "LPCSTR" else
                "string-pointer-mutable" if t in ("LPWSTR", "LPSTR") else
                "string-pointer")
        return (kind, t, "strong",
                [f"ir:context-dataflow-{slot}-callarg-ptr:{t}"], "")

    # --- typed pass-through pointer: the callee takes a pointer
    # type (LPVOID, LPDWORD, a pointer typedef). A pointer, kind
    # by the callee's type; pointer-to-scalar typedefs are out
    # pointers, other pointer types are generic pointers.
    if f.callarg_ptr_type:
        t = f.callarg_ptr_type
        if t in OUT_POINTER_TYPES:
            return ("out-pointer", t, "strong",
                    [f"ir:context-dataflow-{slot}-callarg-ptr:{t}"], "")
        if t == "LPVOID" or "*" in t or t.startswith("LP") or t.startswith("P"):
            return ("generic-pointer", t, "strong",
                    [f"ir:context-dataflow-{slot}-callarg-ptr:{t}"], "")

    # --- handle: a typed callarg (the value is passed on to a callee
    # that takes this handle type), or a usable Ghidra handle type.
    if f.callarg_ptr_type in HANDLE_TYPES:
        return ("handle", f.callarg_ptr_type, "strong",
                [f"ir:context-dataflow-{slot}-callarg-ptr:{f.callarg_ptr_type}"], "")
    if gtype in HANDLE_TYPES:
        return ("handle", gtype, "strong", [f"ghidra:{graw}"], "")
    if input_type in HANDLE_TYPES:
        return ("handle", input_type, "plausible",
                [f"input-type:{input_type}"], "")

    # --- out pointer: Ghidra / input pointer-to-scalar typedef.
    if gtype in OUT_POINTER_TYPES:
        return ("out-pointer", gtype, "strong", [f"ghidra:{graw}"], "")
    if input_type in OUT_POINTER_TYPES:
        return ("out-pointer", input_type, "plausible",
                [f"input-type:{input_type}"], "")
    if gtype and gtype.endswith(" *") and gtype[:-2].strip() in (
            "DWORD", "LONG", "BOOL", "int", "UINT"):
        return ("out-pointer", gtype, "strong", [f"ghidra:{graw}"],
                "pointer-to-scalar may be in/out; direction unknown")

    # --- buffer pointer: the function dereferences the argument.
    if f.deref:
        ev.append(tag("deref"))
        if f.nullcmp:
            ev.append(tag("nullcmp"))
        if gtype and ("*" in gtype or gtype == "LPVOID"):
            return ("buffer-pointer", gtype, "strong", ev,
                    "buffer direction (in/out) unknown: no write evidence")
        if input_type not in ("DWORD",):
            return ("buffer-pointer", input_type, "strong", ev,
                    "buffer direction (in/out) unknown: no write evidence")
        return ("buffer-pointer", "LPVOID", "strong", ev,
                "buffer direction (in/out) unknown: no write evidence")

    # --- handle (pass-through): null-checked + passed on, never
    # dereferenced. Plausible only: a plain pointer looks the same.
    if f.nullcmp and f.callarg:
        return ("handle", "HANDLE", "plausible",
                [tag("nullcmp"), f"ir:context-dataflow-{slot}-callarg"],
                "handle vs plain pointer indistinguishable here; HANDLE is a guess")
    if f.nullcmp and f.caller_ptr:
        return ("generic-pointer", "LPVOID", "plausible",
                [tag("nullcmp"), f"ir:context-caller-{slot}-ptr"], "")

    # --- generic pointer: caller passes a stack/global/pointer value,
    # or the argument is only ever null-compared.
    if f.caller_stackptr or f.caller_globalptr or f.caller_ptr:
        src = ("stackptr" if f.caller_stackptr else
               "globalptr" if f.caller_globalptr else "ptr")
        if input_type not in ("DWORD",):
            return ("generic-pointer", input_type, "plausible",
                    [f"ir:context-caller-{slot}-{src}"], "")
        if gtype and ("*" in gtype or gtype in ("LPVOID",)):
            return ("generic-pointer", gtype, "plausible",
                    [f"ir:context-caller-{slot}-{src}", f"ghidra:{graw}"], "")
        return ("generic-pointer", "LPVOID", "plausible",
                [f"ir:context-caller-{slot}-{src}"], "")
    if f.nullcmp:
        return ("generic-pointer", "LPVOID", "plausible",
                [tag("nullcmp")], "null-checked only; could be a handle")

    # A declared pointer type is pointer evidence: weak behavioural
    # facts ("read" / "arith" alone -- a pointer's value is read,
    # and address arithmetic is pointer arithmetic) must not retype
    # a pointer argument as an integer. This guard sits before the
    # count-size and int/uint rules for that reason.
    if "*" in input_type or input_type == "LPVOID":
        return ("generic-pointer", input_type, "plausible",
                [f"input-type:{input_type}"], "")
    if gtype and ("*" in gtype or gtype == "LPVOID"):
        return ("generic-pointer", gtype, "plausible",
                [f"ghidra:{graw}"], "")

    # --- count / size: immediately after a pointer argument, read
    # with arithmetic and no pointer evidence of its own. Relational:
    # the count belongs to the preceding pointer.
    if prev_kind in ("string-pointer", "string-pointer-wide",
                     "string-pointer-narrow", "string-pointer-mutable",
                     "buffer-pointer", "generic-pointer") and f.arith:
        ev.append(tag("arith"))
        if f.read:
            ev.append(tag("read"))
        if prev_kind.startswith("string-pointer"):
            return ("count-size-chars", "DWORD", "guess", ev,
                    "count after a string arg; unit (chars vs bytes) is a GUESS")
        return ("count-size", "DWORD", "guess", ev,
                "count after a buffer arg; unit (bytes vs elements) is a GUESS")
    if gtype == "DWORD" and graw == "size_t":
        return ("count-size", "DWORD", "strong", ["ghidra:size_t"], "")

    # --- flags / bool: callers pass only small constants, and there
    # is no pointer evidence (a const:0 alone may be a NULL pointer,
    # which the rules above already claimed). Only 0/1 seen, no
    # arithmetic -> bool; anything else small, or arithmetic -> flags.
    if f.caller_consts and f.caller_consts <= {0, 1}:
        if f.arith:
            return ("flags", "DWORD", "guess",
                    [tag("arith")] +
                    [f"ir:context-caller-{slot}-const:{c}" for c in sorted(f.caller_consts)],
                    "flags vs bool vs small enum indistinguishable; flags is a GUESS")
        return ("bool", "BOOL", "guess",
                [f"ir:context-caller-{slot}-const:{c}" for c in sorted(f.caller_consts)],
                "bool vs flags vs small enum indistinguishable; bool is a GUESS")
    if f.caller_consts and max(f.caller_consts) <= 255 and f.arith:
        return ("flags", "DWORD", "guess",
                [tag("arith")] +
                [f"ir:context-caller-{slot}-const:{c}" for c in sorted(f.caller_consts)],
                "small constants + arithmetic; flags is a GUESS")

    # --- small caller constants, no arithmetic, not 0/1-only: a
    # plain small value (an enum, an index, a size). A constant is
    # value evidence -- but the reading (enum vs flags vs index)
    # is not in the evidence, so this stays plausible.
    if f.caller_consts and max(f.caller_consts) <= 0xFFFF:
        return ("int-uint", "DWORD", "plausible",
                [f"ir:context-caller-{slot}-const:{c}"
                 for c in sorted(f.caller_consts)],
                "small constant at call sites; could be an enum/flags value")

    # --- int / uint: read with arithmetic, or merely read. A bare
    # read cannot exclude a pointer, so this stays plausible.
    if f.arith:
        ev.append(tag("arith"))
        if gtype in INT_TYPES:
            return ("int-uint", gtype, "strong", ev + [f"ghidra:{graw}"], "")
        if input_type in INT_TYPES:
            return ("int-uint", input_type, "plausible",
                    ev + [f"input-type:{input_type}"], "")
        return ("int-uint", "DWORD", "plausible", ev, "")
    if f.read or f.caller_load or f.caller_arg or f.caller_unknown:
        if gtype in INT_TYPES:
            return ("int-uint", gtype, "plausible", [f"ghidra:{graw}"],
                    "read-only evidence cannot exclude a pointer")
        if input_type in INT_TYPES:
            return ("int-uint", input_type, "plausible",
                    [f"input-type:{input_type}"],
                    "read-only evidence cannot exclude a pointer")
        return ("int-uint", "DWORD", "plausible",
                [tag("read")] if f.read else
                [f"ir:context-caller-{slot}-load"] if f.caller_load else
                [f"ir:context-caller-{slot}-arg"] if f.caller_arg else
                [f"ir:context-caller-{slot}-unknown"],
                "read-only evidence cannot exclude a pointer")

    # --- typed input, no behavioural evidence: the type itself is
    # the only kind signal (it came from IR/thunk evidence upstream).
    # An LPVOID type (input or Ghidra) is itself pointer evidence:
    # a pointer of unknown kind, not an unknown argument.
    if input_type == "LPVOID":
        return ("generic-pointer", "LPVOID", "plausible",
                ["input-type:LPVOID"], "")
    if gtype == "LPVOID":
        return ("generic-pointer", "LPVOID", "plausible",
                [f"ghidra:{graw}"], "")
    typed = _kind_from_input_type(input_type)
    if typed is not None:
        kind, strength = typed
        return (kind, input_type, strength, [f"input-type:{input_type}"], "")
    if gtype:
        typed = _kind_from_input_type(gtype)
        if typed is not None:
            kind, strength = typed
            return (kind, gtype, strength, [f"ghidra:{graw}"], "")

    # --- nothing: placeholder. Never invent a kind.
    return ("unknown", "DWORD", "none", [], "")


# ---------------------------------------------------------------------------
# Return-value kind.
# ---------------------------------------------------------------------------

# The engine's "unknown" placeholder return spellings: the only
# returns a Ghidra void may replace (naming rule 6, gate (b) below).
# Any other filed return type (int, BOOL, HANDLE, LPVOID, ...) was
# put there by upstream evidence and is a positive claim, not an
# absence of one.
_PLACEHOLDER_RETURNS = ("DWORD", "void *")

# Tags that prove a caller consumes the return value (r0), in
# summarised form.
_RETUSE_RETVAL_TAGS = {
    "retval:checked-null", "retval:used-ptr", "retval:stored",
    "retval:returned",
    "nand:retval:checked-null", "nand:retval:used-ptr",
    "nand:retval:stored", "nand:retval:returned",
}

# IR spellings of the same observation (call-site analysis lifted
# into tags, with an optional trailing ":<votes>" count).
_RETUSE_IR_PREFIXES = ("ir:context-retuse-", "ir:v5-nand-retuse-")


def _positive_return_use(evidence: list[str]) -> list[str]:
    """Tags proving a caller consumes the return value (r0).

    Returns the verbatim tags (they are cited in the GENERATED
    comment). A SINGLE such tag is enough: a return that is
    stored, returned upward, null-checked, null-compared, moved,
    used as a pointer, dereferenced, used in arithmetic, or
    checked against -1 cannot be void. The "ignored" kind is the
    only one that is NOT consumption (SPEC SS3: a return nobody
    uses is consistent with void). The "callsite-gap:" prefix is
    stripped first -- the inner tag is the same evidence (SPEC
    SS2, as in _collect_facts); the old code did not strip it, so
    gap-phase return-use was invisible to the return classifier.
    """
    found: list[str] = []
    for t in evidence:
        inner = t
        if inner.startswith("callsite-gap:"):
            inner = inner[len("callsite-gap:"):]
        if inner in _RETUSE_RETVAL_TAGS:
            found.append(t)
            continue
        for prefix in _RETUSE_IR_PREFIXES:
            if inner.startswith(prefix):
                kind = inner[len(prefix):].split(":")[0]
                if kind and kind != "ignored":
                    found.append(t)
                break
    return found


def _classify_return(record: dict, input_ret: str,
                     ghidra_ret: str | None):
    """Returns (ret_type, kind, evidence, strength, guess_note)."""
    evidence = record.get("sig_evidence", [])
    ev: list[str] = []
    written = None
    for t in evidence:
        if t.startswith("ir:function-retval-written:"):
            written = t[len("ir:function-retval-written:"):]
    # Precedence: a directly observed r0 write, or callers consuming
    # the return value, beats a "no return value" claim. The
    # own-code scan (owncode:no-retval) and the IR not-written tag
    # are claims about the ABSENCE of a write; when the same record
    # also carries positive evidence that r0 IS written or the
    # return IS used, the positive evidence wins. (Found wiring the
    # engine into the kit generator: hundreds of records — e.g. a
    # window procedure whose callers return its value — were
    # voidified although their return is demonstrably used, and the
    # QEMU test app, which returns that result, stopped compiling.
    # The inference engine agrees: _choose_ret only claims void
    # when the scan actually reached a return without writing r0
    # AND no call site uses the return.)
    # "ignored" retuse does NOT block void: a return nobody uses is
    # consistent with void. Every other return-use tag does (see
    # _positive_return_use): a written or used return cannot be void.
    ret_use = _positive_return_use(evidence)
    ret_used = bool(ret_use)
    if written is None and not ret_used:
        if "ir:function-retval-not-written" in evidence:
            return ("void", "void", ["ir:function-retval-not-written"],
                    "strong", "")
        if "owncode:no-retval" in evidence:
            return ("void", "void", ["owncode:no-retval"], "strong", "")
    checked_null = any(t in ("retval:checked-null", "nand:retval:checked-null")
                       for t in evidence)
    used_ptr = any(t in ("retval:used-ptr", "nand:retval:used-ptr")
                   for t in evidence)
    stored_or_returned = any(
        t in ("retval:stored", "retval:returned", "nand:retval:stored",
              "nand:retval:returned") for t in evidence)
    if written is not None:
        kinds = [k for k in written.split(",")]
        if set(kinds) <= {"const:0", "const:1"}:
            ev.append(f"ir:function-retval-written:{written}")
            return ("BOOL", "bool", ev, "plausible",
                    "only 0/1 ever written; BOOL vs small status is a GUESS")
        if checked_null and stored_or_returned:
            ev.append(f"ir:function-retval-written:{written}")
            ev.append("retval:checked-null")
            if ghidra_ret in HANDLE_TYPES or (
                    ghidra_ret and ghidra_ret.endswith("*")):
                return (ghidra_ret, "handle-or-pointer", ev, "strong", "")
            if used_ptr:
                return ("LPVOID", "pointer", ev, "plausible",
                        "pointer vs handle indistinguishable from use alone")
            return ("LPVOID", "pointer", ev, "plausible",
                    "pointer vs handle indistinguishable from use alone")
        return (input_ret, "int", [f"ir:function-retval-written:{written}"],
                "plausible", "")
    if checked_null and stored_or_returned:
        if ghidra_ret in HANDLE_TYPES:
            return (ghidra_ret, "handle", ["retval:checked-null",
                                           "retval:stored-or-returned"],
                    "strong", "")
        if ghidra_ret and ghidra_ret.endswith("*"):
            return (ghidra_ret, "pointer", ["retval:checked-null",
                                            "retval:stored-or-returned"],
                    "strong", "")
        if used_ptr:
            return ("LPVOID", "pointer", ["retval:checked-null",
                                          "retval:used-ptr"], "plausible",
                    "pointer vs handle indistinguishable from use alone")
        return ("LPVOID", "pointer", ["retval:checked-null",
                                      "retval:stored-or-returned"],
                "plausible",
                "checked-null is CMP r0,#0, which also matches a BOOL "
                "FALSE check; pointer is plausible, not proven")
    if ghidra_ret == "void":
        # Naming rule 6 (fixed, round 18): Ghidra's void is a
        # decompiler absence-inference -- it says the decompiled
        # body writes no return. It is the weakest void claim in
        # the engine, and it loses twice over:
        #  (a) to live return-use evidence: a caller that stores,
        #      returns, checks, or otherwise consumes r0 proves
        #      the function returns a value. The old code only
        #      honoured return-use when BOTH checked-null AND
        #      stored/returned were present (the pointer branch
        #      above); a single clue fell through to here and the
        #      function was voidified although its return is
        #      demonstrably used (round-17 D1 held records: a
        #      lone retval:stored / retval:returned /
        #      retval:checked-null). The fix keeps the filed
        #      return type: the kind stays unknown -- one use-clue
        #      does not say WHAT the return is -- but it is
        #      certainly not void. No new type is invented.
        #  (b) to a typed filed return: DWORD (and "void *") is
        #      the engine's "unknown" placeholder, the only return
        #      Ghidra void may replace. A specific filed type
        #      (int, BOOL, HANDLE, LPVOID, ...) was put there by
        #      upstream evidence -- IR, thunk propagation, or a
        #      live-test correction -- and a decompiler void about
        #      a body that may be a thunk or wrapper cannot erase
        #      it (e_f_opt_wdirlock's body is a 3-instruction
        #      tail-call Ghidra also mis-reads as 2-arg).
        # The asymmetry is deliberate: Ghidra agreement is a
        # second opinion, never a clue (SPEC SS2); Ghidra void
        # losing to device evidence is the same rule applied in
        # the other direction -- the device's own call sites
        # outrank the decompiler.
        if ret_use:
            return (input_ret, "unknown", ret_use, "plausible",
                    "callers consume the return value, so the "
                    "function cannot be void; Ghidra void does not "
                    "override live return-use evidence")
        if input_ret not in _PLACEHOLDER_RETURNS:
            return (input_ret, "unknown",
                    ["ghidra:void-overruled-by-filed-return"],
                    "plausible",
                    "filed return type is not the DWORD placeholder; "
                    "Ghidra void does not override a typed return")
        return ("void", "void", ["ghidra:void"], "plausible", "")
    return (input_ret, "unknown", [], "none", "")


def _ghidra_return(record: dict) -> str | None:
    """Mapped Ghidra return type, or None when unusable/absent."""
    gp = record.get("ghidra_prototype")
    if not gp or not _ghidra_usable(record.get("sig_evidence", [])):
        return None
    ret, _params, _name = parse_prototype(gp)
    if ret is None:
        return None
    if ret.endswith("*"):
        base = ret[:-1].strip()
        mapped = map_ghidra_type(base + " *")
        return mapped
    return map_ghidra_type(ret)


def _render_param(p: ParamNaming) -> str:
    """Render one parameter for NamedPrototype.prototype.

    A function-pointer declarator carries its name inside the
    (*name) slot, so it renders alone -- the generic "ctype name"
    join would print the name twice. The `(*{name})` check is the
    backstop for pass-through paths (unknown / pending-v3), where
    the kind is not "function-pointer" but the parsed name is
    already embedded in the declarator text.
    """
    if p.kind == "varargs":
        return "..."
    if p.kind == "function-pointer" or f"(*{p.name})" in p.ctype:
        return p.ctype
    return f"{p.ctype} {p.name}"


# ---------------------------------------------------------------------------
# Main entry points.
# ---------------------------------------------------------------------------

@dataclass
class NamedPrototype:
    name: str
    module: str = ""
    status: str = "named"  # named | pending-v3 | unknown | unparseable
    confidence: str = "none"
    evidence: list[str] = field(default_factory=list)
    return_type: str = "DWORD"
    return_kind: str = "unknown"
    return_evidence: list[str] = field(default_factory=list)
    params: list[ParamNaming] = field(default_factory=list)
    input_prototype: str = ""
    note: str = ""

    @property
    def prototype(self) -> str:
        if self.status == "unparseable":
            return self.input_prototype
        # Varargs passes through unchanged (SPEC §5.3): a "..."
        # parameter renders as just "...", not "... ..." (the
        # ParamNaming for varargs carries ("...", "...") as
        # (ctype, name), and the generic "ctype name" join would
        # duplicate it into invalid C). Likewise a
        # function-pointer parameter renders as its declarator
        # alone: its name lives inside the (*name) slot, so the
        # generic join would print it twice ("DWORD
        # (*pfn)(DWORD) pfn" -- invalid C). The same guard
        # covers the pass-through paths (unknown / pending-v3),
        # where the parsed name is already embedded in the
        # declarator text and no renaming runs.
        args = ", ".join(_render_param(p) for p in self.params)
        if not self.params:
            args = "void"
        join = "" if self.return_type.endswith("*") else " "
        return f"{self.return_type}{join}{self.name}({args});"

    def declaration(self) -> str:
        return "extern " + self.prototype

    def format_comment(self) -> str:
        """GENERATED evidence comment for a kit header (DESIGN.md SS6.3
        style). Never presents a name as documented."""
        if self.status == "pending-v3":
            return (
                f"/* NAMING-PENDING (v3:dict-confirmed): {self.name} -- "
                f"prototype kept as-is pending the user's decision "
                f"(keep vs re-derive from device evidence alone). "
                f"Not re-derived by the naming engine. */"
            )
        if self.status == "unknown":
            return (
                f"/* NAMING-GENERATED (none): {self.name} -- placeholder "
                f"prototype kept as-is; device evidence, if any, is "
                f"listed above. Names are NOT documented names. */"
            )
        if self.status == "unparseable":
            return (
                f"/* NAMING-GENERATED: {self.name} -- input prototype "
                f"could not be parsed; kept as-is. */"
            )
        lines = [
            f"/* NAMING-GENERATED ({self.confidence}): {self.name} -- "
            f"names are evidence-derived, NOT documented names."
        ]
        for p in self.params:
            if p.kind == "unknown":
                lines.append(
                    f"   a{p.index} kept as placeholder (no per-arg "
                    f"evidence; kind NOT invented).")
            else:
                guess = f" -- {p.guess_note}" if p.guess_note else ""
                ev = ", ".join(p.evidence) if p.evidence else "no direct tag"
                lines.append(
                    f"   a{p.index} -> {p.name} [{p.kind}, {p.strength}: "
                    f"{ev}]{guess}")
        if self.return_evidence:
            lines.append(
                f"   return {self.return_type} [{self.return_kind}: "
                f"{', '.join(self.return_evidence)}]")
        lines.append("*/")
        return "\n".join(lines)


def is_pending_v3(record: dict) -> bool:
    """True when the record keeps v3 dictionary-originated types/names
    and must not be re-derived until the user decides (Phase A)."""
    return "v3:dict-confirmed" in record.get("sig_evidence", [])


def name_prototype(record: dict, convention: str = DEFAULT_CONVENTION,
                   module: str = "", name: str = "") -> NamedPrototype:
    """Name one inference record under the given convention.

    record: {prototype, sig_confidence, sig_evidence, [ghidra_prototype]}
    Raises ValueError on an unknown convention. Never raises on a
    malformed record: unparseable input is returned as-is with
    status "unparseable".
    """
    if convention not in CONVENTIONS:
        raise ValueError(f"unknown convention {convention!r}; "
                         f"expected one of {CONVENTIONS}")
    proto = record.get("prototype", "")
    confidence = record.get("sig_confidence", "none")
    evidence = list(record.get("sig_evidence", []))
    ret, params, fname = parse_prototype(proto)
    fname = name or fname or record.get("name", "") or "?"
    if ret is None:
        return NamedPrototype(name=fname, module=module, status="unparseable",
                              confidence=confidence, evidence=evidence,
                              input_prototype=proto)
    if is_pending_v3(record):
        named_params = [ParamNaming(i, "pending-v3", pname, ptype, [], "none")
                        for i, (ptype, pname) in enumerate(params)]
        return NamedPrototype(name=fname, module=module, status="pending-v3",
                              confidence=confidence, evidence=evidence,
                              return_type=ret, return_kind="pending-v3",
                              params=named_params, input_prototype=proto,
                              note="pending user decision; not re-derived")
    if record.get("sig_source") == "unknown" or (
            confidence == "none" and not evidence):
        named_params = [ParamNaming(i, "unknown", pname, ptype, [], "none")
                        for i, (ptype, pname) in enumerate(params)]
        return NamedPrototype(name=fname, module=module, status="unknown",
                              confidence=confidence, evidence=evidence,
                              return_type=ret, return_kind="unknown",
                              params=named_params, input_prototype=proto)
    gparams = _ghidra_params(record, len(params))
    facts = _collect_facts(evidence, len(params), gparams)
    named: list[ParamNaming] = []
    used_names: set[str] = set()
    prev_kind: str | None = None
    for i, (ptype, _pname) in enumerate(params):
        if ptype == "...":
            named.append(ParamNaming(i, "varargs", "...", "...", [], "none"))
            prev_kind = None
            continue
        if _FP_DECL_RE.search(ptype):
            # Inline function-pointer parameter in the input
            # prototype: the declarator itself is the callback
            # evidence (it came from IR/Ghidra evidence upstream),
            # and the name lives inside the (*name) slot, so it is
            # substituted there and rendered alone -- never joined
            # as "ctype name" (that prints the name twice).
            stem, _ = _label("callback", convention, None)
            pname = _unique_name(stem, used_names)
            used_names.add(pname)
            named.append(ParamNaming(
                i, "function-pointer", pname, _fp_with_name(ptype, pname),
                ["input-type:function-pointer"], "plausible"))
            prev_kind = "function-pointer"
            continue
        kind, ctype, strength, ev, guess_note = _classify_arg(
            i, ptype, facts[i], prev_kind)
        if kind == "unknown":
            pname = f"a{i}"
        elif kind == "function-pointer":
            # Ghidra inline declarator (see _classify_arg): the
            # generated name goes into the (*name) slot.
            stem, _ = _label("callback", convention, None)
            pname = _unique_name(stem, used_names)
            ctype = _fp_with_name(ctype, pname)
        elif kind in ("count-size", "count-size-chars"):
            stem = _count_stem(kind, convention, prev_kind)
            if ctype is None or ctype == "":
                ctype = "DWORD"
            pname = _unique_name(stem, used_names)
        else:
            stem, default_type = _label(kind, convention, ctype)
            if ctype is None or ctype == "":
                ctype = default_type or "DWORD"
            pname = _unique_name(stem, used_names)
        if kind != "varargs":
            used_names.add(pname)
        named.append(ParamNaming(i, kind, pname, ctype, ev, strength,
                                 guess_note))
        prev_kind = kind
    gret = _ghidra_return(record)
    new_ret, ret_kind, ret_ev, _ret_strength, _ret_note = _classify_return(
        record, ret, gret)
    # Never let a return reclassification contradict an explicit
    # void input return that own-code evidence already established,
    # and never invent a return type for an unparseable case.
    if ret == "void":
        new_ret, ret_kind = "void", "void"
    return NamedPrototype(name=fname, module=module, status="named",
                          confidence=confidence, evidence=evidence,
                          return_type=new_ret, return_kind=ret_kind,
                          return_evidence=ret_ev, params=named,
                          input_prototype=proto)


def _unique_name(stem: str, used: set[str]) -> str:
    if stem not in used:
        return stem
    n = 2
    while f"{stem}{n}" in used:
        n += 1
    return f"{stem}{n}"


def name_all(inference: dict, convention: str = DEFAULT_CONVENTION):
    """Name every export in an inference mapping
    ({module: {export: record}}) under one convention.

    Returns {module: {export: NamedPrototype}}. Records that fail to
    parse come back with status "unparseable"; nothing raises.
    """
    out = {}
    for module, exports in inference.items():
        named_module = {}
        for export_name, record in exports.items():
            rec = dict(record)
            named_module[export_name] = name_prototype(
                rec, convention=convention, module=module,
                name=export_name)
        out[module] = named_module
    return out


# ---------------------------------------------------------------------------
# Minimal CLI (for sample generation / Phase B wiring checks).
#   python3 -m wince_analyzer.naming.engine --convention hungarian \
#       --inference work/inference/inference-v4.json \
#       --exports coredll.dll:CreateFileW,ceshell.dll:SHLoadDIBitmap
# (module:export names above are CLI syntax examples only — generic
# WinCE API names, not data from any image.)
# ---------------------------------------------------------------------------

def _main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--convention", default=DEFAULT_CONVENTION,
                    choices=CONVENTIONS)
    ap.add_argument("--inference", required=True,
                    help="inference JSON file (module -> export -> record)")
    ap.add_argument("--exports", default="",
                    help="comma-separated module:export list; empty = all")
    ap.add_argument("--out", default="",
                    help="output file (default: stdout)")
    args = ap.parse_args(argv)
    with open(args.inference, encoding="utf-8") as fh:
        inference = json.load(fh)
    wanted = None
    if args.exports:
        wanted = set()
        for item in args.exports.split(","):
            item = item.strip()
            if item:
                wanted.add(tuple(item.split(":", 1)))
    lines = []
    for module, exports in inference.items():
        for export_name, record in exports.items():
            if wanted is not None and (module, export_name) not in wanted:
                continue
            named = name_prototype(record, convention=args.convention,
                                   module=module, name=export_name)
            lines.append(named.format_comment())
            lines.append(named.declaration())
            lines.append("")
    text = "\n".join(lines)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
