"""Deterministic joint constraint fixpoint (Phase 0 spike, Option A).

Solves low/none export signatures JOINTLY over a shared evidence graph
instead of deciding each record in isolation (report.md SS7). Pure
Python, static only, no QEMU/emulator, no new licences, no dictionary,
single image only: every constraint comes from the inference file plus
the pre-existing call-site evidence files listed in ``INPUTS``.

Graph
-----
Nodes: every export in the baseline inference file.
Edges (constraint flows src -> dst, i.e. src's state constrains dst):
  - twin (same-name cross-module, A/W pair, BinDiff stage-A body match
    with >= 16 insns): bidirectional; arity, per-slot types and return
    must agree (A/W string slots mapped char <-> wchar_t).
  - retfwd: a pure single-call return-forward (``ir:function-retval-
    written:call:...`` with one writer) inherits the target's return
    kind / nominal return type.
  - forward: a thunk / tail-call alias / PE export forwarder IS its
    target (``prop:thunk-of:...``, ``forwarder:...``, or a pure ret-fwd
    from a thunk body): full shape inheritance (arity + slots + return).
  - caller arity bounds are STATIC data (round8 per-site setup_argc),
    not fixpoint state: they bound the callee's arity interval at
    initialisation and are never re-derived from caller state, so a
    polymorphic helper's joined type can never flow back into callers.

Arity model (intersection of bounds, TypeArmor principle)
---------------------------------------------------------
Each source gives a bound; the joint arity is their intersection:
  - own floor (hard): ``owncode:prologue-Nargs`` (the callee
    demonstrably consumes N argument DWORDs). Wrappers (thunk /
    tail-call alias / stub, ``linked.wrapper_disqualifies_tools``)
    contribute no own floor: their bodies describe the wrapper.
    Multiple distinct prologue values = own-measurement conflict:
    no own floor, promotion held.
  - caller bound (soft/heuristic): round8 per-site setup_argc values
    that RECUR (count >= 2). Single-occurrence values are setup-scan
    noise (the 1-vs-4 split on 1-arg functions such as CloseHandle
    shows the scanner over-attributes registers set for a following
    call). The caller upper bound is the smallest recurring value at
    or above the own floor; values below the floor are omission
    (a caller passing an arg in a register the scan did not see being
    set). With no own floor, the caller bound is [0, min recurring].
    The caller bound never CONFLICTS on its own: both directions have
    a noise explanation. It corroborates and narrows only.
  - twin / forward / PE singletons (hard when anchored): a twin whose
    arity is a single value T must satisfy T >= own floor (T < floor
    is a CONFLICT: the twin claims fewer args than the callee
    consumes) and T <= caller upper bound when one exists (else
    CONFLICT). T > floor with a measured floor is REFUSED, not a
    conflict (the callee may ignore trailing args; linked.py's shape
    guard refuses the same way) -- the twin then lends no arity/slot
    constraint, though it may still lend its return kind.
  - Feasible arity is a singleton when the floor equals the upper
    bound, or when every constraining twin/forward source agrees on
    one value inside [floor, upper]. Otherwise the arity is a range
    and the record is HELD (never guessed inside the range).

Per-slot types: joined over own-body IR kinds (``ir:function-dataflow-
rN-deref/nullcmp/arith``), v5 per-slot caller votes (80 targets only)
and twin-transferred nominal types, using linked.py's compatibility
lattice. Pointer asymmetry: a dereferencing observation (own-body
deref, or strong pointer votes from callers) outweighs integer-looking
observations at the same slot. ptr vs numeric with no deref anywhere
is a CONFLICT. A type NAME is rewritten only when the join is strictly
more specific than the filed type (filed DWORD / void * / generic
LPVOID -> a nominal type from an anchored source) AND all call sites
agree (no contradicting kind at that slot; round8 hint_slot_frac >=
0.9 where round8 data exists, or no round8 data at all).

Return kind: joined over own layer-1 return kind, caller NULL-checks
(``ir:context-retuse-nullcmp``), ret-fwd targets and twins, with
linked.py's placeholder rules (DWORD / void * are wildcards; only a
definite void / pointer / integer mismatch conflicts).

Frozen anchors: sig_confidence == 'high' records never change, and
their filed state is the anchor other nodes solve against. Medium
records never change either in this spike (only low/none are
candidates); their filed state also anchors. A low/none node's state
may refine during the fixpoint, but only its own record can be
rewritten at the end, and only to medium.

Promotion (keeps the two-clue spirit, now joint): low/none -> medium
ONLY when the joint solve yields one consistent arity AND a return
kind compatible with every use AND at least two independent constraint
sources agree (distinct (mechanism, target) pairs; at least one
anchored medium/high source, or the pair own-body + caller with >= 2
sites), AND at least one source concerns arity (return-only evidence
never promotes), AND no dispute / conflict / exclusion applies.
NEVER demotes. Polymorphic helpers (many callers + caller-setup
spread, measured in joint-spike/measurement.md) are ISOLATED: their
caller bounds are ignored and a non-frozen polymorphic node's state
never propagates to neighbours.

Solver: Tarjan SCCs over the constraint graph, condensation in
reverse-topological order (dependencies first), worklist fixpoint per
SCC (monotone joins only), at most 50 iterations per SCC; an SCC that
does not converge is WIDENED by reverting its nodes to their
post-cross-SCC-edge state (the least informative consistent state) and
marked widened. This guarantees termination.

Determinism: same input -> byte-identical output. All iteration is
over sorted keys; JSON is dumped with sort_keys=True; no randomness,
no timestamps, no wall-clock values in any output file (runtime is
printed to stdout only).

CLEAN-SOURCE RULE: this module contains analysis logic only. No
export lists, names, hashes or binary fragments from any device image
are baked in, and no external reference data is loaded: every
constraint comes from the input files passed in at run time.

NOTE (found while reusing linked.py): ``linked._own_dword_argc``
reads ``callsites:N-agree`` as an argument count, but infer.py writes
that tag with N = the NUMBER of agreeing sites (infer.py:3019,
``callsites:{n_arg_sites}-agree``). This module does NOT reuse that
fallback: own arity comes only from ``owncode:prologue-Nargs`` /
``owncode:tailcall-alias-Nargs``, caller arity only from round8
per-site setup_argc. The 265 records with a callsites-agree tag and
no prologue tag are the blast radius in linked.py; fixing linked.py
is out of scope for this spike (Round 23 is running).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict

from wince_analyzer.extract import linked as L
from wince_analyzer.extract.infer import (
    _dword_count,
    _norm_type,
    parse_prototype,
)

__all__ = [
    "MAX_ITERATIONS",
    "MIN_BINDIFF_INSNS",
    "build_graph",
    "joint_solve",
    "load_inputs",
    "main",
    "run_spike",
]

MAX_ITERATIONS = 50
MIN_BINDIFF_INSNS = 16
MAX_ARITY = 16  # sanity cap for an arity interval (ARM + stack args)

# Evidence tags appended to promoted records (fixed vocabulary).
TAG_TWIN_ARITY = "joint:fixpoint:twin-arity"
TAG_TWIN_TYPE = "joint:fixpoint:twin-type"
TAG_CALLER_ARITY = "joint:fixpoint:caller-arity"
TAG_OWN_CALLER = "joint:fixpoint:own-caller-agree"
TAG_RET_FWD = "joint:fixpoint:ret-fwd"
TAG_FORWARD = "joint:fixpoint:forward-shape"
TAG_TWIN_RET = "joint:fixpoint:twin-ret"

_PLACEHOLDER_TYPES = {"DWORD", "void *"}
_GENERIC_PTR_TYPES = {"LPVOID", "LPCVOID"}
# Filed types that are placeholders for "some 32-bit value".
_PLACEHOLDER_RETURNS = {"DWORD", "void *", None}

# A/W string-type mapping (both directions).
_AW_MAP = {
    "LPCWSTR": "LPCSTR", "LPWSTR": "LPSTR", "PCWSTR": "PCSTR",
    "PWSTR": "PSTR", "WCHAR": "CHAR", "wchar_t": "char",
    "LPWCSTR": "LPCSTR",
}
_AW_MAP_REV = {v: k for k, v in _AW_MAP.items()}


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _md5(path: str) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_inputs(inference_path, ordinal_map_path, callsites_path,
                round8_path, round8_sites_path, v5_path, bindiff_path):
    """Load all inputs; returns (data dict, fingerprints dict)."""
    data = {}
    fps = {}
    for key, path in (
            ("inference", inference_path),
            ("ordinal_map", ordinal_map_path),
            ("callsites", callsites_path),
            ("round8", round8_path),
            ("v5", v5_path),
            ("bindiff", bindiff_path)):
        if path and os.path.exists(path):
            with open(path) as f:
                data[key] = json.load(f)
            fps[key] = _md5(path)
        else:
            data[key] = None
            fps[key] = None
    data["round8_sites"] = []
    if round8_sites_path and os.path.exists(round8_sites_path):
        with open(round8_sites_path) as f:
            for line in f:
                line = line.strip()
                if line:
                    data["round8_sites"].append(json.loads(line))
        fps["round8_sites"] = _md5(round8_sites_path)
    else:
        fps["round8_sites"] = None
    return data, fps


# ---------------------------------------------------------------------------
# Small helpers (prototype shapes, kinds)
# ---------------------------------------------------------------------------

def _strip_semi(proto: str) -> str:
    proto = (proto or "").strip()
    return proto[:-1] if proto.endswith(";") else proto


def _filed_shape(record: dict):
    """(ret, [param types], [param names], name, varargs?) or None."""
    proto = _strip_semi(record.get("prototype") or "")
    # The function name may be a C++ mangled name (``?`` / ``@``),
    # which parse_prototype's ``\\w+`` name token rejects, so the
    # name token here accepts any non-space, non-paren run.
    m = re.match(r"\s*(.+?)\s+([^\s(]+)\s*\((.*)\)\s*$", proto, re.S)
    if not m:
        return None
    ret = re.sub(r"\s+", " ", m.group(1).strip())
    name = m.group(2)
    if name.startswith("*"):
        ret = (ret + " *").strip()
        name = name[1:]
    inner = m.group(3).strip()
    if inner == "" or inner == "void":
        return ret, [], [], name, False
    # Split on top-level commas (function-pointer params keep commas
    # inside parens). parse_prototype handles the usual shapes; it
    # rejects mangled names, so fall back to manual per-param type
    # extraction (same rule as parse_prototype) when it fails.
    _r, types, _a = parse_prototype(proto)
    if types is None:
        types = []
        for part in _split_top(inner):
            part = part.strip()
            if part == "...":
                types.append("...")
                continue
            mm = re.match(
                r"^(.*?)\s*(?:\*\s*)?([A-Za-z_]\w*)"
                r"(\s*\[[^\]]*\])?\s*$", part)
            if mm and mm.group(1).strip():
                t = re.sub(r"\s+", " ", mm.group(1).strip())
                if "*" in part and not t.endswith("*"):
                    t = (t + " *").strip()
                types.append(t)
            else:
                types.append(part)
    varargs = "..." in types
    parts = _split_top(inner)
    names = []
    for part in parts:
        part = part.strip()
        if part == "...":
            names.append("...")
            continue
        mm = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$", part)
        names.append(mm.group(1) if mm else "")
    return ret, types, names, name, varargs


def _split_top(inner: str):
    """Split a parameter list on top-level commas."""
    out, depth, cur = [], 0, []
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur or not out:
        out.append("".join(cur))
    return out


def _kind_of_type(t: str):
    """'ptr' / 'numeric' / 'unknown' for a nominal parameter type."""
    if t is None:
        return "unknown"
    from wince_analyzer.extract.infer import POINTER_LIKE
    raw = t.strip()
    if "*" in raw:
        return "ptr"
    base = _norm_type(raw).replace("struct ", "").strip()
    if base in POINTER_LIKE:
        return "ptr"
    if base in L._KNOWN_INT_TYPES:
        return "numeric"
    return "unknown"


def _ret_kind_of_type(t):
    """'void' / 'ptr' / 'int' / 'unknown' for a return type."""
    cls = L._ret_definite_class(t)
    return cls if cls in ("void", "ptr", "int") else "unknown"


def _aw_mapped_type(t: str, target_is_a: bool):
    """Map a twin's string type to the target's A/W flavour."""
    mapping = _AW_MAP if target_is_a else _AW_MAP_REV
    return mapping.get(t.strip(), t)


def _is_aw_pair(name_a: str, name_b: str):
    """(stem, a_is_first) if the names differ only in trailing A/W."""
    if len(name_a) < 2 or len(name_b) < 2:
        return None
    if name_a[:-1] == name_b[:-1] and {name_a[-1], name_b[-1]} == {"A", "W"}:
        return name_a[:-1], name_a[-1] == "A"
    return None


# ---------------------------------------------------------------------------
# Per-node static evidence
# ---------------------------------------------------------------------------

def _has_return_evidence(record: dict) -> bool:
    """True when the record itself measures its return value.

    Mirrors the return aspects of linked.l1_type_clues (plus
    caller-retuse-returned: a caller returning the value onward
    proves the function returns one). `ghidra:agree` is argc-only
    and deliberately excluded, as is `ir:function-retval-written:
    call` (a trailing call's result left in r0 says nothing -- a
    void function ending in a call leaves it too). `owncode:
    no-retval` counts only for non-wrappers: a thunk's body is a
    jump, so the absence of a return-value write there says
    nothing about the real function (l1_type_clues, same rule).
    """
    evidence = record.get("sig_evidence", [])
    if "owncode:no-retval" in evidence and \
            not L.wrapper_disqualifies_tools(record):
        return True
    for e in evidence:
        if e in ("retval:checked-null", "retval:used-ptr",
                 "retval:stored", "retval:returned"):
            return True
        if e.startswith("ir:function-retval-written:const:") or \
                e.startswith("ir:function-retval-written:load"):
            return True
        if re.match(r"ir:context-retuse-nullcmp(:\d+)?$", e):
            return True
        if re.match(r"ir:context-retuse-returned(:\d+)?$", e):
            return True
    return False


def _own_argc(record: dict):
    """(value_or_None, conflict_bool) from own-code prologue tags.

    Only ``owncode:prologue-Nargs`` / ``owncode:tailcall-alias-Nargs``
    (both are total DWORD counts; stack-Nargs is informational and
    NOT additive -- see infer.py:2987). Multiple distinct values =
    own-measurement conflict.
    """
    values = set()
    for e in record.get("sig_evidence", []):
        m = re.match(r"owncode:(?:prologue|tailcall-alias)-(\d+)args$", e)
        if m:
            values.add(int(m.group(1)))
    if len(values) > 1:
        return None, True
    if values:
        return values.pop(), False
    return None, False


def _l1_slot_kinds(record: dict):
    """({pos: (kind, strong, deref)}, arg_ptr_hint, ret_kind, ret_strong).

    From linked.l1_type_clues plus the weak/strong distinction the
    join needs: deref is strong pointer evidence; arith is weak
    numeric; nullcmp is strong nullable-pointer.
    """
    evidence = record.get("sig_evidence", [])
    slots: dict[int, tuple[str, bool, bool]] = {}
    arg_ptr_hint = False
    for e in evidence:
        m = re.match(
            r"ir:function-dataflow-r(\d+)-(deref|nullcmp|arith)$", e)
        if m:
            pos = int(m.group(1))
            kind, strong, deref = {
                "deref": ("ptr", True, True),
                "nullcmp": ("nullable-ptr", True, False),
                "arith": ("numeric", False, False),
            }[m.group(2)]
            prev = slots.get(pos)
            if prev is None:
                slots[pos] = (kind, strong, deref)
            elif prev[0] == kind:
                slots[pos] = (kind, prev[1] or strong,
                              prev[2] or deref)
            # A slot with two different own-body kinds is left to
            # the join: the stricter (deref) wins, else conflict is
            # recorded at join time. Keep the deref one.
            elif deref:
                slots[pos] = (kind, strong, deref)
            elif prev[2]:
                pass  # existing deref wins
            else:
                slots[pos] = ("conflict", True, False)
        elif e in ("owncode:deref-ptr", "callsites:addr-literal"):
            arg_ptr_hint = True
    clues, _conflict = L.l1_type_clues(record)
    ret_kind = "unknown"
    for (aspect, kind), weight in sorted(clues.items()):
        if aspect == "ret" and weight >= 1.0:
            ret_kind = {"void": "void", "nullable-ptr": "ptr",
                        "ptr": "ptr", "const": "int"}.get(kind, "unknown")
    if any(e == "retval:checked-null" for e in evidence):
        ret_kind = "ptr"
    if any(re.match(r"ir:context-retuse-nullcmp(:\d+)?$", e)
           for e in evidence):
        if ret_kind == "unknown":
            ret_kind = "ptr"
    return slots, arg_ptr_hint, ret_kind, ret_kind != "unknown"


def _caller_setup(round8_targets: dict, round8_sites: list, key):
    """Per-site setup_argc values + hint_slot_frac for one export.

    Returns (values, hint_frac, n_sites). 'none' setup values are
    uninformative and dropped.
    """
    mod, name = key
    values = []
    for row in round8_sites:
        if row.get("module") == mod and row.get("export") == name:
            v = row.get("setup_argc")
            if isinstance(v, int):
                values.append(v)
    hint_frac = {}
    target = (round8_targets or {}).get(f"{mod}!{name}") or {}
    for slot, frac in (target.get("hint_slot_frac") or {}).items():
        try:
            hint_frac[int(slot)] = float(frac)
        except (TypeError, ValueError):
            continue
    return values, hint_frac, len(values)


def _v5_slot_votes(v5_targets: dict, key):
    """{pos: (strong_ptr, strong_scalar, lean_ptr)} from v5 per_arg."""
    mod, name = key
    target = (v5_targets or {}).get(f"{mod}!{name}") or {}
    out = {}
    for slot, d in (target.get("per_arg") or {}).items():
        try:
            pos = int(slot)
        except (TypeError, ValueError):
            continue
        out[pos] = (
            int(d.get("strong_pointer_votes") or 0) > 0,
            int(d.get("strong_scalar_votes") or 0) > 0,
            int(d.get("lean_pointer_votes") or 0) > 0,
        )
    return out


# ---------------------------------------------------------------------------
# Polymorphic isolation
# ---------------------------------------------------------------------------

def detect_polymorphic(index: dict, round8_targets: dict,
                       callers: dict) -> set:
    """Exports whose caller evidence must never be joined.

    A function is join-risky when it has many callers AND its
    callers disagree on setup_argc (round8: >= 10 sites, modal
    agreement < 0.75, >= 2 distinct setup values each with >= 15%
    share) OR when one slot has both strong pointer and strong
    scalar caller votes in v5 per_arg. Measured in
    joint-spike/measurement.md: 68 argc-spread functions, 0 genuine
    per-slot ptr-vs-scalar conflicts. Isolation is precautionary:
    the cause may be setup-scan noise rather than true
    polymorphism, but the safe treatment is identical.
    """
    risky = set()
    for key, target in (round8_targets or {}).items():
        mod, _, name = key.partition("!")
        k = (mod.lower(), name)
        if k not in index:
            continue
        hist = {int(a): c for a, c in
                (target.get("setup_argc_hist") or {}).items()
                if a.isdigit()}
        n_sites = target.get("n_sites", 0) or 0
        modal_agree = target.get("modal_agree", 1.0)
        if n_sites >= 10 and modal_agree < 0.75:
            big = [c for c in hist.values() if c >= 0.15 * max(n_sites, 1)]
            if len(big) >= 2:
                risky.add(k)
    return risky


# ---------------------------------------------------------------------------
# Graph construction
# ---------------------------------------------------------------------------

def _import_callers(index: dict, ordinal_map: dict, callsites: dict):
    """{target_key: {(caller_module, caller_func_va)}} (import edges)."""
    out = defaultdict(set)
    if not callsites:
        return out
    for site in callsites.get("sites", []):
        if site.get("kind") != "import":
            continue
        target = L.resolve_target(site.get("target"), ordinal_map)
        if target is None or target not in index:
            continue
        out[target].add((site.get("caller_module"),
                         site.get("caller_func")))
    return out


def build_graph(index: dict, ordinal_map: dict, data: dict):
    """Build the constraint graph.

    Returns (edges, twins, retfwd_targets, forward_targets,
    pe_targets, callers, polymorphic) where edges is a sorted list
    of (src_key, dst_key, kind) with kind in twin / retfwd /
    forward, and the *_targets maps record the per-node links for
    the diff report.
    """
    edges = set()
    twins = defaultdict(set)       # key -> {twin keys}
    retfwd = {}                    # wrapper key -> target key (pure)
    forward = {}                   # wrapper key -> target key (full shape)
    pe_targets = {}                # forwarder key -> target key

    # --- twin edges: same-name cross-module ---
    by_name = defaultdict(list)
    for key in index:
        by_name[key[1]].append(key)
    for name, keys in by_name.items():
        for a in keys:
            for b in keys:
                if a != b:
                    edges.add((a, b, "twin"))
                    twins[a].add(b)
    # --- twin edges: A/W pairs (same module) ---
    by_module = defaultdict(set)
    for key in index:
        by_module[key[0]].add(key[1])
    for mod, names in by_module.items():
        for name in names:
            if name.endswith(("A", "W")):
                other = name[:-1] + ("W" if name.endswith("A") else "A")
                if other in names:
                    a, b = (mod, name), (mod, other)
                    edges.add((a, b, "twin"))
                    edges.add((b, a, "twin"))
                    twins[a].add(b)
                    twins[b].add(a)
    # --- twin edges: BinDiff stage-A body matches (>= 16 insns) ---
    bindiff = data.get("bindiff") or {}
    n_bd = 0
    for m in bindiff.get("matches", []):
        if m.get("stage") != "A":
            continue
        if min(m.get("n_insns_a") or 0, m.get("n_insns_b") or 0) \
                < MIN_BINDIFF_INSNS:
            continue
        ka = tuple(m["a"].split("!", 1))
        kb = tuple(m["b"].split("!", 1))
        ka = (ka[0].lower(), ka[1])
        kb = (kb[0].lower(), kb[1])
        if ka not in index or kb not in index or ka == kb:
            continue
        edges.add((ka, kb, "twin"))
        edges.add((kb, ka, "twin"))
        twins[ka].add(kb)
        twins[kb].add(ka)
        n_bd += 1
    # --- ret-fwd / forward edges ---
    for key, record in index.items():
        for target_str, pure in L._ret_written_calls(record):
            if not pure:
                continue
            target = L.resolve_target(target_str, ordinal_map)
            if target is None or target not in index:
                continue
            retfwd[key] = target
            edges.add((target, key, "retfwd"))
        # PE export forwarder: this export IS the target.
        pe_str = L._pe_forwarder_target(record)
        if pe_str:
            target = L._resolve_forwarder_target(pe_str, ordinal_map)
            if target is not None and target in index:
                pe_targets[key] = target
                forward[key] = target
                edges.add((target, key, "forward"))
        # prop:thunk-of: target recorded in the evidence tag.
        for e in record.get("sig_evidence", []):
            if e.startswith("prop:thunk-of:"):
                dest = e[len("prop:thunk-of:"):]
                mod, _, name = dest.partition("!")
                target = (mod.lower(), name)
                if target in index and target != key:
                    forward[key] = target
                    edges.add((target, key, "forward"))
        # A thunk / tail-call alias whose pure ret-fwd target is
        # known forwards all its arguments to that target.
        if key in retfwd and L.wrapper_disqualifies_tools(record):
            target = retfwd[key]
            if key not in forward:
                forward[key] = target
                edges.add((target, key, "forward"))
    callers = _import_callers(index, ordinal_map, data.get("callsites"))
    polymorphic = detect_polymorphic(
        index, (data.get("round8") or {}).get("targets", {}), callers)
    # v5 per-slot ptr-vs-scalar conflicts also isolate (0 observed).
    v5t = (data.get("v5") or {}).get("targets", {})
    for key, target in v5t.items():
        mod, _, name = key.partition("!")
        k = (mod.lower(), name)
        if k not in index:
            continue
        for _slot, d in (target.get("per_arg") or {}).items():
            if int(d.get("strong_pointer_votes") or 0) > 0 and \
                    int(d.get("strong_scalar_votes") or 0) > 0:
                polymorphic.add(k)
    return {
        "edges": sorted(edges),
        "twins": {k: sorted(v) for k, v in twins.items()},
        "retfwd": retfwd,
        "forward": forward,
        "pe_targets": pe_targets,
        "callers": {k: sorted(v) for k, v in callers.items()},
        "polymorphic": sorted(polymorphic),
        "n_bindiff_edges": n_bd,
    }


# ---------------------------------------------------------------------------
# Tarjan SCC (iterative, deterministic)
# ---------------------------------------------------------------------------

def tarjan_sccs(nodes, edges):
    """List of SCCs (each a sorted list of keys), in reverse-topological
    order of the condensation DAG (dependencies first)."""
    succ = defaultdict(list)
    for src, dst, _kind in edges:
        succ[src].append(dst)
    for k in succ:
        succ[k] = sorted(set(succ[k]))
    index_of, lowlink, on_stack = {}, {}, set()
    stack, sccs, counter = [], [], [0]
    for root in sorted(nodes):
        if root in index_of:
            continue
        work = [(root, iter(succ.get(root, [])))]
        index_of[root] = lowlink[root] = counter[0]
        counter[0] += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, it = work[-1]
            advanced = False
            for nxt in it:
                if nxt not in index_of:
                    index_of[nxt] = lowlink[nxt] = counter[0]
                    counter[0] += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(succ.get(nxt, []))))
                    advanced = True
                    break
                elif nxt in on_stack:
                    lowlink[node] = min(lowlink[node], index_of[nxt])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                lowlink[parent] = min(lowlink[parent], lowlink[node])
            if lowlink[node] == index_of[node]:
                scc = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    scc.append(w)
                    if w == node:
                        break
                sccs.append(sorted(scc))
    # Tarjan emits SCCs in reverse topological order already (a
    # component is emitted only after its successors); verify by
    # re-sorting with Kahn on the condensation DAG for safety.
    comp = {}
    for i, scc in enumerate(sccs):
        for k in scc:
            comp[k] = i
    dag = defaultdict(set)
    indeg = Counter()
    for src, dst, _kind in edges:
        cs, cd = comp[src], comp[dst]
        if cs != cd and cd not in dag[cs]:
            dag[cs].add(cd)
            indeg[cd] += 1
    # Kahn with sorted tie-breaks; edge src->dst means dst depends
    # on src, so src's component goes first.
    ready = sorted([i for i in range(len(sccs)) if indeg[i] == 0])
    order = []
    indeg = dict(indeg)
    while ready:
        c = ready.pop(0)
        order.append(c)
        for d in sorted(dag.get(c, ())):
            indeg[d] -= 1
            if indeg[d] == 0:
                ready.append(d)
        ready.sort()
    if len(order) != len(sccs):  # cannot happen on a DAG; be safe
        order = list(range(len(sccs)))
    return [sccs[i] for i in order]


# ---------------------------------------------------------------------------
# Node state
# ---------------------------------------------------------------------------

class NodeState:
    """Joint state of one export during the fixpoint."""

    __slots__ = ("key", "tier", "frozen", "lo", "hi", "pinned",
                 "slot_kind", "slot_deref", "slot_type", "ret_kind",
                 "ret_type", "conflict", "sources", "widened",
                 "arg_ptr_hint", "own_measured", "own_conflict")

    def __init__(self, key, tier, frozen, lo, hi, slot_kind,
                 slot_deref, ret_kind, own_measured, own_conflict,
                 arg_ptr_hint):
        self.key = key
        self.tier = tier
        self.frozen = frozen
        self.lo = lo                # arity floor (hard)
        self.hi = hi                # arity upper bound (soft) or None
        self.pinned = None          # singleton arity from twin/forward
        self.slot_kind = dict(slot_kind)   # pos -> kind str
        self.slot_deref = dict(slot_deref)  # pos -> bool
        self.slot_type = {}         # pos -> nominal type (anchored)
        self.ret_kind = ret_kind    # void/ptr/int/unknown
        self.ret_type = None        # nominal return type (anchored)
        self.conflict = None        # reason string or None
        self.sources = set()        # (mechanism, target_key|None, anchored)
        self.widened = False
        self.arg_ptr_hint = arg_ptr_hint
        self.own_measured = own_measured
        self.own_conflict = own_conflict

    def snapshot(self):
        return (self.lo, self.hi, self.pinned, dict(self.slot_kind),
                dict(self.slot_deref), dict(self.slot_type),
                self.ret_kind, self.ret_type, self.conflict,
                set(self.sources), self.widened)

    def restore(self, snap):
        (self.lo, self.hi, self.pinned, self.slot_kind,
         self.slot_deref, self.slot_type, self.ret_kind,
         self.ret_type, self.conflict, self.sources,
         self.widened) = snap
        self.slot_kind = dict(self.slot_kind)
        self.slot_deref = dict(self.slot_deref)
        self.slot_type = dict(self.slot_type)
        self.sources = set(self.sources)

    def changed(self, snap):
        return self.snapshot() != snap


def _init_states(index, graph, data):
    """Initial states: frozen anchors at filed values, low/none from
    own evidence + static caller bounds."""
    round8_targets = (data.get("round8") or {}).get("targets", {})
    round8_sites = data.get("round8_sites", [])
    v5_targets = (data.get("v5") or {}).get("targets", {})
    polymorphic = set(graph["polymorphic"])
    states = {}
    stats = Counter()
    for key in sorted(index):
        record = index[key]
        tier = record["sig_confidence"]
        frozen = tier in ("medium", "high")
        shape = _filed_shape(record)
        filed_argc = _dword_count(shape[1]) if shape else 0
        filed_ret = shape[0] if shape else None
        if frozen:
            ret_kind = _ret_kind_of_type(filed_ret)
            # Round-27 fix (placeholder returns are not measurements).
            # The fresh engine uses DWORD as the generic placeholder
            # when the return is unknown (infer.py: `ret_known or
            # "DWORD"`), and `void *` for no-evidence records; the
            # argc-correction paths do the same (consume_v4
            # dword_placeholder resets the WHOLE prototype to DWORD
            # return + DWORD args). infer.py documents the intent:
            # "the return type alone never disagrees with a
            # reference return". But reading the filed spelling as a
            # definite kind here let a placeholder veto its twin's
            # filed `void` (DismountPartition: the k.coredll twin's
            # DWORD came from an argc correction; Ghidra says void
            # on both sides) or block a ptr/int join. So a
            # placeholder spelling (DWORD / void *) counts as a kind
            # ONLY when the record itself carries return-measurement
            # evidence (see _has_return_evidence, mirroring
            # linked.l1_type_clues); otherwise the kind is unknown
            # and only the arity/slot constraints flow. A deliberate
            # spelling (void, BOOL, HRESULT, LPVOID, ...) is always
            # kept: void is never a placeholder in the fresh engine.
            if ((filed_ret or "").strip() in ("DWORD", "void *")
                    and not _has_return_evidence(record)):
                ret_kind = "unknown"
            st = NodeState(key, tier, True, filed_argc, filed_argc,
                           {}, {}, ret_kind,
                           True, False, False)
            st.pinned = filed_argc
            if shape:
                for pos, t in enumerate(shape[1]):
                    if t == "...":
                        continue
                    k = _kind_of_type(t)
                    if k != "unknown":
                        st.slot_kind[pos] = k
                    # Nominal arg types are adoptable only when the
                    # twin's signature was actually measured: an
                    # unknown-source twin (e.g. a round-10 kcall
                    # record tagged argtype-not-determined) files
                    # DWORD defaults, and adopting one would
                    # overwrite a filed pointer type with a default
                    # (RegisterTaskBar LPVOID -> DWORD, round 27).
                    if record.get("sig_source") != "unknown":
                        st.slot_type[pos] = t
                st.ret_type = filed_ret
            st.sources.add(("filed", None, True))
            states[key] = st
            continue
        # low / none: start from own evidence.
        is_wrapper = L.wrapper_disqualifies_tools(record)
        own_val, own_conflict = _own_argc(record)
        if is_wrapper:
            own_val = None  # wrapper body measures the wrapper (P1)
        slots, arg_ptr_hint, ret_kind, _ret_strong = _l1_slot_kinds(record)
        slot_kind = {}
        slot_deref = {}
        for pos, (kind, _strong, deref) in slots.items():
            if kind == "conflict":
                slot_kind[pos] = "ptr" if deref else "unknown"
            else:
                slot_kind[pos] = kind
            slot_deref[pos] = deref
        # v5 caller slot votes refine kinds (deref-equivalent ptr).
        for pos, (s_ptr, s_scal, lean_ptr) in \
                _v5_slot_votes(v5_targets, key).items():
            if s_ptr:
                slot_kind[pos] = "ptr"
                slot_deref[pos] = True
            elif s_scal and slot_kind.get(pos) != "ptr":
                slot_kind[pos] = "numeric"
            elif lean_ptr and pos not in slot_kind:
                slot_kind[pos] = "ptr"
        # Caller arity bound (static round8 data), unless isolated.
        lo = own_val if own_val is not None else 0
        hi = None
        caller_source = False
        if key not in polymorphic:
            values, _hint, _n = _caller_setup(
                round8_targets, round8_sites, key)
            counts = Counter(values)
            recurring = sorted(v for v, c in counts.items() if c >= 2)
            st_sources = set()
            if recurring:
                stats["low_none_with_recurring_caller"] += 1
                above = [v for v in recurring if v >= lo]
                if above:
                    hi = above[0]
                    caller_source = True
                # values below the floor are omission: no constraint.
            elif len(values) == 1 and own_val is not None \
                    and values[0] == own_val:
                # Single site agreeing with own (P5-weak): a source,
                # but not a full 'caller' source for the own+caller
                # promotion pair.
                st_sources = {("caller-1site", None, False)}
            if caller_source:
                st_sources = {("caller", None, False)}
        else:
            st_sources = set()
            stats["low_none_polymorphic_isolated"] += 1
        st = NodeState(key, tier, False, lo, hi, slot_kind, slot_deref,
                       ret_kind, own_val is not None, own_conflict,
                       arg_ptr_hint)
        if own_val is not None:
            st.sources.add(("own", None, False))
        st.sources |= st_sources
        if any(re.match(r"ir:context-retuse-nullcmp(:\d+)?$", e)
               for e in record.get("sig_evidence", [])):
            st.sources.add(("caller-retuse", None, False))
        states[key] = st
    stats["n_polymorphic"] = len(polymorphic)
    return states, stats


# ---------------------------------------------------------------------------
# Joins (monotone only: intervals narrow, kinds refine, never reverse)
# ---------------------------------------------------------------------------

def _join_ret_kind(st: NodeState, kind: str):
    """Join a return kind into the state; returns conflict or None."""
    if kind == "unknown" or st.ret_kind == kind:
        return None
    if st.ret_kind == "unknown":
        st.ret_kind = kind
        return None
    # Definite mismatch: void vs non-void, ptr vs int.
    if st.ret_kind == "void" or kind == "void":
        return "ret-kind void-vs-nonvoid"
    if {st.ret_kind, kind} == {"ptr", "int"}:
        return "ret-kind ptr-vs-int"
    # ptr absorbs nullable-ptr (stored as ptr already).
    return None


def _join_slot_kind(st: NodeState, pos: int, kind: str, strong: bool,
                    deref: bool):
    """Join a slot kind; returns conflict or None.

    Pointer asymmetry: a dereferencing observation wins over a
    numeric one. Otherwise a strong kind beats a weak one; two
    strong (or two weak) disagreeing kinds conflict.
    """
    if kind == "unknown":
        return None
    cur = st.slot_kind.get(pos)
    if cur is None or cur == "unknown":
        st.slot_kind[pos] = kind
        st.slot_deref[pos] = deref
        return None
    if cur == kind:
        st.slot_deref[pos] = st.slot_deref.get(pos, False) or deref
        return None
    if cur == "nullable-ptr" and kind == "ptr":
        st.slot_kind[pos] = "ptr"
        return None
    if cur == "ptr" and kind == "nullable-ptr":
        return None
    # ptr-family vs numeric.
    if {cur, kind} & {"ptr", "nullable-ptr"} and "numeric" in (cur, kind):
        ptr_is_deref = deref or st.slot_deref.get(pos, False)
        if ptr_is_deref:
            st.slot_kind[pos] = "ptr"
            st.slot_deref[pos] = True
            return None
        # No deref anywhere: strong beats weak, else conflict.
        cur_strong = True  # own-body / adopted kinds are strong here
        if strong and not cur_strong:
            st.slot_kind[pos] = kind
            return None
        if cur_strong and not strong:
            return None
        return "slot-kind ptr-vs-numeric at arg%d" % pos
    return None


def _adopt_slot_type(st: NodeState, pos: int, nominal: str,
                     aw_target_is_a, is_aw_pair):
    """Adopt a nominal slot type from an anchored source, or drop it
    on nominal disagreement (keep the filed type instead)."""
    if is_aw_pair:
        nominal = _aw_mapped_type(nominal, aw_target_is_a)
    kind = _kind_of_type(nominal)
    cur_kind = st.slot_kind.get(pos)
    if cur_kind is not None and cur_kind != "unknown" \
            and kind != "unknown" and cur_kind != kind:
        if not (cur_kind in ("ptr", "nullable-ptr")
                and kind == "ptr"):
            return "slot-type-kind-mismatch at arg%d" % pos
    prev = st.slot_type.get(pos)
    if prev is not None and prev != nominal:
        del st.slot_type[pos]  # anchored twins disagree: keep filed
        return "slot-type-disagree at arg%d" % pos
    st.slot_type[pos] = nominal
    return None


def _apply_twin_edge(dst: NodeState, src: NodeState, index: dict,
                     aw_pair):
    """Apply one twin constraint src -> dst. Returns conflict or None
    (a refusal returns 'refused:<reason>' as a note, not a conflict;
    the caller records notes separately)."""
    if dst.frozen or dst.conflict or src.conflict:
        return None
    if src.key in _POLY_SKIP and not src.frozen:
        return "skipped:polymorphic-source"
    anchored = src.frozen
    # --- arity ---
    arity_refused = False
    if src.pinned is not None:
        t = src.pinned
        if dst.own_measured and t < dst.lo:
            return "twin-arity %d < own floor %d" % (t, dst.lo)
        if dst.own_measured and t > dst.lo:
            arity_refused = True  # linked shape-guard refusal
        else:
            new_lo = max(dst.lo, t)
            new_hi = t if dst.hi is None else min(dst.hi, t)
            if new_hi < new_lo:
                return "twin-arity %d outside caller bound" % t
            dst.lo, dst.hi = new_lo, new_hi
            dst.pinned = t
    else:
        new_lo = max(dst.lo, src.lo)
        new_hi = dst.hi
        if src.hi is not None:
            new_hi = src.hi if new_hi is None else min(new_hi, src.hi)
        if new_hi is not None and new_hi < new_lo:
            return "twin-arity-range empty"
        dst.lo, dst.hi = new_lo, new_hi
        if new_hi is not None and new_lo == new_hi:
            dst.pinned = new_lo
    if not arity_refused:
        dst.sources.add(("twin", src.key, anchored))
    # --- slots (only when arities align on a singleton) ---
    if not arity_refused and dst.pinned is not None \
            and src.pinned == dst.pinned:
        target_is_a = dst.key[1].endswith("A")
        for pos in sorted(src.slot_kind):
            if pos >= dst.pinned:
                continue
            kind = src.slot_kind[pos]
            err = _join_slot_kind(
                dst, pos, kind, True, src.slot_deref.get(pos, False))
            if err:
                return err
            if anchored and pos in src.slot_type:
                err = _adopt_slot_type(
                    dst, pos, src.slot_type[pos], target_is_a, aw_pair)
                if err and err.startswith("slot-type-kind"):
                    return err
                # nominal disagreement drops the type (note, not fatal)
    elif not arity_refused and src.pinned is None:
        # Unpinned source: join kinds only where positions exist on
        # both sides and the destination arity is already known.
        pass
    # --- return kind / nominal ---
    if src.ret_kind != "unknown":
        err = _join_ret_kind(dst, src.ret_kind)
        if err:
            return err
    if anchored and src.ret_type is not None \
            and src.ret_type not in _PLACEHOLDER_RETURNS:
        if dst.ret_type is None:
            dst.ret_type = src.ret_type
        elif dst.ret_type != src.ret_type:
            # Two anchored rets disagree nominally: keep kind, drop name.
            dst.ret_type = None
    if arity_refused:
        dst.sources.add(("twin-ret", src.key, anchored))
        return "refused:twin-arity-above-own"
    return None


def _apply_forward_edge(dst: NodeState, src: NodeState, index: dict):
    """Full shape inheritance src -> dst (thunk / PE forwarder)."""
    if dst.frozen or dst.conflict or src.conflict:
        return None
    if src.key in _POLY_SKIP and not src.frozen:
        return "skipped:polymorphic-source"
    anchored = src.frozen
    if src.pinned is not None:
        t = src.pinned
        if dst.own_measured and t < dst.lo:
            return "forward-arity %d < own floor %d" % (t, dst.lo)
        if dst.own_measured and t > dst.lo:
            return "refused:forward-arity-above-own"
        new_lo = max(dst.lo, t)
        new_hi = t if dst.hi is None else min(dst.hi, t)
        if new_hi < new_lo:
            return "forward-arity %d outside caller bound" % t
        dst.lo, dst.hi = new_lo, new_hi
        dst.pinned = t
    else:
        new_lo = max(dst.lo, src.lo)
        new_hi = dst.hi
        if src.hi is not None:
            new_hi = src.hi if new_hi is None else min(new_hi, src.hi)
        if new_hi is not None and new_hi < new_lo:
            return "forward-arity-range empty"
        dst.lo, dst.hi = new_lo, new_hi
        if new_hi is not None and new_lo == new_hi:
            dst.pinned = new_lo
    dst.sources.add(("forward", src.key, anchored))
    if dst.pinned is not None and src.pinned == dst.pinned:
        for pos in sorted(src.slot_kind):
            if pos >= dst.pinned:
                continue
            err = _join_slot_kind(
                dst, pos, src.slot_kind[pos], True,
                src.slot_deref.get(pos, False))
            if err:
                return err
            if anchored and pos in src.slot_type:
                err = _adopt_slot_type(
                    dst, pos, src.slot_type[pos], False, False)
                if err and err.startswith("slot-type-kind"):
                    return err
    if src.ret_kind != "unknown":
        err = _join_ret_kind(dst, src.ret_kind)
        if err:
            return err
    if anchored and src.ret_type is not None \
            and src.ret_type not in _PLACEHOLDER_RETURNS:
        if dst.ret_type is None:
            dst.ret_type = src.ret_type
        elif dst.ret_type != src.ret_type:
            dst.ret_type = None
    return None


def _apply_retfwd_edge(dst: NodeState, src: NodeState, index: dict):
    """Return-only inheritance src -> dst."""
    if dst.frozen or dst.conflict or src.conflict:
        return None
    if src.key in _POLY_SKIP and not src.frozen:
        return "skipped:polymorphic-source"
    anchored = src.frozen
    if src.ret_kind != "unknown":
        err = _join_ret_kind(dst, src.ret_kind)
        if err:
            return err
    if anchored and src.ret_type is not None \
            and src.ret_type not in _PLACEHOLDER_RETURNS:
        if dst.ret_type is None:
            dst.ret_type = src.ret_type
        elif dst.ret_type != src.ret_type:
            dst.ret_type = None
    dst.sources.add(("retfwd", src.key, anchored))
    return None


# Module-level polymorphic skip set, bound by joint_solve().
_POLY_SKIP: set = set()


# ---------------------------------------------------------------------------
# Fixpoint driver
# ---------------------------------------------------------------------------

def joint_solve(index: dict, graph: dict, data: dict):
    """Run the SCC-ordered worklist fixpoint. Returns (states, stats)."""
    global _POLY_SKIP
    _POLY_SKIP = set(graph["polymorphic"])
    states, stats = _init_states(index, graph, data)
    edges = graph["edges"]
    # A retfwd edge subsumed by a forward edge to the same target
    # is one relationship, not two sources: drop it.
    forward_pairs = {(s, d) for (s, d, k) in edges if k == "forward"}
    edges = [(s, d, k) for (s, d, k) in edges
             if not (k == "retfwd" and (s, d) in forward_pairs)]
    stats["n_edges"] = len(edges)
    stats["n_edges_by_kind"] = dict(Counter(k for _, _, k in edges))
    stats["n_forward_subsumed_retfwd"] = (
        sum(1 for (s, d, k) in graph["edges"] if k == "retfwd")
        - sum(1 for (_, _, k) in edges if k == "retfwd"))
    incoming = defaultdict(list)
    for src, dst, kind in edges:
        incoming[dst].append((src, kind))
    for k in incoming:
        incoming[k].sort()
    sccs = tarjan_sccs(list(index), edges)
    stats["n_sccs"] = len(sccs)
    stats["largest_scc"] = max((len(s) for s in sccs), default=0)
    stats["n_nontrivial_sccs"] = sum(1 for s in sccs if len(s) > 1)
    stats["iterations_total"] = 0
    stats["max_iterations"] = 0
    stats["widened_sccs"] = 0
    stats["widened_nodes"] = 0
    stats["conflicts"] = 0
    for scc in sccs:
        in_scc = set(scc)
        # Cross-SCC edges first (dependencies already solved).
        for key in scc:
            st = states[key]
            if st.frozen:
                continue
            for src_key, kind in incoming.get(key, []):
                if src_key in in_scc:
                    continue
                _apply_edge(states, index, src_key, key, kind, stats)
        snapshot = {k: states[k].snapshot() for k in scc}
        converged = False
        iters = 0
        for it in range(1, MAX_ITERATIONS + 1):
            iters = it
            changed_any = False
            for key in scc:
                st = states[key]
                if st.frozen or st.conflict:
                    continue
                for src_key, kind in incoming.get(key, []):
                    if src_key not in in_scc:
                        continue
                    before = st.snapshot()
                    _apply_edge(states, index, src_key, key, kind, stats)
                    if st.changed(before):
                        changed_any = True
            if not changed_any:
                converged = True
                break
        stats["iterations_total"] += iters
        stats["max_iterations"] = max(stats["max_iterations"], iters)
        if not converged:
            for k in scc:
                states[k].restore(snapshot[k])
                states[k].widened = True
            stats["widened_sccs"] += 1
            stats["widened_nodes"] += len(scc)
    stats["conflicts"] = sum(
        1 for st in states.values() if st.conflict)
    return states, stats


def _apply_edge(states, index, src_key, dst_key, kind, stats):
    """Apply one edge; conflicts freeze the destination node."""
    dst = states[dst_key]
    src = states[src_key]
    if dst.frozen or dst.conflict:
        return
    if kind == "twin":
        aw = _is_aw_pair(dst_key[1], src_key[1])
        err = _apply_twin_edge(dst, src, index, aw)
    elif kind == "forward":
        err = _apply_forward_edge(dst, src, index)
    else:  # retfwd
        err = _apply_retfwd_edge(dst, src, index)
    if err:
        if err.startswith("refused:") or err.startswith("skipped:"):
            return  # refusal / isolation: no constraint, no conflict
        if err.startswith("slot-type-disagree"):
            return  # nominal disagreement: type dropped, not fatal
        dst.conflict = err
        stats["conflicts"] = stats.get("conflicts", 0) + 1


# ---------------------------------------------------------------------------
# Promotion decision + prototype rebuild
# ---------------------------------------------------------------------------

_ARITY_SOURCES = {"own", "caller", "caller-1site", "twin", "forward"}


def _sites_agree_on_slot(hint_frac: dict, pos: int):
    """Do all call sites agree this slot is live?

    Operationalisation (round8 hint data is the only per-slot
    caller-liveness signal): no round8 data -> no sites to disagree
    -> agree; hint_slot_frac >= 0.9 -> agree; otherwise disagree.
    """
    if not hint_frac:
        return True
    frac = hint_frac.get(pos)
    if frac is None:
        return True
    return frac >= 0.9


def _rebuild_prototype(record: dict, state: NodeState, arity: int,
                       hint_frac: dict):
    """Rebuild the prototype from the joint solution.

    Returns (new_prototype, slot_changes, notes) or (None, [], [reason]).
    Keeps filed parameter names/types except where the joint solve
    strictly improves them; drops trailing params above the joint
    arity; adds params (twin nominal type, else DWORD) below it.
    """
    shape = _filed_shape(record)
    if shape is None:
        return None, [], ["unparseable-prototype"]
    filed_ret, filed_types, filed_names, name, _varargs = shape
    new_types = []
    slot_changes = []
    notes = []
    for pos in range(arity):
        if pos < len(filed_types):
            filed_t = filed_types[pos]
            new_t = state.slot_type.get(pos)
            # Strictly more specific: a placeholder/generic filed
            # type is replaced by an anchored nominal type only
            # when all call sites agree (see _sites_agree_on_slot)
            # and the new type's kind matches the joint slot kind
            # (unknown joint kind defers to the twin).
            replace = False
            if new_t is not None and new_t != filed_t \
                    and (filed_t in _PLACEHOLDER_TYPES
                         or filed_t in _GENERIC_PTR_TYPES) \
                    and _sites_agree_on_slot(hint_frac, pos):
                joint_kind = state.slot_kind.get(pos)
                new_kind = _kind_of_type(new_t)
                if joint_kind in (None, "unknown") \
                        or new_kind == "unknown" \
                        or new_kind == joint_kind \
                        or (joint_kind in ("ptr", "nullable-ptr")
                            and new_kind == "ptr"):
                    replace = True
            if replace:
                new_types.append(new_t)
                slot_changes.append({"pos": pos, "old": filed_t,
                                     "new": new_t})
            else:
                new_types.append(filed_t)
        else:
            new_t = state.slot_type.get(pos, "DWORD")
            new_types.append(new_t)
            slot_changes.append({"pos": pos, "old": None, "new": new_t})
    # Return type: adopt an anchored nominal return only over a
    # placeholder; a joint void kind over a placeholder becomes void.
    new_ret = filed_ret
    if state.ret_type is not None and filed_ret in _PLACEHOLDER_RETURNS:
        if _ret_kind_of_type(state.ret_type) == state.ret_kind \
                or state.ret_kind == "unknown":
            new_ret = state.ret_type
    elif state.ret_kind == "void" and filed_ret in _PLACEHOLDER_RETURNS:
        new_ret = "void"
    params = ", ".join(
        f"{t} a{i}" for i, t in enumerate(new_types)) if new_types \
        else "void"
    return f"{new_ret} {name}({params});", slot_changes, notes


def _decide(key, record: dict, state: NodeState, index: dict,
            graph: dict, data: dict):
    """Promotion verdict for one low/none record.

    Returns (new_record_or_None, diff_entry_or_None, held_reason).
    """
    tier = record["sig_confidence"]
    if tier not in ("low", "none"):
        return None, None, None
    if state.conflict:
        return None, None, "joint-conflict: " + state.conflict
    if state.own_conflict:
        return None, None, "own-prologue-conflict"
    if L._has_dispute(record):
        return None, None, "disputed-evidence"
    if key in L.DEFAULT_EXCLUDE:
        return None, None, "excluded"
    shape = _filed_shape(record)
    if shape is None:
        return None, None, "unparseable-prototype"
    if shape[4]:  # varargs: caller setups legitimately vary
        return None, None, "varargs"
    # Unique arity?
    if state.pinned is not None:
        arity = state.pinned
    elif state.hi is not None and state.lo == state.hi:
        arity = state.lo
    else:
        return None, None, "arity-range [%d,%s]" % (
            state.lo, state.hi if state.hi is not None else "inf")
    if arity > MAX_ARITY:
        return None, None, "arity-above-cap"
    # Return kind compatible with the filed return?
    filed_ret_kind = _ret_kind_of_type(shape[0])
    if filed_ret_kind != "unknown" and state.ret_kind != "unknown":
        if filed_ret_kind == "void" and state.ret_kind != "void":
            return None, None, "ret-kind void-vs-nonvoid"
        if filed_ret_kind in ("ptr", "int") \
                and state.ret_kind in ("ptr", "int") \
                and filed_ret_kind != state.ret_kind:
            return None, None, "ret-kind mismatch"
    # Two independent constraint sources?
    sources = sorted(
        (mech, (t[0] + "!" + t[1]) if t else None, anch)
        for (mech, t, anch) in state.sources)
    mechs = {mech for mech, _t, _a in sources}
    has_anchored = any(anch for _m, _t, anch in sources)
    if len(sources) < 2:
        return None, None, "single-source"
    if not has_anchored and not ({"own", "caller"} <= mechs):
        return None, None, "no-anchored-source"
    if not (mechs & _ARITY_SOURCES):
        return None, None, "return-only"
    # Rebuild.
    _values, hint_frac, _n = _caller_setup(
        (data.get("round8") or {}).get("targets", {}),
        data.get("round8_sites", []), key)
    new_proto, slot_changes, _notes = _rebuild_prototype(
        record, state, arity, hint_frac)
    if new_proto is None:
        return None, None, "rebuild-failed"
    tags = []
    if "twin" in mechs:
        tags.append(TAG_TWIN_ARITY)
        if slot_changes and any(
                c["old"] is not None for c in slot_changes):
            tags.append(TAG_TWIN_TYPE)
    if "caller" in mechs or "caller-1site" in mechs:
        tags.append(TAG_CALLER_ARITY)
        if "own" in mechs:
            tags.append(TAG_OWN_CALLER)
    if "retfwd" in mechs:
        tags.append(TAG_RET_FWD)
    if "forward" in mechs:
        tags.append(TAG_FORWARD)
    if "twin-ret" in mechs:
        tags.append(TAG_TWIN_RET)
    tags = sorted(set(tags))
    new_record = dict(record)
    new_record["prototype"] = new_proto
    new_record["sig_confidence"] = "medium"
    if new_record.get("sig_source") == "unknown":
        new_record["sig_source"] = "inferred"
    evidence = list(record.get("sig_evidence", []))
    for tag in tags:
        if tag not in evidence:
            evidence.append(tag)
    new_record["sig_evidence"] = evidence
    entry = {
        "module": key[0], "name": key[1],
        "old_prototype": record.get("prototype"),
        "new_prototype": new_proto,
        "old_tier": tier, "new_tier": "medium",
        "joint_evidence": tags,
        "constraint_sources": [
            {"mechanism": m, "target": t, "anchored": a}
            for (m, t, a) in sources],
        "arity": {"lo": state.lo, "hi": state.hi, "pinned": arity},
        "ret_kind": state.ret_kind,
        "slot_changes": slot_changes,
        "widened": state.widened,
    }
    return new_record, entry, None


# ---------------------------------------------------------------------------
# Spike driver + outputs
# ---------------------------------------------------------------------------

def run_spike(data: dict, fps: dict, out_candidate: str,
              out_diff: str, out_diff_md: str):
    """Run the whole spike: graph, fixpoint, promotion, outputs."""
    inference = data["inference"]
    index = L.build_index(inference)
    base_tiers = Counter(r["sig_confidence"] for r in index.values())
    graph = build_graph(index, data.get("ordinal_map"),
                        data)
    states, stats = joint_solve(index, graph, data)
    candidate = {}
    for mod in sorted(inference):
        candidate[mod] = {}
        for name in sorted(inference[mod]):
            candidate[mod][name] = dict(inference[mod][name])
    changed, held = [], []
    held_reasons = Counter()
    for key in sorted(index):
        record = index[key]
        if record["sig_confidence"] not in ("low", "none"):
            continue
        new_record, entry, reason = _decide(
            key, record, states[key], index, graph, data)
        if new_record is not None:
            candidate[key[0]][key[1]] = new_record
            changed.append(entry)
        else:
            held.append({"module": key[0], "name": key[1],
                         "tier": record["sig_confidence"],
                         "reason": reason or "not-candidate"})
            held_reasons[reason or "not-candidate"] += 1
    cand_tiers = Counter(
        r["sig_confidence"]
        for mod in candidate.values() for r in mod.values())
    demotions = sum(
        1 for key in index
        if L.TIER_ORDER[candidate[key[0]][key[1]]["sig_confidence"]]
        < L.TIER_ORDER[index[key]["sig_confidence"]])
    high_changed = sum(
        1 for key in index
        if index[key]["sig_confidence"] == "high"
        and candidate[key[0]][key[1]] != index[key])
    conflicts = [{"module": k[0], "name": k[1],
                  "reason": states[k].conflict}
                 for k in sorted(index) if states[k].conflict]
    diff = {
        "engine": "joint-fixpoint v1 (Phase 0 spike, report SS7 Option A)",
        "base_tiers": dict(sorted(base_tiers.items())),
        "base_usable": base_tiers["high"] + base_tiers["medium"],
        "candidate_tiers": dict(sorted(cand_tiers.items())),
        "candidate_usable": cand_tiers["high"] + cand_tiers["medium"],
        "input_md5s": fps,
        "changed": changed,
        "held": held,
        "held_reason_counts": dict(sorted(held_reasons.items())),
        "conflicts": conflicts,
        "demotions": demotions,
        "high_changed": high_changed,
        "scc": {
            "n_sccs": stats["n_sccs"],
            "largest_scc": stats["largest_scc"],
            "n_nontrivial_sccs": stats["n_nontrivial_sccs"],
            "iterations_total": stats["iterations_total"],
            "max_iterations": stats["max_iterations"],
            "widened_sccs": stats["widened_sccs"],
            "widened_nodes": stats["widened_nodes"],
        },
        "graph": {
            "n_edges": stats["n_edges"],
            "n_edges_by_kind": stats["n_edges_by_kind"],
            "n_forward_subsumed_retfwd":
                stats["n_forward_subsumed_retfwd"],
            "n_bindiff_twin_edges": graph["n_bindiff_edges"],
            "n_polymorphic_isolated": len(graph["polymorphic"]),
            "polymorphic_isolated": graph["polymorphic"],
        },
        "init_stats": {k: v for k, v in sorted(stats.items())
                       if k.startswith("low_none") or k == "n_polymorphic"},
    }
    with open(out_candidate, "w") as f:
        json.dump(candidate, f, indent=1, sort_keys=True)
    with open(out_diff, "w") as f:
        json.dump(diff, f, indent=1, sort_keys=True)
    md = _diff_markdown(diff, graph, stats)
    with open(out_diff_md, "w") as f:
        f.write(md)
    return diff


def _diff_markdown(diff: dict, graph: dict, stats: dict) -> str:
    lines = []
    lines.append("# Joint-fixpoint spike — diff summary")
    lines.append("")
    lines.append("Engine: joint-fixpoint v1 (Phase 0 spike, report SS7 "
                 "Option A). Baseline: final23.")
    lines.append("")
    lines.append("## Tier counts")
    lines.append("")
    lines.append("| tier | final23 | candidate |")
    lines.append("|---|---|---|")
    for tier in ("high", "medium", "low", "none"):
        lines.append("| %s | %d | %d |" % (
            tier, diff["base_tiers"].get(tier, 0),
            diff["candidate_tiers"].get(tier, 0)))
    lines.append("| usable (high+medium) | %d | %d |" % (
        diff["base_usable"], diff["candidate_usable"]))
    lines.append("")
    lines.append("Changed records: %d. Promotions: none->medium %d, "
                 "low->medium %d. Demotions: %d (must be 0). "
                 "High records changed: %d (must be 0)." % (
                     len(diff["changed"]),
                     sum(1 for c in diff["changed"]
                         if c["old_tier"] == "none"),
                     sum(1 for c in diff["changed"]
                         if c["old_tier"] == "low"),
                     diff["demotions"], diff["high_changed"]))
    lines.append("")
    lines.append("## SCC / solver stats")
    lines.append("")
    scc = diff["scc"]
    lines.append("- SCCs: %d; largest SCC: %d nodes; non-trivial "
                 "(size > 1) SCCs: %d" % (
                     scc["n_sccs"], scc["largest_scc"],
                     scc["n_nontrivial_sccs"]))
    lines.append("- Worklist iterations total: %d; max per SCC: %d "
                 "(cap %d)" % (scc["iterations_total"],
                               scc["max_iterations"], MAX_ITERATIONS))
    lines.append("- Widened SCCs: %d; widened nodes: %d" % (
        scc["widened_sccs"], scc["widened_nodes"]))
    lines.append("- Nodes ending in conflict (held): %d" % (
        len(diff["conflicts"])))
    lines.append("- Edges: %d (%s); forward-subsumed retfwd edges "
                 "dropped: %d; BinDiff twin pairs used: %d; "
                 "polymorphic isolated: %d" % (
                     diff["graph"]["n_edges"],
                     ", ".join("%s %d" % kv for kv in sorted(
                         diff["graph"]["n_edges_by_kind"].items())),
                     diff["graph"]["n_forward_subsumed_retfwd"],
                     diff["graph"]["n_bindiff_twin_edges"],
                     diff["graph"]["n_polymorphic_isolated"]))
    lines.append("")
    lines.append("## Held (low/none not promoted): %d" % len(diff["held"]))
    lines.append("")
    for reason, n in sorted(diff["held_reason_counts"].items()):
        lines.append("- %s: %d" % (reason, n))
    lines.append("")
    lines.append("## Conflicts held (%d)" % len(diff["conflicts"]))
    lines.append("")
    for c in diff["conflicts"][:50]:
        lines.append("- %s!%s: %s" % (c["module"], c["name"], c["reason"]))
    if len(diff["conflicts"]) > 50:
        lines.append("- ... and %d more (see joint-spike-diff.json)"
                     % (len(diff["conflicts"]) - 50))
    lines.append("")
    lines.append("## Changed records (%d)" % len(diff["changed"]))
    lines.append("")
    for c in diff["changed"]:
        lines.append("- %s!%s (%s -> %s): `%s` -> `%s` [%s]" % (
            c["module"], c["name"], c["old_tier"], c["new_tier"],
            c["old_prototype"], c["new_prototype"],
            ", ".join(c["joint_evidence"])))
    lines.append("")
    lines.append("## Inputs (md5)")
    lines.append("")
    for k, v in sorted(diff["input_md5s"].items()):
        lines.append("- %s: %s" % (k, v))
    lines.append("")
    lines.append("Runtime: ~5 s on this host for the full solve "
                 "(measured 3.9-4.9 s across runs; the per-run wall "
                 "clock is printed to stdout only and is deliberately "
                 "NOT in this file, so the outputs stay byte-identical "
                 "across runs).")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _default_paths():
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    spike_dir = os.path.join(root, "work", "inference", "joint-spike")
    inference_dir = os.path.join(root, "work", "inference")
    ir_dir = os.path.join(root, "work", "ir-experiment")
    return {
        "inference": os.path.join(
            inference_dir, "inference-v4.1-v5-final23.json"),
        "ordinal_map": os.path.join(ir_dir, "ordinal-map.json"),
        "callsites": os.path.join(ir_dir, "callsites.json"),
        "round8": os.path.join(inference_dir,
                               "round8-callsite-setup.json"),
        "round8_sites": os.path.join(
            inference_dir, "round8-callsite-sites.jsonl"),
        "v5": os.path.join(inference_dir, "v5-callsite-evidence.json"),
        "bindiff": os.path.join(
            inference_dir, "round6-bindiff-matches-final6.json"),
        "out": os.path.join(spike_dir, "inference-joint-candidate.json"),
        "diff": os.path.join(spike_dir, "joint-spike-diff.json"),
        "diff_md": os.path.join(spike_dir, "joint-spike-diff.md"),
    }


def main(argv=None):
    """CLI: joint_fixpoint.py [--inference F] ... [--out F] [--diff F]
    [--diff-md F]. Writes the candidate inference file, the diff JSON
    and the human-readable diff summary. Deterministic: same inputs
    -> byte-identical outputs."""
    defaults = _default_paths()
    parser = argparse.ArgumentParser(
        description="Deterministic joint constraint fixpoint (Phase 0 "
                    "spike): solve low/none signatures jointly and "
                    "write a candidate inference file.")
    parser.add_argument("--inference", default=defaults["inference"])
    parser.add_argument("--ordinal-map", default=defaults["ordinal_map"])
    parser.add_argument("--callsites", default=defaults["callsites"])
    parser.add_argument("--round8", default=defaults["round8"])
    parser.add_argument("--round8-sites", default=defaults["round8_sites"])
    parser.add_argument("--v5", default=defaults["v5"])
    parser.add_argument("--bindiff", default=defaults["bindiff"])
    parser.add_argument("--out", default=defaults["out"])
    parser.add_argument("--diff", default=defaults["diff"])
    parser.add_argument("--diff-md", default=defaults["diff_md"])
    args = parser.parse_args(argv)
    t0 = time.monotonic()
    data, fps = load_inputs(
        args.inference, args.ordinal_map, args.callsites,
        args.round8, args.round8_sites, args.v5, args.bindiff)
    diff = run_spike(data, fps, args.out, args.diff, args.diff_md)
    dt = time.monotonic() - t0
    total = sum(diff["base_tiers"].values())
    print("base usable: %d/%d" % (diff["base_usable"], total))
    print("candidate usable: %d/%d (+%d)" % (
        diff["candidate_usable"], total,
        diff["candidate_usable"] - diff["base_usable"]))
    print("changed: %d (none->medium %d, low->medium %d)" % (
        len(diff["changed"]),
        sum(1 for c in diff["changed"] if c["old_tier"] == "none"),
        sum(1 for c in diff["changed"] if c["old_tier"] == "low")))
    print("demotions: %d, high changed: %d, conflicts held: %d" % (
        diff["demotions"], diff["high_changed"],
        len(diff["conflicts"])))
    print("SCCs: %d, largest: %d, iterations: %d, widened SCCs: %d" % (
        diff["scc"]["n_sccs"], diff["scc"]["largest_scc"],
        diff["scc"]["iterations_total"], diff["scc"]["widened_sccs"]))
    print("runtime: %.1fs (stdout only, not in outputs)" % dt)
    print("wrote %s" % args.out)
    print("wrote %s" % args.diff)
    print("wrote %s" % args.diff_md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
