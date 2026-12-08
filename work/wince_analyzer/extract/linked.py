"""Linked (joint) signature inference engine -- round 3.

A layered engine that infers an export's signature NOT in isolation
but together with its neighbours. It runs on the output of the
per-export engine (``extract.infer``) plus the call graph, and finds
promotion candidates: low / none records whose confidence can rise
to medium because linked evidence corroborates them.

Layers
------
- Layer 1 (per-export evidence): the existing per-export evidence
  (own code, call sites, return-value use, IR function dataflow),
  re-read from the inference file and scored as *type clues*.
  A type clue is one observation that constrains the type of a
  parameter or of the return value. Ghidra tags are provenance
  only and never count (DESIGN.md SS6.3: name-matched Ghidra
  agreement is not corroboration).
- Layer 2 (cross-export propagation): kinds propagate across call
  edges, both directions. A function that returns the result of a
  call to a known export inherits that export's return type; a
  function whose return callers check against NULL returns a
  nullable pointer; a function whose callers pass their own
  parameters into it takes externally-supplied values. The call
  graph is consumed in its already-lifted form (the IR context
  evidence tags, computed from the ROM's own call sites and the
  NAND call sites) plus the raw import-edge list, which is used
  to name each candidate's calling neighbours.
- Layer 3 (family / pattern): exports in the same module sharing
  a name stem, and same-named exports in other modules (twins),
  transfer their shared signature shape as one clue -- but only
  when the record's own measured argument count and return class
  agree with the transferred shape. The stem is derived from the
  data (the first two tokens of the tokenised name); a
  module-wide vendor prefix is not a family, because its members
  do not share one signature shape and so fail the family shape
  test on their own.
- Layer 4 (archive): evidence from the Internet Archive CE
  software CD (IA ROMMAN_CE.iso) -- call-site / type clues from
  the extracted CE software. RESERVED SLOT ONLY: this module
  never loads archive data. A separate worker produces it and the
  round-3 consumer combines it. No other external reference data
  is loaded by this engine.

Promotion rule (all must hold; nothing is demoted, nothing rises
above medium):
  1. the record is currently low or none;
  2. total clue weight >= 2.0 (strong clue = 1.0, weak clue = 0.5);
  3. at least one clue comes from layer 2 or 3, AND the linked
     clues are decisive: without them the total is < 2.0 (so the
     engine never re-grades layer-1 evidence on its own -- the
     earlier passes already judged that evidence);
  4. at least one clue is strong (weight 1.0);
  5. at least one clue concerns an argument (return-only evidence
     never promotes: a written return value is evidence about the
     return, not about the arguments; waived only when the argument
     count is measured to be zero);
  6. no unresolved conflict on any aspect (two observations about
     the same aspect that disagree cancel that aspect instead of
     adding up), and no dispute tag (split call sites, argument
     count disagreement, IR body overcount);
  7. the record is not in the exclusion set (IR-work exports).

Comprehensive mode (``evaluate_all``, round-3 extension): the
same promotion rule, but one entry per export for ALL exports in
the set -- callers, callees, ret-forwarders, PE forwarders,
family/twin members, the linked evidence each contributes, the
total linked clue-weight, and the blocking guards. The linkage
itself is comprehensive even where it does not promote: a twin
that fails the shape guard is recorded with the reason it fails,
not dropped. ``guard_analysis`` counts precisely which guards
block how many targets; ``relaxation_counterfactuals`` measures
what relaxing each guard would buy, without relaxing any of them.

Clue weights are deliberately conservative: a caller passing its
own parameter is a weak clue (0.5, capped at 0.5 per record no
matter how many argument positions show it -- the positions come
from the same call sites, so they are one observation, not many);
a pure return-forward to a known export is strong (1.0); a
family / twin shape is strong (1.0) when it transfers a specific
type (a pointer / handle / BOOL / HRESULT / ...) and weak (0.5)
when it transfers only an arity / return-class pattern (all
DWORD). Layer 3 contributes at most one clue per record: the
family and the twin are the same mechanism (name-pattern
transfer), so they are not counted twice.

CLEAN-SOURCE RULE: this module contains analysis logic only. No
export lists, names, hashes or binary fragments from any device
image are baked in, and no external reference data is loaded:
every clue comes from the inference file, the ordinal map and the
call-site list passed in at run time.

Synthetic fixtures only in tests (see tests/test_linked.py).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

from wince_analyzer.extract import blindspot as _blindspot
from wince_analyzer.extract.infer import (
    _dword_count,
    parse_prototype,
)

__all__ = [
    "DEFAULT_EXCLUDE",
    "ARCHIVE_LAYER_NOTE",
    "apply_blindspot",
    "build_index",
    "build_family_index",
    "build_stem_groups",
    "evaluate",
    "evaluate_all",
    "guard_analysis",
    "l1_type_clues",
    "l2_clues",
    "l3_clue",
    "link_neighbours",
    "load_callsites",
    "load_inference",
    "load_ordinal_map",
    "relaxation_counterfactuals",
    "resolve_target",
    "single_callsite_only",
    "wrapper_disqualifies_tools",
]

# Exports under active IR work; the linked engine never touches them.
# A per-run exclusion set, not engine logic: callers may pass their
# own set. The default is the round-3 brief's exclusion.
DEFAULT_EXCLUDE = frozenset({
    ("coredll.dll", "SetLowestScheduledPriority"),
    ("coredll.dll", "CeSetDirectCall"),
})

# Layer 4 is a reserved slot. The archive is the Internet Archive CE
# software CD (IA ROMMAN_CE.iso), produced by a separate worker.
# This engine records the layer as not run; it never loads archive
# data, and it loads no other external reference data either.
ARCHIVE_LAYER_NOTE = (
    "archive layer (Internet Archive CE software CD, ROMMAN_CE.iso): "
    "not run here -- produced by a separate worker; "
    "the round-3 consumer combines it"
)

TIER_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}
PROMOTE_TO = "medium"
MIN_TOTAL_WEIGHT = 2.0

# Evidence tags that are device measurements (as opposed to second
# opinions). Ghidra tags are deliberately absent: name-matched
# Ghidra agreement is not corroboration (DESIGN.md SS6.3).
_DEVICE_TAG_PREFIXES = (
    "owncode:", "callsites:", "retval:", "ir:", "nand:",
    "strings:", "debug:",
)

# Placeholder return types: the per-export engine writes DWORD (or
# void *) when the return type is unknown, so a placeholder on
# either side of a comparison is a wildcard, never a measurement.
_PLACEHOLDER_RETURNS = {"DWORD", "void *", None}

_RET_VOID = "void"
_RET_GROUPS = {
    "void": "void",
    "nullable-ptr": "nonvoid",
    "ptr": "nonvoid",
    "value": "nonvoid",
    "load": "nonvoid",
    "const": "const",
}


# ---------------------------------------------------------------------------
# Loading (JSON only; the engine never reads pickle caches)
# ---------------------------------------------------------------------------

def load_inference(path: str) -> dict:
    """{module: {export: record}} from an inference JSON file."""
    with open(path) as f:
        return json.load(f)


def load_ordinal_map(path: str) -> dict:
    """{module_lower: {ordinal_str: export_name}} from ordinal-map.json."""
    with open(path) as f:
        return json.load(f)


def load_callsites(path: str) -> dict:
    """The raw call-site list ({'modules': ..., 'sites': [...]}).

    Optional input: used only to name each candidate's calling
    neighbours. Missing file -> neighbour enrichment is skipped.
    """
    with open(path) as f:
        return json.load(f)


def build_index(inference: dict) -> dict:
    """{(module_lower, export_name): record}."""
    index = {}
    for module, exports in inference.items():
        for name, record in exports.items():
            index[(module.lower(), name)] = record
    return index


def _strip_semi(proto: str) -> str:
    proto = (proto or "").strip()
    return proto[:-1] if proto.endswith(";") else proto


def _proto_parts(proto: str):
    """(return_type, [param types]) for an inference prototype.

    ``parse_prototype`` expects no trailing semicolon; inference
    prototypes carry one, so it is stripped first.
    """
    ret, types, _argc = parse_prototype(_strip_semi(proto))
    return ret, types or []


def _has_specific_type(ret, types) -> bool:
    """True when the shape transfers a real type, not placeholders."""
    for t in [ret] + list(types or []):
        if t not in ("DWORD", "void", "void *", None):
            return True
    return False


def resolve_target(target: str, ordinal_map: dict):
    """'DLL.dll!#517' / 'DLL.dll!Name' -> (module_lower, name) or None."""
    m = re.match(r"(.+?)!#?(.+)$", target or "")
    if not m:
        return None
    module = m.group(1).lower()
    key = m.group(2)
    if key.isdigit():
        name = (ordinal_map.get(module) or {}).get(key)
        return (module, name) if name else None
    return (module, key)


# ---------------------------------------------------------------------------
# Layer 1: per-export evidence scored as type clues
# ---------------------------------------------------------------------------

def _is_thunk(record: dict) -> bool:
    return any(e.startswith("owncode:thunk-")
               for e in record.get("sig_evidence", []))


# ---------------------------------------------------------------------------
# Round 6 (P1/P5): wrapper disqualification and single-callsite flags.
#
# P1: when a record's own code is a wrapper (thunk, tail-call
# alias, stub), its body's measurements describe the wrapper, not
# the API -- so body-measuring tools' agreement about the count is
# inadmissible evidence for the API's arity. P5: a count resting
# on exactly one agreeing callsite is weak evidence. Both are
# ANNOTATIONS only: they do not change any promotion outcome here
# (the linked engine never trusts tool agreement as a count
# source, and _decide_promotion is untouched); they exist so a
# later consumer can see at a glance which records' counts rest
# on disqualified or single-site evidence.
# ---------------------------------------------------------------------------

_WRAPPER_EVIDENCE_TAGS = (
    "owncode:thunk-",          # thunk (any kind)
    "owncode:tailcall-alias",  # tail-call alias (with -Nargs suffix)
    "owncode:stub",            # stub / constant-return helper
)


def wrapper_disqualifies_tools(record: dict) -> bool:
    """True when the record's own code is a wrapper (P1).

    The evidence tags carry the shape: the fresh inference engine
    writes ``r6:p1:tools-disqualified`` for every wrapper, and
    the shape tags ``owncode:thunk-*`` / ``owncode:tailcall-alias*``
    / ``owncode:stub`` are written for the same shapes (also by
    older engines, which is why both are checked).
    """
    evidence = record.get("sig_evidence", [])
    if "r6:p1:tools-disqualified" in evidence:
        return True
    return any(e.startswith(_WRAPPER_EVIDENCE_TAGS) for e in evidence)


def single_callsite_only(record: dict) -> bool:
    """True when the record's count rests on exactly one callsite (P5).

    True when a ``callsites:1-agree`` tag is present (optionally
    ``nand:``-prefixed) and no own-code tag pins the count
    (``owncode:prologue-Nargs`` or ``owncode:tailcall-alias-Nargs``).
    A wrapper's own tags (thunk/stub) do not count as a body count:
    they describe the wrapper, so a stub with one site still rests
    on that one site.
    """
    evidence = record.get("sig_evidence", [])
    one_site = any(
        re.match(r"^(?:nand:)?callsites:1-agree$", e) for e in evidence)
    if not one_site:
        return False
    body_count = any(
        re.match(r"^owncode:(?:prologue|tailcall-alias)-\d+args$", e)
        for e in evidence)
    return not body_count


def _own_dword_argc(record: dict):
    """Argument DWORD count measured by the record's own code.

    Only ``owncode:prologue-Nargs`` carries an argument count.
    ``callsites:N-agree`` does NOT: infer.py writes N as the NUMBER
    of agreeing call sites (``callsites:{n_arg_sites}-agree``), not
    the argc they agree on, so reading N as an argc mis-measures --
    on final24 it disagreed with the record's own prototype DWORD
    count for 292 of the 331 records carrying the tag without a
    prologue tag. The argc the sites agree on is not recoverable
    from the tag; per-site setup_argc lives in callsites.json (see
    joint_fixpoint.py, which never reused this fallback). Returning
    None here leaves the guard to the inferred prototype's DWORD
    count, which is the correct check for inferred records.
    """
    for e in record.get("sig_evidence", []):
        m = re.match(r"owncode:prologue-(\d+)args$", e)
        if m:
            return int(m.group(1))
    return None


def _measured_zero_arg(record: dict) -> bool:
    return "owncode:prologue-0args" in record.get("sig_evidence", [])


def l1_type_clues(record: dict):
    """Layer-1 type clues for one record.

    Returns ``(clues, conflict)`` where ``clues`` maps
    ``(aspect, kind)`` -> weight (1.0 strong, 0.5 weak) and
    ``conflict`` is True when two observations about the same
    aspect disagree (that aspect then contributes nothing).

    Aspects are ``ret`` and ``arg<N>`` (``arg?`` when the position
    is not pinned down). Kinds: ``void`` / ``nullable-ptr`` /
    ``ptr`` / ``const`` / ``value`` / ``load`` (return) and
    ``ptr`` / ``nullable-ptr`` / ``numeric`` (arguments).

    Deliberately NOT counted: bare reads (``ir:function-dataflow
    -rN-read`` -- reading an argument says nothing about its type),
    stack reads past the known stack-argument range (locals, not
    arguments -- flagged upstream by ``ir:body-overcount``), and
    every ``ghidra:*`` / ``debug:*`` / ``strings:*`` tag (provenance
    or weak context, not a type measurement). ``owncode:no-retval``
    does not count for thunks: a thunk's body is a jump, so the
    absence of a return-value write in the thunk says nothing
    about the real function's return.
    """
    evidence = record.get("sig_evidence", [])
    thunk = _is_thunk(record)
    per_aspect: dict[str, dict[str, float]] = defaultdict(dict)
    for e in evidence:
        if e == "owncode:no-retval" and not thunk:
            per_aspect["ret"]["void"] = 1.0
        elif e == "retval:checked-null":
            per_aspect["ret"]["nullable-ptr"] = 1.0
        elif e == "retval:used-ptr":
            per_aspect["ret"]["ptr"] = 1.0
        elif e in ("retval:stored", "retval:returned"):
            per_aspect["ret"]["value"] = max(
                per_aspect["ret"].get("value", 0.0), 0.5)
        elif e.startswith("ir:function-retval-written:const:"):
            per_aspect["ret"]["const"] = 1.0
        elif e.startswith("ir:function-retval-written:load"):
            per_aspect["ret"]["load"] = max(
                per_aspect["ret"].get("load", 0.0), 0.5)
        elif e in ("owncode:deref-ptr", "callsites:addr-literal"):
            per_aspect["arg?"]["ptr"] = 1.0
        else:
            m = re.match(
                r"ir:function-dataflow-r(\d+)-(deref|nullcmp|arith)$", e)
            if m:
                pos = int(m.group(1))
                kind = {"deref": "ptr", "nullcmp": "nullable-ptr",
                        "arith": "numeric"}[m.group(2)]
                weight = 0.5 if kind == "numeric" else 1.0
                key = f"arg{pos}"
                per_aspect[key][kind] = max(
                    per_aspect[key].get(kind, 0.0), weight)
    clues: dict[tuple[str, str], float] = {}
    conflict = False
    for aspect, kinds in per_aspect.items():
        if aspect == "ret":
            if len({_RET_GROUPS[k] for k in kinds}) > 1:
                conflict = True
                continue
        elif ("ptr" in kinds or "nullable-ptr" in kinds) \
                and "numeric" in kinds:
            conflict = True
            continue
        for kind, weight in kinds.items():
            clues[(aspect, kind)] = weight
    return clues, conflict


def _strong_ret_kind(l1_clues: dict):
    """Strong layer-1 return kind (void / nullable-ptr / ptr / const)."""
    for (aspect, kind), weight in l1_clues.items():
        if aspect == "ret" and weight >= 1.0:
            return kind
    return None


def _ret_kind_compatible(l1_kind, other_ret) -> bool:
    """Is a real return type compatible with a layer-1 return kind?

    An unclassifiable return type never vetoes (see
    _ret_classes_compatible): only a definite mismatch does.
    """
    if l1_kind is None or other_ret is None:
        return True
    other_class = _ret_definite_class(other_ret)
    if other_class is None:
        return True
    if l1_kind == "void":
        return other_class == "void"
    if l1_kind == "const":
        return other_class == "int"
    if l1_kind in ("nullable-ptr", "ptr"):
        return other_class == "ptr"
    return True  # weak kinds never veto


def _ret_classes_compatible(a, b) -> bool:
    """Return-class agreement with placeholders as wildcards.

    A placeholder (DWORD / void*) on either side is a wildcard.
    A type the classifier cannot place (e.g. WSAEVENT, which is a
    handle typedef the SDK list does not name) is also a wildcard:
    an unclassifiable type is not a proven disagreement, so it
    never vetoes. Only a definite void / pointer / integer
    mismatch vetoes.
    """
    if a in _PLACEHOLDER_RETURNS or b in _PLACEHOLDER_RETURNS:
        return True
    ca, cb = _ret_definite_class(a), _ret_definite_class(b)
    if ca is None or cb is None:
        return True
    return ca == cb


def _ret_definite_class(t):
    """'void' / 'ptr' / 'int' for a classifiable return type, else None."""
    if t is None:
        return None
    raw = t.strip()
    if raw == "void":
        return "void"
    if raw.endswith("*"):
        return "ptr"
    from wince_analyzer.extract.infer import POINTER_LIKE, _norm_type
    base = _norm_type(raw).replace("struct ", "").strip()
    if base in POINTER_LIKE:
        return "ptr"
    if base in _KNOWN_INT_TYPES:
        return "int"
    return None


# Integer-like return types the SDK type list names. Anything else
# (e.g. WSAEVENT, SOCKET) is unclassifiable by _ret_class and is
# treated as a wildcard by _ret_classes_compatible, never as an
# integer measurement.
_KNOWN_INT_TYPES = {
    "BOOL", "DWORD", "UINT", "INT", "LONG", "ULONG", "HRESULT",
    "ATOM", "COLORREF", "LRESULT", "WPARAM", "LPARAM", "int",
    "long", "short", "char", "float", "double", "unsigned",
    "BYTE", "WORD", "DWORD_PTR",
}


# ---------------------------------------------------------------------------
# Layer 2: cross-export propagation over call edges
# ---------------------------------------------------------------------------

def l2_clues(key, record: dict, index: dict, ordinal_map: dict,
             allow_low_target: bool = False,
             caller_arg_weight: float = 0.5):
    """Layer-2 (linked) clues for one record.

    Three mechanisms, each grounded in the ARM calling convention
    and in how wrappers / callers behave:

    - RET-FWD: the function's r0 before return is written solely
      by a call to a known (medium/high) export. The function
      returns that call's result, so its return type is the
      callee's return type. Mixed r0 writers (call + load / const
      / unknown on different paths) are not a pure forward and
      do not count.
    - RETUSE-NULLCMP: callers check this function's return against
      NULL, so it returns a nullable pointer / handle. Deduped
      against the layer-1 null check: the same observation measured
      by a second backend is one clue, not two.
    - CALLER-ARG: callers pass a value they received as their own
      parameter into this function. That says the argument is an
      externally-supplied value (in practice a pointer / handle /
      object or an ID), not a locally computed constant -- a weak
      clue (0.5), capped at 0.5 per record however many positions
      show it, because the positions come from the same call
      sites and are one observation, not many.

    Returns a list of clue dicts: {layer, kind, aspect, weight,
    detail}. A clue whose implied type contradicts a strong
    layer-1 observation is dropped, never counted.
    """
    evidence = record.get("sig_evidence", [])
    l1, _conflict = l1_type_clues(record)
    strong_ret = _strong_ret_kind(l1)
    ret, _types = _proto_parts(record.get("prototype"))
    proto_ret_specific = (
        not _is_thunk(record)
        and record.get("sig_source") == "inferred"
        and ret not in _PLACEHOLDER_RETURNS
    )
    clues = []
    caller_arg_seen = False
    for e in evidence:
        m = re.match(r"ir:function-retval-written:(.+)$", e)
        if m:
            kinds = m.group(1).split(",")
            if len(kinds) == 1 and kinds[0].startswith("call:"):
                target = resolve_target(kinds[0][5:], ordinal_map)
                if target and target in index:
                    neighbour = index[target]
                    if neighbour["sig_confidence"] in ("medium", "high") \
                            or (allow_low_target
                                and neighbour["sig_confidence"] == "low"):
                        nret, _ntypes = _proto_parts(
                            neighbour.get("prototype"))
                        if not _ret_kind_compatible(strong_ret, nret):
                            continue
                        if proto_ret_specific and not \
                                _ret_classes_compatible(ret, nret):
                            continue
                        kind = "void" if nret == "void" \
                            else "ret:" + (nret or "?")
                        if ("ret", kind) not in l1 \
                                and ("ret", "void") not in l1:
                            clues.append({
                                "layer": 2, "kind": "ret-fwd",
                                "aspect": "ret", "weight": 1.0,
                                "detail": (
                                    f"returns {target[0]}!"
                                    f"{target[1]} result "
                                    f"(returns {nret})"),
                            })
            continue
        m = re.match(r"ir:context-retuse-nullcmp:(\d+)$", e)
        if m:
            if ("ret", "nullable-ptr") not in l1 \
                    and ("ret", "ptr") not in l1:
                if strong_ret is None \
                        or strong_ret in ("nullable-ptr", "ptr"):
                    clues.append({
                        "layer": 2, "kind": "retuse-nullcmp",
                        "aspect": "ret", "weight": 1.0,
                        "detail": ("callers check return against NULL "
                                   f"(x{m.group(1)})"),
                    })
            continue
        if re.match(r"ir:context-caller-r\d+-arg:\d+$", e) or \
                re.match(r"ir:context-dataflow-r\d+-callarg$", e):
            caller_arg_seen = True
    if caller_arg_seen:
        clues.append({
            "layer": 2, "kind": "caller-arg", "aspect": "arg?",
            "weight": caller_arg_weight,
            "detail": "callers pass their own parameter into "
                      "this function",
        })
    # One clue per (aspect, kind): the same linked observation in
    # two tags is one clue.
    seen = {}
    for clue in clues:
        seen.setdefault((clue["aspect"], clue["kind"]), clue)
    return list(seen.values())


# ---------------------------------------------------------------------------
# Layer 3: family / pattern
# ---------------------------------------------------------------------------

def _name_tokens(name: str):
    """Split an export name into tokens (``_`` and CamelCase)."""
    parts = re.split(r"_", name)
    out = []
    for part in parts:
        out.extend(
            re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+", part)
            or [part])
    return [t for t in out if t]


def _stem_of(name: str) -> str:
    """Family stem: the first two name tokens.

    A module-wide vendor prefix is not a family: its members do
    not share one signature shape, so such a group fails the
    family shape test in build_family_index on its own and no
    special prefix handling is needed.
    """
    tokens = _name_tokens(name)
    if len(tokens) >= 2:
        return "_".join(tokens[:2]).lower()
    return "_".join(tokens).lower() if tokens else ""


def _family_assessment(members, min_members=4, min_known=3,
                       min_agree=3, min_agree_frac=0.6):
    """Assess one stem group: solid family or the reason it is not.

    ``members`` is a list of ``(name, record)``. Returns a dict
    with ``n_members``, ``n_known``, ``shape`` (or None),
    ``n_agree`` and ``solid`` plus ``reason`` (None when solid).
    The thresholds are about how much agreement counts as a
    pattern, not about any particular module or device; the
    relaxation counterfactuals re-run this with looser thresholds
    to measure what relaxing them would buy.
    """
    known = [(n, r) for n, r in members
             if r["sig_confidence"] in ("medium", "high")]
    out = {"n_members": len(members), "n_known": len(known),
           "shape": None, "n_agree": 0, "solid": False,
           "reason": None}
    if len(members) < min_members:
        out["reason"] = (f"only {len(members)} members in the stem "
                         f"group (< {min_members})")
        return out
    if len(known) < min_known:
        out["reason"] = (f"only {len(known)} medium/high members "
                         f"(< {min_known})")
        return out
    shapes = Counter()
    for _n, r in known:
        ret, types = _proto_parts(r.get("prototype"))
        shapes[(_dword_count(types), tuple(types), ret)] += 1
    (shape, n_agree) = shapes.most_common(1)[0]
    out["shape"] = shape
    out["n_agree"] = n_agree
    if n_agree < min_agree:
        out["reason"] = (f"only {n_agree} known members share the "
                         f"most common shape (< {min_agree})")
        return out
    if n_agree < len(known) * min_agree_frac:
        out["reason"] = (f"only {n_agree}/{len(known)} known members "
                         f"share the most common shape "
                         f"(< {min_agree_frac:.0%})")
        return out
    out["solid"] = True
    return out


def build_family_index(index: dict, min_members=4, min_known=3,
                       min_agree=3, min_agree_frac=0.6):
    """{(module, stem): (shape, n_agree, n_known)} for solid families.

    A solid family: at least 4 members in the module, at least 3
    of them medium/high, and at least 3 (and >= 60% of the known
    members) sharing one exact signature shape (argument DWORD
    count, parameter types, return type). The shape is the most
    common one among the known members.
    """
    families = defaultdict(list)
    for key, record in index.items():
        families[(key[0], _stem_of(key[1]))].append((key[1], record))
    out = {}
    for fam_key, members in families.items():
        assessment = _family_assessment(
            members, min_members, min_known, min_agree, min_agree_frac)
        if not assessment["solid"]:
            continue
        out[fam_key] = (assessment["shape"], assessment["n_agree"],
                        assessment["n_known"])
    return out


def build_stem_groups(index: dict):
    """{(module, stem): [(export_name, record), ...]} for all stems."""
    groups = defaultdict(list)
    for key, record in index.items():
        groups[(key[0], _stem_of(key[1]))].append((key[1], record))
    return groups


def _has_device_evidence(record: dict) -> bool:
    return any(e.split(":")[0] + ":" in _DEVICE_TAG_PREFIXES
               if ":" in e else False
               for e in record.get("sig_evidence", []))


def _twin_usable(record: dict) -> bool:
    """Is a medium/high twin's tier backed by device evidence?

    A twin whose tier rests on name-matched Ghidra agreement only
    (no device-evidence tag at all, or a confidence-basis tag that
    says name-matched without device) cannot lend its shape.
    """
    evidence = record.get("sig_evidence", [])
    if "confidence-basis:name-matched" in evidence \
            and "confidence-basis:device" not in evidence:
        return False
    if "ghidra:name-matched" in evidence \
            and not _has_device_evidence(record):
        return False
    return True


def _shape_guard_reason(record, shape_argc, shape_ret, l1_clues,
                        ignore_argc=False):
    """Why a transferred shape is refused, or None when it passes.

    - a measured argument count (own prologue, or the inferred
      prototype's DWORD count) must equal the shape;
    - the return class must agree, with placeholders as wildcards
      (a DWORD return is the engine's "unknown" placeholder);
    - a zero-argument shape is refused when the record shows
      argument-position evidence (callers setting up arguments,
      body reads of argument registers).
    ``ignore_argc`` is used only by the relaxation counterfactual:
    it measures what dropping the argument-count check would buy,
    it is never part of the promotion rule.
    """
    own_argc = _own_dword_argc(record)
    if not ignore_argc:
        if own_argc is not None and own_argc != shape_argc:
            return (f"measured argument count {own_argc} != "
                    f"shape argument count {shape_argc}")
        if record.get("sig_source") == "inferred":
            ret, types = _proto_parts(record.get("prototype"))
            if _dword_count(types) != shape_argc:
                return (f"prototype argument count "
                        f"{_dword_count(types)} != shape argument "
                        f"count {shape_argc}")
    if record.get("sig_source") == "inferred":
        ret, types = _proto_parts(record.get("prototype"))
        if not ignore_argc and _dword_count(types) != shape_argc:
            return (f"prototype argument count "
                    f"{_dword_count(types)} != shape argument "
                    f"count {shape_argc}")
        if not _is_thunk(record) and not _ret_classes_compatible(
                ret, shape_ret):
            return (f"return {ret} disagrees with shape "
                    f"return {shape_ret}")
    else:
        ret = None
    strong_ret = _strong_ret_kind(l1_clues)
    if strong_ret is not None and not _ret_kind_compatible(
            strong_ret, shape_ret):
        return (f"strong layer-1 return observation ({strong_ret}) "
                f"disagrees with shape return {shape_ret}")
    if shape_argc == 0 and any(
            re.match(r"ir:(function-dataflow|context-caller|"
                     r"context-dataflow)-r\d+", e)
            for e in record.get("sig_evidence", [])):
        return ("shape claims zero arguments but the record shows "
                "argument-position evidence")
    return None


def _shape_guard(record, shape_argc, shape_ret, l1_clues) -> bool:
    """Does the record's own evidence agree with a transferred shape?"""
    return _shape_guard_reason(record, shape_argc, shape_ret,
                               l1_clues) is None


def l3_clue(key, record: dict, index: dict, family_index: dict,
            by_name: dict | None = None, ignore_argc: bool = False):
    """Layer-3 (family / twin) clue for one record, or None.

    At most one layer-3 clue per record: the family and the twin
    are the same mechanism (name-pattern transfer), so they are
    never counted twice. The family is tried first; the twin is
    the fallback. Weight 1.0 when the transferred shape carries a
    specific type, 0.5 when it carries only an arity /
    return-class pattern. ``ignore_argc`` is used only by the
    relaxation counterfactual; it is never part of promotion.
    """
    module, name = key
    l1, _conflict = l1_type_clues(record)
    stem = _stem_of(name)
    family = family_index.get((module, stem))
    if family:
        (shape_argc, shape_types, shape_ret), n_agree, n_known = family
        if _shape_guard_reason(record, shape_argc, shape_ret, l1,
                               ignore_argc) is None:
            weight = 1.0 if _has_specific_type(shape_ret, shape_types) \
                else 0.5
            return {
                "layer": 3, "kind": "family", "aspect": "arg?",
                "weight": weight,
                "detail": (f"family {stem} ({n_agree}/{n_known} known "
                           f"share {shape_ret}({', '.join(shape_types)}))"),
            }
    if by_name is None:
        by_name = defaultdict(list)
        for (mod2, name2), other in index.items():
            by_name[name2].append((mod2, other))
    for mod2, other in by_name.get(name, []):
        if mod2 == module:
            continue
        if other["sig_confidence"] not in ("medium", "high"):
            continue
        if not _twin_usable(other):
            continue
        tret, ttypes = _proto_parts(other.get("prototype"))
        if _shape_guard_reason(record, _dword_count(ttypes), tret, l1,
                               ignore_argc) is None:
            weight = 1.0 if _has_specific_type(tret, ttypes) else 0.5
            return {
                "layer": 3, "kind": "twin", "aspect": "arg?",
                "weight": weight,
                "detail": (f"same-name twin in {mod2} "
                           f"({other['sig_confidence']}): "
                           f"{other.get('prototype')}"),
            }
    return None


# ---------------------------------------------------------------------------
# Neighbour enrichment from the raw call graph
# ---------------------------------------------------------------------------

def _callers_of(index: dict, ordinal_map: dict, callsites: dict):
    """{(module, name): [(caller_module, caller_name_or_None, n)]}.

    Import edges only: the caller export name is known for a
    minority of sites, so unnamed callers are reported by module.
    """
    out = defaultdict(Counter)
    for site in (callsites or {}).get("sites", []):
        if site.get("kind") != "import":
            continue
        target = resolve_target(site.get("target"), ordinal_map)
        if target is None or target not in index:
            continue
        caller = (site.get("caller_module"),
                  site.get("caller_name"))
        out[target][caller] += 1
    return out


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def _has_dispute(record: dict) -> bool:
    evidence = record.get("sig_evidence", [])
    return any("split" in e
               or ("disagree" in e and "argcount" in e)
               or e.startswith("ir:body-overcount")
               for e in evidence)


def evaluate(index: dict, ordinal_map: dict, callsites=None,
             exclude=DEFAULT_EXCLUDE):
    """Run the linked engine over an inference index.

    Returns a report dict with ``candidates`` (low/none -> medium),
    ``near_misses`` (1.5 <= weight < 2.0 with a linked clue),
    ``blocked`` (weight >= 2.0 but a promotion guard stops it),
    ``stats`` and the layer-4 note. Nothing is demoted and nothing
    rises above medium.
    """
    family_index = build_family_index(index)
    by_name = defaultdict(list)
    for (mod2, name2), other in index.items():
        by_name[name2].append((mod2, other))
    callers = _callers_of(index, ordinal_map, callsites) \
        if callsites else {}
    base = Counter(r["sig_confidence"] for r in index.values())
    candidates, near_misses, blocked = [], [], []
    for key in sorted(index):
        module, name = key
        record = index[key]
        tier = record["sig_confidence"]
        if tier not in ("low", "none"):
            continue
        if key in exclude:
            blocked.append({
                "module": module, "export": name,
                "current_tier": tier, "reason": "excluded (IR work)",
            })
            continue
        if _has_dispute(record):
            blocked.append({
                "module": module, "export": name,
                "current_tier": tier,
                "reason": "disputed evidence (split / argcount "
                          "disagreement / IR overcount)",
            })
            continue
        l1, conflict = l1_type_clues(record)
        if conflict:
            blocked.append({
                "module": module, "export": name,
                "current_tier": tier,
                "reason": "conflicting layer-1 observations on "
                          "the same aspect cancel it",
            })
            continue
        l2 = l2_clues(key, record, index, ordinal_map)
        l3 = l3_clue(key, record, index, family_index, by_name)
        weight_l1 = sum(l1.values())
        weight_l2 = sum(c["weight"] for c in l2)
        weight_l3 = l3["weight"] if l3 else 0.0
        total = weight_l1 + weight_l2 + weight_l3
        linked = weight_l2 + weight_l3
        has_strong = any(w >= 1.0 for w in list(l1.values())
                         + [c["weight"] for c in l2]
                         + ([weight_l3] if l3 else []))
        arg_clues = [k for k in l1 if k[0].startswith("arg")]
        arg_clues += [c for c in l2 if c["aspect"].startswith("arg")]
        if l3 and l3["weight"] >= 1.0:
            arg_clues.append(("L3", "shape"))
        layer_detail = {
            "1": [{"aspect": a, "kind": k, "weight": w}
                  for (a, k), w in sorted(l1.items())],
            "2": l2,
            "3": [l3] if l3 else [],
            "4": ARCHIVE_LAYER_NOTE,
        }
        entry = {
            "module": module, "export": name,
            "current_tier": tier, "proposed_tier": PROMOTE_TO,
            "prototype": record.get("prototype"),
            "clue_weight_total": total,
            "clue_weight_l1": weight_l1,
            "clue_weight_l2": weight_l2,
            "clue_weight_l3": weight_l3,
            "layers": layer_detail,
        }
        if key in callers:
            entry["neighbours"] = {
                "callers": [
                    {"module": m, "export": n, "sites": c}
                    for (m, n), c in
                    callers[key].most_common(10)
                ],
                "n_caller_sites": sum(callers[key].values()),
            }
        decisive = (total - linked) < MIN_TOTAL_WEIGHT
        arg_ok = bool(arg_clues) or _measured_zero_arg(record)
        if total >= MIN_TOTAL_WEIGHT and linked > 0 and decisive \
                and has_strong and arg_ok:
            entry["reason"] = (
                f"linked evidence is decisive: {total:.1f} clue-weight "
                f"({weight_l1:.1f} layer-1 + {weight_l2:.1f} layer-2 + "
                f"{weight_l3:.1f} layer-3), at least one strong clue, "
                f"argument evidence present")
            candidates.append(entry)
        elif total >= MIN_TOTAL_WEIGHT:
            if not decisive:
                why = ("layer-1 evidence alone already reaches "
                       f"{MIN_TOTAL_WEIGHT:.1f}; the linked clues "
                       "are not decisive, so this engine does not "
                       "re-grade it")
            elif linked <= 0:
                why = "no linked (layer-2/3) clue contributes"
            elif not has_strong:
                why = "no strong clue (only weak 0.5 clues)"
            else:
                why = ("no argument evidence and the argument count "
                       "is not measured to be zero (return-only "
                       "evidence never promotes)")
            blocked.append({**entry, "reason": "blocked: " + why})
        elif total >= 1.5 and linked > 0:
            entry["reason"] = (
                f"one clue short of medium: {total:.1f} clue-weight "
                f"({weight_l1:.1f} + {weight_l2:.1f} + {weight_l3:.1f})")
            near_misses.append(entry)
    usable_before = base["high"] + base["medium"]
    total_records = sum(base.values())
    return {
        "engine": "linked v1 (round 3)",
        "base_tiers": dict(base),
        "base_usable": usable_before,
        "base_total": total_records,
        "base_usable_share": (usable_before / total_records
                              if total_records else 0.0),
        "promoted": len(candidates),
        "usable_after": usable_before + len(candidates),
        "usable_share_after": ((usable_before + len(candidates))
                               / total_records if total_records else 0.0),
        "layers": {
            "1": "per-export evidence, scored as type clues",
            "2": "cross-export propagation over call edges",
            "3": "family / pattern (same-module stem family, "
                 "same-name twin)",
            "4": ARCHIVE_LAYER_NOTE,
        },
        "candidates": candidates,
        "near_misses": near_misses,
        "blocked": blocked,
    }


# ---------------------------------------------------------------------------
# Comprehensive (all-target) linked evidence -- round 3 extension
#
# The v1 engine answered a narrow question: which low/none records
# can be promoted? It reported only the 2 candidates, 32
# near-misses and 52 blocked records, and said nothing about the
# other ~7,400 exports. The user directed that the linked engine
# must link ALL analysis targets: every export's signature is
# informed by the exports it is linked to -- callers, callees,
# family/twin members, forwarders -- as one joint model, not as a
# hunt for a few pairwise links. This section builds that joint
# model: one entry per export (all 7,553) recording its linked
# neighbours, the linked evidence each neighbour contributes, the
# total linked clue-weight, and whether it promotes / is a
# near-miss / is blocked (and why). The promotion rule is
# UNCHANGED (see evaluate()); nothing new is promoted here, and
# nothing is demoted. The linkage coverage itself is the
# deliverable; the guard analysis and the relaxation
# counterfactuals explain why the strict guards block most
# targets and measure, with evidence, what relaxing each guard
# would buy -- without relaxing any of them.
# ---------------------------------------------------------------------------

_MAX_TWINS_LISTED = 10
_MAX_FAMILY_LISTED = 20
_MAX_CALLERS_LISTED = 10


def _context_counts(record: dict):
    """Aggregated IR caller-context numbers for one record.

    The context tags are the lifted form of the ROM's own call
    sites and the NAND call sites; they carry site counts, not
    caller names, so they are reported as counts alongside the
    named import-edge callers.
    """
    out = {"caller_arg_sites": 0, "caller_arg_positions": 0,
           "retuse_nullcmp_sites": 0, "retuse_sites": 0,
           "context_caller_tags": 0}
    for e in record.get("sig_evidence", []):
        m = re.match(r"ir:context-caller-r\d+-arg:(\d+)$", e)
        if m:
            out["caller_arg_sites"] += int(m.group(1))
            out["caller_arg_positions"] += 1
            out["context_caller_tags"] += 1
            continue
        if re.match(r"ir:context-dataflow-r\d+-callarg$", e):
            out["caller_arg_positions"] += 1
            out["context_caller_tags"] += 1
            continue
        m = re.match(r"ir:context-retuse-nullcmp:(\d+)$", e)
        if m:
            out["retuse_nullcmp_sites"] += int(m.group(1))
            out["retuse_sites"] += int(m.group(1))
            continue
        if e.startswith("ir:context-caller-") \
                or e.startswith("ir:context-dataflow-") \
                or e.startswith("ir:context-retuse-"):
            out["context_caller_tags"] += 1
            if e.startswith("ir:context-retuse-"):
                m2 = re.search(r":(\d+)$", e)
                if m2:
                    out["retuse_sites"] += int(m2.group(1))
    return out


def _ret_written_calls(record: dict):
    """[(target_string, pure_single_call)] from retval-written tags.

    A record's only named callees in the inference file are the
    calls that write r0 before return (``ir:function-retval-
    written:call:...``); other calls the function makes are not
    recorded per-export in the available data, so the callee list
    is exactly this set -- reported honestly as such, not padded
    with the VA-level internal edges from callsites.json, which
    cannot be resolved to export names.
    """
    out = []
    for e in record.get("sig_evidence", []):
        m = re.match(r"ir:function-retval-written:(.+)$", e)
        if not m:
            continue
        kinds = m.group(1).split(",")
        for kind in kinds:
            if kind.startswith("call:"):
                out.append((kind[5:], len(kinds) == 1))
    return out


def _pe_forwarder_target(record: dict):
    """The PE export-forwarder target (``forwarder:...`` tag)."""
    for e in record.get("sig_evidence", []):
        if e.startswith("forwarder:"):
            return e[len("forwarder:"):]
    return None


def build_ret_forwarders(index: dict, ordinal_map: dict):
    """{target_key: [wrapper_key, ...]} for pure return-forwards.

    A wrapper is an export whose r0 before return is written
    solely by one call to a known export. The map is built for
    every target, whatever its tier: whether the forward counts
    as a clue depends on the target's tier (layer 2), but the
    linkage itself is recorded for all targets.
    """
    out = defaultdict(list)
    for key, record in index.items():
        for target_str, pure in _ret_written_calls(record):
            if not pure:
                continue
            target = resolve_target(target_str, ordinal_map)
            if target and target in index:
                out[target].append(key)
    return out


def _resolve_forwarder_target(target_str: str, ordinal_map: dict):
    """Resolve a PE forwarder target string to (module, export).

    Forwarder strings use a different spelling from the IR call
    targets: ``FPCRT.#960`` and ``COREDLL.SHLoadDIBitmap`` (DLL
    name, dot, export or #ordinal -- no ``!``, no ``.dll``
    suffix), so they need their own parser. ``resolve_target``
    (the ``DLL.dll!Name`` / ``DLL.dll!#517`` form) is left
    alone. Returns None when the target cannot be resolved.
    """
    m = re.match(r"^([^.]+)\.(.+)$", target_str or "")
    if not m:
        return None
    module = m.group(1).lower()
    if "." not in module:
        module += ".dll"
    key = m.group(2)
    if key.startswith("#") and key[1:].isdigit():
        name = (ordinal_map.get(module) or {}).get(key[1:])
        return (module, name) if name else None
    return (module, key)


def build_pe_forwarders(index: dict, ordinal_map: dict):
    """{target_key: [forwarder_key, ...]} for PE export forwarders.

    Distinct from return-forward wrappers: a PE forwarder is an
    export whose implementation *is* another DLL's export (the
    loader resolves it), e.g. ceshell.dll!SHLoadDIBitmap forwards
    to COREDLL.SHLoadDIBitmap. Most forwarder targets here are
    FPCRT ordinals, which are not exports in this set, so the
    reverse map is small; the forward target is still recorded
    on each forwarding export itself.
    """
    out = defaultdict(list)
    for key, record in index.items():
        target_str = _pe_forwarder_target(record)
        if not target_str:
            continue
        target = _resolve_forwarder_target(target_str, ordinal_map)
        if target and target in index:
            out[target].append(key)
    return out


def twin_members(key, index: dict, by_name: dict):
    """Same-name exports in other modules, with guard outcomes.

    Returns ``(members, n_total)``; members are capped for output
    size. Each member records its tier, its prototype, whether
    its shape is usable as a layer-3 clue for this record, and --
    when it is not -- the precise guard that refuses it. A twin
    that fails the shape guard is still a link: the linkage is
    recorded and the refusal is explained, rather than the twin
    being silently dropped.
    """
    module, name = key
    record = index[key]
    l1, _conflict = l1_type_clues(record)
    members = []
    twins = [(m2, o) for m2, o in by_name.get(name, [])
             if m2 != module]
    for mod2, other in sorted(twins):
        tret, ttypes = _proto_parts(other.get("prototype"))
        if other["sig_confidence"] not in ("medium", "high"):
            guard = ("twin tier is " + other["sig_confidence"] +
                     " (its type is not known well enough to lend)")
            usable = False
        elif not _twin_usable(other):
            guard = ("twin tier rests on name-matched Ghidra "
                     "agreement only (no device evidence)")
            usable = False
        else:
            reason = _shape_guard_reason(
                record, _dword_count(ttypes), tret, l1)
            guard = reason if reason else "passes shape guard"
            usable = reason is None
        members.append({
            "module": mod2, "export": name,
            "tier": other["sig_confidence"],
            "prototype": other.get("prototype"),
            "usable_as_clue": usable, "guard": guard,
        })
    return members[:_MAX_TWINS_LISTED], len(members)


def family_members(key, index: dict, family_index: dict,
                   stem_groups: dict):
    """Same-stem exports in the same module, with solidity.

    Returns a dict with the stem, whether the stem group is a
    solid family (and if not, why), the shared shape, and the
    member list (capped). The shape-guard outcome for this
    record is recorded on the family as a whole: the family
    transfers one shape, so one guard verdict covers it.
    """
    module, name = key
    record = index[key]
    stem = _stem_of(name)
    members = stem_groups.get((module, stem), [])
    assessment = _family_assessment(members)
    out = {
        "stem": stem,
        "n_members": assessment["n_members"],
        "n_known": assessment["n_known"],
        "solid": assessment["solid"],
        "solidity_reason": assessment["reason"],
        "shape": None, "n_agree": assessment["n_agree"],
        "members": [],
        "shape_guard": None,
    }
    if assessment["shape"] is not None:
        (shape_argc, shape_types, shape_ret) = assessment["shape"]
        out["shape"] = (f"{shape_ret}({', '.join(shape_types)})")
        out["n_agree"] = assessment["n_agree"]
        if assessment["solid"]:
            l1, _conflict = l1_type_clues(record)
            reason = _shape_guard_reason(record, shape_argc,
                                         shape_ret, l1)
            out["shape_guard"] = (reason if reason
                                  else "passes shape guard")
    for n2, other in sorted(members):
        out["members"].append({
            "export": n2, "tier": other["sig_confidence"],
            "prototype": other.get("prototype"),
        })
    out["members"] = out["members"][:_MAX_FAMILY_LISTED]
    return out


def link_neighbours(key, record: dict, index: dict, ordinal_map: dict,
                    callers: dict, ret_forwarders: dict,
                    pe_forwarders: dict, family_index: dict,
                    stem_groups: dict, by_name: dict, l2: list):
    """All linked neighbours of one export, with per-link evidence.

    ``callers`` are the named import-edge callers (plus unnamed
    caller modules counted, not named -- the import-edge list
    knows the caller module for every site but the caller export
    for only a minority); ``callees`` are the named calls that
    write r0; ``ret_forwarders`` are wrappers returning this
    export's result; ``pe_forwarders`` are PE export forwarders
    to this export; ``family`` / ``twins`` are the name-pattern
    neighbours. ``l2`` (this record's layer-2 clues) is used to
    say, per callee, whether the call counts as a clue.
    """
    module, name = key
    ret_fwd_targets = {
        c["detail"].split(" result")[0]
        for c in l2 if c["kind"] == "ret-fwd"
    }
    callees = []
    for target_str, pure in _ret_written_calls(record):
        target = resolve_target(target_str, ordinal_map)
        if target and target in index:
            neighbour = index[target]
            label = f"returns {target[0]}!{target[1]}"
            clue = ("ret-fwd 1.0 (counts as a layer-2 clue)"
                    if label in ret_fwd_targets
                    else ("pure forward but not counted: target tier "
                          f"is {neighbour['sig_confidence']} or the "
                          "implied type disagrees with layer-1 / "
                          "the prototype"))
            callees.append({
                "module": target[0], "export": target[1],
                "tier": neighbour["sig_confidence"],
                "prototype": neighbour.get("prototype"),
                "pure_forward": pure, "linked_evidence": clue,
            })
        else:
            callees.append({
                "module": None, "export": target_str,
                "tier": None, "prototype": None,
                "pure_forward": pure,
                "linked_evidence": "target not in this export set "
                                   "(unresolved / outside the ROM)",
            })
    caller_counter = Counter(callers.get(key, {}))
    caller_list = [
        {"module": m, "export": n, "sites": c}
        for (m, n), c in caller_counter.most_common(_MAX_CALLERS_LISTED)
    ]
    twins, n_twins = twin_members(key, index, by_name)
    family = family_members(key, index, family_index, stem_groups)
    pe_target = _pe_forwarder_target(record)
    pe_target_resolved = _resolve_forwarder_target(pe_target,
                                                   ordinal_map) \
        if pe_target else None
    neighbours = {
        "callers": caller_list,
        "n_caller_sites": sum(caller_counter.values()),
        "n_caller_modules": len({m for (m, _n) in caller_counter}),
        "n_callers_named": sum(1 for (m, n) in caller_counter if n),
        "callees": callees,
        "ret_forwarders": [
            {"module": m, "export": n,
             "tier": index[(m, n)]["sig_confidence"],
             "prototype": index[(m, n)].get("prototype"),
             "linked_evidence": "returns this export's result "
                                "(pure single-call forward)"}
            for (m, n) in sorted(ret_forwarders.get(key, []))
        ],
        "pe_forwards_to": pe_target,
        "pe_forwards_to_target": (
            {"module": pe_target_resolved[0],
             "export": pe_target_resolved[1]}
            if pe_target_resolved else None),
        "pe_forwarders": [
            {"module": m, "export": n,
             "tier": index[(m, n)]["sig_confidence"],
             "linked_evidence": "PE export forwarder to this export"}
            for (m, n) in sorted(pe_forwarders.get(key, []))
        ],
        "family": family,
        "twins": twins,
        "n_twins": n_twins,
    }
    named = set()
    for c in caller_list:
        if c["export"]:
            named.add((c["module"], c["export"]))
    for c in callees:
        if c["module"]:
            named.add((c["module"], c["export"]))
    for f in neighbours["ret_forwarders"]:
        named.add((f["module"], f["export"]))
    for f in neighbours["pe_forwarders"]:
        named.add((f["module"], f["export"]))
    for t in twins:
        named.add((t["module"], t["export"]))
    for fm in family["members"]:
        if (module, fm["export"]) != key:
            named.add((module, fm["export"]))
    neighbours["n_links"] = len(named)
    neighbours["context"] = _context_counts(record)
    return neighbours


def _decide_promotion(tier, total, linked, has_strong, arg_ok,
                      conflict, dispute, excluded,
                      require_linked=True, require_decisive=True,
                      require_strong=True, require_arg=True):
    """Promotion verdict under the (possibly relaxed) rule.

    Returns ``(status, blocked_by)`` with status in
    ``promote`` / ``near_miss`` / ``blocked`` / ``insufficient`` /
    ``already_usable``. The guard order matches evaluate():
    exclusion, dispute, conflict are checked before weights, so a
    record failing several guards is counted under the first.
    ``blocked_by`` lists every weight guard that fails, not just
    the first, so the guard analysis can count overlaps.
    """
    if tier not in ("low", "none"):
        return "already_usable", []
    if excluded:
        return "blocked", ["excluded"]
    if dispute:
        return "blocked", ["disputed"]
    if conflict:
        return "blocked", ["l1-conflict"]
    blocked = []
    if require_linked and linked <= 0:
        blocked.append("no-linked-clue")
    if total < MIN_TOTAL_WEIGHT:
        blocked.append("below-threshold")
    if total >= MIN_TOTAL_WEIGHT and require_decisive \
            and (total - linked) >= MIN_TOTAL_WEIGHT:
        blocked.append("not-decisive")
    if total >= MIN_TOTAL_WEIGHT and require_strong \
            and not has_strong:
        blocked.append("no-strong-clue")
    if total >= MIN_TOTAL_WEIGHT and require_arg and not arg_ok:
        blocked.append("return-only")
    if total >= MIN_TOTAL_WEIGHT and not blocked:
        return "promote", []
    if total >= MIN_TOTAL_WEIGHT:
        return "blocked", blocked
    if total >= 1.5 and linked > 0:
        return "near_miss", blocked
    return "insufficient", blocked


def _clue_summary(record, l1, l2, l3):
    """(total, linked, has_strong, arg_ok) from one record's clues."""
    weight_l1 = sum(l1.values())
    weight_l2 = sum(c["weight"] for c in l2)
    weight_l3 = l3["weight"] if l3 else 0.0
    total = weight_l1 + weight_l2 + weight_l3
    linked = weight_l2 + weight_l3
    has_strong = any(w >= 1.0 for w in list(l1.values())
                     + [c["weight"] for c in l2]
                     + ([weight_l3] if l3 else []))
    arg_clues = [k for k in l1 if k[0].startswith("arg")]
    arg_clues += [c for c in l2 if c["aspect"].startswith("arg")]
    if l3 and l3["weight"] >= 1.0:
        arg_clues.append(("L3", "shape"))
    arg_ok = bool(arg_clues) or _measured_zero_arg(record)
    return total, linked, has_strong, arg_ok


def evaluate_all(index: dict, ordinal_map: dict, callsites=None,
                 exclude=DEFAULT_EXCLUDE):
    """Comprehensive linked evidence for EVERY export in the index.

    One entry per export: current tier, prototype, the linked
    neighbours (callers, callees, ret-forwarders, PE forwarders,
    family/twin members), the linked evidence per neighbour, the
    clue weights, and the promotion status (promote / near_miss /
    blocked / insufficient / already_usable) with the blocking
    guards. Also returns the coverage summary, the guard analysis
    and the relaxation counterfactuals, so the round-3 consumer
    can use this one file for all 7,553 targets. The promotion
    rule is identical to evaluate(); the candidate set must match
    it exactly (pinned by test).
    """
    family_index = build_family_index(index)
    stem_groups = build_stem_groups(index)
    by_name = defaultdict(list)
    for (mod2, name2), other in index.items():
        by_name[name2].append((mod2, other))
    callers = _callers_of(index, ordinal_map, callsites) \
        if callsites else {}
    ret_forwarders = build_ret_forwarders(index, ordinal_map)
    pe_forwarders = build_pe_forwarders(index, ordinal_map)
    base = Counter(r["sig_confidence"] for r in index.values())
    entries = []
    by_tier_status = defaultdict(Counter)
    link_buckets = Counter()
    coverage = Counter()
    for key in sorted(index):
        module, name = key
        record = index[key]
        tier = record["sig_confidence"]
        l1, conflict = l1_type_clues(record)
        l2 = l2_clues(key, record, index, ordinal_map)
        l3 = l3_clue(key, record, index, family_index, by_name)
        total, linked, has_strong, arg_ok = _clue_summary(
            record, l1, l2, l3)
        status, blocked_by = _decide_promotion(
            tier, total, linked, has_strong, arg_ok, conflict,
            _has_dispute(record), key in exclude)
        neighbours = link_neighbours(
            key, record, index, ordinal_map, callers,
            ret_forwarders, pe_forwarders, family_index,
            stem_groups, by_name, l2)
        n_links = neighbours["n_links"]
        if n_links == 0:
            link_buckets["0"] += 1
        elif n_links == 1:
            link_buckets["1"] += 1
        elif n_links <= 3:
            link_buckets["2-3"] += 1
        elif n_links <= 5:
            link_buckets["4-5"] += 1
        elif n_links <= 10:
            link_buckets["6-10"] += 1
        elif n_links <= 20:
            link_buckets["11-20"] += 1
        else:
            link_buckets["21+"] += 1
        coverage["any_link"] += 1 if n_links > 0 else 0
        coverage["caller"] += 1 if neighbours["n_caller_sites"] > 0 else 0
        coverage["named_caller"] += 1 \
            if neighbours["n_callers_named"] > 0 else 0
        coverage["callee"] += 1 if neighbours["callees"] else 0
        coverage["ret_forwarder"] += 1 \
            if neighbours["ret_forwarders"] else 0
        coverage["pe_forwarder"] += 1 \
            if neighbours["pe_forwarders"] or neighbours["pe_forwards_to"] else 0
        coverage["twin"] += 1 if neighbours["n_twins"] > 0 else 0
        coverage["family_member"] += 1 \
            if neighbours["family"]["n_members"] > 1 else 0
        coverage["solid_family"] += 1 \
            if neighbours["family"]["solid"] else 0
        coverage["linked_clue"] += 1 if linked > 0 else 0
        coverage["any_clue"] += 1 if total > 0 else 0
        coverage["no_evidence"] += 1 \
            if not record.get("sig_evidence") else 0
        by_tier_status[tier][status] += 1
        entry = {
            "module": module, "export": name,
            "current_tier": tier,
            "proposed_tier": PROMOTE_TO if status == "promote"
                             else None,
            "status": status,
            "prototype": record.get("prototype"),
            # Round-6 (P1/P5) annotations: advisory only, they do
            # not change the promotion outcome decided above.
            "tools_disqualified": wrapper_disqualifies_tools(record),
            "single_callsite_only": single_callsite_only(record),
            "clue_weight_total": total,
            "clue_weight_l1": sum(l1.values()),
            "clue_weight_l2": sum(c["weight"] for c in l2),
            "clue_weight_l3": l3["weight"] if l3 else 0.0,
            "linked_clue_weight": linked,
            "layers": {
                "1": [{"aspect": a, "kind": k, "weight": w}
                      for (a, k), w in sorted(l1.items())],
                "2": l2,
                "3": [l3] if l3 else [],
                "4": ARCHIVE_LAYER_NOTE,
            },
            "neighbours": neighbours,
            "n_links": n_links,
            "blocked_by": blocked_by,
            "reason": (
                "linked evidence is decisive: "
                f"{total:.1f} clue-weight" if status == "promote"
                else "already medium/high; linked evidence recorded "
                     "for the joint model, no promotion applies"
                     if status == "already_usable"
                else f"blocked by: {', '.join(blocked_by)}"
                     if blocked_by
                     else "no linked clue reaches the promotion "
                          "threshold"),
        }
        entries.append(entry)
    promoted = [e for e in entries if e["status"] == "promote"]
    usable_before = base["high"] + base["medium"]
    total_records = sum(base.values())
    return {
        "engine": "linked v2 (round 3, comprehensive)",
        "base_tiers": dict(base),
        "base_usable": usable_before,
        "base_total": total_records,
        "base_usable_share": (usable_before / total_records
                              if total_records else 0.0),
        "promoted": len(promoted),
        "usable_after": usable_before + len(promoted),
        "usable_share_after": ((usable_before + len(promoted))
                               / total_records if total_records else 0.0),
        "layers": {
            "1": "per-export evidence, scored as type clues",
            "2": "cross-export propagation over call edges",
            "3": "family / pattern (same-module stem family, "
                 "same-name twin)",
            "4": ARCHIVE_LAYER_NOTE,
        },
        "summary": {
            "by_tier_status": {t: dict(c)
                               for t, c in by_tier_status.items()},
            "link_count_distribution": dict(link_buckets),
            "coverage": dict(coverage),
            "n_entries": len(entries),
        },
        "guard_analysis": guard_analysis(
            index, ordinal_map, family_index, by_name, stem_groups),
        "relaxation_counterfactuals": relaxation_counterfactuals(
            index, ordinal_map, family_index, by_name),
        "entries": entries,
    }


def _guard_reason_bucket(reason: str) -> str:
    """Bucket a shape-guard refusal for counting."""
    if reason is None:
        return "passes"
    if "argument count" in reason:
        return "argc_mismatch"
    if reason.startswith("return "):
        return "ret_mismatch"
    if "strong layer-1 return" in reason:
        return "ret_mismatch_l1"
    if "zero arguments" in reason:
        return "zero_arg_with_arg_evidence"
    return "other"


def guard_analysis(index: dict, ordinal_map: dict,
                   family_index: dict | None = None,
                   by_name: dict | None = None,
                   stem_groups: dict | None = None):
    """Why the strict guards block most targets, counted precisely.

    Two views: (a) primary-guard counts over the 2,110
    promotion-eligible (low/none) records, in the guard order
    evaluate() applies, so the counts add up; (b) any-guard
    counts, where a record can fail several guards at once, plus
    pair-level breakdowns of the layer-2 / layer-3 refusals
    (twin pairs, family solidity, return-forward targets). All
    counts are measured on the real index, not estimated.
    """
    if family_index is None:
        family_index = build_family_index(index)
    if stem_groups is None:
        stem_groups = build_stem_groups(index)
    if by_name is None:
        by_name = defaultdict(list)
        for (mod2, name2), other in index.items():
            by_name[name2].append((mod2, other))
    eligible = {k: r for k, r in index.items()
                if r["sig_confidence"] in ("low", "none")}
    primary = Counter()
    any_guard = Counter()
    twin_pairs = Counter()
    family_stats = Counter()
    retfwd_stats = Counter()
    for key, record in eligible.items():
        l1, conflict = l1_type_clues(record)
        l2 = l2_clues(key, record, index, ordinal_map)
        l3 = l3_clue(key, record, index, family_index, by_name)
        total, linked, has_strong, arg_ok = _clue_summary(
            record, l1, l2, l3)
        status, blocked_by = _decide_promotion(
            record["sig_confidence"], total, linked, has_strong,
            arg_ok, conflict, _has_dispute(record),
            key in DEFAULT_EXCLUDE)
        if status == "promote":
            primary["promote"] += 1
        elif key in DEFAULT_EXCLUDE:
            primary["excluded"] += 1
        elif _has_dispute(record):
            primary["disputed"] += 1
        elif conflict:
            primary["l1_conflict"] += 1
        elif total >= MIN_TOTAL_WEIGHT:
            primary["weight_reached_but_guarded"] += 1
        elif total >= 1.5 and linked > 0:
            primary["near_miss_1.5"] += 1
        else:
            primary["insufficient_below_1.5_or_no_link"] += 1
        for guard in blocked_by:
            any_guard[guard] += 1
        if not record.get("sig_evidence"):
            any_guard["no_evidence_at_all"] += 1
        if not any(e.startswith("ir:") for e in
                   record.get("sig_evidence", [])):
            any_guard["no_ir_evidence"] += 1
        # Twin pairs: every (record, medium/high twin) pair.
        module, name = key
        for mod2, other in by_name.get(name, []):
            if mod2 == module:
                continue
            if other["sig_confidence"] not in ("medium", "high"):
                twin_pairs["twin_low_or_none"] += 1
                continue
            if not _twin_usable(other):
                twin_pairs["twin_name_matched_only"] += 1
                continue
            tret, ttypes = _proto_parts(other.get("prototype"))
            reason = _shape_guard_reason(
                record, _dword_count(ttypes), tret, l1)
            twin_pairs[_guard_reason_bucket(reason)] += 1
        # Family solidity for this record's stem group.
        stem = _stem_of(name)
        assessment = _family_assessment(
            stem_groups.get((module, stem), []))
        if assessment["n_members"] < 4:
            family_stats["stem_group_lt_4"] += 1
        elif not assessment["solid"]:
            reason = assessment["reason"] or ""
            if "medium/high" in reason:
                family_stats["not_solid_too_few_known"] += 1
            elif "share the most common shape" in reason:
                family_stats["not_solid_shape_agreement"] += 1
            else:
                family_stats["not_solid_other"] += 1
        else:
            (shape_argc, _t, shape_ret) = assessment["shape"]
            reason = _shape_guard_reason(record, shape_argc,
                                         shape_ret, l1)
            family_stats["solid_" +
                         _guard_reason_bucket(reason)] += 1
        # Return-forward targets for this record.
        for target_str, pure in _ret_written_calls(record):
            target = resolve_target(target_str, ordinal_map)
            if not pure:
                retfwd_stats["mixed_retval_writers"] += 1
            elif not target or target not in index:
                retfwd_stats["target_unresolved_or_outside_set"] += 1
            elif index[target]["sig_confidence"] in ("medium", "high"):
                if any(c["kind"] == "ret-fwd" for c in l2):
                    retfwd_stats["pure_forward_counted"] += 1
                else:
                    retfwd_stats["pure_forward_dropped_by_"
                                 "type_compat"] += 1
            elif index[target]["sig_confidence"] == "low":
                retfwd_stats["pure_forward_to_low_target"] += 1
            else:
                retfwd_stats["pure_forward_to_none_target"] += 1
    return {
        "eligible_low_none": len(eligible),
        "primary_guard_counts": dict(primary),
        "any_guard_counts": dict(any_guard),
        "twin_pair_counts": dict(twin_pairs),
        "family_counts": dict(family_stats),
        "ret_forward_counts": dict(retfwd_stats),
        "note": "primary counts add up to the eligible total; "
                "any-guard counts overlap (one record can fail "
                "several guards). Twin-pair counts are per "
                "(record, twin) pair, not per record.",
    }


def relaxation_counterfactuals(index: dict, ordinal_map: dict,
                               family_index: dict | None = None,
                               by_name: dict | None = None):
    """Measure what relaxing each guard would buy -- without doing it.

    Each counterfactual re-runs the promotion decision with ONE
    guard relaxed and reports how many additional low/none
    records would promote, with their names. The relaxations are
    NOT applied: the verdict for each is justified by the
    underlying mechanism (ARM ABI, CE conventions, general code
    patterns), and a relaxation that would only fit this image's
    data -- or that double-counts one observation as two -- is
    marked as overfitting / unjustified and left as a proposal
    for round 4 at most. The promotion rule in evaluate() and
    evaluate_all() is unchanged by this function.
    """
    if family_index is None:
        family_index = build_family_index(index)
    if by_name is None:
        by_name = defaultdict(list)
        for (mod2, name2), other in index.items():
            by_name[name2].append((mod2, other))
    eligible = [(k, r) for k, r in sorted(index.items())
                if r["sig_confidence"] in ("low", "none")]
    base_promoted = set()
    base_data = {}
    for key, record in eligible:
        l1, conflict = l1_type_clues(record)
        l2 = l2_clues(key, record, index, ordinal_map)
        l3 = l3_clue(key, record, index, family_index, by_name)
        total, linked, has_strong, arg_ok = _clue_summary(
            record, l1, l2, l3)
        base_data[key] = (total, linked, has_strong, arg_ok,
                          conflict, _has_dispute(record),
                          key in DEFAULT_EXCLUDE)
        status, _ = _decide_promotion(
            record["sig_confidence"], total, linked, has_strong,
            arg_ok, conflict, _has_dispute(record),
            key in DEFAULT_EXCLUDE)
        if status == "promote":
            base_promoted.add(key)

    def _extra_promoted(decide_fn):
        extra = []
        for key, record in eligible:
            if key in base_promoted:
                continue
            if decide_fn(key, record):
                extra.append(f"{key[0]}!{key[1]}")
        return extra

    def _decide_with(key, record, total=None, linked=None,
                     has_strong=None, arg_ok=None, **overrides):
        (b_total, b_linked, b_strong, b_arg, conflict, dispute,
         excluded) = base_data[key]
        status, _ = _decide_promotion(
            record["sig_confidence"],
            b_total if total is None else total,
            b_linked if linked is None else linked,
            b_strong if has_strong is None else has_strong,
            b_arg if arg_ok is None else arg_ok,
            conflict, dispute, excluded, **overrides)
        return status == "promote"

    out = []
    # CF1: drop the decisiveness rule (allow layer-1-only >= 2.0).
    extra = _extra_promoted(
        lambda k, r: _decide_with(k, r, require_linked=False,
                                  require_decisive=False))
    out.append({
        "id": "CF1-drop-decisive",
        "change": "promote on total >= 2.0 even when the linked "
                  "clues are not decisive (layer-1 alone reaches "
                  "2.0, or no linked clue at all)",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "verdict": "reject",
        "assessment": "The 5 records this would add have no linked "
                      "clue at all: promotion would be a re-grade "
                      "of layer-1 evidence the earlier passes "
                      "already judged low, not joint inference. "
                      "No new observation supports them, so this "
                      "is not a relaxation of a linkage guard -- "
                      "it abandons the linked engine's purpose.",
    })
    # CF2: caller-arg as a strong clue (1.0 instead of 0.5).
    extra = []
    for key, record in eligible:
        if key in base_promoted:
            continue
        l1, conflict = l1_type_clues(record)
        l2 = l2_clues(key, record, index, ordinal_map,
                      caller_arg_weight=1.0)
        l3 = l3_clue(key, record, index, family_index, by_name)
        total, linked, has_strong, arg_ok = _clue_summary(
            record, l1, l2, l3)
        status, _ = _decide_promotion(
            record["sig_confidence"], total, linked, has_strong,
            arg_ok, conflict, _has_dispute(record),
            key in DEFAULT_EXCLUDE)
        if status == "promote":
            extra.append(f"{key[0]}!{key[1]}")
    out.append({
        "id": "CF2-caller-arg-strong",
        "change": "caller-arg passthrough counts 1.0 (strong) "
                  "instead of 0.5 (weak, capped per record)",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "verdict": "reject",
        "assessment": "Caller-arg positions come from the same "
                      "call sites, so they are one observation, "
                      "not several; and a caller passing its own "
                      "parameter says only that the argument is "
                      "externally supplied, not what type it is. "
                      "An earlier draft counted caller-arg per "
                      "position and over-promoted by 2x. Raising "
                      "its weight repeats that defect at half "
                      "strength.",
    })
    # CF3: forward-target family (functions forwarding to the same
    # known export share a shape).
    groups = defaultdict(list)
    for key, record in eligible:
        if key in base_promoted:
            continue
        (total, linked, has_strong, arg_ok, conflict, dispute,
         excluded) = base_data[key]
        if total != 1.5 or linked <= 0:
            continue
        l2 = l2_clues(key, record, index, ordinal_map)
        targets = [c["detail"] for c in l2 if c["kind"] == "ret-fwd"]
        if targets and any(c["kind"] == "caller-arg" for c in l2):
            groups[targets[0]].append(key)
    extra = []
    fwd_groups = {}
    for target, members in groups.items():
        if len(members) >= 3:
            fwd_groups[target] = [f"{m[0]}!{m[1]}" for m in members]
            extra.extend(fwd_groups[target])
    out.append({
        "id": "CF3-forward-target-family",
        "change": "functions forwarding to the same known export "
                  "(same ret-fwd target, >= 3 wrappers) count as a "
                  "family and gain +0.5 layer-3",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "forward_target_groups": fwd_groups,
        "verdict": "proposal for round 4 (needs new data, not "
                   "implemented)",
        "assessment": "The groups are real (NDIS spinlock / "
                      "read-write-lock wrappers forwarding to "
                      "Enter/Leave/Initialize/DeleteCriticalSection; "
                      "WSACloseEvent wrappers forwarding to "
                      "CloseHandle), and the mechanism is general "
                      "(one interface, one wrapper shape). But the "
                      "only evidence the family would add is the "
                      "return-forward the record already counts "
                      "as layer 2: the family membership is "
                      "derived from the same observation, so "
                      "counting it again double-counts. It becomes "
                      "independent evidence only when per-site "
                      "arg-setup data shows the wrapper argument "
                      "passing through to the callee argument -- "
                      "data that exists for only 225 gap targets "
                      "today. Implement in round 4 only if that "
                      "data is produced for all targets.",
    })
    # CF4: twin/family shape guard ignores argument counts.
    extra = []
    for key, record in eligible:
        if key in base_promoted:
            continue
        l1, conflict = l1_type_clues(record)
        l2 = l2_clues(key, record, index, ordinal_map)
        l3 = l3_clue(key, record, index, family_index, by_name,
                     ignore_argc=True)
        total, linked, has_strong, arg_ok = _clue_summary(
            record, l1, l2, l3)
        status, _ = _decide_promotion(
            record["sig_confidence"], total, linked, has_strong,
            arg_ok, conflict, _has_dispute(record),
            key in DEFAULT_EXCLUDE)
        if status == "promote":
            extra.append(f"{key[0]}!{key[1]}")
    out.append({
        "id": "CF4-ignore-argc-in-shape-guard",
        "change": "layer-3 shape transfer ignores argument-count "
                  "mismatch (measured / prototype argc vs shape)",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "verdict": "reject",
        "assessment": "An argument-count mismatch is a direct "
                      "contradiction, not a strictness artefact: "
                      "the record's own measured prologue or "
                      "agreeing call sites say N arguments while "
                      "the twin/family says M. The inet_ntoa case "
                      "shows why: the current prototype claims 4 "
                      "arguments while the linked evidence says 1 "
                      "-- that is a re-derivation problem, and "
                      "promoting through the contradiction would "
                      "certify a prototype the engine's own "
                      "evidence disputes. Overfitting to this "
                      "image if relaxed.",
    })
    # CF5: looser family thresholds (>= 3 members, >= 2 known,
    # >= 50% agreement).
    relaxed_families = build_family_index(
        index, min_members=3, min_known=2, min_agree=2,
        min_agree_frac=0.5)
    extra = []
    for key, record in eligible:
        if key in base_promoted:
            continue
        l1, conflict = l1_type_clues(record)
        l2 = l2_clues(key, record, index, ordinal_map)
        l3 = l3_clue(key, record, index, relaxed_families, by_name)
        total, linked, has_strong, arg_ok = _clue_summary(
            record, l1, l2, l3)
        status, _ = _decide_promotion(
            record["sig_confidence"], total, linked, has_strong,
            arg_ok, conflict, _has_dispute(record),
            key in DEFAULT_EXCLUDE)
        if status == "promote":
            extra.append(f"{key[0]}!{key[1]}")
    out.append({
        "id": "CF5-looser-family-thresholds",
        "change": "solid family needs >= 3 members, >= 2 known, "
                  ">= 2 (>= 50%) sharing a shape, instead of "
                  ">= 4 / >= 3 / >= 3 (>= 60%)",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "verdict": "reject",
        "assessment": "Two known members agreeing is barely a "
                      "pattern: with only two witnesses a shared "
                      "shape is as likely to be coincidence (both "
                      "DWORD-only placeholders) as a real "
                      "interface. The thresholds exist to separate "
                      "a pattern from a coincidence; loosening "
                      "them buys few promotions at the cost of "
                      "certifying coincidences. No mechanism "
                      "justifies the looser cut.",
    })
    # CF6: return-forward to a low target counts.
    extra = []
    for key, record in eligible:
        if key in base_promoted:
            continue
        l1, conflict = l1_type_clues(record)
        l2 = l2_clues(key, record, index, ordinal_map,
                      allow_low_target=True)
        l3 = l3_clue(key, record, index, family_index, by_name)
        total, linked, has_strong, arg_ok = _clue_summary(
            record, l1, l2, l3)
        status, _ = _decide_promotion(
            record["sig_confidence"], total, linked, has_strong,
            arg_ok, conflict, _has_dispute(record),
            key in DEFAULT_EXCLUDE)
        if status == "promote":
            extra.append(f"{key[0]}!{key[1]}")
    out.append({
        "id": "CF6-retfwd-to-low-target",
        "change": "a pure return-forward to a low-tier export "
                  "counts as a strong layer-2 clue",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "verdict": "reject",
        "assessment": "A low target's return type is itself "
                      "unproven (usually a DWORD placeholder), so "
                      "lending it would propagate a guess: the "
                      "wrapper's promoted type would rest on a "
                      "type nobody has established. Joint "
                      "inference needs at least one anchored end.",
    })
    # CF7: return-only waived when >= 1 noargc call site exists.
    extra = []
    for key, record in eligible:
        if key in base_promoted:
            continue
        (total, linked, has_strong, _arg, conflict, dispute,
         excluded) = base_data[key]
        has_noargc = any(
            re.match(r"callsites:\d+-noargc$", e)
            for e in record.get("sig_evidence", []))
        status, _ = _decide_promotion(
            record["sig_confidence"], total, linked, has_strong,
            has_noargc, conflict, dispute, excluded)
        if status == "promote":
            extra.append(f"{key[0]}!{key[1]}")
    out.append({
        "id": "CF7-return-only-waived-on-noargc",
        "change": "the argument-evidence rule is waived when the "
                  "record has >= 1 callsites:N-noargc site "
                  "(instead of a measured 0-arg prologue)",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "verdict": "proposal for round 4 (needs stronger argc "
                   "evidence, not implemented)",
        "assessment": "One noargc site is a single caller's "
                      "setup, not a measurement of the callee: a "
                      "caller can pass arguments in registers the "
                      "site analysis does not attribute, and a "
                      "single site is within noise. The affected "
                      "record (WSACreateEvent, 2.5 clue-weight, "
                      "all of it about the return) is a genuine "
                      "re-derivation target: a measured prologue "
                      "or several agreeing call sites would close "
                      "it properly. Do not waive on one site.",
    })
    # CF8: drop the strong-clue requirement.
    extra = _extra_promoted(
        lambda k, r: _decide_with(k, r, require_strong=False))
    out.append({
        "id": "CF8-drop-strong-clue",
        "change": "promotion needs no strong (1.0) clue: four "
                  "weak 0.5 clues suffice",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "verdict": "reject",
        "assessment": "Weak clues are individually ambiguous "
                      "(a stored r0, a caller passing its own "
                      "parameter, an all-DWORD shape). Four of "
                      "them can still all point the same weak way "
                      "-- e.g. a wrapper that stores r0 and takes "
                      "a caller-supplied DWORD. The strong-clue "
                      "rule is what forces at least one observation "
                      "that pins a type down.",
    })
    # CF9: bare argument reads count as weak type clues.
    extra = []
    for key, record in eligible:
        if key in base_promoted:
            continue
        (total, linked, has_strong, arg_ok, conflict, dispute,
         excluded) = base_data[key]
        read_positions = {
            re.match(r"ir:function-dataflow-r(\d+)-read$", e).group(1)
            for e in record.get("sig_evidence", [])
            if re.match(r"ir:function-dataflow-r\d+-read$", e)
        }
        extra_weight = min(1.0, 0.5 * len(read_positions))
        total2 = total + extra_weight
        has_strong2 = has_strong or extra_weight >= 1.0
        arg_ok2 = arg_ok or bool(read_positions)
        status, _ = _decide_promotion(
            record["sig_confidence"], total2, linked, has_strong2,
            arg_ok2, conflict, dispute, excluded)
        if status == "promote":
            extra.append(f"{key[0]}!{key[1]}")
    out.append({
        "id": "CF9-bare-reads-as-clues",
        "change": "each distinct argument register the body reads "
                  "counts 0.5 weak layer-1 clue (capped at 1.0)",
        "would_promote_additional": len(extra),
        "exports": extra[:20],
        "verdict": "reject",
        "assessment": "Reading an argument says nothing about "
                      "its type: a pointer, an integer, a handle "
                      "and a boolean are all read the same way, "
                      "and a read can be a spill, a move, or dead "
                      "code the compiler left in. The IR "
                      "experiment's own grading counted reads and "
                      "still graded these records low; counting "
                      "them here would re-grade that evidence "
                      "without any new observation.",
    })
    return out


# ---------------------------------------------------------------------------
# Blind-spot landings (round 25, lever 2a) -- merge-stage entry point
# ---------------------------------------------------------------------------

def apply_blindspot(inference: dict, evidence: dict) -> dict:
    """Apply the three blind-spot mechanisms to ``inference`` in place.

    ``evidence`` (all of it derived at run time by the caller from
    the image with the tool's own parsers; nothing is baked in):

    - ``fpcrt_forwarder_rows``: ``[{source_module, name, forwarder}]``
      for the FPCRT forwarders of coredll.dll / k.coredll.dll;
    - ``data_export_rows``: ``[{module, name, ordinal, rva}]`` for
      EAT entries to classify, plus ``data_sections``:
      ``{module_lower: [{name, start, end, executable}]}``;
    - ``alias_groups``: ``[{module, rva, names}]`` for same-RVA
      export groups.

    Order matters: FPCRT renaming first (it changes record keys),
    then data reclassification, then alias adjudication (it reads
    the renamed prototypes). Returns a report dict with the three
    per-mechanism reports, the function-tier counts before/after
    (data records excluded from the "after" function counts), and
    ``tier_changes`` -- always empty: none of the three mechanisms
    changes a tier. Data reclassification moves records out of
    the function set (a category change, not a demotion) and alias
    unification rewrites prototypes at unchanged tiers.
    """
    evidence = evidence or {}
    before = _blindspot.count_functions(inference)
    name_map, map_conflicts = _blindspot.build_fpcrt_name_map(
        evidence.get("fpcrt_forwarder_rows", []))
    fpcrt_report = _blindspot.apply_fpcrt_names(inference, name_map)
    fpcrt_report["map_size"] = len(name_map)
    fpcrt_report["map_conflicts"] = map_conflicts
    data_rows = evidence.get("data_export_rows", [])
    data_sections = evidence.get("data_sections", {})
    classifications, unmapped = _blindspot.classify_data_exports(
        data_rows, data_sections)
    data_report = _blindspot.apply_data_reclassification(
        inference, classifications)
    data_report["unmapped_held"] = unmapped
    alias_report = _blindspot.apply_alias_adjudication(
        inference, evidence.get("alias_groups", []))
    after = _blindspot.count_functions(inference)
    return {
        "fpcrt": fpcrt_report,
        "data": data_report,
        "aliases": alias_report,
        "function_counts_before": dict(before),
        "function_counts_after": dict(after),
        "tier_changes": [],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _default_paths():
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    inference_dir = os.path.join(root, "work", "inference")
    final3 = os.path.join(inference_dir,
                          "inference-v4.1-v5-final3.json")
    final2 = os.path.join(inference_dir,
                          "inference-v4.1-v5-final2.json")
    inference = final3 if os.path.exists(final3) else final2
    return {
        "inference": inference,
        "ordinal_map": os.path.join(
            root, "work", "ir-experiment", "ordinal-map.json"),
        "callsites": os.path.join(
            root, "work", "ir-experiment", "callsites.json"),
        "out": os.path.join(inference_dir,
                            "round3-linked-candidates.json"),
        "all_out": os.path.join(
            inference_dir, "round3-linked-all.json"),
    }


def main(argv=None):
    """CLI: linked.py [--inference F] [--ordinal-map F]
    [--callsites F] [--out F] [--all-out F]
    [--exclude module:export ...]

    Writes both the v1 candidates file (--out) and the
    comprehensive all-target file (--all-out)."""
    defaults = _default_paths()
    parser = argparse.ArgumentParser(
        description="Linked (joint) inference: find promotion "
                    "candidates in a per-export inference file, and "
                    "record linked evidence for every export.")
    parser.add_argument("--inference", default=defaults["inference"])
    parser.add_argument("--ordinal-map", default=defaults["ordinal_map"])
    parser.add_argument("--callsites", default=defaults["callsites"])
    parser.add_argument("--out", default=defaults["out"])
    parser.add_argument("--all-out", default=defaults["all_out"])
    parser.add_argument("--exclude", action="append", default=[],
                        help="module:export to exclude (repeatable)")
    parser.add_argument("--blindspot-evidence", default=None,
                        help="JSON with fpcrt_forwarder_rows, "
                             "data_export_rows, data_sections and "
                             "alias_groups (round 25 lever 2a); when "
                             "given, the blind-spot mechanisms are "
                             "applied to a copy of the inference "
                             "file and written to --blindspot-out")
    parser.add_argument("--blindspot-out", default=None,
                        help="output path for the blind-spot "
                             "candidate inference file")
    args = parser.parse_args(argv)
    inference = load_inference(args.inference)
    ordinal_map = load_ordinal_map(args.ordinal_map)
    callsites = None
    if args.callsites and os.path.exists(args.callsites):
        callsites = load_callsites(args.callsites)
    exclude = set(DEFAULT_EXCLUDE)
    for item in args.exclude:
        module, _, name = item.partition(":")
        if module and name:
            exclude.add((module.lower(), name))
    index = build_index(inference)
    report = evaluate(index, ordinal_map, callsites, exclude)
    report["base_inference"] = os.path.basename(args.inference)
    report["base_inference_path"] = args.inference
    with open(args.out, "w") as f:
        json.dump(report, f, indent=1)
    print(f"base: {report['base_inference']} "
          f"usable {report['base_usable']}/{report['base_total']} "
          f"({report['base_usable_share']:.2%})")
    print(f"candidates: {len(report['candidates'])} "
          f"(usable after: {report['usable_after']}/"
          f"{report['base_total']} "
          f"({report['usable_share_after']:.2%}))")
    print(f"near misses: {len(report['near_misses'])}, "
          f"blocked: {len(report['blocked'])}")
    print(f"wrote {args.out}")
    all_report = evaluate_all(index, ordinal_map, callsites, exclude)
    all_report["base_inference"] = os.path.basename(args.inference)
    all_report["base_inference_path"] = args.inference
    with open(args.all_out, "w") as f:
        json.dump(all_report, f, indent=1)
    print(f"all-target entries: {len(all_report['entries'])} "
          f"(promote {all_report['promoted']}, "
          f"near misses "
          f"{all_report['summary']['by_tier_status'].get('low', {}).get('near_miss', 0) + all_report['summary']['by_tier_status'].get('none', {}).get('near_miss', 0)})")
    print(f"wrote {args.all_out}")
    if args.blindspot_evidence:
        import copy
        with open(args.blindspot_evidence) as f:
            blindspot_evidence = json.load(f)
        candidate = copy.deepcopy(inference)
        blindspot_report = apply_blindspot(candidate,
                                           blindspot_evidence)
        out_path = args.blindspot_out or os.path.join(
            os.path.dirname(args.out), "blindspot-candidate.json")
        with open(out_path, "w") as f:
            json.dump(candidate, f, indent=1)
        blindspot_report["candidate_path"] = out_path
        report_path = out_path + ".report.json"
        with open(report_path, "w") as f:
            json.dump(blindspot_report, f, indent=1)
        fpcrt = blindspot_report["fpcrt"]
        data = blindspot_report["data"]
        aliases = blindspot_report["aliases"]
        print(f"blind-spot: fpcrt renamed {len(fpcrt['renamed'])}, "
              f"prototype-fixed {len(fpcrt['prototype_fixed'])}, "
              f"data reclassified {len(data['reclassified'])}, "
              f"aliases reconciled {aliases['reconciled']} / "
              f"held {aliases['held']}")
        print(f"blind-spot candidate: {out_path}")
        print(f"blind-spot report: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
