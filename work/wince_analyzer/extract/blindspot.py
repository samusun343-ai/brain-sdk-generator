"""Blind-spot landings -- round 25, lever 2a.

Three cheap, engine-level mechanisms for evidence the earlier
passes overlooked (measured 2026-12-08 in
``work/inference/blindspot-measure/``):

1. FPCRT ordinal-only names: ``fpcrt.dll`` / ``k.fpcrt.dll`` export
   94 ordinals each with no name (``Ordinal_960`` ... ``Ordinal_1053``
   in the inference file). The names are recoverable from the
   forwarder table of ``coredll.dll`` / ``k.coredll.dll``: every one
   of their 94 FPCRT forwarders is ``FPCRT.#<ordinal>`` under its
   own real name, so the forwarder's name IS the ordinal->name map.
   A name alone is not a signature clue, so this renames records
   but never changes a tier.
2. Data exports: an EAT entry whose target RVA lies in a
   non-executable section (``.data`` here) is a DATA export, not a
   function. The per-export engine decoded the bytes at the RVA as
   code anyway (prologue / IR-dataflow tags on data bytes), so 49
   records -- low 44, medium 5 -- were filed as functions. Section
   membership is a linker fact and outranks code-shaped readings
   of data bytes. Reclassified records leave the function set:
   they keep their old confidence value for audit but gain
   ``export_kind: "data"`` and must no longer be counted as
   low/medium functions, nor emitted as function prototypes.
3. Alias adjudication: several names in one module share one RVA
   (one function, several EAT names) but were filed with different
   prototype shapes. Same RVA = same function, so the group gets
   one canonical shape, reconciled by device evidence; genuine
   conflicts are HELD with reasons, never silently picked.

CLEAN-SOURCE RULE (same as linked.py): this module contains
analysis logic only. No export lists, names, hashes or binary
fragments from any device image are baked in, and no external
reference data is loaded: every input (forwarder rows, section
maps, export rows, alias groups) is passed in at run time by the
caller, which derives it from the image with the tool's own
parsers. All fixtures in the tests are synthetic.

Representation contract (data exports; the generator side is NOT
implemented here -- ``sdk/generate.py`` is owned by another
worker -- this is the contract it must honour):

- A function record is ``export_kind: "function"`` (the field may
  be absent, which means ``"function"``).
- A data record carries ``export_kind: "data"``,
  ``data_section: "<section name>"`` (e.g. ``".data"``) and
  ``data_declaration: "extern unsigned char <name>[];"``. The
  element type / size is NOT known from section evidence alone,
  so the declaration is deliberately an incomplete array of
  ``unsigned char``: it compiles, takes no stance on the element
  type, and marks the export as data. A later size/type pass
  (relocation / dereference analysis) may refine it.
- The old function-shaped ``prototype`` is KEPT on a data record
  for audit and loader compatibility, with evidence tag
  ``section:data`` recording why it is superseded. The generator
  must NOT emit it as a function prototype for a data record.
- Usable-rate counting counts only records with
  ``export_kind != "data"``.
"""

from __future__ import annotations

import re
from collections import Counter

from wince_analyzer.extract.infer import parse_prototype

__all__ = [
    "apply_alias_adjudication",
    "apply_data_reclassification",
    "apply_fpcrt_names",
    "build_fpcrt_name_map",
    "classify_data_exports",
    "count_functions",
    "is_placeholder_prototype",
    "rename_prototype_name",
    "section_of",
]

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_TIER_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}

# A prototype is the per-export engine's "unknown" placeholder when
# it is the default void-pointer / void shape. Such a shape carries
# no measured arity: it is what the engine writes when it knows
# nothing, so in an alias group it must never vote against a
# measured shape.
_PLACEHOLDER_RETURNS = {"void *", "void"}


def _strip_semi(proto: str) -> str:
    proto = (proto or "").strip()
    return proto[:-1] if proto.endswith(";") else proto


def _proto_parts(proto: str):
    """(return_type, [param types], argc) or (None, [], None)."""
    return parse_prototype(_strip_semi(proto))


def rename_prototype_name(prototype: str, new_name: str) -> str:
    """Return ``prototype`` with its function-name token replaced.

    Mirrors the name-token rule of ``infer.parse_prototype`` (the
    ``*`` glued to the name belongs to the return type, e.g.
    ``void *Ordinal_1002(void);`` -> ret ``void *``). The trailing
    semicolon and the parameter list are preserved verbatim.
    Returns the input unchanged when it cannot be parsed.
    """
    proto = (prototype or "").strip()
    had_semi = proto.endswith(";")
    m = re.match(r"\s*(.+?)\s+(\*?\w+)\s*\((.*)\)\s*;?\s*$", proto, re.S)
    if not m:
        return prototype
    ret = re.sub(r"\s+", " ", m.group(1).strip())
    name_token = m.group(2)
    inner = m.group(3)
    if name_token.startswith("*"):
        ret = (ret + " *").strip()
    # File convention: the '*' glues to the name (``void *Name``)
    # and to the type in arguments (``void* a0``).
    if ret.endswith("*"):
        out = "%s%s(%s)" % (ret, new_name, inner)
    else:
        out = "%s %s(%s)" % (ret, new_name, inner)
    return out + ";" if had_semi else out


def _measured_argc_tags(evidence) -> bool:
    """True when the evidence measures an argument count.

    Tags that record a measured arity (as opposed to a call site
    that gave no count, ``callsites:N-noargc``): a prologue count,
    agreeing call sites, or a mechanism that sealed the count.
    """
    for tag in evidence or []:
        if tag.startswith("owncode:prologue-"):
            return True
        if re.match(r"^(nand:)?callsites:\d+-agree$", tag):
            return True
        if tag.startswith("r6:mechanism:p6-sealed-"):
            return True
    return False


def is_placeholder_prototype(record: dict) -> bool:
    """True when the record's prototype is the unknown placeholder.

    The placeholder is ``void *Name(void);`` (or ``void Name(void);``)
    with no measured-arity evidence. A real zero-argument function
    carries a measured count (prologue-0args / agreeing call sites /
    a sealing mechanism) and is NOT a placeholder.
    """
    proto = (record or {}).get("prototype") or ""
    ret, _types, argc = _proto_parts(proto)
    if ret not in _PLACEHOLDER_RETURNS or argc != 0:
        return False
    return not _measured_argc_tags(record.get("sig_evidence", []))


def count_functions(inference: dict) -> Counter:
    """Tier counts over FUNCTION records only (data excluded).

    ``export_kind == "data"`` records are not functions and are
    not counted in any tier. Returns a Counter with keys high /
    medium / low / none plus ``"data"`` (excluded records) and
    ``"total"`` (all records).
    """
    out: Counter = Counter()
    for _module, exports in (inference or {}).items():
        for _name, record in exports.items():
            out["total"] += 1
            if (record or {}).get("export_kind") == "data":
                out["data"] += 1
                continue
            out[(record or {}).get("sig_confidence", "none")] += 1
    return out


# ---------------------------------------------------------------------------
# 1. FPCRT ordinal-only names (forwarder-table-driven)
# ---------------------------------------------------------------------------

_FORWARDER_RE = re.compile(r"^([^.]+)\.#(\d+)$")


def build_fpcrt_name_map(forwarder_rows):
    """Ordinal -> name from PE forwarder rows.

    ``forwarder_rows`` is an iterable of mappings (or 3-tuples)
    with ``source_module`` / ``name`` / ``forwarder`` -- e.g. one
    row per export of ``coredll.dll`` / ``k.coredll.dll`` whose
    forwarder target is ``FPCRT.#<ordinal>``. The forwarder's own
    name gives the ordinal's name: the target module's export at
    that ordinal has no name of its own, so the name can only come
    from here.

    Returns ``(name_map, conflicts)`` where ``name_map`` is
    ``{ordinal: name}`` and ``conflicts`` is a list of
    ``{ordinal, names, sources}`` for ordinals on which the
    sources disagree. A conflicted ordinal is HELD: it is left
    out of the map entirely, never resolved by majority vote,
    because two loader-visible tables disagreeing about one
    ordinal means the image itself is ambiguous there.
    Rows whose target is not an ``FPCRT.#<ordinal>`` forwarder are
    ignored (other forwarders carry no ordinal-name information).
    """
    votes: dict[int, dict[str, set[str]]] = {}
    for row in forwarder_rows or []:
        if isinstance(row, dict):
            source = row.get("source_module", "")
            name = row.get("name", "")
            target = row.get("forwarder", "")
        else:
            source, name, target = row
        if not name or not target:
            continue
        m = _FORWARDER_RE.match((target or "").strip())
        if not m:
            continue
        if m.group(1).upper() != "FPCRT":
            continue
        try:
            ordinal = int(m.group(2))
        except ValueError:
            continue
        votes.setdefault(ordinal, {}).setdefault(name, set()).add(source)
    name_map: dict[int, str] = {}
    conflicts = []
    for ordinal in sorted(votes):
        names = votes[ordinal]
        if len(names) == 1:
            name_map[ordinal] = next(iter(names))
        else:
            conflicts.append({
                "ordinal": ordinal,
                "names": sorted(names),
                "sources": {n: sorted(s) for n, s in names.items()},
            })
    return name_map, conflicts


def _forwarder_tag_target(record: dict):
    """The ``forwarder:...`` evidence tag's target, or None."""
    for tag in (record or {}).get("sig_evidence", []):
        if tag.startswith("forwarder:"):
            return tag[len("forwarder:"):]
    return None


def apply_fpcrt_names(inference: dict, name_map,
                      target_modules=("fpcrt.dll", "k.fpcrt.dll"),
                      source_modules=("coredll.dll", "k.coredll.dll")):
    """Rename ordinal-only FPCRT records from the forwarder map.

    Two effects, both name-only (tiers never change: a name is not
    a signature clue):

    a. In each target module, a record keyed ``Ordinal_<n>`` is
       renamed to ``name_map[n]`` and its prototype's name token
       is rewritten to match. Skipped (held) when the ordinal is
       not in the map or the destination key already exists.
    b. In each source module, a forwarder record whose prototype
       still carries the ``Ordinal_<n>`` token (the pipeline
       resolved the forwarder's signature from its target, so the
       token is the target's placeholder key) has the token
       rewritten to the record's own key. The key itself is
       already the real name there.

    Returns a report dict: ``renamed`` (target-module key renames),
    ``prototype_fixed`` (source-module prototype-text fixes),
    ``held`` (ordinals skipped with reasons) and ``tier_changes``
    (always empty -- this mechanism never changes a tier).
    Each entry records module, ordinal, old/new keys and the
    before/after tier (identical by construction).
    """
    renamed = []
    prototype_fixed = []
    held = []
    for module in target_modules:
        exports = (inference or {}).get(module.lower(), {})
        for key in sorted(list(exports)):
            m = re.match(r"^Ordinal_(\d+)$", key)
            if not m:
                continue
            ordinal = int(m.group(1))
            record = exports[key]
            tier = record.get("sig_confidence", "none")
            if ordinal not in name_map:
                held.append({"module": module, "ordinal": ordinal,
                             "key": key, "tier": tier,
                             "reason": "ordinal not in forwarder map"})
                continue
            new_name = name_map[ordinal]
            if new_name in exports:
                held.append({"module": module, "ordinal": ordinal,
                             "key": key, "tier": tier,
                             "reason": "destination key %r already exists"
                                       % new_name})
                continue
            new_record = dict(record)
            new_record["prototype"] = rename_prototype_name(
                record.get("prototype", ""), new_name)
            evidence = list(record.get("sig_evidence", []))
            tag = "fpcrt:name-from-forwarder"
            if tag not in evidence:
                evidence.append(tag)
            new_record["sig_evidence"] = evidence
            del exports[key]
            exports[new_name] = new_record
            renamed.append({"module": module, "ordinal": ordinal,
                            "old_key": key, "new_key": new_name,
                            "tier_before": tier, "tier_after": tier,
                            "prototype_before": record.get("prototype"),
                            "prototype_after": new_record["prototype"]})
    for module in source_modules:
        exports = (inference or {}).get(module.lower(), {})
        for key in sorted(exports):
            record = exports[key]
            target = _forwarder_tag_target(record)
            if not target:
                continue
            m = _FORWARDER_RE.match(target.strip())
            if not m or m.group(1).upper() != "FPCRT":
                continue
            try:
                ordinal = int(m.group(2))
            except ValueError:
                continue
            proto = record.get("prototype", "")
            ret, _types, _argc = _proto_parts(proto)
            if ret is None:
                continue
            # The name token inside the prototype text.
            tm = re.match(r"\s*(.+?)\s+(\*?\w+)\s*\(.*\)\s*;?\s*$",
                          proto.strip(), re.S)
            if not tm:
                continue
            token = tm.group(2).lstrip("*")
            if token != "Ordinal_%d" % ordinal:
                continue
            if name_map.get(ordinal) != key:
                held.append({"module": module, "ordinal": ordinal,
                             "key": key, "tier": record.get("sig_confidence"),
                             "reason": "forwarder name %r does not match "
                                       "map name %r" % (
                                           key, name_map.get(ordinal))})
                continue
            new_record = dict(record)
            new_record["prototype"] = rename_prototype_name(proto, key)
            evidence = list(record.get("sig_evidence", []))
            tag = "fpcrt:prototype-name-fixed"
            if tag not in evidence:
                evidence.append(tag)
            new_record["sig_evidence"] = evidence
            exports[key] = new_record
            prototype_fixed.append({
                "module": module, "ordinal": ordinal, "key": key,
                "tier_before": record.get("sig_confidence"),
                "tier_after": record.get("sig_confidence"),
                "prototype_before": proto,
                "prototype_after": new_record["prototype"]})
    return {"renamed": renamed, "prototype_fixed": prototype_fixed,
            "held": held, "tier_changes": []}


# ---------------------------------------------------------------------------
# 2. Data exports (section-driven classification)
# ---------------------------------------------------------------------------

def section_of(rva: int, sections):
    """The section containing ``rva``, or None when unmapped.

    ``sections`` is an iterable of mappings with ``name``,
    ``start`` (RVA), ``end`` (RVA, exclusive) and ``executable``
    (bool). The span convention matches the PE section table:
    start <= rva < start + max(raw_size, virtual_size).
    """
    for section in sections or []:
        if section["start"] <= rva < section["end"]:
            return section
    return None


def classify_data_exports(export_rows, sections_by_module):
    """Classify export rows as code / data / unmapped by section.

    ``export_rows``: iterable of mappings with ``module``,
    ``name``, ``ordinal`` and ``rva`` (int). ``sections_by_module``:
    ``{module_lower: [section, ...]}`` as in :func:`section_of`.

    Returns ``(classifications, held)``. ``classifications`` holds
    one entry per row whose target lies in a NON-executable
    section -- a data export, with ``kind: "data"`` and the
    section name. Code targets and unmapped targets are not
    classified here: an unmapped target has no section evidence
    at all, so it is HELD (listed in ``held`` with its reason)
    rather than guessed.
    """
    classifications = []
    held = []
    for row in export_rows or []:
        module = (row.get("module") or "").lower()
        rva = row.get("rva")
        sections = (sections_by_module or {}).get(module, [])
        section = section_of(rva, sections) if rva is not None else None
        if section is None:
            held.append({**row, "reason": "target RVA not in any section"})
            continue
        if section.get("executable"):
            continue
        classifications.append({
            "module": row.get("module"), "name": row.get("name"),
            "ordinal": row.get("ordinal"), "rva": rva,
            "section": section.get("name"), "kind": "data",
        })
    return classifications, held


def apply_data_reclassification(inference: dict, classifications):
    """Reclassify data exports in place; return a change report.

    For each classification whose record exists in ``inference``,
    the record gains ``export_kind: "data"``,
    ``data_section`` and ``data_declaration`` (see the module
    docstring for the representation contract) plus the evidence
    tag ``section:data``. The old function-shaped ``prototype``
    is KEPT for audit / loader compatibility and must not be
    emitted as a function prototype. ``sig_confidence`` is kept
    verbatim (it records what the old function inference
    believed, now superseded) -- the counting change comes from
    ``export_kind``, not from editing tiers, so there are no
    demotions here, only category changes.

    Returns ``{"reclassified": [...], "missing": [...]}``;
    ``missing`` lists classifications with no record in the
    inference file (held, not invented).
    """
    reclassified = []
    missing = []
    for item in classifications or []:
        module = (item.get("module") or "").lower()
        name = item.get("name")
        exports = (inference or {}).get(module, {})
        record = exports.get(name)
        if record is None:
            missing.append({**item, "reason": "no record in inference"})
            continue
        tier = record.get("sig_confidence", "none")
        if record.get("export_kind") == "data":
            continue
        new_record = dict(record)
        new_record["export_kind"] = "data"
        new_record["data_section"] = item.get("section")
        new_record["data_declaration"] = (
            "extern unsigned char %s[];" % name)
        evidence = list(record.get("sig_evidence", []))
        if "section:data" not in evidence:
            evidence.append("section:data")
        new_record["sig_evidence"] = evidence
        exports[name] = new_record
        reclassified.append({
            "module": item.get("module"), "name": name,
            "ordinal": item.get("ordinal"), "rva": item.get("rva"),
            "section": item.get("section"),
            "tier_before": tier, "tier_after": tier,
            "prototype_before": record.get("prototype"),
            "data_declaration": new_record["data_declaration"],
        })
    return {"reclassified": reclassified, "missing": missing}


# ---------------------------------------------------------------------------
# 3. Alias adjudication (same RVA = same function)
# ---------------------------------------------------------------------------

# Pointer spellings without a literal ``*`` (generic C / Win32
# type names, not device data): LPVOID and its siblings are
# pointer types even though the token carries no asterisk.
_NAMED_POINTER_TYPES = frozenset({
    "LPVOID", "LPCVOID", "PVOID", "LPSTR", "LPWSTR", "LPCSTR",
    "LPCWSTR", "LPBYTE", "LPCBYTE", "LPTSTR", "LPCTSTR",
})


def _is_pointer_type(t) -> bool:
    if not t:
        return False
    return "*" in t or t in _NAMED_POINTER_TYPES
# device measurements count (owncode / callsites / retval / ir /
# nand); Ghidra tags are provenance, never corroboration (DESIGN.md
# SS6.3), and engine-type / source tags are not measurements.
def _pointer_evidence_for_arg(evidence, arg_index: int) -> bool:
    pats = (
        "ir:function-dataflow-r%d-deref" % arg_index,
        "ir:function-dataflow-r%d-nullcmp" % arg_index,
        "ir:context-caller-r%d-stackptr" % arg_index,
        "ir:context-caller-r%d-globalptr" % arg_index,
        "ir:context-dataflow-r%d-callarg" % arg_index,
    )
    for tag in evidence or []:
        for pat in pats:
            if tag == pat or tag.startswith(pat + ":"):
                return True
    return False


def _return_pointer_evidence(evidence) -> bool:
    for tag in evidence or []:
        if tag.startswith("ir:context-retuse-nullcmp"):
            return True
        if tag in ("retval:checked-null", "retval:stored"):
            return True
    return False


def _retval_written_concrete(evidence) -> bool:
    """True when the function is observed writing a return value.

    ``ir:function-retval-written:<writer>`` with a concrete writer
    (call / load / const) contradicts a ``void`` return. A writer
    of ``unknown`` alone does not.
    """
    for tag in evidence or []:
        if tag.startswith("ir:function-retval-written:"):
            writers = tag[len("ir:function-retval-written:"):]
            if any(w in ("call", "load", "const")
                   for w in writers.split(",")):
                return True
    return False


_WILDCARD_TYPES = {"DWORD", "void *", "void", None}


def _specificity(ret, types) -> int:
    """Number of non-wildcard types in a shape (reporting only)."""
    return sum(1 for t in [ret] + list(types or [])
               if t not in _WILDCARD_TYPES)


def _rebuild_prototype(ret, types, name) -> str:
    # File convention: the '*' glues to the name (``void *Name``)
    # and to the type in arguments (``void* a0``).
    head = "%s%s" % (ret, name) if ret.endswith("*") else "%s %s" % (
        ret, name)
    if not types:
        return "%s(void);" % head
    args = ", ".join("%s a%d" % (t.replace(" *", "*"), i)
                     for i, t in enumerate(types))
    return "%s(%s);" % (head, args)


def adjudicate_alias_group(group: dict) -> dict:
    """Adjudicate one same-RVA alias group.

    ``group``: ``{module, rva, members: [{name, prototype, tier,
    evidence, source}]}``. Returns a verdict dict:

    - ``status``: ``"agree"`` (no action), ``"reconciled"``
      (one canonical shape adopted by all members),
      ``"held"`` (genuine conflict; nothing changed).
    - ``canonical``: ``(ret, [types])`` when reconciled.
    - ``changes``: per-member ``{name, prototype_before,
      prototype_after, tier_before, tier_after}`` (tiers never
      change: unification adds no signature confidence).
    - ``reason`` / ``blocking``: why the group reconciled or held.

    Rules, in order:

    1. A placeholder member (``void *Name(void);`` with no
       measured arity) carries no shape and never votes; the
       measured members decide.
    2. Measured members whose shapes agree: no action.
    3. Measured members whose shapes differ in arity: HOLD --
       one function cannot have two arities, and the typo /
       ``_dummy`` name pattern is not evidence about arity.
    4. Arity agrees: reconcile aspect by aspect. A pointer type
       beats the ``DWORD`` wildcard at an argument position only
       when some member's device evidence shows that argument
       used as a pointer; otherwise the wildcard is kept (no
       false precision). A non-void return beats ``void`` only
       when some member is observed writing a return value; a
       pointer return beats ``DWORD`` only on pointer return-use
       evidence. ``BOOL`` beats ``DWORD`` as the more-determined
       return (both are 32-bit; the adoption is a rule
       application, recorded as such). Return pairs with no
       discriminating device evidence (``HRESULT`` vs ``int`` /
       ``DWORD``) HOLD the whole group: a half-reconciled
       prototype would mix evidence from two shapes.
    """
    members = list(group.get("members") or [])
    parsed = []
    for member in members:
        ret, types, argc = _proto_parts(member.get("prototype", ""))
        parsed.append({"member": member, "ret": ret,
                       "types": types or [], "argc": argc,
                       "placeholder": is_placeholder_prototype(member)})
    unparseable = [p for p in parsed if p["ret"] is None]
    if unparseable:
        return {"status": "held", "module": group.get("module"),
                "rva": group.get("rva"), "changes": [],
                "reason": "unparseable prototype for %s" % ", ".join(
                    p["member"].get("name", "?") for p in unparseable),
                "blocking": "unparseable-prototype"}
    measured = [p for p in parsed if not p["placeholder"]]
    placeholders = [p for p in parsed if p["placeholder"]]
    if not measured:
        return {"status": "agree", "module": group.get("module"),
                "rva": group.get("rva"), "changes": [],
                "reason": "all members are the unknown placeholder",
                "blocking": None}
    shapes = {(p["ret"], tuple(p["types"])) for p in measured}
    if len(shapes) == 1:
        if not placeholders:
            return {"status": "agree", "module": group.get("module"),
                    "rva": group.get("rva"), "changes": [],
                    "reason": "measured members agree",
                    "blocking": None}
        ret, types = next(iter(shapes))
        return _adopt(group, parsed, (ret, list(types)),
                      "placeholder member(s) adopt the measured shape")
    arities = {p["argc"] for p in measured}
    if len(arities) > 1:
        return {"status": "held", "module": group.get("module"),
                "rva": group.get("rva"), "changes": [],
                "reason": "measured arities disagree: %s" % (
                    ", ".join("%s=%d" % (p["member"].get("name"),
                                         p["argc"])
                              for p in measured),),
                "blocking": "arity-conflict"}
    argc = next(iter(arities))
    all_evidence = []
    for p in parsed:
        all_evidence.extend(p["member"].get("evidence", []) or [])
    # --- reconcile the return type ---
    rets = {p["ret"] for p in measured}
    if len(rets) == 1:
        canon_ret = next(iter(rets))
        ret_reason = "return agrees (%s)" % canon_ret
    else:
        canon_ret = None
        ret_reason = None
        if rets == {"void", "DWORD"} or rets <= {"void", "DWORD", "void *"}:
            nonvoid = [r for r in rets if r != "void"]
            if _retval_written_concrete(all_evidence):
                canon_ret = nonvoid[0] if len(nonvoid) == 1 else "DWORD"
                ret_reason = ("void loses: return value observed "
                              "written (%s)" % canon_ret)
        if canon_ret is None and rets == {"DWORD", "BOOL"}:
            canon_ret = "BOOL"
            ret_reason = ("BOOL is the more-determined 32-bit return "
                          "(DWORD is the wildcard)")
        if canon_ret is None and rets <= {"DWORD", "LPVOID", "void *"}:
            if _return_pointer_evidence(all_evidence):
                canon_ret = "LPVOID"
                ret_reason = ("return checked against NULL / stored: "
                              "pointer return")
        if canon_ret is None:
            return {"status": "held", "module": group.get("module"),
                    "rva": group.get("rva"), "changes": [],
                    "reason": "return types disagree with no "
                              "discriminating device evidence: %s" % (
                                  ", ".join(sorted(r or "?" for r in rets)),),
                    "blocking": "return-conflict"}
    # --- reconcile each argument position ---
    canon_types = []
    arg_reasons = []
    for i in range(argc):
        col = {p["types"][i] if i < len(p["types"]) else None
               for p in measured}
        if len(col) == 1:
            canon_types.append(next(iter(col)))
            continue
        ptr_types = [t for t in col if _is_pointer_type(t)]
        if len(ptr_types) == 1 and "DWORD" in col and len(col) == 2:
            ptr = ptr_types[0]
            if _pointer_evidence_for_arg(all_evidence, i):
                canon_types.append(ptr)
                arg_reasons.append(
                    "a%d: %s over DWORD (pointer use observed)" % (i, ptr))
            else:
                canon_types.append("DWORD")
                arg_reasons.append(
                    "a%d: DWORD kept (no pointer-use evidence for %s)"
                    % (i, ptr))
            continue
        if len(ptr_types) > 1:
            return {"status": "held", "module": group.get("module"),
                    "rva": group.get("rva"), "changes": [],
                    "reason": "argument %d has conflicting pointer "
                              "types: %s" % (i, ", ".join(sorted(col))),
                    "blocking": "arg-conflict"}
        return {"status": "held", "module": group.get("module"),
                "rva": group.get("rva"), "changes": [],
                "reason": "argument %d types disagree with no "
                          "reconciliation rule: %s" % (
                              i, ", ".join(sorted(t or "?" for t in col)),),
                "blocking": "arg-conflict"}
    reason_bits = [ret_reason] + arg_reasons
    if placeholders:
        reason_bits.append("placeholder member(s) adopt the shape")
    return _adopt(group, parsed, (canon_ret, canon_types),
                  "; ".join(b for b in reason_bits if b))


def _adopt(group, parsed, canonical, reason):
    canon_ret, canon_types = canonical
    changes = []
    for p in parsed:
        member = p["member"]
        name = member.get("name")
        before = member.get("prototype")
        # Compare shapes, not strings: the rebuild normalises
        # spacing (``void* a0`` vs ``void * a0``), which alone is
        # not a change.
        if p["ret"] == canon_ret and list(p["types"]) == list(canon_types):
            continue
        after = _rebuild_prototype(canon_ret, canon_types, name)
        changes.append({"name": name, "prototype_before": before,
                        "prototype_after": after,
                        "tier_before": member.get("tier"),
                        "tier_after": member.get("tier")})
    return {"status": "reconciled", "module": group.get("module"),
            "rva": group.get("rva"),
            "canonical": {"ret": canon_ret, "types": list(canon_types)},
            "specificity": _specificity(canon_ret, canon_types),
            "changes": changes, "reason": reason, "blocking": None}


def apply_alias_adjudication(inference: dict, groups):
    """Apply :func:`adjudicate_alias_group` to groups in place.

    ``groups``: iterable of ``{module, rva, members}`` as in
    :func:`adjudicate_alias_group` (members carry the prototypes /
    tiers / evidence as filed). For each reconciled group, every
    member whose prototype differs from the canonical shape gets
    its prototype rewritten (own name, canonical shape) and the
    tag ``alias:canonical-shape`` appended to its evidence. Held
    groups are untouched. Tiers never change.

    Returns ``{"verdicts": [...], "reconciled": n, "held": n,
    "agree": n}``; each verdict also records the member names.
    """
    verdicts = []
    for group in groups or []:
        module = (group.get("module") or "").lower()
        exports = (inference or {}).get(module, {})
        members = []
        for name in group.get("names", []):
            record = exports.get(name)
            if record is None:
                continue
            members.append({"name": name,
                            "prototype": record.get("prototype"),
                            "tier": record.get("sig_confidence"),
                            "evidence": list(record.get("sig_evidence", [])),
                            "source": record.get("sig_source")})
        verdict = adjudicate_alias_group({
            "module": group.get("module"), "rva": group.get("rva"),
            "members": members})
        verdict["names"] = [m["name"] for m in members]
        if verdict["status"] == "reconciled":
            for change in verdict["changes"]:
                record = exports[change["name"]]
                new_record = dict(record)
                new_record["prototype"] = change["prototype_after"]
                evidence = list(record.get("sig_evidence", []))
                tag = "alias:canonical-shape"
                if tag not in evidence:
                    evidence.append(tag)
                new_record["sig_evidence"] = evidence
                exports[change["name"]] = new_record
        verdicts.append(verdict)
    return {"verdicts": verdicts,
            "reconciled": sum(1 for v in verdicts
                              if v["status"] == "reconciled"),
            "held": sum(1 for v in verdicts if v["status"] == "held"),
            "agree": sum(1 for v in verdicts if v["status"] == "agree")}
