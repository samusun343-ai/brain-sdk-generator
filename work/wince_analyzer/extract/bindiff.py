"""Round-5 (J) BinDiff layer: structural binary matching as a layer-3 clue.

Structural matching WITHOUT IDA (Capstone + the project's own pure-python
PE parser; no IDA, no paid tools, no angr/IR). The proof-of-concept
matcher (``/tmp/round5_bindiff_poc.py``; method and results in
``work/inference/round5-bindiff-report.md``) fingerprints each export's
function body -- the normalized instruction sequence (immediates /
addresses masked), the order-insensitive basic-block hash, and the
resolved callee set -- and matches functions across modules by
identical normalized sequence (stage A).

What the PoC showed, and what this rule encodes:

* Stage A matches are real for non-trivial functions: the 11 ``k.*``
  twin builds match 1,616 functions, and long bodies (16+ insns) agree
  on argument count wherever both sides have a measured prototype.
  Stages B (same blocks, different order) and C (near-structural +
  same callees) fired ZERO times on 13 pairs -- the useful signal is
  stage A only, so only stage A can ever be a clue.
* Short bodies match spuriously. The control pair (``coredll.dll``
  vs ``ndis.dll``, unrelated modules) still matches 28 functions, all
  <= 7 instructions: every 4-instruction forwarder stub in the ROM
  (``push lr; bl <thunk>; pop pc``) normalizes identically, because
  branch targets are masked and the forwarded-to callee is usually
  unresolved through the import thunk. Twin pairs show the same
  cluster at exactly 8 instructions (354 matches), and 57 of the 83
  coredll twin argc disagreements sit at 8 instructions -- generic
  forwarder stubs whose true signature lives in the unresolved callee.
  Hence ``MIN_INSNS = 16``: no control-pair match reaches it, and the
  forwarder cluster is excluded with room to spare.
* A match is a layer-3 shape transfer (the same mechanism as
  family/twin: a shape lent by another module), so the layer-3 cap
  applies -- family, twin and BinDiff together contribute at most one
  layer-3 clue per record (the maximum, never the sum). Counting a
  twin and a BinDiff match to the same twin as two clues would be the
  CF3 double-count (round 3): the name and the bytes are two views of
  one twin relationship.
* The weight follows the layer-3 rule exactly: 1.0 when the lent shape
  carries a specific type, 0.5 when it carries only an arity /
  return-class pattern (all DWORD). A match whose sides disagree on
  argument count is NOT a clue at all -- it is a re-derivation lead
  (one of the two prototypes is wrong, and identical code proves it);
  promoting through the disagreement would repeat the CF4 error.
* The twin guards are inherited unchanged: the source must be
  medium/high and its tier must not rest on name-matched Ghidra
  agreement only, and the shape guard (argument count, return class,
  zero-argument shape vs argument evidence) must pass.

Nothing here demotes, nothing rises above medium, and the prototype is
never rewritten -- promotion is a tier move (low/none -> medium) under
the existing rule (``linked._decide_promotion``).
"""

from __future__ import annotations

from wince_analyzer.extract import linked as L

# Shortest function body (instructions, both sides) whose structural
# match may be a clue. Empirically: control-pair matches top out at 7
# instructions; the generic-forwarder cluster sits at exactly 8.
MIN_INSNS = 16


def bindiff_clue(target_record, source_record, stage, n_insns,
                 argc_target, argc_source):
    """Layer-3 clue from one structural match, or (None, reason).

    ``target_record`` / ``source_record`` are final5 inference records;
    ``stage`` is the matcher stage (\"A\" / \"B\" / \"C\"); ``n_insns`` is
    the shorter side's instruction count; ``argc_target`` /
    ``argc_source`` are the two sides' prototype argument counts
    (None when a side has no usable prototype).
    """
    if stage != "A":
        return None, ("stage %s match: only identical normalized "
                      "sequences (stage A) may be a clue" % stage)
    if n_insns is None or n_insns < MIN_INSNS:
        return None, ("too short: %s instructions (< %d); short "
                      "forwarder/generic stubs match spuriously"
                      % (n_insns, MIN_INSNS))
    if argc_target is None or argc_source is None:
        return None, "argument count unknown on one side"
    if argc_target != argc_source:
        return None, ("argument-count disagreement (%s vs %s): "
                      "re-derivation lead, not a clue"
                      % (argc_target, argc_source))
    if source_record.get("sig_confidence") not in ("medium", "high"):
        return None, ("source tier is %s (its type is not known well "
                      "enough to lend)"
                      % source_record.get("sig_confidence"))
    if not L._twin_usable(source_record):
        return None, ("source tier rests on name-matched Ghidra "
                      "agreement only (no device evidence)")
    l1, _conflict = L.l1_type_clues(target_record)
    tret, ttypes = L._proto_parts(source_record.get("prototype"))
    reason = L._shape_guard_reason(
        target_record, L._dword_count(ttypes), tret, l1)
    if reason is not None:
        return None, "shape guard refuses: %s" % reason
    weight = 1.0 if L._has_specific_type(tret, ttypes) else 0.5
    aspect = "arg?" if argc_target > 0 else "arg0"
    return {
        "layer": 3, "kind": "bindiff", "aspect": aspect,
        "weight": weight,
        "detail": ("structurally identical (%d insns, stage A) to "
                   "%s (%s): %s"
                   % (n_insns, source_record.get("_key", "?"),
                      source_record.get("sig_confidence"),
                      source_record.get("prototype"))),
    }, None


def _entry_clues(entry):
    """(weights by layer, has_strong, has_arg_clue) from a linked entry."""
    layers = entry.get("layers") or {}
    total_l1 = total_l2 = total_l3 = 0.0
    has_strong = False
    has_arg = False
    for layer_key, total in (("1", "l1"), ("2", "l2"), ("3", "l3")):
        clues = layers.get(layer_key) or []
        if not isinstance(clues, list):
            continue
        for clue in clues:
            w = float(clue.get("weight") or 0)
            if total == "l1":
                total_l1 += w
            elif total == "l2":
                total_l2 += w
            else:
                total_l3 += w
            if w >= 1.0:
                has_strong = True
            if clue.get("aspect") != "ret":
                has_arg = True
    return total_l1, total_l2, total_l3, has_strong, has_arg


def evaluate_with_bindiff(entries, final5_index, matches,
                          stack_layer3=False):
    """Apply BinDiff clues to linked entries and re-run the promotion rule.

    ``entries`` is the ``round3-linked-all.json`` entry list;
    ``final5_index`` maps ``(module_lower, export)`` -> final5 record
    (records carry a ``_key`` of ``"module!export"`` for diagnostics);
    ``matches`` is the PoC match list (each with ``a`` / ``b`` as
    ``"module!export"``, ``stage``, ``n_insns_a`` / ``n_insns_b``,
    ``argc_a`` / ``argc_b``).

    Layer 3 contributes at most one clue per record (the maximum of
    the existing family/twin clue and the BinDiff clue), unless
    ``stack_layer3`` is set -- which exists only for the sensitivity
    analysis in the round-5 report and is never used for candidates.

    Returns a dict with ``candidates`` (promote), ``near_misses``,
    ``bindiff_evaluated`` (per-target BinDiff outcome, including
    refusals with reasons) and ``stats``.
    """
    by_key = {}
    for entry in entries:
        by_key["%s!%s" % (entry["module"], entry["export"])] = entry

    best = {}       # target key -> (clue, match, source key)
    refused = {}    # target key -> [reasons]
    for match in matches:
        for target_key, source_key, argc_t, argc_s in (
                (match["a"], match["b"], match["argc_a"], match["argc_b"]),
                (match["b"], match["a"], match["argc_b"], match["argc_a"])):
            entry = by_key.get(target_key)
            if entry is None or entry.get("current_tier") not in ("low", "none"):
                continue
            mod_t, exp_t = target_key.split("!", 1)
            mod_s, exp_s = source_key.split("!", 1)
            target_rec = final5_index.get((mod_t.lower(), exp_t))
            source_rec = dict(final5_index.get((mod_s.lower(), exp_s)) or {})
            if target_rec is None or not source_rec:
                continue
            source_rec = dict(source_rec)
            source_rec["_key"] = source_key
            clue, reason = bindiff_clue(
                target_rec, source_rec, match["stage"],
                min(match["n_insns_a"], match["n_insns_b"]),
                argc_t, argc_s)
            if clue is None:
                refused.setdefault(target_key, []).append(
                    "%s -> %s: %s" % (target_key, source_key, reason))
                continue
            prev = best.get(target_key)
            if prev is None or clue["weight"] > prev[0]["weight"]:
                best[target_key] = (clue, match, source_key)

    candidates = []
    near_misses = []
    evaluated = {}
    for key, (clue, match, source_key) in sorted(best.items()):
        entry = by_key[key]
        mod_t, exp_t = key.split("!", 1)
        target_rec = final5_index.get((mod_t.lower(), exp_t)) or {}
        _l1, _l2, l3_old, has_strong, has_arg = _entry_clues(entry)
        l1 = float(entry.get("clue_weight_l1") or 0)
        l2 = float(entry.get("clue_weight_l2") or 0)
        if stack_layer3:
            l3_new = l3_old + clue["weight"]
        else:
            l3_new = max(l3_old, clue["weight"])
        total = l1 + l2 + l3_new
        linked_w = l2 + l3_new
        has_strong = has_strong or clue["weight"] >= 1.0
        has_arg = has_arg or clue.get("aspect") != "ret"
        if (not has_arg and "owncode:prologue-0args"
                in (target_rec.get("sig_evidence") or [])):
            has_arg = True
        blocked = entry.get("blocked_by") or []
        conflict = "l1-conflict" in blocked
        dispute = "disputed" in blocked
        excluded = "excluded" in blocked
        status, _ = L._decide_promotion(
            entry.get("current_tier"), total, linked_w, has_strong,
            has_arg, conflict, dispute, excluded)
        evaluated[key] = {
            "key": key,
            "current_tier": entry.get("current_tier"),
            "prototype": entry.get("prototype"),
            "clue_weight_l1": l1, "clue_weight_l2": l2,
            "clue_weight_l3_before": l3_old,
            "clue_weight_l3_after": l3_new,
            "bindiff_clue": clue,
            "bindiff_source": source_key,
            "match_stage": match["stage"],
            "match_n_insns": min(match["n_insns_a"], match["n_insns_b"]),
            "total_weight": total,
            "linked_weight": linked_w,
            "status": status,
            "base_status": entry.get("status"),
            "base_total": entry.get("clue_weight_total"),
        }
        if status == "promote":
            candidates.append({
                "key": key,
                "source": "bindiff",
                "from_tier": entry.get("current_tier"),
                "to_tier": "medium",
                "prototype": entry.get("prototype"),
                "clues": {
                    "layer1_weight": l1, "layer2_weight": l2,
                    "layer3_weight_before": l3_old,
                    "layer3_weight_after": l3_new,
                    "bindiff_clue": clue,
                },
                "bindiff_source": source_key,
                "match": {
                    "stage": match["stage"],
                    "n_insns_a": match["n_insns_a"],
                    "n_insns_b": match["n_insns_b"],
                    "argc_a": match["argc_a"],
                    "argc_b": match["argc_b"],
                    "raw_identical": match.get("raw_identical"),
                },
                "total_weight": total,
                "evidence": "BinDiff stage-A structural match (%d insns) "
                            "to %s; layer-3 cap applied (max with "
                            "existing %.1f); full promotion rule "
                            "re-run" % (
                                min(match["n_insns_a"], match["n_insns_b"]),
                                source_key, l3_old),
            })
        elif status == "near_miss":
            near_misses.append(evaluated[key])

    stats = {
        "matches_considered": len(matches),
        "targets_with_usable_bindiff_clue": len(best),
        "targets_with_refused_bindiff_only": len(
            [k for k in refused if k not in best]),
        "candidates": len(candidates),
        "near_misses": len(near_misses),
    }
    return {"candidates": candidates, "near_misses": near_misses,
            "bindiff_evaluated": evaluated, "refused": refused,
            "stats": stats}


def rederivation_leads(matches):
    """Long identical-code pairs whose prototypes disagree on argc.

    These are not candidates (a BinDiff match never overrides a
    prototype disagreement); they are re-derivation work for a later
    final: identical code cannot honestly carry two argument counts.
    """
    leads = []
    for match in matches:
        if match["stage"] != "A":
            continue
        if min(match["n_insns_a"], match["n_insns_b"]) < MIN_INSNS:
            continue
        if (match["argc_a"] is None or match["argc_b"] is None
                or match["argc_a"] == match["argc_b"]):
            continue
        leads.append({
            "a": match["a"], "b": match["b"],
            "argc_a": match["argc_a"], "argc_b": match["argc_b"],
            "tier_a": match["tier_a"], "tier_b": match["tier_b"],
            "n_insns_a": match["n_insns_a"],
            "n_insns_b": match["n_insns_b"],
            "same_name": match["same_name"],
            "raw_identical": match.get("raw_identical"),
            "note": "identical normalized code, different prototype "
                    "argument counts: one prototype is wrong",
        })
    return leads
