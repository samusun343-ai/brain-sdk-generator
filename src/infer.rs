//! Signature inference core: Rust port of `extract/infer_core.py`
//! (`infer_signatures` / `_infer_one` / round-6 record rules),
//! `extract/infer_aggregate.py`, the `infer_signatures`-reachable
//! rules of `extract/infer_rules.py` (twin transfer, mode-correct
//! twin propagation, forward wrapper, twin-anchored wrapper,
//! forwarder rename, single-site-strong), the needed
//! `infer_common.py` helpers, and `layers/dyninv_static.py` +
//! `layers/alias_prefix.py`.
//!
//! Analyses and results are the Python dict shapes as [`Json`]
//! values (module -> export -> record), so the logic is a literal
//! translation; the joint fixpoint lives in `joint.rs`.

use crate::analyze_module::ModuleAnalysis;
use crate::model::{parse_prototype, Json};
use crate::scan::OwnCode;
use std::collections::{BTreeMap, BTreeSet, HashMap};

// ---------------------------------------------------------------------------
// Python-dict access helpers over Json
// ---------------------------------------------------------------------------

pub(crate) fn f<'a>(v: &'a Json, key: &str) -> Option<&'a Json> {
    v.get(key)
}
pub(crate) fn fs<'a>(v: &'a Json, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}
pub(crate) fn fi(v: &Json, key: &str) -> Option<i64> {
    v.get(key).and_then(|x| x.as_i64())
}
pub(crate) fn fb(v: &Json, key: &str) -> bool {
    v.get(key).map(|x| x.truthy()).unwrap_or(false)
}
pub(crate) fn farr<'a>(v: &'a Json, key: &str) -> &'a [Json] {
    v.get(key).and_then(|x| x.as_arr()).unwrap_or(&[])
}
pub(crate) fn evidence_of(v: &Json) -> Vec<String> {
    farr(v, "sig_evidence")
        .iter()
        .filter_map(|x| x.as_str().map(|s| s.to_string()))
        .collect()
}
pub(crate) fn set_evidence(v: &mut Json, ev: Vec<String>) {
    v.set(
        "sig_evidence",
        Json::Arr(ev.into_iter().map(Json::Str).collect()),
    );
}
pub(crate) fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}
pub(crate) fn opt_int(v: Option<i64>) -> Json {
    v.map(Json::int).unwrap_or(Json::Null)
}
pub(crate) fn opt_str(v: &Option<String>) -> Json {
    v.as_ref().map(|s| Json::str(s)).unwrap_or(Json::Null)
}
pub(crate) fn ints(v: &[Json]) -> Vec<i64> {
    v.iter().filter_map(|x| x.as_i64()).collect()
}
pub(crate) fn sorted_keys(v: &Json) -> Vec<String> {
    let mut ks: Vec<String> = v.fields().iter().map(|(k, _)| k.clone()).collect();
    ks.sort();
    ks
}
pub(crate) fn entry<'a>(results: &'a Json, module: &str, key: &str) -> Option<&'a Json> {
    results.get(module).and_then(|m| m.get(key))
}
pub(crate) fn entry_mut<'a>(
    results: &'a mut Json,
    module: &str,
    key: &str,
) -> Option<&'a mut Json> {
    results.get_mut(module).and_then(|m| m.get_mut(key))
}

/// Python Counter over i64 with insertion order; most_common(1)
/// breaks count ties by first encounter.
pub(crate) struct Counter {
    pub items: Vec<(i64, i64)>,
}
impl Counter {
    pub fn new() -> Self {
        Counter { items: Vec::new() }
    }
    pub fn add(&mut self, v: i64) {
        match self.items.iter_mut().find(|(k, _)| *k == v) {
            Some((_, c)) => *c += 1,
            None => self.items.push((v, 1)),
        }
    }
    pub fn get(&self, v: i64) -> i64 {
        self.items
            .iter()
            .find(|(k, _)| *k == v)
            .map(|(_, c)| *c)
            .unwrap_or(0)
    }
    pub fn total(&self) -> i64 {
        self.items.iter().map(|(_, c)| *c).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn most_common1(&self) -> (i64, i64) {
        let mut best = self.items[0];
        for it in &self.items[1..] {
            if it.1 > best.1 {
                best = *it;
            }
        }
        best
    }
}

// ---------------------------------------------------------------------------
// analyze_module result -> Python dict shape
// ---------------------------------------------------------------------------

fn jarr_u8(v: &[u8]) -> Json {
    Json::Arr(v.iter().map(|x| Json::int(*x as i64)).collect())
}
fn jarr_i64(v: &[i64]) -> Json {
    Json::Arr(v.iter().map(|x| Json::int(*x)).collect())
}
fn jarr_str(v: &[String]) -> Json {
    Json::Arr(v.iter().map(|s| Json::str(s)).collect())
}
fn jcall_u8(v: &[(Option<i64>, Vec<u8>)]) -> Json {
    Json::Arr(
        v.iter()
            .map(|(t, regs)| Json::Arr(vec![opt_int(*t), jarr_u8(regs)]))
            .collect(),
    )
}

pub fn owncode_json(oc: &OwnCode) -> Json {
    let mut fields: Vec<(String, Json)> = vec![
        ("argc_reg".into(), opt_int(oc.argc_reg)),
        ("argc_stack".into(), Json::int(oc.argc_stack)),
        ("argc".into(), opt_int(oc.argc)),
        ("is_thunk".into(), Json::Bool(oc.is_thunk)),
        ("thunk_kind".into(), Json::str(&oc.thunk_kind)),
        ("returns_value".into(), Json::Bool(oc.returns_value)),
        ("returns_boolish".into(), Json::Bool(oc.returns_boolish)),
        ("returns_ptr".into(), Json::Bool(oc.returns_ptr)),
        ("returns_arg0".into(), Json::Bool(oc.returns_arg0)),
        ("saw_return".into(), Json::Bool(oc.saw_return)),
        ("frame_bytes".into(), Json::int(oc.frame_bytes)),
        ("n_insns".into(), Json::int(oc.n_insns as i64)),
        ("body_hash".into(), opt_str(&oc.body_hash)),
        ("body_n_insns".into(), Json::int(oc.body_n_insns as i64)),
        ("body_hash2".into(), opt_str(&oc.body_hash2)),
        ("body_n_insns2".into(), Json::int(oc.body_n_insns2 as i64)),
        (
            "dispatch_code".into(),
            oc.dispatch_code
                .map(|[a, b]| Json::Arr(vec![Json::int(a), Json::int(b)]))
                .unwrap_or(Json::Null),
        ),
        ("arg_deref".into(), jarr_u8(&oc.arg_deref)),
        (
            "arg_deref_detail".into(),
            Json::Arr(
                oc.arg_deref_detail
                    .iter()
                    .map(|d| Json::str(d))
                    .collect(),
            ),
        ),
        (
            "arg_deref_x_detail".into(),
            jarr_str(&oc.arg_deref_x_detail),
        ),
        (
            "arg_deref_derived_detail".into(),
            jarr_str(&oc.arg_deref_derived_detail),
        ),
        (
            "arg_deref_derived_rebase".into(),
            jarr_str(&oc.arg_deref_derived_rebase),
        ),
        (
            "arg_deref_loop_detail".into(),
            jarr_str(&oc.arg_deref_loop_detail),
        ),
        ("stack_ptr".into(), jarr_i64(&oc.stack_ptr)),
        ("arg_arith".into(), jarr_i64(&oc.arg_arith)),
        ("arg_call".into(), jarr_i64(&oc.arg_call)),
        ("arg_test0".into(), jarr_i64(&oc.arg_test0)),
        (
            "arg_arith_detail".into(),
            Json::Arr(
                oc.arg_arith_detail
                    .iter()
                    .map(|d| Json::str(d))
                    .collect(),
            ),
        ),
        ("arg_test0_ext".into(), jarr_i64(&oc.arg_test0_ext)),
        ("arg_signed".into(), jarr_i64(&oc.arg_signed)),
        ("arg_unsigned".into(), jarr_i64(&oc.arg_unsigned)),
        ("stack_sources".into(), jarr_str(&oc.stack_sources)),
        ("rbw_regs".into(), jarr_u8(&oc.rbw_regs)),
        ("is_tailcall_alias".into(), Json::Bool(oc.is_tailcall_alias)),
        ("alias_target_va".into(), opt_int(oc.alias_target_va)),
        ("alias_target_rva".into(), opt_int(oc.alias_target_rva)),
        ("alias_target_key".into(), opt_str(&oc.alias_target_key)),
        ("alias_argc".into(), opt_int(oc.alias_argc)),
        ("alias_argc_reg".into(), opt_int(oc.alias_argc_reg)),
        ("alias_argc_stack".into(), opt_int(oc.alias_argc_stack)),
        (
            "alias_target_rbw".into(),
            oc.alias_target_rbw
                .as_ref()
                .map(|v| jarr_u8(v))
                .unwrap_or(Json::Null),
        ),
        (
            "alias_returns_value".into(),
            oc.alias_returns_value.map(Json::Bool).unwrap_or(Json::Null),
        ),
        (
            "alias_returns_boolish".into(),
            oc.alias_returns_boolish
                .map(Json::Bool)
                .unwrap_or(Json::Null),
        ),
        (
            "alias_returns_ptr".into(),
            oc.alias_returns_ptr.map(Json::Bool).unwrap_or(Json::Null),
        ),
        (
            "alias_returns_arg0".into(),
            oc.alias_returns_arg0.map(Json::Bool).unwrap_or(Json::Null),
        ),
        (
            "alias_saw_return".into(),
            oc.alias_saw_return.map(Json::Bool).unwrap_or(Json::Null),
        ),
        (
            "alias_arg_deref".into(),
            oc.alias_arg_deref
                .as_ref()
                .map(|v| jarr_u8(v))
                .unwrap_or(Json::Null),
        ),
        (
            "alias_stack_ptr".into(),
            oc.alias_stack_ptr
                .as_ref()
                .map(|v| jarr_i64(v))
                .unwrap_or(Json::Null),
        ),
        ("is_stub".into(), Json::Bool(oc.is_stub)),
        ("wrapper_shape".into(), Json::str(&oc.wrapper_shape)),
        ("sealed_zero".into(), Json::Bool(oc.sealed_zero)),
        ("live_at_call".into(), jarr_u8(&oc.live_at_call)),
        ("indirect_call_live".into(), jarr_u8(&oc.indirect_call_live)),
        (
            "indirect_call_targets".into(),
            Json::Arr(
                oc.indirect_call_targets
                    .iter()
                    .map(|(r, c, o)| {
                        Json::Arr(vec![
                            r.map(|x| Json::int(x as i64)).unwrap_or(Json::Null),
                            opt_int(*c),
                            Json::Bool(*o),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "indirect_call_target_origins".into(),
            jarr_str(&oc.indirect_call_target_origins),
        ),
        (
            "jumpthrough_call_live".into(),
            jarr_u8(&oc.jumpthrough_call_live),
        ),
        ("call_live".into(), jcall_u8(&oc.call_live)),
        ("call_const_regs".into(), jcall_u8(&oc.call_const_regs)),
        (
            "call_synth_addr_regs".into(),
            jcall_u8(&oc.call_synth_addr_regs),
        ),
        (
            "call_arg_origin".into(),
            Json::Arr(
                oc.call_arg_origin
                    .iter()
                    .map(|(t, os)| {
                        Json::Arr(vec![
                            opt_int(*t),
                            Json::Arr(
                                os.iter()
                                    .map(|o| {
                                        o.map(|x| Json::int(x as i64))
                                            .unwrap_or(Json::Null)
                                    })
                                    .collect(),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "call_synth_addr_bases".into(),
            Json::Arr(
                oc.call_synth_addr_bases
                    .iter()
                    .map(|(t, bs)| {
                        Json::Arr(vec![
                            opt_int(*t),
                            Json::Arr(
                                bs.iter()
                                    .map(|(r, b)| {
                                        Json::Arr(vec![
                                            Json::int(*r as i64),
                                            Json::int(*b),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("arg_deref_transfer".into(), jarr_u8(&oc.arg_deref_transfer)),
        (
            "arg_deref_detail_transfer".into(),
            jarr_str(&oc.arg_deref_detail_transfer),
        ),
        (
            "return_kinds_detail".into(),
            jarr_str(&oc.return_kinds_detail),
        ),
        ("width_shape".into(), jarr_str(&oc.width_shape)),
        ("cfg_width".into(), jarr_str(&oc.cfg_width)),
        ("transfer_width".into(), jarr_str(&oc.transfer_width)),
        (
            "call_edge_record".into(),
            jarr_str(&oc.call_edge_record),
        ),
        (
            "indirect_transfer".into(),
            jarr_str(&oc.indirect_transfer),
        ),
        (
            "call_edge_resolved".into(),
            jarr_str(&oc.call_edge_resolved),
        ),
        (
            "call_arg_origin_reason".into(),
            jarr_str(&oc.call_arg_origin_reason),
        ),
        (
            "call_arg_origin_ext".into(),
            jarr_str(&oc.call_arg_origin_ext),
        ),
        (
            "arg_deref_detail_transfer_ext".into(),
            jarr_str(&oc.arg_deref_detail_transfer_ext),
        ),
        ("arg_atomic".into(), jarr_str(&oc.arg_atomic)),
        ("arg_branch_cond".into(), jarr_str(&oc.arg_branch_cond)),
        ("arg_deref_subidx".into(), jarr_u8(&oc.arg_deref_subidx)),
        (
            "call_stack_stores".into(),
            Json::Arr(
                oc.call_stack_stores
                    .iter()
                    .map(|(t, ss)| {
                        Json::Arr(vec![
                            opt_int(*t),
                            Json::Arr(
                                ss.iter()
                                    .map(|(slot, kind, detail)| {
                                        Json::Arr(vec![
                                            Json::int(*slot),
                                            Json::str(kind),
                                            opt_int(*detail),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("tail_b_target_va".into(), opt_int(oc.tail_b_target_va)),
        ("tail_b_setup_const".into(), jarr_u8(&oc.tail_b_setup_const)),
        (
            "tail_b_setup_written".into(),
            jarr_u8(&oc.tail_b_setup_written),
        ),
        ("call_targets".into(), jarr_i64(&oc.call_targets)),
        ("unresolved_calls".into(), Json::int(oc.unresolved_calls)),
        ("sealed_via_callee".into(), Json::Bool(oc.sealed_via_callee)),
        ("marshal_shape".into(), Json::Bool(oc.marshal_shape)),
        (
            "spill_addrtake_slots".into(),
            jarr_u8(&oc.spill_addrtake_slots),
        ),
        ("saw_tailcall".into(), Json::Bool(oc.saw_tailcall)),
        ("passthrough_argc".into(), opt_int(oc.passthrough_argc)),
        (
            "passthrough_target_rva".into(),
            opt_int(oc.passthrough_target_rva),
        ),
        (
            "passthrough_forwarded".into(),
            oc.passthrough_forwarded
                .as_ref()
                .map(|v| jarr_u8(v))
                .unwrap_or(Json::Null),
        ),
        (
            "passthrough_consumed".into(),
            oc.passthrough_consumed
                .as_ref()
                .map(|v| jarr_u8(v))
                .unwrap_or(Json::Null),
        ),
        (
            "passthrough_calls".into(),
            oc.passthrough_calls
                .as_ref()
                .map(|cs| {
                    Json::Arr(
                        cs.iter()
                            .map(|(r, lv)| {
                                Json::Arr(vec![Json::int(*r), jarr_u8(lv)])
                            })
                            .collect(),
                    )
                })
                .unwrap_or(Json::Null),
        ),
        (
            "internal_callee".into(),
            oc.internal_callee.clone().unwrap_or(Json::Null),
        ),
        (
            "setup_tailcall".into(),
            oc.setup_tailcall.clone().unwrap_or(Json::Null),
        ),
        (
            "returns_field".into(),
            oc.returns_field
                .map(|(a, b)| Json::Arr(vec![Json::int(a), Json::int(b)]))
                .unwrap_or(Json::Null),
        ),
        (
            "jumpthrough_targets".into(),
            Json::Arr(
                oc.jumpthrough_targets
                    .iter()
                    .map(|(va, m, k)| {
                        Json::Arr(vec![Json::int(*va), Json::str(m), Json::str(k)])
                    })
                    .collect(),
            ),
        ),
        (
            "returns_count_field".into(),
            oc.returns_count_field
                .map(|(a, b)| Json::Arr(vec![Json::int(a), Json::int(b)]))
                .unwrap_or(Json::Null),
        ),
    ];
    // Conditionally-present keys (None = key absent in Python).
    if let Some(v) = oc.passthrough_direct {
        fields.push(("passthrough_direct".into(), Json::Bool(v)));
    }
    if let Some(v) = oc.passthrough_single_caller {
        fields.push(("passthrough_single_caller".into(), Json::Bool(v)));
    }
    if let Some(v) = oc.passthrough_gapped_direct {
        fields.push(("passthrough_gapped_direct".into(), Json::Bool(v)));
    }
    if let Some(v) = oc.passthrough_shared_unanimous {
        fields.push(("passthrough_shared_unanimous".into(), Json::Bool(v)));
    }
    if let Some(v) = oc.passthrough_shared_k {
        fields.push(("passthrough_shared_k".into(), Json::int(v)));
    }
    Json::Obj(fields)
}

/// `analyze_module` result dict as Json.
pub fn analysis_json(a: &ModuleAnalysis) -> Json {
    let counts = |m: &BTreeMap<i64, BTreeMap<String, i64>>| {
        Json::Obj(
            m.iter()
                .map(|(k, v)| {
                    (
                        k.to_string(),
                        Json::Obj(
                            v.iter()
                                .map(|(h, n)| (h.clone(), Json::int(*n)))
                                .collect(),
                        ),
                    )
                })
                .collect(),
        )
    };
    obj(vec![
        ("module", Json::str(&a.module)),
        (
            "exports",
            Json::Arr(
                a.exports
                    .iter()
                    .map(|e| {
                        obj(vec![
                            ("key", Json::str(&e.key)),
                            ("ordinal", Json::int(e.ordinal as i64)),
                            ("rva", Json::int(e.rva as i64)),
                            ("name", opt_str(&e.name)),
                            ("forwarder", opt_str(&e.forwarder)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "owncode",
            Json::Obj(
                a.owncode
                    .iter()
                    .map(|(k, oc)| (k.clone(), owncode_json(oc)))
                    .collect(),
            ),
        ),
        (
            "callsites",
            Json::Arr(
                a.callsites
                    .iter()
                    .map(|cs| {
                        obj(vec![
                            ("target_dll", Json::str(&cs.target_dll)),
                            ("target_key", Json::str(&cs.target_key)),
                            ("caller_rva", opt_int(cs.caller_rva)),
                            ("argc", opt_int(cs.argc)),
                            ("arg_types", counts(&cs.arg_types)),
                            (
                                "arg_strong",
                                Json::Obj(
                                    cs.arg_strong
                                        .iter()
                                        .map(|(k, v)| {
                                            (
                                                k.to_string(),
                                                Json::Arr(
                                                    v.iter()
                                                        .map(|h| Json::str(h))
                                                        .collect(),
                                                ),
                                            )
                                        })
                                        .collect(),
                                ),
                            ),
                            ("arg_consts", counts(&cs.arg_consts)),
                            ("arg_boolgen", counts(&cs.arg_boolgen)),
                            ("arg_setup", counts(&cs.arg_setup)),
                            ("arg_pair_setup", counts(&cs.arg_pair_setup)),
                            ("arg_out_use", counts(&cs.arg_out_use)),
                            (
                                "arg_format_literals",
                                Json::Obj(
                                    cs.arg_format_literals
                                        .iter()
                                        .map(|(k, lit)| {
                                            (
                                                k.to_string(),
                                                Json::Arr(vec![
                                                    Json::Bool(lit.utf16),
                                                    Json::str(&lit.text),
                                                    Json::str(&lit.route),
                                                    Json::Bool(lit.truncated),
                                                    Json::int(lit.rva),
                                                ]),
                                            )
                                        })
                                        .collect(),
                                ),
                            ),
                            (
                                "arg_out_flow",
                                Json::Arr(
                                    cs.arg_out_flow
                                        .iter()
                                        .map(|(pos, d, k, cpos)| {
                                            Json::Arr(vec![
                                                Json::int(*pos),
                                                Json::str(d),
                                                Json::str(k),
                                                Json::int(*cpos),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                            (
                                "arg_out_cmp",
                                Json::Obj(
                                    cs.arg_out_cmp
                                        .iter()
                                        .map(|(k, v)| {
                                            (
                                                k.to_string(),
                                                Json::Arr(
                                                    v.iter()
                                                        .map(|x| Json::int(*x))
                                                        .collect(),
                                                ),
                                            )
                                        })
                                        .collect(),
                                ),
                            ),
                            (
                                "retval_checked_null",
                                Json::Bool(cs.retval_checked_null),
                            ),
                            ("retval_used_ptr", Json::Bool(cs.retval_used_ptr)),
                            ("retval_stored", Json::Bool(cs.retval_stored)),
                            ("retval_returned", Json::Bool(cs.retval_returned)),
                            ("retval_ignored", Json::Bool(cs.retval_ignored)),
                            (
                                "retval_checked_minus1",
                                Json::Bool(cs.retval_checked_minus1),
                            ),
                            (
                                "retval_zero_test",
                                Json::Bool(cs.retval_zero_test),
                            ),
                            (
                                "retval_pair_used",
                                Json::Bool(cs.retval_pair_used),
                            ),
                            (
                                "retval_pair_store_adjacent",
                                Json::Bool(cs.retval_pair_store_adjacent),
                            ),
                            (
                                "retval_pair_forward",
                                opt_str(&cs.retval_pair_forward),
                            ),
                            (
                                "retval_pair_cmp",
                                Json::Bool(cs.retval_pair_cmp),
                            ),
                            (
                                "retval_called",
                                Json::Bool(cs.retval_called),
                            ),
                            (
                                "retval_cmp_consts",
                                Json::Arr(
                                    cs.retval_cmp_consts
                                        .iter()
                                        .map(|v| Json::int(*v))
                                        .collect(),
                                ),
                            ),
                            (
                                "retval_flow",
                                Json::Arr(
                                    cs.retval_flow
                                        .iter()
                                        .map(|(d, k, pos)| {
                                            Json::Arr(vec![
                                                Json::str(d),
                                                Json::str(k),
                                                Json::int(*pos),
                                            ])
                                        })
                                        .collect(),
                                ),
                            ),
                            ("strings", Json::int(cs.strings)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "thunk_map",
            Json::Obj(
                a.thunk_map
                    .iter()
                    .map(|(k, (d, key))| {
                        (
                            k.to_string(),
                            Json::Arr(vec![Json::str(d), Json::str(key)]),
                        )
                    })
                    .collect(),
            ),
        ),
        (
            // Record-only (P89, cycle 237): [offset, rva|null,
            // utf16, section, run_len, strict, specs, words_a,
            // words_b, {class: count}].  No consumer in the
            // inference engine; census denominator only.
            "format_occurrences",
            Json::Arr(
                a.format_occurrences
                    .iter()
                    .map(|o| {
                        Json::Arr(vec![
                            Json::int(o.offset),
                            opt_int(o.rva),
                            Json::Bool(o.utf16),
                            Json::str(&o.section),
                            Json::int(o.run_len),
                            Json::Bool(o.strict),
                            Json::int(o.specs),
                            Json::int(o.words_a),
                            Json::int(o.words_b),
                            Json::Obj(
                                o.classes
                                    .iter()
                                    .map(|(k, v)| {
                                        (k.to_string(), Json::int(*v))
                                    })
                                    .collect(),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            // Record-only (P88, cycle 238): [td_rva, kind,
            // name_len, col_rva|null, n_bases|null,
            // [base_td_rva], vt_rva|null, [slot_rva]].  Type
            // names are not stored.  No consumer in the
            // inference engine; census denominator only.
            "rtti_classes",
            Json::Arr(
                a.rtti_classes
                    .iter()
                    .map(|r| {
                        Json::Arr(vec![
                            Json::int(r.td_rva),
                            Json::str(r.kind),
                            Json::int(r.name_len),
                            opt_int(r.col_rva),
                            opt_int(r.n_bases),
                            Json::Arr(
                                r.base_td_rvas
                                    .iter()
                                    .map(|v| Json::int(*v))
                                    .collect(),
                            ),
                            opt_int(r.vt_rva),
                            Json::Arr(
                                r.slot_rvas
                                    .iter()
                                    .map(|v| Json::int(*v))
                                    .collect(),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("pdb", opt_str(&a.pdb)),
        ("n_funcs", Json::int(a.n_funcs as i64)),
    ])
}

// ---------------------------------------------------------------------------
// infer_common helpers
// ---------------------------------------------------------------------------

pub fn is_mangled_data_export(key: Option<&str>) -> bool {
    let key = match key {
        Some(k) if k.starts_with('?') => k,
        _ => return false,
    };
    if key.starts_with("??_7") || key.starts_with("??_8") || key.starts_with("??_R") {
        return true;
    }
    key.contains("@@3")
}

pub fn norm_type(t: &str) -> String {
    // re.sub(r"\bconst\b", "", t) then collapse ws, strip, rstrip("*")
    let mut out = String::new();
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < t.len() {
        if t[i..].starts_with("const") {
            let before_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let after = i + 5;
            let after_ok = after >= t.len()
                || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
            if before_ok && after_ok {
                i = after;
                continue;
            }
        }
        let ch_len = t[i..].chars().next().unwrap().len_utf8();
        out.push_str(&t[i..i + ch_len]);
        i += ch_len;
    }
    let collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.trim_end_matches('*').trim().to_string()
}

const EIGHT_BYTE_TYPES: [&str; 11] = [
    "double", "DOUBLE", "CY", "DATE", "LONGLONG", "ULONGLONG", "__int64",
    "LARGE_INTEGER", "ULARGE_INTEGER", "long long", "unsigned long long",
];

pub fn dword_count(types: &[String]) -> i64 {
    let mut n = 0;
    for t in types {
        if t == "..." {
            continue;
        }
        if t.contains('*') {
            n += 1;
            continue;
        }
        let base = norm_type(t).replace("struct ", "").trim().to_string();
        n += if EIGHT_BYTE_TYPES.contains(&base.as_str()) { 2 } else { 1 };
    }
    n
}

pub const POINTER_LIKE: [&str; 53] = [
    "HANDLE", "HMODULE", "HWND", "HDC", "HBITMAP", "HBRUSH", "HCURSOR",
    "HFONT", "HGDIOBJ", "HGLOBAL", "HICON", "HMENU", "HPEN", "HLOCAL",
    "HIMAGELIST", "HPROPSHEETPAGE", "HINTERNET", "LPVOID", "LPCVOID",
    "LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR", "LPBYTE", "LPWORD", "LPDWORD",
    "LPINT", "LPLONG", "LPUINT", "LPBOOL", "LPHANDLE",
    "LPSECURITY_ATTRIBUTES", "LPOVERLAPPED", "LPSTARTUPINFOW",
    "LPPROCESS_INFORMATION", "LPWIN32_FIND_DATAW", "LPFILETIME",
    "LPBY_HANDLE_FILE_INFORMATION", "PULARGE_INTEGER",
    "LPTHREAD_START_ROUTINE", "LPITEMIDLIST", "PVOID", "PSTR", "PCSTR",
    "PWSTR", "PCWSTR", "PDWORD", "PBYTE", "PLONG", "PULONG", "PUINT",
    "PHANDLE", "FARPROC",
];

pub fn resolve_ordinal_key(
    dll: &str,
    key: &str,
    by_dll_ord: &HashMap<(String, i64), &Json>,
) -> String {
    if !key.starts_with("Ordinal_") {
        return key.to_string();
    }
    let ordinal: i64 = match key.splitn(2, '_').nth(1).unwrap_or("").parse() {
        Ok(v) => v,
        Err(_) => return key.to_string(),
    };
    match by_dll_ord.get(&(dll.to_string(), ordinal)) {
        Some(e) => fs(e, "key").unwrap_or(key).to_string(),
        None => key.to_string(),
    }
}


/// Terminal body-evidence fragments for the indirect-transfer
/// gate (proof catalog P78, cycles 119/121): the terminal
/// declaration's own-code deref / scalar-arith positions.
#[derive(Debug, Clone, Default)]
pub struct IndirectTerminal {
    pub arg_deref: BTreeSet<i64>,
    pub arg_deref_transfer: BTreeSet<i64>,
    pub arg_deref_subidx: BTreeSet<i64>,
    pub arg_arith: BTreeSet<i64>,
}

/// Indirect-transfer two-evidence gate predicate (P78): the
/// positions of one declaration whose declared type is DWORD
/// but which carry (a) attributed direct deref evidence from a
/// terminal body reached by forwarding this argument unchanged
/// through direct-thunk / indirect-IAT edges and internal
/// wrapper chains, and (b) independent weak caller setup
/// (loaded / forwarded), with no scalar veto tag, no strong
/// pointer tag, and no terminal scalar-arith conflict.
///
/// This is the engine-side form of the cycle-119 census
/// predicate, with identical inputs (final declared parameter
/// types, sig_evidence tags, indirect-transfer facts, terminal
/// body fragments) and identical tag classes, so the census
/// and the gate can be checked for exact set equivalence over
/// the whole population (cycle 121).  `terminal` resolves a
/// fact's (dll, key, ordinal) to the terminal fragments; the
/// ordinal is the IAT ordinal for ordinal imports and -1 for
/// name imports, whose terminal ordinal is resolved against
/// the terminal module's export table by the caller.  One
/// original evidence is one vote: attribution is a per-position
/// class set, however many facts reach it.  Record-only until
/// a consumption decision connects it; no type decision reads
/// this yet.
pub fn indirect_transfer_gate_positions(
    param_types: &[String],
    evidence: &[String],
    facts: &[String],
    terminal: &dyn Fn(&str, &str, i64) -> Option<IndirectTerminal>,
) -> Vec<i64> {
    // Per-position attribution classes from the facts.
    let mut deref_direct: BTreeSet<i64> = BTreeSet::new();
    let mut scalar_conflict: BTreeSet<i64> = BTreeSet::new();
    for fact in facts {
        let parts: Vec<&str> = fact.split('|').collect();
        if parts.len() != 7 {
            continue;
        }
        let (dll, key) = (parts[0], parts[1]);
        let ord: i64 = parts[2].parse().unwrap_or(-1);
        let tpos: i64 = match parts[3].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if parts[4] == "ret" {
            continue;
        }
        let pos: i64 = match parts[4].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Some(term) = terminal(dll, key, ord) else {
            continue;
        };
        if term.arg_deref.contains(&tpos)
            && !term.arg_deref_transfer.contains(&tpos)
            && !term.arg_deref_subidx.contains(&tpos)
        {
            deref_direct.insert(pos);
        }
        if term.arg_arith.contains(&tpos) {
            scalar_conflict.insert(pos);
        }
    }
    let mut out = Vec::new();
    for (pos, ty) in param_types.iter().enumerate() {
        let pos = pos as i64;
        if ty != "DWORD"
            || !deref_direct.contains(&pos)
            || scalar_conflict.contains(&pos)
        {
            continue;
        }
        let prefix = format!("arg{pos}:");
        let tags: Vec<&str> = evidence
            .iter()
            .filter_map(|e| e.strip_prefix(&prefix))
            .collect();
        let weak_setup = tags
            .iter()
            .any(|t| t.starts_with("setup-loaded") || t.starts_with("setup-fwd"));
        let scalar_veto = tags.iter().any(|t| {
            t.starts_with("arith")
                || t.starts_with("branch-")
                || t.starts_with("const-shape")
                || t.starts_with("consts-")
                || t.starts_with("bool-consts")
                || t.starts_with("boolgen-")
                || t.starts_with("width-")
        });
        let strong_ptr = tags.iter().any(|t| {
            t.starts_with("deref-size")
                || t.starts_with("deref-offsets")
                || t.starts_with("deref-transfer")
                || t.starts_with("setup-stack-addr")
                || t.starts_with("setup-literal")
                || t.starts_with("string-type-")
                || t.starts_with("pointer-type-")
                || t.starts_with("scalar-out-")
                || *t == "called"
                || (t.starts_with("psl-marshal-")
                    && (t.contains("ptr") || t.contains("buffer")))
        });
        if weak_setup && !scalar_veto && !strong_ptr {
            out.push(pos);
        }
    }
    out
}

/// `_CALLSITE_MODE_VARIADIC_RX`: printf|scanf|snprintf|wsprintf|dbgprint (i)
pub fn variadic_name(key: &str) -> bool {
    let low = key.to_lowercase();
    ["printf", "scanf", "snprintf", "wsprintf", "dbgprint"]
        .iter()
        .any(|p| low.contains(p))
}

pub fn body_live_regs(own: &Json) -> BTreeSet<i64> {
    let mut live: BTreeSet<i64> = BTreeSet::new();
    for k in ["live_at_call", "jumpthrough_call_live", "indirect_call_live"] {
        live.extend(ints(farr(own, k)));
    }
    for pair in farr(own, "call_live") {
        if let Some(lv) = pair.as_arr().and_then(|a| a.get(1)) {
            if let Some(a) = lv.as_arr() {
                live.extend(ints(a));
            }
        }
    }
    live
}

fn split_params(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in inner.chars() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if ch == ',' && depth == 0 {
            parts.push(cur.trim().to_string());
            cur = String::new();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

pub fn ghidra_kind(ghidra_prototype: Option<&str>) -> Option<&'static str> {
    let proto = ghidra_prototype.filter(|s| !s.is_empty())?;
    let (_ret, _types, argc) = parse_prototype(proto.trim_end_matches(';'));
    let argc = argc?;
    if argc == 0 {
        return Some("void");
    }
    let inner = &proto[proto.find('(')? + 1..proto.rfind(')')?];
    let mut names = Vec::new();
    for part in split_params(inner) {
        // re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$", part.strip())
        let p = part.trim();
        let p = if p.ends_with(']') {
            match p.rfind('[') {
                Some(o) => p[..o].trim_end(),
                None => p,
            }
        } else {
            p
        };
        let bytes = p.as_bytes();
        let mut j = bytes.len();
        while j > 0 && (bytes[j - 1].is_ascii_alphanumeric() || bytes[j - 1] == b'_') {
            j -= 1;
        }
        if j < bytes.len()
            && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_')
        {
            names.push(p[j..].to_string());
        }
    }
    if !names.is_empty()
        && names.iter().all(|n| {
            n.strip_prefix("param_")
                .map(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()))
                .unwrap_or(false)
        })
    {
        return Some("invented");
    }
    Some("named")
}

const CALLER_SETUP_KINDS: [&str; 6] =
    ["load", "const", "arg", "arith", "globalptr", "stackptr"];

pub fn has_caller_setup(evidence: &[String]) -> bool {
    for e in evidence {
        // ^ir:context-caller-stack\d+-([a-z]+)
        if let Some(rest) = e.strip_prefix("ir:context-caller-stack") {
            let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
            if digits > 0 && rest[digits..].starts_with('-')
                && rest[digits + 1..].chars().next().map(|c| c.is_ascii_lowercase()).unwrap_or(false)
            {
                return true;
            }
        }
        // ^ir:context-caller-r[0-3]-([a-z]+)
        if let Some(rest) = e.strip_prefix("ir:context-caller-r") {
            let mut ch = rest.chars();
            if let Some(d) = ch.next() {
                if ('0'..='3').contains(&d) && ch.next() == Some('-') {
                    let kind: String = ch.take_while(|c| c.is_ascii_lowercase()).collect();
                    if CALLER_SETUP_KINDS.contains(&kind.as_str()) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// infer_aggregate
// ---------------------------------------------------------------------------

pub fn register_part(argc: Option<i64>) -> Option<i64> {
    argc.map(|a| a.min(4))
}

pub fn callsite_register_agrees(site_argc: Option<i64>, kept_argc: Option<i64>) -> bool {
    match (register_part(site_argc), register_part(kept_argc)) {
        (Some(s), Some(k)) => s == k,
        _ => false,
    }
}

/// Generation-time per-tag provenance record (cycle 239, AI6;
/// P49/P56 lineage extension).  Record-only: no type decision
/// reads `sig_tag_provenance`; only the anchors per-tag
/// reconciliation may use it to map a tag back to the exact
/// agreeing sites that contributed at generation time, instead
/// of re-deriving the set under the final prototype (the
/// mismatch mechanism behind the 347 unmatched per-tag records
/// classified in cycle 228).  Returns None (fail closed, no
/// record) unless the contributing multiplicities sum exactly
/// to the tag's claimed count `expected`.
pub fn tag_provenance_record(
    gen_argc: Option<i64>,
    expected: i64,
    sites: Vec<(String, i64, i64)>,
) -> Option<Json> {
    let mut merged: BTreeMap<(String, i64), i64> = BTreeMap::new();
    for (module, rva, mult) in sites {
        if mult > 0 {
            *merged.entry((module, rva)).or_insert(0) += mult;
        }
    }
    let total: i64 = merged.values().sum();
    if expected <= 0 || total != expected || merged.is_empty() {
        return None;
    }
    Some(obj(vec![
        (
            "gen_argc",
            gen_argc.map(Json::int).unwrap_or(Json::Null),
        ),
        (
            "gen_register_part",
            register_part(gen_argc).map(Json::int).unwrap_or(Json::Null),
        ),
        (
            "sites",
            Json::Arr(
                merged
                    .into_iter()
                    .map(|((module, rva), mult)| {
                        Json::Arr(vec![
                            Json::str(&module),
                            Json::int(rva),
                            Json::int(mult),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]))
}

pub fn caller_origin(module_name: &str) -> &'static str {
    if module_name.contains('\\') || module_name.contains('/') {
        "file"
    } else {
        "toc"
    }
}

pub fn is_nand_caller(module_name: &str) -> bool {
    module_name.to_lowercase().starts_with("\\nand")
}

/// `_choose_argc` -> (argc, n_sites, n_agree, split)
pub fn choose_argc(
    own_argc: Option<i64>,
    cs_argcs: &[i64],
    split_argcs: Option<&[i64]>,
) -> (Option<i64>, i64, i64, bool) {
    let mut votes = Counter::new();
    for a in cs_argcs {
        votes.add(*a);
    }
    let n_sites = cs_argcs.len() as i64;
    let veto: &[i64] = split_argcs.unwrap_or(cs_argcs);
    if let Some(own) = own_argc {
        if votes.is_empty() {
            return (Some(own), n_sites, 0, false);
        }
        let own_reg = own.min(4);
        let n_agree: i64 = votes
            .items
            .iter()
            .filter(|(v, _)| (*v).min(4) == own_reg)
            .map(|(_, n)| *n)
            .sum();
        let mut reg_votes = Counter::new();
        for a in veto {
            reg_votes.add((*a).min(4));
        }
        if reg_votes.is_empty() {
            let mut all_reg = Counter::new();
            for a in cs_argcs {
                all_reg.add((*a).min(4));
            }
            let (all_mode, all_mode_n) = all_reg.most_common1();
            let split = all_mode != own_reg && all_mode_n >= 2;
            return (Some(own), n_sites, n_agree, split);
        }
        let (toc_mode, toc_mode_n) = reg_votes.most_common1();
        let toc_veto = toc_mode != own_reg && toc_mode_n >= 2;
        if !toc_veto {
            return (Some(own), n_sites, n_agree, false);
        }
        let mut all_reg = Counter::new();
        for a in cs_argcs {
            all_reg.add((*a).min(4));
        }
        let (all_mode, _) = all_reg.most_common1();
        let split = all_mode != own_reg;
        return (Some(own), n_sites, n_agree, split);
    }
    if votes.is_empty() {
        return (None, 0, 0, false);
    }
    let total = votes.total();
    let (best, best_n) = votes.most_common1();
    let mut veto_votes = Counter::new();
    for a in veto {
        veto_votes.add(*a);
    }
    if veto_votes.is_empty() {
        let split = votes.len() > 1 && (best_n as f64) <= total as f64 * 0.6;
        return (Some(best), n_sites, best_n, split);
    }
    let veto_total = veto_votes.total();
    let (veto_best, veto_best_n) = veto_votes.most_common1();
    let toc_split = veto_votes.len() > 1
        && (veto_best_n as f64) <= veto_total as f64 * 0.6;
    if !toc_split {
        return (Some(best), n_sites, best_n, false);
    }
    let corroborated = best == veto_best && (best_n as f64) > total as f64 * 0.6;
    (Some(best), n_sites, best_n, !corroborated)
}

/// Choose a parameter type from call-site setup votes.  Only
/// informative votes count toward the denominator: `fwd` (the
/// value was forwarded from a register or stack slot of unknown
/// origin) says nothing about the type, and the caller strips
/// `const:0` votes from DWORD before calling (a literal 0 is as
/// compatible with a NULL pointer/handle as with a zero scalar).
/// Counting either diluted the informative votes and left
/// handle/pointer parameters typed DWORD (e.g. a handle loaded
/// from memory at a few sites, forwarded at hundreds).
///
/// A generic-address (LPVOID/FARPROC) majority must also be at
/// least twice the remaining DWORD votes: a loaded value is
/// weak pointer evidence (scalars are loaded from memory too),
/// so a near tie against computed/constant scalar evidence is
/// not enough.  String votes are specific (a string literal
/// address) and keep the plain majority rule.
pub fn choose_arg_type(votes: &BTreeMap<String, i64>) -> &'static str {
    let total: i64 = votes
        .iter()
        .filter(|(t, _)| t.as_str() != "fwd")
        .map(|(_, c)| *c)
        .sum();
    if total == 0 {
        return "DWORD";
    }
    for t in ["LPWSTR", "LPSTR"] {
        if votes.get(t).copied().unwrap_or(0) >= 2.max(total / 2) {
            return t;
        }
    }
    let dword = votes.get("DWORD").copied().unwrap_or(0);
    for t in ["LPVOID", "FARPROC"] {
        let n = votes.get(t).copied().unwrap_or(0);
        if n >= 2.max(total / 2) && n >= 2 * dword {
            return t;
        }
    }
    "DWORD"
}

/// String refinement for an LPVOID-majority parameter: strong
/// (literal-address) site counts per type -> the string type, when
/// string-literal sites are at least 3% of the strong-address
/// sites.  An LPVOID majority is mostly generic address evidence
/// (a buffer address loaded from memory), which swamps the
/// specific string-literal evidence; the 3% floor keeps
/// incidental string addresses passed to generic-buffer
/// parameters from refining them (a single string site among
/// thousands of address sites stays below it), while one string
/// site among a handful of address sites is specific evidence
/// the parameter is a string.
pub fn string_refinement(counts: &BTreeMap<String, i64>) -> Option<&'static str> {
    let total: i64 = counts.values().sum();
    let (t, n) = ["LPWSTR", "LPSTR"]
        .iter()
        .map(|t| (*t, counts.get(*t).copied().unwrap_or(0)))
        .max_by_key(|(_, n)| *n)
        .unwrap();
    if total > 0 && ((n >= 1 && n * 100 >= total * 3) || (n >= 5 && n * 1000 >= total * 5)) {
        Some(t)
    } else {
        None
    }
}

/// A callsite borrowed from the analyses, with the caller
/// annotations `_infer_one` needs.  Borrowing instead of cloning
/// every site (163k Json objects) into sites_by_target is a
/// peak-RSS measure; semantics are unchanged.
#[derive(Clone, Copy)]
pub struct SiteRef<'a> {
    pub site: &'a Json,
    pub caller_origin: &'static str,
    pub caller_module: &'a str,
    pub caller_nand: bool,
}

pub fn choose_ret(own: &Json, sites: &[SiteRef]) -> Option<&'static str> {
    if !fb(own, "returns_value") {
        if !fb(own, "saw_return") {
            return None;
        }
        if sites.iter().any(|s| {
            fb(s.site, "retval_checked_null")
                || fb(s.site, "retval_used_ptr")
                || fb(s.site, "retval_stored")
        }) {
            return Some("DWORD");
        }
        return Some("void");
    }
    if fb(own, "returns_count_field") {
        return Some("DWORD");
    }
    if fb(own, "returns_boolish")
        && sites.iter().any(|s| fb(s.site, "retval_checked_null"))
    {
        return Some("BOOL");
    }
    // Boolean normalization by masking: every return point
    // yields r0 & 1 (or a 0/1 constant), so the value is
    // provably boolean-valued even without a caller check.
    {
        let kinds: Vec<&str> = farr(own, "return_kinds_detail")
            .iter()
            .filter_map(|k| k.as_str())
            .collect();
        if !kinds.is_empty()
            && kinds.iter().any(|k| *k == "bool-and1")
            && kinds
                .iter()
                .all(|k| matches!(*k, "bool-and1" | "const01" | "bool-condmov"))
        {
            return Some("BOOL");
        }
    }
    if fb(own, "returns_ptr") || sites.iter().any(|s| fb(s.site, "retval_used_ptr")) {
        return Some("LPVOID");
    }
    None
}

pub fn build_inferred_prototype(
    name: &str,
    argc: Option<i64>,
    arg_types: &BTreeMap<i64, String>,
    ret: &str,
) -> String {
    let argc = match argc {
        None => return format!("void *{name}(void);"),
        Some(a) => a,
    };
    if argc == 0 {
        return format!("{ret} {name}(void);");
    }
    let params: Vec<String> = (0..argc)
        .map(|i| {
            format!(
                "{} a{}",
                arg_types.get(&i).map(|s| s.as_str()).unwrap_or("DWORD"),
                i
            )
        })
        .collect();
    format!("{ret} {name}({});", params.join(", "))
}

pub const STREAM_DRIVER_VERBS: [&str; 12] = [
    "Init", "Deinit", "PreDeinit", "Open", "Close", "PreClose", "Read",
    "Write", "Seek", "IOControl", "PowerUp", "PowerDown",
];

/// Destruction-verb morphology for return-value flow pairing:
/// the consumer name starts with (or contains as a word) a verb
/// that releases a created object.  Morphology only; no
/// individual function names.
pub fn destruction_verb(name: &str) -> bool {
    const VERBS: [&str; 14] = [
        "Close", "Delete", "Destroy", "Free", "Release", "Unmap",
        "Deregister", "Unregister", "Remove", "Dispose", "Cleanup",
        "Terminate", "Detach", "Unload",
    ];
    VERBS.iter().any(|v| {
        name.starts_with(v)
            || name.contains(&format!("_{v}"))
            || name
                .match_indices(v)
                .any(|(i, _)| i > 0 && name.as_bytes()[i - 1].is_ascii_lowercase())
    })
}

pub fn stream_entry_verb(export_name: &str) -> Option<&'static str> {
    STREAM_DRIVER_VERBS
        .iter()
        .find(|verb| {
            export_name == **verb || export_name.ends_with(&format!("_{verb}"))
        })
        .copied()
}

fn stream_driver_argc(verb: &str) -> Option<i64> {
    Some(match verb {
        "Deinit" | "PreDeinit" | "Close" | "PreClose" | "PowerUp"
        | "PowerDown" => 1,
        "Open" | "Read" | "Write" | "Seek" => 3,
        "IOControl" => 7,
        _ => return None,
    })
}

pub fn driver_init_argc(ce_version: Option<(i64, i64)>) -> Option<i64> {
    let (major, _) = ce_version?;
    Some(if major < 5 { 1 } else { 2 })
}

fn driver_init_prototype(export_name: &str, ce_version: Option<(i64, i64)>) -> Option<String> {
    let argc = driver_init_argc(ce_version)?;
    if argc == 1 {
        return Some(format!("DWORD {export_name}(DWORD dwContext);"));
    }
    let major = ce_version.unwrap().0;
    if major == 5 {
        return Some(format!(
            "DWORD {export_name}(LPCTSTR pContext, DWORD dwBusContext);"
        ));
    }
    Some(format!(
        "DWORD {export_name}(LPCTSTR pContext, LPCVOID lpvBusContext);"
    ))
}

fn stream_driver_prototype(
    export_name: &str,
    verb: &str,
    ce_version: Option<(i64, i64)>,
) -> Option<String> {
    if verb == "Init" {
        return driver_init_prototype(export_name, ce_version);
    }
    let argc = stream_driver_argc(verb)?;
    if argc == 0 {
        return Some(format!("DWORD {export_name}(void);"));
    }
    let params: Vec<String> = (0..argc).map(|i| format!("DWORD a{i}")).collect();
    Some(format!("DWORD {export_name}({});", params.join(", ")))
}

pub fn stream_driver_family_prefix(export_name: &str, verb: &str) -> String {
    if export_name == verb {
        String::new()
    } else {
        export_name[..export_name.len() - verb.len() - 1].to_string()
    }
}

fn stream_rewrite(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
    family: bool,
) -> Vec<Json> {
    // driver-like set
    let mut tails: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    let mut fams: BTreeMap<(String, String), BTreeSet<&'static str>> = BTreeMap::new();
    for (mod_name, mod_out) in results.fields() {
        for (key, _) in mod_out.fields() {
            if let Some(verb) = stream_entry_verb(key) {
                tails.entry(mod_name.clone()).or_default().insert(verb);
                fams.entry((
                    mod_name.clone(),
                    stream_driver_family_prefix(key, verb),
                ))
                .or_default()
                .insert(verb);
            }
        }
    }
    let driver_like: BTreeSet<String> = tails
        .iter()
        .filter(|(_, s)| s.len() >= 6)
        .map(|(m, _)| m.clone())
        .collect();
    let driver_fams: BTreeSet<(String, String)> = fams
        .iter()
        .filter(|(_, s)| s.len() >= 3)
        .map(|(m, _)| m.clone())
        .collect();
    let mut changes = Vec::new();
    for mod_name in sorted_keys(results) {
        if !family && !driver_like.contains(&mod_name) {
            continue;
        }
        let keys = sorted_keys(results.get(&mod_name).unwrap());
        for key in keys {
            let (conf, old_proto) = {
                let e = entry(results, &mod_name, &key).unwrap();
                (
                    fs(e, "sig_confidence").map(|s| s.to_string()),
                    fs(e, "prototype").map(|s| s.to_string()),
                )
            };
            if conf.as_deref() != Some("none") {
                continue;
            }
            let verb = match stream_entry_verb(&key) {
                Some(v) => v,
                None => continue,
            };
            let fam = (mod_name.clone(), stream_driver_family_prefix(&key, verb));
            if family && !driver_fams.contains(&fam) {
                continue;
            }
            let proto = match stream_driver_prototype(&key, verb, ce_version) {
                Some(p) => p,
                None => continue,
            };
            let mut tags = vec![
                "v5:source:stream-contract".to_string(),
                format!("ce:stream-driver-{verb}"),
            ];
            if family {
                tags.push("v5:source:stream-family".to_string());
            }
            let e = entry_mut(results, &mod_name, &key).unwrap();
            let mut evidence = evidence_of(e);
            for tag in &tags {
                if !evidence.contains(tag) {
                    evidence.push(tag.clone());
                }
            }
            let mut change = obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
                ("verb", Json::str(verb)),
                ("old_prototype", opt_str(&old_proto)),
                ("new_prototype", Json::str(&proto)),
                ("old_tier", opt_str(&conf)),
                ("new_tier", Json::str("low")),
                (
                    "tags_added",
                    Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                ),
            ]);
            if family {
                let verbs = &fams[&fam];
                change.set(
                    "family",
                    obj(vec![
                        ("module", Json::str(&fam.0)),
                        ("prefix", Json::str(&fam.1)),
                        ("n_verbs", Json::int(verbs.len() as i64)),
                        (
                            "verbs",
                            Json::Arr(verbs.iter().map(|v| Json::str(v)).collect()),
                        ),
                    ]),
                );
            }
            changes.push(change);
            e.set("prototype", Json::str(&proto));
            e.set("sig_confidence", Json::str("low"));
            e.set("sig_source", Json::str("inferred"));
            set_evidence(e, evidence);
        }
    }
    changes
}

pub fn apply_stream_driver_rule(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
) -> Vec<Json> {
    stream_rewrite(results, ce_version, false)
}
pub fn apply_stream_driver_family_rule(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
) -> Vec<Json> {
    stream_rewrite(results, ce_version, true)
}

/// Contract argc for one stream-interface verb.  `Init` depends on
/// the image-derived CE version; every other verb is fixed by the
/// family contract table.
pub fn stream_contract_argc(
    verb: &str,
    ce_version: Option<(i64, i64)>,
) -> Option<i64> {
    if verb == "Init" {
        driver_init_argc(ce_version)
    } else {
        stream_driver_argc(verb)
    }
}

/// Contract parameter (type, name) list for one verb.  Only the
/// positions a gate appends take these types; filed positions keep
/// their own inferred types.  The IOControl pointer/scalar pattern
/// is the modal position type among conforming family members in
/// the image (pointer positions 0/2/4/6, scalar 1/3/5); no
/// semantic role is claimed for any position.
fn stream_contract_params(
    verb: &str,
    ce_version: Option<(i64, i64)>,
) -> Option<Vec<(String, String)>> {
    if verb == "Init" {
        let argc = driver_init_argc(ce_version)?;
        if argc == 1 {
            return Some(vec![("DWORD".into(), "dwContext".into())]);
        }
        let major = ce_version.unwrap().0;
        let second = if major == 5 {
            ("DWORD".into(), "dwBusContext".into())
        } else {
            ("LPCVOID".into(), "lpvBusContext".into())
        };
        return Some(vec![("LPCTSTR".into(), "pContext".into()), second]);
    }
    if verb == "IOControl" {
        let types = [
            "LPVOID", "DWORD", "LPVOID", "DWORD", "LPVOID", "DWORD",
            "LPVOID",
        ];
        return Some(
            types
                .iter()
                .enumerate()
                .map(|(i, t)| (t.to_string(), format!("a{i}")))
                .collect(),
        );
    }
    let argc = stream_driver_argc(verb)?;
    Some(
        (0..argc)
            .map(|i| ("DWORD".to_string(), format!("a{i}")))
            .collect(),
    )
}

/// Stream-family members of `results`: `(module, export) -> verb`
/// for every export whose (module, prefix) family exports at
/// least four distinct stream-interface verbs.  The verb-set
/// co-occurrence is the image evidence that the family shares one
/// calling contract; a lone verb-shaped name is not a family.
pub fn stream_family_members(
    results: &Json,
) -> BTreeMap<(String, String), &'static str> {
    let mut fams: BTreeMap<(String, String), BTreeSet<&'static str>> =
        BTreeMap::new();
    for (mod_name, mod_out) in results.fields() {
        for (key, _) in mod_out.fields() {
            if let Some(verb) = stream_entry_verb(key) {
                fams.entry((
                    mod_name.clone(),
                    stream_driver_family_prefix(key, verb),
                ))
                .or_default()
                .insert(verb);
            }
        }
    }
    let mut members = BTreeMap::new();
    for (mod_name, mod_out) in results.fields() {
        for (key, _) in mod_out.fields() {
            if let Some(verb) = stream_entry_verb(key) {
                let fam = (
                    mod_name.clone(),
                    stream_driver_family_prefix(key, verb),
                );
                if fams.get(&fam).map(|s| s.len()).unwrap_or(0) >= 4 {
                    members.insert((mod_name.clone(), key.clone()), verb);
                }
            }
        }
    }
    members
}

/// Strong counter-evidence against raising a filed argc to the
/// family contract: direct caller setup agreeing with the filed
/// argc, a mangled-name prototype, a forwarder, or an unresolved
/// dispute marker.  Body-side under-use (prologue length, register
/// contact) is deliberately not counter-evidence: an unused
/// trailing parameter is invisible in the callee body.
fn family_contract_veto(evidence: &[String]) -> Option<&'static str> {
    for t in evidence {
        if let Some(rest) = t.strip_prefix("callsites:") {
            if let Some(n) = rest.strip_suffix("-agree") {
                if n.parse::<i64>().map(|v| v >= 1).unwrap_or(false) {
                    return Some("callsite-agree");
                }
            }
        }
        if t.contains("demangle") || t.contains("mangled") {
            return Some("mangled-prototype");
        }
        if t.starts_with("forwarder:") {
            return Some("forwarder");
        }
        for block in [
            "split", "dispute", "conflict", "withdrawn",
            "ghidra:disagree",
        ] {
            if t.contains(block) {
                return Some("dispute-marker");
            }
        }
    }
    None
}

/// Family-contract gate (final inference layer): a stream-family
/// member filed below its contract argc is raised to the contract
/// argc, keeping filed position types and appending contract
/// position types.  Owncode under-estimation (unused trailing
/// parameters) does not outrank the family contract; strong
/// counter-evidence (see `family_contract_veto`) holds the row,
/// and a filed argc above the contract is never truncated.
/// Returns (changes, held).
pub fn apply_stream_family_contract_gate(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
) -> (Vec<Json>, Vec<Json>) {
    let members = stream_family_members(results);
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for ((mod_name, key), verb) in &members {
        let verb = *verb;
        let Some(contract) = stream_contract_argc(verb, ce_version)
        else {
            continue;
        };
        let (proto, conf, kind, source, evidence) = {
            let e = entry(results, mod_name, key).unwrap();
            (
                fs(e, "prototype").map(|s| s.to_string()),
                fs(e, "sig_confidence").map(|s| s.to_string()),
                fs(e, "export_kind").map(|s| s.to_string()),
                fs(e, "sig_source").map(|s| s.to_string()),
                evidence_of(e),
            )
        };
        let Some(proto) = proto else { continue };
        if kind.as_deref() == Some("data") || proto.contains("...") {
            continue;
        }
        let (_, _, filed) =
            parse_prototype(proto.trim_end_matches(';'));
        let Some(filed) = filed.map(|v| v as i64) else {
            continue;
        };
        if filed == contract {
            continue;
        }
        let hold = |held: &mut Vec<Json>, reason: &str| {
            held.push(obj(vec![
                ("module", Json::str(mod_name)),
                ("export", Json::str(key)),
                ("verb", Json::str(verb)),
                ("filed_argc", Json::int(filed)),
                ("contract_argc", Json::int(contract)),
                ("reason", Json::str(reason)),
            ]));
        };
        if filed > contract {
            hold(&mut held, "filed-above-contract");
            continue;
        }
        if source.as_deref() == Some("unknown") {
            hold(&mut held, "unknown-source");
            continue;
        }
        if let Some(reason) = family_contract_veto(&evidence) {
            hold(&mut held, reason);
            continue;
        }
        let Some(params) = stream_contract_params(verb, ce_version)
        else {
            continue;
        };
        // Keep filed parameters verbatim; append contract
        // parameters for the missing trailing positions.
        let inner = proto
            .trim_end_matches(';')
            .rsplit_once('(')
            .map(|(_, rest)| rest.trim_end_matches(')').trim())
            .unwrap_or("");
        let mut parts: Vec<String> = if inner.is_empty()
            || inner == "void"
        {
            Vec::new()
        } else {
            inner.split(',').map(|p| p.trim().to_string()).collect()
        };
        if parts.len() as i64 != filed {
            hold(&mut held, "unparseable-filed-params");
            continue;
        }
        for i in filed..contract {
            let (ty, name) = &params[i as usize];
            parts.push(format!("{ty} {name}"));
        }
        let ret = parse_prototype(proto.trim_end_matches(';'))
            .0
            .unwrap_or_else(|| "DWORD".to_string());
        let new_proto =
            format!("{ret} {key}({});", parts.join(", "));
        let tags = vec![
            "v5:source:stream-contract".to_string(),
            format!("ce:stream-driver-{verb}"),
            format!(
                "family-contract-gate:argc-{filed}-to-{contract}"
            ),
        ];
        let e = entry_mut(results, mod_name, key).unwrap();
        let mut ev = evidence_of(e);
        for tag in &tags {
            if !ev.contains(tag) {
                ev.push(tag.clone());
            }
        }
        e.set("prototype", Json::str(&new_proto));
        set_evidence(e, ev);
        changes.push(obj(vec![
            ("module", Json::str(mod_name)),
            ("export", Json::str(key)),
            ("verb", Json::str(verb)),
            ("old_prototype", Json::str(&proto)),
            ("new_prototype", Json::str(&new_proto)),
            ("old_tier", opt_str(&conf)),
            ("new_tier", opt_str(&conf)),
            (
                "tags_added",
                Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
            ),
        ]));
    }
    (changes, held)
}

pub const TWIN_TRANSFER_TAG: &str = "v5:source:round6:twin-transfer";

// ---------------------------------------------------------------------------
// infer_rules (infer_signatures-reachable subset)
// ---------------------------------------------------------------------------

pub fn is_jumpthrough_stub(own: Option<&Json>) -> bool {
    let own = match own {
        Some(o) if o.truthy() => o,
        _ => return false,
    };
    if !fb(own, "is_stub") {
        return false;
    }
    if fb(own, "argc_stack") {
        return false;
    }
    if fb(own, "arg_deref") {
        return false;
    }
    let calls = farr(own, "call_live");
    if calls.len() != 1 {
        return false;
    }
    let targets = farr(own, "jumpthrough_targets");
    if targets.len() != 1 {
        return false;
    }
    let c0 = calls[0].as_arr().and_then(|a| a.first()).cloned();
    let t0 = targets[0].as_arr().and_then(|a| a.first()).cloned();
    c0 == t0
}

pub fn apply_twin_transfer_rule(
    results: &mut Json,
    exclude_keys: Option<&BTreeSet<(String, String)>>,
    extra_tag: Option<&str>,
    include_keys: Option<&BTreeSet<(String, String)>>,
) -> Vec<Json> {
    // twins: key -> [(mod, argc, types, prototype)]
    let mut twins: BTreeMap<String, Vec<(String, i64, Vec<String>, Option<String>)>> =
        BTreeMap::new();
    for (mod_name, mod_out) in results.fields() {
        for (key, e) in mod_out.fields() {
            if !matches!(fs(e, "sig_confidence"), Some("medium") | Some("high")) {
                continue;
            }
            if is_mangled_data_export(Some(key)) {
                continue;
            }
            let (_ret, types, argc) =
                parse_prototype(fs(e, "prototype").unwrap_or("").trim_end_matches(';'));
            if let Some(argc) = argc {
                twins.entry(key.clone()).or_default().push((
                    mod_name.clone(),
                    argc as i64,
                    types,
                    fs(e, "prototype").map(|s| s.to_string()),
                ));
            }
        }
    }
    let mut changes = Vec::new();
    for mod_name in sorted_keys(results) {
        for key in sorted_keys(results.get(&mod_name).unwrap()) {
            let (conf, old_proto) = {
                let e = entry(results, &mod_name, &key).unwrap();
                (
                    fs(e, "sig_confidence").map(|s| s.to_string()),
                    fs(e, "prototype").map(|s| s.to_string()),
                )
            };
            if conf.as_deref() != Some("none") {
                continue;
            }
            if is_mangled_data_export(Some(&key)) {
                continue;
            }
            if let Some(inc) = include_keys {
                if !inc.contains(&(mod_name.clone(), key.clone())) {
                    continue;
                }
            }
            if let Some(exc) = exclude_keys {
                if exc.contains(&(mod_name.clone(), key.clone())) {
                    continue;
                }
            }
            let mut cands: Vec<_> = twins
                .get(&key)
                .map(|v| {
                    v.iter()
                        .filter(|t| t.0 != mod_name)
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            cands.sort();
            if cands.is_empty() {
                continue;
            }
            let distinct: BTreeSet<(i64, Vec<String>)> =
                cands.iter().map(|t| (t.1, t.2.clone())).collect();
            if distinct.len() != 1 {
                continue;
            }
            let proto = cands[0].3.clone();
            let ret_variants: BTreeSet<Option<String>> = cands
                .iter()
                .map(|t| {
                    parse_prototype(t.3.as_deref().unwrap_or("").trim_end_matches(';')).0
                })
                .collect();
            let mut tags = vec![
                TWIN_TRANSFER_TAG.to_string(),
                format!("round6:twin-agree:{}", cands.len()),
            ];
            if let Some(extra) = extra_tag {
                if !tags.iter().any(|t| t == extra) {
                    tags.push(extra.to_string());
                }
            }
            let e = entry_mut(results, &mod_name, &key).unwrap();
            let mut evidence = evidence_of(e);
            for tag in &tags {
                if !evidence.contains(tag) {
                    evidence.push(tag.clone());
                }
            }
            let mut twin_modules: Vec<String> =
                cands.iter().map(|t| t.0.clone()).collect();
            twin_modules.sort();
            let mut change = obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
                (
                    "twin_modules",
                    Json::Arr(twin_modules.iter().map(|m| Json::str(m)).collect()),
                ),
                ("twin_argc", Json::int(cands[0].1)),
                ("old_prototype", opt_str(&old_proto)),
                ("new_prototype", opt_str(&proto)),
                ("old_tier", opt_str(&conf)),
                ("new_tier", Json::str("low")),
                (
                    "tags_added",
                    Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                ),
            ]);
            if ret_variants.len() > 1 {
                change.set(
                    "twin_return_variants",
                    Json::Arr(
                        ret_variants
                            .iter()
                            .map(|r| opt_str(r))
                            .collect(),
                    ),
                );
            }
            changes.push(change);
            e.set("prototype", opt_str(&proto));
            e.set("sig_confidence", Json::str("low"));
            e.set("sig_source", Json::str("inferred"));
            set_evidence(e, evidence);
        }
    }
    changes
}

pub fn apply_placeholder_twin_transfer(results: &mut Json) -> Vec<Json> {
    let mut twins: BTreeMap<
        String,
        Vec<(String, i64, Vec<String>, Option<String>, Vec<String>)>,
    > = BTreeMap::new();
    for (mod_name, mod_out) in results.fields() {
        for (key, e) in mod_out.fields() {
            if !matches!(fs(e, "sig_confidence"), Some("medium") | Some("high")) {
                continue;
            }
            if is_mangled_data_export(Some(key)) {
                continue;
            }
            let (_ret, types, argc) =
                parse_prototype(fs(e, "prototype").unwrap_or("").trim_end_matches(';'));
            if let Some(argc) = argc {
                twins.entry(key.clone()).or_default().push((
                    mod_name.clone(),
                    argc as i64,
                    types,
                    fs(e, "prototype").map(|s| s.to_string()),
                    evidence_of(e),
                ));
            }
        }
    }
    let mut changes = Vec::new();
    for mod_name in sorted_keys(results) {
        for key in sorted_keys(results.get(&mod_name).unwrap()) {
            let (conf, old_proto) = {
                let e = entry(results, &mod_name, &key).unwrap();
                (
                    fs(e, "sig_confidence").map(|s| s.to_string()),
                    fs(e, "prototype").map(|s| s.to_string()),
                )
            };
            if conf.as_deref() != Some("low") {
                continue;
            }
            if is_mangled_data_export(Some(&key)) {
                continue;
            }
            let proto = old_proto.clone().unwrap_or_default();
            if proto.trim() != format!("void *{key}(void);") {
                continue;
            }
            let mut cands: Vec<_> = twins
                .get(&key)
                .map(|v| {
                    v.iter()
                        .filter(|t| t.0 != mod_name)
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            cands.sort();
            if cands.is_empty() {
                continue;
            }
            let distinct: BTreeSet<(i64, Vec<String>)> =
                cands.iter().map(|t| (t.1, t.2.clone())).collect();
            if distinct.len() != 1 {
                continue;
            }
            let anchor = cands[0].clone();
            if anchor.3.as_deref() == Some(proto.trim()) {
                continue;
            }
            let mut agree = 0i64;
            for t in &anchor.4 {
                if t.starts_with("callsites:") && t.ends_with("-agree") {
                    if let Some(n) = t
                        .split(':')
                        .nth(1)
                        .and_then(|s| s.split('-').next())
                        .and_then(|s| s.parse::<i64>().ok())
                    {
                        agree = agree.max(n);
                    }
                }
            }
            if agree < 2 {
                continue;
            }
            if anchor.4.iter().any(|t| t.contains("void-sig")) {
                continue;
            }
            let tags = vec!["round23:placeholder-twin-transfer".to_string()];
            let e = entry_mut(results, &mod_name, &key).unwrap();
            let mut evidence = evidence_of(e);
            for tag in &tags {
                if !evidence.contains(tag) {
                    evidence.push(tag.clone());
                }
            }
            let mut twin_modules: Vec<String> =
                cands.iter().map(|t| t.0.clone()).collect();
            twin_modules.sort();
            changes.push(obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
                (
                    "twin_modules",
                    Json::Arr(twin_modules.iter().map(|m| Json::str(m)).collect()),
                ),
                ("twin_argc", Json::int(anchor.1)),
                ("old_prototype", opt_str(&old_proto)),
                ("new_prototype", opt_str(&anchor.3)),
                ("old_tier", opt_str(&conf)),
                ("new_tier", Json::str("low")),
                (
                    "tags_added",
                    Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                ),
                ("anchor", Json::str(&format!("{}:{}", anchor.0, key))),
            ]));
            e.set("prototype", opt_str(&anchor.3));
            e.set("sig_source", Json::str("inferred"));
            set_evidence(e, evidence);
        }
    }
    changes
}

fn owncode_map(analyses: &[Json]) -> HashMap<(String, String), Json> {
    let mut owncode = HashMap::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_lowercase();
        if let Some(oc) = a.get("owncode") {
            for (key, own) in oc.fields() {
                owncode.insert((mod_name.clone(), key.clone()), own.clone());
            }
        }
    }
    owncode
}

pub fn apply_mode_correct_twin_propagation(
    results: &mut Json,
    analyses: &[Json],
) -> (Vec<Json>, Vec<Json>) {
    let owncode = owncode_map(analyses);
    let mut forwarders: BTreeSet<(String, String)> = BTreeSet::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if e.get("forwarder").map(|v| !matches!(v, Json::Null)).unwrap_or(false) {
                forwarders.insert((
                    mod_name.clone(),
                    fs(e, "key").unwrap_or("").to_string(),
                ));
            }
        }
    }
    let by_lower: HashMap<String, String> = results
        .fields()
        .iter()
        .map(|(m, _)| (m.to_lowercase(), m.clone()))
        .collect();
    let mut changes = Vec::new();
    let mut held = Vec::new();
    for mod_name in sorted_keys(results) {
        for key in sorted_keys(results.get(&mod_name).unwrap()) {
            let (ev, src_proto) = {
                let e = entry(results, &mod_name, &key).unwrap();
                (
                    evidence_of(e),
                    fs(e, "prototype").map(|s| s.to_string()),
                )
            };
            let mut k_val: Option<i64> = None;
            for t in &ev {
                if let Some(rest) = t.strip_prefix("callsites:mode-correct-") {
                    k_val = rest.parse::<i64>().ok();
                }
            }
            let k_val = match k_val {
                Some(v) => v,
                None => continue,
            };
            let lower = mod_name.to_lowercase();
            let twin_lower = if let Some(rest) = lower.strip_prefix("k.") {
                rest.to_string()
            } else {
                format!("k.{lower}")
            };
            let twin_mod = match by_lower.get(&twin_lower) {
                Some(m) => m.clone(),
                None => {
                    held.push(obj(vec![
                        ("module", Json::str(&mod_name)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("no-twin-module")),
                    ]));
                    continue;
                }
            };
            let target = entry(results, &twin_mod, &key).cloned();
            let target = match target {
                Some(t) => t,
                None => {
                    held.push(obj(vec![
                        ("module", Json::str(&twin_mod)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("no-twin-export")),
                    ]));
                    continue;
                }
            };
            let (_s_ret, s_types, s_argc) = parse_prototype(
                src_proto.as_deref().unwrap_or("").trim_end_matches(';'),
            );
            if s_argc.map(|a| a as i64) != Some(k_val)
                || s_types.iter().any(|t| t == "...")
            {
                held.push(obj(vec![
                    ("module", Json::str(&twin_mod)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("source-unparsable")),
                ]));
                continue;
            }
            let (t_ret, _t_types, t_argc) = parse_prototype(
                fs(&target, "prototype").unwrap_or("").trim_end_matches(';'),
            );
            if t_argc.is_none() {
                held.push(obj(vec![
                    ("module", Json::str(&twin_mod)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("target-unparsable")),
                ]));
                continue;
            }
            if t_argc.map(|a| a as i64) != Some(k_val - 1) {
                held.push(obj(vec![
                    ("module", Json::str(&twin_mod)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("gap-not-1")),
                ]));
                continue;
            }
            if forwarders.contains(&(twin_lower.clone(), key.clone())) {
                held.push(obj(vec![
                    ("module", Json::str(&twin_mod)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("forwarder")),
                ]));
                continue;
            }
            if variadic_name(&key) {
                held.push(obj(vec![
                    ("module", Json::str(&twin_mod)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("variadic")),
                ]));
                continue;
            }
            let own_t = owncode.get(&(twin_lower.clone(), key.clone()));
            let own_t = match own_t {
                Some(o) => o.clone(),
                None => {
                    held.push(obj(vec![
                        ("module", Json::str(&twin_mod)),
                        ("export", Json::str(&key)),
                        ("reason", Json::str("no-owncode")),
                    ]));
                    continue;
                }
            };
            if fb(&own_t, "sealed_zero") {
                held.push(obj(vec![
                    ("module", Json::str(&twin_mod)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("sealed")),
                ]));
                continue;
            }
            let own_floor = fi(&own_t, "argc");
            if own_floor.map(|v| v > k_val).unwrap_or(false) {
                held.push(obj(vec![
                    ("module", Json::str(&twin_mod)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("own-floor-exceeds")),
                ]));
                continue;
            }
            let p = k_val - 1;
            let is_wrapper = fb(&own_t, "is_stub")
                || fb(&own_t, "is_thunk")
                || fb(&own_t, "is_tailcall_alias");
            if !body_live_regs(&own_t).contains(&p) && !is_wrapper {
                held.push(obj(vec![
                    ("module", Json::str(&twin_mod)),
                    ("export", Json::str(&key)),
                    ("reason", Json::str("body-does-not-forward")),
                ]));
                continue;
            }
            let arg_types: BTreeMap<i64, String> = (0..k_val)
                .map(|i| (i, s_types[i as usize].clone()))
                .collect();
            let new_proto = build_inferred_prototype(
                &key,
                Some(k_val),
                &arg_types,
                t_ret.as_deref().unwrap_or(""),
            );
            let tag = format!("callsites:mode-correct-twin-{k_val}");
            let tgt = entry_mut(results, &twin_mod, &key).unwrap();
            let mut evidence = evidence_of(tgt);
            if !evidence.contains(&tag) {
                evidence.push(tag.clone());
            }
            changes.push(obj(vec![
                ("module", Json::str(&twin_mod)),
                ("export", Json::str(&key)),
                ("source_module", Json::str(&mod_name)),
                (
                    "old_prototype",
                    opt_str(&fs(&target, "prototype").map(|s| s.to_string())),
                ),
                ("new_prototype", Json::str(&new_proto)),
                (
                    "old_tier",
                    opt_str(&fs(&target, "sig_confidence").map(|s| s.to_string())),
                ),
                (
                    "new_tier",
                    opt_str(&fs(&target, "sig_confidence").map(|s| s.to_string())),
                ),
                ("tags_added", Json::Arr(vec![Json::str(&tag)])),
            ]));
            tgt.set("prototype", Json::str(&new_proto));
            set_evidence(tgt, evidence);
        }
    }
    (changes, held)
}

pub fn apply_forward_wrapper_rule(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let by_mod: HashMap<String, &Json> = analyses
        .iter()
        .map(|a| (fs(a, "module").unwrap_or("").to_string(), a))
        .collect();
    let mut forwarders: BTreeSet<(String, String)> = BTreeSet::new();
    for a in analyses {
        for e in farr(a, "exports") {
            if e.get("forwarder").map(|v| !matches!(v, Json::Null)).unwrap_or(false) {
                forwarders.insert((
                    fs(a, "module").unwrap_or("").to_string(),
                    fs(e, "key").unwrap_or("").to_string(),
                ));
            }
        }
    }
    let mut exports_by_rva: HashMap<String, HashMap<i64, String>> = HashMap::new();
    for a in analyses {
        let mut by_rva = HashMap::new();
        for e in farr(a, "exports") {
            if e.get("forwarder").map(|v| matches!(v, Json::Null)).unwrap_or(true) {
                if let Some(rva) = fi(e, "rva") {
                    by_rva.insert(rva & !1, fs(e, "key").unwrap_or("").to_string());
                }
            }
        }
        exports_by_rva.insert(fs(a, "module").unwrap_or("").to_string(), by_rva);
    }
    let mut changes = Vec::new();
    for mod_name in sorted_keys(results) {
        let owncode = by_mod
            .get(&mod_name)
            .and_then(|a| a.get("owncode"))
            .cloned()
            .unwrap_or(Json::Obj(Vec::new()));
        for key in sorted_keys(results.get(&mod_name).unwrap()) {
            let (conf, old_proto) = {
                let e = entry(results, &mod_name, &key).unwrap();
                (
                    fs(e, "sig_confidence").map(|s| s.to_string()),
                    fs(e, "prototype").map(|s| s.to_string()),
                )
            };
            if conf.as_deref() != Some("none") {
                continue;
            }
            if forwarders.contains(&(mod_name.clone(), key.clone())) {
                continue;
            }
            let own = owncode.get(&key).cloned().unwrap_or(Json::Obj(Vec::new()));
            let cand_k = fi(&own, "passthrough_argc");
            let cand_k = match cand_k {
                Some(k) if k != 0 => k,
                _ => continue,
            };
            let mut anchor_cands: Vec<(i64, Vec<String>, String)> = Vec::new();
            for pair in farr(&own, "passthrough_calls") {
                let arr = match pair.as_arr() {
                    Some(a) if a.len() >= 2 => a,
                    _ => continue,
                };
                let tgt_rva = match arr[0].as_i64() {
                    Some(v) => v,
                    None => continue,
                };
                let live_regs: BTreeSet<i64> = arr[1]
                    .as_arr()
                    .map(|a| ints(a).into_iter().collect())
                    .unwrap_or_default();
                let callee_key = exports_by_rva
                    .get(&mod_name)
                    .and_then(|m| m.get(&(tgt_rva & !1)))
                    .cloned();
                let callee_key = match callee_key {
                    Some(k) => k,
                    None => continue,
                };
                let anchor = entry(results, &mod_name, &callee_key).cloned();
                let anchor = match anchor {
                    Some(a) => a,
                    None => continue,
                };
                if !matches!(fs(&anchor, "sig_confidence"), Some("medium") | Some("high")) {
                    continue;
                }
                let (_a_ret, a_types, a_argc) = parse_prototype(
                    fs(&anchor, "prototype").unwrap_or("").trim_end_matches(';'),
                );
                let a_argc = match a_argc {
                    Some(v) => v as i64,
                    None => continue,
                };
                if (0..a_argc).all(|r| live_regs.contains(&r)) {
                    anchor_cands.push((a_argc, a_types, callee_key));
                }
            }
            let mut new_tier = "low";
            let mut new_proto: Option<String> = None;
            let mut anchor_key: Option<String> = None;
            if !anchor_cands.is_empty() {
                let distinct: BTreeSet<(i64, Vec<String>)> = anchor_cands
                    .iter()
                    .map(|(a, t, _)| (*a, t.clone()))
                    .collect();
                if distinct.len() == 1 {
                    let mut sorted = anchor_cands.clone();
                    sorted.sort();
                    let (a_argc, a_types, ak) = sorted[0].clone();
                    let ret = choose_ret(&own, &[]).unwrap_or("DWORD");
                    let arg_types: BTreeMap<i64, String> = a_types
                        .iter()
                        .enumerate()
                        .map(|(i, t)| (i as i64, t.clone()))
                        .collect();
                    new_proto = Some(build_inferred_prototype(
                        &key,
                        Some(a_argc),
                        &arg_types,
                        ret,
                    ));
                    new_tier = "medium";
                    anchor_key = Some(ak);
                }
            }
            let new_proto = match new_proto {
                Some(p) => p,
                None => {
                    let ret = choose_ret(&own, &[]).unwrap_or("DWORD");
                    build_inferred_prototype(&key, Some(cand_k), &BTreeMap::new(), ret)
                }
            };
            let tags = vec![
                "v5:source:wrapper-forward".to_string(),
                if new_tier == "medium" {
                    "wrapper-forward:anchored".to_string()
                } else {
                    "wrapper-forward:passthrough".to_string()
                },
            ];
            let e = entry_mut(results, &mod_name, &key).unwrap();
            let mut evidence = evidence_of(e);
            for tag in &tags {
                if !evidence.contains(tag) {
                    evidence.push(tag.clone());
                }
            }
            let mut change = obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
                ("old_prototype", opt_str(&old_proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", opt_str(&conf)),
                ("new_tier", Json::str(new_tier)),
                (
                    "tags_added",
                    Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                ),
                ("passthrough_argc", Json::int(cand_k)),
            ]);
            if let Some(ak) = &anchor_key {
                change.set("anchor", Json::str(&format!("{mod_name}:{ak}")));
            }
            changes.push(change);
            e.set("prototype", Json::str(&new_proto));
            e.set("sig_confidence", Json::str(new_tier));
            e.set("sig_source", Json::str("inferred"));
            set_evidence(e, evidence);
        }
    }
    changes
}

pub fn apply_twin_anchored_wrapper_rule(
    results: &mut Json,
    analyses: &[Json],
) -> Vec<Json> {
    let by_mod: HashMap<String, &Json> = analyses
        .iter()
        .map(|a| (fs(a, "module").unwrap_or("").to_string(), a))
        .collect();
    let mut forwarders: BTreeSet<(String, String)> = BTreeSet::new();
    for a in analyses {
        for e in farr(a, "exports") {
            if e.get("forwarder").map(|v| !matches!(v, Json::Null)).unwrap_or(false) {
                forwarders.insert((
                    fs(a, "module").unwrap_or("").to_string(),
                    fs(e, "key").unwrap_or("").to_string(),
                ));
            }
        }
    }
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert(
                    (fs(a, "module").unwrap_or("").to_string(), ord),
                    e,
                );
            }
        }
    }
    let mut site_argcs: HashMap<(String, String), Vec<i64>> = HashMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            if dll.is_empty() {
                continue;
            }
            let key = resolve_ordinal_key(
                &dll,
                fs(cs, "target_key").unwrap_or(""),
                &by_dll_ord,
            );
            if let Some(argc) = fi(cs, "argc") {
                site_argcs.entry((dll, key)).or_default().push(argc);
            }
        }
    }
    let mut changes = Vec::new();
    for mod_name in sorted_keys(results) {
        let twin_mod = if let Some(rest) = mod_name.strip_prefix("k.") {
            rest.to_string()
        } else {
            format!("k.{mod_name}")
        };
        if results.get(&twin_mod).is_none() {
            continue;
        }
        let owncode = by_mod
            .get(&mod_name)
            .and_then(|a| a.get("owncode"))
            .cloned()
            .unwrap_or(Json::Obj(Vec::new()));
        for key in sorted_keys(results.get(&mod_name).unwrap()) {
            let (conf, ev, old_proto) = {
                let e = entry(results, &mod_name, &key).unwrap();
                (
                    fs(e, "sig_confidence").map(|s| s.to_string()),
                    evidence_of(e),
                    fs(e, "prototype").map(|s| s.to_string()),
                )
            };
            if conf.as_deref() != Some("low") {
                continue;
            }
            if !ev.iter().any(|t| t == "wrapper-forward:passthrough") {
                continue;
            }
            if forwarders.contains(&(mod_name.clone(), key.clone())) {
                continue;
            }
            let own = owncode.get(&key).cloned().unwrap_or(Json::Obj(Vec::new()));
            let cand_k = match fi(&own, "passthrough_argc") {
                Some(k) if k != 0 => k,
                _ => continue,
            };
            let twin = entry(results, &twin_mod, &key).cloned();
            let twin = match twin {
                Some(t) => t,
                None => continue,
            };
            if !matches!(fs(&twin, "sig_confidence"), Some("medium") | Some("high")) {
                continue;
            }
            let (t_ret, t_types, t_argc) = parse_prototype(
                fs(&twin, "prototype").unwrap_or("").trim_end_matches(';'),
            );
            if t_argc.map(|a| a as i64) != Some(cand_k) {
                continue;
            }
            let mut veto = false;
            for m2 in [&mod_name, &twin_mod] {
                if let Some(argcs) = site_argcs.get(&(m2.clone(), key.clone())) {
                    if argcs.iter().any(|a| *a > cand_k) {
                        veto = true;
                    }
                }
            }
            if veto {
                continue;
            }
            let ret = choose_ret(&own, &[]).unwrap_or("DWORD");
            if t_ret.as_deref() == Some("void") && fb(&own, "returns_value") {
                continue;
            }
            if !matches!(t_ret.as_deref(), None | Some("void"))
                && !fb(&own, "returns_value")
                && fb(&own, "saw_return")
            {
                continue;
            }
            let arg_types: BTreeMap<i64, String> = t_types
                .iter()
                .enumerate()
                .map(|(i, t)| (i as i64, t.clone()))
                .collect();
            let new_proto =
                build_inferred_prototype(&key, Some(cand_k), &arg_types, ret);
            let tags = vec![
                "v5:source:wrapper-forward".to_string(),
                "wrapper-forward:twin-anchored".to_string(),
            ];
            let e = entry_mut(results, &mod_name, &key).unwrap();
            let mut evidence = evidence_of(e);
            for tag in &tags {
                if !evidence.contains(tag) {
                    evidence.push(tag.clone());
                }
            }
            changes.push(obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
                ("old_prototype", opt_str(&old_proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("old_tier", opt_str(&conf)),
                ("new_tier", Json::str("medium")),
                (
                    "tags_added",
                    Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
                ),
                ("passthrough_argc", Json::int(cand_k)),
                ("anchor", Json::str(&format!("{twin_mod}:{key}"))),
            ]));
            e.set("prototype", Json::str(&new_proto));
            e.set("sig_confidence", Json::str("medium"));
            e.set("sig_source", Json::str("inferred"));
            set_evidence(e, evidence);
        }
    }
    changes
}

/// `_FORWARDER_NAME_RE`: ^([A-Za-z0-9_]+)(?:\.dll)?\.#(\d+)$ (i)
fn forwarder_name_match(fwd: &str) -> Option<(String, i64)> {
    let s = fwd.trim();
    let hash = s.rfind(".#")?;
    let (head, digits) = (&s[..hash], &s[hash + 2..]);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let name = if head.to_lowercase().ends_with(".dll") {
        &head[..head.len() - 4]
    } else {
        head
    };
    if name.is_empty()
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    Some((name.to_string(), digits.parse().ok()?))
}

pub fn forwarder_rename_map(analyses: &[Json]) -> BTreeMap<(String, i64), String> {
    let mut raw: BTreeMap<(String, i64), String> = BTreeMap::new();
    let mut dropped: BTreeSet<(String, i64)> = BTreeSet::new();
    for a in analyses {
        for e in farr(a, "exports") {
            let fwd = match fs(e, "forwarder") {
                Some(v) if !v.is_empty() => v,
                _ => continue,
            };
            let name = match fs(e, "name") {
                Some(n) => n,
                None => continue,
            };
            let (target_name, ordinal) = match forwarder_name_match(fwd) {
                Some(v) => v,
                None => continue,
            };
            let target = format!("{}.dll", target_name.to_lowercase());
            let key = (target, ordinal);
            if dropped.contains(&key) {
                continue;
            }
            if raw.get(&key).map(|v| v != name).unwrap_or(false) {
                raw.remove(&key);
                dropped.insert(key);
            } else {
                raw.insert(key, name.to_string());
            }
        }
    }
    let by_module: HashMap<String, BTreeSet<i64>> = analyses
        .iter()
        .map(|a| {
            (
                fs(a, "module").unwrap_or("").to_string(),
                farr(a, "exports")
                    .iter()
                    .filter_map(|e| fi(e, "ordinal"))
                    .collect(),
            )
        })
        .collect();
    let snapshot: Vec<((String, i64), String)> =
        raw.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    for ((target, ordinal), name) in snapshot {
        let twin = format!("k.{target}");
        if by_module
            .get(&twin)
            .map(|ords| ords.contains(&ordinal))
            .unwrap_or(false)
        {
            let key = (twin, ordinal);
            if dropped.contains(&key) {
                continue;
            }
            if raw.get(&key).map(|v| v != &name).unwrap_or(false) {
                raw.remove(&key);
                dropped.insert(key);
            } else {
                raw.insert(key, name);
            }
        }
    }
    raw
}

fn forwarder_rename_per_module(
    analyses: &[Json],
    rename_map: &BTreeMap<(String, i64), String>,
) -> (
    HashMap<String, HashMap<String, String>>,
    BTreeSet<(String, String)>,
) {
    let mut per_module: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut renamed: BTreeSet<(String, String)> = BTreeSet::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        let mut new_key: HashMap<String, String> = HashMap::new();
        for e in farr(a, "exports") {
            if e.get("name").map(|v| !matches!(v, Json::Null)).unwrap_or(false) {
                continue;
            }
            if let Some(ord) = fi(e, "ordinal") {
                if let Some(name) = rename_map.get(&(mod_name.clone(), ord)) {
                    new_key.insert(
                        fs(e, "key").unwrap_or("").to_string(),
                        name.clone(),
                    );
                }
            }
        }
        let existing: BTreeSet<String> = farr(a, "exports")
            .iter()
            .map(|e| fs(e, "key").unwrap_or("").to_string())
            .collect();
        let mut targets: HashMap<String, i64> = HashMap::new();
        for v in new_key.values() {
            *targets.entry(v.clone()).or_insert(0) += 1;
        }
        new_key.retain(|_, v| targets[v] <= 1 && !existing.contains(v));
        for v in new_key.values() {
            renamed.insert((mod_name.clone(), v.clone()));
        }
        per_module.insert(mod_name, new_key);
    }
    (per_module, renamed)
}

/// In-place form of `apply_forwarder_rename`: mutates only the
/// renamed keys, so no second full copy of the analyses exists
/// (peak-RSS measure; result identical).
pub fn apply_forwarder_rename_owned(
    mut analyses: Vec<Json>,
    rename_map: &BTreeMap<(String, i64), String>,
) -> (Vec<Json>, BTreeSet<(String, String)>) {
    let (per_module, renamed) = forwarder_rename_per_module(&analyses, rename_map);
    for a in &mut analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        let empty: HashMap<String, String> = HashMap::new();
        let new_key = per_module.get(&mod_name).unwrap_or(&empty);
        if let Some(exports) = a.get_mut("exports") {
            for e in exports.arr_mut() {
                let k = fs(e, "key").unwrap_or("").to_string();
                if let Some(nk) = new_key.get(&k) {
                    e.set("key", Json::str(nk));
                }
            }
        }
        if let Some(oc) = a.get_mut("owncode") {
            for (k, v) in oc.fields_mut() {
                if let Some(alias) = fs(v, "alias_target_key").map(|s| s.to_string()) {
                    if let Some(nk) = new_key.get(&alias) {
                        v.set("alias_target_key", Json::str(nk));
                    }
                }
                if let Some(nk) = new_key.get(k.as_str()) {
                    *k = nk.clone();
                }
            }
        }
        if let Some(tm) = a.get_mut("thunk_map") {
            for (_, hit) in tm.fields_mut() {
                let dll = hit
                    .as_arr()
                    .and_then(|a| a.first())
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                let tkey = hit
                    .as_arr()
                    .and_then(|a| a.get(1))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if let Some(tkey2) = per_module.get(&dll).and_then(|m| m.get(&tkey)) {
                    let tkey2 = tkey2.clone();
                    if let Some(slot) = hit.arr_mut().get_mut(1) {
                        *slot = Json::str(&tkey2);
                    }
                }
            }
        }
        if let Some(callsites) = a.get_mut("callsites") {
            for cs in callsites.arr_mut() {
                let dll = fs(cs, "target_dll").unwrap_or("").to_string();
                let tkey = fs(cs, "target_key").unwrap_or("").to_string();
                if let Some(tkey2) = per_module.get(&dll).and_then(|m| m.get(&tkey)) {
                    let tkey2 = tkey2.clone();
                    cs.set("target_key", Json::str(&tkey2));
                }
            }
        }
    }
    (analyses, renamed)
}

pub fn apply_forwarder_rename(
    analyses: &[Json],
    rename_map: &BTreeMap<(String, i64), String>,
) -> (Vec<Json>, BTreeSet<(String, String)>) {
    apply_forwarder_rename_owned(analyses.to_vec(), rename_map)
}


/// Positional patch form of the forwarder rename: every location
/// `apply_forwarder_rename_owned` would rewrite, recorded against
/// the unrenamed analyses.  Applying the patch forward yields
/// exactly the renamed analyses; applying it in reverse restores
/// the unrenamed analyses.  This lets the pipeline hold ONE copy
/// of the analyses (each copy is ~0.74GB of Json at production
/// scale; cycle 78) and toggle between the renamed state the
/// layer rules consume and the unrenamed state the evidence /
/// data rules consume, instead of retaining both copies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RenamePatchKind {
    ExportKey,
    OwncodeKey,
    AliasTargetKey,
    ThunkTargetKey,
    CallsiteTargetKey,
}

#[derive(Clone, Debug)]
struct RenamePatchEntry {
    module_idx: usize,
    kind: RenamePatchKind,
    idx: usize,
    old: String,
    new: String,
}

#[derive(Clone, Debug, Default)]
pub struct RenamePatch {
    entries: Vec<RenamePatchEntry>,
}

impl RenamePatch {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop entries whose container a LOSO strip emptied
    /// (`strip_analyses` clears callsites / owncode wholesale),
    /// so toggling never indexes into a cleared container.
    /// Export and thunk entries survive any strip.
    pub fn retain_after_strip(&mut self, strip_callsites: bool, strip_owncode: bool) {
        self.entries.retain(|e| match e.kind {
            RenamePatchKind::CallsiteTargetKey => !strip_callsites,
            RenamePatchKind::OwncodeKey | RenamePatchKind::AliasTargetKey => !strip_owncode,
            RenamePatchKind::ExportKey | RenamePatchKind::ThunkTargetKey => true,
        });
    }
}

/// Build the rename patch from the UNRENAMED analyses.  The
/// renamed set is the same one `apply_forwarder_rename_owned`
/// returns.
pub fn build_rename_patch(
    analyses: &[Json],
    rename_map: &BTreeMap<(String, i64), String>,
) -> (RenamePatch, BTreeSet<(String, String)>) {
    let (per_module, renamed) = forwarder_rename_per_module(analyses, rename_map);
    let mut entries: Vec<RenamePatchEntry> = Vec::new();
    for (module_idx, a) in analyses.iter().enumerate() {
        let mod_name = fs(a, "module").unwrap_or("");
        let empty: HashMap<String, String> = HashMap::new();
        let new_key = per_module.get(mod_name).unwrap_or(&empty);
        for (idx, e) in farr(a, "exports").iter().enumerate() {
            let k = fs(e, "key").unwrap_or("");
            if let Some(nk) = new_key.get(k) {
                entries.push(RenamePatchEntry {
                    module_idx,
                    kind: RenamePatchKind::ExportKey,
                    idx,
                    old: k.to_string(),
                    new: nk.clone(),
                });
            }
        }
        if let Some(oc) = a.get("owncode") {
            for (idx, (k, v)) in oc.fields().iter().enumerate() {
                if let Some(alias) = fs(v, "alias_target_key") {
                    if let Some(nk) = new_key.get(alias) {
                        entries.push(RenamePatchEntry {
                            module_idx,
                            kind: RenamePatchKind::AliasTargetKey,
                            idx,
                            old: alias.to_string(),
                            new: nk.clone(),
                        });
                    }
                }
                if let Some(nk) = new_key.get(k.as_str()) {
                    entries.push(RenamePatchEntry {
                        module_idx,
                        kind: RenamePatchKind::OwncodeKey,
                        idx,
                        old: k.clone(),
                        new: nk.clone(),
                    });
                }
            }
        }
        if let Some(tm) = a.get("thunk_map") {
            for (idx, (_, hit)) in tm.fields().iter().enumerate() {
                let dll = hit
                    .as_arr()
                    .and_then(|x| x.first())
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                let tkey = hit
                    .as_arr()
                    .and_then(|x| x.get(1))
                    .and_then(|x| x.as_str())
                    .unwrap_or("");
                if let Some(tkey2) = per_module.get(dll).and_then(|m| m.get(tkey)) {
                    entries.push(RenamePatchEntry {
                        module_idx,
                        kind: RenamePatchKind::ThunkTargetKey,
                        idx,
                        old: tkey.to_string(),
                        new: tkey2.clone(),
                    });
                }
            }
        }
        for (idx, cs) in farr(a, "callsites").iter().enumerate() {
            let dll = fs(cs, "target_dll").unwrap_or("");
            let tkey = fs(cs, "target_key").unwrap_or("");
            if let Some(tkey2) = per_module.get(dll).and_then(|m| m.get(tkey)) {
                entries.push(RenamePatchEntry {
                    module_idx,
                    kind: RenamePatchKind::CallsiteTargetKey,
                    idx,
                    old: tkey.to_string(),
                    new: tkey2.clone(),
                });
            }
        }
    }
    (RenamePatch { entries }, renamed)
}

/// Toggle the analyses between renamed (`forward = true`) and
/// unrenamed (`forward = false`) states in place.  Only the
/// recorded positions are rewritten; every other value is
/// untouched, so the two states are exactly the two copies the
/// pipeline previously retained side by side.
pub fn apply_rename_patch(analyses: &mut [Json], patch: &RenamePatch, forward: bool) {
    for e in &patch.entries {
        let value = if forward { &e.new } else { &e.old };
        let Some(a) = analyses.get_mut(e.module_idx) else {
            continue;
        };
        match e.kind {
            RenamePatchKind::ExportKey => {
                if let Some(exports) = a.get_mut("exports") {
                    if let Some(exp) = exports.arr_mut().get_mut(e.idx) {
                        exp.set("key", Json::str(value));
                    }
                }
            }
            RenamePatchKind::OwncodeKey => {
                if let Some(oc) = a.get_mut("owncode") {
                    if let Some((k, _)) = oc.fields_mut().get_mut(e.idx) {
                        *k = value.clone();
                    }
                }
            }
            RenamePatchKind::AliasTargetKey => {
                if let Some(oc) = a.get_mut("owncode") {
                    if let Some((_, v)) = oc.fields_mut().get_mut(e.idx) {
                        v.set("alias_target_key", Json::str(value));
                    }
                }
            }
            RenamePatchKind::ThunkTargetKey => {
                if let Some(tm) = a.get_mut("thunk_map") {
                    if let Some((_, hit)) = tm.fields_mut().get_mut(e.idx) {
                        if let Some(slot) = hit.arr_mut().get_mut(1) {
                            *slot = Json::str(value);
                        }
                    }
                }
            }
            RenamePatchKind::CallsiteTargetKey => {
                if let Some(callsites) = a.get_mut("callsites") {
                    if let Some(cs) = callsites.arr_mut().get_mut(e.idx) {
                        cs.set("target_key", Json::str(value));
                    }
                }
            }
        }
    }
}

pub fn apply_single_site_strong_promotion(results: &mut Json) -> Vec<Json> {
    let mut changes = Vec::new();
    for mod_name in sorted_keys(results) {
        for key in sorted_keys(results.get(&mod_name).unwrap()) {
            let e = entry_mut(results, &mod_name, &key).unwrap();
            if fs(e, "sig_confidence") != Some("low") {
                continue;
            }
            let evidence = evidence_of(e);
            if !evidence.iter().any(|t| t == "callsites:1-strong") {
                continue;
            }
            if evidence
                .iter()
                .any(|t| t == "r6:p6:sealed-vs-sites-conflict")
            {
                continue;
            }
            e.set("sig_confidence", Json::str("medium"));
            changes.push(obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
            ]));
        }
    }
    changes
}

// ---------------------------------------------------------------------------
// infer_core
// ---------------------------------------------------------------------------

pub fn parse_forwarder(
    fwd: &str,
    by_dll_key: &HashMap<(String, String), &Json>,
    by_dll_ord: &HashMap<(String, i64), &Json>,
) -> Option<(String, String)> {
    let low = fwd.to_lowercase();
    let (dll, rest) = if let Some(idx) = low.find(".dll.") {
        let idx = idx + 4;
        (fwd[..idx].to_string(), fwd[idx + 1..].to_string())
    } else if !fwd.contains('.') {
        return None;
    } else {
        let (dll, rest) = fwd.rsplit_once('.')?;
        (dll.to_string(), rest.to_string())
    };
    let mut dll = dll.to_lowercase();
    if !dll.ends_with(".dll") {
        dll += ".dll";
    }
    if let Some(ord_str) = rest.strip_prefix('#') {
        let ordinal: i64 = ord_str.parse().ok()?;
        let e = by_dll_ord.get(&(dll.clone(), ordinal))?;
        return Some((dll, fs(e, "key")?.to_string()));
    }
    let e = by_dll_key.get(&(dll.clone(), rest))?;
    Some((dll, fs(e, "key")?.to_string()))
}

/// Forwarder identity classes (cycle 110): declarations linked
/// by a resolved PE forwarder string are the same implementation
/// reached under different import names, so caller evidence
/// targeting any member is evidence about every member.  Before
/// this pooling, `infer_one` saw only the sites importing the
/// target declaration directly, and the forwarder pass then
/// cloned the target entry over the forwarder entry, discarding
/// every site that imported through the forwarder name (23
/// declarations with evidence-tag sites 0 but 1,135 real sites
/// in the cycle-109 measurement; 41 identity groups lose
/// 1,429 sites in total).  Identity comes only from the
/// device's own export-directory forwarder strings
/// (`parse_forwarder`); no name semantics or built-in table.
/// Classes are returned with members sorted and classes sorted
/// by first member, so pooling order is deterministic and
/// reproducible from the image alone.  Singleton declarations
/// are omitted.
pub fn forwarder_identity_classes(
    analyses: &[Json],
) -> Vec<Vec<(String, String)>> {
    let mut by_dll_key: HashMap<(String, String), &Json> = HashMap::new();
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            by_dll_key.insert(
                (mod_name.clone(), fs(e, "key").unwrap_or("").to_string()),
                e,
            );
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((mod_name.clone(), ord), e);
            }
        }
    }
    // Union-find with the lexicographically smaller root kept,
    // so the grouping does not depend on hash iteration order.
    let mut parent: BTreeMap<(String, String), (String, String)> =
        BTreeMap::new();
    fn find(
        parent: &mut BTreeMap<(String, String), (String, String)>,
        mut x: (String, String),
    ) -> (String, String) {
        let mut path = Vec::new();
        loop {
            let p = parent.get(&x).cloned().unwrap_or_else(|| x.clone());
            if p == x {
                break;
            }
            path.push(x.clone());
            x = p;
        }
        for node in path {
            parent.insert(node, x.clone());
        }
        x
    }
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            let fwd = match fs(e, "forwarder") {
                Some(v) if !v.is_empty() => v,
                _ => continue,
            };
            let Some(target) = parse_forwarder(fwd, &by_dll_key, &by_dll_ord)
            else {
                continue;
            };
            let here = (mod_name.clone(), fs(e, "key").unwrap_or("").to_string());
            if here == target {
                continue;
            }
            for node in [&here, &target] {
                parent.entry(node.clone()).or_insert_with(|| node.clone());
            }
            let ra = find(&mut parent, here);
            let rb = find(&mut parent, target);
            if ra != rb {
                let (keep, drop) = if ra < rb { (ra, rb) } else { (rb, ra) };
                parent.insert(drop, keep);
            }
        }
    }
    let nodes: Vec<(String, String)> = parent.keys().cloned().collect();
    let mut classes: BTreeMap<(String, String), Vec<(String, String)>> =
        BTreeMap::new();
    for node in nodes {
        let root = find(&mut parent, node.clone());
        classes.entry(root).or_default().push(node);
    }
    let mut out: Vec<Vec<(String, String)>> = classes
        .into_values()
        .filter(|members| members.len() > 1)
        .map(|mut members| {
            members.sort();
            members.dedup();
            members
        })
        .collect();
    out.sort();
    out
}

fn single_site_strong_for(sites: &[SiteRef], pt_k: i64, own_argc: i64) -> bool {
    let arg_sites: Vec<&Json> =
        sites.iter().map(|s| s.site).filter(|s| fi(s, "argc").is_some()).collect();
    if arg_sites.len() != 1 {
        return false;
    }
    let site = arg_sites[0];
    if fi(site, "argc").unwrap().min(4) != pt_k {
        return false;
    }
    if let Some(strong) = site.get("arg_strong") {
        for (pos, hints) in strong.fields() {
            if hints.truthy() {
                if let Ok(pos) = pos.parse::<i64>() {
                    if own_argc <= pos && pos < pt_k {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn struct_slot_forward_argc(own: Option<&Json>, key: Option<&str>) -> Option<i64> {
    let own = own.filter(|o| o.truthy())?;
    if is_mangled_data_export(key) {
        return None;
    }
    if fb(own, "is_thunk") || fb(own, "is_tailcall_alias") {
        return None;
    }
    if fb(own, "argc_stack") {
        return None;
    }
    if fb(own, "arg_deref") {
        return None;
    }
    if !fb(own, "saw_return") {
        return None;
    }
    let icl = ints(farr(own, "indirect_call_live"));
    if icl.is_empty() || icl != (0..icl.len() as i64).collect::<Vec<_>>() {
        return None;
    }
    if ints(farr(own, "live_at_call")) != icl {
        return None;
    }
    let ict = farr(own, "indirect_call_targets");
    if ict.len() != 1 {
        return None;
    }
    let ict0 = ict[0].as_arr()?;
    if ict0.len() != 3 {
        return None;
    }
    let tgt_reg = ict0[0].as_i64();
    if !matches!(ict0[1], Json::Null) {
        return None;
    }
    let origins = farr(own, "indirect_call_target_origins");
    if origins.len() != 1 || origins[0].as_str() != Some("pc_literal_deref") {
        return None;
    }
    if fb(own, "call_targets") {
        return None;
    }
    if farr(own, "call_live").len() != 1 {
        return None;
    }
    let first_regs = |key: &str| -> BTreeSet<i64> {
        farr(own, key)
            .first()
            .and_then(|p| p.as_arr())
            .and_then(|a| a.get(1))
            .and_then(|v| v.as_arr())
            .map(|a| ints(a).into_iter().collect())
            .unwrap_or_default()
    };
    let consts = first_regs("call_const_regs");
    let synth = first_regs("call_synth_addr_regs");
    let icl_set: BTreeSet<i64> = icl.iter().copied().collect();
    let extra: BTreeSet<i64> = consts
        .union(&synth)
        .copied()
        .filter(|r| !icl_set.contains(r) && Some(*r) != tgt_reg)
        .collect();
    if extra.is_empty() {
        return None;
    }
    Some(icl.len() as i64)
}

pub fn classify_wrapper_shape(own: Option<&Json>) -> &'static str {
    let own = match own {
        Some(o) if o.truthy() => o,
        _ => return "none",
    };
    match fs(own, "wrapper_shape") {
        Some("thunk") => return "thunk",
        Some("tailcall-alias") => return "tailcall-alias",
        Some("stub") => return "stub",
        Some("none") => return "none",
        _ => {}
    }
    if fb(own, "is_thunk") {
        return "thunk";
    }
    if fb(own, "is_tailcall_alias") {
        return "tailcall-alias";
    }
    if fb(own, "is_stub") {
        return "stub";
    }
    if fi(own, "argc").is_none()
        && fb(own, "saw_return")
        && fi(own, "n_insns").unwrap_or(0) <= 8
        && !fb(own, "rbw_regs")
        && fi(own, "argc_reg").is_none()
    {
        return "stub";
    }
    "none"
}

pub fn tools_evidence_admissible(own: Option<&Json>) -> bool {
    classify_wrapper_shape(own) == "none"
}

pub fn unsupported_ir_read_tags(evidence: &[String], own: Option<&Json>) -> Vec<String> {
    let own = match own {
        Some(o) if o.truthy() && o.get("rbw_regs").is_some() => o,
        _ => return Vec::new(),
    };
    if classify_wrapper_shape(Some(own)) != "none" {
        return Vec::new();
    }
    let rbw: BTreeSet<i64> = ints(farr(own, "rbw_regs")).into_iter().collect();
    let mut out = Vec::new();
    for e in evidence {
        if let Some(rest) = e.strip_prefix("ir:function-dataflow-r") {
            if let Some(num) = rest.strip_suffix("-read") {
                if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                    if !rbw.contains(&num.parse::<i64>().unwrap()) {
                        out.push(e.clone());
                    }
                }
            }
        }
    }
    out
}

pub fn max_agreeing_sites(evidence: &[String]) -> i64 {
    let mut best = 0;
    for e in evidence {
        for prefix in ["callsites:", "nand:callsites:"] {
            if let Some(rest) = e.strip_prefix(prefix) {
                if let Some(num) = rest.strip_suffix("-agree") {
                    if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
                        best = best.max(num.parse::<i64>().unwrap());
                    }
                }
            }
        }
    }
    best
}

pub fn round6_record_correction(
    record: &Json,
    own: Option<&Json>,
    export_name: &str,
) -> Option<Json> {
    if !record.truthy() {
        return None;
    }
    let own = own.filter(|o| o.truthy())?;
    if fi(own, "argc").is_some() || fi(own, "alias_argc").is_some() {
        return None;
    }
    let shape = classify_wrapper_shape(Some(own));
    if shape == "thunk" || shape == "tailcall-alias" {
        return None;
    }
    if stream_entry_verb(export_name).is_some() {
        return None;
    }
    let (_ret, _types, cur_argc) = parse_prototype(
        fs(record, "prototype").unwrap_or("").trim_end_matches(';'),
    );
    let cur_argc = cur_argc?;
    if cur_argc == 0 {
        return None;
    }
    let evidence = evidence_of(record);
    if max_agreeing_sites(&evidence) >= 2 {
        return None;
    }
    if has_caller_setup(&evidence) {
        return None;
    }
    let kind = ghidra_kind(fs(record, "ghidra_prototype"));
    if !matches!(kind, Some("void") | Some("invented")) {
        return None;
    }
    let unsupported = unsupported_ir_read_tags(&evidence, Some(own));
    let mut note: Option<String> = None;
    let (rule, mechanism, mut why) = if fb(own, "sealed_zero") {
        let mut why = "body reads no incoming argument and no stack-argument \
                       slot, and no incoming value is live at any call or at \
                       return (sealed): no incoming value can influence the \
                       function, so its effective arity is 0"
            .to_string();
        if fb(own, "sealed_via_callee") {
            why += " (sealed via the depth-1 callee check: every \
                    direct callee provably neither reads nor forwards \
                    the registers live at the call)";
        }
        ("r6:p6:sealed-zero", "p6-sealed-zero", why)
    } else if shape == "stub" {
        if fb(own, "indirect_call_live") {
            return None;
        }
        let why = "small wrapper body reads no incoming argument and \
                   makes at most one local-helper call, setting up the \
                   callee's arguments from constants / stack addresses \
                   it computes itself; the recorded parameter count \
                   rests on no body evidence"
            .to_string();
        if fb(own, "jumpthrough_call_live") {
            let live: Vec<String> = ints(farr(own, "jumpthrough_call_live"))
                .iter()
                .map(|v| v.to_string())
                .collect();
            note = Some(format!(
                "weak: the body's helper call forwards live \
                 incoming registers [{}] to a target \
                 this module cannot verify (jump-through / \
                 import stub / out-of-image call); the 0-arg \
                 proposal rests on the stub shape + Ghidra \
                 alone -- verify the callee's contract before \
                 applying",
                live.join(", ")
            ));
        }
        ("r6:p6:stub-helper", "p6-stub-helper", why)
    } else {
        return None;
    };
    let _ = &mut why;
    let (ret, _t, _a) = parse_prototype(
        fs(record, "prototype").unwrap_or("").trim_end_matches(';'),
    );
    let corrected = format!("{} {export_name}(void);", ret.as_deref().unwrap_or("DWORD"));
    let mut tags = vec![
        "v5:source:round6:p1p7".to_string(),
        format!("r6:mechanism:{mechanism}"),
    ];
    if !unsupported.is_empty() {
        tags.push("r6:p7:ir-read-unsupported".to_string());
    }
    let mut cand = obj(vec![
        ("current_argc", Json::int(cur_argc as i64)),
        ("corrected_argc", Json::int(0)),
        ("corrected_prototype", Json::str(&corrected)),
        ("rule", Json::str(rule)),
        ("mechanism", Json::str(mechanism)),
        ("evidence", Json::str(&why)),
        (
            "evidence_tags",
            Json::Arr(tags.iter().map(|t| Json::str(t)).collect()),
        ),
        ("ghidra_kind", Json::str(kind.unwrap())),
        (
            "unsupported_ir_reads",
            Json::Arr(unsupported.iter().map(|t| Json::str(t)).collect()),
        ),
    ]);
    if let Some(note) = note {
        cand.set("note", Json::str(&note));
    }
    Some(cand)
}

fn site_pos_map<'a>(site: &'a Json, key: &str, pos: i64) -> Option<&'a Json> {
    site.get(key).and_then(|m| m.get(&pos.to_string()))
}

pub fn infer_one(
    _mod_name: &str,
    key: &str,
    _exp: &Json,
    own: &Json,
    sites: &[SiteRef],
    pdb: Option<&str>,
    by_dll_ord: &HashMap<(String, i64), &Json>,
    consumer_behavior: &HashMap<(String, String), Vec<String>>,
) -> Json {
    let mut evidence: Vec<String> = Vec::new();
    if pdb.map(|s| !s.is_empty()).unwrap_or(false) {
        evidence.push("debug:pdb-path".to_string());
    }
    let cs_argcs: Vec<i64> = sites.iter().filter_map(|s| fi(s.site, "argc")).collect();
    let cs_argcs_split: Vec<i64> = sites
        .iter()
        .filter(|s| s.caller_origin == "toc")
        .filter_map(|s| fi(s.site, "argc"))
        .collect();
    let n_sites = sites.len() as i64;
    let n_arg_sites = cs_argcs.len() as i64;
    let mut own_argc = fi(own, "argc");
    let mut alias_used = false;
    let mut eff_returns_value = fb(own, "returns_value");
    let mut eff_saw_return = fb(own, "saw_return");
    if own_argc.is_none() && fi(own, "alias_argc").is_some() {
        own_argc = fi(own, "alias_argc");
        alias_used = true;
        eff_returns_value = fb(own, "alias_returns_value");
        eff_saw_return = fb(own, "alias_saw_return");
    }
    let mut alias_ret_used = false;
    if !alias_used
        && fb(own, "is_tailcall_alias")
        && own.get("alias_returns_value").map(|v| !matches!(v, Json::Null)).unwrap_or(false)
    {
        eff_returns_value = fb(own, "alias_returns_value");
        eff_saw_return = fb(own, "alias_saw_return");
        alias_ret_used = true;
    }
    let _ = (eff_returns_value, eff_saw_return);
    let prologue_argc = own_argc;
    let mut passthrough_adopted = false;
    let mut passthrough_nocs = false;
    let pt_k = fi(own, "passthrough_argc");
    if !alias_used
        && pt_k.is_some()
        && own_argc.is_some()
        && pt_k.unwrap() > own_argc.unwrap()
        && !cs_argcs.is_empty()
    {
        let mut reg_votes = Counter::new();
        for a in &cs_argcs {
            reg_votes.add((*a).min(4));
        }
        let (reg_mode, reg_mode_n) = reg_votes.most_common1();
        if reg_mode == pt_k.unwrap()
            && reg_mode_n as f64 / cs_argcs.len() as f64 >= 0.80
            && (reg_mode_n >= 2
                || single_site_strong_for(sites, pt_k.unwrap(), own_argc.unwrap()))
        {
            own_argc = pt_k;
            passthrough_adopted = true;
        }
    }
    let mut passthrough_shared = false;
    if !alias_used
        && pt_k.is_some()
        && own_argc.is_some()
        && pt_k.unwrap() > own_argc.unwrap()
        && cs_argcs.is_empty()
        && !passthrough_adopted
        && fb(own, "passthrough_direct")
        && (fb(own, "passthrough_single_caller")
            || fb(own, "passthrough_shared_unanimous"))
    {
        let mut union: BTreeSet<i64> = (0..own_argc.unwrap()).collect();
        union.extend(ints(farr(own, "passthrough_forwarded")));
        let k = union.iter().max().map(|m| m + 1).unwrap_or(own_argc.unwrap());
        if k > own_argc.unwrap()
            && union == (0..k).collect::<BTreeSet<_>>()
        {
            own_argc = Some(k);
            passthrough_adopted = true;
            if fb(own, "passthrough_shared_unanimous") {
                passthrough_shared = true;
            } else {
                passthrough_nocs = true;
            }
        }
    }
    let mut trap_fwd = false;
    let mut rule_e = false;
    let icl = ints(farr(own, "indirect_call_live"));
    let lac = ints(farr(own, "live_at_call"));
    let ict = farr(own, "indirect_call_targets");
    if !alias_used
        && own_argc.is_none()
        && cs_argcs.is_empty()
        && !fb(own, "argc_stack")
        && fb(own, "saw_return")
        && !fb(own, "is_thunk")
        && !icl.is_empty()
        && icl == (0..icl.len() as i64).collect::<Vec<_>>()
        && lac == icl
        && !ict.is_empty()
        && ict.iter().all(|t| {
            t.as_arr()
                .map(|a| a.len() == 3 && a[2].truthy())
                .unwrap_or(false)
        })
    {
        own_argc = Some(icl.len() as i64);
        trap_fwd = true;
    }
    if own_argc.is_none()
        && !alias_used
        && cs_argcs.is_empty()
        && !fb(own, "argc_stack")
        && fb(own, "saw_return")
        && !fb(own, "is_thunk")
    {
        if let Some(rule_e_argc) = struct_slot_forward_argc(Some(own), Some(key)) {
            own_argc = Some(rule_e_argc);
            rule_e = true;
        }
    }
    let (mut argc, _n, _n_agree, split) =
        choose_argc(own_argc, &cs_argcs, Some(&cs_argcs_split));
    if argc.is_none()
        && fb(own, "returns_count_field")
        && !fb(own, "rbw_regs")
        && cs_argcs.is_empty()
    {
        argc = Some(0);
        evidence.push("owncode:count-field".to_string());
    }
    // Round-13 callsite-mode correction.
    let mut mode_corrected = false;
    let mut mode_conf_before: Option<&'static str> = None;
    if argc.is_some()
        && !cs_argcs.is_empty()
        && !fb(own, "sealed_zero")
        && !variadic_name(key)
    {
        let mut votes = Counter::new();
        for a in &cs_argcs {
            votes.add(*a);
        }
        let k_max = *cs_argcs.iter().max().unwrap();
        if k_max == argc.unwrap() + 1 {
            let sup = votes.get(k_max);
            let p = k_max - 1;
            let k_sites: Vec<SiteRef> =
                sites.iter().copied().filter(|s| fi(s.site, "argc") == Some(k_max)).collect();
            let delib = k_sites
                .iter()
                .filter(|s| {
                    site_pos_map(s.site, "arg_strong", p).map(|v| v.truthy()).unwrap_or(false)
                        || site_pos_map(s.site, "arg_consts", p)
                            .map(|v| v.truthy())
                            .unwrap_or(false)
                })
                .count() as i64;
            let callers: BTreeSet<&str> = k_sites
                .iter()
                .map(|s| s.caller_module)
                .filter(|s| !s.is_empty())
                .collect();
            let body_ok = if k_max <= 4 {
                let stub_body = fb(own, "is_stub")
                    || fb(own, "is_thunk")
                    || fb(own, "is_tailcall_alias");
                if stub_body {
                    let strong = k_sites
                        .iter()
                        .filter(|s| {
                            site_pos_map(s.site, "arg_strong", p)
                                .map(|v| v.truthy())
                                .unwrap_or(false)
                        })
                        .count() as i64;
                    sup != 0 && strong as f64 / sup as f64 >= 0.5
                } else {
                    body_live_regs(own).contains(&p)
                }
            } else {
                fi(own, "argc_stack").map(|a| (p - 4) < a).unwrap_or(false)
            };
            if sup >= 3
                && sup as f64 / cs_argcs.len() as f64 >= 0.05
                && delib as f64 / sup as f64 >= 0.5
                && callers.len() >= 2
                && body_ok
            {
                mode_conf_before = Some(
                    if n_arg_sites >= 5 && !split && own_argc == argc {
                        "high"
                    } else if n_arg_sites >= 10 && !split {
                        "high"
                    } else if n_arg_sites >= 2 && !split {
                        "medium"
                    } else if n_arg_sites == 1 || own_argc.is_some() {
                        if own_argc.is_some() && n_arg_sites >= 1 {
                            "medium"
                        } else {
                            "low"
                        }
                    } else {
                        "low"
                    },
                );
                if own_argc.is_none() && n_arg_sites == 1 {
                    mode_conf_before = Some("low");
                }
                argc = Some(k_max);
                mode_corrected = true;
                evidence.push(format!("callsites:mode-correct-{k_max}"));
            }
        }
    }
    let mut single_site_strong = false;
    if own_argc.is_none()
        && n_arg_sites == 1
        && argc.map(|a| a != 0 && a <= 4).unwrap_or(false)
    {
        for s in sites {
            if fi(s.site, "argc").is_none() {
                continue;
            }
            if let Some(strong) = s.site.get("arg_strong") {
                for (pos, kinds) in strong.fields() {
                    if kinds.truthy() {
                        if let Ok(pos) = pos.parse::<i64>() {
                            if pos < argc.unwrap() {
                                single_site_strong = true;
                            }
                        }
                    }
                }
            }
        }
    }
    let sealed = fb(own, "sealed_zero");
    let mut sealed_conflict = false;
    if sealed && own_argc.is_none() && stream_entry_verb(key).is_none() {
        if n_arg_sites >= 2 && argc.is_some() {
            sealed_conflict = true;
        }
    }
    if fb(own, "is_thunk") {
        evidence.push(format!(
            "owncode:thunk-{}",
            fs(own, "thunk_kind").filter(|s| !s.is_empty()).unwrap_or("unknown")
        ));
    } else if alias_used {
        evidence.push(format!("owncode:tailcall-alias-{}args", own_argc.unwrap()));
        evidence.push("r6:p4:alias-resolved".to_string());
    } else if let Some(pa) = prologue_argc {
        evidence.push(format!("owncode:prologue-{pa}args"));
    }
    if passthrough_adopted {
        evidence.push(format!("owncode:passthrough-{}args", own_argc.unwrap()));
    }
    if passthrough_nocs {
        evidence.push("round8:p8-nocs".to_string());
    }
    if passthrough_shared {
        evidence.push("round21:p8-shared".to_string());
    }
    if trap_fwd {
        evidence.push(format!("round21:trap-fwd-{}args", own_argc.unwrap()));
    }
    if rule_e {
        evidence.push(format!("round23:rule-e-{}args", own_argc.unwrap()));
    }
    if fb(own, "argc_stack") {
        evidence.push(format!("owncode:stack-{}args", fi(own, "argc_stack").unwrap()));
    } else if alias_used && fb(own, "alias_argc_stack") {
        evidence.push(format!(
            "owncode:stack-{}args",
            fi(own, "alias_argc_stack").unwrap()
        ));
    }
    if own.truthy() && !eff_returns_value && fb(own, "n_insns") {
        evidence.push("owncode:no-retval".to_string());
    }
    let shape = classify_wrapper_shape(Some(own));
    if shape != "none" {
        evidence.push("r6:p1:tools-disqualified".to_string());
        if shape == "stub" {
            evidence.push("owncode:stub".to_string());
        } else if shape == "tailcall-alias" {
            evidence.push("owncode:tailcall-alias".to_string());
        }
    }
    if own_argc.is_none() && n_arg_sites == 1 {
        evidence.push("r6:p5:single-callsite".to_string());
    }
    if sealed {
        evidence.push("r6:p6:sealed-zero".to_string());
    }
    if sealed_conflict {
        evidence.push("r6:p6:sealed-vs-sites-conflict".to_string());
    }
    if n_sites != 0 {
        if split {
            evidence.push(format!("callsites:{n_sites}-split"));
        } else if n_arg_sites != 0 {
            evidence.push(format!("callsites:{n_arg_sites}-agree"));
        } else {
            evidence.push(format!("callsites:{n_sites}-noargc"));
        }
    }
    if single_site_strong {
        evidence.push("callsites:1-strong".to_string());
    }
    let n_strings: i64 = sites.iter().map(|s| fi(s.site, "strings").unwrap_or(0)).sum();
    if n_strings != 0 {
        evidence.push(format!("strings:{n_strings}"));
    }
    let mut pair_adjacent: BTreeMap<i64, i64> = BTreeMap::new();
    if !sites.is_empty() {
        // Return-use census: how many callsites exist and how
        // many ignore the return value.  Recorded for every
        // export so return-type gates can be calibrated
        // against the full population, not only adopters.
        let ignored = sites
            .iter()
            .filter(|s| fb(s.site, "retval_ignored"))
            .count();
        evidence.push(format!("retval:sites-{}", sites.len()));
        if ignored > 0 {
            evidence.push(format!("retval:ignored-{ignored}"));
        }
    }
    if sites.iter().any(|s| fb(s.site, "retval_checked_null")) {
        evidence.push("retval:checked-null".to_string());
    }
    if sites.iter().any(|s| fb(s.site, "retval_used_ptr")) {
        evidence.push("retval:used-ptr".to_string());
    }
    if sites.iter().any(|s| fb(s.site, "retval_stored")) {
        evidence.push("retval:stored".to_string());
    }
    if sites.iter().any(|s| fb(s.site, "retval_returned")) {
        evidence.push("retval:returned".to_string());
    }
    if sites.iter().any(|s| fb(s.site, "retval_checked_minus1")) {
        evidence.push("retval:checked-minus1".to_string());
    }
    {
        // Precise consumer zero tests and 64-bit pair
        // consumption, counted per export (see callsites).
        let zero_tests = sites
            .iter()
            .filter(|s| fb(s.site, "retval_zero_test"))
            .count();
        if zero_tests > 0 {
            evidence.push(format!("retval:zero-test-{zero_tests}"));
        }
        let pair_used = sites
            .iter()
            .filter(|s| fb(s.site, "retval_pair_used"))
            .count();
        if pair_used > 0 {
            evidence.push(format!("retval:pair-used-{pair_used}"));
        }
        // Return-pair shape census (cycle 10): adjacent store,
        // pair forwarding into the next call, and 64-bit
        // compare consumption, counted per export like
        // pair-used so the width gate can be calibrated
        // against the full population.
        let pair_store = sites
            .iter()
            .filter(|s| fb(s.site, "retval_pair_store_adjacent"))
            .count();
        if pair_store > 0 {
            evidence.push(format!("retval:pair-store-adjacent-{pair_store}"));
        }
        for kind in ["explicit", "implicit"] {
            let n = sites
                .iter()
                .filter(|s| fs(s.site, "retval_pair_forward") == Some(kind))
                .count();
            if n > 0 {
                evidence.push(format!("retval:pair-forward-{kind}-{n}"));
            }
        }
        let pair_cmp = sites
            .iter()
            .filter(|s| fb(s.site, "retval_pair_cmp"))
            .count();
        if pair_cmp > 0 {
            evidence.push(format!("retval:pair-cmp-{pair_cmp}"));
        }
        // Argument-pair setup census per starting position.
        let mut pair_setup: BTreeMap<(i64, String), i64> = BTreeMap::new();
        for s in sites {
            if let Some(m) = s.site.get("arg_pair_setup") {
                for (pos, kinds) in m.fields() {
                    if let Ok(pos) = pos.parse::<i64>() {
                        for (kind, n) in kinds.fields() {
                            *pair_setup.entry((pos, kind.clone())).or_insert(0) +=
                                n.as_i64().unwrap_or(0);
                        }
                    }
                }
            }
        }
        for ((pos, kind), n) in &pair_setup {
            let (pos, n) = (*pos, *n);
            if kind == "adjacent-load" {
                pair_adjacent.insert(pos, n);
            }
            // Only positions inside the filed argc: a pair
            // setup shape at a position the declaration does
            // not have is setup-window residue, and tagging it
            // as argN evidence would manufacture proof-axis
            // contradictions (cycle 10 measurement: 169 rows).
            if argc.map(|a| pos + 1 < a as i64).unwrap_or(false) {
                evidence.push(format!("arg{pos}:pair-setup-{kind}-{n}"));
            }
        }
    }
    // Body width-shape census (cycle 10): fp64/fp32/int64/pair
    // idiom classes present in the callee body.  Census only;
    // the width gate pairs this with caller-side evidence.
    for d in farr(own, "width_shape") {
        if let Some(d) = d.as_str() {
            evidence.push(format!("owncode:width-{}", d.replace(':', "-")));
        }
    }
    // CFG width facts (cycle 23): provenance-tracked pair
    // production / idiom attribution. Census only here; the
    // width gate pairs them with a second witness.
    for d in farr(own, "cfg_width") {
        if let Some(d) = d.as_str() {
            evidence.push(format!("owncode:cfg-{d}"));
        }
    }
    if fb(own, "returns_boolish") {
        evidence.push("owncode:returns-boolish".to_string());
    }
    {
        let mut cmp_consts: BTreeMap<i64, i64> = BTreeMap::new();
        for s in sites {
            for v in farr(s.site, "retval_cmp_consts") {
                if let Some(v) = v.as_i64() {
                    *cmp_consts.entry(v).or_insert(0) += 1;
                }
            }
        }
        if !cmp_consts.is_empty() {
            let parts: Vec<String> = cmp_consts
                .iter()
                .map(|(v, n)| format!("{v}x{n}"))
                .collect();
            evidence.push(format!("retval:cmp-{}", parts.join(",")));
        }
    }
    // Return-value flow into a consumer argument (see
    // callsites::track_retval_flow).  A flow into a
    // destruction-verb consumer is generation/destruction
    // pairing evidence for a handle return.
    let mut flow_args = 0i64;
    let mut consumer_deref = 0i64;
    let mut flow_destroyed = 0i64;
    let mut destroyer_kinds: BTreeMap<String, i64> = BTreeMap::new();
    for s in sites {
        for f in farr(s.site, "retval_flow") {
            if let Some(a) = f.as_arr() {
                if let Some(consumer) = a.get(1).and_then(|v| v.as_str()) {
                    flow_args += 1;
                    let dll = a.first().and_then(|v| v.as_str()).unwrap_or("");
                    let consumer = resolve_ordinal_key(dll, consumer, by_dll_ord);
                    if destruction_verb(&consumer) {
                        flow_destroyed += 1;
                        *destroyer_kinds.entry(consumer).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    if flow_args > 0 {
        evidence.push(format!("retval:flow-arg-{flow_args}"));
    }
    {
        // Consumer behavior census: what the receiving
        // function does with the argument slot our return
        // value lands in (its own-code behavior classes),
        // independent of the consumer's name/verb.
        let mut classes: BTreeMap<String, i64> = BTreeMap::new();
        for s in sites {
            for f in farr(s.site, "retval_flow") {
                if let Some(a) = f.as_arr() {
                    let dll = a.first().and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(consumer) = a.get(1).and_then(|v| v.as_str()) {
                        let consumer =
                            resolve_ordinal_key(dll, consumer, by_dll_ord);
                        let pos = a.get(2).and_then(|v| v.as_i64()).unwrap_or(-1);
                        if let Some(behaviors) = consumer_behavior
                            .get(&(dll.to_string(), consumer))
                        {
                            for b in behaviors {
                                if let Some((p, class)) = b.split_once(':') {
                                    if p.parse::<i64>().ok() == Some(pos) {
                                        *classes.entry(class.to_string()).or_insert(0) += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for (class, n) in &classes {
            evidence.push(format!("retval:consumer-{class}-{n}"));
        }
        consumer_deref = classes.get("deref").copied().unwrap_or(0);
    }
    if flow_destroyed > 0 {
        evidence.push(format!("retval:destroyed-{flow_destroyed}"));
        // Concentration of the destruction pairing: a real
        // handle flows into one or two destroyer kinds, while a
        // scalar that merely reaches destroyers through reused
        // registers scatters across many.
        let top = destroyer_kinds.values().copied().max().unwrap_or(0);
        evidence.push(format!(
            "retval:destroyer-kinds-{}-top-{top}",
            destroyer_kinds.len()
        ));
    }
    // Per-position types.
    let mut arg_types: BTreeMap<i64, String> = BTreeMap::new();
    let agreeing: Vec<SiteRef> = sites
        .iter()
        .copied()
        .filter(|s| {
            argc.is_some()
                && fi(s.site, "argc").is_some()
                && callsite_register_agrees(fi(s.site, "argc"), argc)
        })
        .collect();
    let n_nand_agree = agreeing.iter().filter(|s| s.caller_nand).count();
    // Generation-time per-tag provenance (cycle 239, record-only;
    // see tag_provenance_record).  Filled at each in-scope tag
    // emission below from the same agreeing set the tag was
    // aggregated over.
    let mut tag_prov: BTreeMap<String, Json> = BTreeMap::new();
    if n_nand_agree > 0 {
        let tag = format!("nand:callsites:{n_nand_agree}-agree");
        evidence.push(tag.clone());
        let sites: Vec<(String, i64, i64)> = agreeing
            .iter()
            .filter(|s| s.caller_nand)
            .filter_map(|s| {
                fi(s.site, "caller_rva")
                    .map(|rva| (s.caller_module.to_string(), rva, 1))
            })
            .collect();
        if let Some(rec) =
            tag_provenance_record(argc, n_nand_agree as i64, sites)
        {
            tag_prov.insert(tag, rec);
        }
    }
    let agreeing_votes = |pos: i64| -> BTreeMap<String, i64> {
        let mut votes: BTreeMap<String, i64> = BTreeMap::new();
        for s in &agreeing {
            if let Some(m) = site_pos_map(s.site, "arg_types", pos) {
                for (t, c) in m.fields() {
                    *votes.entry(t.clone()).or_insert(0) += c.as_i64().unwrap_or(0);
                }
            }
        }
        votes
    };
    let agreeing_strong = |pos: i64| -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for s in &agreeing {
            if let Some(v) = site_pos_map(s.site, "arg_strong", pos) {
                match v {
                    Json::Arr(items) => {
                        for it in items {
                            if let Some(t) = it.as_str() {
                                out.insert(t.to_string());
                            }
                        }
                    }
                    Json::Str(t) => {
                        out.insert(t.clone());
                    }
                    _ => {}
                }
            }
        }
        out
    };
    // Strong-hint site counts per type at a position (agreeing
    // sites only), for the string refinement below.
    let agreeing_strong_counts = |pos: i64| -> BTreeMap<String, i64> {
        let mut out: BTreeMap<String, i64> = BTreeMap::new();
        for s in &agreeing {
            if let Some(v) = site_pos_map(s.site, "arg_strong", pos) {
                match v {
                    Json::Arr(items) => {
                        for it in items {
                            if let Some(t) = it.as_str() {
                                *out.entry(t.to_string()).or_insert(0) += 1;
                            }
                        }
                    }
                    Json::Str(t) => {
                        *out.entry(t.clone()).or_insert(0) += 1;
                    }
                    _ => {}
                }
            }
        }
        out
    };
    let agreeing_consts = |pos: i64| -> BTreeMap<String, i64> {
        let mut consts: BTreeMap<String, i64> = BTreeMap::new();
        for s in &agreeing {
            if let Some(m) = site_pos_map(s.site, "arg_consts", pos) {
                for (t, c) in m.fields() {
                    *consts.entry(t.clone()).or_insert(0) += c.as_i64().unwrap_or(0);
                }
            }
        }
        consts
    };
    let agreeing_boolgen = |pos: i64| -> BTreeMap<String, i64> {
        let mut out: BTreeMap<String, i64> = BTreeMap::new();
        for s in &agreeing {
            if let Some(mm) = site_pos_map(s.site, "arg_boolgen", pos) {
                for (t, c) in mm.fields() {
                    *out.entry(t.clone()).or_insert(0) +=
                        c.as_i64().unwrap_or(0);
                }
            }
        }
        out
    };
    let agreeing_setup = |pos: i64| -> BTreeMap<String, i64> {
        let mut out: BTreeMap<String, i64> = BTreeMap::new();
        for s in &agreeing {
            if let Some(mm) = site_pos_map(s.site, "arg_setup", pos) {
                for (t, c) in mm.fields() {
                    *out.entry(t.clone()).or_insert(0) +=
                        c.as_i64().unwrap_or(0);
                }
            }
        }
        out
    };
    let agreeing_outuse = |pos: i64| -> BTreeMap<String, i64> {
        let mut out: BTreeMap<String, i64> = BTreeMap::new();
        for s in &agreeing {
            if let Some(mm) = site_pos_map(s.site, "arg_out_use", pos) {
                for (t, c) in mm.fields() {
                    *out.entry(t.clone()).or_insert(0) +=
                        c.as_i64().unwrap_or(0);
                }
            }
        }
        out
    };
    let mut strong_adopted = false;
    let mut string_refined = false;
    let mut deref_adopted = false;
    let mut transfer_deref_adopted = false;
    let mut const1_refuted = false;
    // Body scalar-use positions (see scan::OwnCode::arg_arith):
    // a parameter the body shifts/masks/multiplies is a scalar
    // even when callers pass it loaded from memory, which votes
    // LPVOID.  Dereferenced positions are exempt (a pointer can
    // be masked for alignment and still be a pointer).
    let arg_deref_set: BTreeSet<i64> = ints(farr(own, "arg_deref"))
        .into_iter()
        .chain(ints(farr(own, "stack_ptr")).into_iter().map(|s| 4 + s))
        .collect();
    let body_scalar: BTreeSet<i64> = if alias_used {
        BTreeSet::new()
    } else {
        let deref: BTreeSet<i64> = ints(farr(own, "arg_deref"))
            .into_iter()
            .chain(ints(farr(own, "stack_ptr")).into_iter().map(|s| 4 + s))
            .collect();
        ints(farr(own, "arg_arith"))
            .into_iter()
            .filter(|p| !deref.contains(p))
            .collect()
    };
    if let Some(argc_v) = argc.filter(|a| *a != 0) {
        for pos in 0..argc_v {
            // Pool setup votes from every caller in the image.
            // Restricting to ROM (toc) callers discarded most of
            // the evidence for parameters mainly exercised by
            // file/NAND callers, and a handful of toc sites could
            // outvote hundreds of contrary file sites (scalar
            // stack slots typed LPVOID on 4 toc votes against 38
            // DWORD votes overall).
            let mut votes: BTreeMap<String, i64> = BTreeMap::new();
            let mut toc_votes: BTreeMap<String, i64> = BTreeMap::new();
            let mut const_zero: i64 = 0;
            for s in sites {
                if let Some(m) = site_pos_map(s.site, "arg_types", pos) {
                    for (t, c) in m.fields() {
                        *votes.entry(t.clone()).or_insert(0) +=
                            c.as_i64().unwrap_or(0);
                        if s.caller_origin == "toc" {
                            *toc_votes.entry(t.clone()).or_insert(0) +=
                                c.as_i64().unwrap_or(0);
                        }
                    }
                }
                if let Some(m) = site_pos_map(s.site, "arg_consts", pos) {
                    const_zero += m
                        .get("const:0")
                        .and_then(|c| c.as_i64())
                        .unwrap_or(0);
                }
            }
            // A literal 0 is NULL-compatible: it is not scalar
            // evidence, so it does not count as a DWORD vote.
            if const_zero > 0 {
                if let Some(d) = votes.get_mut("DWORD") {
                    *d = (*d - const_zero).max(0);
                }
            }
            let mut chosen = choose_arg_type(&votes);
            if chosen == "LPVOID" {
                // Loaded-value LPVOID votes are weak (scalars are
                // loaded from memory too: coordinates, flags and
                // double halves all arrive that way).  Two gates
                // keep a pooled loaded-value majority from
                // overriding the rest of the evidence:
                // - literal-0 sites dominating the LPVOID votes
                //   more than two to one is the scalar pattern
                //   (a zero coordinate/flag), unless a literal
                //   address is passed somewhere (strong);
                // - ROM (toc) callers never passing a loaded
                //   value here, while file callers do, is the
                //   same pattern from the other side; a toc
                //   LPVOID vote, a strong address, or no toc
                //   evidence at all exempts the slot.
                let lpvoid = votes.get("LPVOID").copied().unwrap_or(0);
                let strong_counts = agreeing_strong_counts(pos);
                let strong_lpvoid =
                    strong_counts.get("LPVOID").copied().unwrap_or(0);
                let toc_lpvoid =
                    toc_votes.get("LPVOID").copied().unwrap_or(0);
                let toc_informative: i64 = toc_votes
                    .iter()
                    .filter(|(t, _)| t.as_str() != "fwd")
                    .map(|(_, c)| *c)
                    .sum();
                // Pair-dominance gate (cycle 98): when most
                // callers materialize pos/pos+1 as one adjacent
                // 8-byte load and the body never dereferences
                // the slot, the loaded LPVOID votes are the
                // scalar-pair pattern (double/int64 halves),
                // not two pointers.
                // Only the r0/r1 pair: a 64-bit scalar occupies
                // the even register pair; adjacent loads at
                // other positions are struct-field materialization.
                let pair_n = if pos <= 1 {
                    pair_adjacent.get(&0).copied().unwrap_or(0)
                } else {
                    0
                };
                let pair_dominant = strong_lpvoid == 0
                    && !arg_deref_set.contains(&pos)
                    && pair_n >= 3
                    && pair_n * 2 >= sites.len() as i64;
                if body_scalar.contains(&pos)
                    || pair_dominant
                    || (const_zero > 2 * lpvoid && strong_lpvoid == 0)
                    || (toc_lpvoid < 2
                        && strong_lpvoid == 0
                        && (toc_informative > 0
                            || (pos >= 1 && !toc_votes.is_empty())))
                {
                    chosen = "DWORD";
                }
            }
            arg_types.insert(pos, chosen.to_string());
            if arg_types[&pos] == "DWORD" {
                let strong = agreeing_strong(pos);
                for t in ["LPWSTR", "LPSTR", "FARPROC", "LPVOID"] {
                    // A literal address passed to a parameter the
                    // body uses as a scalar does not make it a
                    // pointer (options/flags slots); string
                    // literals remain specific evidence.
                    if t == "LPVOID" && body_scalar.contains(&pos) {
                        continue;
                    }
                    if strong.contains(t) {
                        arg_types.insert(pos, t.to_string());
                        strong_adopted = true;
                        break;
                    }
                }
            }
            if arg_types[&pos] == "LPVOID" {
                if let Some(t) = string_refinement(&agreeing_strong_counts(pos)) {
                    arg_types.insert(pos, t.to_string());
                    string_refined = true;
                }
            }
            // Constant-set evidence for a DWORD slot: only the
            // literal values 0 and 1 ever passed (both seen) is
            // the boolean-parameter pattern.  Recorded as
            // evidence for now; typing from it needs the body
            // test pattern as a second witness.
            if arg_types[&pos] == "DWORD" {
                // Caller-side generation census for every DWORD
                // position, not only bool-consts positions: the
                // enum control group needs the same tags or the
                // condmov/byteload false-positive rate cannot be
                // measured from the artifacts.
                let boolgen = agreeing_boolgen(pos);
                let condmov = boolgen.get("condmov").copied().unwrap_or(0);
                let byteload = boolgen.get("byteload").copied().unwrap_or(0);
                if condmov > 0 {
                    evidence.push(format!("arg{pos}:boolgen-condmov-{condmov}"));
                }
                if byteload > 0 {
                    evidence.push(format!("arg{pos}:boolgen-byteload-{byteload}"));
                }
                let consts = agreeing_consts(pos);
                if consts.len() == 2
                    && consts.contains_key("const:0")
                    && consts.contains_key("const:1")
                {
                    evidence.push(format!(
                        "arg{pos}:bool-consts-{}-{}",
                        consts["const:0"], consts["const:1"]
                    ));
                    // Two witnesses: callers only ever pass the
                    // literals 0/1 (both values seen; the count
                    // floor is 2 because the body witness is the
                    // discriminating one), and the body tests the
                    // parameter against zero without using it as
                    // a scalar (flags/counts are masked or
                    // compared to other constants).  Either alone
                    // is ambiguous; together they are the
                    // boolean-parameter pattern.
                    // Scalar-use veto, refined: a position whose
                    // only scalar use is boolean normalization
                    // (and/cmp/teq against 1) is not flags/count
                    // evidence; any other arith kind still vetoes.
                    let arith_kinds: Vec<&str> = farr(own, "arg_arith_detail")
                        .iter()
                        .filter_map(|d| d.as_str())
                        .filter_map(|d| d.split_once(':'))
                        .filter(|(p, _)| p.parse::<i64>().ok() == Some(pos))
                        .map(|(_, k)| k)
                        .collect();
                    let arith_veto = body_scalar.contains(&pos)
                        && (arith_kinds.is_empty()
                            || arith_kinds.iter().any(|k| *k != "bool-norm"));
                    let test0 = ints(farr(own, "arg_test0")).contains(&pos);
                    let test0_ext =
                        ints(farr(own, "arg_test0_ext")).contains(&pos);
                    // Caller-side generation census: sites that
                    // materialize the value with a conditional
                    // mov #0/#1, and byte-load sites.  Recorded
                    // only, not a gate witness: measurement
                    // (precision3 R7) showed conditional
                    // materialization also fills value/flags
                    // slots whose literal sites happen to be
                    // 0/1, so condmov + bool-consts still
                    // mis-types those.  Byte loads likewise:
                    // small enums load the same way.
                    if consts["const:0"] + consts["const:1"] >= 2
                        && (test0 || test0_ext)
                        && !arith_veto
                    {
                        arg_types.insert(pos, "BOOL".to_string());
                        evidence.push(format!("arg{pos}:bool-test0"));
                        if !test0 {
                            evidence.push(format!("arg{pos}:bool-test0-ext"));
                        }
                        if body_scalar.contains(&pos) {
                            evidence.push(format!("arg{pos}:bool-norm"));
                        }
                    }
                }
            }
            if arg_types[&pos] == "DWORD" {
                // Signed scalar: the body sign-extends or
                // arithmetic-shifts the parameter and never
                // treats it as unsigned.  Coordinates and
                // signed counts are LONG, not DWORD; the ABI is
                // identical, the surface is not.
                if ints(farr(own, "arg_signed")).contains(&pos)
                    && !ints(farr(own, "arg_unsigned")).contains(&pos)
                {
                    arg_types.insert(pos, "LONG".to_string());
                    evidence.push(format!("arg{pos}:signed-use"));
                } else {
                    // Observed constant set: the literal values
                    // callers pass to this slot, when the set is
                    // small and repeatedly exercised.  This is
                    // the enum/flags evidence that used to be
                    // discarded; it surfaces in the header
                    // evidence comment, unnamed (names would be
                    // invented).
                    let consts = agreeing_consts(pos);
                    let total: i64 = consts.values().sum();
                    if (2..=8).contains(&consts.len()) && total >= 8 {
                        let mut vals: Vec<i64> = consts
                            .keys()
                            .filter_map(|k| {
                                k.strip_prefix("const:")
                                    .and_then(|v| v.parse::<i64>().ok())
                            })
                            .collect();
                        if vals.len() == consts.len() {
                            vals.sort();
                            let list: Vec<String> =
                                vals.iter().map(|v| v.to_string()).collect();
                            evidence.push(format!(
                                "arg{pos}:consts-{}",
                                list.join(",")
                            ));
                            // Morphology of the observed set:
                            // bitmask (powers of two and their
                            // combinations), enum (small dense
                            // range), sentinel (contains -1 or
                            // a large magic), else plain values.
                            // Observed-only; no names invented.
                            let shape = if vals
                                .iter()
                                .any(|v| *v == -1 || *v > 0xFFFF)
                            {
                                "sentinel"
                            } else if vals.iter().all(|v| *v >= 0)
                                && vals.iter().filter(|v| **v > 0 && (**v & (**v - 1)) == 0).count() >= 2
                                && vals.iter().max().copied().unwrap_or(0) >= 8
                            {
                                "bitmask"
                            } else if vals.iter().all(|v| *v >= 0)
                                && vals.iter().max().copied().unwrap_or(0)
                                    - vals.iter().min().copied().unwrap_or(0)
                                    <= 16
                            {
                                "enum"
                            } else {
                                "values"
                            };
                            evidence.push(format!(
                                "arg{pos}:const-shape-{shape}"
                            ));
                        }
                    }
                }
            }
            // Callback parameter: the body calls through the
            // parameter register.  That is specific evidence no
            // vote pattern provides (callers may pass NULL or a
            // loaded value, which votes DWORD/LPVOID).
            if matches!(arg_types[&pos].as_str(), "DWORD" | "LPVOID")
                && ints(farr(own, "arg_call")).contains(&pos)
            {
                arg_types.insert(pos, "FARPROC".to_string());
                evidence.push(format!("arg{pos}:called"));
            }
            // Per-position body-use evidence tags: these scan
            // results used to be consumed only inside the gates
            // above and then discarded, which made the gates'
            // rejections unmeasurable from the output.
            // Caller setup-kind census (stack-addr / adr /
            // literal / loaded / fwd / const / arith): the
            // second witness that separates single-scalar
            // out parameters and string buffers from struct
            // pointers.  Recorded for every position.
            for (kind, n) in agreeing_setup(pos) {
                let tag = format!("arg{pos}:setup-{kind}-{n}");
                evidence.push(tag.clone());
                let sites: Vec<(String, i64, i64)> = agreeing
                    .iter()
                    .filter_map(|s| {
                        let c = site_pos_map(s.site, "arg_setup", pos)
                            .and_then(|m| m.get(&kind))
                            .and_then(|c| c.as_i64())
                            .unwrap_or(0);
                        if c > 0 {
                            fi(s.site, "caller_rva").map(|rva| {
                                (s.caller_module.to_string(), rva, c)
                            })
                        } else {
                            None
                        }
                    })
                    .collect();
                if let Some(rec) = tag_provenance_record(argc, n, sites)
                {
                    tag_prov.insert(tag, rec);
                }
            }
            // Post-call out-param consumption census: how the
            // caller uses the value written through a
            // stack-addr argument.  Recorded for every
            // position; gate use waits on calibration.
            {
                let mut outuse: BTreeMap<String, i64> = BTreeMap::new();
                let mut outflow = 0i64;
                for s in &agreeing {
                    if let Some(mm) = site_pos_map(s.site, "arg_out_use", pos) {
                        for (t, c) in mm.fields() {
                            *outuse.entry(t.clone()).or_insert(0) +=
                                c.as_i64().unwrap_or(0);
                        }
                    }
                    if let Some(Json::Arr(flow)) = s.site.get("arg_out_flow") {
                        outflow += flow
                            .iter()
                            .filter(|f| {
                                f.as_arr()
                                    .and_then(|a| a.first())
                                    .and_then(|v| v.as_i64())
                                    == Some(pos)
                            })
                            .count() as i64;
                    }
                }
                for (kind, n) in outuse {
                    let tag = format!("arg{pos}:outuse-{kind}-{n}");
                    evidence.push(tag.clone());
                    let sites: Vec<(String, i64, i64)> = agreeing
                        .iter()
                        .filter_map(|s| {
                            let c = site_pos_map(
                                s.site,
                                "arg_out_use",
                                pos,
                            )
                            .and_then(|m| m.get(&kind))
                            .and_then(|c| c.as_i64())
                            .unwrap_or(0);
                            if c > 0 {
                                fi(s.site, "caller_rva").map(|rva| {
                                    (s.caller_module.to_string(), rva, c)
                                })
                            } else {
                                None
                            }
                        })
                        .collect();
                    if let Some(rec) =
                        tag_provenance_record(argc, n, sites)
                    {
                        tag_prov.insert(tag, rec);
                    }
                }
                if outflow > 0 {
                    let tag = format!("arg{pos}:outflow-{outflow}");
                    evidence.push(tag.clone());
                    let sites: Vec<(String, i64, i64)> = agreeing
                        .iter()
                        .filter_map(|s| {
                            let c = match s.site.get("arg_out_flow") {
                                Some(Json::Arr(flow)) => flow
                                    .iter()
                                    .filter(|f| {
                                        f.as_arr()
                                            .and_then(|a| a.first())
                                            .and_then(|v| v.as_i64())
                                            == Some(pos)
                                    })
                                    .count()
                                    as i64,
                                _ => 0,
                            };
                            if c > 0 {
                                fi(s.site, "caller_rva").map(|rva| {
                                    (s.caller_module.to_string(), rva, c)
                                })
                            } else {
                                None
                            }
                        })
                        .collect();
                    if let Some(rec) =
                        tag_provenance_record(argc, outflow, sites)
                    {
                        tag_prov.insert(tag, rec);
                    }
                }
                {
                    let mut classes: BTreeMap<String, i64> = BTreeMap::new();
                    for s in &agreeing {
                        if let Some(Json::Arr(flow)) = s.site.get("arg_out_flow") {
                            for f in flow {
                                if let Some(a) = f.as_arr() {
                                    if a.first().and_then(|v| v.as_i64())
                                        != Some(pos)
                                    {
                                        continue;
                                    }
                                    let dll = a
                                        .get(1)
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    if let Some(consumer) =
                                        a.get(2).and_then(|v| v.as_str())
                                    {
                                        let consumer = resolve_ordinal_key(
                                            dll,
                                            consumer,
                                            by_dll_ord,
                                        );
                                        let cpos = a
                                            .get(3)
                                            .and_then(|v| v.as_i64())
                                            .unwrap_or(-1);
                                        if let Some(behaviors) =
                                            consumer_behavior.get(&(
                                                dll.to_string(),
                                                consumer,
                                            ))
                                        {
                                            for b in behaviors {
                                                if let Some((p, class)) =
                                                    b.split_once(':')
                                                {
                                                    if p.parse::<i64>().ok()
                                                        == Some(cpos)
                                                    {
                                                        *classes
                                                            .entry(
                                                                class
                                                                    .to_string(),
                                                            )
                                                            .or_insert(0) += 1;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    for (class, n) in classes {
                        evidence
                            .push(format!("arg{pos}:outconsumer-{class}-{n}"));
                    }
                }
            }
            for d in farr(own, "arg_atomic") {
                if let Some((p, k)) = d.as_str().and_then(|d| d.split_once(':')) {
                    if p.parse::<i64>().ok() == Some(pos) {
                        evidence.push(format!("arg{pos}:atomic-{k}"));
                    }
                }
            }
            for d in farr(own, "arg_branch_cond") {
                if let Some((p, k)) = d.as_str().and_then(|d| d.split_once(':')) {
                    if p.parse::<i64>().ok() == Some(pos) {
                        evidence.push(format!("arg{pos}:branch-{k}"));
                    }
                }
            }
            {
                // Transfer deref detail census: layout reached
                // through internal forwarding only.
                let mut size_lb: i64 = 0;
                let mut widths: BTreeSet<i64> = BTreeSet::new();
                let mut dirs: BTreeSet<&str> = BTreeSet::new();
                let mut offsets: BTreeSet<i64> = BTreeSet::new();
                for d in farr(own, "arg_deref_detail_transfer") {
                    let Some(d) = d.as_str() else { continue };
                    let parts: Vec<&str> = d.split(':').collect();
                    if parts.len() != 4
                        || parts[0].parse::<i64>().ok() != Some(pos)
                    {
                        continue;
                    }
                    let off = parts[1].parse::<i64>().unwrap_or(0);
                    let w = parts[2].parse::<i64>().unwrap_or(0);
                    if off >= 0 {
                        size_lb = size_lb.max(off + w);
                        offsets.insert(off);
                    }
                    widths.insert(w);
                    dirs.insert(parts[3]);
                }
                if size_lb > 0 {
                    let wlist: Vec<String> =
                        widths.iter().map(|w| w.to_string()).collect();
                    evidence.push(format!(
                        "arg{pos}:deref-transfer-size>={size_lb}-widths-{}-{}",
                        wlist.join(","),
                        dirs.iter().copied().collect::<Vec<_>>().join("")
                    ));
                    // Offset-set shape, mirroring the direct
                    // deref-offsets census: without it a single
                    // access at a nonzero offset (a struct
                    // field) is indistinguishable from a
                    // stride walk starting at the base.
                    let offs: Vec<i64> = offsets.iter().copied().collect();
                    let max_gap = offs
                        .windows(2)
                        .map(|w| w[1] - w[0])
                        .max()
                        .unwrap_or(0);
                    evidence.push(format!(
                        "arg{pos}:deref-transfer-offsets-{}-maxgap-{max_gap}",
                        offs.len()
                    ));
                }
            }
            if ints(farr(own, "arg_test0")).contains(&pos) {
                evidence.push(format!("arg{pos}:test0"));
            }
            if ints(farr(own, "arg_test0_ext")).contains(&pos) {
                evidence.push(format!("arg{pos}:test0-ext"));
            }
            if body_scalar.contains(&pos) {
                evidence.push(format!("arg{pos}:arith"));
                let mut kinds: Vec<&str> = farr(own, "arg_arith_detail")
                    .iter()
                    .filter_map(|d| d.as_str())
                    .filter_map(|d| d.split_once(':'))
                    .filter(|(p, _)| p.parse::<i64>().ok() == Some(pos))
                    .map(|(_, k)| k)
                    .collect();
                kinds.sort();
                kinds.dedup();
                for k in kinds {
                    evidence.push(format!("arg{pos}:arith-{k}"));
                }
            }
            if ints(farr(own, "arg_unsigned")).contains(&pos) {
                evidence.push(format!("arg{pos}:unsigned-use"));
            }
            {
                // Deref field-layout census for this position:
                // size lower bound, access widths, direction.
                let mut size_lb: i64 = 0;
                let mut widths: BTreeSet<i64> = BTreeSet::new();
                let mut dirs: BTreeSet<&str> = BTreeSet::new();
                let mut offsets: BTreeSet<i64> = BTreeSet::new();
                for d in farr(own, "arg_deref_detail") {
                    let Some(d) = d.as_str() else { continue };
                    let parts: Vec<&str> = d.split(':').collect();
                    if parts.len() != 4 {
                        continue;
                    }
                    let (p, off, w) = (
                        parts[0].parse::<i64>().unwrap_or(-1),
                        parts[1].parse::<i64>().unwrap_or(0),
                        parts[2].parse::<i64>().unwrap_or(0),
                    );
                    if p != pos {
                        continue;
                    }
                    if off >= 0 {
                        size_lb = size_lb.max(off + w);
                        offsets.insert(off);
                    }
                    widths.insert(w);
                    dirs.insert(parts[3]);
                }
                if size_lb > 0 {
                    let wlist: Vec<String> =
                        widths.iter().map(|w| w.to_string()).collect();
                    evidence.push(format!(
                        "arg{pos}:deref-size>={size_lb}-widths-{}-{}",
                        wlist.join(","),
                        dirs.iter().copied().collect::<Vec<_>>().join("")
                    ));
                    // Field-layout density: distinct offset
                    // count and the largest gap between
                    // successive offsets.  A dense field column
                    // (struct shape) separates from a sparse
                    // far access (buffer tail / array) here;
                    // size_lb alone cannot.
                    let offs: Vec<i64> = offsets.iter().copied().collect();
                    let max_gap = offs
                        .windows(2)
                        .map(|w| w[1] - w[0])
                        .max()
                        .unwrap_or(0);
                    evidence.push(format!(
                        "arg{pos}:deref-offsets-{}-maxgap-{max_gap}",
                        offs.len()
                    ));
                }
            }
            if ints(farr(own, "arg_signed")).contains(&pos)
                && arg_types[&pos] != "LONG"
            {
                evidence.push(format!("arg{pos}:signed-use"));
            }
        }
        let eff_deref: Vec<i64> = if alias_used {
            ints(farr(own, "alias_arg_deref"))
        } else {
            ints(farr(own, "arg_deref"))
        };
        let eff_stack_ptr: Vec<i64> = if alias_used {
            ints(farr(own, "alias_stack_ptr"))
        } else {
            ints(farr(own, "stack_ptr"))
        };
        let mut body_ptr: BTreeSet<i64> = eff_deref.into_iter().collect();
        for slot in eff_stack_ptr {
            body_ptr.insert(4 + slot);
        }
        for pos in body_ptr {
            if pos >= argc_v || arg_types.get(&pos).map(|s| s.as_str()) != Some("DWORD") {
                continue;
            }
            let consts = agreeing_consts(pos);
            let avotes = agreeing_votes(pos);
            if !consts.is_empty()
                && consts.keys().collect::<Vec<_>>() == vec![&"const:1".to_string()]
                && !["LPVOID", "LPWSTR", "LPSTR", "FARPROC"]
                    .iter()
                    .any(|t| avotes.contains_key(*t))
            {
                const1_refuted = true;
                continue;
            }
            arg_types.insert(pos, "LPVOID".to_string());
            deref_adopted = true;
            if ints(farr(own, "arg_deref_transfer")).contains(&pos) {
                transfer_deref_adopted = true;
            }
        }
        // Single-scalar out parameter: the body writes exactly
        // one scalar (width 1/2/4 at offset 0, write-only),
        // callers pass a stack local's address, and after the
        // call they load that scalar and use it as a scalar
        // (compare/arithmetic/store) at least as often as they
        // pass it on, never dereferencing or calling through
        // it.  The post-call consumption is what separates
        // this from a pointer-to-pointer out, which is
        // identical before the call (precision4 R9) and shows
        // deref/call uses after it.
        let lp_positions: Vec<i64> = arg_types
            .iter()
            .filter(|(_, t)| t.as_str() == "LPVOID")
            .map(|(p, _)| *p)
            .collect();
        for pos in lp_positions {
            let mut widths: BTreeSet<i64> = BTreeSet::new();
            let mut single = true;
            let mut any = false;
            for d in farr(own, "arg_deref_detail") {
                let Some(d) = d.as_str() else { continue };
                let parts: Vec<&str> = d.split(':').collect();
                if parts.len() != 4
                    || parts[0].parse::<i64>().ok() != Some(pos)
                {
                    continue;
                }
                any = true;
                if parts[1] != "0" || parts[3] != "w" {
                    single = false;
                }
                if let Ok(w) = parts[2].parse::<i64>() {
                    widths.insert(w);
                }
            }
            if !any || !single || widths.len() != 1 {
                continue;
            }
            let width = *widths.iter().next().unwrap();
            let Some(lp_type) = (match width {
                1 => Some("LPBYTE"),
                2 => Some("LPWORD"),
                4 => Some("LPDWORD"),
                _ => None,
            }) else {
                continue;
            };
            let setup = agreeing_setup(pos);
            let stack_addr = setup.get("stack-addr").copied().unwrap_or(0);
            let setup_total: i64 = setup.values().sum();
            if stack_addr < 2 || stack_addr * 2 <= setup_total {
                continue;
            }
            let outuse = agreeing_outuse(pos);
            let loads = outuse
                .get(&format!("load-w{width}-u-d0"))
                .copied()
                .unwrap_or(0)
                + outuse
                    .get(&format!("load-w{width}-s-d0"))
                    .copied()
                    .unwrap_or(0);
            let scalar_use = outuse.get("cmp").copied().unwrap_or(0)
                + outuse.get("arith").copied().unwrap_or(0)
                + outuse.get("store").copied().unwrap_or(0);
            let flow = outuse.get("flow").copied().unwrap_or(0);
            if loads >= 2
                && scalar_use >= 1
                && scalar_use >= flow
                && outuse.get("deref").copied().unwrap_or(0) == 0
                && outuse.get("call").copied().unwrap_or(0) == 0
            {
                arg_types.insert(pos, lp_type.to_string());
                evidence.push(format!("arg{pos}:scalar-out-{lp_type}"));
            }
        }
    }
    // Stack-argument witness census for wide signatures:
    // how many stack slots the body reads and how many
    // agreeing callsites back the declared argc.  Recorded
    // so argc>=5 declarations without callsite agreement
    // carry their (single-witness) basis explicitly.
    if let Some(a) = argc.filter(|a| *a >= 5) {
        let stack_read = fi(own, "argc_stack").unwrap_or(0);
        evidence.push(format!(
            "argc-witness:declared-{a}-stack-read-{stack_read}-agree-{}",
            agreeing.len()
        ));
    }
    // Body-use census beyond the filed argc (cycle 10): the
    // per-position argN tags above are generated only for
    // pos < argc, so meaningful body use of a position at or
    // beyond the filed argc (deref / scalar arith / zero test
    // / branch / call-through / atomic) was previously
    // invisible in the evidence record -- exactly the
    // position whose existence is in question for
    // contract-raised declarations such as stream-driver
    // Init (argc interval [1,2], contract value 2 adopted).
    // Recorded as owncode:body-use-{pos}-{class}, not as an
    // argN tag: it is a lower-bound witness for the position,
    // and whether it contradicts the filed argc is the proof
    // axis's decision, not the census's.  Mere register
    // contact is not recorded (not argc evidence).
    if let Some(a) = argc {
        let mut classes: BTreeMap<i64, BTreeSet<&str>> = BTreeMap::new();
        for (field, class) in [
            ("arg_deref", "deref"),
            ("arg_arith", "arith"),
            ("arg_test0", "test0"),
            ("arg_call", "call"),
        ] {
            for pos in ints(farr(own, field)) {
                if pos >= a && pos <= 7 {
                    classes.entry(pos).or_default().insert(class);
                }
            }
        }
        for d in farr(own, "arg_branch_cond") {
            if let Some((p, _)) = d.as_str().and_then(|d| d.split_once(':')) {
                if let Ok(pos) = p.parse::<i64>() {
                    if pos >= a && pos <= 7 {
                        classes.entry(pos).or_default().insert("branch");
                    }
                }
            }
        }
        for d in farr(own, "arg_atomic") {
            if let Some((p, _)) = d.as_str().and_then(|d| d.split_once(':')) {
                if let Ok(pos) = p.parse::<i64>() {
                    if pos >= a && pos <= 7 {
                        classes.entry(pos).or_default().insert("atomic");
                    }
                }
            }
        }
        for (pos, set) in classes {
            for class in set {
                evidence.push(format!("owncode:body-use-{pos}-{class}"));
            }
        }
    }
    if strong_adopted {
        evidence.push("callsites:addr-literal".to_string());
    }
    if string_refined {
        evidence.push("callsites:string-refine".to_string());
    }
    if deref_adopted {
        evidence.push("owncode:deref-ptr".to_string());
    }
    if transfer_deref_adopted {
        evidence.push("owncode:transfer-deref".to_string());
    }
    if const1_refuted {
        evidence.push("callsites:const1-refutes-ptr".to_string());
    }
    let mut eff_own = own.clone();
    if alias_used || alias_ret_used {
        eff_own.set("returns_value", Json::Bool(fb(own, "alias_returns_value")));
        eff_own.set(
            "returns_boolish",
            Json::Bool(fb(own, "alias_returns_boolish")),
        );
        eff_own.set("returns_ptr", Json::Bool(fb(own, "alias_returns_ptr")));
        eff_own.set(
            "returns_arg0",
            Json::Bool(fb(own, "alias_returns_arg0")),
        );
        eff_own.set("saw_return", Json::Bool(fb(own, "alias_saw_return")));
    }
    let ret_known = if argc.is_some() || !sites.is_empty() || own.truthy() {
        choose_ret(&eff_own, sites)
    } else {
        None
    };
    let mut ret = ret_known.unwrap_or("DWORD");
    // Handle return: a generation-verb function whose return
    // value is stored and flows into a destruction-verb
    // consumer at at least two sites and at least 2% of its
    // agreeing call sites.  The flow pairing is what
    // separates a handle from a BOOL/HRESULT return with the
    // same verb shape: those are stored too, but never
    // destroyed.  A NULL check is not required: GDI-style
    // handles are commonly stored and destroyed without one,
    // and file-style handles are checked against -1 instead;
    // requiring checked-null lost exactly those.  The rate
    // floor drops incidental alias flows (a length/count
    // value that happens to reach a destroyer through a
    // reused register).
    // Function-pointer return: callers call through the
    // returned value at at least two sites.
    let retval_called = sites
        .iter()
        .filter(|s| fb(s.site, "retval_called"))
        .count();
    if retval_called > 0 {
        evidence.push(format!("retval:called-{retval_called}"));
    }
    {
        let mut kinds: BTreeMap<String, i64> = BTreeMap::new();
        for k in farr(own, "return_kinds_detail") {
            if let Some(k) = k.as_str() {
                *kinds.entry(k.to_string()).or_insert(0) += 1;
            }
        }
        for (k, n) in kinds {
            evidence.push(format!("retval:kind-{k}-{n}"));
        }
    }
    // A NULL check and a 2% rate floor separate a real
    // function-pointer return (checked, then called) from a
    // BOOL return whose register is later reused for an
    // indirect call.
    if ret == "DWORD"
        && retval_called >= 2
        && (retval_called as i64) * 50 >= n_arg_sites.max(1)
        && sites.iter().any(|s| fb(s.site, "retval_checked_null"))
    {
        ret = "FARPROC";
    }
    if ret == "DWORD"
        && flow_destroyed >= 2
        && flow_destroyed * 50 >= n_arg_sites.max(1)
        && ["Create", "Open", "Load", "FindFirst", "Begin"]
            .iter()
            .any(|v| key.starts_with(v))
        && sites.iter().any(|s| fb(s.site, "retval_stored"))
    {
        ret = "HANDLE";
        evidence.push("retval:handle-flow".to_string());
    }
    // Pointer return by consumer behavior: the return value
    // flows into argument slots that the receiving functions
    // dereference, at least three times and at least 80% of
    // all its flows.  The ratio separates a pointer return
    // (nearly every flow is dereferenced) from a scalar
    // return whose register is later reused into a deref
    // slot (a small minority of its flows).
    if matches!(ret, "DWORD" | "BOOL" | "void")
        && consumer_deref >= if ret == "DWORD" { 3 } else { 5 }
        && flow_args > 0
        && consumer_deref * 5 >= flow_args * 4
    {
        ret = "LPVOID";
        evidence.push("retval:consumer-deref-ptr".to_string());
    }
    // Return-is-arg0 identity (cycle 98): every return point
    // leaves r0 holding incoming arg0, so when arg0 is typed
    // as a pointer the return type is arg0's type, regardless
    // of the consumer-deref ratio (which flips on a single
    // additional non-deref flow at the 80% boundary).
    if matches!(ret, "DWORD" | "BOOL" | "void")
        && consumer_deref >= 3
        && flow_args > 0
        && consumer_deref * 2 >= flow_args
        && fb(&eff_own, "returns_arg0")
        && argc.map(|a| a >= 1).unwrap_or(false)
        && arg_types
            .get(&0)
            .map(|t| {
                matches!(
                    t.as_str(),
                    "LPVOID" | "LPSTR" | "LPWSTR" | "LPDWORD" | "FARPROC"
                )
            })
            .unwrap_or(false)
    {
        ret = match arg_types[&0].as_str() {
            "LPSTR" => "LPSTR",
            "LPWSTR" => "LPWSTR",
            "LPDWORD" => "LPDWORD",
            "FARPROC" => "FARPROC",
            _ => "LPVOID",
        };
        evidence.push("owncode:returns-arg0-ptr".to_string());
    }
    let has_code_evidence = argc.is_some() || !sites.is_empty();
    let mut confidence: &'static str = if !has_code_evidence {
        "none"
    } else if n_arg_sites >= 5 && !split && own_argc == argc {
        "high"
    } else if n_arg_sites >= 10 && !split {
        "high"
    } else if n_arg_sites >= 2 && !split {
        "medium"
    } else if n_arg_sites == 1 || own_argc.is_some() {
        if own_argc.is_some() && n_arg_sites >= 1 {
            "medium"
        } else {
            "low"
        }
    } else {
        "low"
    };
    if own_argc.is_none() && n_arg_sites == 1 {
        confidence = "low";
    }
    if sealed_conflict {
        confidence = "low";
    }
    if mode_corrected {
        if let Some(before) = mode_conf_before {
            let rank = |c: &str| match c {
                "none" => 0,
                "low" => 1,
                "medium" => 2,
                _ => 3,
            };
            if rank(confidence) < rank(before) {
                confidence = before;
            }
        }
    }
    // Record-only generation-time provenance (cycle 239): a
    // parallel field, present only when at least one in-scope
    // tag was recorded.  No type decision reads it.
    let prov_field: Vec<(&str, Json)> = if tag_prov.is_empty() {
        Vec::new()
    } else {
        vec![(
            "sig_tag_provenance",
            Json::Obj(tag_prov.into_iter().collect()),
        )]
    };
    if !has_code_evidence {
        let mut fields = vec![
            ("prototype", Json::str(&format!("void *{key}(void);"))),
            ("sig_source", Json::str("unknown")),
            ("sig_confidence", Json::str("none")),
            (
                "sig_evidence",
                Json::Arr(evidence.into_iter().map(Json::Str).collect()),
            ),
        ];
        fields.extend(prov_field);
        return obj(fields);
    }
    let proto = build_inferred_prototype(key, argc, &arg_types, ret);
    let mut fields = vec![
        ("prototype", Json::str(&proto)),
        ("sig_source", Json::str("inferred")),
        ("sig_confidence", Json::str(confidence)),
        (
            "sig_evidence",
            Json::Arr(evidence.into_iter().map(Json::Str).collect()),
        ),
    ];
    fields.extend(prov_field);
    obj(fields)
}

const DYNINV_BLOCK: [&str; 7] = [
    "split", "dispute", "conflict", "round10:held", "round11:holds",
    "withdrawn", "ghidra:disagree",
];
const ALIAS_BLOCK: [&str; 8] = [
    "split", "dispute", "conflict", "round10:held", "round11:holds",
    "withdrawn", "ghidra:disagree", "forwarder:",
];

pub fn apply_dyninv_static_rule(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut changes = Vec::new();
    for mod_name in sorted_keys(results) {
        for key in sorted_keys(results.get(&mod_name).unwrap()) {
            let own = owncode.get(&(mod_name.to_lowercase(), key.clone()));
            let fires = {
                let e = entry(results, &mod_name, &key).unwrap();
                let own_ok = own
                    .map(|o| {
                        fb(o, "is_stub")
                            && fi(o, "n_insns").unwrap_or(0) <= 2
                            && fb(o, "sealed_zero")
                    })
                    .unwrap_or(false);
                let ev = evidence_of(e);
                own_ok
                    && fs(e, "sig_confidence") == Some("low")
                    && fs(e, "export_kind") != Some("data")
                    && ev.iter().any(|t| t == "v5:source:stream-contract")
                    && !ev.iter().any(|t| DYNINV_BLOCK.iter().any(|b| t.contains(b)))
            };
            if !fires {
                continue;
            }
            let e = entry_mut(results, &mod_name, &key).unwrap();
            let proto = fs(e, "prototype").map(|s| s.to_string());
            let mut evidence = evidence_of(e);
            let tag = "layers:dyninv-static:stub-sealed-zero";
            if !evidence.iter().any(|t| t == tag) {
                evidence.push(tag.to_string());
            }
            e.set("sig_confidence", Json::str("medium"));
            set_evidence(e, evidence);
            changes.push(obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
                ("old_prototype", opt_str(&proto)),
                ("new_prototype", opt_str(&proto)),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(tag)])),
            ]));
        }
    }
    changes
}

pub fn apply_alias_prefix_rule(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let owncode = owncode_map(analyses);
    let mut changes = Vec::new();
    for mod_name in sorted_keys(results) {
        for key in sorted_keys(results.get(&mod_name).unwrap()) {
            let own = owncode.get(&(mod_name.to_lowercase(), key.clone())).cloned();
            let fires = {
                let e = entry(results, &mod_name, &key).unwrap();
                let ev = evidence_of(e);
                let filed = parse_prototype(
                    fs(e, "prototype").unwrap_or("").trim_end_matches(';'),
                )
                .2
                .map(|a| a as i64);
                match &own {
                    None => false,
                    Some(o) => {
                        let alias_argc = fi(o, "alias_argc");
                        (fb(o, "is_tailcall_alias")
                            || fs(o, "wrapper_shape") == Some("tailcall-alias"))
                            && alias_argc.map(|a| a >= 1).unwrap_or(false)
                            && !fb(o, "alias_argc_stack")
                            && alias_argc == fi(o, "alias_argc_reg")
                            && o.get("alias_target_rbw")
                                .and_then(|v| v.as_arr())
                                .map(|a| {
                                    let mut v = ints(a);
                                    v.sort();
                                    v == (0..alias_argc.unwrap()).collect::<Vec<_>>()
                                })
                                .unwrap_or(false)
                            && filed.is_some()
                            && filed == alias_argc
                            && fs(e, "sig_confidence") == Some("low")
                            && fs(e, "export_kind") != Some("data")
                            && ev.iter().any(|t| t == "r6:p4:alias-resolved")
                            && ev.iter().any(|t| t == "owncode:tailcall-alias")
                            && !ev
                                .iter()
                                .any(|t| ALIAS_BLOCK.iter().any(|b| t.contains(b)))
                            && !fi(o, "passthrough_argc")
                                .map(|pt| pt > filed.unwrap())
                                .unwrap_or(false)
                    }
                }
            };
            if !fires {
                continue;
            }
            let alias_argc = own.as_ref().and_then(|o| fi(o, "alias_argc"));
            let e = entry_mut(results, &mod_name, &key).unwrap();
            let proto = fs(e, "prototype").map(|s| s.to_string());
            let mut evidence = evidence_of(e);
            let tag = "layers:alias-prefix:target-prefix";
            if !evidence.iter().any(|t| t == tag) {
                evidence.push(tag.to_string());
            }
            e.set("sig_confidence", Json::str("medium"));
            set_evidence(e, evidence);
            changes.push(obj(vec![
                ("module", Json::str(&mod_name)),
                ("export", Json::str(&key)),
                ("old_prototype", opt_str(&proto)),
                ("new_prototype", opt_str(&proto)),
                ("old_tier", Json::str("low")),
                ("new_tier", Json::str("medium")),
                ("tags_added", Json::Arr(vec![Json::str(tag)])),
                ("alias_argc", opt_int(alias_argc)),
            ]));
        }
    }
    changes
}

/// `infer_signatures(analyses, resolutions, ce_version)`; resolutions
/// is {(dll_lower, name): record}. Returns results Json.
pub fn infer_signatures(
    analyses_in: &[Json],
    resolutions: &BTreeMap<(String, String), Json>,
    ce_version: Option<(i64, i64)>,
) -> Json {
    infer_signatures_with_stats(analyses_in, resolutions, ce_version).0
}

/// As `infer_signatures`, also returning the joint-fixpoint pass
/// stats (the Python StateStore `joint_fixpoint` pass stats).
pub fn infer_signatures_with_stats(
    analyses_in: &[Json],
    resolutions: &BTreeMap<(String, String), Json>,
    ce_version: Option<(i64, i64)>,
) -> (Json, Json) {
    let rename_map = forwarder_rename_map(analyses_in);
    let (analyses, renamed) = if !rename_map.is_empty() {
        apply_forwarder_rename(analyses_in, &rename_map)
    } else {
        (analyses_in.to_vec(), BTreeSet::new())
    };
    infer_signatures_renamed(
        &analyses,
        &renamed,
        resolutions,
        ce_version,
        &crate::loso::Mask::new(),
    )
}

/// As `infer_signatures_with_stats`, for analyses the caller has
/// already run through `apply_forwarder_rename_owned` (with its
/// renamed set).  Avoids a second full analyses copy at peak RSS.
pub fn infer_signatures_with_stats_prerenamed(
    analyses: &[Json],
    renamed: &BTreeSet<(String, String)>,
    resolutions: &BTreeMap<(String, String), Json>,
    ce_version: Option<(i64, i64)>,
) -> (Json, Json) {
    infer_signatures_renamed(
        analyses,
        renamed,
        resolutions,
        ce_version,
        &crate::loso::Mask::new(),
    )
}

/// As `infer_signatures_with_stats_prerenamed`, with a
/// leave-one-source-out mask (see crate::loso).  Input-strip
/// sources must already be removed from `analyses`; this gates
/// the cross-entry (twin) and contract rules inside initial
/// inference and the joint fixpoint edges.
pub fn infer_signatures_with_stats_prerenamed_masked(
    analyses: &[Json],
    renamed: &BTreeSet<(String, String)>,
    resolutions: &BTreeMap<(String, String), Json>,
    ce_version: Option<(i64, i64)>,
    loso_mask: &crate::loso::Mask,
) -> (Json, Json) {
    infer_signatures_renamed(analyses, renamed, resolutions, ce_version, loso_mask)
}

fn infer_signatures_renamed(
    analyses: &[Json],
    renamed: &BTreeSet<(String, String)>,
    resolutions: &BTreeMap<(String, String), Json>,
    ce_version: Option<(i64, i64)>,
    loso_mask: &crate::loso::Mask,
) -> (Json, Json) {
    let loso_twin = crate::loso::masked(loso_mask, "twin");
    let loso_contract = crate::loso::masked(loso_mask, "contract");
    let mut by_dll_key: HashMap<(String, String), &Json> = HashMap::new();
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            by_dll_key.insert(
                (mod_name.clone(), fs(e, "key").unwrap_or("").to_string()),
                e,
            );
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((mod_name.clone(), ord), e);
            }
        }
    }
    crate::infer_run::rss_trace("infer:enter");
    let mut sites_by_target: HashMap<(String, String), Vec<SiteRef>> = HashMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_string();
            let key = fs(cs, "target_key").unwrap_or("").to_string();
            if dll.is_empty() {
                continue;
            }
            let key = resolve_ordinal_key(&dll, &key, &by_dll_ord);
            let caller_module = fs(a, "module").unwrap_or("");
            sites_by_target.entry((dll, key)).or_default().push(SiteRef {
                site: cs,
                caller_origin: caller_origin(caller_module),
                caller_module,
                caller_nand: is_nand_caller(caller_module),
            });
        }
    }
    // Forwarder identity pooling (cycle 110): sites importing
    // through a forwarder name are evidence about the target
    // implementation and vice versa, so every member of a
    // forwarder identity class sees the class-wide site list.
    // Each original site targets exactly one member, so pooling
    // counts it once per declaration (never twice inside one
    // declaration).  This is a cross-entry (twin-family)
    // transfer, so it is disabled with the twin source masked,
    // exactly like the forwarder clone pass below; with the
    // callsites source masked the site lists are empty and
    // pooling is a no-op.
    if !loso_twin {
        for class in forwarder_identity_classes(analyses) {
            let pooled: Vec<SiteRef> = class
                .iter()
                .flat_map(|member| {
                    sites_by_target
                        .get(member)
                        .map(|v| v.as_slice())
                        .unwrap_or(&[])
                        .iter()
                        .copied()
                })
                .collect();
            if pooled.is_empty() {
                continue;
            }
            for member in class {
                sites_by_target.insert(member, pooled.clone());
            }
        }
    }
    // Consumer behavior classes per export from its own
    // code: "pos:class" for deref/arith/test0/call/atomic/
    // branch-signed/branch-unsigned use of that parameter.
    let mut consumer_behavior: HashMap<(String, String), Vec<String>> =
        HashMap::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        if let Some(oc) = a.get("owncode") {
            for (key, own) in oc.fields() {
                let mut classes: Vec<String> = Vec::new();
                for pos in ints(farr(own, "arg_deref")) {
                    classes.push(format!("{pos}:deref"));
                }
                for pos in ints(farr(own, "arg_arith")) {
                    classes.push(format!("{pos}:arith"));
                }
                for pos in ints(farr(own, "arg_test0")) {
                    classes.push(format!("{pos}:test0"));
                }
                for pos in ints(farr(own, "arg_call")) {
                    classes.push(format!("{pos}:call"));
                }
                for d in farr(own, "arg_atomic") {
                    if let Some((p, _)) =
                        d.as_str().and_then(|d| d.split_once(':'))
                    {
                        classes.push(format!("{p}:atomic"));
                    }
                }
                for d in farr(own, "arg_branch_cond") {
                    if let Some((p, cond)) =
                        d.as_str().and_then(|d| d.split_once(':'))
                    {
                        let class = match cond {
                            "lt" | "le" | "gt" | "ge" | "mi" | "pl" => {
                                "branch-signed"
                            }
                            "hi" | "ls" | "hs" | "lo" | "cs" | "cc" => {
                                "branch-unsigned"
                            }
                            _ => "branch-zero",
                        };
                        classes.push(format!("{p}:{class}"));
                    }
                }
                classes.sort();
                classes.dedup();
                consumer_behavior.insert((mod_name.clone(), key.clone()), classes);
            }
        }
    }
    crate::infer_run::rss_trace("infer:sites+consumer-built");
    let mut results_fields: Vec<(String, Json)> = Vec::new();
    for a in analyses {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        let pdb = fs(a, "pdb").map(|s| s.to_string());
        let mut mod_out: Vec<(String, Json)> = Vec::new();
        for e in farr(a, "exports") {
            let key = fs(e, "key").unwrap_or("").to_string();
            let empty_own = Json::Obj(Vec::new());
            let own = a
                .get("owncode")
                .and_then(|oc| oc.get(&key))
                .unwrap_or(&empty_own);
            let sites: &[SiteRef] = sites_by_target
                .get(&(mod_name.clone(), key.clone()))
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            let mut entry = infer_one(
                &mod_name,
                &key,
                e,
                own,
                sites,
                pdb.as_deref(),
                &by_dll_ord,
                &consumer_behavior,
            );
            if renamed.contains(&(mod_name.clone(), key.clone())) {
                let mut ev = evidence_of(&entry);
                ev.push("name-from-fwd".to_string());
                set_evidence(&mut entry, ev);
            }
            match mod_out.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => *v = entry,
                None => mod_out.push((key, entry)),
            }
        }
        match results_fields.iter_mut().find(|(k, _)| *k == mod_name) {
            Some((_, v)) => *v = Json::Obj(mod_out),
            None => results_fields.push((mod_name, Json::Obj(mod_out))),
        }
    }
    let mut results = Json::Obj(results_fields);
    crate::infer_run::rss_trace("infer:infer-one-done");
    if !loso_twin {
        apply_forward_wrapper_rule(&mut results, &analyses);
        apply_twin_anchored_wrapper_rule(&mut results, &analyses);
        apply_mode_correct_twin_propagation(&mut results, &analyses);
    }
    // Forwarder pass (cross-entry identity transfer: twin bundle).
    for a in if loso_twin { &[][..] } else { analyses } {
        let mod_name = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            let fwd = match fs(e, "forwarder") {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => continue,
            };
            let key = fs(e, "key").unwrap_or("").to_string();
            let target = parse_forwarder(&fwd, &by_dll_key, &by_dll_ord);
            let mut done = false;
            if let Some((tgt_mod, tgt_key)) = target {
                if let Some(tgt) = entry(&results, &tgt_mod, &tgt_key).cloned() {
                    let mut new_entry = tgt.clone();
                    let mut ev = evidence_of(&tgt);
                    ev.push(format!("forwarder:{fwd}"));
                    set_evidence(&mut new_entry, ev);
                    if let Some(slot) = entry_mut(&mut results, &mod_name, &key) {
                        *slot = new_entry;
                    }
                    done = true;
                }
            }
            if !done {
                if let Some(slot) = entry_mut(&mut results, &mod_name, &key) {
                    slot.set("prototype", Json::str(&format!("void *{key}(void);")));
                    slot.set("sig_source", Json::str("unknown"));
                    slot.set("sig_confidence", Json::str("none"));
                    set_evidence(
                        slot,
                        vec![
                            format!("forwarder:{fwd}"),
                            "forwarder:unresolved".to_string(),
                        ],
                    );
                }
            }
        }
    }
    for ((mod_name, key), rec) in resolutions {
        if let Some(e) = entry_mut(&mut results, mod_name, key) {
            if fs(rec, "resolution") == Some("inferred") {
                e.set("sig_source", Json::str("inferred"));
                if let Some(reason) = fs(rec, "reason").filter(|s| !s.is_empty()) {
                    e.set("resolution_reason", Json::str(reason));
                }
            }
        }
    }
    if ce_version.is_some() && !loso_contract {
        apply_stream_driver_rule(&mut results, ce_version);
        apply_stream_driver_family_rule(&mut results, ce_version);
    }
    crate::infer_run::rss_trace("infer:twin-rules-done");
    if !loso_twin {
        apply_twin_transfer_rule(&mut results, None, None, None);
    }
    crate::infer_run::rss_trace("infer:pre-joint");
    let (_joint_changes, joint_stats) =
        crate::joint::apply_joint_fixpoint_pass_prerenamed_masked(
            analyses,
            &mut results,
            loso_mask,
        );
    crate::infer_run::rss_trace("infer:joint-done");
    apply_single_site_strong_promotion(&mut results);
    apply_dyninv_static_rule(&mut results, &analyses);
    if !loso_twin {
        apply_alias_prefix_rule(&mut results, &analyses);
    }
    (results, joint_stats)
}

/// Return typing from consumer-side flow: when a placeholder
/// return value repeatedly flows into argument positions that
/// are already typed HANDLE / BOOL / FARPROC / string-pointer,
/// the consumer positions are a second witness for the
/// producer's return type.  This is the reverse direction of
/// the handle/BOOL argument-flow rules below; it runs first so
/// consumer types it reads are not themselves flow-derived in
/// the same pass.  Gates: the dominant typed consumer class
/// has at least two inflows and at least half of all typed
/// inflows, and return-use counter-evidence vetoes classes it
/// contradicts (small-constant comparisons and boolish bodies
/// veto pointer-like classes; dereference/destruction veto
/// BOOL; a called return vetoes everything but FARPROC).
/// LPVOID consumers are deliberately not a class: generic
/// pointer parameters also carry scalars.
pub fn apply_return_flow_typing(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    fn consumer_class(t: &str) -> Option<&'static str> {
        match t {
            "HANDLE" => Some("HANDLE"),
            "BOOL" => Some("BOOL"),
            "FARPROC" => Some("FARPROC"),
            "LPWSTR" | "LPCWSTR" | "LPCTSTR" => Some("LPWSTR"),
            "LPSTR" | "LPCSTR" => Some("LPSTR"),
            _ => None,
        }
    }
    fn cmp_consts(ev: &[String]) -> Vec<(i64, i64)> {
        let mut out = Vec::new();
        for t in ev {
            let Some(rest) = t.strip_prefix("retval:cmp-") else {
                continue;
            };
            for part in rest.split(',') {
                if let Some((v, n)) = part.split_once('x') {
                    if let (Ok(v), Ok(n)) = (v.parse::<i64>(), n.parse::<i64>()) {
                        out.push((v, n));
                    }
                }
            }
        }
        out
    }
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((module.clone(), ord), e);
            }
        }
    }
    // producer -> (total inflow, typed inflow by class,
    // distinct consumer exports by class)
    type FlowStats = (
        i64,
        BTreeMap<&'static str, i64>,
        BTreeMap<&'static str, BTreeSet<(String, String)>>,
    );
    let mut outflow: BTreeMap<(String, String), FlowStats> = BTreeMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            if dll.is_empty() {
                continue;
            }
            let producer =
                resolve_ordinal_key(&dll, fs(cs, "target_key").unwrap_or(""), &by_dll_ord);
            for f in farr(cs, "retval_flow") {
                let arr = match f.as_arr() {
                    Some(arr) if arr.len() >= 3 => arr,
                    _ => continue,
                };
                let cdll = arr[0].as_str().unwrap_or("").to_lowercase();
                let consumer_raw = arr[1].as_str().unwrap_or("");
                let pos = match arr[2].as_i64() {
                    Some(p) if p >= 0 => p,
                    _ => continue,
                };
                if cdll.is_empty() || consumer_raw.is_empty() {
                    continue;
                }
                let consumer = resolve_ordinal_key(&cdll, consumer_raw, &by_dll_ord);
                let entry = outflow
                    .entry((dll.clone(), producer.clone()))
                    .or_insert_with(|| (0, BTreeMap::new(), BTreeMap::new()));
                entry.0 += 1;
                let consumer_type = results
                    .get(&cdll)
                    .and_then(|m| m.get(&consumer))
                    .and_then(|e| fs(e, "prototype"))
                    .and_then(|p| {
                        let (_ret, types, argc) =
                            parse_prototype(p.trim_end_matches(';'));
                        argc.and_then(|a| {
                            if (pos as usize) < a {
                                types.get(pos as usize).cloned()
                            } else {
                                None
                            }
                        })
                    });
                if let Some(class) = consumer_type.as_deref().and_then(consumer_class) {
                    *entry.1.entry(class).or_insert(0) += 1;
                    entry
                        .2
                        .entry(class)
                        .or_default()
                        .insert((cdll.clone(), consumer.clone()));
                }
            }
        }
    }
    let mut changes = Vec::new();
    for ((module, key), (total, typed, consumers)) in outflow {
        let typed_total: i64 = typed.values().sum();
        let Some((&class, &count)) = typed.iter().max_by_key(|(_, n)| **n) else {
            continue;
        };
        if count < 2 || count * 2 < typed_total {
            continue;
        }
        let distinct = consumers.get(class).map(|s| s.len() as i64).unwrap_or(0);
        // A single consumer export can be a register-reuse
        // artifact repeated at many callsites, and a typed
        // inflow that is a tiny share of all inflows is the
        // same artifact against a scalar producer; both shapes
        // produced false string returns in measurement.
        if distinct < 2 || count * 5 < total {
            continue;
        }
        let Some(entry) = results.get(&module).and_then(|m| m.get(&key)).cloned() else {
            continue;
        };
        if fs(&entry, "export_kind") == Some("data") {
            continue;
        }
        let proto = fs(&entry, "prototype").unwrap_or("").to_string();
        let (ret, _types, _argc) = parse_prototype(proto.trim_end_matches(';'));
        let Some(ret) = ret else { continue };
        let ev = evidence_of(&entry);
        // A consumer-deref LPVOID return is still generic:
        // typed inflow may refine it to a string/handle type.
        if ret != "DWORD"
            && ret != "void *"
            && !(ret == "LPVOID"
                && ev.iter().any(|t| t == "retval:consumer-deref-ptr"))
        {
            continue;
        }
        let has = |tag: &str| ev.iter().any(|t| t == tag);
        let has_prefix = |prefix: &str| ev.iter().any(|t| t.starts_with(prefix));
        let cmps = cmp_consts(&ev);
        let cmp_small_nonzero = cmps
            .iter()
            .any(|(v, n)| *n > 0 && *v > 0 && *v <= 65535);
        let cmp_zero: i64 = cmps
            .iter()
            .filter(|(v, _)| *v == 0)
            .map(|(_, n)| *n)
            .sum();
        let boolish = has("owncode:returns-boolish");
        let checked_null = has("retval:checked-null");
        let checked_minus1 = has("retval:checked-minus1");
        let used_ptr = has("retval:used-ptr");
        let destroyed = has_prefix("retval:destroyed-");
        let called = has_prefix("retval:called-");
        let supported = match class {
            "HANDLE" => {
                !boolish
                    && !cmp_small_nonzero
                    && !called
                    && (checked_null || checked_minus1 || used_ptr || destroyed)
            }
            "BOOL" => {
                !used_ptr
                    && !destroyed
                    && !checked_minus1
                    && !called
                    && (boolish || cmp_zero >= 2)
            }
            "FARPROC" => !boolish && !cmp_small_nonzero && (called || count >= 3),
            "LPWSTR" | "LPSTR" => {
                !boolish
                    && !cmp_small_nonzero
                    && !checked_minus1
                    && !called
                    && !destroyed
                    && (checked_null || used_ptr || count >= 3)
            }
            _ => false,
        };
        if !supported {
            continue;
        }
        let new_proto = if let Some(rest) = proto.strip_prefix("void *") {
            format!("{class} {rest}")
        } else if let Some(rest) = proto.strip_prefix("LPVOID") {
            format!("{class}{rest}")
        } else {
            format!("{class}{}", &proto["DWORD".len()..])
        };
        changes.push(obj(vec![
            ("module", Json::str(&module)),
            ("export", Json::str(&key)),
            ("old_prototype", Json::str(&proto)),
            ("new_prototype", Json::str(&new_proto)),
            ("typed_inflow", Json::int(count)),
            ("typed_total", Json::int(typed_total)),
            ("total_inflow", Json::int(total)),
            ("distinct_consumers", Json::int(distinct)),
            ("mechanism", Json::str("return-flow-typing")),
        ]));
        if let Some(e) = results.get_mut(&module).and_then(|m| m.get_mut(&key)) {
            e.set("prototype", Json::str(&new_proto));
            let mut ev = evidence_of(e);
            ev.push(format!("retval:flow-type-{class}-{count}"));
            set_evidence(e, ev);
        }
    }
    changes
}

/// Handle-argument typing from return-value flow: a consumer
/// argument position that repeatedly receives the return value
/// of HANDLE-typed producers is itself a handle.  This is the
/// consumer-side counterpart of the HANDLE return rule; the
/// flow pairing (not name morphology) is the evidence, so
/// string/scalar consumers of the same verb shape are excluded
/// by construction.  Gates: at least two handle inflows, handle
/// inflows at least half of all inflows to the position, the
/// current type is generic (DWORD/LPVOID), and no constant-set
/// scalar evidence at the position.
pub fn apply_handle_arg_flow(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((module.clone(), ord), e);
            }
        }
    }
    // (consumer module, consumer key, pos) -> (handle inflow, total inflow)
    let mut inflow: BTreeMap<(String, String, i64), (i64, i64)> = BTreeMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            if dll.is_empty() {
                continue;
            }
            let producer =
                resolve_ordinal_key(&dll, fs(cs, "target_key").unwrap_or(""), &by_dll_ord);
            let producer_is_handle = results
                .get(&dll)
                .and_then(|m| m.get(&producer))
                .and_then(|e| fs(e, "prototype"))
                .map(|p| p.starts_with("HANDLE "))
                .unwrap_or(false);
            for f in farr(cs, "retval_flow") {
                let arr = match f.as_arr() {
                    Some(arr) if arr.len() >= 3 => arr,
                    _ => continue,
                };
                let cdll = arr[0].as_str().unwrap_or("").to_lowercase();
                let consumer_raw = arr[1].as_str().unwrap_or("");
                let pos = match arr[2].as_i64() {
                    Some(p) if p >= 0 => p,
                    _ => continue,
                };
                if cdll.is_empty() || consumer_raw.is_empty() {
                    continue;
                }
                let consumer = resolve_ordinal_key(&cdll, consumer_raw, &by_dll_ord);
                let entry = inflow.entry((cdll, consumer, pos)).or_insert((0, 0));
                entry.1 += 1;
                if producer_is_handle {
                    entry.0 += 1;
                }
            }
        }
    }
    let mut changes = Vec::new();
    for ((module, key, pos), (handle_in, total_in)) in inflow {
        // Inflow census for every consumer position, adopted
        // or not, so the gate threshold can be calibrated
        // against the non-adopted population.
        if let Some(e) = results.get_mut(&module).and_then(|m| m.get_mut(&key)) {
            let mut ev = evidence_of(e);
            ev.push(format!("arg{pos}:flow-inflow-{handle_in}-{total_in}"));
            set_evidence(e, ev);
        }
        if handle_in < 2 || handle_in * 2 < total_in {
            continue;
        }
        let entry = match results.get(&module).and_then(|m| m.get(&key)) {
            Some(e) => e.clone(),
            None => continue,
        };
        if fs(&entry, "export_kind") == Some("data") {
            continue;
        }
        let proto = fs(&entry, "prototype").unwrap_or("").to_string();
        if proto.contains("...") {
            continue;
        }
        let (ret, types, argc) = parse_prototype(proto.trim_end_matches(';'));
        let (ret, argc) = match (ret, argc) {
            (Some(r), Some(a)) => (r, a),
            _ => continue,
        };
        if pos as usize >= argc || types.len() != argc {
            continue;
        }
        let cur = &types[pos as usize];
        if cur != "DWORD" && cur != "LPVOID" {
            continue;
        }
        let ev = evidence_of(&entry);
        let const_prefix = format!("arg{pos}:consts-");
        let bool_prefix = format!("arg{pos}:bool-consts-");
        if ev
            .iter()
            .any(|t| t.starts_with(&const_prefix) || t.starts_with(&bool_prefix))
        {
            continue;
        }
        let mut new_types = types.clone();
        new_types[pos as usize] = "HANDLE".to_string();
        let new_proto = build_inferred_prototype(&key, Some(argc as i64), &{
            let mut m = BTreeMap::new();
            for (i, t) in new_types.iter().enumerate() {
                m.insert(i as i64, t.clone());
            }
            m
        }, &ret);
        changes.push(obj(vec![
            ("module", Json::str(&module)),
            ("export", Json::str(&key)),
            ("pos", Json::int(pos)),
            ("old_prototype", Json::str(&proto)),
            ("new_prototype", Json::str(&new_proto)),
            ("handle_inflow", Json::int(handle_in)),
            ("total_inflow", Json::int(total_in)),
            ("mechanism", Json::str("handle-arg-flow")),
        ]));
        if let Some(e) = results.get_mut(&module).and_then(|m| m.get_mut(&key)) {
            e.set("prototype", Json::str(&new_proto));
            let mut ev = evidence_of(e);
            ev.push(format!("arg{pos}:handle-flow-{handle_in}"));
            set_evidence(e, ev);
        }
    }
    changes
}


/// Shared BOOL-argument witness checks on evidence tags: the
/// position has the {0,1}-only constant set, and no scalar-use
/// veto (arith kinds other than bool-norm).
fn bool_consts_witness(ev: &[String], pos: i64) -> bool {
    let prefix = format!("arg{pos}:bool-consts-");
    if !ev.iter().any(|t| t.starts_with(&prefix)) {
        return false;
    }
    let arith_prefix = format!("arg{pos}:arith-");
    !ev.iter()
        .any(|t| t.starts_with(&arith_prefix) && !t.ends_with("arith-bool-norm"))
        && !(ev.iter().any(|t| t == &format!("arg{pos}:arith"))
            && !ev.iter().any(|t| t.starts_with(&arith_prefix)))
}

fn set_arg_type_bool(
    results: &mut Json,
    module: &str,
    key: &str,
    pos: i64,
    tag: String,
) -> Option<(String, String)> {
    let entry = results.get(module).and_then(|m| m.get(key))?.clone();
    if fs(&entry, "export_kind") == Some("data") {
        return None;
    }
    let proto = fs(&entry, "prototype").unwrap_or("").to_string();
    if proto.contains("...") {
        return None;
    }
    let (ret, types, argc) = parse_prototype(proto.trim_end_matches(';'));
    let (ret, argc) = (ret?, argc?);
    if pos as usize >= argc || types.len() != argc {
        return None;
    }
    if types[pos as usize] != "DWORD" {
        return None;
    }
    if !bool_consts_witness(&evidence_of(&entry), pos) {
        return None;
    }
    let mut new_types = types.clone();
    new_types[pos as usize] = "BOOL".to_string();
    let new_proto = build_inferred_prototype(key, Some(argc as i64), &{
        let mut m = BTreeMap::new();
        for (i, t) in new_types.iter().enumerate() {
            m.insert(i as i64, t.clone());
        }
        m
    }, &ret);
    if let Some(e) = results.get_mut(module).and_then(|m| m.get_mut(key)) {
        e.set("prototype", Json::str(&new_proto));
        let mut ev = evidence_of(e);
        ev.push(tag);
        set_evidence(e, ev);
    }
    Some((proto, new_proto))
}

/// BOOL-argument typing from return-value flow: a consumer
/// position with the {0,1} constant set that repeatedly
/// receives BOOL-typed producers' return values (at least
/// twice, at least half of all inflows) has its second
/// witness.  Mirror of apply_handle_arg_flow; the constant
/// set alone cannot separate BOOL from a two-value enum, and
/// BOOL inflow alone cannot either (enums accept booleans),
/// so both are required.
pub fn apply_bool_arg_flow(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    let mut by_dll_ord: HashMap<(String, i64), &Json> = HashMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_string();
        for e in farr(a, "exports") {
            if let Some(ord) = fi(e, "ordinal") {
                by_dll_ord.insert((module.clone(), ord), e);
            }
        }
    }
    let mut inflow: BTreeMap<(String, String, i64), (i64, i64)> =
        BTreeMap::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let dll = fs(cs, "target_dll").unwrap_or("").to_lowercase();
            if dll.is_empty() {
                continue;
            }
            let producer = resolve_ordinal_key(
                &dll,
                fs(cs, "target_key").unwrap_or(""),
                &by_dll_ord,
            );
            let producer_is_bool = results
                .get(&dll)
                .and_then(|m| m.get(&producer))
                .and_then(|e| fs(e, "prototype"))
                .map(|p| p.starts_with("BOOL "))
                .unwrap_or(false);
            for f in farr(cs, "retval_flow") {
                let arr = match f.as_arr() {
                    Some(arr) if arr.len() >= 3 => arr,
                    _ => continue,
                };
                let cdll = arr[0].as_str().unwrap_or("").to_lowercase();
                let consumer_raw = arr[1].as_str().unwrap_or("");
                let pos = match arr[2].as_i64() {
                    Some(p) if p >= 0 => p,
                    _ => continue,
                };
                if cdll.is_empty() || consumer_raw.is_empty() {
                    continue;
                }
                let consumer =
                    resolve_ordinal_key(&cdll, consumer_raw, &by_dll_ord);
                let entry = inflow.entry((cdll, consumer, pos)).or_insert((0, 0));
                entry.1 += 1;
                if producer_is_bool {
                    entry.0 += 1;
                }
            }
        }
    }
    let mut changes = Vec::new();
    for ((module, key, pos), (bool_in, total_in)) in inflow {
        if bool_in < 2 || bool_in * 2 < total_in {
            continue;
        }
        if let Some((old, new)) = set_arg_type_bool(
            results,
            &module,
            &key,
            pos,
            format!("arg{pos}:bool-flow-{bool_in}"),
        ) {
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("pos", Json::int(pos)),
                ("old_prototype", Json::str(&old)),
                ("new_prototype", Json::str(&new)),
                ("bool_inflow", Json::int(bool_in)),
                ("total_inflow", Json::int(total_in)),
                ("mechanism", Json::str("bool-arg-flow")),
            ]));
        }
    }
    changes
}

/// BOOL-argument typing from the forwarding target: a stub /
/// wrapper that forwards the parameter unchanged (passthrough
/// position) into a same-module target whose same position is
/// BOOL-typed or zero-tested lends that body witness to the
/// forwarder, whose own body never tests the value.  Position
/// preservation is the recorded passthrough set, not assumed.
pub fn apply_bool_forward_witness(
    results: &mut Json,
    analyses: &[Json],
) -> Vec<Json> {
    // module -> rva -> export key
    let mut by_rva: HashMap<String, HashMap<i64, String>> = HashMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let (Some(rva), Some(key)) = (fi(e, "rva"), fs(e, "key")) {
                by_rva
                    .entry(module.clone())
                    .or_default()
                    .insert(rva, key.to_string());
            }
        }
    }
    let mut jobs: Vec<(String, String, i64, String)> = Vec::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        let Some(owncode) = a.get("owncode") else {
            continue;
        };
        for (key, own) in owncode.fields() {
            let forwarded = ints(farr(own, "passthrough_forwarded"));
            if forwarded.is_empty() {
                continue;
            }
            let Some(target_rva) = fi(own, "passthrough_target_rva") else {
                continue;
            };
            let Some(target_key) = by_rva
                .get(&module)
                .and_then(|m| m.get(&target_rva))
                .cloned()
            else {
                continue;
            };
            if &target_key == key {
                continue;
            }
            for pos in forwarded {
                jobs.push((module.clone(), key.clone(), pos, target_key.clone()));
            }
        }
    }
    let mut changes = Vec::new();
    for (module, key, pos, target_key) in jobs {
        let target_witness = results
            .get(&module)
            .and_then(|m| m.get(&target_key))
            .map(|e| {
                let proto = fs(e, "prototype").unwrap_or("");
                let (_ret, types, argc) =
                    parse_prototype(proto.trim_end_matches(';'));
                let typed_bool = argc
                    .map(|a| {
                        (pos as usize) < a
                            && types.get(pos as usize).map(|t| t.as_str())
                                == Some("BOOL")
                    })
                    .unwrap_or(false);
                let ev = evidence_of(e);
                typed_bool
                    || ev.iter().any(|t| {
                        t == &format!("arg{pos}:test0")
                            || t == &format!("arg{pos}:test0-ext")
                            || t == &format!("arg{pos}:bool-test0")
                    })
            })
            .unwrap_or(false);
        if !target_witness {
            continue;
        }
        if let Some((old, new)) = set_arg_type_bool(
            results,
            &module,
            &key,
            pos,
            format!("arg{pos}:bool-forward"),
        ) {
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("pos", Json::int(pos)),
                ("target", Json::str(&target_key)),
                ("old_prototype", Json::str(&old)),
                ("new_prototype", Json::str(&new)),
                ("mechanism", Json::str("bool-forward-witness")),
            ]));
        }
    }
    changes
}

/// BOOL return typing from two independent witnesses: the
/// body returns boolish values (0/1-shaped) AND callers
/// compare the return against 0 only, at least twice, with
/// no counter-evidence (stored, flowed into an argument,
/// destroyed, dereferenced, compared against -1, or called
/// through).  Either witness alone is weak: boolish bodies
/// include status/count returns, and a single zero test
/// fits pointers and sizes.
pub fn apply_bool_return(results: &mut Json) -> Vec<Json> {
    let mut changes = Vec::new();
    let modules: Vec<String> = match results {
        Json::Obj(m) => m.iter().map(|(k, _)| k.clone()).collect(),
        _ => return changes,
    };
    for module in modules {
        let keys: Vec<String> = match results.get(&module) {
            Some(Json::Obj(m)) => m.iter().map(|(k, _)| k.clone()).collect(),
            _ => continue,
        };
        for key in keys {
            let Some(e) = results.get(&module).and_then(|m| m.get(&key)) else {
                continue;
            };
            if fs(e, "export_kind") == Some("data") {
                continue;
            }
            let proto = fs(e, "prototype").unwrap_or("").to_string();
            let (ret, _types, _argc) =
                parse_prototype(proto.trim_end_matches(';'));
            if ret.as_deref() != Some("DWORD") {
                continue;
            }
            let ev = evidence_of(e);
            if !ev.iter().any(|t| t == "owncode:returns-boolish") {
                continue;
            }
            if ev.iter().any(|t| {
                t.starts_with("retval:stored")
                    || t.starts_with("retval:flow")
                    || t.starts_with("retval:destroyed")
                    || t.starts_with("retval:used-ptr")
                    || t.starts_with("retval:checked-minus1")
                    || t.starts_with("retval:called")
            }) {
                continue;
            }
            // retval:cmp-<v>x<n>[,<v>x<n>...]: only 0, total >= 2.
            let mut cmp_total = 0i64;
            let mut cmp_only_zero = true;
            let mut saw_cmp = false;
            for t in &ev {
                let Some(rest) = t.strip_prefix("retval:cmp-") else {
                    continue;
                };
                saw_cmp = true;
                for part in rest.split(',') {
                    let Some((v, n)) = part.split_once('x') else {
                        cmp_only_zero = false;
                        continue;
                    };
                    if v != "0" {
                        cmp_only_zero = false;
                    }
                    cmp_total += n.parse::<i64>().unwrap_or(0);
                }
            }
            if !saw_cmp || !cmp_only_zero || cmp_total < 2 {
                continue;
            }
            let new_proto = format!("BOOL{}", &proto["DWORD".len()..]);
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("old_prototype", Json::str(&proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("cmp_zero_count", Json::int(cmp_total)),
                ("mechanism", Json::str("bool-return")),
            ]));
            if let Some(e) =
                results.get_mut(&module).and_then(|m| m.get_mut(&key))
            {
                e.set("prototype", Json::str(&new_proto));
                let mut ev = evidence_of(e);
                ev.push("retval:bool-return".to_string());
                set_evidence(e, ev);
            }
        }
    }
    changes
}

/// Return-semantics layer: two-witness typing of DWORD
/// returns.  Each class needs a producer-side witness and a
/// consumer-side witness, with explicit counter-evidence
/// vetoes; no name morphology is read here.
///
/// - BOOL: the body value domain is {0,1}-literal at every
///   scanned return point (owncode:returns-boolish, made
///   path-sensitive at joins in scan.rs) AND a consumer
///   zero-tests the result (precise retval:zero-test, or a
///   flow into a test0/branch-zero argument position).
///   Either alone is weak: {0,1} literals are also
///   success/failure status DWORDs, and zero tests also fit
///   pointers and sizes.  Vetoes: comparison against a
///   nonzero constant, dereference, -1 check, destruction
///   flow, call-through, consumer deref.
/// - HANDLE: the result flows into destruction-verb
///   consumers at least twice, concentrated on one destroyer
///   kind (lifecycle pairing), is stored by callers, and is
///   zero-tested; scalar-use counter-evidence (consumer
///   arithmetic / signed branch, small positive comparison
///   constants) vetoes, as does a boolish body.  This drops
///   the generation-verb name requirement of the earlier
///   handle rule in exchange for the zero-test and vetoes.
/// - LPVOID: the result flows into argument positions the
///   consumers dereference at least twice and in at least
///   80% of its flows, without destruction pairing (that is
///   the HANDLE shape) and without a boolish body.
pub fn apply_return_semantics(results: &mut Json) -> Vec<Json> {
    fn tag_num(ev: &[String], prefix: &str) -> i64 {
        ev.iter()
            .filter_map(|t| t.strip_prefix(prefix))
            .filter_map(|rest| rest.parse::<i64>().ok())
            .max()
            .unwrap_or(0)
    }
    let mut changes = Vec::new();
    let modules: Vec<String> = match results {
        Json::Obj(m) => m.iter().map(|(k, _)| k.clone()).collect(),
        _ => return changes,
    };
    for module in modules {
        let keys: Vec<String> = match results.get(&module) {
            Some(Json::Obj(m)) => m.iter().map(|(k, _)| k.clone()).collect(),
            _ => continue,
        };
        for key in keys {
            let Some(e) = results.get(&module).and_then(|m| m.get(&key)) else {
                continue;
            };
            if fs(e, "export_kind") == Some("data") {
                continue;
            }
            let proto = fs(e, "prototype").unwrap_or("").to_string();
            let (ret, _types, _argc) =
                parse_prototype(proto.trim_end_matches(';'));
            if ret.as_deref() != Some("DWORD") {
                continue;
            }
            let ev = evidence_of(e);
            let has = |tag: &str| ev.iter().any(|t| t == tag);
            let has_prefix = |prefix: &str| {
                ev.iter().any(|t| t.starts_with(prefix))
            };
            let boolish = has("owncode:returns-boolish");
            let zero_test = tag_num(&ev, "retval:zero-test-");
            let destroyed = tag_num(&ev, "retval:destroyed-");
            let destroyer_top = ev
                .iter()
                .filter_map(|t| t.strip_prefix("retval:destroyer-kinds-"))
                .filter_map(|rest| rest.split_once("-top-"))
                .filter_map(|(_, top)| top.parse::<i64>().ok())
                .max()
                .unwrap_or(0);
            let consumer_deref = tag_num(&ev, "retval:consumer-deref-");
            let flow_args = tag_num(&ev, "retval:flow-arg-");
            let mut cmp_nonzero = false;
            let mut cmp_small_positive = false;
            for t in &ev {
                if let Some(rest) = t.strip_prefix("retval:cmp-") {
                    for part in rest.split(',') {
                        if let Some((v, _n)) = part.split_once('x') {
                            if let Ok(v) = v.parse::<i64>() {
                                if v != 0 {
                                    cmp_nonzero = true;
                                }
                                if v > 0 && v <= 65535 {
                                    cmp_small_positive = true;
                                }
                            }
                        }
                    }
                }
            }
            let scalar_use = tag_num(&ev, "retval:consumer-arith-") > 0
                || tag_num(&ev, "retval:consumer-branch-signed-") > 0;
            let class = if boolish
                && (zero_test >= 1
                    || tag_num(&ev, "retval:consumer-test0-") >= 1
                    || tag_num(&ev, "retval:consumer-branch-zero-") >= 1)
                && !cmp_nonzero
                && !has("retval:used-ptr")
                && !has("retval:checked-minus1")
                && destroyed == 0
                && !has_prefix("retval:called-")
                && consumer_deref == 0
            {
                Some("BOOL")
            } else if !boolish
                && destroyed >= 2
                && destroyer_top >= 2
                && has("retval:stored")
                && zero_test >= 1
                && !cmp_small_positive
                && !scalar_use
                && !has_prefix("retval:called-")
                && !has("retval:used-ptr")
            {
                Some("HANDLE")
            } else if !boolish
                && consumer_deref >= 2
                && flow_args > 0
                && consumer_deref * 5 >= flow_args * 4
                && destroyed < 2
            {
                Some("LPVOID")
            } else {
                None
            };
            let Some(class) = class else { continue };
            let new_proto = format!("{class}{}", &proto["DWORD".len()..]);
            changes.push(obj(vec![
                ("module", Json::str(&module)),
                ("export", Json::str(&key)),
                ("old_prototype", Json::str(&proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("zero_test", Json::int(zero_test)),
                ("destroyed", Json::int(destroyed)),
                ("consumer_deref", Json::int(consumer_deref)),
                ("flow_args", Json::int(flow_args)),
                ("mechanism", Json::str("return-semantics")),
            ]));
            if let Some(e) =
                results.get_mut(&module).and_then(|m| m.get_mut(&key))
            {
                e.set("prototype", Json::str(&new_proto));
                let mut ev = evidence_of(e);
                ev.push(format!("retval:semantics-{class}"));
                set_evidence(e, ev);
            }
        }
    }
    changes
}

/// String-type layer: two-witness typing of LPVOID argument
/// positions as LPWSTR/LPSTR.  Width alone does not prove a
/// string (WORD/BYTE arrays and struct fields share the
/// width), so each gate pairs the access width with a
/// stride shape or a pair donor, with explicit vetoes.
/// Name suffixes are never type evidence: the A/W suffix
/// only identifies a pair for propagation, and the donor
/// position must already carry a string type from device
/// evidence (caller string literals, or this layer's
/// stride gates).
///
/// - Gate A (direct stride): the body's recorded deref
///   accesses at the position are exactly width w (1 or 2),
///   at 2-3 offsets forming a stride-w run from the base
///   (offset count c, max gap w, size lower bound c*w, i.e.
///   recorded offsets {0, w[, 2w]}).  Indexed accesses are
///   not in the census and pointer arithmetic shifts the
///   recorded offsets, so this is a strong shape, not a
///   proof; offset counts above 3 are excluded because
///   word-field structs (SYSTEMTIME shape) live there.
/// - Gate B (transfer stride): the same shape in the
///   transfer census (the position is forwarded to an
///   internal callee that accesses it that way), the body
///   is not a stub (a scalar forwarded as a table index
///   produces the same transfer shape), and any direct
///   deref census is width-compatible with at most 3
///   offsets.
/// - Gate C (A/W pair): same module, same stem, A/W pair,
///   equal argc, the counterpart position already has the
///   opposite-width string type, the target position is
///   LPVOID/DWORD with no width-contradicting deref census
///   and no scalar-use evidence.
///
/// Vetoes (all gates): scalar-out census, call-through,
/// a deref/transfer width set containing any width other
/// than the candidate width, data exports.  Argc and
/// confidence are unchanged.  Direction (const vs mutable)
/// is left to the generator, which keeps positions the
/// body writes through in the mutable form.
pub fn apply_string_types(results: &mut Json) -> Vec<Json> {
    apply_string_types_masked(results, true)
}

/// As `apply_string_types`, with the A/W-pair propagation
/// phase (cross-entry type transfer, LOSO twin source)
/// disabled when the twin source is masked (crate::loso).
/// Phase 1 (direct/transfer stride from own evidence) is
/// unaffected.
pub fn apply_string_types_masked(
    results: &mut Json,
    allow_aw_pair: bool,
) -> Vec<Json> {
    #[derive(Clone, Copy)]
    struct Census {
        size: i64,
        width: Option<i64>, // Some(w) when widths == {w}
        other_width: bool,
        offsets: i64,
        max_gap: i64,
    }
    fn census(ev: &[String], pos: usize, transfer: bool) -> Option<Census> {
        let size_prefix = if transfer {
            format!("arg{pos}:deref-transfer-size>=")
        } else {
            format!("arg{pos}:deref-size>=")
        };
        let off_prefix = if transfer {
            format!("arg{pos}:deref-transfer-offsets-")
        } else {
            format!("arg{pos}:deref-offsets-")
        };
        let mut out: Option<Census> = None;
        for t in ev {
            if let Some(rest) = t.strip_prefix(&size_prefix) {
                // "{size}-widths-{w[,w...]}-{dirs}"
                let Some((size, rest)) = rest.split_once("-widths-") else {
                    continue;
                };
                let Some((wlist, _dirs)) = rest.rsplit_once('-') else {
                    continue;
                };
                let widths: Vec<i64> = wlist
                    .split(',')
                    .filter_map(|w| w.parse::<i64>().ok())
                    .collect();
                out = Some(Census {
                    size: size.parse::<i64>().unwrap_or(0),
                    width: if widths.len() == 1 {
                        Some(widths[0])
                    } else {
                        None
                    },
                    other_width: widths.len() != 1,
                    offsets: 0,
                    max_gap: 0,
                });
            } else if let Some(rest) = t.strip_prefix(&off_prefix) {
                // "{count}-maxgap-{gap}"
                if let Some((count, gap)) = rest.split_once("-maxgap-") {
                    if let Some(c) = out.as_mut() {
                        c.offsets = count.parse::<i64>().unwrap_or(0);
                        c.max_gap = gap.parse::<i64>().unwrap_or(0);
                    }
                }
            }
        }
        out
    }
    fn stride_width(c: &Census) -> Option<i64> {
        let w = c.width?;
        if (w == 1 || w == 2)
            && (2..=3).contains(&c.offsets)
            && c.max_gap == w
            && c.size == c.offsets * w
        {
            Some(w)
        } else {
            None
        }
    }
    fn vetoed(ev: &[String], pos: usize, w: i64) -> bool {
        for t in ev {
            if t.starts_with(&format!("arg{pos}:scalar-out-"))
                || t == &format!("arg{pos}:called")
            {
                return true;
            }
        }
        for transfer in [false, true] {
            if let Some(c) = census(ev, pos, transfer) {
                if c.other_width || c.width != Some(w) {
                    return true;
                }
            }
        }
        false
    }
    fn rebuild(proto: &str, repl: &BTreeMap<usize, &'static str>) -> Option<String> {
        let open = proto.find('(')?;
        let close = proto.rfind(')')?;
        if close <= open {
            return None;
        }
        let inner = &proto[open + 1..close];
        if inner.trim().is_empty() || inner.trim() == "void" {
            return None;
        }
        let mut parts: Vec<String> = Vec::new();
        let mut depth = 0i32;
        let mut cur = String::new();
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(cur.clone());
                    cur = String::new();
                    continue;
                }
                _ => {}
            }
            cur.push(ch);
        }
        parts.push(cur);
        for (pos, new_type) in repl {
            let part = parts.get_mut(*pos)?;
            let trimmed = part.trim_start();
            let lead = part.len() - trimmed.len();
            // Replace the leading type token, keep the rest
            // (parameter name / declarator) untouched.
            let tok_end = trimmed
                .find(|c: char| c.is_whitespace() || c == '*')
                .unwrap_or(trimmed.len());
            *part = format!(
                "{}{}{}",
                &part[..lead],
                new_type,
                &trimmed[tok_end..]
            );
        }
        Some(format!(
            "{}({}){}",
            &proto[..open],
            parts.join(","),
            &proto[close + 1..]
        ))
    }

    let modules: Vec<String> = match results {
        Json::Obj(m) => m.iter().map(|(k, _)| k.clone()).collect(),
        _ => return Vec::new(),
    };
    // Snapshot (module, key) -> (prototype, types, evidence).
    let mut snap: BTreeMap<(String, String), (String, Vec<String>, Vec<String>)> =
        BTreeMap::new();
    for module in &modules {
        let keys: Vec<String> = match results.get(module) {
            Some(Json::Obj(m)) => m.iter().map(|(k, _)| k.clone()).collect(),
            _ => continue,
        };
        for key in keys {
            let Some(e) = results.get(module).and_then(|m| m.get(&key)) else {
                continue;
            };
            if fs(e, "export_kind") == Some("data") {
                continue;
            }
            let proto = fs(e, "prototype").unwrap_or("").to_string();
            let (_ret, types, argc) =
                parse_prototype(proto.trim_end_matches(';'));
            if argc.is_none() {
                continue;
            }
            snap.insert(
                (module.clone(), key),
                (proto, types, evidence_of(e)),
            );
        }
    }

    // Phase 1: stride gates A/B on LPVOID positions.
    // (module, key, pos) -> (new type, mechanism)
    let mut decided: BTreeMap<(String, String, usize), (&'static str, &'static str)> =
        BTreeMap::new();
    for ((module, key), (_proto, types, ev)) in &snap {
        for (pos, t) in types.iter().enumerate() {
            if t != "LPVOID" {
                continue;
            }
            let direct = census(ev, pos, false);
            let transfer = census(ev, pos, true);
            let gate_a = direct.as_ref().and_then(stride_width);
            let gate_b = if ev.iter().any(|t| t == "owncode:stub") {
                None
            } else {
                transfer.as_ref().and_then(stride_width).filter(|_| {
                    direct
                        .map(|c| c.width.is_some() && c.offsets <= 3)
                        .unwrap_or(true)
                })
            };
            let (w, mech) = match (gate_a, gate_b) {
                (Some(w), _) => (w, "string-types-direct-stride"),
                (None, Some(w)) => (w, "string-types-transfer-stride"),
                (None, None) => continue,
            };
            if vetoed(ev, pos, w) {
                continue;
            }
            decided.insert(
                (module.clone(), key.clone(), pos),
                (if w == 2 { "LPWSTR" } else { "LPSTR" }, mech),
            );
        }
    }

    // Phase 2: A/W pair propagation.  The donor type is the
    // snapshot type or a phase-1 decision; the suffix only
    // identifies the pair.  Cross-entry transfer: gated by
    // the LOSO twin mask.
    if !allow_aw_pair {
        // Skip pair propagation; phase-1 decisions still apply.
    } else {
    let type_of = |module: &str, key: &str, pos: usize| -> Option<String> {
        if let Some((t, _)) =
            decided.get(&(module.to_string(), key.to_string(), pos))
        {
            return Some(t.to_string());
        }
        snap.get(&(module.to_string(), key.to_string()))
            .and_then(|(_, types, _)| types.get(pos).cloned())
    };
    let mut pair_decided: Vec<((String, String, usize), &'static str)> = Vec::new();
    for ((module, key), (_proto, types, ev)) in &snap {
        let Some(last) = key.chars().last() else { continue };
        if (last != 'A' && last != 'W') || key.len() < 2 {
            continue;
        }
        let other = format!(
            "{}{}",
            &key[..key.len() - 1],
            if last == 'W' { 'A' } else { 'W' }
        );
        let Some((_, other_types, _)) =
            snap.get(&(module.clone(), other.clone()))
        else {
            continue;
        };
        if other_types.len() != types.len() {
            continue;
        }
        let (w, want, donor_want) = if last == 'W' {
            (2, "LPWSTR", "LPSTR")
        } else {
            (1, "LPSTR", "LPWSTR")
        };
        for (pos, t) in types.iter().enumerate() {
            if t != "LPVOID" && t != "DWORD" {
                continue;
            }
            if decided.contains_key(&(module.clone(), key.clone(), pos)) {
                continue;
            }
            if type_of(module, &other, pos).as_deref() != Some(donor_want) {
                continue;
            }
            if vetoed(ev, pos, w) {
                continue;
            }
            let scalar = ev.iter().any(|t| {
                t.starts_with(&format!("arg{pos}:const-shape-"))
                    || t.starts_with(&format!("arg{pos}:bool-"))
                    || t == &format!("arg{pos}:arith")
            });
            if scalar {
                continue;
            }
            pair_decided.push(((module.clone(), key.clone(), pos), want));
        }
    }
    for (k, want) in pair_decided {
        decided.entry(k).or_insert((want, "string-types-aw-pair"));
    }

    }
    // Apply, one prototype rewrite per declaration.
    let mut by_decl: BTreeMap<(String, String), BTreeMap<usize, &'static str>> =
        BTreeMap::new();
    for ((module, key, pos), (new_type, _)) in &decided {
        by_decl
            .entry((module.clone(), key.clone()))
            .or_default()
            .insert(*pos, new_type);
    }
    let mut changes = Vec::new();
    for ((module, key), repl) in &by_decl {
        let Some((proto, _types, _ev)) =
            snap.get(&(module.clone(), key.clone()))
        else {
            continue;
        };
        let Some(new_proto) = rebuild(proto, repl) else {
            continue;
        };
        for (pos, new_type) in repl {
            let mech = decided
                .get(&(module.clone(), key.clone(), *pos))
                .map(|(_, m)| *m)
                .unwrap_or("string-types");
            changes.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(key)),
                ("pos", Json::int(*pos as i64)),
                ("old_prototype", Json::str(proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("new_type", Json::str(new_type)),
                ("mechanism", Json::str(mech)),
            ]));
        }
        if let Some(e) = results.get_mut(module).and_then(|m| m.get_mut(key)) {
            e.set("prototype", Json::str(&new_proto));
            let mut ev = evidence_of(e);
            for (pos, new_type) in repl {
                let mech = decided
                    .get(&(module.clone(), key.clone(), *pos))
                    .map(|(_, m)| *m)
                    .unwrap_or("string-types");
                let kind = mech.strip_prefix("string-types-").unwrap_or(mech);
                ev.push(format!("arg{pos}:string-type-{new_type}-{kind}"));
            }
            set_evidence(e, ev);
        }
    }
    changes
}

/// 64-bit width typing (cycle 10): DOUBLE / LONGLONG /
/// ULONGLONG for return slots and argument register pairs
/// that the image shows carrying one 8-byte value.
///
/// The pre-cycle engine had no 8-byte type in any declaration:
/// a double return was filed as DWORD (half the value) with
/// the second word appearing as an extra DWORD argument on
/// the input side.  Pair consumption at call sites
/// (retval:pair-used) proves width but not kind -- the same
/// census fires for double, int64 and two-value returns --
/// so kind is decided by independent witnesses:
///
/// - Body shape (owncode:width-* census): soft-float
///   exponent unpack idioms (exp-shift20, exp-mask,
///   implicit-bit, exp-bias, exp-shiftpair) versus int64
///   carry chains / 64-bit multiplies / sign extension /
///   pair compares.  A sign-bit flip/clear on the high word
///   with pair consumption is the double negate/abs shape.
/// - Caller shape: adjacent-slot pair store, explicit pair
///   forwarding into the next call's argument pair,
///   adjacent-load pair setup, sign/zero-extension pair
///   setup (the latter also fixes int64 signedness; without
///   signedness evidence an int64 slot is left untyped
///   rather than guessed signed or unsigned).
/// - Flow (constraint propagation): a pair value flowing
///   from a kind-decided return slot into an argument pair,
///   or from an undecided pair return into a kind-decided
///   argument pair, carries the kind across, provided the
///   receiving slot has its own pair evidence.  Seeds always
///   require body shape; propagation never creates a seed.
///
/// Two witnesses are required throughout: pair-width
/// evidence AND kind evidence.  A pair return whose kind no
/// witness decides is tagged retval:width-pair-unresolved
/// and left DWORD -- width known, kind honestly unknown.
/// Argument pairs fold two DWORD/LPVOID slots into one
/// 8-byte slot (positions 0 and 2 only: the measured pair
/// alignment); evidence tags for folded/shifted positions
/// are remapped to the new numbering.  Name semantics are
/// never evidence.
pub fn apply_width_types(results: &mut Json, analyses: &[Json]) -> Vec<Json> {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Kind {
        Double,
        Int64Signed,
        Int64Unsigned,
        Int64UnknownSign,
    }
    impl Kind {
        fn family(self) -> &'static str {
            match self {
                Kind::Double => "double",
                _ => "int64",
            }
        }
        fn type_name(self) -> Option<&'static str> {
            match self {
                Kind::Double => Some("DOUBLE"),
                Kind::Int64Signed => Some("LONGLONG"),
                Kind::Int64Unsigned => Some("ULONGLONG"),
                Kind::Int64UnknownSign => None,
            }
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum Slot {
        Ret,
        Arg(usize),
    }
    struct Row {
        proto: String,
        ret: Option<String>,
        types: Vec<String>,
        ev: Vec<String>,
        pair_used: i64,
        sites: i64,
        pair_store: i64,
        pair_fwd_explicit: i64,
        pair_cmp: i64,
        fp64_strong: usize,
        int64_idioms: usize,
        sign_bit: bool,
        sign_extend_idiom: bool,
        arith: BTreeSet<usize>,
        setup: BTreeMap<(usize, String), i64>,
        cfg: BTreeSet<String>,
    }
    impl Row {
        fn cfg_has(&self, fact: &str) -> bool {
            self.cfg.contains(fact)
        }
        fn setup_n(&self, pos: usize, kind: &str) -> i64 {
            self.setup
                .get(&(pos, kind.to_string()))
                .copied()
                .unwrap_or(0)
        }
        /// Pair-width evidence for the return slot.
        fn pair_return(&self) -> bool {
            if self.ret.as_deref() != Some("DWORD") {
                return false;
            }
            if self.ev.iter().any(|t| {
                t == "owncode:returns-boolish"
                    || t.starts_with("retval:used-ptr")
                    || t.starts_with("retval:called")
                    || t.starts_with("retval:destroyed")
            }) {
                return false;
            }
            (self.pair_used >= 2 && self.pair_used * 4 >= self.sites.max(1))
                || (self.pair_store >= 1 && self.pair_used >= 1)
                || self.pair_fwd_explicit >= 1
                || (self.fp64_strong >= 1 && self.pair_used >= 1)
                || (self.int64_idioms >= 1
                    && self.pair_used >= 1
                    && self.pair_used * 10 >= self.sites.max(1))
                // CFG all-paths pair production (cycle 23) is a
                // width witness; it still needs a second witness:
                // caller pair consumption, or the body idiom
                // census for the carry-linked int64 shape.
                || (self.cfg_has("ret-pair") && self.pair_used >= 1)
                || (self.cfg_has("ret-pair-int64")
                    && self.int64_idioms >= 1)
        }
        fn signedness(&self, pos: Option<usize>) -> Kind {
            let sign = self.sign_extend_idiom
                || pos.map(|p| self.setup_n(p, "sign-extend")).unwrap_or(0) >= 1;
            let zero = pos.map(|p| self.setup_n(p, "zero-extend")).unwrap_or(0);
            let adjacent =
                pos.map(|p| self.setup_n(p, "adjacent-load")).unwrap_or(0);
            if sign {
                Kind::Int64Signed
            } else if zero >= 2 && adjacent >= 1 {
                Kind::Int64Unsigned
            } else {
                Kind::Int64UnknownSign
            }
        }
        /// Kind evidence from body shape alone (seed grade).
        fn body_kind(&self, pos: Option<usize>) -> Option<Kind> {
            if self.fp64_strong >= 1 && self.int64_idioms == 0 {
                return Some(Kind::Double);
            }
            // A single int64 idiom is not kind evidence: a
            // pair compare is also the double-compare shape,
            // and one carry chain is ordinary 64-bit
            // intermediate math in a 32-bit function.  Two
            // idioms, or the sign-extension idiom, seed.
            if self.fp64_strong == 0
                && (self.int64_idioms >= 2 || self.sign_extend_idiom)
            {
                return Some(self.signedness(pos));
            }
            None
        }
        fn arg_pair_vetoed(&self, pos: usize) -> bool {
            self.ev.iter().any(|t| {
                [pos, pos + 1].iter().any(|p| {
                    t.starts_with(&format!("arg{p}:deref"))
                        || t.starts_with(&format!("arg{p}:scalar-out-"))
                        || t == &format!("arg{p}:called")
                        || t.starts_with(&format!("arg{p}:setup-string"))
                        || t.starts_with(&format!("arg{p}:setup-addr"))
                })
            })
        }
        fn arg_pair_generic(&self, pos: usize) -> bool {
            pos + 1 < self.types.len()
                && [pos, pos + 1]
                    .iter()
                    .all(|p| matches!(self.types[*p].as_str(), "DWORD" | "LPVOID"))
                && !self.arg_pair_vetoed(pos)
        }
        /// Pair-width evidence for an argument pair slot.
        fn arg_pair_evidence(&self, pos: usize) -> bool {
            // Adjacent-load pair materialization is the pair
            // witness; sign/zero-extension setup alone is not
            // (mov rN,#0 is ordinary argument setup and fired
            // on hundreds of rows in the cycle-10 census), it
            // only fixes signedness once the pair is proven.
            let adjacent = self.setup_n(pos, "adjacent-load");
            let arith_both =
                self.arith.contains(&pos) && self.arith.contains(&(pos + 1));
            let arith_any =
                self.arith.contains(&pos) || self.arith.contains(&(pos + 1));
            (adjacent >= 1 && arith_both)
                || (adjacent >= 2 && arith_any)
                || (adjacent >= 1 && arith_any && self.pair_return())
        }
    }

    let modules: Vec<String> = match results {
        Json::Obj(m) => m.iter().map(|(k, _)| k.clone()).collect(),
        _ => return Vec::new(),
    };
    let mut snap: BTreeMap<(String, String), Row> = BTreeMap::new();
    let mut module_by_lower: BTreeMap<String, String> = BTreeMap::new();
    for module in &modules {
        module_by_lower.insert(module.to_lowercase(), module.clone());
        let keys: Vec<String> = match results.get(module) {
            Some(Json::Obj(m)) => m.iter().map(|(k, _)| k.clone()).collect(),
            _ => continue,
        };
        for key in keys {
            let Some(e) = results.get(module).and_then(|m| m.get(&key)) else {
                continue;
            };
            if fs(e, "export_kind") == Some("data") {
                continue;
            }
            let proto = fs(e, "prototype").unwrap_or("").to_string();
            let (ret, types, argc) =
                parse_prototype(proto.trim_end_matches(';'));
            if argc.is_none() {
                continue;
            }
            let ev = evidence_of(e);
            let num = |pat: &str| -> i64 {
                ev.iter()
                    .filter_map(|t| t.strip_prefix(pat))
                    .filter_map(|r| r.parse::<i64>().ok())
                    .max()
                    .unwrap_or(0)
            };
            let mut setup: BTreeMap<(usize, String), i64> = BTreeMap::new();
            let mut arith: BTreeSet<usize> = BTreeSet::new();
            for t in &ev {
                if let Some(rest) = t.strip_prefix("arg") {
                    if let Some((p, tail)) = rest.split_once(':') {
                        if let Ok(p) = p.parse::<usize>() {
                            if tail == "arith" {
                                arith.insert(p);
                            }
                            if let Some(s) = tail.strip_prefix("pair-setup-") {
                                if let Some((kind, n)) = s.rsplit_once('-') {
                                    if let Ok(n) = n.parse::<i64>() {
                                        setup.insert((p, kind.to_string()), n);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let fp64_strong = [
                "owncode:width-fp64-exp-shift20",
                "owncode:width-fp64-exp-mask",
                "owncode:width-fp64-implicit-bit",
                "owncode:width-fp64-exp-bias",
                "owncode:width-fp64-exp-shiftpair",
            ]
            .iter()
            .filter(|t| ev.iter().any(|x| x == *t))
            .count();
            let int64_idioms = ev
                .iter()
                .filter(|t| t.starts_with("owncode:width-int64-"))
                .count();
            snap.insert(
                (module.clone(), key),
                Row {
                    proto,
                    ret,
                    types,
                    pair_used: num("retval:pair-used-"),
                    sites: num("retval:sites-"),
                    pair_store: num("retval:pair-store-adjacent-"),
                    pair_fwd_explicit: num("retval:pair-forward-explicit-"),
                    pair_cmp: num("retval:pair-cmp-"),
                    fp64_strong,
                    int64_idioms,
                    sign_bit: ev
                        .iter()
                        .any(|t| t == "owncode:width-pair-sign-bit-op"),
                    sign_extend_idiom: ev
                        .iter()
                        .any(|t| t == "owncode:width-int64-sign-extend"),
                    arith,
                    setup,
                    cfg: ev
                        .iter()
                        .filter_map(|t| {
                            t.strip_prefix("owncode:cfg-")
                                .map(|f| f.to_string())
                        })
                        .collect(),
                    ev,
                },
            );
        }
    }

    // (module, key, slot) -> (kind, mechanism)
    let mut decided: BTreeMap<(String, String, Slot), (Kind, &'static str)> =
        BTreeMap::new();
    // Seeds: body-shape kind + pair-width evidence.
    for ((module, key), row) in &snap {
        if row.pair_return() {
            let kind = row
                .cfg_has("ret-pair-int64")
                .then(|| row.signedness(None))
                .or_else(|| row.body_kind(None))
                .or_else(|| {
                // Double negate/abs shape: sign-bit operation on
                // the high word of an argument pair, pair
                // consumption, no int64 shape.
                let argc = row.types.len();
                if row.sign_bit
                    && row.int64_idioms == 0
                    && (argc == 2 || argc == 4)
                    && row.arith.contains(&(argc - 1))
                {
                    Some(Kind::Double)
                } else if row.pair_cmp >= 1 && row.fp64_strong == 0 {
                    Some(row.signedness(None))
                } else {
                    None
                }
            });
            if let Some(kind) = kind {
                decided.insert(
                    (module.clone(), key.clone(), Slot::Ret),
                    (kind, "width-body-shape"),
                );
            }
        }
        for pos in [0usize, 2] {
            if !row.arg_pair_generic(pos) {
                continue;
            }
            // CFG idiom-provenance fact (cycle 23): the idiom's
            // source provenance is this pair's high slot. It is
            // one witness; the second is caller pair evidence,
            // an already-typed 8-byte return, pair-return width,
            // or arith use of both slots. Pair-compare provenance
            // is kind-neutral: kind comes from the other pair
            // already being typed 8-byte.
            let cfg_double = row.cfg_has(&format!("arg{pos}-pair-double"));
            let cfg_int64 = row.cfg_has(&format!("arg{pos}-pair-int64"));
            let cfg_cmp = row.cfg_has(&format!("arg{pos}-pair-cmp64"));
            let other_typed = if pos == 0 {
                row.types.get(2).map(|t| t.as_str())
            } else {
                row.types.first().map(|t| t.as_str())
            };
            let ret_typed_8 = matches!(
                row.ret.as_deref(),
                Some("DOUBLE") | Some("LONGLONG") | Some("ULONGLONG")
            );
            let second_witness = row.arg_pair_evidence(pos)
                || ret_typed_8
                || row.pair_return()
                || (row.arith.contains(&pos)
                    && row.arith.contains(&(pos + 1)));
            let cfg_kind = if cfg_double && second_witness {
                Some(Kind::Double)
            } else if cfg_int64 && second_witness {
                Some(row.signedness(Some(pos)))
            } else if cfg_cmp && other_typed == Some("DOUBLE") {
                Some(Kind::Double)
            } else if cfg_cmp
                && matches!(other_typed, Some("LONGLONG") | Some("ULONGLONG"))
            {
                Some(row.signedness(Some(pos)))
            } else {
                None
            };
            if let Some(kind) = cfg_kind {
                decided.insert(
                    (module.clone(), key.clone(), Slot::Arg(pos)),
                    (kind, "width-cfg-provenance"),
                );
                continue;
            }
            if !row.arg_pair_evidence(pos) {
                continue;
            }
            let kind = row.body_kind(Some(pos)).or_else(|| {
                if row.sign_bit
                    && row.int64_idioms == 0
                    && row.arith.contains(&(pos + 1))
                    && row.setup_n(pos, "adjacent-load") >= 1
                {
                    Some(Kind::Double)
                } else {
                    None
                }
            });
            if let Some(kind) = kind {
                decided.insert(
                    (module.clone(), key.clone(), Slot::Arg(pos)),
                    (kind, "width-body-shape"),
                );
            }
        }
    }

    // Flow propagation over producer-return -> consumer-arg
    // edges recorded at call sites.  The receiving slot needs
    // its own pair evidence; the donor must already be decided
    // (seed or earlier round).
    // Call sites name ordinal imports Ordinal_N; resolve
    // through the analyses' export tables like the other
    // flow layers do.
    let mut by_dll_ord: BTreeMap<(String, i64), String> = BTreeMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        for e in farr(a, "exports") {
            if let (Some(ord), Some(key)) = (fi(e, "ordinal"), fs(e, "key")) {
                by_dll_ord.insert((module.clone(), ord), key.to_string());
            }
        }
    }
    let resolve_key = |dll_lower: &str, key: &str| -> String {
        if let Some(n) = key
            .strip_prefix("Ordinal_")
            .and_then(|n| n.parse::<i64>().ok())
        {
            if let Some(k) = by_dll_ord.get(&(dll_lower.to_string(), n)) {
                return k.clone();
            }
        }
        key.to_string()
    };
    let mut edges: Vec<((String, String), (String, String), usize)> =
        Vec::new();
    for a in analyses {
        for cs in farr(a, "callsites") {
            let (Some(tdll), Some(tkey)) =
                (fs(cs, "target_dll"), fs(cs, "target_key"))
            else {
                continue;
            };
            let Some(producer_module) =
                module_by_lower.get(&tdll.to_lowercase())
            else {
                continue;
            };
            let producer = (
                producer_module.clone(),
                resolve_key(&tdll.to_lowercase(), tkey),
            );
            if !snap.contains_key(&producer) {
                continue;
            }
            for flow in farr(cs, "retval_flow") {
                let Some(parts) = flow.as_arr() else { continue };
                if parts.len() != 3 {
                    continue;
                }
                let (Some(cdll), Some(ckey), Some(cpos)) = (
                    parts[0].as_str(),
                    parts[1].as_str(),
                    parts[2].as_i64(),
                ) else {
                    continue;
                };
                if cpos < 0 || cpos % 2 != 0 || cpos > 2 {
                    continue;
                }
                let Some(consumer_module) =
                    module_by_lower.get(&cdll.to_lowercase())
                else {
                    continue;
                };
                let consumer = (
                    consumer_module.clone(),
                    resolve_key(&cdll.to_lowercase(), ckey),
                );
                if snap.contains_key(&consumer) {
                    edges.push((producer.clone(), consumer, cpos as usize));
                }
            }
        }
    }
    for _round in 0..6 {
        let mut added: Vec<((String, String, Slot), (Kind, &'static str))> =
            Vec::new();
        for (producer, consumer, cpos) in &edges {
            // Donor return -> consumer argument pair.
            if let Some((kind, _)) = decided.get(&(
                producer.0.clone(),
                producer.1.clone(),
                Slot::Ret,
            )) {
                let slot = (consumer.0.clone(), consumer.1.clone(), Slot::Arg(*cpos));
                if !decided.contains_key(&slot) {
                    if let Some(row) = snap.get(consumer) {
                        if row.arg_pair_generic(*cpos)
                            && (row.arg_pair_evidence(*cpos)
                                || row.pair_return())
                            && row.body_kind(Some(*cpos))
                                .map(|k| k.family() == kind.family())
                                .unwrap_or(true)
                        {
                            let kind = match kind {
                                Kind::Double => Kind::Double,
                                _ => row.signedness(Some(*cpos)),
                            };
                            added.push((slot, (kind, "width-flow-from-return")));
                        }
                    }
                }
            }
            // Donor argument pair -> producer return.
            if let Some((kind, _)) = decided.get(&(
                consumer.0.clone(),
                consumer.1.clone(),
                Slot::Arg(*cpos),
            )) {
                let slot = (producer.0.clone(), producer.1.clone(), Slot::Ret);
                if !decided.contains_key(&slot) {
                    if let Some(row) = snap.get(producer) {
                        if row.pair_return()
                            && row
                                .body_kind(None)
                                .map(|k| k.family() == kind.family())
                                .unwrap_or(true)
                        {
                            let kind = match kind {
                                Kind::Double => Kind::Double,
                                _ => row.signedness(None),
                            };
                            added.push((slot, (kind, "width-flow-from-arg")));
                        }
                    }
                }
            }
        }
        if added.is_empty() {
            break;
        }
        for (slot, decision) in added {
            decided.entry(slot).or_insert(decision);
        }
    }

    // CFG pair-compare post-flow pass (cycle 23): kind-neutral
    // cmp64 provenance + the other pair decided by seed/flow.
    for ((module, key), row) in &snap {
        for pos in [0usize, 2] {
            if !row.arg_pair_generic(pos)
                || !row.cfg_has(&format!("arg{pos}-pair-cmp64"))
            {
                continue;
            }
            let slot = (module.clone(), key.clone(), Slot::Arg(pos));
            if decided.contains_key(&slot) {
                continue;
            }
            let other = if pos == 0 { 2 } else { 0 };
            let other_kind = decided
                .get(&(module.clone(), key.clone(), Slot::Arg(other)))
                .map(|(k, _)| *k);
            let kind = match other_kind {
                Some(Kind::Double) => Some(Kind::Double),
                Some(_) => Some(row.signedness(Some(pos))),
                None => None,
            };
            if let Some(kind) = kind {
                decided.insert(slot, (kind, "width-cfg-provenance"));
            }
        }
    }

    // Apply: one prototype rewrite per declaration.  Only
    // decisions with a concrete type name rewrite the
    // prototype; unknown-sign int64 stays a census tag.
    let mut changes = Vec::new();
    let mut by_decl: BTreeMap<(String, String), Vec<(Slot, Kind, &'static str)>> =
        BTreeMap::new();
    for ((module, key, slot), (kind, mech)) in &decided {
        by_decl
            .entry((module.clone(), key.clone()))
            .or_default()
            .push((*slot, *kind, *mech));
    }
    for ((module, key), row) in &snap {
        let decl = (module.clone(), key.clone());
        let decisions = by_decl.get(&decl).cloned().unwrap_or_default();
        let ret_decision = decisions
            .iter()
            .find(|(s, _, _)| *s == Slot::Ret)
            .copied();
        let mut arg_decisions: Vec<(usize, Kind, &'static str)> = decisions
            .iter()
            .filter_map(|(s, k, m)| match s {
                Slot::Arg(p) if k.type_name().is_some() => Some((*p, *k, *m)),
                _ => None,
            })
            .collect();
        arg_decisions.sort_by_key(|(p, _, _)| *p);
        let ret_type = ret_decision.and_then(|(_, k, _)| k.type_name());
        let unresolved_ret = row.pair_return() && ret_decision.is_none();
        let unknown_sign_ret = matches!(
            ret_decision,
            Some((_, Kind::Int64UnknownSign, _))
        );
        if ret_type.is_none() && arg_decisions.is_empty() {
            if unresolved_ret || unknown_sign_ret {
                if let Some(e) =
                    results.get_mut(module).and_then(|m| m.get_mut(key))
                {
                    let mut ev = evidence_of(e);
                    let tag = if unknown_sign_ret {
                        "retval:width-int64-unknown-sign"
                    } else {
                        "retval:width-pair-unresolved"
                    };
                    if !ev.iter().any(|t| t == tag) {
                        ev.push(tag.to_string());
                        set_evidence(e, ev);
                    }
                }
            }
            continue;
        }
        // Rebuild the prototype: fold argument pairs from the
        // highest position down so lower positions stay valid.
        let proto = &row.proto;
        let Some(open) = proto.find('(') else { continue };
        let Some(close) = proto.rfind(')') else { continue };
        if close <= open {
            continue;
        }
        let inner = &proto[open + 1..close];
        let mut parts: Vec<String> = Vec::new();
        if inner.trim() != "void" && !inner.trim().is_empty() {
            let mut depth = 0i32;
            let mut cur = String::new();
            for ch in inner.chars() {
                match ch {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    ',' if depth == 0 => {
                        parts.push(cur.clone());
                        cur = String::new();
                        continue;
                    }
                    _ => {}
                }
                cur.push(ch);
            }
            parts.push(cur);
        }
        if parts.len() != row.types.len() {
            continue;
        }
        let mut new_parts = parts.clone();
        for (pos, kind, _) in arg_decisions.iter().rev() {
            let Some(type_name) = kind.type_name() else {
                continue;
            };
            // Keep the low slot's declarator tail (name).
            let part = new_parts[*pos].clone();
            let trimmed = part.trim_start();
            let lead = part.len() - trimmed.len();
            let tok_end = trimmed
                .find(|c: char| c.is_whitespace() || c == '*')
                .unwrap_or(trimmed.len());
            new_parts[*pos] = format!(
                "{}{}{}",
                &part[..lead],
                type_name,
                &trimmed[tok_end..]
            );
            new_parts.remove(pos + 1);
        }
        let head = &proto[..open];
        let new_head = match ret_type {
            Some(type_name) => {
                // Replace the leading return type token; the
                // declarator (name) follows it.
                let trimmed = head.trim_start();
                let lead = head.len() - trimmed.len();
                let tok_end = trimmed
                    .find(|c: char| c.is_whitespace() || c == '*')
                    .unwrap_or(trimmed.len());
                format!("{}{}{}", &head[..lead], type_name, &trimmed[tok_end..])
            }
            None => head.to_string(),
        };
        let new_proto = format!(
            "{}({}){}",
            new_head,
            new_parts.join(","),
            &proto[close + 1..]
        );
        if new_proto == *proto {
            continue;
        }
        // Evidence remap for folded positions: a tag for the
        // high half merges into the pair slot, later positions
        // shift down by one per fold below them.
        let fold_positions: Vec<usize> =
            arg_decisions.iter().map(|(p, _, _)| *p).collect();
        let remap = |pos: usize| -> usize {
            let mut shift = 0usize;
            for p in &fold_positions {
                if pos == p + 1 {
                    return p - shift;
                }
                if pos > p + 1 {
                    shift += 1;
                }
            }
            pos - shift
        };
        if let Some(e) = results.get_mut(module).and_then(|m| m.get_mut(key)) {
            e.set("prototype", Json::str(&new_proto));
            let mut ev: Vec<String> = Vec::new();
            for t in evidence_of(e) {
                let mut mapped = t.clone();
                if let Some(rest) = t.strip_prefix("arg") {
                    if let Some((p, tail)) = rest.split_once(':') {
                        if let Ok(p) = p.parse::<usize>() {
                            mapped = format!("arg{}:{}", remap(p), tail);
                        }
                    }
                }
                if !ev.contains(&mapped) {
                    ev.push(mapped);
                }
            }
            if let (Some((_, kind, mech)), Some(_)) =
                (ret_decision, ret_type)
            {
                ev.push(format!("retval:width-{}-{}", kind.family(), mech));
            }
            for (pos, kind, mech) in &arg_decisions {
                ev.push(format!(
                    "arg{}:width-{}-{}",
                    remap(*pos),
                    kind.family(),
                    mech
                ));
            }
            if unknown_sign_ret {
                ev.push("retval:width-int64-unknown-sign".to_string());
            } else if unresolved_ret {
                ev.push("retval:width-pair-unresolved".to_string());
            }
            set_evidence(e, ev);
        }
        for (slot, kind, mech) in &decisions {
            if kind.type_name().is_none() {
                continue;
            }
            changes.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(key)),
                (
                    "slot",
                    Json::str(&match slot {
                        Slot::Ret => "retval".to_string(),
                        Slot::Arg(p) => format!("arg{p}"),
                    }),
                ),
                ("old_prototype", Json::str(proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("new_type", Json::str(kind.type_name().unwrap())),
                ("mechanism", Json::str(mech)),
            ]));
        }
    }
    changes
}

/// Pointer-type layer: two-witness typing of generic
/// (DWORD/LPVOID) argument positions as typed pointers, plus
/// contract position types for stream-family members.
///
/// A single-access deref census alone does not prove a scalar
/// pointer: struct first fields and buffer first elements
/// share the shape, and indexed accesses are not in the
/// census.  Each gate therefore pairs the body-side census
/// with a second witness (caller setup/consumption, or the
/// family contract corroborated by the family's own census
/// aggregate), with explicit vetoes.  Name semantics are
/// never type evidence.
///
/// - Gate S (scalar out / in-out length): every recorded
///   deref census (direct and/or transfer) at the position is
///   the single-scalar shape (one width w in {1,2,4}, size
///   lower bound w, one offset, i.e. a single access at the
///   base), no census is read-write, and a transfer-only
///   census does not come from a stub body.  Caller witness:
///   at least two agreeing callsites pass a stack local's
///   address and they are the majority of the setup census,
///   the loaded out value is never dereferenced or called,
///   and never-loaded sites are not dominant.  In addition
///   either (A) a write census exists and callers load the
///   scalar and use it as a scalar at least as often as they
///   pass it on, or (B) callers pre-initialize the slot at
///   least half as often as they pass its address (the
///   in/out capacity pattern) and flow does not dominate
///   scalar use (the pointer-to-pointer out shape).
/// - Gate F (contract position type): stream-family members
///   (verb-set co-occurrence, see `stream_family_members`)
///   take the existing contract position types
///   (`stream_contract_params`) at filed generic positions
///   too, not only at appended trailing positions.  Only
///   generic-to-specific/pointer upgrades; a filed specific
///   type is never downgraded to a generic contract type.
/// - Gate F2 (contract scalar-out refinement): a contract
///   LPVOID position where at least 20 family members share
///   the verb, at least 15 carry the single-write width-4
///   census, and every census-bearing member carries exactly
///   that shape (no contradictory width/offset/direction)
///   is LPDWORD for every member.  The verb and position are
///   not named; the aggregate condition selects them.
///
/// Vetoes (all gates): call-through, arithmetic scalar use,
/// const-shape/bool evidence, data exports.  Argc and
/// confidence are unchanged.
pub fn apply_pointer_types(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
) -> Vec<Json> {
    apply_pointer_types_inner(results, ce_version, false)
}

/// As `apply_pointer_types`, with the contract gates F/F2
/// disabled when the contract source is masked (crate::loso).
pub fn apply_pointer_types_masked(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
    loso_mask: &crate::loso::Mask,
) -> Vec<Json> {
    apply_pointer_types_inner(
        results,
        ce_version,
        crate::loso::masked(loso_mask, "contract"),
    )
}

fn apply_pointer_types_inner(
    results: &mut Json,
    ce_version: Option<(i64, i64)>,
    loso_contract: bool,
) -> Vec<Json> {
    #[derive(Clone)]
    struct Census {
        size: i64,
        widths: Vec<i64>,
        dirs: String,
        offsets: i64,
    }
    impl Census {
        fn single_width(&self) -> Option<i64> {
            if self.widths.len() == 1
                && matches!(self.widths[0], 1 | 2 | 4)
                && self.size == self.widths[0]
                && self.offsets == 1
            {
                Some(self.widths[0])
            } else {
                None
            }
        }
    }
    fn census(ev: &[String], pos: usize, transfer: bool) -> Option<Census> {
        let size_prefix = if transfer {
            format!("arg{pos}:deref-transfer-size>=")
        } else {
            format!("arg{pos}:deref-size>=")
        };
        let off_prefix = if transfer {
            format!("arg{pos}:deref-transfer-offsets-")
        } else {
            format!("arg{pos}:deref-offsets-")
        };
        let mut out: Option<Census> = None;
        for t in ev {
            if let Some(rest) = t.strip_prefix(&size_prefix) {
                let Some((size, rest)) = rest.split_once("-widths-") else {
                    continue;
                };
                let Some((wlist, dirs)) = rest.rsplit_once('-') else {
                    continue;
                };
                out = Some(Census {
                    size: size.parse::<i64>().unwrap_or(0),
                    widths: wlist
                        .split(',')
                        .filter_map(|w| w.parse::<i64>().ok())
                        .collect(),
                    dirs: dirs.to_string(),
                    offsets: 0,
                });
            } else if let Some(rest) = t.strip_prefix(&off_prefix) {
                if let Some((count, _gap)) = rest.split_once("-maxgap-") {
                    if let Some(c) = out.as_mut() {
                        c.offsets = count.parse::<i64>().unwrap_or(0);
                    }
                }
            }
        }
        out
    }
    fn tag_counts(ev: &[String], pos: usize, kind: &str) -> BTreeMap<String, i64> {
        let prefix = format!("arg{pos}:{kind}-");
        let mut out: BTreeMap<String, i64> = BTreeMap::new();
        for t in ev {
            if let Some(rest) = t.strip_prefix(&prefix) {
                if let Some((name, n)) = rest.rsplit_once('-') {
                    if let Ok(n) = n.parse::<i64>() {
                        out.insert(name.to_string(), n);
                    }
                }
            }
        }
        out
    }
    fn vetoed(ev: &[String], pos: usize) -> bool {
        ev.iter().any(|t| {
            t == &format!("arg{pos}:called")
                || t == &format!("arg{pos}:arith")
                || t.starts_with(&format!("arg{pos}:const-shape-"))
                || t.starts_with(&format!("arg{pos}:bool-"))
        })
    }
    fn rebuild(proto: &str, repl: &BTreeMap<usize, &str>) -> Option<String> {
        let open = proto.find('(')?;
        let close = proto.rfind(')')?;
        if close <= open {
            return None;
        }
        let inner = &proto[open + 1..close];
        if inner.trim().is_empty() || inner.trim() == "void" {
            return None;
        }
        let mut parts: Vec<String> = Vec::new();
        let mut depth = 0i32;
        let mut cur = String::new();
        for ch in inner.chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(cur.clone());
                    cur = String::new();
                    continue;
                }
                _ => {}
            }
            cur.push(ch);
        }
        parts.push(cur);
        for (pos, new_type) in repl {
            let part = parts.get_mut(*pos)?;
            let trimmed = part.trim_start();
            let lead = part.len() - trimmed.len();
            let tok_end = trimmed
                .find(|c: char| c.is_whitespace() || c == '*')
                .unwrap_or(trimmed.len());
            *part = format!(
                "{}{}{}",
                &part[..lead],
                new_type,
                &trimmed[tok_end..]
            );
        }
        Some(format!(
            "{}({}){}",
            &proto[..open],
            parts.join(","),
            &proto[close + 1..]
        ))
    }

    let modules: Vec<String> = match results {
        Json::Obj(m) => m.iter().map(|(k, _)| k.clone()).collect(),
        _ => return Vec::new(),
    };
    let mut snap: BTreeMap<(String, String), (String, Vec<String>, Vec<String>)> =
        BTreeMap::new();
    for module in &modules {
        let keys: Vec<String> = match results.get(module) {
            Some(Json::Obj(m)) => m.iter().map(|(k, _)| k.clone()).collect(),
            _ => continue,
        };
        for key in keys {
            let Some(e) = results.get(module).and_then(|m| m.get(&key)) else {
                continue;
            };
            if fs(e, "export_kind") == Some("data") {
                continue;
            }
            let proto = fs(e, "prototype").unwrap_or("").to_string();
            let (_ret, types, argc) =
                parse_prototype(proto.trim_end_matches(';'));
            if argc.is_none() {
                continue;
            }
            snap.insert((module.clone(), key), (proto, types, evidence_of(e)));
        }
    }

    // (module, key, pos) -> (new type, mechanism, priority)
    let mut decided: BTreeMap<(String, String, usize), (String, &'static str, i64)> =
        BTreeMap::new();
    let mut decide = |decided: &mut BTreeMap<
        (String, String, usize),
        (String, &'static str, i64),
    >,
                      module: &str,
                      key: &str,
                      pos: usize,
                      new_type: &str,
                      mech: &'static str,
                      priority: i64| {
        let k = (module.to_string(), key.to_string(), pos);
        let better = decided
            .get(&k)
            .map(|(_, _, p)| priority > *p)
            .unwrap_or(true);
        if better {
            decided.insert(k, (new_type.to_string(), mech, priority));
        }
    };

    // Gate S: scalar out / in-out length.
    for ((module, key), (_proto, types, ev)) in &snap {
        for (pos, t) in types.iter().enumerate() {
            if t != "LPVOID" && t != "DWORD" {
                continue;
            }
            if vetoed(ev, pos) {
                continue;
            }
            let direct = census(ev, pos, false);
            let transfer = census(ev, pos, true);
            let censuses: Vec<&Census> =
                [direct.as_ref(), transfer.as_ref()]
                    .into_iter()
                    .flatten()
                    .collect();
            if censuses.is_empty()
                || censuses.iter().any(|c| c.dirs == "rw")
            {
                continue;
            }
            let Some(w) = censuses[0].single_width() else {
                continue;
            };
            if censuses.iter().any(|c| c.single_width() != Some(w)) {
                continue;
            }
            if direct.is_none()
                && ev.iter().any(|t| t == "owncode:stub")
            {
                continue;
            }
            let setup = tag_counts(ev, pos, "setup");
            let outuse = tag_counts(ev, pos, "outuse");
            let stack_addr = setup.get("stack-addr").copied().unwrap_or(0);
            let setup_total: i64 = setup.values().sum();
            if stack_addr < 2 || stack_addr * 2 <= setup_total {
                continue;
            }
            if outuse.get("deref").copied().unwrap_or(0) != 0
                || outuse.get("call").copied().unwrap_or(0) != 0
                || outuse.get("never-loaded").copied().unwrap_or(0) * 2
                    > stack_addr
            {
                continue;
            }
            let loads = outuse
                .get(&format!("load-w{w}-u-d0"))
                .copied()
                .unwrap_or(0)
                + outuse
                    .get(&format!("load-w{w}-s-d0"))
                    .copied()
                    .unwrap_or(0);
            let scalar: i64 = ["cmp", "arith", "store", "store-back", "returned"]
                .iter()
                .map(|k| outuse.get(*k).copied().unwrap_or(0))
                .sum();
            let flow = outuse.get("flow").copied().unwrap_or(0);
            let preinit = outuse.get("preinit").copied().unwrap_or(0);
            let has_write = censuses.iter().any(|c| c.dirs.contains('w'));
            let form_a =
                has_write && loads >= 1 && scalar >= 1 && scalar >= flow;
            let form_b = preinit * 2 >= stack_addr && flow <= scalar;
            if !form_a && !form_b {
                continue;
            }
            let new_type = match w {
                1 => "LPBYTE",
                2 => "LPWORD",
                _ => "LPDWORD",
            };
            let mech = if form_a && form_b {
                "pointer-types-scalar-out-inout"
            } else if form_a {
                "pointer-types-scalar-out"
            } else {
                "pointer-types-scalar-inout"
            };
            decide(&mut decided, module, key, pos, new_type, mech, 2);
        }
    }

    // Gates F/F2: contract position types for stream-family
    // members (skipped when the contract source is masked).
    let members = if loso_contract {
        BTreeMap::new()
    } else {
        stream_family_members(results)
    };
    // F2 aggregate per (verb, pos): member count, single-write
    // width-4 census count, contradictory census count.
    let mut aggregate: BTreeMap<(&'static str, usize), (i64, i64, i64)> =
        BTreeMap::new();
    for ((module, key), verb) in &members {
        let Some(params) = stream_contract_params(verb, ce_version) else {
            continue;
        };
        let Some((_proto, types, ev)) =
            snap.get(&(module.clone(), key.clone()))
        else {
            continue;
        };
        for (pos, (contract_type, _name)) in params.iter().enumerate() {
            if contract_type != "LPVOID" || pos >= types.len() {
                continue;
            }
            let entry = aggregate.entry((*verb, pos)).or_insert((0, 0, 0));
            entry.0 += 1;
            let censuses: Vec<Census> = [
                census(ev, pos, false),
                census(ev, pos, true),
            ]
            .into_iter()
            .flatten()
            .collect();
            if censuses.is_empty() {
                continue;
            }
            if censuses
                .iter()
                .all(|c| c.single_width() == Some(4) && c.dirs == "w")
            {
                entry.1 += 1;
            } else {
                entry.2 += 1;
            }
        }
    }
    for ((module, key), verb) in &members {
        let Some(params) = stream_contract_params(verb, ce_version) else {
            continue;
        };
        let Some((_proto, types, ev)) =
            snap.get(&(module.clone(), key.clone()))
        else {
            continue;
        };
        for (pos, (contract_type, _name)) in params.iter().enumerate() {
            if pos >= types.len() || vetoed(ev, pos) {
                continue;
            }
            let current = types[pos].as_str();
            if current != "DWORD" && current != "LPVOID" {
                continue;
            }
            // F2 first: aggregate scalar-out refinement.
            if contract_type == "LPVOID" {
                if let Some((n, single_write, contradictory)) =
                    aggregate.get(&(*verb, pos))
                {
                    if *n >= 20 && *single_write >= 15 && *contradictory == 0 {
                        decide(
                            &mut decided,
                            module,
                            key,
                            pos,
                            "LPDWORD",
                            "pointer-types-contract-scalar-out",
                            3,
                        );
                        continue;
                    }
                }
            }
            // F: generic-to-contract upgrade only.
            if contract_type != "DWORD" && contract_type != current {
                decide(
                    &mut decided,
                    module,
                    key,
                    pos,
                    contract_type,
                    "pointer-types-contract-position",
                    1,
                );
            }
        }
    }

    // Apply, one prototype rewrite per declaration.
    let mut by_decl: BTreeMap<(String, String), BTreeMap<usize, String>> =
        BTreeMap::new();
    for ((module, key, pos), (new_type, _, _)) in &decided {
        by_decl
            .entry((module.clone(), key.clone()))
            .or_default()
            .insert(*pos, new_type.clone());
    }
    let mut changes = Vec::new();
    for ((module, key), repl_owned) in &by_decl {
        let Some((proto, _types, _ev)) =
            snap.get(&(module.clone(), key.clone()))
        else {
            continue;
        };
        let repl: BTreeMap<usize, &str> = repl_owned
            .iter()
            .map(|(pos, t)| (*pos, t.as_str()))
            .collect();
        let Some(new_proto) = rebuild(proto, &repl) else {
            continue;
        };
        for (pos, new_type) in repl_owned {
            let mech = decided
                .get(&(module.clone(), key.clone(), *pos))
                .map(|(_, m, _)| *m)
                .unwrap_or("pointer-types");
            changes.push(obj(vec![
                ("module", Json::str(module)),
                ("export", Json::str(key)),
                ("pos", Json::int(*pos as i64)),
                ("old_prototype", Json::str(proto)),
                ("new_prototype", Json::str(&new_proto)),
                ("new_type", Json::str(new_type)),
                ("mechanism", Json::str(mech)),
            ]));
        }
        if let Some(e) = results.get_mut(module).and_then(|m| m.get_mut(key)) {
            e.set("prototype", Json::str(&new_proto));
            let mut ev = evidence_of(e);
            for (pos, new_type) in repl_owned {
                let mech = decided
                    .get(&(module.clone(), key.clone(), *pos))
                    .map(|(_, m, _)| *m)
                    .unwrap_or("pointer-types");
                let kind = mech.strip_prefix("pointer-types-").unwrap_or(mech);
                ev.push(format!("arg{pos}:pointer-type-{new_type}-{kind}"));
            }
            set_evidence(e, ev);
        }
    }
    changes
}

#[cfg(test)]
mod rename_patch_tests {
    use super::*;

    fn sample() -> Vec<Json> {
        // coredll.dll ordinal 5 is unnamed (key "#5"); a forwarder
        // in another module names it "Foo", so the rename map
        // renames coredll #5 -> Foo.  Every patch kind occurs.
        let coredll = obj(vec![
            ("module", Json::str("coredll.dll")),
            (
                "exports",
                Json::Arr(vec![
                    obj(vec![
                        ("key", Json::str("#5")),
                        ("ordinal", Json::int(5)),
                        ("name", Json::Null),
                        ("forwarder", Json::Null),
                    ]),
                    obj(vec![
                        ("key", Json::str("Bar")),
                        ("ordinal", Json::int(6)),
                        ("name", Json::str("Bar")),
                        ("forwarder", Json::Null),
                    ]),
                ]),
            ),
            (
                "owncode",
                obj(vec![
                    ("#5", obj(vec![("alias_target_key", Json::str("#5"))])),
                    ("Bar", obj(vec![])),
                ]),
            ),
            (
                "thunk_map",
                obj(vec![(
                    "thunk1",
                    Json::Arr(vec![Json::str("coredll.dll"), Json::str("#5")]),
                )]),
            ),
            (
                "callsites",
                Json::Arr(vec![obj(vec![
                    ("target_dll", Json::str("coredll.dll")),
                    ("target_key", Json::str("#5")),
                ])]),
            ),
        ]);
        vec![coredll]
    }

    #[test]
    fn rename_patch_roundtrip_matches_owned_rename() {
        let analyses = sample();
        let mut rename_map: BTreeMap<(String, i64), String> = BTreeMap::new();
        rename_map.insert(("coredll.dll".to_string(), 5), "Foo".to_string());
        let (patch, renamed) = build_rename_patch(&analyses, &rename_map);
        assert_eq!(patch.len(), 5);
        assert!(renamed.contains(&("coredll.dll".to_string(), "Foo".to_string())));

        let (expected, expected_renamed) =
            apply_forwarder_rename_owned(analyses.clone(), &rename_map);
        assert_eq!(renamed, expected_renamed);

        let mut toggled = analyses.clone();
        apply_rename_patch(&mut toggled, &patch, true);
        assert_eq!(toggled, expected);
        apply_rename_patch(&mut toggled, &patch, false);
        assert_eq!(toggled, analyses);
        // Idempotent re-toggle to the renamed state.
        apply_rename_patch(&mut toggled, &patch, true);
        assert_eq!(toggled, expected);
    }

    #[test]
    fn tag_provenance_record_fail_closed() {
        // Cycle 239 (AI6): exact sum records, merged
        // duplicates; any mismatch records nothing.
        let rec = tag_provenance_record(
            Some(6),
            5,
            vec![
                ("c.dll".to_string(), 0x100, 2),
                ("c.dll".to_string(), 0x100, 1),
                ("d.dll".to_string(), 0x200, 2),
            ],
        )
        .unwrap();
        assert_eq!(rec.get("gen_argc").unwrap().as_i64(), Some(6));
        assert_eq!(
            rec.get("gen_register_part").unwrap().as_i64(),
            Some(4)
        );
        let sites = rec.get("sites").unwrap().as_arr().unwrap();
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0].as_arr().unwrap()[2].as_i64(), Some(3));
        assert!(tag_provenance_record(
            Some(2),
            5,
            vec![("c.dll".to_string(), 0x100, 4)],
        )
        .is_none());
        assert!(tag_provenance_record(Some(2), 0, vec![]).is_none());
        assert!(tag_provenance_record(
            None,
            1,
            vec![("c.dll".to_string(), 0x100, 1)],
        )
        .is_some());
    }

    #[test]
    fn rename_patch_retain_after_strip() {
        let analyses = sample();
        let mut rename_map: BTreeMap<(String, i64), String> = BTreeMap::new();
        rename_map.insert(("coredll.dll".to_string(), 5), "Foo".to_string());
        let (mut patch, _) = build_rename_patch(&analyses, &rename_map);
        patch.retain_after_strip(true, true);
        // Only export-key and thunk entries survive a full strip.
        assert_eq!(patch.len(), 2);
        let mut stripped = analyses.clone();
        stripped[0].set("callsites", Json::Arr(Vec::new()));
        stripped[0].set("owncode", obj(vec![]));
        apply_rename_patch(&mut stripped, &patch, true);
        apply_rename_patch(&mut stripped, &patch, false);
        assert_eq!(stripped[0].get("exports").unwrap().as_arr().unwrap()[0]
            .get("key")
            .and_then(|v| v.as_str()), Some("#5"));
    }
}

#[cfg(test)]
mod forwarder_identity_tests {
    use super::*;

    fn module(name: &str, exports: Vec<Json>) -> Json {
        obj(vec![
            ("module", Json::str(name)),
            ("exports", Json::Arr(exports)),
            ("owncode", obj(vec![])),
            ("callsites", Json::Arr(vec![])),
            ("thunk_map", obj(vec![])),
        ])
    }

    fn export(key: &str, ordinal: i64, forwarder: Option<&str>) -> Json {
        obj(vec![
            ("key", Json::str(key)),
            ("ordinal", Json::int(ordinal)),
            ("name", Json::str(key)),
            (
                "forwarder",
                forwarder.map(Json::str).unwrap_or(Json::Null),
            ),
        ])
    }

    #[test]
    fn identity_classes_group_forwarders_with_target() {
        // Two forwarders (ordinal form and name form) onto one
        // target, one unresolved forwarder, one plain export.
        let analyses = vec![
            module(
                "a.dll",
                vec![
                    export("Foo", 1, Some("B.#7")),
                    export("Bar", 2, Some("B.Baz")),
                    export("Lost", 3, Some("B.#99")),
                    export("Plain", 4, None),
                ],
            ),
            module(
                "b.dll",
                vec![export("Baz", 7, None), export("Other", 8, None)],
            ),
            module("k.a.dll", vec![export("Foo", 1, Some("B.#7"))]),
        ];
        let classes = forwarder_identity_classes(&analyses);
        assert_eq!(
            classes,
            vec![vec![
                ("a.dll".to_string(), "Bar".to_string()),
                ("a.dll".to_string(), "Foo".to_string()),
                ("b.dll".to_string(), "Baz".to_string()),
                ("k.a.dll".to_string(), "Foo".to_string()),
            ]]
        );
    }

    #[test]
    fn identity_classes_empty_without_forwarders() {
        let analyses = vec![module("a.dll", vec![export("Foo", 1, None)])];
        assert!(forwarder_identity_classes(&analyses).is_empty());
    }
}

#[cfg(test)]
mod indirect_gate_tests {
    use super::*;

    fn terminal(deref: &[i64], transfer: &[i64], arith: &[i64]) -> IndirectTerminal {
        IndirectTerminal {
            arg_deref: deref.iter().copied().collect(),
            arg_deref_transfer: transfer.iter().copied().collect(),
            arg_deref_subidx: BTreeSet::new(),
            arg_arith: arith.iter().copied().collect(),
        }
    }

    #[test]
    fn gate_fires_on_two_evidence_dword() {
        let types = vec!["DWORD".to_string(), "DWORD".to_string()];
        let ev = vec!["arg0:setup-loaded-1".to_string()];
        let facts = vec!["term.dll|Ordinal_7|7|0|0|2|thunk".to_string()];
        let got = indirect_transfer_gate_positions(&types, &ev, &facts, &|dll, key, ord| {
            assert_eq!((dll, key, ord), ("term.dll", "Ordinal_7", 7));
            Some(terminal(&[0], &[], &[]))
        });
        assert_eq!(got, vec![0]);
    }

    #[test]
    fn gate_abstains_without_second_evidence_or_with_veto() {
        let types = vec!["DWORD".to_string()];
        let facts = vec!["term.dll|Named|-1|0|0|1|iat".to_string()];
        // No weak setup tag: attribution alone never fires.
        let got = indirect_transfer_gate_positions(&types, &[], &facts, &|_, _, ord| {
            assert_eq!(ord, -1);
            Some(terminal(&[0], &[], &[]))
        });
        assert!(got.is_empty());
        // Scalar veto tag blocks.
        let ev = vec![
            "arg0:setup-fwd-1".to_string(),
            "arg0:arith-mask".to_string(),
        ];
        let got = indirect_transfer_gate_positions(&types, &ev, &facts, &|_, _, _| {
            Some(terminal(&[0], &[], &[]))
        });
        assert!(got.is_empty());
        // Terminal scalar-arith conflict blocks.
        let ev = vec!["arg0:setup-fwd-1".to_string()];
        let got = indirect_transfer_gate_positions(&types, &ev, &facts, &|_, _, _| {
            Some(terminal(&[0], &[], &[0]))
        });
        assert!(got.is_empty());
        // Transfer-only deref is not direct evidence.
        let got = indirect_transfer_gate_positions(&types, &ev, &facts, &|_, _, _| {
            Some(terminal(&[0], &[0], &[]))
        });
        assert!(got.is_empty());
        // Already-pointer declaration is not a candidate.
        let types = vec!["LPVOID".to_string()];
        let got = indirect_transfer_gate_positions(&types, &ev, &facts, &|_, _, _| {
            Some(terminal(&[0], &[], &[]))
        });
        assert!(got.is_empty());
    }
}
