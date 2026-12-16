// Stage 5 (inference body) unit tests. The full-image golden
// comparison against py-infer-sig.json (diff 0, usable 3,648)
// is the stage gate; these pin the small pure helpers.
use std::collections::BTreeMap;
use wince_core::infer::{dword_count, infer_signatures, norm_type};
use wince_core::joint::r6c_parse_prototype;
use wince_core::model::{parse_prototype, Json};

#[test]
fn prototype_parsing_forms() {
    let (ret, types, argc) = parse_prototype("DWORD Foo(LPVOID a0, DWORD a1)");
    assert_eq!(ret.as_deref(), Some("DWORD"));
    assert_eq!(types, vec!["LPVOID", "DWORD"]);
    assert_eq!(argc, Some(2));
    let (_, types, argc) = parse_prototype("void Bar(...)");
    assert_eq!(types, vec!["..."]);
    assert_eq!(argc, Some(1)); // filed_argc maps variadic to None
    let (ret, types, name) = r6c_parse_prototype(Some("void * Baz(DWORD a0);")).unwrap();
    assert_eq!(ret, "void *");
    assert_eq!(types, vec!["DWORD"]);
    assert_eq!(name, "Baz");
    assert!(r6c_parse_prototype(None).is_none());
    assert!(r6c_parse_prototype(Some("not a prototype")).is_none());
}

#[test]
fn type_normalization() {
    assert_eq!(norm_type("const DWORD *"), "DWORD");
    assert_eq!(norm_type("LPVOID"), "LPVOID");
    assert_eq!(dword_count(&["DWORD".into(), "double".into()]), 3);
}

#[test]
fn infer_signatures_empty_and_stub() {
    let analysis = Json::parse(
        r#"{"module":"x.dll","exports":[{"key":"Foo","name":"Foo","ordinal":1,"rva":4096,"forwarder":null}],
            "owncode":{"Foo":{"is_stub":true,"argc":null,"returns_value":false}},
            "callsites":[],"thunk_map":{},"pdb":null,"n_funcs":1}"#,
    )
    .unwrap();
    let results = infer_signatures(&[analysis], &BTreeMap::new(), Some((6, 0)));
    let entry = results
        .get("x.dll")
        .and_then(|m| m.get("Foo"))
        .expect("Foo entry");
    assert!(entry.get("prototype").and_then(|v| v.as_str()).is_some());
}

#[test]
fn string_refinement_thresholds() {
    use wince_core::infer::string_refinement;
    let counts = |pairs: &[(&str, i64)]| -> BTreeMap<String, i64> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    };
    // Specific string evidence swamped by generic addresses.
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 62), ("LPWSTR", 13)])),
        Some("LPWSTR")
    );
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 53), ("LPSTR", 4)])),
        Some("LPSTR")
    );
    // Incidental string address to a generic buffer: below floor.
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 157), ("LPWSTR", 2)])),
        None
    );
    // A single string site among a handful of address sites is
    // specific evidence; among thousands it is incidental.
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 3), ("LPWSTR", 1)])),
        Some("LPWSTR")
    );
    assert_eq!(
        string_refinement(&counts(&[("LPVOID", 5184), ("LPSTR", 1)])),
        None
    );
    assert_eq!(string_refinement(&counts(&[])), None);
}

#[test]
fn twin_reconcile_specificity_merge() {
    use wince_core::layers_twin::apply_twin_reconcile;
    let mut results = Json::parse(
        r#"{"x.dll":{
             "Foo":{"prototype":"HANDLE Foo(LPWSTR a0, DWORD a1);","sig_source":"inferred","sig_confidence":"high","sig_evidence":[]},
             "Bar":{"prototype":"DWORD Bar(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:consts-0,127,1024"]},
             "Baz":{"prototype":"BOOL Baz(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
             "Qux":{"prototype":"BOOL Qux(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["owncode:returns-boolish","retval:cmp-0x3"]}},
           "k.x.dll":{
             "Foo":{"prototype":"DWORD Foo(LPVOID a0, LPVOID a1);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
             "Bar":{"prototype":"DWORD Bar(LPVOID a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
             "Baz":{"prototype":"DWORD Baz(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
             "Qux":{"prototype":"DWORD Qux(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]}}}"#,
    )
    .unwrap();
    let changes = apply_twin_reconcile(&mut results);
    // Foo merges specific slots from both sides onto both twins.
    for m in ["x.dll", "k.x.dll"] {
        let p = results.get(m).and_then(|mm| mm.get("Foo"))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap();
        assert_eq!(p, "HANDLE Foo(LPWSTR a0, LPVOID a1);");
    }
    // Bar: constant-set scalar evidence refutes the twin LPVOID.
    for m in ["x.dll", "k.x.dll"] {
        let p = results.get(m).and_then(|mm| mm.get("Bar"))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap();
        assert_eq!(p, "DWORD Bar(DWORD a0);");
    }
    // Baz: bare BOOL vs DWORD is not spread.
    let p = results.get("k.x.dll").and_then(|mm| mm.get("Baz"))
        .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap();
    assert_eq!(p, "DWORD Baz(DWORD a0);");
    // Qux: two-witness BOOL spreads to the twin.
    let p = results.get("k.x.dll").and_then(|mm| mm.get("Qux"))
        .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap();
    assert_eq!(p, "BOOL Qux(void);");
    assert_eq!(changes.len(), 4);
}

#[test]
fn confidence_recalibration_separates_usable() {
    use wince_core::infer_run::recalibrate_confidence;
    use wince_core::model::Entry;
    let mut results = Json::parse(
        r#"{"x.dll":{
          "Strong":{"prototype":"DWORD Strong(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["callsites:9-agree"]},
          "Weak":{"prototype":"DWORD Weak(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["owncode:stub"]},
          "Unknown":{"prototype":"void * Unknown(DWORD a0);","sig_source":"unknown","sig_confidence":"medium","sig_evidence":[]},
          "Variadic":{"prototype":"DWORD Variadic(void *, ...);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
          "Data":{"prototype":"DWORD Data;","sig_source":"unknown","sig_confidence":"low","sig_evidence":[],"export_kind":"data"}}}"#,
    )
    .unwrap();
    let changes = recalibrate_confidence(&mut results);
    let get = |k: &str, f: &str| {
        results.get("x.dll").and_then(|m| m.get(k)).and_then(|e| e.get(f)).cloned()
    };
    assert_eq!(get("Strong", "sig_confidence"), Some(Json::str("high")));
    assert_eq!(get("Weak", "sig_confidence"), Some(Json::str("low")));
    assert_eq!(get("Unknown", "sig_confidence"), Some(Json::str("low")));
    assert_eq!(get("Variadic", "sig_confidence"), Some(Json::str("low")));
    assert_eq!(get("Data", "sig_confidence"), Some(Json::str("low")));
    // Usable contract is the old gate value for every entry,
    // including display-low ones; gate tier is preserved.
    for k in ["Strong", "Weak", "Unknown", "Variadic"] {
        assert_eq!(get(k, "sig_usable"), Some(Json::Bool(true)), "{k}");
        assert_eq!(get(k, "sig_confidence_gate"), Some(Json::str("medium")), "{k}");
        let e = Entry::from_json(results.get("x.dll").and_then(|m| m.get(k)).unwrap());
        assert!(e.usable(), "{k}");
        assert_eq!(e.tier_rank(), 2, "{k}");
    }
    assert_eq!(get("Data", "sig_usable"), Some(Json::Bool(false)));
    assert_eq!(changes.len(), 4);
}

#[test]
fn bool_arg_flow_and_forward_witness() {
    use wince_core::infer::{apply_bool_arg_flow, apply_bool_forward_witness};
    let mut results = Json::parse(
        r#"{"x.dll":{
          "Prod":{"prototype":"BOOL Prod(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
          "Use":{"prototype":"DWORD Use(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:bool-consts-3-2"]},
          "EnumUse":{"prototype":"DWORD EnumUse(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:bool-consts-3-2","arg0:arith","arg0:arith-mask"]},
          "Wrap":{"prototype":"DWORD Wrap(DWORD a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:bool-consts-1-1"]},
          "Impl":{"prototype":"DWORD Impl(BOOL a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["arg0:test0"]}}}"#,
    )
    .unwrap();
    let analyses = vec![Json::parse(
        r#"{"module":"x.dll",
            "exports":[{"key":"Prod","ordinal":1,"rva":4096},{"key":"Use","ordinal":2,"rva":8192},{"key":"EnumUse","ordinal":3,"rva":12288},{"key":"Wrap","ordinal":4,"rva":16384},{"key":"Impl","ordinal":5,"rva":20480}],
            "owncode":{"Wrap":{"passthrough_forwarded":[0],"passthrough_target_rva":20480}},
            "callsites":[
              {"target_dll":"x.dll","target_key":"Prod","retval_flow":[["x.dll","Use",0],["x.dll","EnumUse",0]]},
              {"target_dll":"x.dll","target_key":"Prod","retval_flow":[["x.dll","Use",0],["x.dll","EnumUse",0]]}]}"#,
    )
    .unwrap()];
    let flow = apply_bool_arg_flow(&mut results, &analyses);
    assert_eq!(flow.len(), 1);
    let fwd = apply_bool_forward_witness(&mut results, &analyses);
    assert_eq!(fwd.len(), 1);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(proto("Use"), "DWORD Use(BOOL a0);");
    assert_eq!(proto("EnumUse"), "DWORD EnumUse(DWORD a0);");
    assert_eq!(proto("Wrap"), "DWORD Wrap(BOOL a0);");
}

#[test]
fn return_flow_typing_from_typed_consumers() {
    use wince_core::infer::apply_return_flow_typing;
    let mut results = Json::parse(
        r#"{"x.dll":{
          "Make":{"prototype":"DWORD Make(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["retval:checked-null","retval:stored"]},
          "Status":{"prototype":"DWORD Status(void);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":["retval:checked-null","retval:stored","retval:cmp-0x2,1x3"]},
          "UseH":{"prototype":"DWORD UseH(HANDLE a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]},
          "UseH2":{"prototype":"DWORD UseH2(HANDLE a0);","sig_source":"inferred","sig_confidence":"medium","sig_evidence":[]}}}"#,
    )
    .unwrap();
    let analyses = vec![Json::parse(
        r#"{"module":"x.dll",
            "exports":[{"key":"Make","ordinal":1},{"key":"Status","ordinal":2},{"key":"UseH","ordinal":3},{"key":"UseH2","ordinal":4}],
            "callsites":[
              {"target_dll":"x.dll","target_key":"Make","retval_flow":[["x.dll","UseH",0],["x.dll","UseH2",0]]},
              {"target_dll":"x.dll","target_key":"Status","retval_flow":[["x.dll","UseH",0],["x.dll","UseH2",0]]}]}"#,
    )
    .unwrap()];
    let changes = apply_return_flow_typing(&mut results, &analyses);
    assert_eq!(changes.len(), 1);
    let proto = |k: &str| {
        results.get("x.dll").and_then(|m| m.get(k))
            .and_then(|e| e.get("prototype")).and_then(|v| v.as_str()).unwrap().to_string()
    };
    assert_eq!(proto("Make"), "HANDLE Make(void);");
    // Small-constant comparison vetoes the handle reading.
    assert_eq!(proto("Status"), "DWORD Status(void);");
}
