//! Leave-one-source-out (LOSO) evidence-source registry, mask,
//! and provenance classification (proof catalog P51).
//!
//! Every evidence source the inference engine consumes is
//! registered here as a first-class, maskable unit.  A mask
//! removes a source's evidence from inference completely:
//! input-strip sources (`callsites`, `owncode`) are removed
//! from the per-module analyses before any inference runs, so
//! every downstream consumer (initial inference, the joint
//! fixpoint, layers, final-witness inputs) sees the same
//! absence; layer-group sources gate the layers that derive
//! evidence from that source, including layers that re-read
//! module bytes instead of the analyses.  Sources that cannot
//! be separated cleanly are registered as explicit bundles and
//! their measured contribution is an upper bound.
//!
//! The default mask is empty and changes nothing: masking is
//! an ablation harness, not a signature rule.  New layers or
//! engines must register their evidence source here (maskable,
//! provenance-tagged, independently ablatable) before they are
//! wired into the pipeline.

use crate::infer::obj;
use crate::model::Json;
use std::collections::BTreeSet;

/// A set of masked evidence-source names.
pub type Mask = BTreeSet<String>;

/// How a source is removed from inference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    /// Removed from the per-module analyses up front.
    InputStrip,
    /// Layers deriving evidence from this source are gated.
    LayerGroup,
    /// An internal derivation (decompiler) is not run.
    Derivation,
    /// Generate-stage only; inference never sees it.
    GenerateStage,
}

/// What the held-out claim of a source is worth when a masked
/// prediction is checked against it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimGrade {
    /// Direct device observation; agreement bounds error
    /// (argc claims are lower bounds: unused tail arguments
    /// are invisible to the observation).
    DirectLowerBound,
    /// The claim encodes the signature exactly (mangled name).
    ExactEncoding,
    /// The claim is another estimator's output; agreement is
    /// concordance between estimators, not truth.
    Estimator,
    /// Agreement proves nothing; disagreement bounds error.
    RefutationOnly,
    /// Composite mechanism; only contribution is measurable.
    ContributionOnly,
    /// Display only; cannot change argc or types.
    DisplayOnly,
}

#[derive(Debug, Clone, Copy)]
pub struct SourceDef {
    pub name: &'static str,
    pub kind: SourceKind,
    pub grade: ClaimGrade,
    /// What masking removes, including bundle composition.
    pub removes: &'static str,
    /// Independence caveat for error-rate reading.
    pub caveat: &'static str,
}

pub const SOURCES: &[SourceDef] = &[
    SourceDef {
        name: "callsites",
        kind: SourceKind::InputStrip,
        grade: ClaimGrade::DirectLowerBound,
        removes: "analyses.callsites for every module (caller setup, \
                  return consumption, flow); propagates to initial \
                  inference, joint caller edges, callsite layers, \
                  type-flow layers and final-witness site inputs; \
                  also masks provider-setup (dispatch setup read \
                  from module bytes)",
        caveat: "caller setup is a lower bound on argc (AAPCS caller \
                 cleanup lets callers set up extra registers); \
                 sites come from the same image bytes as owncode",
    },
    SourceDef {
        name: "owncode",
        kind: SourceKind::InputStrip,
        grade: ClaimGrade::DirectLowerBound,
        removes: "analyses.owncode for every module, plus every layer \
                  that re-derives body evidence from module bytes: \
                  pseudo-dynamic execution, final-witness body \
                  re-scans, transfer-read wrapper classification, \
                  and the trap/dynreg/dispatch/round30/stub-impl \
                  contract-derivation layers (bundle: those layers \
                  also carry contract evidence, so the measured \
                  contribution is an upper bound and is not \
                  additive with the contract source)",
        caveat: "body use is a lower bound on argc (unused tail \
                 arguments are invisible); same bytes as callsites",
    },
    SourceDef {
        name: "retdec",
        kind: SourceKind::Derivation,
        grade: ClaimGrade::Estimator,
        removes: "internal RetDec derivation and every RetDec \
                  agreement rule",
        caveat: "RetDec reads the same callee bytes as owncode; \
                 agreement with a masked prediction is estimator \
                 concordance, not an error rate. Candidate \
                 selection depends on current results (selection \
                 effect)",
    },
    SourceDef {
        name: "ghidra",
        kind: SourceKind::Derivation,
        grade: ClaimGrade::Estimator,
        removes: "internal Ghidra-rust derivation, Ghidra agreement \
                  rules, void-signature annotation, proto-correct \
                  bundles and final-witness ghidra rules",
        caveat: "same callee bytes as owncode; estimator concordance \
                 only. Database name-matched types are never \
                 evidence (catalog P62)",
    },
    SourceDef {
        name: "twin",
        kind: SourceKind::LayerGroup,
        grade: ClaimGrade::RefutationOnly,
        removes: "every cross-entry signature transfer: twin/dup/\
                  same-name/A-W-pair/donor/alias/forwarder \
                  propagation in initial inference, joint \
                  twin/bindiff/forward edges, twin layers, \
                  forwarder propagation, alias adjudication, \
                  NAND consensus and final-witness donor rules. \
                  Generate-stage duplicate normalization is \
                  outside inference and counted separately",
        caveat: "twin agreement is forced by normalization in the \
                 full run and proves nothing; only disagreement \
                 between independently inferred twins bounds error",
    },
    SourceDef {
        name: "contract",
        kind: SourceKind::LayerGroup,
        grade: ClaimGrade::DirectLowerBound,
        removes: "stream-family contract rules, family reconcile \
                  and contract gate, trap/dynreg/dispatch/round30/\
                  stub-impl registration-derived layers, \
                  final-witness stream rules and pointer-type \
                  contract gates F/F2 (bundle shares the \
                  byte-re-reading layers with owncode); also masks \
                  provider-table (registration-table reading)",
        caveat: "the contract table is partly engine-internal \
                 (semi-circular); registration tables read from \
                 the device are device evidence",
    },
    SourceDef {
        name: "demangle",
        kind: SourceKind::LayerGroup,
        grade: ClaimGrade::ExactEncoding,
        removes: "demangle rule, demangle adjudication, \
                  wrapper-shift demangle and mangled-data \
                  reclassification",
        caveat: "the mangled key itself remains visible as the \
                 export name; only its decoded signature is held \
                 out. Applies to the mangled subset only",
    },
    SourceDef {
        name: "pseudo",
        kind: SourceKind::LayerGroup,
        grade: ClaimGrade::Estimator,
        removes: "pseudo-dynamic execution, pseudo-zero correction \
                  and final-witness pseudo rules",
        caveat: "synthetic inputs are not proper use; observed \
                 consumption is path-dependent and a lower bound",
    },
    SourceDef {
        name: "final-witness",
        kind: SourceKind::LayerGroup,
        grade: ClaimGrade::ContributionOnly,
        removes: "the whole final-witness rule block (36 rules)",
        caveat: "composite mechanism over owncode/callsites/pseudo/\
                 ghidra/donor evidence; no held-out claim of its own",
    },
    SourceDef {
        name: "stub-variadic",
        kind: SourceKind::LayerGroup,
        grade: ClaimGrade::ContributionOnly,
        removes: "the final-witness stub_variadic rule only",
        caveat: "single rule; contribution only",
    },
    SourceDef {
        name: "provider-table",
        kind: SourceKind::LayerGroup,
        grade: ClaimGrade::ContributionOnly,
        removes: "the registration-table half of the provider-\
                  contract gate: default-table and loader reading, \
                  individually resolved special slots, and slot \
                  identity/family coverage. Composite with \
                  provider-setup; masking either half disables the \
                  gate (the table alone fixes no argc). Masking \
                  `contract` also masks this source",
        caveat: "registration tables read from the device are \
                 device evidence (catalog P08); the gate's argc \
                 comes from the setup half, so contribution is \
                 only measurable jointly",
    },
    SourceDef {
        name: "provider-setup",
        kind: SourceKind::LayerGroup,
        grade: ClaimGrade::ContributionOnly,
        removes: "the dispatch-setup half of the provider-contract \
                  gate: dispatch-wrapper setup intervals read \
                  directly from module bytes (s4 census), bypassing \
                  the callsites analyses. Composite with \
                  provider-table; masking either half disables the \
                  gate (setup alone fixes no slot attribution). \
                  Masking `callsites` also masks this source",
        caveat: "dispatch setup is caller evidence (catalog P13) \
                 read outside the callsites analyses; without the \
                 implication a callsites mask would leak it",
    },
    SourceDef {
        name: "naming",
        kind: SourceKind::GenerateStage,
        grade: ClaimGrade::DisplayOnly,
        removes: "nothing in inference; parameter naming runs at \
                  generate stage and cannot change argc or types",
        caveat: "name semantics alone are never type evidence \
                 (catalog P17, ineligible)",
    },
];

pub fn source_def(name: &str) -> Option<&'static SourceDef> {
    SOURCES.iter().find(|s| s.name == name)
}

/// Parse a comma-separated mask (`--loso-mask callsites,twin`).
/// Unknown names are an error: a typo must never silently run
/// the unmasked engine and report it as an ablation.
pub fn parse_mask(text: &str) -> Result<Mask, String> {
    let mut mask = Mask::new();
    for part in text.split(',') {
        let name = part.trim();
        if name.is_empty() {
            continue;
        }
        if source_def(name).is_none() {
            let known: Vec<&str> = SOURCES.iter().map(|s| s.name).collect();
            return Err(format!(
                "unknown evidence source '{name}' (known: {})",
                known.join(", ")
            ));
        }
        mask.insert(name.to_string());
    }
    Ok(mask)
}

pub fn masked(mask: &Mask, name: &str) -> bool {
    if mask.contains(name) {
        return true;
    }
    // Composite-source implication (cycle 69, W4): an
    // original-evidence-class mask must cover every constituent
    // of a composite mechanism, including constituents read
    // outside the class's usual analyses.  The provider gate's
    // dispatch setup is caller evidence read from module bytes,
    // and its registration table is contract evidence; masking
    // the class therefore masks the constituent.
    match name {
        "provider-setup" => mask.contains("callsites"),
        "provider-table" => mask.contains("contract"),
        _ => false,
    }
}

/// Remove input-strip sources from the per-module analyses.
/// Called once, before initial inference and before the layer
/// analyses are derived, so no downstream consumer can see the
/// removed evidence through the analyses.  Byte-re-reading
/// layers are gated separately at their call sites.
pub fn strip_analyses(analyses: &mut [Json], mask: &Mask) {
    if mask.is_empty() {
        return;
    }
    let strip_callsites = masked(mask, "callsites");
    let strip_owncode = masked(mask, "owncode");
    if !strip_callsites && !strip_owncode {
        return;
    }
    for a in analyses.iter_mut() {
        if strip_callsites {
            a.set("callsites", Json::Arr(Vec::new()));
        }
        if strip_owncode {
            a.set("owncode", Json::Obj(Vec::new()));
        }
    }
}

/// Which registered source an evidence tag derives from, by tag
/// shape.  This is provenance at source granularity: it says
/// which source family produced the tag, not which original
/// bytes.  Tags that mix sources or record state rather than
/// evidence return `None` and are counted as unattributed
/// rather than guessed.
pub fn tag_source(tag: &str) -> Option<&'static str> {
    let t = tag;
    // Setup-tailcall evidence is body evidence: the setup
    // instructions live in the declaration's own body (tail_b
    // setup plus target-body consumption), not at call sites
    // to the declaration.  The word "setup" in the tag must
    // not attribute it to callsites (cycle 69, W4).
    if t.contains("setup-tailcall") {
        return Some("owncode");
    }
    // A/W-pair type propagation is cross-entry transfer even
    // though its tag carries an argN: prefix (cycle 77, X2).
    if t.contains("aw-pair") {
        return Some("twin");
    }
    if t.starts_with("callsites:")
        || t.starts_with("nand:callsites")
        || t.starts_with("arg0:")
        || t.starts_with("arg1:")
        || t.starts_with("arg2:")
        || t.starts_with("arg3:")
        || t.starts_with("arg4:")
        || t.starts_with("retval:")
        || t.contains("callsite-consensus")
        || t.contains("sealed-sites")
        || t.contains("sibling-aggregate-callsites")
        || t.contains("gpa-slot-callsite")
    {
        return Some("callsites");
    }
    if t.starts_with("owncode:")
        || t.contains("internal-callee")
        || t.contains("jumpthrough-forward")
        || t.contains("deref-guard")
        || t.contains("transfer-read")
        || t.contains("placeholder-body-witness")
    {
        return Some("owncode");
    }
    // Grade label for the absence of a second witness, not
    // evidence transfer (infer_run final-shape): the word
    // "twin" must not attribute it to the twin source
    // (cycle 77, X2).  second-twin-body is genuine twin
    // evidence and stays twin below.
    if t == "argc-witness:second-twin-tag" {
        return None;
    }
    // Own-body tailcall-alias reading (alias target body read
    // directly, not a filed signature transfer): body
    // evidence like setup-tailcall (cycle 77, X2).
    if t.contains("alias-resolved") || t.contains("tailcall-alias") {
        return Some("owncode");
    }
    // Stub-impl census mechanisms are contract+owncode
    // (descriptor info + impl body); only census-twin-slot
    // reads the twin entry (cycle 77, X2).
    if t.contains("census-twin-slot") {
        return Some("twin");
    }
    if t.contains("stub-impl") {
        return Some("contract");
    }
    if t.contains("retdec") {
        return Some("retdec");
    }
    if t.contains("ghidra") {
        return Some("ghidra");
    }
    if t.contains("twin")
        || t.contains("donor")
        || t.contains("alias")
        || t.starts_with("forwarder:")
        || t.contains("aw-pair")
        || t.contains("same-name")
        || t.contains("nand-consensus")
        || t.contains("dup-normalized")
    {
        return Some("twin");
    }
    if t.contains("stream-contract")
        || t.contains("family-contract")
        || t.contains("family-reconcile")
        || t.contains("trap-dispatch")
        || t.contains("dynamic-registration")
        || t.contains("dispatch")
        || t.contains("stub-impl")
        || t.contains("round30")
        || t.contains("stream-family")
        || t.contains("stream-verbset")
    {
        return Some("contract");
    }
    if t.contains("demangle") || t.contains("mangled") {
        return Some("demangle");
    }
    if t.contains("pseudo") {
        return Some("pseudo");
    }
    if t.contains("stub-variadic") {
        return Some("stub-variadic");
    }
    if t.starts_with("layers:final-witness") {
        return Some("final-witness");
    }
    None
}

/// Sources a final-witness rule draws on, for gating.  Rules
/// whose inputs arrive only through FwInputs (owncode map,
/// callsites, pseudo detail, ghidra map) are already starved
/// by input stripping / derivation gating; the rules listed
/// here additionally transfer other entries' signatures,
/// apply the family contract, or consume pseudo/ghidra
/// conclusions, so they are gated by name.
pub fn fw_rule_sources(rule: &str) -> &'static [&'static str] {
    match rule {
        // Cross-entry signature transfer (twin bundle).
        "twin_tailcall_transfer"
        | "same_name_donor"
        | "same_name_donor_2"
        | "filed_correction_donor"
        | "forwarding_family_donor"
        | "aw_pair_donor"
        | "jump_entry_alias"
        | "alias_target_zero"
        | "twin_trap_forward_aggregate"
        | "twin_forward_aggregate_mixed"
        | "tailcall_alias_import_transfer"
        | "stub_jumpthrough_import_transfer"
        | "ensemble_witness" => &["twin"],
        // Own-body tail setup plus branch-target filed argc
        // (transfer): body + twin constituents.
        "setup_tailcall_target_witness" => &["twin", "owncode"],
        // Slot-call setup window re-read from caller bytes,
        // gated on an owncode prologue precondition: caller +
        // body constituents.  Without this registration the
        // rule leaked through a callsites mask (cycle 69, W4).
        "gpa_slot_callsite" => &["callsites", "owncode"],
        "stream_family_corroboration" | "stream_verbset_corroboration"
        | "stream_contract_independent_filed" => &["contract"],
        "pseudo_top_consumption"
        | "pseudo_top_consumption_2pos"
        | "pseudo_top_consumption_diverge"
        | "pseudo_top_consumption_cycle"
        | "static_stack_top_pseudo"
        | "static_stack_top_pseudo_2pos"
        | "filed0_pseudo_noargc"
        | "placeholder_pseudo_noargc"
        | "pseudo_exact_consumption_diverge"
        | "split_internal_callee_pseudo" => &["pseudo"],
        // Own-body alias argc plus pseudo observation
        // (cycle 77, X2).
        "tailcall_alias_pseudo" => &["owncode", "pseudo"],
        "placeholder_targeted_ghidra_zero" | "placeholder_cycle_ghidra_zero" => {
            &["ghidra"]
        }
        "stub_variadic" => &["stub-variadic"],
        _ => &[],
    }
}

pub fn fw_rule_masked(rule: &str, mask: &Mask) -> bool {
    masked(mask, "final-witness")
        || fw_rule_sources(rule).iter().any(|s| masked(mask, s))
}

/// Held-out claims from the (unstripped) analyses: per export,
/// the callsite setup argc aggregate and the owncode body-use
/// argc.  Written to loso-claims.json for masked runs; the
/// inference itself never reads it.  Claims are lower bounds
/// (see ClaimGrade::DirectLowerBound).
/// Ordinal import key (`Ordinal_N`, `#N`, `@N`, or bare
/// digits) -> N.  Name keys return None.
fn ordinal_key(key: &str) -> Option<i64> {
    let digits = key
        .strip_prefix("Ordinal_")
        .or_else(|| key.strip_prefix('#'))
        .or_else(|| key.strip_prefix('@'))
        .unwrap_or(key);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

pub fn claims_from_analyses(analyses: &[Json]) -> Json {
    use crate::infer::{farr, fi, fs, obj};
    // Ordinal identity map from the device export tables:
    // (module lowercase, ordinal) -> export keys.  An ordinal
    // import claim joins the declaration at that ordinal in
    // the same module; without this, every ordinal-key claim
    // row was silently dropped from calibration even when the
    // declaration exists (cycle 71: 1,295 of 1,312 unjoined
    // rows).  Ambiguous candidates (several keys at one
    // ordinal) are never guessed.
    let mut ordinal_map: std::collections::BTreeMap<
        (String, i64),
        BTreeSet<String>,
    > = std::collections::BTreeMap::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_lowercase();
        if module.is_empty() {
            continue;
        }
        for e in farr(a, "exports") {
            if let (Some(key), Some(ordinal)) = (fs(e, "key"), fi(e, "ordinal"))
            {
                ordinal_map
                    .entry((module.clone(), ordinal))
                    .or_default()
                    .insert(key.to_string());
            }
        }
    }
    // callsites: aggregate per (target_dll, target_key).  Each
    // analysis callsite row is already an aggregate over sites
    // in one caller module with a setup argc.
    let mut cs: std::collections::BTreeMap<(String, String), Vec<i64>> =
        std::collections::BTreeMap::new();
    let mut own: Vec<(String, Json)> = Vec::new();
    for a in analyses {
        let module = fs(a, "module").unwrap_or("").to_string();
        for site in farr(a, "callsites") {
            let dll = fs(site, "target_dll").unwrap_or("").to_string();
            let key = fs(site, "target_key").unwrap_or("").to_string();
            if dll.is_empty() || key.is_empty() {
                continue;
            }
            if let Some(argc) = fi(site, "argc") {
                cs.entry((dll, key)).or_default().push(argc);
            }
        }
        if let Some(oc) = a.get("owncode") {
            let mut rows: Vec<(String, Json)> = Vec::new();
            for (key, o) in oc.fields() {
                rows.push((
                    key.clone(),
                    obj(vec![
                        (
                            "argc",
                            fi(o, "argc").map(Json::int).unwrap_or(Json::Null),
                        ),
                        (
                            "argc_reg",
                            fi(o, "argc_reg").map(Json::int).unwrap_or(Json::Null),
                        ),
                        (
                            "argc_stack",
                            fi(o, "argc_stack").map(Json::int).unwrap_or(Json::Null),
                        ),
                        (
                            "is_stub",
                            Json::Bool(
                                o.get("is_stub").map(|v| v.truthy()).unwrap_or(false),
                            ),
                        ),
                        (
                            "is_thunk",
                            Json::Bool(
                                o.get("is_thunk").map(|v| v.truthy()).unwrap_or(false),
                            ),
                        ),
                    ]),
                ));
            }
            own.push((module, Json::Obj(rows)));
        }
    }
    let mut cs_rows: Vec<(String, Json)> = Vec::new();
    let mut cs_by_mod: std::collections::BTreeMap<String, Vec<(String, Json)>> =
        std::collections::BTreeMap::new();
    for ((dll, key), mut argcs) in cs {
        argcs.sort_unstable();
        // Mode of the setup argc across caller-module aggregates;
        // ties resolve to the smaller argc (lower-bound reading).
        let mut mode = argcs[0];
        let mut best = 0usize;
        let mut i = 0;
        while i < argcs.len() {
            let mut j = i;
            while j < argcs.len() && argcs[j] == argcs[i] {
                j += 1;
            }
            if j - i > best {
                best = j - i;
                mode = argcs[i];
            }
            i = j;
        }
        // Resolution state of this claim row (display
        // accounting; inference never reads claims).
        let (resolution, resolved_key) = match ordinal_key(&key) {
            None => ("name", None),
            Some(ordinal) => {
                match ordinal_map.get(&(dll.to_lowercase(), ordinal)) {
                    None => ("ordinal_no_export", None),
                    Some(keys) if keys.len() == 1 => (
                        "ordinal_identity",
                        Some(keys.iter().next().unwrap().clone()),
                    ),
                    Some(_) => ("ordinal_ambiguous", None),
                }
            }
        };
        let mut fields = vec![
            ("argc_mode", Json::int(mode)),
            ("argc_min", Json::int(argcs[0])),
            ("argc_max", Json::int(*argcs.last().unwrap())),
            ("caller_modules", Json::int(argcs.len() as i64)),
            ("mode_share_num", Json::int(best as i64)),
            ("resolution", Json::str(resolution)),
        ];
        if let Some(rk) = resolved_key {
            fields.push(("resolved_key", Json::Str(rk)));
        }
        cs_by_mod.entry(dll).or_default().push((key, obj(fields)));
    }
    for (dll, rows) in cs_by_mod {
        cs_rows.push((dll, Json::Obj(rows)));
    }
    obj(vec![
        ("callsites", Json::Obj(cs_rows)),
        ("owncode", Json::Obj(own)),
    ])
}

/// One held-out calibration label: a masked prediction checked
/// against the claim of the source that was masked out.
/// Display calibration only; labels never feed back into the
/// shipped inference.
#[derive(Debug, Clone)]
pub struct CalibrationLabel {
    pub module: String,
    pub name: String,
    pub source: String,
    /// Masked prediction argc, in parameter slots.
    pub pred_argc: i64,
    pub claim_argc: i64,
    /// "lower_bound" (callsites setup mode) | "exact" (demangle).
    pub claim_kind: String,
    pub masked_unknown: bool,
    /// How the claim row joined its declaration: "name" |
    /// "ordinal_identity" (same-module ordinal identity).
    pub resolution: String,
}

impl CalibrationLabel {
    pub fn violation(&self) -> bool {
        if self.claim_kind == "exact" {
            self.pred_argc != self.claim_argc
        } else {
            self.pred_argc < self.claim_argc
        }
    }
}

/// Claim-row accounting for one masked source: every raw
/// claim row is either a joined label or counted unresolved
/// with a reason; nothing is silently dropped.
#[derive(Debug, Clone, Default)]
pub struct ClaimAccounting {
    pub raw_claim_rows: i64,
    /// (reason, rows): ordinal_no_export / ordinal_ambiguous /
    /// no_declaration (resolved key absent from inference) /
    /// module_absent.
    pub unresolved: Vec<(String, i64)>,
}

/// Result of extracting calibration labels for one source.
#[derive(Debug, Clone, Default)]
pub struct CalibrationExtraction {
    pub labels: Vec<CalibrationLabel>,
    pub accounting: ClaimAccounting,
}

/// Masked-run calibration input handed to kit generation:
/// labels plus the measured wall time of each masked run.
#[derive(Debug, Clone, Default)]
pub struct CalibrationInput {
    pub labels: Vec<CalibrationLabel>,
    pub elapsed_ms: Vec<(String, i64)>,
    pub accounting: Vec<(String, ClaimAccounting)>,
}

fn pred_argc(entry: &Json) -> (i64, bool) {
    let proto = entry
        .get("prototype")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // Count the parameter list directly: mangled names
    // (`??0exception@std@@...`) are not `\w+` name tokens, so
    // the general prototype parser rejects them and would
    // report argc 0 for every demangle label.
    let proto = proto.trim().trim_end_matches(';');
    let argc = match (proto.rfind('('), proto.rfind(')')) {
        (Some(open), Some(close)) if close > open => {
            let inner = proto[open + 1..close].trim();
            if inner.is_empty() || inner == "void" {
                0
            } else {
                inner
                    .split(',')
                    .filter(|p| p.trim() != "...")
                    .count() as i64
            }
        }
        _ => 0,
    };
    let unknown = entry.get("sig_source").and_then(|v| v.as_str())
        == Some("unknown")
        || proto.is_empty();
    (argc, unknown)
}

/// Extract calibration labels for one masked source from its
/// inference result and its loso-claims object.  Only the two
/// sources whose violation rate reads as tier calibration are
/// supported: `callsites` (direct lower bound) and `demangle`
/// (exact encoding).  Owncode-masked rates measure bundle
/// contribution/collapse, and contract-masked is semi-circular;
/// both are excluded from the display by design.
pub fn calibration_labels(
    source: &str,
    masked_inference: &Json,
    claims: &Json,
) -> CalibrationExtraction {
    let mut out = CalibrationExtraction::default();
    let (claim_rows, claim_field, claim_kind) = match source {
        "callsites" => (claims.get("callsites"), "argc_mode", "lower_bound"),
        "demangle" => (claims.get("demangle"), "argc", "exact"),
        _ => return out,
    };
    let Some(claim_rows) = claim_rows else {
        return out;
    };
    let mut unresolved: std::collections::BTreeMap<String, i64> =
        std::collections::BTreeMap::new();
    for (module, rows) in claim_rows.fields() {
        for (name, claim) in rows.fields() {
            out.accounting.raw_claim_rows += 1;
            let Some(claim_argc) =
                claim.get(claim_field).and_then(|v| v.as_i64())
            else {
                *unresolved.entry("no_claim_argc".to_string()).or_default() += 1;
                continue;
            };
            // Ordinal import claims join through the
            // same-module ordinal identity resolved at claim
            // capture; unresolved ordinal rows are counted,
            // never guessed or dropped.
            let resolution = claim
                .get("resolution")
                .and_then(|v| v.as_str())
                .unwrap_or("name")
                .to_string();
            let join_key = claim
                .get("resolved_key")
                .and_then(|v| v.as_str())
                .unwrap_or(name.as_str())
                .to_string();
            if resolution == "ordinal_no_export"
                || resolution == "ordinal_ambiguous"
            {
                *unresolved.entry(resolution).or_default() += 1;
                continue;
            }
            // Claims are keyed by the target DLL as written at
            // call sites; inference modules are file names.
            let module_present = [module.clone(), module.to_lowercase()]
                .into_iter()
                .any(|m| masked_inference.get(&m).is_some());
            let hit = [module.clone(), module.to_lowercase()]
                .into_iter()
                .find(|m| {
                    masked_inference
                        .get(m)
                        .map(|mod_out| mod_out.get(&join_key).is_some())
                        .unwrap_or(false)
                });
            let Some(hit) = hit else {
                let reason = if module_present {
                    "no_declaration"
                } else {
                    "module_absent"
                };
                *unresolved.entry(reason.to_string()).or_default() += 1;
                continue;
            };
            let entry =
                masked_inference.get(&hit).unwrap().get(&join_key).unwrap();
            let (pred, unknown) = pred_argc(entry);
            out.labels.push(CalibrationLabel {
                module: hit,
                name: join_key,
                source: source.to_string(),
                pred_argc: pred,
                claim_argc,
                claim_kind: claim_kind.to_string(),
                masked_unknown: unknown,
                resolution,
            });
        }
    }
    out.accounting.unresolved = unresolved.into_iter().collect();
    out
}

fn wilson95(k: i64, n: i64) -> (f64, f64) {
    if n == 0 {
        return (0.0, 0.0);
    }
    let (k, n) = (k as f64, n as f64);
    let p = k / n;
    let d = 1.0 + 3.8416 / n;
    let c = (p + 1.9208 / n) / d;
    let h = 1.96 * (p * (1.0 - p) / n + 0.9604 / (n * n)).sqrt() / d;
    ((c - h).max(0.0), (c + h).min(1.0))
}

fn rate_json(k: i64, n: i64) -> Json {
    let (lo, hi) = wilson95(k, n);
    let rate = if n > 0 { k as f64 / n as f64 } else { 0.0 };
    obj(vec![
        ("k", Json::int(k)),
        ("n", Json::int(n)),
        ("rate", Json::Num(format!("{rate:.4}"))),
        (
            "wilson95",
            Json::Arr(vec![
                Json::Num(format!("{lo:.4}")),
                Json::Num(format!("{hi:.4}")),
            ]),
        ),
    ])
}

/// Stratify calibration labels by the full run's argc axis.
/// `axis_of` maps (module_lowercase, name) to the manifest
/// argc_confidence tier; labels that do not join are counted
/// as join misses, never silently dropped.  The result is a
/// subset measurement (held-out claims), explicitly not a
/// population accuracy claim.
pub fn stratify_calibration(
    input: &CalibrationInput,
    axis_of: &std::collections::HashMap<(String, String), String>,
) -> Json {
    let mut sources: Vec<String> = Vec::new();
    for l in &input.labels {
        if !sources.contains(&l.source) {
            sources.push(l.source.clone());
        }
    }
    sources.sort();
    let mut source_rows: Vec<(String, Json)> = Vec::new();
    for source in &sources {
        let rows: Vec<&CalibrationLabel> = input
            .labels
            .iter()
            .filter(|l| &l.source == source)
            .collect();
        let claim_kind = rows
            .first()
            .map(|l| l.claim_kind.clone())
            .unwrap_or_default();
        let mut tiers: Vec<String> = Vec::new();
        let mut joined = 0i64;
        let mut join_miss = 0i64;
        for l in &rows {
            match axis_of.get(&(l.module.to_lowercase(), l.name.clone())) {
                Some(axis) => {
                    joined += 1;
                    if !tiers.contains(axis) {
                        tiers.push(axis.clone());
                    }
                }
                None => join_miss += 1,
            }
        }
        tiers.sort();
        let mut tier_rows: Vec<(String, Json)> = Vec::new();
        for tier in &tiers {
            let tr: Vec<&&CalibrationLabel> = rows
                .iter()
                .filter(|l| {
                    axis_of
                        .get(&(l.module.to_lowercase(), l.name.clone()))
                        .map(|a| a == tier)
                        .unwrap_or(false)
                })
                .collect();
            let n = tr.len() as i64;
            let k = tr.iter().filter(|l| l.violation()).count() as i64;
            let unknown =
                tr.iter().filter(|l| l.masked_unknown).count() as i64;
            // Known-prediction reading: masked-unknown rows
            // leave both numerator and denominator (they are
            // unmeasured, not violations or passes).
            let known: Vec<&&&CalibrationLabel> = tr
                .iter()
                .filter(|l| !l.masked_unknown)
                .collect();
            let k_known =
                known.iter().filter(|l| l.violation()).count() as i64;
            tier_rows.push((
                tier.clone(),
                obj(vec![
                    ("violation", rate_json(k, n)),
                    (
                        "violation_known",
                        rate_json(k_known, known.len() as i64),
                    ),
                    ("masked_unknown", Json::int(unknown)),
                ]),
            ));
        }
        let total_k = rows.iter().filter(|l| l.violation()).count() as i64;
        let known_rows: Vec<&&CalibrationLabel> =
            rows.iter().filter(|l| !l.masked_unknown).collect();
        let total_k_known =
            known_rows.iter().filter(|l| l.violation()).count() as i64;
        // Duplicate-claim accounting: name-import and
        // ordinal-import rows can claim the same declaration.
        // Primary rates above are row-weighted (each import
        // form is a separate claim row); duplicates are not
        // independent, so a declaration-dedup sensitivity is
        // reported alongside (one label per declaration, claim
        // = max of the duplicate lower-bound claims).
        let mut groups: std::collections::BTreeMap<
            (String, String),
            Vec<&CalibrationLabel>,
        > = std::collections::BTreeMap::new();
        for l in &rows {
            groups
                .entry((l.module.to_lowercase(), l.name.clone()))
                .or_default()
                .push(l);
        }
        let unique_decls = groups.len() as i64;
        let duplicate_groups =
            groups.values().filter(|g| g.len() > 1).count() as i64;
        let mode_diff_groups = groups
            .values()
            .filter(|g| {
                g.len() > 1
                    && g.iter().any(|l| l.claim_argc != g[0].claim_argc)
            })
            .count() as i64;
        let (mut dedup_k, mut dedup_n, mut dedup_unknown) = (0i64, 0i64, 0i64);
        for g in groups.values() {
            let first = g[0];
            if first.masked_unknown {
                dedup_unknown += 1;
                continue;
            }
            dedup_n += 1;
            let claim = g.iter().map(|l| l.claim_argc).max().unwrap();
            let violation = if first.claim_kind == "exact" {
                first.pred_argc != claim
            } else {
                first.pred_argc < claim
            };
            if violation {
                dedup_k += 1;
            }
        }
        let mut resolution_counts: Vec<(String, Json)> = Vec::new();
        for res in ["name", "ordinal_identity"] {
            let c = rows.iter().filter(|l| l.resolution == res).count();
            if c > 0 {
                resolution_counts.push((res.to_string(), Json::int(c as i64)));
            }
        }
        let accounting = input
            .accounting
            .iter()
            .find(|(s, _)| s == source)
            .map(|(_, a)| a.clone())
            .unwrap_or_default();
        let unresolved_total: i64 =
            accounting.unresolved.iter().map(|(_, c)| *c).sum();
        let elapsed = input
            .elapsed_ms
            .iter()
            .find(|(s, _)| s == source)
            .map(|(_, ms)| *ms);
        source_rows.push((
            source.clone(),
            obj(vec![
                ("claim_kind", Json::Str(claim_kind)),
                ("labels", Json::int(rows.len() as i64)),
                ("raw_claim_rows", Json::int(accounting.raw_claim_rows)),
                ("unresolved_claim_rows", Json::int(unresolved_total)),
                (
                    "unresolved_by_reason",
                    Json::Obj(
                        accounting
                            .unresolved
                            .iter()
                            .map(|(r, c)| (r.clone(), Json::int(*c)))
                            .collect(),
                    ),
                ),
                ("labels_by_resolution", Json::Obj(resolution_counts)),
                ("unique_declarations", Json::int(unique_decls)),
                (
                    "duplicate_claim_rows",
                    Json::int(rows.len() as i64 - unique_decls),
                ),
                ("duplicate_groups", Json::int(duplicate_groups)),
                ("duplicate_mode_diff_groups", Json::int(mode_diff_groups)),
                (
                    "dedup_sensitivity",
                    obj(vec![
                        (
                            "method",
                            Json::str(
                                "one label per declaration; claim = \
                                 max of duplicate lower-bound claims; \
                                 masked-unknown declarations excluded",
                            ),
                        ),
                        ("violation_known", rate_json(dedup_k, dedup_n)),
                        ("masked_unknown", Json::int(dedup_unknown)),
                    ]),
                ),
                ("joined", Json::int(joined)),
                ("join_miss", Json::int(join_miss)),
                (
                    "violation_all",
                    rate_json(total_k, rows.len() as i64),
                ),
                (
                    "violation_known",
                    rate_json(total_k_known, known_rows.len() as i64),
                ),
                (
                    "masked_unknown",
                    Json::int(rows.len() as i64 - known_rows.len() as i64),
                ),
                ("by_argc_axis", Json::Obj(tier_rows)),
                (
                    "masked_run_elapsed_ms",
                    elapsed.map(Json::int).unwrap_or(Json::Null),
                ),
            ]),
        ));
    }
    obj(vec![
        (
            "method",
            Json::str(
                "leave-one-source-out: inference rerun with the \
                 source masked, prediction checked against the \
                 held-out claim; stratified by the full run's \
                 argc axis. Claim rows join by name or by \
                 same-module ordinal identity; unresolved rows \
                 are counted with reasons. Rates are \
                 row-weighted (duplicate name/ordinal claims on \
                 one declaration are not independent; see \
                 dedup_sensitivity) and violation_known excludes \
                 masked-unknown predictions from numerator and \
                 denominator. Subset measurement only, not \
                 population accuracy; tiers remain ordinal \
                 evidence labels.",
            ),
        ),
        (
            "sources_excluded",
            Json::str(
                "owncode (bundle mask; violation rate measures \
                 contribution/collapse, not tier calibration), \
                 contract (semi-circular)",
            ),
        ),
        ("sources", Json::Obj(source_rows)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mask_validates_names() {
        assert!(parse_mask("").unwrap().is_empty());
        let m = parse_mask("callsites, twin").unwrap();
        assert!(masked(&m, "callsites") && masked(&m, "twin"));
        assert!(parse_mask("callsite").is_err());
        assert!(parse_mask("callsites,bogus").is_err());
    }

    #[test]
    fn strip_only_masked_inputs() {
        let mut analyses = vec![Json::Obj(vec![
            ("module".into(), Json::str("a.dll")),
            ("callsites".into(), Json::Arr(vec![Json::int(1)])),
            (
                "owncode".into(),
                Json::Obj(vec![("F".into(), Json::int(1))]),
            ),
        ])];
        strip_analyses(&mut analyses, &parse_mask("callsites").unwrap());
        assert_eq!(
            analyses[0].get("callsites").unwrap().as_arr().unwrap().len(),
            0
        );
        assert_eq!(analyses[0].get("owncode").unwrap().fields().len(), 1);
        strip_analyses(&mut analyses, &parse_mask("owncode").unwrap());
        assert_eq!(analyses[0].get("owncode").unwrap().fields().len(), 0);
    }

    #[test]
    fn calibration_labels_and_stratification() {
        let masked = Json::parse(
            r#"{"coredll.dll":{
                "Foo":{"prototype":"DWORD Foo(DWORD a0);","sig_source":"inferred"},
                "Bar":{"prototype":"void * Bar(void);","sig_source":"unknown"}}}"#,
        )
        .unwrap();
        let claims = Json::parse(
            r#"{"callsites":{"coredll.dll":{
                "Foo":{"argc_mode":2},"Bar":{"argc_mode":1},
                "Missing":{"argc_mode":3}}},
               "demangle":{"coredll.dll":{"Foo":{"argc":1}}}}"#,
        )
        .unwrap();
        let extraction = calibration_labels("callsites", &masked, &claims);
        assert_eq!(extraction.accounting.raw_claim_rows, 3);
        assert_eq!(
            extraction.accounting.unresolved,
            vec![("no_declaration".to_string(), 1)]
        );
        let labels = extraction.labels;
        assert_eq!(labels.len(), 2);
        assert!(labels.iter().all(|l| l.violation()));
        assert_eq!(
            labels.iter().filter(|l| l.masked_unknown).count(),
            1
        );
        // Unsupported sources yield no labels (display design).
        assert!(calibration_labels("owncode", &masked, &claims)
            .labels
            .is_empty());
        let dem = calibration_labels("demangle", &masked, &claims).labels;
        assert_eq!(dem.len(), 1);
        assert!(!dem[0].violation());
        // Mangled names are not word tokens; pred argc must
        // still count the parameter list.
        let masked_mangled = Json::parse(
            r#"{"coredll.dll":{"??0exception@std@@QAA@ABV01@@Z":
                {"prototype":"DWORD ??0exception@std@@QAA@ABV01@@Z(LPVOID a0, LPVOID a1);","sig_source":"inferred"}}}"#,
        )
        .unwrap();
        let claims_mangled = Json::parse(
            r#"{"demangle":{"coredll.dll":
                {"??0exception@std@@QAA@ABV01@@Z":{"argc":2}}}}"#,
        )
        .unwrap();
        let dem = calibration_labels(
            "demangle",
            &masked_mangled,
            &claims_mangled,
        )
        .labels;
        assert_eq!(dem.len(), 1);
        assert_eq!(dem[0].pred_argc, 2);
        assert!(!dem[0].violation());
        let mut axis = std::collections::HashMap::new();
        axis.insert(
            ("coredll.dll".to_string(), "Foo".to_string()),
            "high".to_string(),
        );
        let input = CalibrationInput {
            labels,
            elapsed_ms: vec![("callsites".to_string(), 1234)],
            accounting: vec![(
                "callsites".to_string(),
                ClaimAccounting {
                    raw_claim_rows: 3,
                    unresolved: vec![("no_declaration".to_string(), 1)],
                },
            )],
        };
        let out = stratify_calibration(&input, &axis);
        let cs = out.get("sources").unwrap().get("callsites").unwrap();
        assert_eq!(cs.get("joined").unwrap().as_i64(), Some(1));
        assert_eq!(cs.get("join_miss").unwrap().as_i64(), Some(1));
        assert_eq!(
            cs.get("masked_run_elapsed_ms").unwrap().as_i64(),
            Some(1234)
        );
        let high = cs
            .get("by_argc_axis")
            .unwrap()
            .get("high")
            .unwrap()
            .get("violation")
            .unwrap();
        assert_eq!(high.get("k").unwrap().as_i64(), Some(1));
        assert_eq!(high.get("n").unwrap().as_i64(), Some(1));
    }

    #[test]
    fn ordinal_claim_resolution_and_dedup() {
        // Analyses: coredll exports Foo@10, Bar@11 and two
        // keys at ordinal 12 (ambiguous).  Caller claims by
        // name and by ordinal, plus a hole ordinal 99.
        let analyses = vec![Json::parse(
            r#"{"module":"coredll.dll",
                "exports":[
                  {"key":"Foo","ordinal":10},
                  {"key":"Bar","ordinal":11},
                  {"key":"Baz","ordinal":12},
                  {"key":"Qux","ordinal":12}],
                "callsites":[
                  {"target_dll":"coredll.dll","target_key":"Foo","argc":2},
                  {"target_dll":"coredll.dll","target_key":"Ordinal_10","argc":3},
                  {"target_dll":"coredll.dll","target_key":"Ordinal_11","argc":1},
                  {"target_dll":"coredll.dll","target_key":"Ordinal_12","argc":1},
                  {"target_dll":"coredll.dll","target_key":"Ordinal_99","argc":5}],
                "owncode":{}}"#,
        )
        .unwrap()];
        let claims = claims_from_analyses(&analyses);
        let cs = claims.get("callsites").unwrap().get("coredll.dll").unwrap();
        let res = |k: &str| {
            cs.get(k)
                .unwrap()
                .get("resolution")
                .unwrap()
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(res("Foo"), "name");
        assert_eq!(res("Ordinal_10"), "ordinal_identity");
        assert_eq!(
            cs.get("Ordinal_10")
                .unwrap()
                .get("resolved_key")
                .unwrap()
                .as_str(),
            Some("Foo")
        );
        assert_eq!(res("Ordinal_12"), "ordinal_ambiguous");
        assert_eq!(res("Ordinal_99"), "ordinal_no_export");
        let masked = Json::parse(
            r#"{"coredll.dll":{
                "Foo":{"prototype":"DWORD Foo(DWORD a0, DWORD a1);","sig_source":"inferred"},
                "Bar":{"prototype":"DWORD Bar(DWORD a0);","sig_source":"inferred"}}}"#,
        )
        .unwrap();
        let extraction = calibration_labels("callsites", &masked, &claims);
        assert_eq!(extraction.accounting.raw_claim_rows, 5);
        assert_eq!(extraction.labels.len(), 3);
        assert_eq!(
            extraction.accounting.unresolved,
            vec![
                ("ordinal_ambiguous".to_string(), 1),
                ("ordinal_no_export".to_string(), 1)
            ]
        );
        // Row-weighted: Foo name claim 2 (pass) + Foo ordinal
        // claim 3 (violation) + Bar claim 1 (pass) = 1/3.
        // Dedup: Foo claim = max(2,3) = 3 (violation), Bar
        // pass = 1/2.  Duplicate mode differs.
        let mut axis = std::collections::HashMap::new();
        axis.insert(
            ("coredll.dll".to_string(), "Foo".to_string()),
            "high".to_string(),
        );
        axis.insert(
            ("coredll.dll".to_string(), "Bar".to_string()),
            "high".to_string(),
        );
        let input = CalibrationInput {
            labels: extraction.labels,
            elapsed_ms: Vec::new(),
            accounting: vec![("callsites".to_string(), extraction.accounting)],
        };
        let out = stratify_calibration(&input, &axis);
        let row = out.get("sources").unwrap().get("callsites").unwrap();
        let geti = |o: &Json, k: &str| o.get(k).unwrap().as_i64().unwrap();
        assert_eq!(geti(row, "raw_claim_rows"), 5);
        assert_eq!(geti(row, "unresolved_claim_rows"), 2);
        assert_eq!(geti(row, "unique_declarations"), 2);
        assert_eq!(geti(row, "duplicate_claim_rows"), 1);
        assert_eq!(geti(row, "duplicate_mode_diff_groups"), 1);
        let vk = row.get("violation_known").unwrap();
        assert_eq!((geti(vk, "k"), geti(vk, "n")), (1, 3));
        let dedup = row
            .get("dedup_sensitivity")
            .unwrap()
            .get("violation_known")
            .unwrap();
        assert_eq!((geti(dedup, "k"), geti(dedup, "n")), (1, 2));
        assert_eq!(
            row.get("labels_by_resolution")
                .unwrap()
                .get("ordinal_identity")
                .unwrap()
                .as_i64(),
            Some(2)
        );
    }

    #[test]
    fn tag_and_fw_classification() {
        assert_eq!(tag_source("callsites:3-agree"), Some("callsites"));
        assert_eq!(tag_source("owncode:deref-ptr"), Some("owncode"));
        assert_eq!(tag_source("layers:retdec-analyzer"), Some("retdec"));
        assert_eq!(tag_source("round6:twin-agree"), Some("twin"));
        // Cycle 77 (X2) attribution: grade label and own-body
        // alias reading are not twin transfer; census-twin-slot
        // and A/W-pair are.
        assert_eq!(tag_source("argc-witness:second-twin-tag"), None);
        assert_eq!(
            tag_source("argc-witness:second-twin-body"),
            Some("twin")
        );
        assert_eq!(tag_source("r6:p4:alias-resolved"), Some("owncode"));
        assert_eq!(
            tag_source("layers:final-witness:tailcall-alias-pseudo"),
            Some("owncode")
        );
        assert_eq!(
            tag_source("stub-impl:impl-argc:census-shared-alias"),
            Some("contract")
        );
        assert_eq!(
            tag_source("stub-impl:impl-argc:census-twin-slot"),
            Some("twin")
        );
        assert_eq!(
            tag_source("arg0:string-type-LPSTR-aw-pair"),
            Some("twin")
        );
        let m = parse_mask("owncode").unwrap();
        assert!(fw_rule_masked("tailcall_alias_pseudo", &m));
        assert_eq!(tag_source("debug:pdb-path"), None);
        let m = parse_mask("twin").unwrap();
        assert!(fw_rule_masked("same_name_donor", &m));
        assert!(!fw_rule_masked("stub_variadic", &m));
        let m = parse_mask("final-witness").unwrap();
        assert!(fw_rule_masked("stub_variadic", &m));
    }

    #[test]
    fn composite_provider_sources_and_attribution() {
        // Class masks cover the provider gate's constituents.
        let m = parse_mask("callsites").unwrap();
        assert!(masked(&m, "provider-setup"));
        assert!(!masked(&m, "provider-table"));
        let m = parse_mask("contract").unwrap();
        assert!(masked(&m, "provider-table"));
        assert!(!masked(&m, "provider-setup"));
        // Each half is independently maskable, and masking one
        // half does not mask the class or the other half.
        let m = parse_mask("provider-setup").unwrap();
        assert!(masked(&m, "provider-setup"));
        assert!(!masked(&m, "callsites"));
        assert!(!masked(&m, "provider-table"));
        let m = parse_mask("provider-table").unwrap();
        assert!(masked(&m, "provider-table"));
        assert!(!masked(&m, "contract"));
        // Empty mask masks nothing (behavior preservation).
        let m = parse_mask("").unwrap();
        assert!(!masked(&m, "provider-setup"));
        assert!(!masked(&m, "provider-table"));
        // Setup-tailcall tags are body evidence, not caller.
        assert_eq!(
            tag_source("round12:setup-tailcall:rewrite"),
            Some("owncode")
        );
        assert_eq!(
            tag_source("layers:final-witness:setup-tailcall-target-witness"),
            Some("owncode")
        );
        assert_eq!(
            tag_source("layers:final-witness:gpa-slot-callsite"),
            Some("callsites")
        );
        // Composite fw rules gate on every constituent.
        let m = parse_mask("callsites").unwrap();
        assert!(fw_rule_masked("gpa_slot_callsite", &m));
        assert!(!fw_rule_masked("setup_tailcall_target_witness", &m));
        let m = parse_mask("owncode").unwrap();
        assert!(fw_rule_masked("gpa_slot_callsite", &m));
        assert!(fw_rule_masked("setup_tailcall_target_witness", &m));
        let m = parse_mask("twin").unwrap();
        assert!(fw_rule_masked("setup_tailcall_target_witness", &m));
        assert!(!fw_rule_masked("gpa_slot_callsite", &m));
    }
}
