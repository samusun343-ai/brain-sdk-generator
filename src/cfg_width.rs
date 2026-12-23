//! CFG abstract interpretation for 64-bit width facts (cycle 23,
//! R2 / P02 new extraction).
//!
//! Unlike the cycle-10 width-shape census (idiom co-occurrence in a
//! body) and the Q5 tag lattice (adjacent-load treated as width
//! evidence, measured unsound), the facts here come from
//! instruction-level CFG analysis with provenance:
//!
//! - Return pair: every entry->exit CFG path passes a pair
//!   production event for (r0, r1) -- adjacent pair load
//!   `ldr r0,[rn,#k]; ldr r1,[rn,#k+4]`, zero/const pair, or a
//!   move pair from carry-linked accumulator registers -- and no
//!   non-pair write to r1 can follow the last production event on
//!   a path to exit. Kind is attributed only when the production
//!   itself carries it (carry-linked accumulator = int64 shape;
//!   buffer pair load = kind unknown, decided elsewhere or not
//!   at all).
//! - Argument pair: a double-shape idiom (exponent shift/mask/
//!   bias, implicit bit, sign-bit op) whose source register
//!   provenance is the pair's high argument slot, with the low
//!   slot's value also used (arith/cmp/store/call-forward), or a
//!   pair compare whose two sides' provenance is the two argument
//!   pairs. Int64 argument pair: carry chain (adc/sbc/rsc) whose
//!   destination provenance is the high slot.
//!
//! Provenance is a may-analysis over argument-slot origins through
//! moves, ALU ops, shifts and stack spill/reload; calls clobber
//! r0-r3/lr/ip. Facts are census strings; the width gate in
//! infer.rs still requires a second witness. Name semantics are
//! never consulted. ARM only; Thumb abstains (no facts).

use crate::arm::{base_mnemonic, Insn};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Origin {
    Arg(u8),
    Const,
    Call,
    Unknown,
}

type Prov = BTreeSet<Origin>;

fn is_call(ins: &Insn) -> bool {
    matches!(base_mnemonic(&ins.mnemonic), "bl" | "blx")
}
fn is_exit(ins: &Insn) -> bool {
    let b = base_mnemonic(&ins.mnemonic);
    if b == "bx" {
        return true; // return or tail call: function exit either way
    }
    if (b == "pop" || b.starts_with("ldm")) && ins.reglist & (1 << 15) != 0 {
        return true;
    }
    if b == "mov" && ins.rd == Some(15) {
        return true;
    }
    if b == "ldr" && ins.rd == Some(15) {
        return true;
    }
    false
}
fn cond(ins: &Insn) -> bool {
    // cond field 14 = AL; mnemonic suffix check as fallback.
    ins.cond != 14 && base_mnemonic(&ins.mnemonic) != ins.mnemonic
}

/// Registers written by an instruction (approximation sufficient
/// for provenance clobbering; predicated writes are may-writes).
fn writes(ins: &Insn) -> Vec<u8> {
    let b = base_mnemonic(&ins.mnemonic);
    match b {
        "cmp" | "cmn" | "tst" | "teq" | "str" | "strb" | "strh"
        | "push" | "stm" | "stmia" | "stmfd" | "stmdb" | "stmib"
        | "stmda" | "b" | "bx" | "nop" => Vec::new(),
        "bl" | "blx" => vec![0, 1, 2, 3, 12, 14],
        "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmdb" | "ldmib"
        | "ldmda" => (0..16u8)
            .filter(|r| ins.reglist & (1 << r) != 0)
            .collect(),
        "umull" | "smull" | "umlal" | "smlal" => {
            let mut v = Vec::new();
            if let Some(r) = ins.rd {
                v.push(r);
            }
            if let Some(r) = ins.rn {
                v.push(r);
            }
            v
        }
        _ => ins.rd.into_iter().collect(),
    }
}

/// Source registers read (for provenance propagation).
fn reads(ins: &Insn) -> Vec<u8> {
    let mut v = Vec::new();
    let b = base_mnemonic(&ins.mnemonic);
    if matches!(b, "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh") {
        if let Some(r) = ins.rn {
            if r != 15 {
                v.push(r);
            }
        }
        if let Some(r) = ins.rm {
            v.push(r);
        }
        return v;
    }
    if let Some(r) = ins.rn {
        v.push(r);
    }
    if let Some(r) = ins.rm {
        v.push(r);
    }
    if let Some(r) = ins.rs {
        v.push(r);
    }
    v
}

pub fn cfg_width_facts(insns: &[Insn], is_thumb: bool) -> Vec<String> {
    if is_thumb || insns.is_empty() || insns.len() > 2048 {
        return Vec::new();
    }
    let n = insns.len();
    let addr_idx: HashMap<u32, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.addr, i))
        .collect();
    // Successors.
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut exits: Vec<usize> = Vec::new();
    for i in 0..n {
        let ins = &insns[i];
        let b = base_mnemonic(&ins.mnemonic);
        if is_exit(ins) {
            exits.push(i);
            continue;
        }
        if b == "b" {
            if let Some(t) = ins.branch_target {
                if let Some(&j) = addr_idx.get(&t) {
                    succ[i].push(j);
                } else {
                    exits.push(i); // branch out of body: exit-like
                }
            }
            if cond(ins) && i + 1 < n {
                succ[i].push(i + 1);
            }
            continue;
        }
        if i + 1 < n {
            succ[i].push(i + 1);
        } else {
            exits.push(i);
        }
    }
    if exits.is_empty() {
        return Vec::new();
    }
    let exit_set: HashSet<usize> = exits.iter().copied().collect();

    // ---- provenance may-analysis ----
    // State: per-register origin set + stack slot origins keyed by
    // raw [sp,#imm] offset (frame-relative approximation; a slot
    // written with different provenance joins).
    #[derive(Clone, PartialEq)]
    struct State {
        regs: [Prov; 16],
        stack: HashMap<i64, Prov>,
    }
    let mut init = State {
        regs: Default::default(),
        stack: HashMap::new(),
    };
    for r in 0..4u8 {
        init.regs[r as usize].insert(Origin::Arg(r));
    }
    for r in 4..16usize {
        init.regs[r].insert(Origin::Unknown);
    }
    let join = |a: &State, b: &State| -> State {
        let mut regs: [Prov; 16] = Default::default();
        for r in 0..16 {
            regs[r] = a.regs[r].union(&b.regs[r]).copied().collect();
            if regs[r].len() > 6 {
                regs[r] = [Origin::Unknown].into_iter().collect();
            }
        }
        let mut stack = a.stack.clone();
        for (k, v) in &b.stack {
            stack
                .entry(*k)
                .or_default()
                .extend(v.iter().copied());
        }
        State { regs, stack }
    };
    let transfer = |st: &State, ins: &Insn| -> State {
        let mut out = st.clone();
        let b = base_mnemonic(&ins.mnemonic);
        if is_call(ins) {
            for r in [0usize, 1, 2, 3, 12, 14] {
                out.regs[r] = [Origin::Call].into_iter().collect();
            }
            return out;
        }
        // Stack spill: str rd, [sp, #imm]
        if b == "str" && ins.rn == Some(13) && ins.pre_index {
            if let (Some(rd), Some(off)) = (ins.rd, ins.imm) {
                let prov = st.regs[rd as usize].clone();
                out.stack.entry(off).or_default().extend(prov);
            }
            return out;
        }
        let ws = writes(ins);
        if ws.is_empty() {
            return out;
        }
        // Value provenance of the written value.
        let mut val: Prov = BTreeSet::new();
        if b == "ldr" && ins.rn == Some(13) && ins.pre_index {
            if let Some(off) = ins.imm {
                if let Some(p) = st.stack.get(&off) {
                    val = p.clone();
                }
            }
            if val.is_empty() {
                val.insert(Origin::Unknown);
            }
        } else if ins.imm.is_some()
            && matches!(b, "mov" | "mvn")
            && ins.rm.is_none()
        {
            val.insert(Origin::Const);
        } else if matches!(
            b,
            "mov" | "mvn" | "add" | "sub" | "adc" | "sbc" | "rsc"
                | "rsb" | "and" | "orr" | "eor" | "bic" | "lsl" | "lsr"
                | "asr" | "ror" | "mul" | "mla" | "clz"
        ) {
            for r in reads(ins) {
                if r < 16 {
                    val.extend(st.regs[r as usize].iter().copied());
                }
            }
            if val.is_empty() {
                val.insert(Origin::Unknown);
            }
        } else {
            val.insert(Origin::Unknown);
        }
        for w in ws {
            if w < 16 {
                if cond(ins) {
                    // May-write: join with previous provenance.
                    out.regs[w as usize].extend(val.iter().copied());
                } else {
                    out.regs[w as usize] = val.clone();
                }
            }
        }
        out
    };
    let mut in_state: Vec<Option<State>> = vec![None; n];
    in_state[0] = Some(init);
    let mut work: VecDeque<usize> = VecDeque::from([0]);
    let mut steps = 0usize;
    while let Some(i) = work.pop_front() {
        steps += 1;
        if steps > 50_000 {
            break;
        }
        let st = match &in_state[i] {
            Some(s) => s.clone(),
            None => continue,
        };
        let out = transfer(&st, &insns[i]);
        for &j in &succ[i] {
            let joined = match &in_state[j] {
                None => out.clone(),
                Some(cur) => join(cur, &out),
            };
            if in_state[j].as_ref() != Some(&joined) {
                in_state[j] = Some(joined);
                work.push_back(j);
            }
        }
    }
    let prov_at = |i: usize, r: u8| -> Prov {
        in_state[i]
            .as_ref()
            .map(|s| s.regs[r as usize].clone())
            .unwrap_or_default()
    };
    let has_arg = |p: &Prov, a: u8| p.contains(&Origin::Arg(a));

    let mut facts: BTreeSet<String> = BTreeSet::new();

    // ---- argument-pair idiom provenance ----
    // Low-slot use: any insn reading a register whose provenance
    // includes the low arg slot (arith/cmp/store/call setup).
    let mut low_used = [false; 2]; // pairs (0,1), (2,3)
    for i in 0..n {
        let b = base_mnemonic(&insns[i].mnemonic);
        if matches!(b, "mov") && insns[i].imm.is_some() {
            continue;
        }
        for r in reads(&insns[i]) {
            if r >= 16 {
                continue;
            }
            let p = prov_at(i, r);
            if has_arg(&p, 0) {
                low_used[0] = true;
            }
            if has_arg(&p, 2) {
                low_used[1] = true;
            }
        }
        // Store of a low-slot-derived value also counts as use.
        if b.starts_with("str") {
            if let Some(rd) = insns[i].rd {
                let p = prov_at(i, rd);
                if has_arg(&p, 0) {
                    low_used[0] = true;
                }
                if has_arg(&p, 2) {
                    low_used[1] = true;
                }
            }
        }
    }
    for i in 0..n {
        let ins = &insns[i];
        let b = base_mnemonic(&ins.mnemonic);
        // Source provenance for idiom ops: rn (and rm for shifts).
        let src_prov: Prov = reads(ins)
            .into_iter()
            .filter(|r| *r < 16)
            .flat_map(|r| prov_at(i, r).into_iter())
            .collect();
        let imm = ins.imm;
        let shift = ins.shift_imm.map(|v| v as i64);
        let is_fp64_idiom = (b == "lsr" && imm == Some(20))
            || (ins.shift_type == Some(1) && shift == Some(20))
            || (matches!(b, "and" | "tst" | "cmp")
                && matches!(imm, Some(0x7ff) | Some(0x7ff0_0000) | Some(0xf_ffff)))
            || (b == "orr" && imm == Some(0x10_0000))
            || (matches!(b, "add" | "sub" | "cmp") && matches!(imm, Some(0x3ff) | Some(0x3fe)));
        // Sign-bit ops (tst/eor/bic #0x80000000, and #0x7fffffff)
        // are deliberately NOT idioms: measured false positive
        // IsEdPowerOffUrgentMessage (cmp r0,#1; tst r1,#sign)
        // is a scalar flag test, not a double high word.
        if is_fp64_idiom {
            for (pair, hi) in [(0usize, 1u8), (1usize, 3u8)] {
                if has_arg(&src_prov, hi) && low_used[pair] {
                    facts.insert(format!("arg{}-pair-double", pair * 2));
                }
            }
        }
        // Carry chain into high slot: int64 argument pair.
        if matches!(b, "adc" | "sbc" | "rsc") {
            if let Some(rd) = ins.rd {
                let _ = rd;
                for (pair, hi) in [(0usize, 1u8), (1usize, 3u8)] {
                    if has_arg(&src_prov, hi) && low_used[pair] {
                        facts.insert(format!("arg{}-pair-int64", pair * 2));
                    }
                }
            }
        }
    }
    // Pair compare: cmp on high slots then predicated cmp on low
    // slots (either order), provenance = the two argument pairs.
    for i in 0..n.saturating_sub(1) {
        let a = &insns[i];
        let c = &insns[i + 1];
        if base_mnemonic(&a.mnemonic) != "cmp"
            || base_mnemonic(&c.mnemonic) != "cmp"
            || !cond(c)
        {
            continue;
        }
        let prov_of = |ins: &Insn, idx: usize| -> (Prov, Prov) {
            (
                ins.rn.map(|r| prov_at(idx, r)).unwrap_or_default(),
                ins.rm.map(|r| prov_at(idx, r)).unwrap_or_default(),
            )
        };
        let (a1, a2) = prov_of(a, i);
        let (c1, c2) = prov_of(c, i + 1);
        let hi_pair = (has_arg(&a1, 1) && has_arg(&a2, 3))
            || (has_arg(&a1, 3) && has_arg(&a2, 1));
        let lo_pair = (has_arg(&c1, 0) && has_arg(&c2, 2))
            || (has_arg(&c1, 2) && has_arg(&c2, 0));
        if hi_pair && lo_pair {
            // 64-bit compare of both pairs; kind decided by the
            // gate's other witness / flow, recorded neutrally.
            facts.insert("arg0-pair-cmp64".into());
            facts.insert("arg2-pair-cmp64".into());
        }
    }

    // ---- return pair production ----
    // Carry-linked registers: dest of adc/sbc/rsc, or umull pair.
    let mut carry_regs: HashSet<u8> = HashSet::new();
    let mut carry_gen_regs: HashSet<u8> = HashSet::new();
    for ins in insns {
        let b = base_mnemonic(&ins.mnemonic);
        if matches!(b, "adds" | "subs" | "rsbs")
            || ins.mnemonic.ends_with('s')
                && matches!(b, "add" | "sub" | "rsb")
        {
            if let Some(rd) = ins.rd {
                carry_gen_regs.insert(rd);
            }
        }
        if matches!(b, "adc" | "sbc" | "rsc") {
            if let Some(rd) = ins.rd {
                carry_regs.insert(rd);
            }
        }
        if matches!(b, "umull" | "smull" | "umlal" | "smlal") {
            if let Some(rd) = ins.rd {
                carry_regs.insert(rd);
            }
            if let Some(rn) = ins.rn {
                carry_regs.insert(rn);
            }
        }
    }
    // Production events: insn index -> kind ("buffer"|"const"|"carry")
    let mut events: HashMap<usize, &'static str> = HashMap::new();
    for i in 0..n {
        let ins = &insns[i];
        let b = base_mnemonic(&ins.mnemonic);
        // Adjacent pair load into r0/r1 (either order within 3).
        if b == "ldr" && matches!(ins.rd, Some(0) | Some(1)) {
            for j in i + 1..(i + 4).min(n) {
                let o = &insns[j];
                if base_mnemonic(&o.mnemonic) == "ldr"
                    && matches!(o.rd, Some(0) | Some(1))
                    && o.rd != ins.rd
                    && o.rn == ins.rn
                    && ins.rn.is_some()
                    && ins.rn != Some(15)
                {
                    let (lo, hi) = if ins.rd == Some(0) {
                        (ins.imm, o.imm)
                    } else {
                        (o.imm, ins.imm)
                    };
                    if let (Some(l), Some(h)) = (lo, hi) {
                        if h == l + 4 {
                            events.insert(j, "buffer");
                        }
                    }
                }
            }
        }
        // Const pair: mov r0,#c / mov r1,#c' within 3.
        if b == "mov" && matches!(ins.rd, Some(0) | Some(1)) && ins.imm.is_some() {
            for j in i + 1..(i + 4).min(n) {
                let o = &insns[j];
                if base_mnemonic(&o.mnemonic) == "mov"
                    && matches!(o.rd, Some(0) | Some(1))
                    && o.rd != ins.rd
                    && o.imm.is_some()
                {
                    events.insert(j, "const");
                }
            }
        }
        // Carry-linked move pair: mov r0,ra / mov r1,rb, both
        // sources carry-linked (or one carry + sign-extend).
        if b == "mov" && matches!(ins.rd, Some(0) | Some(1)) {
            if let Some(ra) = ins.rm {
                for j in i + 1..(i + 4).min(n) {
                    let o = &insns[j];
                    if base_mnemonic(&o.mnemonic) == "mov"
                        && matches!(o.rd, Some(0) | Some(1))
                        && o.rd != ins.rd
                    {
                        if let Some(rb) = o.rm {
                            let sign_ext = o.shift_type == Some(2)
                                && o.shift_imm == Some(31);
                            if (carry_regs.contains(&ra)
                                && carry_regs.contains(&rb))
                                || (carry_regs.contains(&rb)
                                    && carry_gen_regs.contains(&ra))
                                || sign_ext
                            {
                                events.insert(j, "carry");
                            }
                        }
                    }
                }
            }
        }
    }
    if !events.is_empty() {
        // (a) every entry->exit path passes an event: with event
        // nodes removed, no exit reachable from entry.
        let reachable_without = |blocked: &HashSet<usize>,
                                 starts: &[usize],
                                 graph: &Vec<Vec<usize>>|
         -> HashSet<usize> {
            let mut seen: HashSet<usize> = HashSet::new();
            let mut stack: Vec<usize> = starts.to_vec();
            while let Some(i) = stack.pop() {
                if blocked.contains(&i) || !seen.insert(i) {
                    continue;
                }
                for &j in &graph[i] {
                    stack.push(j);
                }
            }
            seen
        };
        let event_set: HashSet<usize> = events.keys().copied().collect();
        let reach = reachable_without(&event_set, &[0], &succ);
        let all_paths_event = exits.iter().all(|e| !reach.contains(e));
        if all_paths_event {
            // (b) no non-pair r1 write after the last event:
            // from any event, following paths that avoid other
            // events, a non-pair r1 write that can reach exit
            // (avoiding events) falsifies.
            let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
            for i in 0..n {
                for &j in &succ[i] {
                    pred[j].push(i);
                }
            }
            let can_reach_exit =
                reachable_without(&event_set, &exits, &pred);
            let mut bad = false;
            for &e in &event_set {
                // successors of e avoiding events
                let starts: Vec<usize> = succ[e].clone();
                let seen = reachable_without(&event_set, &starts, &succ);
                for i in seen {
                    if can_reach_exit.contains(&i)
                        && writes(&insns[i]).contains(&1)
                        && !is_call(&insns[i])
                    {
                        bad = true;
                    }
                }
            }
            if !bad {
                facts.insert("ret-pair".into());
                let kinds: HashSet<&str> =
                    events.values().copied().collect();
                if kinds.iter().all(|k| *k == "carry" || *k == "const")
                    && kinds.contains("carry")
                {
                    facts.insert("ret-pair-int64".into());
                }
                if kinds.contains("buffer") {
                    facts.insert("ret-pair-buffer".into());
                }
            }
        }
    }
    facts.into_iter().collect()
}

/// Body pair-production facts (cycle 115, P77 record-only).
///
/// The existing `ret-pair` production events in
/// `cfg_width_facts` (adjacent pair load, const pair,
/// carry-linked move pair) miss bodies that assemble the
/// return pair themselves: a helper result saved into a
/// callee-saved register pair and moved back, an `ldm` pair
/// load, a spill pair stored to the own frame and reloaded,
/// one half kept from a call while the other half is computed,
/// or a sign-bit flip of the high half with the low half
/// passed through.  This extractor records those production
/// event classes under the same all-paths condition as
/// `ret-pair` -- every entry->exit CFG path passes a
/// production event, and after the last event on a path to
/// exit r1 is not written and no call intervenes (stricter
/// than the existing condition, which exempts calls) -- plus
/// a half-modify variant that tolerates sign-bit adjustment of r1
/// after the event, and diagnostic classes naming why an
/// event present in the body did not become a fact
/// (not-all-paths / r1-write-after / call-after).
///
/// Every class except carry is kind-neutral: a buffer/ldm
/// pair load is also a 64-bit struct field or two-word load,
/// and a move pair can assemble two unrelated words.  The
/// facts are therefore width witnesses only; kind and the
/// second witness are decided elsewhere, and no type
/// decision reads this record yet.  New classes require
/// unconditional instructions; predicated move pairs are
/// diagnostics only.  ARM only; Thumb abstains.
pub fn ret_pair_production_facts(
    insns: &[Insn],
    is_thumb: bool,
) -> Vec<String> {
    if is_thumb || insns.is_empty() || insns.len() > 2048 {
        return Vec::new();
    }
    let n = insns.len();
    let addr_idx: HashMap<u32, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.addr, i))
        .collect();
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut exits: Vec<usize> = Vec::new();
    for i in 0..n {
        let ins = &insns[i];
        let b = base_mnemonic(&ins.mnemonic);
        if is_exit(ins) {
            exits.push(i);
            continue;
        }
        if b == "b" {
            if let Some(t) = ins.branch_target {
                if let Some(&j) = addr_idx.get(&t) {
                    succ[i].push(j);
                } else {
                    exits.push(i);
                }
            }
            if cond(ins) && i + 1 < n {
                succ[i].push(i + 1);
            }
            continue;
        }
        if i + 1 < n {
            succ[i].push(i + 1);
        } else {
            exits.push(i);
        }
    }
    if exits.is_empty() {
        return Vec::new();
    }
    let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
    for i in 0..n {
        for &j in &succ[i] {
            pred[j].push(i);
        }
    }
    let reachable_without = |blocked: &HashSet<usize>,
                             starts: &[usize],
                             graph: &Vec<Vec<usize>>|
     -> HashSet<usize> {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut stack: Vec<usize> = starts.to_vec();
        while let Some(i) = stack.pop() {
            if blocked.contains(&i) || !seen.insert(i) {
                continue;
            }
            for &j in &graph[i] {
                stack.push(j);
            }
        }
        seen
    };

    // Carry-linked registers, as in cfg_width_facts.
    let mut carry_regs: HashSet<u8> = HashSet::new();
    let mut carry_gen_regs: HashSet<u8> = HashSet::new();
    for ins in insns {
        let b = base_mnemonic(&ins.mnemonic);
        if matches!(b, "adds" | "subs" | "rsbs")
            || ins.mnemonic.ends_with('s')
                && matches!(b, "add" | "sub" | "rsb")
        {
            if let Some(rd) = ins.rd {
                carry_gen_regs.insert(rd);
            }
        }
        if matches!(b, "adc" | "sbc" | "rsc") {
            if let Some(rd) = ins.rd {
                carry_regs.insert(rd);
            }
        }
        if matches!(b, "umull" | "smull" | "umlal" | "smlal") {
            if let Some(rd) = ins.rd {
                carry_regs.insert(rd);
            }
            if let Some(rn) = ins.rn {
                carry_regs.insert(rn);
            }
        }
    }

    let plain_mov_src = |ins: &Insn| -> Option<u8> {
        if base_mnemonic(&ins.mnemonic) != "mov" || ins.imm.is_some() {
            return None;
        }
        if ins.shift_type.is_some()
            && !(ins.shift_type == Some(0) && ins.shift_imm == Some(0))
        {
            return None;
        }
        ins.rm
    };
    let is_signflip_hi = |ins: &Insn| -> bool {
        let b = base_mnemonic(&ins.mnemonic);
        ins.rd == Some(1)
            && ins.rn == Some(1)
            && ((matches!(b, "eor" | "bic")
                && ins.imm == Some(0x8000_0000))
                || (b == "and" && ins.imm == Some(0x7fff_ffff)))
    };

    // May-provenance snapshots for move-pair-callsave: before
    // each instruction, which register each register was last
    // plain-moved from (None after any other write; calls
    // clobber r0-r3/ip/lr).
    let mut mov_src_before: Vec<[Option<u8>; 16]> = Vec::with_capacity(n);
    {
        let mut cur: [Option<u8>; 16] = [None; 16];
        for ins in insns {
            mov_src_before.push(cur);
            if is_call(ins) {
                for r in [0usize, 1, 2, 3, 12, 14] {
                    cur[r] = None;
                }
                continue;
            }
            for w in writes(ins) {
                if w < 16 {
                    cur[w as usize] = None;
                }
            }
            if let (Some(rd), Some(src)) = (ins.rd, plain_mov_src(ins)) {
                if rd < 16 && !cond(ins) {
                    cur[rd as usize] = Some(src);
                }
            }
        }
    }

    // Adjacent pair stores to the own frame, for spill-pair:
    // (slot offset k, completion index) of str r0,[sp,#k] +
    // str r1,[sp,#k+4] within distance 3, either order.
    let mut pair_stores: Vec<(i64, usize)> = Vec::new();
    for i in 0..n {
        let ins = &insns[i];
        if base_mnemonic(&ins.mnemonic) != "str"
            || ins.rn != Some(13)
            || !ins.pre_index
            || ins.writeback
            || !matches!(ins.rd, Some(0) | Some(1))
        {
            continue;
        }
        for j in i + 1..(i + 4).min(n) {
            let o = &insns[j];
            if base_mnemonic(&o.mnemonic) == "str"
                && o.rn == Some(13)
                && o.pre_index
                && !o.writeback
                && matches!(o.rd, Some(0) | Some(1))
                && o.rd != ins.rd
            {
                let (lo, hi) = if ins.rd == Some(0) {
                    (ins.imm, o.imm)
                } else {
                    (o.imm, ins.imm)
                };
                if let (Some(l), Some(h)) = (lo, hi) {
                    if h == l + 4 {
                        pair_stores.push((l, j));
                    }
                }
            }
        }
    }

    // Event classes: name -> event node indices.  The first
    // three replicate the existing ret-pair events (including
    // their predicated-write handling) so the union condition
    // can mix old and new classes across branches; the rest
    // are the cycle-115 classes and require unconditional
    // instructions.
    let mut events: Vec<(&'static str, HashSet<usize>)> = Vec::new();
    let mut add = |name: &'static str, idx: usize,
                   events: &mut Vec<(&'static str, HashSet<usize>)>| {
        match events.iter_mut().find(|(nm, _)| *nm == name) {
            Some((_, set)) => {
                set.insert(idx);
            }
            None => events.push((name, [idx].into_iter().collect())),
        }
    };
    let mut pred_move_pair = false;
    for i in 0..n {
        let ins = &insns[i];
        let b = base_mnemonic(&ins.mnemonic);
        // Pair loads (buffer / buffer-wide / spill-pair).
        if b == "ldr" && matches!(ins.rd, Some(0) | Some(1)) {
            for j in i + 1..(i + 7).min(n) {
                let o = &insns[j];
                if base_mnemonic(&o.mnemonic) != "ldr"
                    || !matches!(o.rd, Some(0) | Some(1))
                    || o.rd == ins.rd
                    || o.rn != ins.rn
                    || ins.rn.is_none()
                    || ins.rn == Some(15)
                {
                    continue;
                }
                let (lo, hi) = if ins.rd == Some(0) {
                    (ins.imm, o.imm)
                } else {
                    (o.imm, ins.imm)
                };
                let (Some(l), Some(h)) = (lo, hi) else {
                    continue;
                };
                if h != l + 4 {
                    continue;
                }
                if j - i <= 3 {
                    add("buffer", j, &mut events);
                    if ins.rn == Some(13)
                        && ins.pre_index
                        && o.pre_index
                        && pair_stores
                            .iter()
                            .any(|(k, done)| *k == l && *done < i)
                    {
                        add("spill-pair", j, &mut events);
                    }
                } else {
                    add("buffer-wide", j, &mut events);
                }
            }
        }
        // Const pair (existing definition).
        if b == "mov" && matches!(ins.rd, Some(0) | Some(1)) && ins.imm.is_some() {
            for j in i + 1..(i + 4).min(n) {
                let o = &insns[j];
                if base_mnemonic(&o.mnemonic) == "mov"
                    && matches!(o.rd, Some(0) | Some(1))
                    && o.rd != ins.rd
                    && o.imm.is_some()
                {
                    add("const", j, &mut events);
                }
            }
        }
        // Move pairs: carry (existing) and move-pair (new).
        if b == "mov" && matches!(ins.rd, Some(0) | Some(1)) {
            if let Some(ra) = ins.rm {
                for j in i + 1..(i + 4).min(n) {
                    let o = &insns[j];
                    if base_mnemonic(&o.mnemonic) != "mov"
                        || !matches!(o.rd, Some(0) | Some(1))
                        || o.rd == ins.rd
                    {
                        continue;
                    }
                    let Some(rb) = o.rm else { continue };
                    let sign_ext = o.shift_type == Some(2)
                        && o.shift_imm == Some(31);
                    if (carry_regs.contains(&ra)
                        && carry_regs.contains(&rb))
                        || (carry_regs.contains(&rb)
                            && carry_gen_regs.contains(&ra))
                        || sign_ext
                    {
                        add("carry", j, &mut events);
                    }
                    // New move-pair: plain moves from two
                    // distinct non-pair registers.
                    let (lo_src, hi_src) = if ins.rd == Some(0) {
                        (plain_mov_src(ins), plain_mov_src(o))
                    } else {
                        (plain_mov_src(o), plain_mov_src(ins))
                    };
                    if let (Some(lo), Some(hi)) = (lo_src, hi_src) {
                        if lo != hi
                            && !matches!(lo, 0 | 1 | 13 | 15)
                            && !matches!(hi, 0 | 1 | 13 | 15)
                        {
                            if cond(ins) || cond(o) {
                                pred_move_pair = true;
                            } else {
                                add("move-pair", j, &mut events);
                                let snap = &mov_src_before[j];
                                if snap[lo as usize] == Some(0)
                                    && snap[hi as usize] == Some(1)
                                {
                                    add(
                                        "move-pair-callsave",
                                        j,
                                        &mut events,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        // Ldm pair loads (new).  Pop is restore/return, not
        // production, and stays out.
        if b.starts_with("ldm") && !cond(ins) {
            let has01 = ins.reglist & 0b11 == 0b11;
            let has_pc = ins.reglist & (1 << 15) != 0;
            if has01 && !has_pc {
                if ins.reglist == 0b11 {
                    if ins.rn == Some(13) {
                        add("ldm-sp-pair", i, &mut events);
                    } else if ins.rn.is_some() && ins.rn != Some(15) {
                        add("ldm-pair", i, &mut events);
                    }
                } else {
                    add("ldm-pair-superset", i, &mut events);
                }
            }
        }
        // Sign-flip of the high half (new).
        if is_signflip_hi(ins) && !cond(ins) {
            add("signflip-hi", i, &mut events);
        }
        // Call-half assembly (new): within 6 instructions
        // after an unconditional call, one half is written
        // and the other half is untouched in the window.
        if is_call(ins) && !cond(ins) {
            for j in i + 1..(i + 7).min(n) {
                let o = &insns[j];
                if is_call(o) {
                    break;
                }
                let ob = base_mnemonic(&o.mnemonic);
                if cond(o)
                    || matches!(
                        ob,
                        "pop" | "ldm" | "ldmia" | "ldmfd" | "ldmdb"
                            | "ldmib" | "ldmda" | "push" | "stm"
                            | "stmia" | "stmfd" | "stmdb" | "stmib"
                            | "stmda"
                    )
                {
                    continue;
                }
                let ws = writes(o);
                let w0 = ws.contains(&0);
                let w1 = ws.contains(&1);
                if w0 == w1 {
                    continue;
                }
                let other = if w1 { 0u8 } else { 1u8 };
                let other_written = (i + 1..=j).any(|k| {
                    writes(&insns[k]).contains(&other)
                });
                if !other_written {
                    add(
                        if w1 { "call-half-hi" } else { "call-half-lo" },
                        j,
                        &mut events,
                    );
                }
            }
        }
    }

    const OLD: [&str; 3] = ["buffer", "const", "carry"];
    let mut facts: BTreeSet<String> = BTreeSet::new();
    if pred_move_pair {
        facts.insert("diag-pred-move-pair".into());
    }
    // Evaluate one event set: (all_paths, strict_ok,
    // halfmodify_ok, fail_reason) where fail_reason names the
    // first blocking class when all_paths holds but strict
    // fails.
    let evaluate = |event_set: &HashSet<usize>| -> (bool, bool, bool, &'static str) {
        if event_set.is_empty() {
            return (false, false, false, "no-event");
        }
        let reach = reachable_without(event_set, &[0], &succ);
        if exits.iter().any(|e| reach.contains(e)) {
            return (false, false, false, "not-all-paths");
        }
        let can_reach_exit =
            reachable_without(event_set, &exits, &pred);
        let mut bad_r1 = false;
        let mut bad_call = false;
        let mut bad_r1_relaxed = false;
        for &e in event_set {
            let seen =
                reachable_without(event_set, &succ[e], &succ);
            for i in seen {
                if !can_reach_exit.contains(&i) {
                    continue;
                }
                if is_call(&insns[i]) {
                    bad_call = true;
                } else if writes(&insns[i]).contains(&1) {
                    bad_r1 = true;
                    if !is_signflip_hi(&insns[i]) {
                        bad_r1_relaxed = true;
                    }
                }
            }
        }
        let strict = !bad_r1 && !bad_call;
        let relaxed = !bad_r1_relaxed && !bad_call;
        let reason = if bad_call {
            "call-after"
        } else if bad_r1 {
            "r1-write-after"
        } else {
            ""
        };
        (true, strict, relaxed, reason)
    };

    let mut new_union: HashSet<usize> = HashSet::new();
    let mut all_union: HashSet<usize> = HashSet::new();
    for (name, set) in &events {
        all_union.extend(set.iter().copied());
        if !OLD.contains(name) {
            new_union.extend(set.iter().copied());
        }
        facts.insert(format!("diag-event-{name}"));
        let (all_paths, strict, relaxed, reason) = evaluate(set);
        if strict {
            facts.insert(format!("ret-prod-{name}"));
        } else if all_paths {
            facts.insert(format!("diag-{reason}-{name}"));
        } else {
            facts.insert(format!("diag-not-all-paths-{name}"));
        }
        if relaxed {
            facts.insert(format!("ret-prod-{name}-halfmodify"));
        }
    }
    for (label, set) in
        [("any-new", &new_union), ("any-all", &all_union)]
    {
        let (all_paths, strict, relaxed, reason) = evaluate(set);
        if strict {
            facts.insert(format!("ret-prod-{label}"));
        } else if all_paths && !set.is_empty() {
            facts.insert(format!("diag-{reason}-{label}"));
        } else if !set.is_empty() {
            facts.insert(format!("diag-not-all-paths-{label}"));
        }
        if relaxed {
            facts.insert(format!("ret-prod-{label}-halfmodify"));
        }
    }
    facts.into_iter().collect()
}

/// Return-passthrough call targets (cycle 113, P76): the set of
/// immediate call target VAs `T` such that this body returns
/// `T`'s result pair unchanged -- every entry->exit CFG path
/// passes a call to `T`, and after the last such call on a path
/// neither r0 nor r1 is written before exit (a predicated write
/// counts as a write; a later call to anything else writes
/// r0-r3 and therefore falsifies).  This is the provenance
/// condition under which a callee's return-pair width shape may
/// be attributed to the wrapper; without it, callee body shape
/// says nothing about the wrapper's return slot.  ARM only;
/// Thumb abstains (empty set), as in `cfg_width_facts`.
pub fn ret_passthrough_targets(
    insns: &[Insn],
    is_thumb: bool,
) -> std::collections::BTreeSet<u32> {
    let mut out = std::collections::BTreeSet::new();
    if is_thumb || insns.is_empty() || insns.len() > 2048 {
        return out;
    }
    let n = insns.len();
    let addr_idx: HashMap<u32, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.addr, i))
        .collect();
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut exits: Vec<usize> = Vec::new();
    for i in 0..n {
        let ins = &insns[i];
        let b = base_mnemonic(&ins.mnemonic);
        if is_exit(ins) {
            exits.push(i);
            continue;
        }
        if b == "b" {
            if let Some(t) = ins.branch_target {
                if let Some(&j) = addr_idx.get(&t) {
                    succ[i].push(j);
                } else {
                    exits.push(i);
                }
            }
            if cond(ins) && i + 1 < n {
                succ[i].push(i + 1);
            }
            continue;
        }
        if i + 1 < n {
            succ[i].push(i + 1);
        } else {
            exits.push(i);
        }
    }
    if exits.is_empty() {
        return out;
    }
    // Distinct immediate call targets.
    let mut targets: std::collections::BTreeSet<u32> =
        std::collections::BTreeSet::new();
    for ins in insns {
        if is_call(ins) {
            if let Some(t) = ins.branch_target {
                targets.insert(t & !1);
            }
        }
    }
    let reachable_without = |blocked: &HashSet<usize>,
                             starts: &[usize],
                             graph: &Vec<Vec<usize>>|
     -> HashSet<usize> {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut stack: Vec<usize> = starts.to_vec();
        while let Some(i) = stack.pop() {
            if blocked.contains(&i) || !seen.insert(i) {
                continue;
            }
            for &j in &graph[i] {
                stack.push(j);
            }
        }
        seen
    };
    let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
    for i in 0..n {
        for &j in &succ[i] {
            pred[j].push(i);
        }
    }
    for t in targets {
        let call_nodes: HashSet<usize> = insns
            .iter()
            .enumerate()
            .filter(|(_, ins)| {
                // A predicated call may not execute, so it
                // cannot establish the returned pair.
                is_call(ins)
                    && !cond(ins)
                    && ins.branch_target.map(|v| v & !1) == Some(t)
            })
            .map(|(i, _)| i)
            .collect();
        if call_nodes.is_empty() {
            continue;
        }
        // (a) every entry->exit path passes a call to t.
        let reach = reachable_without(&call_nodes, &[0], &succ);
        if exits.iter().any(|e| reach.contains(e)) {
            continue;
        }
        // (b) no r0/r1 write after the last call to t on a path
        // to exit (avoiding further calls to t, which would
        // re-establish the pair).
        let can_reach_exit =
            reachable_without(&call_nodes, &exits, &pred);
        let mut bad = false;
        for &c in &call_nodes {
            let seen =
                reachable_without(&call_nodes, &succ[c], &succ);
            for i in seen {
                if can_reach_exit.contains(&i) {
                    let ws = writes(&insns[i]);
                    if ws.contains(&0) || ws.contains(&1) {
                        bad = true;
                    }
                }
            }
        }
        if !bad {
            out.insert(t);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm::disasm_arm;

    fn facts(words: &[u32]) -> Vec<String> {
        let mut code = Vec::new();
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let insns = disasm_arm(&code, 0x10000);
        cfg_width_facts(&insns, false)
    }

    #[test]
    fn thumb_abstains() {
        assert!(cfg_width_facts(&[], true).is_empty());
    }

    #[test]
    fn const_pair_return() {
        // mov r0,#0 ; mov r1,#0 ; bx lr
        let f = facts(&[0xe3a00000, 0xe3a01000, 0xe12fff1e]);
        assert!(f.contains(&"ret-pair".to_string()), "{f:?}");
    }

    #[test]
    fn single_return_no_pair() {
        // mov r0,#1 ; bx lr
        let f = facts(&[0xe3a00001, 0xe12fff1e]);
        assert!(!f.contains(&"ret-pair".to_string()), "{f:?}");
    }

    fn passthrough(words: &[u32]) -> std::collections::BTreeSet<u32> {
        let mut code = Vec::new();
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let insns = disasm_arm(&code, 0x10000);
        ret_passthrough_targets(&insns, false)
    }

    #[test]
    fn ret_passthrough_simple_wrapper() {
        // bl 0x10020 ; bx lr
        let s = passthrough(&[0xeb000006, 0xe12fff1e]);
        assert!(s.contains(&0x10020), "{s:?}");
    }

    #[test]
    fn ret_passthrough_r1_write_falsifies() {
        // bl 0x10020 ; mov r1,#0 ; bx lr
        let s = passthrough(&[0xeb000006, 0xe3a01000, 0xe12fff1e]);
        assert!(!s.contains(&0x10020), "{s:?}");
    }

    #[test]
    fn ret_passthrough_early_return_falsifies() {
        // cmp r0,#0 ; bxeq lr ; bl 0x10028 ; bx lr
        let s = passthrough(&[
            0xe3500000, 0x012fff1e, 0xeb000006, 0xe12fff1e,
        ]);
        assert!(s.is_empty(), "{s:?}");
    }

    #[test]
    fn ret_passthrough_pop_restore_ok() {
        // push {r4,lr} ; bl 0x10024 ; pop {r4,pc}
        let s = passthrough(&[0xe92d4010, 0xeb000006, 0xe8bd8010]);
        assert!(s.contains(&0x10024), "{s:?}");
    }

    fn prod(words: &[u32]) -> Vec<String> {
        let mut code = Vec::new();
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let insns = disasm_arm(&code, 0x10000);
        ret_pair_production_facts(&insns, false)
    }

    #[test]
    fn prod_move_pair() {
        // mov r0,r4 ; mov r1,r5 ; bx lr
        let f = prod(&[0xe1a00004, 0xe1a01005, 0xe12fff1e]);
        assert!(f.contains(&"ret-prod-move-pair".to_string()), "{f:?}");
        assert!(f.contains(&"ret-prod-any-new".to_string()), "{f:?}");
    }

    #[test]
    fn prod_move_pair_callsave() {
        // bl 0x10024 ; mov r4,r0 ; mov r5,r1 ;
        // mov r0,r4 ; mov r1,r5 ; bx lr
        let f = prod(&[
            0xeb000006, 0xe1a04000, 0xe1a05001, 0xe1a00004,
            0xe1a01005, 0xe12fff1e,
        ]);
        assert!(
            f.contains(&"ret-prod-move-pair-callsave".to_string()),
            "{f:?}"
        );
    }

    #[test]
    fn prod_single_return_no_fact() {
        // mov r0,#1 ; bx lr
        let f = prod(&[0xe3a00001, 0xe12fff1e]);
        assert!(
            !f.iter().any(|x| x.starts_with("ret-prod-")),
            "{f:?}"
        );
    }

    #[test]
    fn prod_early_return_not_all_paths() {
        // cmp r0,#0 ; bxeq lr ; mov r0,r4 ; mov r1,r5 ; bx lr
        let f = prod(&[
            0xe3500000, 0x012fff1e, 0xe1a00004, 0xe1a01005,
            0xe12fff1e,
        ]);
        assert!(
            f.contains(&"diag-not-all-paths-move-pair".to_string()),
            "{f:?}"
        );
        assert!(
            !f.contains(&"ret-prod-move-pair".to_string()),
            "{f:?}"
        );
    }

    #[test]
    fn prod_ldm_pair_and_sp() {
        // ldm r2,{r0,r1} ; bx lr
        let f = prod(&[0xe8920003, 0xe12fff1e]);
        assert!(f.contains(&"ret-prod-ldm-pair".to_string()), "{f:?}");
        // ldm sp,{r0,r1} ; bx lr
        let f = prod(&[0xe89d0003, 0xe12fff1e]);
        assert!(
            f.contains(&"ret-prod-ldm-sp-pair".to_string()),
            "{f:?}"
        );
    }

    #[test]
    fn prod_spill_pair() {
        // str r0,[sp,#0] ; str r1,[sp,#4] ;
        // ldr r0,[sp,#0] ; ldr r1,[sp,#4] ; bx lr
        let f = prod(&[
            0xe58d0000, 0xe58d1004, 0xe59d0000, 0xe59d1004,
            0xe12fff1e,
        ]);
        assert!(
            f.contains(&"ret-prod-spill-pair".to_string()),
            "{f:?}"
        );
        assert!(f.contains(&"ret-prod-buffer".to_string()), "{f:?}");
    }

    #[test]
    fn prod_buffer_wide() {
        // ldr r0,[r2,#0] ; mov r3,r3 x3 ; ldr r1,[r2,#4] ; bx lr
        let f = prod(&[
            0xe5920000, 0xe1a03003, 0xe1a03003, 0xe1a03003,
            0xe5921004, 0xe12fff1e,
        ]);
        assert!(
            f.contains(&"ret-prod-buffer-wide".to_string()),
            "{f:?}"
        );
    }

    #[test]
    fn prod_signflip_halfmodify() {
        // mov r0,r4 ; mov r1,r5 ; eor r1,r1,#0x80000000 ; bx lr
        let f = prod(&[
            0xe1a00004, 0xe1a01005, 0xe2211102, 0xe12fff1e,
        ]);
        assert!(
            f.contains(&"ret-prod-signflip-hi".to_string()),
            "{f:?}"
        );
        assert!(
            f.contains(
                &"ret-prod-move-pair-halfmodify".to_string()
            ),
            "{f:?}"
        );
        assert!(
            !f.contains(&"ret-prod-move-pair".to_string()),
            "{f:?}"
        );
    }

    #[test]
    fn prod_call_half_hi() {
        // bl 0x1001c ; mov r1,r4 ; bx lr
        let f = prod(&[0xeb000004, 0xe1a01004, 0xe12fff1e]);
        assert!(
            f.contains(&"ret-prod-call-half-hi".to_string()),
            "{f:?}"
        );
    }

    #[test]
    fn prod_call_after_falsifies() {
        // mov r0,r4 ; mov r1,r5 ; bl 0x10020 ; bx lr
        let f = prod(&[
            0xe1a00004, 0xe1a01005, 0xeb000004, 0xe12fff1e,
        ]);
        assert!(
            f.contains(&"diag-call-after-move-pair".to_string()),
            "{f:?}"
        );
        assert!(
            !f.contains(&"ret-prod-move-pair".to_string()),
            "{f:?}"
        );
    }
}
