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
}
