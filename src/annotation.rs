//! Observed-only header annotations (cycle 320 / AQ9 / P156,
//! cycle 335 / AR10 / P168, cycle 350 / AS11 / P180,
//! cycle 363 / AT10 / P190, cycle 364 / AT11 / P191,
//! cycle 365 / AT12 / P192).
//!
//! Seven display-only annotation families, detected by general
//! shape mechanisms over the image bytes (no function- or
//! module-name dependence) and connected only to header
//! comments and manifest counts.  Nothing here feeds type,
//! argc or ordinal decisions, and the annotations are not
//! evidence votes for the signatures they sit above.
//!
//! - Argument domain (cycle 298 census definition): a generic
//!   DWORD argument (positions 0..3, no const-shape tag, not
//!   in a stream-driver module) whose function body compares
//!   it against >=3 distinct small values with >=2 eq/ne
//!   associated branches (compare-chain, span <=64), or
//!   bounds-checks it unsigned against <=64 with no
//!   compare-chain/jump-table shape on the slot.  The claim
//!   is the observation only: not a closed value set, not an
//!   enum/flags/count claim, and protocol-dispatch shapes
//!   outside the stream-driver classification are not
//!   separated.  The compare/bound shape family is the same
//!   evidence family production already consumes as scalar
//!   use, so this is a semi-circular restatement in detail,
//!   never an independent vote.
//! - Data observed (cycle 299 census definition): a data
//!   export whose head initial-value class is determinate
//!   (code/data/string pointer, string array, zero head, or
//!   small-number head) and which has no exact vtable size,
//!   annotated with that class plus the observed reference
//!   shape (acquisition/deref sweep over all modules).  The
//!   initial bytes are a region property (a zero/small-value
//!   area; a shifted window classifies almost as often), the
//!   runtime value may be rewritten, and no scalar/array/
//!   struct type is claimed.  The reference-width side is the
//!   same evidence family as the earlier data reference
//!   census, restated, not an independent vote.
//! - Return negative-code (cycle 313 census definition): a
//!   DWORD-return function whose body, under conservative CFG
//!   constant-set abstract interpretation, returns one of a
//!   few distinct constant values at every reachable return
//!   point, all zero or negative with a value below -1, and
//!   no literal-sourced return constant.  The claim is the
//!   observation only: not a signed status-code type, no
//!   per-value meaning, no closure over unexercised or
//!   indirectly reached paths.  {0,1} closed sets (production
//!   boolish coverage) and the small-enum class are not
//!   annotated.  The return-constant shape family overlaps
//!   production return-point tracking, so this is a
//!   semi-circular restatement in detail, never an
//!   independent vote.
//! - Argument direction (cycle 332 census definition): a
//!   generic LPVOID/opaque argument (positions 0..3) whose
//!   function body, under conservative origin tracking with
//!   an escape closure (call-arg / store-value / return /
//!   callback / unknown), is observed reading through the
//!   argument at >=2 deref sites with no write or escape
//!   observed (read-only), or writing through it with no
//!   read or escape observed (write-only).  The claim is
//!   the observation only: not a const or out-parameter
//!   claim, and aliasing or interprocedural accesses are
//!   not excluded.  Production already records deref
//!   direction for opaque sizing, scalar-pointer typing
//!   and string-const suppression, so this is a
//!   semi-circular restatement in detail (the escape
//!   closure is the new part), never an independent vote.
//! - Argument loop-count (cycle 344 census definition): a
//!   generic DWORD argument (positions 0..3, non-variadic)
//!   whose origin register is decremented in place by one
//!   (`subs rn,rn,#1`) with a conditional backward branch
//!   within the next two instructions, under conservative
//!   origin tracking (mov copy only; stack/arithmetic routes
//!   untracked, linear sweep).  The claim is the observation
//!   only: not a count/length type claim, element-count vs
//!   byte-count/remaining-amount uses are not separated, and
//!   an intervening instruction may overwrite the flags.
//!   The census contrast (negative/pointer layers at zero)
//!   is a scan-consistency record, never an independent
//!   vote.
//! - Return constant-selection (cycle 348 census definition):
//!   a DWORD-return function whose body contains a
//!   return-deciding complementary conditional
//!   constant-selection pair (two consecutive conditional
//!   mov/mvn instructions to r0 with complementary
//!   conditions, distinct constant values in [-64,64] with
//!   at least one outside {0,1}, followed within four
//!   instructions by an unconditional return with no
//!   intervening r0 write, branch, call or unknown
//!   instruction).  The claim is the observation only: not
//!   an enum, status-code or error-code type claim, the
//!   meaning of each value is not claimed, other return
//!   paths and selection shapes (branch, single conditional
//!   move, table) are not covered, and the pair may belong
//!   to an internal function within the analyzed body
//!   extent.  The census contrast (negative pool and
//!   non-complementary placebo at zero) is a
//!   scan-consistency record, never an independent vote.
//! - Argument unread-overwrite (cycle 340 census definition):
//!   the last declared argument (argc 1..4, non-variadic) is
//!   overwritten before it is read in the entry straight-line
//!   prefix (unconditional instructions from the entry, up to
//!   128, stopping at the first conditional / branch / call /
//!   return / unknown instruction; conservative read/write
//!   sets per instruction class).  The claim is the
//!   observation only: not an unused-argument or argc claim,
//!   reserved/compatibility arguments are not separated, and
//!   entry through another entry point that bypasses the
//!   overwrite is not covered.  The census contrast (known-use
//!   slots rarely overwritten unread, scratch slots often) is
//!   a scan-consistency record, never an independent vote.

use crate::arm::{base_mnemonic, disasm_arm, Class, Insn};
use crate::callsites::module_inputs;
use crate::pdata::parse_pdata;
use crate::pe::PEFile;
use std::collections::{
    BTreeMap, BTreeSet, HashMap, HashSet, VecDeque,
};

/// One export as the annotation scan sees it.  All fields are
/// final kit facts (declared parameter types after naming and
/// duplicate normalization, evidence tags, module context),
/// supplied by the generate stage; the scan itself reads only
/// image bytes plus these facts.
pub struct ExportInput {
    pub ordinal: u32,
    pub name: Option<String>,
    pub rva: u32,
    pub forwarder: bool,
    pub is_data: bool,
    /// Final declared return type (named declaration).
    pub return_type: String,
    pub param_types: Vec<String>,
    /// Positions carrying a const-shape evidence tag.
    pub const_shape_pos: HashSet<usize>,
    pub data_size_ub: Option<i64>,
    pub data_size_exact: bool,
}

pub struct ModuleInput<'a> {
    pub name: &'a str,
    pub pe: &'a PEFile,
    pub bytes: &'a [u8],
    pub stream_driver: bool,
    pub exports: Vec<ExportInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgDomainKind {
    CompareChain { distinct: usize, span: i64 },
    BoundsCheck { bound: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgDomainNote {
    pub pos: usize,
    pub kind: ArgDomainKind,
}

impl ArgDomainNote {
    /// Header comment line (display only; see module doc for
    /// the downgrade wording requirements).
    pub fn comment(&self) -> String {
        match &self.kind {
            ArgDomainKind::CompareChain { distinct, span } => format!(
                "/* OBSERVED ARG DOMAIN (compare-chain): arg{} is compared against {distinct} distinct small values (span {span}) in the function body; observation only -- not a closed value set and not an enum/flags/count claim, protocol-dispatch shapes are not separated, and the declared DWORD type is unchanged. */",
                self.pos
            ),
            ArgDomainKind::BoundsCheck { bound } => format!(
                "/* OBSERVED ARG DOMAIN (bounds-check): arg{} is unsigned bounds-checked against {bound} in the function body; observation only -- length/index/count/protocol uses are not separated, this is not a closed value set or an enum/flags claim, and the declared DWORD type is unchanged. */",
                self.pos
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataObservedNote {
    /// Determinate initial-value class label.
    pub init_class: &'static str,
    /// Observed reference shape label.
    pub ref_shape: &'static str,
    pub deref: u64,
    pub stores: u64,
}

impl DataObservedNote {
    pub fn comment(&self) -> String {
        format!(
            "/* DATA OBSERVED: head initial-value class {}; observed references: {} ({} deref, {} store observed in this image); observation only -- the initial bytes are a region property (zero/small-value area), runtime writes may change the value, and no scalar/array/struct type is claimed; the declaration stays an untyped byte array. */",
            self.init_class, self.ref_shape, self.deref, self.stores
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegCodeNote {
    /// Distinct constant values observed at return points.
    pub distinct: usize,
}

impl NegCodeNote {
    pub fn comment(&self) -> String {
        format!(
            "/* OBSERVED RETURN DOMAIN (negative-code): every return point of the analyzed function body returns one of {} distinct constant values, all zero or negative (including a value below -1), under a conservative constant-set analysis of the body; observation only -- this is not a signed status-code type claim, the meaning of each value is not claimed, unexercised or indirectly reached paths are not covered, literal-pool-sourced constants are excluded, and the declared DWORD return type is unchanged. */",
            self.distinct
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirKind {
    ReadOnly { reads: i64 },
    WriteOnly { writes: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirNote {
    pub pos: usize,
    pub kind: DirKind,
}

impl DirNote {
    /// Header comment line (display only; see module doc for
    /// the downgrade wording requirements).
    pub fn comment(&self) -> String {
        match &self.kind {
            DirKind::ReadOnly { reads } => format!(
                "/* OBSERVED ARG DIRECTION (read-only): body reads through arg{} ({reads} deref reads observed); no write or escape observed in body sweep -- observation only, not a const claim, aliasing or interprocedural writes are not excluded, and the declared type is unchanged. */",
                self.pos
            ),
            DirKind::WriteOnly { writes } => format!(
                "/* OBSERVED ARG DIRECTION (write-only): body writes through arg{} ({writes} deref writes observed); no read or escape observed in body sweep -- observation only, not an out-parameter claim, aliasing or interprocedural reads are not excluded, and the declared type is unchanged. */",
                self.pos
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopCountNote {
    pub pos: usize,
    /// Primary loop-count events observed for this slot.
    pub events: i64,
}

impl LoopCountNote {
    /// Header comment line (display only; see module doc for
    /// the downgrade wording requirements).
    pub fn comment(&self) -> String {
        format!(
            "/* OBSERVED ARG LOOP-COUNT: arg{} is decremented by 1 in place (subs rn,rn,#1 shape, {} event(s) observed) with a conditional backward branch within the next two instructions in the function body; observation only -- this is not a count/length type claim, element-count vs byte-count/remaining-amount uses are not separated, an intervening instruction may overwrite the flags, and the declared DWORD type is unchanged. */",
            self.pos, self.events
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadOwNote {
    pub pos: usize,
}

impl UnreadOwNote {
    /// Header comment line (display only; see module doc for
    /// the downgrade wording requirements).
    pub fn comment(&self) -> String {
        format!(
            "/* OBSERVED ARG UNREAD-OVERWRITE: arg{} (the last declared argument) is overwritten before it is read in the entry straight-line prefix (unconditional instructions from the entry, up to 128, stopping at the first conditional, branch, call, return or unknown instruction); observation only -- this does not show the argument is unused or absent in the calling contract, reserved/compatibility arguments are not separated, entry through another entry point that bypasses the overwrite is not covered, and the declared signature is unchanged. */",
            self.pos
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelConstNote {
    /// Return-deciding constant-selection pair events
    /// observed in the analyzed body.
    pub events: i64,
}

impl SelConstNote {
    /// Header comment line (display only; see module doc for
    /// the downgrade wording requirements).
    pub fn comment(&self) -> String {
        format!(
            "/* OBSERVED RETURN SELECTION (constant-pair): the function body contains {} return-deciding complementary conditional constant-selection pair(s) (two consecutive conditional mov/mvn instructions to r0 with complementary conditions, distinct constant values in [-64,64] with at least one outside {{0,1}}, followed within four instructions by an unconditional return with no intervening r0 write, branch, call or unknown instruction); observation only -- this is not an enum, status-code or error-code type claim, the meaning of each value is not claimed, other return paths and selection shapes (branch, single conditional move, table) are not covered, the pair may belong to an internal function within the analyzed body extent, and the declared DWORD return type is unchanged. */",
            self.events
        )
    }
}

#[derive(Debug, Default)]
pub struct Annotations {
    /// (module input index, export index) -> notes, pos order.
    pub arg_notes: HashMap<(usize, usize), Vec<ArgDomainNote>>,
    pub data_notes: HashMap<(usize, usize), DataObservedNote>,
    pub negcode_notes: HashMap<(usize, usize), NegCodeNote>,
    pub dir_notes: HashMap<(usize, usize), Vec<DirNote>>,
    pub loopcount_notes: HashMap<(usize, usize), Vec<LoopCountNote>>,
    pub unread_ow_notes: HashMap<(usize, usize), Vec<UnreadOwNote>>,
    pub sel_const_notes: HashMap<(usize, usize), SelConstNote>,
    pub compare_chain_slots: usize,
    pub bounds_check_slots: usize,
    pub data_declarations: usize,
    pub negcode_declarations: usize,
    pub dir_read_slots: usize,
    pub dir_write_slots: usize,
    pub loopcount_slots: usize,
    pub unread_ow_declarations: usize,
    pub sel_const_declarations: usize,
}

/// Run all annotation scans over the kit modules.  Pure
/// function of the module bytes and the supplied final facts.
pub fn compute_annotations(modules: &[ModuleInput]) -> Annotations {
    let mut out = Annotations::default();
    scan_arg_domains(modules, &mut out);
    scan_data_observed(modules, &mut out);
    scan_return_negcode(modules, &mut out);
    scan_arg_direction(modules, &mut out);
    scan_arg_loopcount(modules, &mut out);
    scan_arg_unread_ow(modules, &mut out);
    scan_return_sel_const(modules, &mut out);
    out
}

// ---------------------------------------------------------------------------
// Argument-domain scan (cycle 298 definition)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Origin {
    pos: u8,
    delta: i64,
    masked: bool,
}

#[derive(Default, Clone)]
struct PosSummary {
    case_vals: BTreeSet<i64>,
    case_assoc: usize,
    bounds: Vec<i64>,
    jt_sites: usize,
}

fn dp_opcode(ins: &Insn) -> Option<u32> {
    if ins.class == Class::DataProc {
        Some((ins.word >> 21) & 0xF)
    } else {
        None
    }
}

/// Entry-sweep linear approximation of argument-origin
/// tracking (positions 0..3): mov copies, add/sub immediate
/// delta adjustment, stack spill/reload with sp-delta
/// tracking, and-mask as a separate masked origin kind.
/// Other writes/loads clear the origin; calls clear
/// r0..r3/r12/lr.  Branch joins are not tracked, so
/// attribution is an upper-leaning approximation.
fn analyze_function(insns: &[Insn]) -> [PosSummary; 4] {
    let mut origin: [Option<Origin>; 16] = [None; 16];
    let mut table_origin: [Option<Origin>; 16] = [None; 16];
    for p in 0..4u8 {
        origin[p as usize] = Some(Origin {
            pos: p,
            delta: 0,
            masked: false,
        });
    }
    let mut stack: HashMap<i64, Origin> = HashMap::new();
    let mut sp_delta: i64 = 0;
    let mut sp_known = true;
    let mut pos: [PosSummary; 4] = Default::default();

    let next_cond = |i: usize| -> Option<u8> {
        let n = insns.get(i + 1)?;
        if n.class == Class::Branch && base_mnemonic(&n.mnemonic) == "b" {
            Some(n.cond)
        } else {
            None
        }
    };

    for (i, ins) in insns.iter().enumerate() {
        let base = base_mnemonic(&ins.mnemonic);
        let cond_al = ins.cond == 14;
        let opcode = dp_opcode(ins);
        let is_dp_imm = opcode.is_some()
            && ins.imm.is_some()
            && !matches!(base, "movw" | "movt");
        let is_dp_reg = opcode.is_some()
            && ins.rm.is_some()
            && !matches!(base, "lsl" | "lsr" | "asr" | "ror" | "rrx");

        // ---- shape recording (before origin update) ----
        if cond_al && is_dp_imm {
            let rn = ins.rn.unwrap_or(15);
            let imm_u = ins.imm.unwrap() as u32;
            if opcode == Some(10) {
                // cmp rn, #imm
                if let Some(o) = origin[rn as usize] {
                    if !o.masked {
                        let case = (imm_u as i32) as i64 - o.delta;
                        let nc = next_cond(i);
                        let s = &mut pos[o.pos as usize];
                        s.case_vals.insert(case);
                        if matches!(nc, Some(0) | Some(1)) {
                            s.case_assoc += 1;
                        }
                        if matches!(nc, Some(8) | Some(2)) {
                            s.bounds.push(imm_u as i64);
                        }
                    }
                }
            } else if opcode == Some(2) && ins.sets_flags {
                // subs rd, rn, #imm with eq/ne branch: case test
                if let Some(o) = origin[rn as usize] {
                    if !o.masked
                        && matches!(next_cond(i), Some(0) | Some(1))
                    {
                        let case = (imm_u as i32) as i64 - o.delta;
                        let s = &mut pos[o.pos as usize];
                        s.case_vals.insert(case);
                        s.case_assoc += 1;
                    }
                }
            }
        }
        // jump-table sites: add pc,pc,rm / ldr pc,[rn,rm]
        let jt_rm: Option<u8> = if is_dp_reg
            && opcode == Some(4)
            && ins.rd == Some(15)
            && ins.rn == Some(15)
        {
            ins.rm
        } else if ins.class == Class::LoadStore
            && ins.is_load
            && ins.rd == Some(15)
            && ins.rm.is_some()
            && base == "ldr"
        {
            ins.rm
        } else {
            None
        };
        if let Some(rm) = jt_rm {
            let o = origin[rm as usize].or(table_origin[rm as usize]);
            if let Some(o) = o {
                if !o.masked {
                    pos[o.pos as usize].jt_sites += 1;
                }
            }
        }

        // ---- origin update ----
        let clear = |origin: &mut [Option<Origin>; 16],
                     table: &mut [Option<Origin>; 16],
                     r: u8| {
            if (r as usize) < 16 {
                origin[r as usize] = None;
                table[r as usize] = None;
            }
        };
        if ins.mnemonic.starts_with('.') {
            continue; // data word (literal pool / table)
        }
        match ins.class {
            Class::Branch => {
                if matches!(base, "bl" | "blx") {
                    for r in [0u8, 1, 2, 3, 12, 14] {
                        clear(&mut origin, &mut table_origin, r);
                    }
                }
            }
            Class::BranchExchange => {
                if ins.rm != Some(14) {
                    for r in [0u8, 1, 2, 3, 12, 14] {
                        clear(&mut origin, &mut table_origin, r);
                    }
                }
            }
            Class::LoadStoreMulti => {
                let regs: Vec<u8> = (0..16u8)
                    .filter(|r| ins.reglist & (1u16 << r) != 0)
                    .collect();
                let n = regs.len() as i64;
                if ins.rn == Some(13) && sp_known && cond_al {
                    if !ins.is_load
                        && ins.pre_index
                        && !ins.up
                        && ins.writeback
                    {
                        // push
                        for (k, r) in regs.iter().enumerate() {
                            let key = -sp_delta - 4 * n + 4 * k as i64;
                            match origin[*r as usize] {
                                Some(o) => {
                                    stack.insert(key, o);
                                }
                                None => {
                                    stack.remove(&key);
                                }
                            }
                        }
                        sp_delta += 4 * n;
                    } else if ins.is_load
                        && !ins.pre_index
                        && ins.up
                        && ins.writeback
                    {
                        // pop
                        for (k, r) in regs.iter().enumerate() {
                            let key = -sp_delta + 4 * k as i64;
                            origin[*r as usize] = stack.remove(&key);
                            table_origin[*r as usize] = None;
                        }
                        sp_delta -= 4 * n;
                    } else if ins.is_load {
                        for r in &regs {
                            clear(&mut origin, &mut table_origin, *r);
                        }
                        if ins.writeback {
                            sp_known = false;
                            stack.clear();
                        }
                    } else if ins.writeback {
                        sp_known = false;
                        stack.clear();
                    }
                } else if ins.is_load {
                    for r in &regs {
                        clear(&mut origin, &mut table_origin, *r);
                    }
                    if ins.writeback {
                        if let Some(rn) = ins.rn {
                            clear(&mut origin, &mut table_origin, rn);
                        }
                    }
                } else if ins.writeback {
                    if let Some(rn) = ins.rn {
                        if rn == 13 {
                            sp_known = false;
                            stack.clear();
                        } else {
                            clear(&mut origin, &mut table_origin, rn);
                        }
                    }
                }
            }
            Class::LoadStore => {
                let rd = ins.rd.unwrap_or(15);
                let rn = ins.rn.unwrap_or(15);
                let is_load = matches!(
                    base,
                    "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh"
                        | "ldrd" | "ldrex" | "ldrexb" | "ldrexh"
                        | "swp" | "swpb"
                );
                if is_load {
                    let mut new_origin = None;
                    let mut new_table = None;
                    if cond_al
                        && base == "ldr"
                        && rn == 13
                        && ins.pre_index
                        && !ins.writeback
                        && ins.rm.is_none()
                        && sp_known
                    {
                        if let Some(off) = ins.imm {
                            new_origin =
                                stack.get(&(off - sp_delta)).copied();
                        }
                    }
                    if cond_al
                        && matches!(base, "ldrb" | "ldrh")
                        && ins.rm.is_some()
                    {
                        new_table = origin[ins.rm.unwrap() as usize];
                    }
                    origin[rd as usize] = new_origin;
                    table_origin[rd as usize] = new_table;
                    if base == "ldrd" && rd < 15 {
                        clear(&mut origin, &mut table_origin, rd + 1);
                    }
                } else {
                    // store: spill recording
                    if cond_al
                        && base == "str"
                        && rn == 13
                        && ins.pre_index
                        && !ins.writeback
                        && ins.rm.is_none()
                        && sp_known
                    {
                        if let Some(off) = ins.imm {
                            let key = off - sp_delta;
                            match origin[rd as usize] {
                                Some(o) => {
                                    stack.insert(key, o);
                                }
                                None => {
                                    stack.remove(&key);
                                }
                            }
                        }
                    }
                }
                if ins.writeback || !ins.pre_index {
                    if rn == 13 {
                        if ins.rm.is_none() {
                            if let Some(off) = ins.imm {
                                if !ins.pre_index {
                                    sp_delta -= off;
                                }
                            }
                        } else {
                            sp_known = false;
                            stack.clear();
                        }
                    } else if rn != rd || !is_load {
                        clear(&mut origin, &mut table_origin, rn);
                    }
                }
            }
            Class::DataProc => {
                let rd = ins.rd.unwrap_or(15);
                let rn = ins.rn.unwrap_or(15);
                if matches!(opcode, Some(8) | Some(9) | Some(10) | Some(11))
                    && !matches!(base, "movw" | "movt")
                {
                    // test ops: no dest
                } else if !cond_al {
                    clear(&mut origin, &mut table_origin, rd);
                } else if base == "mov"
                    && is_dp_reg
                    && ins.shift_imm.unwrap_or(0) == 0
                    && ins.shift_type.unwrap_or(0) == 0
                    && ins.rs.is_none()
                {
                    let rm = ins.rm.unwrap();
                    origin[rd as usize] = origin[rm as usize];
                    table_origin[rd as usize] = table_origin[rm as usize];
                    if rd == 13 {
                        sp_known = false;
                        stack.clear();
                    }
                } else if is_dp_imm
                    && matches!(opcode, Some(4) | Some(2))
                    && rn == 13
                    && rd == 13
                {
                    let imm = ins.imm.unwrap();
                    if opcode == Some(4) {
                        sp_delta -= imm;
                    } else {
                        sp_delta += imm;
                    }
                } else if is_dp_imm
                    && matches!(opcode, Some(4) | Some(2))
                    && origin[rn as usize].is_some()
                    && rd != 13
                {
                    let mut o = origin[rn as usize].unwrap();
                    if opcode == Some(4) {
                        o.delta += ins.imm.unwrap();
                    } else {
                        o.delta -= ins.imm.unwrap();
                    }
                    origin[rd as usize] = Some(o);
                    table_origin[rd as usize] = None;
                } else if is_dp_imm
                    && opcode == Some(0)
                    && origin[rn as usize].is_some()
                    && rd != 13
                {
                    let mut o = origin[rn as usize].unwrap();
                    o.masked = true;
                    o.delta = 0;
                    origin[rd as usize] = Some(o);
                    table_origin[rd as usize] = None;
                } else {
                    clear(&mut origin, &mut table_origin, rd);
                    if rd == 13 {
                        sp_known = false;
                        stack.clear();
                    }
                }
            }
            Class::Multiply => {
                if let Some(rd) = ins.rd {
                    clear(&mut origin, &mut table_origin, rd);
                }
                if matches!(base, "umull" | "umlal" | "smull" | "smlal") {
                    if let Some(rn) = ins.rn {
                        clear(&mut origin, &mut table_origin, rn);
                    }
                }
            }
            _ => {
                if let Some(rd) = ins.rd {
                    if ins.class == Class::Misc {
                        clear(&mut origin, &mut table_origin, rd);
                    }
                }
            }
        }
    }
    pos
}

/// Candidate predicate for one slot summary: compare-chain
/// first (small domain), else bounds-check-only.  The caller
/// applies the declared-type/tag/stream conditions.
fn arg_domain_note(pos: usize, s: &PosSummary) -> Option<ArgDomainNote> {
    let cc = s.case_vals.len() >= 3 && s.case_assoc >= 2;
    if cc {
        let min = *s.case_vals.iter().min().unwrap();
        let max = *s.case_vals.iter().max().unwrap();
        let span = max - min;
        if span <= 64 && min >= -1 && max <= 0xFFFF {
            return Some(ArgDomainNote {
                pos,
                kind: ArgDomainKind::CompareChain {
                    distinct: s.case_vals.len(),
                    span,
                },
            });
        }
        return None;
    }
    if s.jt_sites == 0 {
        if let Some(bound) =
            s.bounds.iter().copied().filter(|v| *v <= 64).min()
        {
            return Some(ArgDomainNote {
                pos,
                kind: ArgDomainKind::BoundsCheck { bound },
            });
        }
    }
    None
}

fn scan_arg_domains(modules: &[ModuleInput], out: &mut Annotations) {
    for (mi, m) in modules.iter().enumerate() {
        if m.stream_driver {
            continue;
        }
        let (_exports_by_rva, func_starts, _iat) =
            module_inputs(m.pe, m.bytes);
        let pdata = parse_pdata(m.pe, m.bytes);
        let starts: Vec<i64> = func_starts.iter().copied().collect();
        let mut exports_at: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        for (ei, e) in m.exports.iter().enumerate() {
            if !e.forwarder && !e.is_data {
                exports_at
                    .entry((e.rva & !1) as i64)
                    .or_default()
                    .push(ei);
            }
        }
        if exports_at.is_empty() {
            continue;
        }
        for (i, &start) in starts.iter().enumerate() {
            let Some(eis) = exports_at.get(&start) else {
                continue;
            };
            let next = starts.get(i + 1).copied().unwrap_or(start + 8192);
            let (end, is_thumb) =
                pdata.scan_bounds(start as u32, next.max(start + 4) as u32);
            if is_thumb {
                continue;
            }
            let size = ((end as i64 - start).min(8192)).max(0) as usize;
            let Some(off) = m.pe.rva_to_offset(start as u32) else {
                continue;
            };
            if off >= m.bytes.len() {
                continue;
            }
            let code = &m.bytes[off..(off + size).min(m.bytes.len())];
            let base_va = m.pe.image_base.wrapping_add(start as u32);
            let insns = disasm_arm(code, base_va);
            let summaries = analyze_function(&insns);
            for &ei in eis {
                let e = &m.exports[ei];
                for p in 0..4usize {
                    let Some(t) = e.param_types.get(p) else {
                        continue;
                    };
                    if t != "DWORD" || e.const_shape_pos.contains(&p) {
                        continue;
                    }
                    if let Some(note) = arg_domain_note(p, &summaries[p]) {
                        match note.kind {
                            ArgDomainKind::CompareChain { .. } => {
                                out.compare_chain_slots += 1
                            }
                            ArgDomainKind::BoundsCheck { .. } => {
                                out.bounds_check_slots += 1
                            }
                        }
                        out.arg_notes.entry((mi, ei)).or_default().push(note);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Data-observed scan (cycle 299 definition)
// ---------------------------------------------------------------------------

fn u32le(d: &[u8], o: usize) -> u32 {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

/// Normalized base op: strip condition (base_mnemonic), then
/// S suffix on data-proc ops and T suffix on load/store ops.
fn norm_op(raw: &str) -> String {
    let b = base_mnemonic(raw);
    const DP: [&str; 16] = [
        "mov", "mvn", "add", "sub", "adc", "sbc", "rsc", "rsb", "and",
        "orr", "eor", "bic", "mul", "mla", "lsl", "lsr",
    ];
    if let Some(s) = b.strip_suffix('s') {
        if DP.contains(&s) {
            return s.to_string();
        }
    }
    if let Some(s) = b.strip_suffix('t') {
        if matches!(s, "ldr" | "str" | "ldrb" | "strb") {
            return s.to_string();
        }
    }
    b.to_string()
}

#[derive(Default, Clone)]
struct DataAcc {
    acq_s1: u64,
    acq_s2: u64,
    acq_s3: u64,
    acq_s4: u64,
    deref: u64,
    w1: u64,
    w2: u64,
    w4: u64,
    w4multi: u64,
    w8: u64,
    stores: u64,
}

#[derive(Clone, Copy, PartialEq)]
enum AliasKind {
    Data,
    Func,
    IatData,
    IatFunc,
}

#[derive(Clone, Copy)]
struct Alias {
    kind: AliasKind,
    /// (module input index, export index) of the target.
    target: (usize, usize),
    delta: Option<i64>,
    /// Acquisition channel: 1=S1 literal-exact, 2=S2
    /// literal-near, 3=S3 IAT deref.
    channel: u8,
}

fn sec_extent(sec: &crate::pe::Section) -> u32 {
    sec.virtual_size.max(sec.raw_size)
}

/// Byte at RVA with PE zero-fill semantics; None outside all
/// section virtual extents.
fn byte_at(pe: &PEFile, data: &[u8], rva: u32) -> Option<u8> {
    for sec in &pe.sections {
        let lo = sec.virtual_address;
        let hi = lo.wrapping_add(sec_extent(sec));
        if rva >= lo && rva < hi {
            let off = rva - lo;
            if off < sec.raw_size {
                let fo = sec.raw_offset as usize + off as usize;
                return data.get(fo).copied().or(Some(0));
            }
            return Some(0);
        }
    }
    None
}

fn word_at(pe: &PEFile, data: &[u8], rva: u32) -> u32 {
    let mut v = 0u32;
    for i in 0..4 {
        v |= (byte_at(pe, data, rva.wrapping_add(i)).unwrap_or(0) as u32)
            << (8 * i);
    }
    v
}

fn wide_len(pe: &PEFile, data: &[u8], rva: u32) -> Option<usize> {
    for i in 0..64usize {
        let lo = byte_at(pe, data, rva.wrapping_add(2 * i as u32))?;
        let hi = byte_at(pe, data, rva.wrapping_add(2 * i as u32 + 1))?;
        let u = (lo as u16) | ((hi as u16) << 8);
        if u == 0 {
            return if i >= 2 { Some(i) } else { None };
        }
        if u < 0x20 && u != 9 {
            return None;
        }
    }
    None
}

fn narrow_len(pe: &PEFile, data: &[u8], rva: u32) -> Option<usize> {
    for i in 0..128usize {
        let b = byte_at(pe, data, rva.wrapping_add(i as u32))?;
        if b == 0 {
            return if i >= 2 { Some(i) } else { None };
        }
        if !(b == 9 || (0x20..=0x7e).contains(&b) || b >= 0x80) {
            return None;
        }
    }
    None
}

/// Word kind: 0 zero, 1 code pointer, 2 data pointer,
/// 3 small number, 4 other.
fn word_kind(pe: &PEFile, w: u32) -> u8 {
    if w == 0 {
        return 0;
    }
    if (1..=0xffff).contains(&w) {
        return 3;
    }
    if w >= pe.image_base {
        let t = (w & !1) - pe.image_base;
        for sec in &pe.sections {
            let lo = sec.virtual_address;
            let hi = lo.wrapping_add(sec_extent(sec));
            if t >= lo && t < hi {
                return if sec.characteristics & 0x2000_0000 != 0 {
                    1
                } else if w % 2 == 0 {
                    2
                } else {
                    4
                };
            }
        }
        let min_va = pe
            .sections
            .iter()
            .map(|s| s.virtual_address)
            .min()
            .unwrap_or(0);
        if w % 2 == 0 && w - pe.image_base < min_va {
            return 2; // header pointer
        }
    }
    4
}

/// Head initial-value class label, or None for the
/// indeterminate (OTHER) class.  Priority order is the
/// cycle-299 definition: code pointer, string pointer
/// (wide then narrow), data pointer, string array at head
/// (terminator within the size upper bound), zero head
/// (first min(ub,16) bytes), small-number head word.
fn classify_init(
    pe: &PEFile,
    data: &[u8],
    rva: u32,
    ub: u64,
) -> Option<&'static str> {
    let w0 = word_at(pe, data, rva);
    let kind = word_kind(pe, w0);
    if kind == 1 {
        return Some("code-pointer head word");
    }
    if kind == 2 {
        let t = w0 - pe.image_base;
        let min_va = pe
            .sections
            .iter()
            .map(|s| s.virtual_address)
            .min()
            .unwrap_or(0);
        if t >= min_va {
            if wide_len(pe, data, t).is_some() {
                return Some("wide-string-pointer head word");
            }
            if narrow_len(pe, data, t).is_some() {
                return Some("narrow-string-pointer head word");
            }
        }
        return Some("data-pointer head word");
    }
    let wl = wide_len(pe, data, rva).filter(|&n| (n as u64 + 1) * 2 <= ub);
    let nl = narrow_len(pe, data, rva).filter(|&n| n as u64 + 1 <= ub);
    if wl.is_some() {
        return Some("wide-string-array head");
    }
    if nl.is_some() {
        return Some("narrow-string-array head");
    }
    let zlen = ub.min(16);
    if ub >= 4
        && (0..zlen).all(|i| {
            byte_at(pe, data, rva.wrapping_add(i as u32)).unwrap_or(0) == 0
        })
    {
        return Some("zero head");
    }
    if (1..=0xffff).contains(&w0) {
        return Some("small-number head word");
    }
    None
}

fn ref_shape(a: &DataAcc) -> &'static str {
    if a.acq_s1 + a.acq_s3 + a.acq_s2 + a.acq_s4 == 0 {
        return "none observed";
    }
    if a.deref == 0 {
        return "address only";
    }
    let mut widths: Vec<u64> = Vec::new();
    for (w, n) in [(1, a.w1), (2, a.w2), (4, a.w4 + a.w4multi), (8, a.w8)] {
        if n > 0 {
            widths.push(w);
        }
    }
    match widths.as_slice() {
        [1] => "width-1 only",
        [2] => "width-2 only",
        [4] => "width-4 only",
        [8] => "width-8 only",
        _ => "mixed widths",
    }
}

fn scan_data_observed(modules: &[ModuleInput], out: &mut Annotations) {
    // Global export index for IAT resolution.  DLL-name keys
    // that map to two modules are ambiguous and dropped.
    let mut dll_to_mi: HashMap<String, usize> = HashMap::new();
    let mut dll_ambiguous: BTreeSet<String> = BTreeSet::new();
    let mut exp_by_ordinal: HashMap<(usize, u32), usize> = HashMap::new();
    let mut exp_by_name: HashMap<(usize, String), usize> = HashMap::new();
    let mut data_acc: HashMap<(usize, usize), DataAcc> = HashMap::new();
    for (mi, m) in modules.iter().enumerate() {
        let base = m
            .name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(m.name)
            .to_lowercase();
        let stem = base.strip_suffix(".dll").unwrap_or(&base).to_string();
        let mut keys = vec![base.clone(), stem.clone(), format!("{stem}.dll")];
        let edn = m.pe.export_dll_name.to_lowercase();
        if !edn.is_empty() {
            let stem2 = edn.strip_suffix(".dll").unwrap_or(&edn).to_string();
            keys.extend([edn, stem2.clone(), format!("{stem2}.dll")]);
        }
        for k in keys {
            match dll_to_mi.get(&k) {
                Some(&prev) if prev != mi => {
                    dll_ambiguous.insert(k);
                }
                _ => {
                    dll_to_mi.insert(k, mi);
                }
            }
        }
        for (ei, e) in m.exports.iter().enumerate() {
            exp_by_ordinal.insert((mi, e.ordinal), ei);
            if let Some(n) = &e.name {
                if !n.is_empty() {
                    exp_by_name.insert((mi, n.clone()), ei);
                }
            }
            if e.is_data && !e.forwarder {
                data_acc.entry((mi, ei)).or_default();
            }
        }
    }
    for k in &dll_ambiguous {
        dll_to_mi.remove(k);
    }
    if data_acc.is_empty() {
        return;
    }

    for (mi, m) in modules.iter().enumerate() {
        let pe = m.pe;
        let data = m.bytes;
        let (_exp_by_rva, func_starts, iat_map) = module_inputs(pe, data);

        // Same-module VA maps (non-forwarder exports).
        let mut va_data: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
        let mut va_func: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
        let mut data_vas_sorted: Vec<(u32, (usize, usize))> = Vec::new();
        for (ei, e) in m.exports.iter().enumerate() {
            if e.forwarder {
                continue;
            }
            let va = pe.image_base.wrapping_add(e.rva & !1);
            if e.is_data {
                va_data.entry(va).or_default().push((mi, ei));
                data_vas_sorted.push((va, (mi, ei)));
            } else {
                va_func.entry(va).or_default().push((mi, ei));
            }
        }
        data_vas_sorted.sort();

        // IAT slot VA -> (target, is_data)
        let mut iat_slot: HashMap<u32, ((usize, usize), bool)> =
            HashMap::new();
        for (slot_rva, (dll, nm, ord)) in &iat_map {
            let dll_l = dll.to_lowercase();
            let stem = dll_l.strip_suffix(".dll").unwrap_or(&dll_l).to_string();
            let Some(tmi) = [dll_l, stem.clone(), format!("{stem}.dll")]
                .iter()
                .find_map(|k| dll_to_mi.get(k).copied())
            else {
                continue;
            };
            let tei = match (nm, ord) {
                (Some(n), _) => exp_by_name.get(&(tmi, n.clone())).copied(),
                (None, Some(o)) => {
                    exp_by_ordinal.get(&(tmi, *o)).copied()
                }
                _ => None,
            };
            if let Some(tei) = tei {
                let te = &modules[tmi].exports[tei];
                if !te.forwarder {
                    iat_slot.insert(
                        pe.image_base.wrapping_add(*slot_rva as u32),
                        ((tmi, tei), te.is_data),
                    );
                }
            }
        }

        // S4: address words in non-exec sections (same module).
        for s in &pe.sections {
            if s.characteristics & 0x2000_0000 != 0 || s.raw_size == 0 {
                continue;
            }
            let sec_name = s.name.trim_end_matches('\0').trim().to_string();
            if matches!(sec_name.as_str(), ".rsrc" | ".reloc" | ".pdata") {
                continue;
            }
            let start = s.raw_offset as usize;
            let end = (start + s.raw_size as usize).min(data.len());
            let mut o = start;
            let rva = s.virtual_address as i64;
            if rva % 4 != 0 {
                o += (4 - rva % 4) as usize;
            }
            while o + 4 <= end {
                let v = u32le(data, o);
                if let Some(ts) = va_data.get(&v) {
                    for t in ts {
                        if let Some(a) = data_acc.get_mut(t) {
                            a.acq_s4 += 1;
                        }
                    }
                }
                o += 4;
            }
        }

        // ARM sweep of exec sections, tracking register
        // aliases holding a data/function export address
        // (+delta) or an IAT pointer to one.  Alias state
        // transitions are the cycle-299 definition; only the
        // counters the annotation displays are kept.
        for s in &pe.sections {
            if s.characteristics & 0x2000_0000 == 0 || s.raw_size == 0 {
                continue;
            }
            let lo = s.raw_offset as usize;
            if lo >= data.len() {
                continue;
            }
            let hi = (lo + s.raw_size as usize).min(data.len());
            let code = &data[lo..hi];
            let base_va = pe.image_base.wrapping_add(s.virtual_address);
            let decoded = disasm_arm(code, base_va);
            let mut alias: HashMap<u8, Alias> = HashMap::new();
            for ins in &decoded {
                let rva = ins.addr.wrapping_sub(pe.image_base) as i64;
                if func_starts.contains(&rva) {
                    alias.clear();
                }
                let op = norm_op(&ins.mnemonic);
                let op = op.as_str();
                let cond_al = ins.cond == 14;
                match op {
                    "bl" | "blx" | "bx" => {
                        alias.retain(|r, _| (4..=11).contains(r));
                    }
                    "b" => {
                        if cond_al {
                            alias.retain(|r, _| (4..=11).contains(r));
                        }
                    }
                    "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "str"
                    | "strb" | "strh" | "ldrd" | "strd" => {
                        let width: u64 = match op {
                            "ldrb" | "strb" | "ldrsb" => 1,
                            "ldrh" | "strh" | "ldrsh" => 2,
                            "ldrd" | "strd" => 8,
                            _ => 4,
                        };
                        let is_load = ins.is_load;
                        let rd = ins.rd;
                        let rn = ins.rn;
                        // literal load
                        if is_load && width == 4 && rn == Some(15) {
                            if let (Some(rd), Some(imm)) = (rd, ins.imm) {
                                let pool_va = ins
                                    .addr
                                    .wrapping_add(8)
                                    .wrapping_add(imm as u32);
                                let pool_rva =
                                    pool_va.wrapping_sub(pe.image_base);
                                let val = match pe.rva_to_offset(pool_rva) {
                                    Some(off) if off + 4 <= data.len() => {
                                        Some(u32le(data, off))
                                    }
                                    _ => None,
                                };
                                alias.remove(&rd);
                                if let Some(val) = val {
                                    if rd != 15 {
                                        if let Some(ts) = va_data.get(&val) {
                                            for t in ts {
                                                if let Some(a) =
                                                    data_acc.get_mut(t)
                                                {
                                                    a.acq_s1 += 1;
                                                }
                                            }
                                            alias.insert(
                                                rd,
                                                Alias {
                                                    kind: AliasKind::Data,
                                                    target: ts[0],
                                                    delta: Some(0),
                                                    channel: 1,
                                                },
                                            );
                                        } else if let Some(ts) =
                                            va_func.get(&val)
                                        {
                                            alias.insert(
                                                rd,
                                                Alias {
                                                    kind: AliasKind::Func,
                                                    target: ts[0],
                                                    delta: Some(0),
                                                    channel: 1,
                                                },
                                            );
                                        } else if let Some(&(t, is_data)) =
                                            iat_slot.get(&val)
                                        {
                                            alias.insert(
                                                rd,
                                                Alias {
                                                    kind: if is_data {
                                                        AliasKind::IatData
                                                    } else {
                                                        AliasKind::IatFunc
                                                    },
                                                    target: t,
                                                    delta: Some(0),
                                                    channel: 3,
                                                },
                                            );
                                        } else {
                                            // S2 near
                                            let mut near = None;
                                            for (va, t) in
                                                &data_vas_sorted
                                            {
                                                let d =
                                                    val as i64 - *va as i64;
                                                if d != 0
                                                    && d.abs() <= 64
                                                    && d % 4 == 0
                                                {
                                                    near = Some((*t, d));
                                                    break;
                                                }
                                            }
                                            if let Some((t, d)) = near {
                                                if let Some(a) =
                                                    data_acc.get_mut(&t)
                                                {
                                                    a.acq_s2 += 1;
                                                }
                                                alias.insert(
                                                    rd,
                                                    Alias {
                                                        kind:
                                                            AliasKind::Data,
                                                        target: t,
                                                        delta: Some(d),
                                                        channel: 2,
                                                    },
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        // IAT deref
                        let rn_alias =
                            rn.and_then(|r| alias.get(&r).copied());
                        if is_load
                            && width == 4
                            && matches!(
                                rn_alias.map(|a| a.kind),
                                Some(AliasKind::IatData)
                                    | Some(AliasKind::IatFunc)
                            )
                        {
                            let a = rn_alias.unwrap();
                            if ins.imm == Some(0) && ins.rm.is_none() {
                                if let Some(rd) = rd {
                                    if a.kind == AliasKind::IatData {
                                        if let Some(acc) =
                                            data_acc.get_mut(&a.target)
                                        {
                                            acc.acq_s3 += 1;
                                        }
                                        alias.insert(
                                            rd,
                                            Alias {
                                                kind: AliasKind::Data,
                                                target: a.target,
                                                delta: Some(0),
                                                channel: 3,
                                            },
                                        );
                                    } else {
                                        alias.insert(
                                            rd,
                                            Alias {
                                                kind: AliasKind::Func,
                                                target: a.target,
                                                delta: Some(0),
                                                channel: 3,
                                            },
                                        );
                                    }
                                }
                            } else if let Some(rd) = rd {
                                alias.remove(&rd);
                            }
                            continue;
                        }
                        // deref through data/func alias base
                        if let Some(a) = rn_alias {
                            if matches!(
                                a.kind,
                                AliasKind::Data | AliasKind::Func
                            ) {
                                let off_imm = ins.imm.unwrap_or(0);
                                if a.kind == AliasKind::Data
                                    && a.channel != 2
                                {
                                    if let Some(acc) =
                                        data_acc.get_mut(&a.target)
                                    {
                                        acc.deref += 1;
                                        match width {
                                            1 => acc.w1 += 1,
                                            2 => acc.w2 += 1,
                                            8 => acc.w8 += 1,
                                            _ => acc.w4 += 1,
                                        }
                                        if !is_load {
                                            acc.stores += 1;
                                        }
                                    }
                                }
                                if let Some(rn) = rn {
                                    if ins.writeback || !ins.pre_index {
                                        if let Some(cur) =
                                            alias.get_mut(&rn)
                                        {
                                            if let Some(d) = cur.delta {
                                                cur.delta =
                                                    Some(d + off_imm);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        // load dest overwritten
                        if is_load {
                            if let Some(rd) = rd {
                                if Some(rd) != rn
                                    || !ins.writeback && ins.pre_index
                                {
                                    alias.remove(&rd);
                                } else if Some(rd) == rn && !ins.pre_index
                                {
                                    alias.remove(&rd);
                                }
                            }
                        }
                    }
                    _ if op.starts_with("ldm")
                        || op.starts_with("stm")
                        || op == "push"
                        || op == "pop" =>
                    {
                        let is_load = ins.is_load;
                        let rn = ins.rn;
                        if let Some(a) =
                            rn.and_then(|r| alias.get(&r).copied())
                        {
                            if a.kind == AliasKind::Data && a.channel != 2 {
                                if let Some(acc) =
                                    data_acc.get_mut(&a.target)
                                {
                                    acc.deref += 1;
                                    acc.w4multi += 1;
                                    if !is_load {
                                        acc.stores += 1;
                                    }
                                }
                            }
                        }
                        for r in 0..16u8 {
                            if ins.reglist & (1u16 << r) == 0 {
                                continue;
                            }
                            if is_load {
                                alias.remove(&r);
                            }
                        }
                        if is_load && ins.reglist & (1u16 << 15) != 0 {
                            alias.retain(|r, _| (4..=11).contains(r));
                        }
                    }
                    "mov" => {
                        let rd = ins.rd;
                        if rd == Some(15) {
                            alias.retain(|r, _| (4..=11).contains(r));
                        } else if let Some(rd) = rd {
                            let src =
                                ins.rm.and_then(|r| alias.get(&r).copied());
                            let shifted = ins.shift_imm.unwrap_or(0) != 0
                                || ins.shift_type.unwrap_or(0) != 0
                                || ins.rs.is_some();
                            match (src, shifted) {
                                (Some(a), false) => {
                                    alias.insert(rd, a);
                                }
                                _ => {
                                    alias.remove(&rd);
                                }
                            }
                        }
                    }
                    "add" | "sub" => {
                        let rd = ins.rd;
                        let rn = ins.rn;
                        if rn == Some(15) {
                            if let Some(rd) = rd {
                                alias.remove(&rd);
                            }
                        } else if let Some(a) =
                            rn.and_then(|r| alias.get(&r).copied())
                        {
                            if let Some(rd) = rd {
                                if let Some(imm) = ins.imm {
                                    let d =
                                        if op == "add" { imm } else { -imm };
                                    match a.delta {
                                        Some(cur)
                                            if (cur + d).abs() <= 4096 =>
                                        {
                                            let mut na = a;
                                            na.delta = Some(cur + d);
                                            alias.insert(rd, na);
                                        }
                                        _ => {
                                            alias.remove(&rd);
                                        }
                                    }
                                } else if ins.rm.is_some() && op == "add" {
                                    let mut na = a;
                                    na.delta = None;
                                    alias.insert(rd, na);
                                } else {
                                    alias.remove(&rd);
                                }
                            }
                        } else if let Some(rd) = rd {
                            alias.remove(&rd);
                        }
                    }
                    "cmp" | "cmn" | "tst" | "teq" => {}
                    "swp" | "swpb" => {
                        if let Some(a) =
                            ins.rn.and_then(|r| alias.get(&r).copied())
                        {
                            if a.kind == AliasKind::Data && a.channel != 2 {
                                if let Some(acc) =
                                    data_acc.get_mut(&a.target)
                                {
                                    acc.deref += 1;
                                    if op == "swpb" {
                                        acc.w1 += 1;
                                    } else {
                                        acc.w4 += 1;
                                    }
                                    acc.stores += 1;
                                }
                            }
                        }
                        if let Some(rd) = ins.rd {
                            alias.remove(&rd);
                        }
                    }
                    _ => {
                        if let Some(rd) = ins.rd {
                            if !matches!(op, "nop" | "svc" | "mcr" | "cdp")
                            {
                                alias.remove(&rd);
                            }
                        }
                    }
                }
            }
        }
    }

    for (mi, m) in modules.iter().enumerate() {
        for (ei, e) in m.exports.iter().enumerate() {
            if !e.is_data || e.forwarder || e.data_size_exact {
                continue;
            }
            let ub = e.data_size_ub.unwrap_or(0).max(0) as u64;
            let Some(init_class) =
                classify_init(m.pe, m.bytes, e.rva & !1, ub)
            else {
                continue;
            };
            let acc = data_acc.get(&(mi, ei)).cloned().unwrap_or_default();
            out.data_notes.insert(
                (mi, ei),
                DataObservedNote {
                    init_class,
                    ref_shape: ref_shape(&acc),
                    deref: acc.deref,
                    stores: acc.stores,
                },
            );
            out.data_declarations += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Return negative-code scan (cycle 313 definition, cycle 335 /
// AR10 / P168 connection)
//
// The abstract interpretation below is the cycle-313 census
// definition ported unchanged as a general mechanism (only
// identifier prefixes differ): per-register constant sets
// (cap 16, literal-provenance flag), conditional writes with
// flag-epoch complement completion, conservative exit
// exclusion.  The annotation target is the 313 primary
// candidate: a DWORD-return function whose body is closed
// (every reachable return point constant, no tail/indirect/
// falloff exit), classified negative-code (maximum <= 0,
// minimum <= -2, after the single/{0,1}/small-enum classes
// take priority), with no literal-sourced return constant.
// {0,1} closed sets and the small-enum class are not
// annotated here.  Observation only: not a signed
// status-code type claim, no per-value meaning, no closure
// claim over unexercised or indirectly reached paths, and
// the declared DWORD return type is unchanged.
// ---------------------------------------------------------------------------

const NEG_CAP: usize = 16;

#[derive(Clone, PartialEq, Debug)]
enum NegAbs {
    Bottom,
    Set(BTreeSet<i32>, bool), // values, literal-sourced
    Cond(BTreeSet<i32>, bool, u8, u32), // values, literal, cond, flag epoch
    Unknown,
}

fn neg_complement(c: u8) -> Option<u8> {
    Some(match c {
        0 => 1,
        1 => 0,
        2 => 3,
        3 => 2,
        4 => 5,
        5 => 4,
        6 => 7,
        7 => 6,
        8 => 9,
        9 => 8,
        10 => 11,
        11 => 10,
        12 => 13,
        13 => 12,
        _ => return None,
    })
}

fn neg_union_cap(a: &BTreeSet<i32>, b: &BTreeSet<i32>) -> Option<BTreeSet<i32>> {
    let u: BTreeSet<i32> = a.union(b).copied().collect();
    if u.len() > NEG_CAP {
        None
    } else {
        Some(u)
    }
}

fn neg_join(a: &NegAbs, b: &NegAbs) -> NegAbs {
    use NegAbs::*;
    match (a, b) {
        (Bottom, x) | (x, Bottom) => x.clone(),
        (Unknown, _) | (_, Unknown) => Unknown,
        (Set(s1, l1), Set(s2, l2)) => match neg_union_cap(s1, s2) {
            Some(u) => Set(u, *l1 || *l2),
            None => Unknown,
        },
        (Cond(s1, l1, c1, e1), Cond(s2, l2, c2, e2)) => {
            if c1 == c2 && e1 == e2 {
                match neg_union_cap(s1, s2) {
                    Some(u) => Cond(u, *l1 || *l2, *c1, *e1),
                    None => Unknown,
                }
            } else {
                Unknown
            }
        }
        _ => Unknown,
    }
}

/// Conditional write of `val` over `old` under cond/epoch.
fn neg_cond_write(old: &NegAbs, val: &NegAbs, cond: u8, epoch: Option<u32>) -> NegAbs {
    use NegAbs::*;
    match (old, val) {
        (_, Unknown) => Unknown,
        (Set(..), Set(..)) => neg_join(old, val),
        (Unknown, Set(v, l)) | (Bottom, Set(v, l)) => match epoch {
            Some(e) => Cond(v.clone(), *l, cond, e),
            None => Unknown,
        },
        (Cond(s1, l1, c1, e1), Set(v, l)) => {
            if Some(*e1) != epoch {
                Unknown
            } else if *c1 == cond {
                match neg_union_cap(s1, v) {
                    Some(u) => Cond(u, *l1 || *l, cond, *e1),
                    None => Unknown,
                }
            } else if neg_complement(cond) == Some(*c1) {
                match neg_union_cap(s1, v) {
                    Some(u) => Set(u, *l1 || *l),
                    None => Unknown,
                }
            } else {
                Unknown
            }
        }
        _ => Unknown,
    }
}

#[derive(Clone, PartialEq)]
struct NegState {
    regs: [NegAbs; 16],
    epoch: Option<u32>,
}

impl NegState {
    fn entry() -> NegState {
        NegState {
            regs: std::array::from_fn(|_| NegAbs::Unknown),
            epoch: Some(0),
        }
    }
    fn neg_join(&self, other: &NegState) -> NegState {
        NegState {
            regs: std::array::from_fn(|i| neg_join(&self.regs[i], &other.regs[i])),
            epoch: if self.epoch == other.epoch {
                self.epoch
            } else {
                None
            },
        }
    }
    fn write(&mut self, rd: u8, val: NegAbs, cond: u8) {
        if rd >= 16 {
            return;
        }
        if cond == 14 {
            self.regs[rd as usize] = val;
        } else {
            let old = self.regs[rd as usize].clone();
            self.regs[rd as usize] = neg_cond_write(&old, &val, cond, self.epoch);
        }
    }
    fn clobber_call(&mut self, cond: u8) {
        for r in [0u8, 1, 2, 3, 12, 14] {
            self.write(r, NegAbs::Unknown, cond);
        }
        self.bump_epoch();
    }
    fn bump_epoch(&mut self) {
        if let Some(e) = self.epoch {
            self.epoch = if e > 100_000 { None } else { Some(e + 1) };
        }
    }
}

fn neg_map_set(a: &NegAbs, f: impl Fn(i32) -> i32) -> NegAbs {
    match a {
        NegAbs::Set(s, l) => NegAbs::Set(s.iter().map(|v| f(*v)).collect(), *l),
        NegAbs::Cond(s, l, c, e) => {
            NegAbs::Cond(s.iter().map(|v| f(*v)).collect(), *l, *c, *e)
        }
        _ => NegAbs::Unknown,
    }
}

fn neg_shift_val(v: i32, ty: u8, amt: u8) -> Option<i32> {
    let u = v as u32;
    Some(match (ty, amt) {
        (0, a) => (u << a) as i32,
        (1, 0) => 0,
        (1, a) => (u >> a) as i32,
        (2, 0) => if v < 0 { -1 } else { 0 },
        (2, a) => v >> a,
        (3, 0) => return None, // rrx: carry unknown
        (3, a) => u.rotate_right(a as u32) as i32,
        _ => return None,
    })
}

/// Operand2 register value with immediate shift applied.
fn neg_shifted(state: &NegState, ins: &Insn) -> NegAbs {
    let rm = match ins.rm {
        Some(r) => r,
        None => return NegAbs::Unknown,
    };
    if ins.rs.is_some() {
        return NegAbs::Unknown;
    }
    let ty = ins.shift_type.unwrap_or(0);
    let amt = ins.shift_imm.unwrap_or(0);
    if ty == 0 && amt == 0 {
        return state.regs[rm as usize].clone();
    }
    let src = &state.regs[rm as usize];
    match src {
        NegAbs::Set(s, l) => {
            let mut out = BTreeSet::new();
            for v in s {
                match neg_shift_val(*v, ty, amt) {
                    Some(x) => {
                        out.insert(x);
                    }
                    None => return NegAbs::Unknown,
                }
            }
            NegAbs::Set(out, *l)
        }
        NegAbs::Cond(s, l, c, e) => {
            let mut out = BTreeSet::new();
            for v in s {
                match neg_shift_val(*v, ty, amt) {
                    Some(x) => {
                        out.insert(x);
                    }
                    None => return NegAbs::Unknown,
                }
            }
            NegAbs::Cond(out, *l, *c, *e)
        }
        _ => NegAbs::Unknown,
    }
}

fn neg_dp_result(state: &NegState, ins: &Insn) -> NegAbs {
    let opcode = (ins.word >> 21) & 0xF;
    let base = base_mnemonic(&ins.mnemonic);
    if ins.mnemonic.starts_with("movw") {
        return match ins.imm {
            Some(i) => NegAbs::Set([i as i32].into_iter().collect(), false),
            None => NegAbs::Unknown,
        };
    }
    if ins.mnemonic.starts_with("movt") {
        let rd = ins.rd.unwrap_or(15);
        let hi = match ins.imm {
            Some(i) => (i as u32) << 16,
            None => return NegAbs::Unknown,
        };
        return neg_map_set(&state.regs[rd as usize], |v| {
            ((v as u32 & 0xFFFF) | hi) as i32
        });
    }
    let _ = base;
    if let Some(imm) = ins.imm {
        let k = imm as u32 as i32;
        match opcode {
            13 => return NegAbs::Set([k].into_iter().collect(), false), // mov
            15 => return NegAbs::Set([!k].into_iter().collect(), false), // mvn
            _ => {}
        }
        let rn = ins.rn.unwrap_or(15);
        if rn == 15 {
            // adr-like: pc-relative address constant, literal-flagged
            let pc = ins.addr.wrapping_add(8) as i32;
            let v = match opcode {
                4 => pc.wrapping_add(k),
                2 => pc.wrapping_sub(k),
                _ => return NegAbs::Unknown,
            };
            return NegAbs::Set([v].into_iter().collect(), true);
        }
        if matches!(opcode, 5 | 6 | 7) {
            return NegAbs::Unknown; // adc/sbc/rsc: carry unknown
        }
        let src = state.regs[rn as usize].clone();
        return neg_map_set(&src, |v| match opcode {
            0 => v & k,
            1 => v ^ k,
            2 => v.wrapping_sub(k),
            3 => k.wrapping_sub(v),
            4 => v.wrapping_add(k),
            12 => v | k,
            14 => v & !k,
            _ => v,
        });
    }
    // register operand2
    let op2 = neg_shifted(state, ins);
    match opcode {
        13 => op2,
        15 => neg_map_set(&op2, |v| !v),
        0 | 1 | 2 | 3 | 4 | 12 | 14 => {
            let rn = ins.rn.unwrap_or(15);
            if rn == 15 {
                return NegAbs::Unknown;
            }
            let a = &state.regs[rn as usize];
            match (a, &op2) {
                (NegAbs::Set(s1, l1), NegAbs::Set(s2, l2)) => {
                    if s1.len() * s2.len() > NEG_CAP * NEG_CAP {
                        return NegAbs::Unknown;
                    }
                    let mut out = BTreeSet::new();
                    for x in s1 {
                        for y in s2 {
                            out.insert(match opcode {
                                0 => x & y,
                                1 => x ^ y,
                                2 => x.wrapping_sub(*y),
                                3 => y.wrapping_sub(*x),
                                4 => x.wrapping_add(*y),
                                12 => x | y,
                                _ => x & !y,
                            });
                            if out.len() > NEG_CAP {
                                return NegAbs::Unknown;
                            }
                        }
                    }
                    NegAbs::Set(out, *l1 || *l2)
                }
                _ => NegAbs::Unknown,
            }
        }
        _ => NegAbs::Unknown,
    }
}

#[allow(dead_code)]
struct NegBodyResult {
    returns: Vec<NegAbs>, // resolved r0 at each reachable return point
    tail_exit: bool,
    indirect_exit: bool,
    falloff_exit: bool,
    reachable: usize,
}

fn neg_analyze_body(
    insns: &[Insn],
    base_va: u32,
    read_word: &dyn Fn(u32) -> Option<u32>,
) -> NegBodyResult {
    let n = insns.len();
    let mut states: Vec<Option<NegState>> = vec![None; n];
    if n == 0 {
        return NegBodyResult {
            returns: vec![],
            tail_exit: false,
            indirect_exit: false,
            falloff_exit: true,
            reachable: 0,
        };
    }
    states[0] = Some(NegState::entry());
    let mut work: VecDeque<usize> = VecDeque::from([0]);
    let mut inq = vec![false; n];
    inq[0] = true;
    let end_va = base_va.wrapping_add((n * 4) as u32);
    let target_idx = |va: u32| -> Option<usize> {
        if va >= base_va && va < end_va && (va - base_va) % 4 == 0 {
            Some(((va - base_va) / 4) as usize)
        } else {
            None
        }
    };
    let mut iters = 0usize;
    while let Some(i) = work.pop_front() {
        inq[i] = false;
        iters += 1;
        if iters > 2_000_000 {
            break;
        }
        let st = match &states[i] {
            Some(s) => s.clone(),
            None => continue,
        };
        let ins = &insns[i];
        let base = base_mnemonic(&ins.mnemonic);
        let cond = ins.cond;
        let mut succ: Vec<(usize, NegState)> = Vec::new();
        let fall = |succ: &mut Vec<(usize, NegState)>, s: NegState| {
            if i + 1 < n {
                succ.push((i + 1, s));
            }
        };
        match ins.class {
            Class::Branch => {
                if base == "b" {
                    if let Some(t) = ins.branch_target.and_then(target_idx) {
                        succ.push((t, st.clone()));
                    }
                    if cond != 14 {
                        fall(&mut succ, st.clone());
                    }
                } else {
                    // bl / blx immediate: call
                    let mut s = st.clone();
                    s.clobber_call(cond);
                    fall(&mut succ, s);
                }
            }
            Class::BranchExchange => {
                if base == "blx" {
                    let mut s = st.clone();
                    s.clobber_call(cond);
                    fall(&mut succ, s);
                } else if ins.rm == Some(14) {
                    // bx lr: return
                    if cond != 14 {
                        fall(&mut succ, st.clone());
                    }
                } else {
                    // bx reg: indirect exit
                    if cond != 14 {
                        fall(&mut succ, st.clone());
                    }
                }
            }
            Class::DataProc => {
                let opcode = (ins.word >> 21) & 0xF;
                let test_op = (8..=11).contains(&opcode)
                    && !ins.mnemonic.starts_with("movw")
                    && !ins.mnemonic.starts_with("movt");
                let rd = ins.rd.unwrap_or(15);
                if test_op {
                    let mut s = st.clone();
                    s.bump_epoch();
                    fall(&mut succ, s);
                } else if rd == 15 {
                    // pc write: return (mov pc,lr) or indirect
                    if cond != 14 {
                        fall(&mut succ, st.clone());
                    }
                } else {
                    let val = neg_dp_result(&st, ins);
                    let mut s = st.clone();
                    s.write(rd, val, cond);
                    if ins.sets_flags {
                        s.bump_epoch();
                    }
                    fall(&mut succ, s);
                }
            }
            Class::LoadStore => {
                let rd = ins.rd.unwrap_or(15);
                let rn = ins.rn.unwrap_or(15);
                if ins.is_load && rd == 15 {
                    // ldr pc,...: return or indirect exit
                    if cond != 14 {
                        fall(&mut succ, st.clone());
                    }
                } else {
                    let mut s = st.clone();
                    if base.starts_with("swp")
                        || ins.mnemonic.starts_with("strex")
                    {
                        s.write(rd, NegAbs::Unknown, cond);
                    }
                    if ins.is_load {
                        let val = if base == "ldr"
                            && rn == 15
                            && ins.pre_index
                            && !ins.byte
                            && ins.rm.is_none()
                        {
                            match ins.imm.and_then(|off| {
                                read_word(
                                    ins.addr
                                        .wrapping_add(8)
                                        .wrapping_add(off as u32),
                                )
                            }) {
                                Some(w) => NegAbs::Set(
                                    [w as i32].into_iter().collect(),
                                    true,
                                ),
                                None => NegAbs::Unknown,
                            }
                        } else {
                            NegAbs::Unknown
                        };
                        s.write(rd, val, cond);
                        if (ins.mnemonic.starts_with("ldrd")
                            || ins.mnemonic.starts_with("ldrexd"))
                            && rd < 15
                        {
                            s.write(rd + 1, NegAbs::Unknown, cond);
                        }
                    }
                    if (ins.writeback || !ins.pre_index) && rn != 15 {
                        if !(ins.is_load && rn == rd) {
                            s.write(rn, NegAbs::Unknown, cond);
                        }
                    }
                    fall(&mut succ, s);
                }
            }
            Class::LoadStoreMulti => {
                if ins.is_load && ins.reglist & (1 << 15) != 0 {
                    if cond != 14 {
                        fall(&mut succ, st.clone());
                    }
                } else {
                    let mut s = st.clone();
                    if ins.is_load {
                        for r in 0..15u8 {
                            if ins.reglist & (1 << r) != 0 {
                                s.write(r, NegAbs::Unknown, cond);
                            }
                        }
                    }
                    if ins.writeback {
                        if let Some(rn) = ins.rn {
                            if rn != 15 {
                                s.write(rn, NegAbs::Unknown, cond);
                            }
                        }
                    }
                    fall(&mut succ, s);
                }
            }
            Class::Multiply => {
                let mut s = st.clone();
                if let Some(rd) = ins.rd {
                    if rd != 15 {
                        s.write(rd, NegAbs::Unknown, cond);
                    }
                }
                if ["umull", "smull", "umlal", "smlal"]
                    .iter()
                    .any(|p| ins.mnemonic.starts_with(p))
                {
                    if let Some(rn) = ins.rn {
                        if rn != 15 {
                            s.write(rn, NegAbs::Unknown, cond);
                        }
                    }
                }
                if ins.sets_flags {
                    s.bump_epoch();
                }
                fall(&mut succ, s);
            }
            Class::Svc => {
                let mut s = st.clone();
                s.clobber_call(cond);
                fall(&mut succ, s);
            }
            Class::Misc | Class::Coproc => {
                let mut s = st.clone();
                if let Some(rd) = ins.rd {
                    if rd != 15 {
                        s.write(rd, NegAbs::Unknown, cond);
                    }
                }
                if ins.mnemonic.starts_with("msr") || ins.rd == Some(15) {
                    s.bump_epoch(); // may write APSR flags
                }
                fall(&mut succ, s);
            }
            Class::Unknown => {
                // reachable data/unknown word: conservative
                let mut s = st.clone();
                for r in 0..15u8 {
                    s.write(r, NegAbs::Unknown, cond);
                }
                s.bump_epoch();
                fall(&mut succ, s);
            }
        }
        for (j, s) in succ {
            let merged = match &states[j] {
                None => s,
                Some(old) => old.neg_join(&s),
            };
            if states[j].as_ref() != Some(&merged) {
                states[j] = Some(merged);
                if !inq[j] {
                    work.push_back(j);
                    inq[j] = true;
                }
            }
        }
    }

    // classify exits / returns from final reachable states
    let mut res = NegBodyResult {
        returns: vec![],
        tail_exit: false,
        indirect_exit: false,
        falloff_exit: false,
        reachable: 0,
    };
    for (i, ins) in insns.iter().enumerate() {
        let st = match &states[i] {
            Some(s) => s,
            None => continue,
        };
        res.reachable += 1;
        let base = base_mnemonic(&ins.mnemonic);
        let cond = ins.cond;
        let resolve_r0 = |st: &NegState, cond: u8, r0_loaded: bool| -> NegAbs {
            if r0_loaded {
                return NegAbs::Unknown;
            }
            match &st.regs[0] {
                NegAbs::Set(..) => st.regs[0].clone(),
                NegAbs::Cond(v, l, c, e) => {
                    if cond == *c && st.epoch == Some(*e) {
                        NegAbs::Set(v.clone(), *l)
                    } else {
                        NegAbs::Unknown
                    }
                }
                _ => NegAbs::Unknown,
            }
        };
        let falls_off = i + 1 >= n;
        match ins.class {
            Class::Branch => {
                if base == "b" {
                    let inside = ins.branch_target.and_then(target_idx).is_some();
                    if !inside {
                        res.tail_exit = true;
                    }
                    if cond != 14 && falls_off {
                        res.falloff_exit = true;
                    }
                } else if falls_off {
                    res.falloff_exit = true;
                }
            }
            Class::BranchExchange => {
                if base == "blx" {
                    if falls_off {
                        res.falloff_exit = true;
                    }
                } else if ins.rm == Some(14) {
                    res.returns.push(resolve_r0(st, cond, false));
                    if cond != 14 && falls_off {
                        res.falloff_exit = true;
                    }
                } else {
                    res.indirect_exit = true;
                    if cond != 14 && falls_off {
                        res.falloff_exit = true;
                    }
                }
            }
            Class::DataProc => {
                let opcode = (ins.word >> 21) & 0xF;
                let test_op = (8..=11).contains(&opcode);
                if !test_op && ins.rd == Some(15) {
                    if opcode == 13 && ins.rm == Some(14) && ins.imm.is_none() {
                        res.returns.push(resolve_r0(st, cond, false));
                    } else {
                        res.indirect_exit = true;
                    }
                    if cond != 14 && falls_off {
                        res.falloff_exit = true;
                    }
                } else if falls_off {
                    res.falloff_exit = true;
                }
            }
            Class::LoadStore => {
                if ins.is_load && ins.rd == Some(15) {
                    if ins.rn == Some(13) {
                        res.returns.push(resolve_r0(st, cond, false));
                    } else {
                        res.indirect_exit = true;
                    }
                    if cond != 14 && falls_off {
                        res.falloff_exit = true;
                    }
                } else if falls_off {
                    res.falloff_exit = true;
                }
            }
            Class::LoadStoreMulti => {
                if ins.is_load && ins.reglist & (1 << 15) != 0 {
                    let r0_loaded = ins.reglist & 1 != 0;
                    res.returns.push(resolve_r0(st, cond, r0_loaded));
                    if cond != 14 && falls_off {
                        res.falloff_exit = true;
                    }
                } else if falls_off {
                    res.falloff_exit = true;
                }
            }
            _ => {
                if falls_off {
                    res.falloff_exit = true;
                }
            }
        }
    }
    res
}

/// Distinct constant count when the body is a primary
/// negative-code candidate (closed, negative-code class,
/// no literal provenance), else None.  Classification order
/// is the cycle-313 definition: single, {0,1}, small-enum
/// (3+ values in [-1, 64]) take priority over negative-code.
fn negcode_distinct(
    insns: &[Insn],
    base_va: u32,
    read_word: &dyn Fn(u32) -> Option<u32>,
) -> Option<usize> {
    let res = neg_analyze_body(insns, base_va, read_word);
    let exit_incomplete =
        res.tail_exit || res.indirect_exit || res.falloff_exit;
    let nret = res.returns.len();
    let mut all_vals: BTreeSet<i32> = BTreeSet::new();
    let mut literal = false;
    let mut nconst = 0usize;
    for r in &res.returns {
        if let NegAbs::Set(s, l) = r {
            nconst += 1;
            literal = literal || *l;
            all_vals.extend(s.iter().copied());
        }
    }
    let closed = nret >= 1 && nconst == nret && !exit_incomplete;
    if !closed || literal {
        return None;
    }
    let sz = all_vals.len();
    let mn = *all_vals.iter().next()?;
    let mx = *all_vals.iter().next_back()?;
    if sz == 1 {
        return None; // single constant
    }
    if all_vals.iter().all(|v| *v == 0 || *v == 1) {
        return None; // {0,1}: production boolish coverage
    }
    if sz >= 3 && mn >= -1 && mx <= 64 {
        return None; // small-enum class (313 gate unmet)
    }
    if mx <= 0 && mn <= -2 {
        return Some(sz);
    }
    None
}

fn scan_return_negcode(modules: &[ModuleInput], out: &mut Annotations) {
    for (mi, m) in modules.iter().enumerate() {
        let (_exports_by_rva, func_starts, _iat) =
            module_inputs(m.pe, m.bytes);
        let pdata = parse_pdata(m.pe, m.bytes);
        let starts: Vec<i64> = func_starts.iter().copied().collect();
        // Body analysis shared per start RVA within the module.
        let mut cache: HashMap<u32, Option<usize>> = HashMap::new();
        for (ei, e) in m.exports.iter().enumerate() {
            if e.forwarder || e.is_data || e.return_type != "DWORD" {
                continue;
            }
            let start = (e.rva & !1) as i64;
            let start_u = start as u32;
            let distinct = match cache.get(&start_u) {
                Some(d) => *d,
                None => {
                    let pos =
                        starts.partition_point(|&s| s <= start);
                    let next = starts
                        .get(pos)
                        .copied()
                        .unwrap_or(start + 8192);
                    let (end, is_thumb) = pdata.scan_bounds(
                        start_u,
                        next.max(start + 4) as u32,
                    );
                    let d = if is_thumb {
                        None
                    } else {
                        let size = ((end as i64 - start).min(8192))
                            .max(0) as usize;
                        match m.pe.rva_to_offset(start_u) {
                            Some(off) if off < m.bytes.len() => {
                                let code = &m.bytes
                                    [off..(off + size).min(m.bytes.len())];
                                let base_va = m
                                    .pe
                                    .image_base
                                    .wrapping_add(start_u);
                                let insns = disasm_arm(code, base_va);
                                let image_base = m.pe.image_base;
                                let pe = m.pe;
                                let bytes = m.bytes;
                                let read_word =
                                    |va: u32| -> Option<u32> {
                                        let rva = va
                                            .wrapping_sub(image_base);
                                        let o = pe.rva_to_offset(rva)?;
                                        let b = bytes.get(o..o + 4)?;
                                        Some(u32::from_le_bytes([
                                            b[0], b[1], b[2], b[3],
                                        ]))
                                    };
                                negcode_distinct(
                                    &insns, base_va, &read_word,
                                )
                            }
                            _ => None,
                        }
                    };
                    cache.insert(start_u, d);
                    d
                }
            };
            if let Some(distinct) = distinct {
                out.negcode_notes
                    .insert((mi, ei), NegCodeNote { distinct });
                out.negcode_declarations += 1;
            }
        }
    }
}


// ---------------------------------------------------------------------------
// Argument-direction scan (cycle 332 definition)
// ---------------------------------------------------------------------------

/// Conservative argument-origin tracking (positions 0..3)
/// with deref read/write events through the origin base and
/// escape events (call-arg / store-value / return / callback
/// / unknown).  Linear sweep: mov copies, add/sub immediate
/// derived origins, stack spill/reload with sp-delta
/// tracking, conditional writes clear the origin, calls
/// clear r0..r3/r12/lr, branch joins are not tracked.
/// Cycle-332 census execution definition, ported verbatim.
#[derive(Clone, Copy)]
struct DirOrigin {
    pos: u8,
    derived: bool,
}

#[derive(Default, Clone, Copy)]
struct DirEv {
    read: i64,
    write: i64,
    read_derived: i64,
    write_derived: i64,
    esc_call: i64,
    esc_store: i64,
    esc_return: i64,
    esc_callback: i64,
    esc_unknown: i64,
    scalar: i64,
}

impl DirEv {
    fn any(&self) -> bool {
        self.read + self.write + self.esc_call + self.esc_store
            + self.esc_return + self.esc_callback + self.esc_unknown
            + self.scalar
            > 0
    }
}

fn dir_is_load_mne(base: &str) -> Option<bool> {
    // Some(true)=load, Some(false)=store, None=not plain ls.
    match base {
        "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" | "ldrd"
        | "ldrex" | "ldrexb" | "ldrexh" | "ldrexd" => Some(true),
        "str" | "strb" | "strh" | "strd" | "strex" | "strexb"
        | "strexh" | "strexd" => Some(false),
        _ => None,
    }
}

fn dir_analyze_body(insns: &[Insn]) -> [DirEv; 4] {
    let mut origin: [Option<DirOrigin>; 16] = [None; 16];
    for p in 0..4u8 {
        origin[p as usize] = Some(DirOrigin { pos: p, derived: false });
    }
    let mut stack: HashMap<i64, DirOrigin> = HashMap::new();
    let mut sp_delta: i64 = 0;
    let mut sp_known = true;
    let mut ev: [DirEv; 4] = [DirEv::default(); 4];

    let lose_sp = |stack: &mut HashMap<i64, DirOrigin>,
                   sp_known: &mut bool,
                   ev: &mut [DirEv; 4]| {
        if *sp_known {
            let mut seen: HashSet<u8> = HashSet::new();
            for o in stack.values() {
                if seen.insert(o.pos) {
                    ev[o.pos as usize].esc_unknown += 1;
                }
            }
            stack.clear();
            *sp_known = false;
        }
    };

    for ins in insns {
        if ins.mnemonic.starts_with('.') {
            continue; // data word
        }
        let base = base_mnemonic(&ins.mnemonic);
        let cond_al = ins.cond == 14;
        match ins.class {
            Class::Branch => {
                if matches!(base, "bl" | "blx") {
                    for r in 0..4usize {
                        if let Some(o) = origin[r] {
                            ev[o.pos as usize].esc_call += 1;
                        }
                    }
                    for r in [0usize, 1, 2, 3, 12, 14] {
                        origin[r] = None;
                    }
                }
            }
            Class::BranchExchange => {
                if let Some(rm) = ins.rm {
                    if rm == 14 {
                        if base == "bx" {
                            if let Some(o) = origin[0] {
                                ev[o.pos as usize].esc_return += 1;
                            }
                        }
                    } else {
                        if let Some(o) = origin[rm as usize] {
                            ev[o.pos as usize].esc_callback += 1;
                        }
                        for r in 0..4usize {
                            if r as u8 != rm {
                                if let Some(o) = origin[r] {
                                    ev[o.pos as usize].esc_call += 1;
                                }
                            }
                        }
                        for r in [0usize, 1, 2, 3, 12, 14] {
                            origin[r] = None;
                        }
                    }
                }
            }
            Class::LoadStoreMulti => {
                let regs: Vec<u8> = (0..16u8)
                    .filter(|r| ins.reglist & (1u16 << r) != 0)
                    .collect();
                let n = regs.len() as i64;
                let rn = ins.rn.unwrap_or(15);
                // deref through base (non-sp) / escape-store of values
                if rn != 13 {
                    if let Some(o) = origin[rn as usize] {
                        if ins.is_load {
                            ev[o.pos as usize].read += 1;
                            if o.derived {
                                ev[o.pos as usize].read_derived += 1;
                            }
                        } else {
                            ev[o.pos as usize].write += 1;
                            if o.derived {
                                ev[o.pos as usize].write_derived += 1;
                            }
                        }
                    }
                    if !ins.is_load {
                        for r in &regs {
                            if let Some(o) = origin[*r as usize] {
                                ev[o.pos as usize].esc_store += 1;
                            }
                        }
                    }
                }
                if ins.is_load && regs.contains(&15) {
                    if let Some(o) = origin[0] {
                        ev[o.pos as usize].esc_return += 1;
                    }
                }
                if rn == 13 && sp_known && cond_al {
                    if !ins.is_load && ins.pre_index && !ins.up && ins.writeback {
                        for (k, r) in regs.iter().enumerate() {
                            let key = -sp_delta - 4 * n + 4 * k as i64;
                            match origin[*r as usize] {
                                Some(o) => {
                                    stack.insert(key, o);
                                }
                                None => {
                                    stack.remove(&key);
                                }
                            }
                        }
                        sp_delta += 4 * n;
                    } else if ins.is_load && !ins.pre_index && ins.up && ins.writeback
                    {
                        for (k, r) in regs.iter().enumerate() {
                            let key = -sp_delta + 4 * k as i64;
                            origin[*r as usize] = stack.remove(&key);
                        }
                        sp_delta -= 4 * n;
                    } else if ins.is_load {
                        for r in &regs {
                            origin[*r as usize] = None;
                        }
                        if ins.writeback {
                            lose_sp(&mut stack, &mut sp_known, &mut ev);
                        }
                    } else if ins.writeback {
                        lose_sp(&mut stack, &mut sp_known, &mut ev);
                    }
                } else {
                    if ins.is_load {
                        for r in &regs {
                            origin[*r as usize] = None;
                        }
                    }
                    if ins.writeback || !ins.pre_index {
                        if rn == 13 {
                            lose_sp(&mut stack, &mut sp_known, &mut ev);
                        } else {
                            origin[rn as usize] = None;
                        }
                    }
                }
            }
            Class::LoadStore => {
                let rd = ins.rd.unwrap_or(15);
                let rn = ins.rn.unwrap_or(15);
                if matches!(base, "swp" | "swpb") {
                    if rn != 13 {
                        if let Some(o) = origin[rn as usize] {
                            ev[o.pos as usize].read += 1;
                            ev[o.pos as usize].write += 1;
                            if o.derived {
                                ev[o.pos as usize].read_derived += 1;
                                ev[o.pos as usize].write_derived += 1;
                            }
                        }
                    }
                    if let Some(rm) = ins.rm {
                        if let Some(o) = origin[rm as usize] {
                            ev[o.pos as usize].esc_store += 1;
                        }
                    }
                    origin[rd as usize] = None;
                    continue;
                }
                let load = dir_is_load_mne(base).unwrap_or(ins.is_load);
                // deref event through base
                if rn != 13 && rn != 15 {
                    if let Some(o) = origin[rn as usize] {
                        if load {
                            ev[o.pos as usize].read += 1;
                            if o.derived {
                                ev[o.pos as usize].read_derived += 1;
                            }
                        } else {
                            ev[o.pos as usize].write += 1;
                            if o.derived {
                                ev[o.pos as usize].write_derived += 1;
                            }
                        }
                    }
                }
                // index reg origin = scalar use
                if let Some(rm) = ins.rm {
                    if dir_is_load_mne(base).is_some() {
                        if let Some(o) = origin[rm as usize] {
                            ev[o.pos as usize].scalar += 1;
                        }
                    }
                }
                if load {
                    let mut new_origin = None;
                    if cond_al
                        && base == "ldr"
                        && rn == 13
                        && ins.pre_index
                        && !ins.writeback
                        && ins.rm.is_none()
                        && sp_known
                    {
                        if let Some(off) = ins.imm {
                            new_origin = stack.get(&(off - sp_delta)).copied();
                        }
                    }
                    origin[rd as usize] = new_origin;
                    if base == "ldrd" && rd < 15 {
                        origin[(rd + 1) as usize] = None;
                    }
                } else {
                    // store: value escape or spill
                    let spill = cond_al
                        && base == "str"
                        && rn == 13
                        && ins.pre_index
                        && !ins.writeback
                        && ins.rm.is_none()
                        && sp_known;
                    if spill {
                        if let Some(off) = ins.imm {
                            let key = off - sp_delta;
                            match origin[rd as usize] {
                                Some(o) => {
                                    stack.insert(key, o);
                                }
                                None => {
                                    stack.remove(&key);
                                }
                            }
                        }
                    } else if rn != 13 {
                        if let Some(o) = origin[rd as usize] {
                            ev[o.pos as usize].esc_store += 1;
                        }
                        if base == "strd" && rd < 15 {
                            if let Some(o) = origin[(rd + 1) as usize] {
                                ev[o.pos as usize].esc_store += 1;
                            }
                        }
                    } else if let Some(o) = origin[rd as usize] {
                        // untracked stack store of origin
                        ev[o.pos as usize].esc_unknown += 1;
                    }
                }
                if ins.writeback || !ins.pre_index {
                    if rn == 13 {
                        // post-index sp adjust: tracked if imm known
                        if cond_al && ins.rm.is_none() {
                            if let Some(off) = ins.imm {
                                sp_delta -= if ins.up { off } else { -off };
                            } else {
                                lose_sp(&mut stack, &mut sp_known, &mut ev);
                            }
                        } else {
                            lose_sp(&mut stack, &mut sp_known, &mut ev);
                        }
                    } else {
                        origin[rn as usize] = None;
                    }
                }
            }
            Class::DataProc => {
                let opcode = (ins.word >> 21) & 0xF;
                let rd = ins.rd.unwrap_or(15);
                let rn = ins.rn;
                let rm = ins.rm;
                // scalar use of origin inputs (descriptive)
                for r in [rn, rm].into_iter().flatten() {
                    if let Some(o) = origin[r as usize] {
                        ev[o.pos as usize].scalar += 1;
                    }
                }
                if matches!(opcode, 8 | 9 | 10 | 11) {
                    // tst/teq/cmp/cmn: no dest
                    continue;
                }
                let mut new_origin = None;
                if cond_al {
                    if opcode == 13 {
                        // mov rd, rm (reg) propagates; mov rd,#imm clears
                        if let Some(rmr) = rm {
                            if ins.imm.is_none()
                                && ins.shift_imm.unwrap_or(0) == 0
                                && ins.shift_type.unwrap_or(0) == 0
                                && ins.rs.is_none()
                            {
                                new_origin = origin[rmr as usize];
                            }
                        }
                    } else if matches!(opcode, 4 | 2) {
                        // add/sub rd, rn, #imm derived
                        if let (Some(rnr), Some(_)) = (rn, ins.imm) {
                            if let Some(o) = origin[rnr as usize] {
                                new_origin = Some(DirOrigin {
                                    pos: o.pos,
                                    derived: true,
                                });
                            }
                        }
                    }
                }
                if rd == 13 {
                    // sp adjust: add/sub sp, sp, #imm tracked
                    if cond_al && rn == Some(13) && matches!(opcode, 4 | 2) {
                        if let Some(imm) = ins.imm {
                            sp_delta += if opcode == 2 { imm } else { -imm };
                        } else {
                            lose_sp(&mut stack, &mut sp_known, &mut ev);
                        }
                    } else {
                        lose_sp(&mut stack, &mut sp_known, &mut ev);
                    }
                } else if rd < 15 {
                    origin[rd as usize] = new_origin;
                }
            }
            Class::Multiply => {
                for r in [ins.rn, ins.rm, ins.rs].into_iter().flatten() {
                    if let Some(o) = origin[r as usize] {
                        ev[o.pos as usize].scalar += 1;
                    }
                }
                if let Some(rd) = ins.rd {
                    if rd < 15 {
                        origin[rd as usize] = None;
                    }
                }
                // long multiply second dest in rn field encoding
                if matches!(base, "umull" | "umlal" | "smull" | "smlal") {
                    if let Some(rn) = ins.rn {
                        if rn < 15 {
                            origin[rn as usize] = None;
                        }
                    }
                }
            }
            Class::Misc => {
                // clz etc: dest rd cleared, input scalar
                if let Some(rm) = ins.rm {
                    if let Some(o) = origin[rm as usize] {
                        ev[o.pos as usize].scalar += 1;
                    }
                }
                if let Some(rd) = ins.rd {
                    if rd < 15 {
                        origin[rd as usize] = None;
                    }
                }
            }
            Class::Coproc | Class::Svc | Class::Unknown => {
                let mut seen: HashSet<u8> = HashSet::new();
                for o in origin.iter().flatten() {
                    if seen.insert(o.pos) {
                        ev[o.pos as usize].esc_unknown += 1;
                    }
                }
                origin = [None; 16];
            }
        }
    }
    ev
}


/// Candidate predicate for one slot summary: read-only
/// (>=2 deref reads, no write, no escape) or write-only
/// (>=1 deref write, no read, no escape).  The caller
/// applies the declared-type condition.
fn dir_note(pos: usize, e: &DirEv) -> Option<DirNote> {
    let esc = e.esc_call
        + e.esc_store
        + e.esc_return
        + e.esc_callback
        + e.esc_unknown;
    if esc != 0 {
        return None;
    }
    if e.read >= 2 && e.write == 0 {
        return Some(DirNote {
            pos,
            kind: DirKind::ReadOnly { reads: e.read },
        });
    }
    if e.write >= 1 && e.read == 0 {
        return Some(DirNote {
            pos,
            kind: DirKind::WriteOnly { writes: e.write },
        });
    }
    None
}

fn scan_arg_direction(modules: &[ModuleInput], out: &mut Annotations) {
    for (mi, m) in modules.iter().enumerate() {
        let (_exports_by_rva, func_starts, _iat) =
            module_inputs(m.pe, m.bytes);
        let pdata = parse_pdata(m.pe, m.bytes);
        let starts: Vec<i64> = func_starts.iter().copied().collect();
        // Body analysis shared per start RVA within the module.
        let mut cache: HashMap<u32, Option<[DirEv; 4]>> =
            HashMap::new();
        for (ei, e) in m.exports.iter().enumerate() {
            if e.forwarder || e.is_data {
                continue;
            }
            let start = (e.rva & !1) as i64;
            let start_u = start as u32;
            let events = match cache.get(&start_u) {
                Some(v) => *v,
                None => {
                    let pos =
                        starts.partition_point(|&s| s <= start);
                    let next = starts
                        .get(pos)
                        .copied()
                        .unwrap_or(start + 8192);
                    let (end, is_thumb) = pdata.scan_bounds(
                        start_u,
                        next.max(start + 4) as u32,
                    );
                    let v = if is_thumb {
                        None
                    } else {
                        let size = ((end as i64 - start).min(8192))
                            .max(0) as usize;
                        match m.pe.rva_to_offset(start_u) {
                            Some(off) if off < m.bytes.len() => {
                                let code = &m.bytes
                                    [off..(off + size).min(m.bytes.len())];
                                let base_va = m
                                    .pe
                                    .image_base
                                    .wrapping_add(start_u);
                                let insns = disasm_arm(code, base_va);
                                Some(dir_analyze_body(&insns))
                            }
                            _ => None,
                        }
                    };
                    cache.insert(start_u, v);
                    v
                }
            };
            let Some(events) = events else {
                continue;
            };
            for p in 0..4usize {
                let Some(t) = e.param_types.get(p) else {
                    continue;
                };
                if t != "LPVOID" && !t.starts_with("WINCE_KIT_OPAQUE")
                {
                    continue;
                }
                if let Some(note) = dir_note(p, &events[p]) {
                    match note.kind {
                        DirKind::ReadOnly { .. } => {
                            out.dir_read_slots += 1
                        }
                        DirKind::WriteOnly { .. } => {
                            out.dir_write_slots += 1
                        }
                    }
                    out.dir_notes.entry((mi, ei)).or_default().push(note);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Argument loop-count scan (cycle 344 definition)
// ---------------------------------------------------------------------------

fn loopcount_opcode(ins: &Insn) -> u32 {
    (ins.word >> 21) & 0xF
}

/// Conservative destination regs. None = unknown, clear all
/// origins (cycle 344 census definition).
fn loopcount_dests(ins: &Insn) -> Option<Vec<u8>> {
    if ins.mnemonic.starts_with('.') {
        return None;
    }
    let base = base_mnemonic(&ins.mnemonic);
    let mut out: Vec<u8> = Vec::new();
    match ins.class {
        Class::DataProc => {
            if !matches!(loopcount_opcode(ins), 8 | 9 | 10 | 11) {
                if let Some(r) = ins.rd {
                    out.push(r);
                }
            }
        }
        Class::Multiply => {
            if let Some(r) = ins.rd {
                out.push(r);
            }
            if let Some(r) = ins.rn {
                out.push(r);
            }
        }
        Class::LoadStore => {
            let load = matches!(
                base,
                "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh"
                    | "ldrd" | "ldrex" | "ldrexb" | "ldrexh"
                    | "ldrexd"
            );
            if matches!(base, "swp" | "swpb") || load {
                if let Some(r) = ins.rd {
                    out.push(r);
                    if base == "ldrd" && r < 15 {
                        out.push(r + 1);
                    }
                }
            }
            if ins.writeback || !ins.pre_index {
                if let Some(r) = ins.rn {
                    out.push(r);
                }
            }
        }
        Class::LoadStoreMulti => {
            if ins.is_load {
                for r in 0..16u8 {
                    if ins.reglist & (1u16 << r) != 0 {
                        out.push(r);
                    }
                }
            }
            if ins.writeback || !ins.pre_index {
                if let Some(r) = ins.rn {
                    out.push(r);
                }
            }
        }
        Class::Branch | Class::BranchExchange => {
            if matches!(base, "bl" | "blx") {
                out.push(14);
            }
        }
        Class::Coproc | Class::Svc | Class::Misc | Class::Unknown => {
            return None
        }
    }
    Some(out)
}

/// Conditional branch within next 2 insns: (dist, cond, target).
fn loopcount_cond_branch_after(
    insns: &[Insn],
    i: usize,
) -> Option<(usize, u8, u32)> {
    for d in 1..=2usize {
        let j = i + d;
        if j >= insns.len() {
            break;
        }
        let b = &insns[j];
        if b.class == Class::Branch
            && base_mnemonic(&b.mnemonic) == "b"
            && b.cond != 14
        {
            if let Some(t) = b.branch_target {
                return Some((d, b.cond, t));
            }
        }
    }
    None
}

/// Primary loop-count events per argument position (cycle 344
/// definition): `subs rn,rn,#1` on an argument-origin register
/// plus a conditional backward branch within the next two
/// instructions.  Conservative origin tracking: unconditional
/// register mov copy only; writes clear the destination
/// origin, calls clear r0-r3/lr, unknown/coproc/SVC/misc and
/// data words clear all origins; stack and arithmetic routes
/// are not tracked (linear sweep).
fn loopcount_analyze_body(insns: &[Insn], base_va: u32) -> [i64; 4] {
    let mut origin: [i8; 16] = [-1; 16];
    for r in 0..4 {
        origin[r] = r as i8;
    }
    let mut ev = [0i64; 4];
    for i in 0..insns.len() {
        let ins = &insns[i];
        if ins.class == Class::DataProc
            && loopcount_opcode(ins) == 2
            && ins.cond == 14
            && !ins.mnemonic.starts_with('.')
        {
            if let (Some(rd), Some(rn), Some(imm)) =
                (ins.rd, ins.rn, ins.imm)
            {
                let pos = origin[rn as usize];
                if pos >= 0
                    && imm == 1
                    && ins.sets_flags
                    && rd == rn
                {
                    if let Some((_dist, _bcond, target)) =
                        loopcount_cond_branch_after(insns, i)
                    {
                        if target >= base_va && target <= ins.addr {
                            ev[pos as usize] += 1;
                        }
                    }
                }
            }
        }
        // Origin update.
        let base = base_mnemonic(&ins.mnemonic);
        if matches!(base, "bl" | "blx")
            && matches!(
                ins.class,
                Class::Branch | Class::BranchExchange
            )
        {
            for r in 0..4 {
                origin[r] = -1;
            }
            origin[14] = -1;
            continue;
        }
        let mut propagated: Option<(u8, i8)> = None;
        if ins.class == Class::DataProc
            && loopcount_opcode(ins) == 13
            && ins.cond == 14
            && !ins.sets_flags
            && ins.imm.is_none()
        {
            let shifted = matches!(ins.shift_imm, Some(s) if s != 0)
                || ins.rs.is_some();
            if !shifted {
                if let (Some(dst), Some(src)) = (ins.rd, ins.rm) {
                    if origin[src as usize] >= 0 {
                        propagated =
                            Some((dst, origin[src as usize]));
                    }
                }
            }
        }
        match loopcount_dests(ins) {
            Some(ds) => {
                for d in ds {
                    origin[d as usize] = -1;
                }
            }
            None => origin = [-1; 16],
        }
        if let Some((dst, pos)) = propagated {
            origin[dst as usize] = pos;
        }
    }
    ev
}

fn scan_arg_loopcount(modules: &[ModuleInput], out: &mut Annotations) {
    for (mi, m) in modules.iter().enumerate() {
        let (_exports_by_rva, func_starts, _iat) =
            module_inputs(m.pe, m.bytes);
        let pdata = parse_pdata(m.pe, m.bytes);
        let starts: Vec<i64> = func_starts.iter().copied().collect();
        // Body analysis shared per start RVA within the module.
        let mut cache: HashMap<u32, Option<[i64; 4]>> =
            HashMap::new();
        for (ei, e) in m.exports.iter().enumerate() {
            if e.forwarder || e.is_data {
                continue;
            }
            if e.param_types.iter().any(|t| t == "...") {
                continue;
            }
            let start = (e.rva & !1) as i64;
            let start_u = start as u32;
            let events = match cache.get(&start_u) {
                Some(v) => *v,
                None => {
                    let pos =
                        starts.partition_point(|&s| s <= start);
                    let next = starts
                        .get(pos)
                        .copied()
                        .unwrap_or(start + 8192);
                    let (end, is_thumb) = pdata.scan_bounds(
                        start_u,
                        next.max(start + 4) as u32,
                    );
                    let v = if is_thumb {
                        None
                    } else {
                        let size = ((end as i64 - start).min(8192))
                            .max(0) as usize;
                        match m.pe.rva_to_offset(start_u) {
                            Some(off) if off < m.bytes.len() => {
                                let code = &m.bytes
                                    [off..(off + size).min(m.bytes.len())];
                                let base_va = m
                                    .pe
                                    .image_base
                                    .wrapping_add(start_u);
                                let insns = disasm_arm(code, base_va);
                                Some(loopcount_analyze_body(
                                    &insns, base_va,
                                ))
                            }
                            _ => None,
                        }
                    };
                    cache.insert(start_u, v);
                    v
                }
            };
            let Some(events) = events else {
                continue;
            };
            for p in 0..4usize {
                let Some(t) = e.param_types.get(p) else {
                    continue;
                };
                if t != "DWORD" || events[p] < 1 {
                    continue;
                }
                out.loopcount_slots += 1;
                out.loopcount_notes
                    .entry((mi, ei))
                    .or_default()
                    .push(LoopCountNote {
                        pos: p,
                        events: events[p],
                    });
            }
        }
    }
}


// ---------------------------------------------------------------------------
// Argument unread-overwrite scan (cycle 340 definition)
// ---------------------------------------------------------------------------

/// Entry straight-line prefix state per argument position
/// (cycle 340 definition): 0=unresolved, 1=read-first,
/// 2=overwritten-unread, 3=return-unread (r1-r3 only).
/// Unconditional instructions from the entry, cap 128, stop
/// at the first conditional / branch / call / return /
/// unknown / coproc / SVC / misc / data word.  Read/write
/// sets are conservative per instruction class; a slot is
/// overwritten-unread only when an unconditional write hits
/// it while it is not in the same instruction's read set.
/// Returns (states, prefix length, stop kind).
fn unread_ow_analyze_body(insns: &[Insn]) -> ([u8; 4], usize, u8) {
    let mut st = [0u8; 4];
    let mut len = 0usize;
    let mut stop = 0u8;
    for ins in insns.iter().take(128) {
        if ins.mnemonic.starts_with('.') {
            stop = 5;
            break;
        }
        if ins.cond != 14 {
            stop = 1;
            break;
        }
        let base = base_mnemonic(&ins.mnemonic);
        // Return forms: bx lr, mov pc, lr.
        let is_return = (base == "bx" && ins.rm == Some(14))
            || (ins.class == Class::DataProc
                && ((ins.word >> 21) & 0xF) == 13
                && ins.rd == Some(15)
                && ins.rm == Some(14));
        if is_return {
            if st[0] == 0 {
                st[0] = 1;
            }
            for p in 1..4 {
                if st[p] == 0 {
                    st[p] = 3;
                }
            }
            stop = 3;
            len += 1;
            break;
        }
        let mut reads = [false; 16];
        let mut writes = [false; 16];
        match ins.class {
            Class::DataProc => {
                let opcode = (ins.word >> 21) & 0xF;
                if matches!(opcode, 13 | 15) {
                    if let Some(r) = ins.rm {
                        reads[r as usize] = true;
                    }
                } else {
                    if let Some(r) = ins.rn {
                        reads[r as usize] = true;
                    }
                    if let Some(r) = ins.rm {
                        reads[r as usize] = true;
                    }
                }
                if let Some(r) = ins.rs {
                    reads[r as usize] = true;
                }
                if !matches!(opcode, 8 | 9 | 10 | 11) {
                    if let Some(r) = ins.rd {
                        writes[r as usize] = true;
                    }
                }
                if ins.rd == Some(15)
                    && !matches!(opcode, 8 | 9 | 10 | 11)
                {
                    // pc write: control flow, apply reads, stop.
                    stop = 2;
                    for p in 0..4 {
                        if st[p] == 0 && reads[p] {
                            st[p] = 1;
                        }
                    }
                    len += 1;
                    break;
                }
            }
            Class::Multiply => {
                for r in [ins.rn, ins.rm, ins.rs]
                    .into_iter()
                    .flatten()
                {
                    reads[r as usize] = true;
                }
                if let Some(r) = ins.rd {
                    writes[r as usize] = true;
                }
            }
            Class::LoadStore => {
                if let Some(r) = ins.rn {
                    reads[r as usize] = true;
                }
                if let Some(r) = ins.rm {
                    reads[r as usize] = true;
                }
                let load = matches!(
                    base,
                    "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh"
                        | "ldrd" | "ldrex" | "ldrexb" | "ldrexh"
                        | "ldrexd"
                );
                if matches!(base, "swp" | "swpb") {
                    if let Some(r) = ins.rd {
                        writes[r as usize] = true;
                    }
                } else if load {
                    if let Some(r) = ins.rd {
                        writes[r as usize] = true;
                        if base == "ldrd" && r < 15 {
                            writes[(r + 1) as usize] = true;
                        }
                    }
                } else if let Some(r) = ins.rd {
                    reads[r as usize] = true;
                    if base == "strd" && r < 15 {
                        reads[(r + 1) as usize] = true;
                    }
                }
                if ins.writeback || !ins.pre_index {
                    if let Some(r) = ins.rn {
                        // Read before writeback.
                        reads[r as usize] = true;
                        writes[r as usize] = true;
                    }
                }
                if load && ins.rd == Some(15) {
                    stop = 2;
                    for p in 0..4 {
                        if st[p] == 0 && reads[p] {
                            st[p] = 1;
                        }
                    }
                    len += 1;
                    break;
                }
            }
            Class::LoadStoreMulti => {
                if let Some(r) = ins.rn {
                    reads[r as usize] = true;
                }
                if ins.is_load && (ins.reglist & (1u16 << 15)) != 0
                {
                    stop = 6;
                    break;
                }
                for r in 0..16u8 {
                    if ins.reglist & (1u16 << r) != 0 {
                        if ins.is_load {
                            writes[r as usize] = true;
                        } else {
                            reads[r as usize] = true;
                        }
                    }
                }
                if ins.writeback || !ins.pre_index {
                    if let Some(r) = ins.rn {
                        reads[r as usize] = true;
                        writes[r as usize] = true;
                    }
                }
            }
            Class::Branch | Class::BranchExchange => {
                stop = 2;
                break;
            }
            Class::Coproc | Class::Svc | Class::Misc
            | Class::Unknown => {
                stop = 4;
                break;
            }
        }
        for p in 0..4 {
            if st[p] == 0 {
                if reads[p] {
                    st[p] = 1;
                } else if writes[p] {
                    st[p] = 2;
                }
            }
        }
        len += 1;
        if st.iter().all(|s| *s != 0) {
            break;
        }
    }
    (st, len, stop)
}

fn scan_arg_unread_ow(modules: &[ModuleInput], out: &mut Annotations) {
    for (mi, m) in modules.iter().enumerate() {
        let (_exports_by_rva, func_starts, _iat) =
            module_inputs(m.pe, m.bytes);
        let pdata = parse_pdata(m.pe, m.bytes);
        let starts: Vec<i64> = func_starts.iter().copied().collect();
        // Body analysis shared per start RVA within the module.
        let mut cache: HashMap<u32, Option<[u8; 4]>> =
            HashMap::new();
        for (ei, e) in m.exports.iter().enumerate() {
            if e.forwarder || e.is_data {
                continue;
            }
            if e.param_types.iter().any(|t| t == "...") {
                continue;
            }
            let argc = e.param_types.len();
            if !(1..=4).contains(&argc) {
                continue;
            }
            let start = (e.rva & !1) as i64;
            let start_u = start as u32;
            let states = match cache.get(&start_u) {
                Some(v) => *v,
                None => {
                    let pos =
                        starts.partition_point(|&s| s <= start);
                    let next = starts
                        .get(pos)
                        .copied()
                        .unwrap_or(start + 8192);
                    let (end, is_thumb) = pdata.scan_bounds(
                        start_u,
                        next.max(start + 4) as u32,
                    );
                    let v = if is_thumb {
                        None
                    } else {
                        let size = ((end as i64 - start).min(8192))
                            .max(0) as usize;
                        match m.pe.rva_to_offset(start_u) {
                            Some(off) if off < m.bytes.len() => {
                                let code = &m.bytes
                                    [off..(off + size).min(m.bytes.len())];
                                let base_va = m
                                    .pe
                                    .image_base
                                    .wrapping_add(start_u);
                                let insns = disasm_arm(code, base_va);
                                Some(
                                    unread_ow_analyze_body(&insns).0,
                                )
                            }
                            _ => None,
                        }
                    };
                    cache.insert(start_u, v);
                    v
                }
            };
            let Some(states) = states else {
                continue;
            };
            // Candidate M-UNREAD-OW-T: trailing argument
            // overwritten unread in the entry prefix.
            if states[argc - 1] == 2 {
                out.unread_ow_declarations += 1;
                out.unread_ow_notes
                    .entry((mi, ei))
                    .or_default()
                    .push(UnreadOwNote { pos: argc - 1 });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Return constant-selection scan (cycle 348 definition)
// ---------------------------------------------------------------------------

/// Argument-origin update (cycle 348 census definition):
/// unconditional register mov copy propagates the origin;
/// writes clear the destination origin (conditional writes
/// too), calls clear r0-r3/lr, unknown/coproc/SVC/misc and
/// data words clear all origins.  Stack and arithmetic routes
/// are not tracked (linear sweep).  Destination sets are the
/// same conservative definition as the loop-count scan.
fn sel_apply_origin(ins: &Insn, origin: &mut [i8; 16]) {
    let base = base_mnemonic(&ins.mnemonic);
    if matches!(base, "bl" | "blx")
        && matches!(
            ins.class,
            Class::Branch | Class::BranchExchange
        )
    {
        for r in 0..4 {
            origin[r] = -1;
        }
        origin[14] = -1;
        return;
    }
    let mut prop: Option<(u8, i8)> = None;
    if ins.class == Class::DataProc
        && ins.cond == 14
        && !ins.sets_flags
        && loopcount_opcode(ins) == 13
    {
        let shifted = matches!(ins.shift_imm, Some(s) if s != 0)
            || ins.rs.is_some();
        if ins.imm.is_none() && !shifted {
            if let (Some(dst), Some(src)) = (ins.rd, ins.rm) {
                if origin[src as usize] >= 0 {
                    prop = Some((dst, origin[src as usize]));
                }
            }
        }
    }
    match loopcount_dests(ins) {
        Some(ds) => {
            for d in ds {
                origin[d as usize] = -1;
            }
        }
        None => {
            *origin = [-1; 16];
            return;
        }
    }
    if let Some((dst, pos)) = prop {
        origin[dst as usize] = pos;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum SelOperand {
    Const(i32),
    Arg(i8),
    Other,
}

/// Operand of a conditional mov/mvn to r0 (cond 0..13, no S),
/// cycle 348 definition.  `second` = second insn of a pair
/// (arg source r0 disallowed: it receives the first insn's
/// conditional overwrite).
fn sel_condmov_operand(
    ins: &Insn,
    origin: &[i8; 16],
    second: bool,
) -> Option<SelOperand> {
    if ins.class != Class::DataProc
        || ins.cond > 13
        || ins.sets_flags
        || ins.rd != Some(0)
        || ins.mnemonic.starts_with('.')
    {
        return None;
    }
    match loopcount_opcode(ins) {
        13 => {
            if let Some(imm) = ins.imm {
                if ins.rm.is_none() {
                    return Some(SelOperand::Const(
                        imm as u32 as i32,
                    ));
                }
                return Some(SelOperand::Other);
            }
            let shifted =
                matches!(ins.shift_imm, Some(s) if s != 0)
                    || ins.rs.is_some();
            if shifted {
                return Some(SelOperand::Other);
            }
            match ins.rm {
                Some(src) => {
                    if second && src == 0 {
                        return Some(SelOperand::Other);
                    }
                    let pos = origin[src as usize];
                    if pos >= 0 {
                        Some(SelOperand::Arg(pos))
                    } else {
                        Some(SelOperand::Other)
                    }
                }
                None => Some(SelOperand::Other),
            }
        }
        15 => match ins.imm {
            Some(imm) if ins.rm.is_none() => Some(
                SelOperand::Const(!(imm as u32) as i32),
            ),
            _ => Some(SelOperand::Other),
        },
        _ => None,
    }
}

fn sel_is_return(ins: &Insn) -> bool {
    if ins.cond != 14 || ins.mnemonic.starts_with('.') {
        return false;
    }
    let base = base_mnemonic(&ins.mnemonic);
    match ins.class {
        Class::BranchExchange => {
            base == "bx" && ins.rm == Some(14)
        }
        Class::DataProc => {
            loopcount_opcode(ins) == 13
                && ins.rd == Some(15)
                && ins.rm == Some(14)
                && ins.imm.is_none()
        }
        Class::LoadStoreMulti => {
            ins.is_load && (ins.reglist & (1u16 << 15)) != 0
        }
        _ => false,
    }
}

/// Return-deciding check for a pair ending at index `end`
/// (inclusive): an unconditional return within the next 4
/// insns with no r0/pc write, branch, call or unknown insn
/// in between (cycle 348 definition).
fn sel_deciding_return(insns: &[Insn], end: usize) -> bool {
    for j in (end + 1)..=(end + 4).min(insns.len().saturating_sub(1))
    {
        let ins = &insns[j];
        if sel_is_return(ins) {
            return true;
        }
        if matches!(
            ins.class,
            Class::Branch
                | Class::BranchExchange
                | Class::Coproc
                | Class::Svc
                | Class::Misc
                | Class::Unknown
        ) || ins.mnemonic.starts_with('.')
        {
            return false;
        }
        match loopcount_dests(ins) {
            Some(ds) => {
                if ds.contains(&0) || ds.contains(&15) {
                    return false;
                }
            }
            None => return false,
        }
    }
    false
}

/// Return-deciding constant/constant complementary selection
/// pair events in one body (cycle 348 M-SEL-CONST
/// definition): two consecutive conditional mov/mvn to r0
/// with complementary conds, distinct constant values in
/// [-64,64] with at least one outside {0,1}.  Pair
/// classification and consumption follow the census exactly
/// ({0,1} pairs, out-of-band pairs and arg/const pairs are
/// classified for consumption but never counted or shown).
fn sel_const_analyze_body(insns: &[Insn]) -> i64 {
    let mut events = 0i64;
    let mut origin: [i8; 16] = [-1; 16];
    for r in 0..4 {
        origin[r] = r as i8;
    }
    let mut i = 0usize;
    while i < insns.len() {
        let ins = &insns[i];
        let mut consumed_pair = false;
        if i + 1 < insns.len() {
            let a = sel_condmov_operand(ins, &origin, false);
            let b =
                sel_condmov_operand(&insns[i + 1], &origin, true);
            if let (Some(oa), Some(ob)) = (a, b) {
                let comp = insns[i + 1].cond == (ins.cond ^ 1);
                // classify (cycle 348): Const = primary
                // constant/constant, Const01 / ConstBig /
                // Arg consume the pair without counting.
                enum Kind {
                    Const,
                    Other,
                    None,
                }
                let in_band = |v: i32| (-64..=64).contains(&v);
                let kind = match (oa, ob) {
                    (SelOperand::Const(x), SelOperand::Const(y)) => {
                        if x == y {
                            Kind::None
                        } else if in_band(x) && in_band(y) {
                            if (x == 0 || x == 1)
                                && (y == 0 || y == 1)
                            {
                                Kind::Other
                            } else {
                                Kind::Const
                            }
                        } else {
                            Kind::Other
                        }
                    }
                    (SelOperand::Arg(_), SelOperand::Const(c))
                    | (SelOperand::Const(c), SelOperand::Arg(_)) => {
                        if in_band(c) {
                            Kind::Other
                        } else {
                            Kind::None
                        }
                    }
                    _ => Kind::None,
                };
                if comp
                    && matches!(kind, Kind::Const)
                    && sel_deciding_return(insns, i + 1)
                {
                    events += 1;
                }
                if !matches!(kind, Kind::None) {
                    consumed_pair = true;
                }
            }
        }
        sel_apply_origin(ins, &mut origin);
        if consumed_pair {
            sel_apply_origin(&insns[i + 1], &mut origin);
            i += 2;
        } else {
            i += 1;
        }
    }
    events
}

fn scan_return_sel_const(
    modules: &[ModuleInput],
    out: &mut Annotations,
) {
    for (mi, m) in modules.iter().enumerate() {
        let (_exports_by_rva, func_starts, _iat) =
            module_inputs(m.pe, m.bytes);
        let pdata = parse_pdata(m.pe, m.bytes);
        let starts: Vec<i64> = func_starts.iter().copied().collect();
        // Body analysis shared per start RVA within the module.
        let mut cache: HashMap<u32, Option<i64>> = HashMap::new();
        for (ei, e) in m.exports.iter().enumerate() {
            if e.forwarder || e.is_data || e.return_type != "DWORD"
            {
                continue;
            }
            let start = (e.rva & !1) as i64;
            let start_u = start as u32;
            let events = match cache.get(&start_u) {
                Some(v) => *v,
                None => {
                    let pos =
                        starts.partition_point(|&s| s <= start);
                    let next = starts
                        .get(pos)
                        .copied()
                        .unwrap_or(start + 8192);
                    let (end, is_thumb) = pdata.scan_bounds(
                        start_u,
                        next.max(start + 4) as u32,
                    );
                    let v = if is_thumb {
                        None
                    } else {
                        let size = ((end as i64 - start).min(8192))
                            .max(0) as usize;
                        match m.pe.rva_to_offset(start_u) {
                            Some(off) if off < m.bytes.len() => {
                                let code = &m.bytes
                                    [off..(off + size).min(m.bytes.len())];
                                let base_va = m
                                    .pe
                                    .image_base
                                    .wrapping_add(start_u);
                                let insns = disasm_arm(code, base_va);
                                Some(sel_const_analyze_body(&insns))
                            }
                            _ => None,
                        }
                    };
                    cache.insert(start_u, v);
                    v
                }
            };
            // Candidate M-SEL-CONST: at least one
            // return-deciding constant-selection pair.
            if let Some(events) = events {
                if events >= 1 {
                    out.sel_const_declarations += 1;
                    out.sel_const_notes
                        .insert((mi, ei), SelConstNote { events });
                }
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::Section;

    fn insns(words: &[u32]) -> Vec<Insn> {
        let mut code = Vec::new();
        for w in words {
            code.extend_from_slice(&w.to_le_bytes());
        }
        disasm_arm(&code, 0x1000)
    }

    #[test]
    fn compare_chain_and_bounds_shapes() {
        // cmp r0,#1; beq; cmp r0,#2; bne; cmp r0,#5; beq; bx lr
        let s = analyze_function(&insns(&[
            0xE350_0001, 0x0A00_0000, 0xE350_0002, 0x1A00_0000,
            0xE350_0005, 0x0A00_0000, 0xE12F_FF1E,
        ]));
        assert_eq!(
            arg_domain_note(0, &s[0]),
            Some(ArgDomainNote {
                pos: 0,
                kind: ArgDomainKind::CompareChain {
                    distinct: 3,
                    span: 4
                }
            })
        );
        // cmp r1,#64; bhi; bx lr -> bounds-check only
        let s = analyze_function(&insns(&[
            0xE351_0040, 0x8A00_0000, 0xE12F_FF1E,
        ]));
        assert_eq!(
            arg_domain_note(1, &s[1]),
            Some(ArgDomainNote {
                pos: 1,
                kind: ArgDomainKind::BoundsCheck { bound: 64 }
            })
        );
        // Two case values only: no note.
        let s = analyze_function(&insns(&[
            0xE350_0001, 0x0A00_0000, 0xE350_0002, 0x0A00_0000,
            0xE12F_FF1E,
        ]));
        assert_eq!(arg_domain_note(0, &s[0]), None);
        // Wide span compare chain: no note (other domain).
        let s = analyze_function(&insns(&[
            0xE350_0001, 0x0A00_0000, 0xE350_0002, 0x0A00_0000,
            0xE350_0064, 0x0A00_0000, 0xE12F_FF1E,
        ]));
        assert_eq!(arg_domain_note(0, &s[0]), None);
        // Masked origin (and r0,r0,#7 then compares): the
        // sub-field shape is not a candidate.
        let s = analyze_function(&insns(&[
            0xE200_0007, 0xE350_0001, 0x0A00_0000, 0xE350_0002,
            0x0A00_0000, 0xE350_0003, 0x0A00_0000, 0xE12F_FF1E,
        ]));
        assert_eq!(arg_domain_note(0, &s[0]), None);
    }

    fn test_pe() -> (PEFile, Vec<u8>) {
        // One exec section at RVA 0x1000 (raw 0x200) and one
        // data section at RVA 0x2000 (raw 0x400).
        let pe = PEFile {
            machine: 0x1c0,
            characteristics: 0,
            timestamp: 0,
            image_base: 0x1_0000,
            entry_rva: 0x1000,
            subsystem: 0,
            subsystem_major: 0,
            subsystem_minor: 0,
            image_major: 0,
            image_minor: 0,
            sections: vec![
                Section {
                    name: ".text".into(),
                    virtual_address: 0x1000,
                    virtual_size: 0x100,
                    raw_size: 0x100,
                    raw_offset: 0x200,
                    characteristics: 0x2000_0000,
                },
                Section {
                    name: ".data".into(),
                    virtual_address: 0x2000,
                    virtual_size: 0x100,
                    raw_size: 0x100,
                    raw_offset: 0x400,
                    characteristics: 0x8000_0000,
                },
            ],
            exports: Vec::new(),
            export_base: 1,
            export_dll_name: String::new(),
            imports: Vec::new(),
            has_resources: false,
            has_debug: false,
            data_directories: Vec::new(),
        };
        (pe, vec![0u8; 0x600])
    }

    #[test]
    fn data_init_classes() {
        let (pe, mut data) = test_pe();
        // Zero head at .data+0 (ub 32).
        assert_eq!(
            classify_init(&pe, &data, 0x2000, 32),
            Some("zero head")
        );
        // Small-number head word 7 at .data+0x20.
        data[0x420] = 7;
        assert_eq!(
            classify_init(&pe, &data, 0x2020, 32),
            Some("small-number head word")
        );
        // Code-pointer head word (image_base + .text RVA).
        data[0x440..0x444]
            .copy_from_slice(&(0x1_0000u32 + 0x1000).to_le_bytes());
        assert_eq!(
            classify_init(&pe, &data, 0x2040, 32),
            Some("code-pointer head word")
        );
        // Indeterminate: head word 0, nonzero within 16 bytes.
        data[0x465] = 1;
        assert_eq!(classify_init(&pe, &data, 0x2060, 64), None);
    }

    #[test]
    fn note_wording_is_observation_only() {
        let cc = ArgDomainNote {
            pos: 1,
            kind: ArgDomainKind::CompareChain {
                distinct: 4,
                span: 9,
            },
        }
        .comment();
        assert!(cc.contains("not a closed value set"));
        assert!(cc.contains("declared DWORD type is unchanged"));
        let dn = DataObservedNote {
            init_class: "zero head",
            ref_shape: "width-4 only",
            deref: 3,
            stores: 1,
        }
        .comment();
        assert!(dn.contains("region property"));
        assert!(dn.contains("no scalar/array/struct type is claimed"));
    }

    #[test]
    fn return_negcode_shapes() {
        let no_word = |_va: u32| -> Option<u32> { None };
        // cmp r0,#0; moveq r0,#0; movne r0,#-2 (mvn #1); bx lr
        let body = insns(&[
            0xE350_0000, 0x03A0_0000, 0x13E0_0001, 0xE12F_FF1E,
        ]);
        assert_eq!(negcode_distinct(&body, 0x1000, &no_word), Some(2));
        // {0,1} closed set: production boolish coverage, no note.
        let body = insns(&[
            0xE350_0000, 0x03A0_0000, 0x13A0_0001, 0xE12F_FF1E,
        ]);
        assert_eq!(negcode_distinct(&body, 0x1000, &no_word), None);
        // Single constant return: no note.
        let body = insns(&[0xE3E0_0001, 0xE12F_FF1E]);
        assert_eq!(negcode_distinct(&body, 0x1000, &no_word), None);
        // Literal-pool-sourced negative value: excluded.
        // cmp r0,#0; moveq r0,#0; ldrne r0,[pc,#0]; bx lr
        let body = insns(&[
            0xE350_0000, 0x03A0_0000, 0x159F_0000, 0xE12F_FF1E,
        ]);
        let neg_word = |_va: u32| -> Option<u32> {
            Some((-5i32) as u32)
        };
        assert_eq!(negcode_distinct(&body, 0x1000, &neg_word), None);
        // Indirect exit (bx r1): not closed, no note.
        let body = insns(&[
            0xE350_0000, 0x03A0_0000, 0x13E0_0001, 0xE12F_FF11,
        ]);
        assert_eq!(negcode_distinct(&body, 0x1000, &no_word), None);
        // Wording is observation only.
        let note = NegCodeNote { distinct: 3 }.comment();
        assert!(note.contains("not a signed status-code type claim"));
        assert!(note.contains("declared DWORD return type is unchanged"));
    }

    #[test]
    fn arg_direction_shapes() {
        // ldr r1,[r0]; ldr r2,[r0,#4]; mov r0,#0; bx lr
        // -> read-only arg0 (r0 cleared before return, so no
        // escape-return).
        let ev = dir_analyze_body(&insns(&[
            0xE590_1000, 0xE590_2004, 0xE3A0_0000, 0xE12F_FF1E,
        ]));
        assert_eq!(
            dir_note(0, &ev[0]),
            Some(DirNote {
                pos: 0,
                kind: DirKind::ReadOnly { reads: 2 }
            })
        );
        // Single read: below the >=2 threshold, no note.
        let ev = dir_analyze_body(&insns(&[
            0xE590_1000, 0xE3A0_0000, 0xE12F_FF1E,
        ]));
        assert_eq!(dir_note(0, &ev[0]), None);
        // str r1,[r0]; mov r0,#0; bx lr -> write-only arg0.
        let ev = dir_analyze_body(&insns(&[
            0xE580_1000, 0xE3A0_0000, 0xE12F_FF1E,
        ]));
        assert_eq!(
            dir_note(0, &ev[0]),
            Some(DirNote {
                pos: 0,
                kind: DirKind::WriteOnly { writes: 1 }
            })
        );
        // Read + write: RW class, no note.
        let ev = dir_analyze_body(&insns(&[
            0xE590_1000, 0xE590_2004, 0xE580_1008, 0xE3A0_0000,
            0xE12F_FF1E,
        ]));
        assert_eq!(dir_note(0, &ev[0]), None);
        // Escape via call-arg (r0 origin live at bl): no note.
        let ev = dir_analyze_body(&insns(&[
            0xE590_1000, 0xE590_2004, 0xEB00_0000, 0xE12F_FF1E,
        ]));
        assert_eq!(dir_note(0, &ev[0]), None);
        // Wording is observation only.
        let note = DirNote {
            pos: 1,
            kind: DirKind::ReadOnly { reads: 3 },
        }
        .comment();
        assert!(note.contains("not a const claim"));
        assert!(note.contains("declared type is unchanged"));
        let note = DirNote {
            pos: 1,
            kind: DirKind::WriteOnly { writes: 1 },
        }
        .comment();
        assert!(note.contains("not an out-parameter claim"));
        assert!(note.contains("declared type is unchanged"));
    }

    #[test]
    fn arg_loopcount_shapes() {
        // subs r2,r2,#1; bne back to subs; bx lr -> arg2 event.
        let ev = loopcount_analyze_body(
            &insns(&[0xE252_2001, 0x1AFF_FFFD, 0xE12F_FF1E]),
            0x1000,
        );
        assert_eq!(ev, [0, 0, 1, 0]);
        // mov r4,r1; subs r4,r4,#1; bne back -> arg1 event
        // through the mov copy.
        let ev = loopcount_analyze_body(
            &insns(&[
                0xE1A0_4001, 0xE254_4001, 0x1AFF_FFFD, 0xE12F_FF1E,
            ]),
            0x1000,
        );
        assert_eq!(ev, [0, 1, 0, 0]);
        // Forward conditional branch: not a loop, no event.
        let ev = loopcount_analyze_body(
            &insns(&[0xE252_2001, 0x1A00_0000, 0xE12F_FF1E]),
            0x1000,
        );
        assert_eq!(ev, [0, 0, 0, 0]);
        // No S flag / imm != 1: descriptive variants, no event.
        let ev = loopcount_analyze_body(
            &insns(&[0xE242_2001, 0x1AFF_FFFD, 0xE12F_FF1E]),
            0x1000,
        );
        assert_eq!(ev, [0, 0, 0, 0]);
        let ev = loopcount_analyze_body(
            &insns(&[0xE252_2002, 0x1AFF_FFFD, 0xE12F_FF1E]),
            0x1000,
        );
        assert_eq!(ev, [0, 0, 0, 0]);
        // Call clears r0-r3 origins: subs after bl, no event.
        let ev = loopcount_analyze_body(
            &insns(&[
                0xEB00_0000, 0xE250_0001, 0x1AFF_FFFD, 0xE12F_FF1E,
            ]),
            0x1000,
        );
        assert_eq!(ev, [0, 0, 0, 0]);
        // Wording is observation only.
        let note = LoopCountNote { pos: 2, events: 1 }.comment();
        assert!(note.contains("not a count/length type claim"));
        assert!(note.contains("not separated"));
        assert!(note.contains("declared DWORD type is unchanged"));
    }

    #[test]
    fn arg_unread_ow_shapes() {
        // mov r0, #1; bx lr -> arg0 overwritten unread,
        // arg1-arg3 return-unread (not OW).
        let (st, _, stop) = unread_ow_analyze_body(&insns(&[
            0xE3A0_0001, 0xE12F_FF1E,
        ]));
        assert_eq!(st, [2, 3, 3, 3]);
        assert_eq!(stop, 3);
        // cmp r1, #0; mov r1, #1; bx lr -> arg1 read first.
        let (st, _, _) = unread_ow_analyze_body(&insns(&[
            0xE351_0000, 0xE3A0_1001, 0xE12F_FF1E,
        ]));
        assert_eq!(st[1], 1);
        // add r1, r1, #1 reads r1 in the same instruction:
        // not overwritten-unread.
        let (st, _, _) = unread_ow_analyze_body(&insns(&[
            0xE281_1001, 0xE12F_FF1E,
        ]));
        assert_eq!(st[1], 1);
        // Conditional overwrite does not count: prefix stops
        // at the conditional instruction, arg0 unresolved.
        let (st, _, stop) = unread_ow_analyze_body(&insns(&[
            0x03A0_0001, 0xE12F_FF1E,
        ]));
        assert_eq!(st[0], 0);
        assert_eq!(stop, 1);
        // push {r1} (stmdb sp!, {r1}) reads the argument.
        let (st, _, _) = unread_ow_analyze_body(&insns(&[
            0xE92D_0002, 0xE3A0_1001, 0xE12F_FF1E,
        ]));
        assert_eq!(st[1], 1);
        // Wording is observation only.
        let note = UnreadOwNote { pos: 1 }.comment();
        assert!(note.contains("does not show the argument is unused"));
        assert!(note.contains("not separated"));
        assert!(note.contains("declared signature is unchanged"));
    }
    #[test]
    fn return_sel_const_shapes() {
        // cmp r0,#0; moveq r0,#2; movne r0,#3; bx lr
        // -> one return-deciding constant-selection pair.
        assert_eq!(
            sel_const_analyze_body(&insns(&[
                0xE350_0000, 0x03A0_0002, 0x13A0_0003, 0xE12F_FF1E,
            ])),
            1
        );
        // {0,1} pair: production boolish coverage, no event.
        assert_eq!(
            sel_const_analyze_body(&insns(&[
                0xE350_0000, 0x03A0_0000, 0x13A0_0001, 0xE12F_FF1E,
            ])),
            0
        );
        // Non-complementary pair (eq/eq): placebo, no event.
        assert_eq!(
            sel_const_analyze_body(&insns(&[
                0xE350_0000, 0x03A0_0002, 0x03A0_0003, 0xE12F_FF1E,
            ])),
            0
        );
        // Equal constants: no event.
        assert_eq!(
            sel_const_analyze_body(&insns(&[
                0xE350_0000, 0x03A0_0002, 0x13A0_0002, 0xE12F_FF1E,
            ])),
            0
        );
        // Out-of-band constant (100): no event.
        assert_eq!(
            sel_const_analyze_body(&insns(&[
                0xE350_0000, 0x03A0_0064, 0x13A0_0003, 0xE12F_FF1E,
            ])),
            0
        );
        // r0 write between pair and return: not deciding.
        assert_eq!(
            sel_const_analyze_body(&insns(&[
                0xE350_0000, 0x03A0_0002, 0x13A0_0003, 0xE3A0_0000,
                0xE12F_FF1E,
            ])),
            0
        );
        // mvn form: moveq r0,#2; mvnne r0,#1 (=-2); bx lr.
        assert_eq!(
            sel_const_analyze_body(&insns(&[
                0xE350_0000, 0x03A0_0002, 0x13E0_0001, 0xE12F_FF1E,
            ])),
            1
        );
        // Wording is observation only.
        let note = SelConstNote { events: 1 }.comment();
        assert!(note.contains(
            "not an enum, status-code or error-code type claim"
        ));
        assert!(note.contains("not claimed"));
        assert!(note.contains(
            "declared DWORD return type is unchanged"
        ));
    }
}
