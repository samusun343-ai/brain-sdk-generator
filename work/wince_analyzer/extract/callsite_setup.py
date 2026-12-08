"""Caller-setup classification for call-site evidence (round-10 rule).

The engine's old ``callsites:N-agree`` rule counted ANY register write
in the look-back window as argument setup. That is systematically
misleading on kernel thunks: callers routinely write r0-r3 in the
window for other purposes (null-check loads, local initialisation,
setup for an adjacent call), and the old rule counted those as
agreement. Round 10 re-audited 89 such tags: 56 stand, 22 withdrawn,
7 mixed, 4 unverifiable.

The rule baked in here:

R1. A register write counts as argument setup for THIS call only if
    its value is still live at the call -- DEAD-AT-CALL. A write whose
    value is consumed before the call (USED-before-call) is not setup.
    The window ends at ANY call (bl/blx/bx-reg/blx-reg), not just at a
    branch: setup for the next call must not leak into this one.

R2. Prefix support. A site SUPPORTS kit argc K iff the highest
    DEAD-AT-CALL register is exactly r(K-1) (K <= 4), or r3 with a
    contiguous stack prefix of K-4 slots (K > 4). Lower registers
    follow by the ARM calling convention (args are the prefix
    r0..r(K-1), whether set up in-window or passed through), so a
    site that sets up only the top register still supports K. A site
    with no dead register is SILENT (passthrough), not contradictory.

R3. Contradiction is one-sided: a site CONTRADICTS K only if it
    genuinely sets up MORE than K (a higher dead register, or stack
    args beyond K-4). Setting up fewer is silent.

R4. ``[sp]`` with no offset means ``[sp, #0]``: a bare ``str reg,
    [sp]`` stores the 5th (stack0) argument. (CeOpenCallerBuffer:
    42/42 kernel call sites store [sp] before the call.)

R5. Import-stub discovery must not use a linear .text sweep: literal
    pools desync it. Search the raw file for the 4-byte IAT-slot VA;
    each occurrence inside .text is a literal-pool entry, and the
    stub is the ``ldr reg, [pc, #4]; ldr reg, [reg]; bx reg`` sequence
    ending just before it.

R6 (round 11). The look-back window must stop at every control-flow
    barrier, not just at calls. Walking back past a RETURN
    (``pop {..., pc}``, ``bx lr``, ``ldm ..., pc``), an unconditional
    branch (``b #target``), or a skipdata gap crosses into the
    previous function (or into literal-pool bytes decoded as code),
    and the writes found there belong to another function entirely.
    Proven in round 11: NAND ReleaseCapture / GetDesktopWindow /
    GetForegroundWindow sites whose "dead" writes sat before a
    ``pop {pc}`` return or an unconditional ``b`` in the previous
    function. Conditional branches (``beq``/``bne``/``bpl``/...) do
    NOT stop the window -- fall-through past them is still a live
    path to the call (but see the report: a dead write on a path
    that branches AWAY from the call is still not setup for it).
    Conditional calls (``blne``/``bleq``/...) ARE barriers, like
    plain ``bl`` (capstone spells them ``blne`` etc.).

R7 (round 15). The look-back window stops (INCLUSIVE) at the first
    instruction that saves LR onto the stack -- the enclosing
    function's prologue: ``push {..., lr}`` / ``stmdb sp!,
    {..., lr}`` (capstone spells a single-register STMDB ``stmdb``,
    multi-register ``push``) or ``str lr, [sp, #-4]!``. Everything
    before that instruction belongs to another function (or to
    inter-function dead space) and its writes are not setup for this
    call. Proven in round 14: ceshell RegisterClipboardFormatW (the
    window walked back past the ``push {...}`` prologue into the
    previous function's conditional tail) and exfat/filesys/romfsd
    FSDMGR_DeregisterVolume (``eorgt``/``andgt`` dead-space writes
    before the enclosing ``push``/``str lr``). Mechanism: in ARM
    APCS a non-leaf function must preserve LR across the calls it
    makes, and the compiler-generated way is to save LR on the stack
    in the prologue; the first such save met walking back from a
    call is therefore the boundary of the current function's frame.
    The stop is inclusive -- the prologue instruction itself belongs
    to the enclosing function. A push that does NOT save LR
    (``push {r0-r3}`` arg-block save, ``push {r4}``) is not a frame
    boundary and does not stop the window; neither does saving LR to
    a register (``mov r4, lr``). Safety direction: the stop can only
    shrink the window, and shrinking removes low-address writes
    (never a use after a surviving write, which sits at a higher
    address), so no new contradict and no new support can appear --
    the fix removes false contradicts and at most turns genuine
    support into silence if a mid-function lr-save truncates a
    window (the conservative direction).

R8 (round 15). ``mov pc, lr`` IS a return barrier. The R6 barrier
    set stopped at ``bx lr`` / ``pop {..., pc}`` / ``ldm ..., pc`` /
    ``mov lr, pc`` but a return via ``mov pc, lr`` was invisible to
    it, so the window walked back past the return into the previous
    function's tail. Proven in round 14: cekanken
    RegisterWindowMessageW (``0x11d9c: mov pc, lr`` before the
    ``push`` prologue; the ``andeq r1, ...`` dead write above it
    contradicted). Mechanism: ``mov pc, lr`` branches to the link
    register -- it IS a function return, exactly like ``bx lr``;
    the bytes above it execute in another activation (or never
    execute), so no write there can be setup for this call.
    Conditional spellings (``moveq pc, lr``) and the SPSR-restoring
    form (``movs pc, lr``) are barriers too: a return is a function
    boundary whatever its condition code, because fall-through past
    a return enters the next function.

R9 (round 17). Import stubs also come in the 2-instruction form
    ``ldr ip, [pc]; ldr pc, [ip]`` with the IAT-slot VA in the
    literal pool 8 bytes after the stub start (and the 2-instruction
    ``ldr ip, [pc, #4]; ldr pc, [ip]`` form with the literal 12
    bytes after). The R5 search matched only the 3-instruction
    ``ldr reg, [pc, #4]; ldr reg, [reg]; bx reg`` form, so every
    call site routed through a 2-instruction stub was invisible to
    the caller audit. Proven in round 17: edwecli.dll imports
    e_f_opt_gettickcount / e_f_opt_get_tid / e_f_opt_setlocale /
    uxpl_abort from edwopt.dll, and its stub table at 0x41a449a8
    is entirely 2-instruction stubs (e.g. gettickcount's stub at
    0x41a44a14: ``ldr ip, [pc]; ldr pc, [ip]`` + literal
    0x41a631f0), while the same DLL's coredll stubs (e.g.
    TerminateProcess at 0x41931344) use the 3-instruction form --
    both shapes coexist in one image. The fix tries both stub
    starts (literal-12 and literal-8) and verifies the
    PC-relative load target equals the literal VA instead of
    string-matching '#4', so a stub is accepted only when the load
    actually reads that literal. Safety direction: the fix can
    only ADD stub matches (the old 3-instruction acceptance is
    unchanged); a false match would need bytes decoding to
    ``ldr REG, [pc, #K]`` with the computed target exactly the
    literal VA plus a matching second instruction, which is the
    stub pattern itself.

R10 (round 25, lever 1). The R1 classification must also govern
    the RAW setup argc derivation in infer._callsite_evidence,
    not just the caller audit: the old derivation counted ANY
    r0-r3 write in the look-back window as setup, which
    manufactured an identical (DWORD, DWORD, DWORD, LPVOID)
    4-arg shape for 0-arg cleanup functions (WSACleanup x5,
    CoUninitialize, CoFreeUnusedLibraries) from callers that
    pre-set r0-r3 for a vtable dispatch, a null-check, or struct
    field stores. classify_tuple_window applies the same R1
    classes to the (mnemonic, op_str) tuples the
    _scan_callsites sweep yields (no capstone detail there); only
    DEAD-AT-CALL writes vote an argc or a register-position type
    hint. Stack-arg stores keep their own treatment: a store to
    [sp, #off] IS the stack argument's setup, so its slot still
    counts and its stored register's hint still types the slot.
    The same leg also stops the window (INCLUSIVE) at the first
    LR-saving push (R7, is_prologue_tuple): writes above the
    enclosing prologue belong to inter-function dead space or to
    another function entirely -- e.g. the `andgt r3, ...` padding
    word between a `bx lr` return and the next function's push,
    which the old derivation counted as a dead r3 setup and which
    kept WaitForAPIReady split 21x4 / 9x2; with the stop all 30
    of its sites vote the filed 2-arg form.
"""

import re
import struct

from capstone.arm import ARM_OP_MEM, ARM_OP_REG

ARG_REGS = ("r0", "r1", "r2", "r3")

_SP_STORE_RE = re.compile(r"\[sp(?:,\s*#(-?\d+))?\]")
_STORE_REG_RE = re.compile(r"\s*(r\d+|ip|lr|sb|sl|fp)\s*,")


def _is_barrier(ins):
    """True if a backward look-back must stop BEFORE this insn (R6, R8).

    Any call (``bl``/``blx``, incl. conditional spellings), any
    return (``bx lr``, ``mov pc, lr`` in any condition spelling or
    with the S bit, ``pop {..., pc}``, ``ldm ..., pc``), any
    unconditional branch (``b #target``), the ``mov lr, pc`` half of
    an indirect call, and any skipdata gap (``data``/``.byte``)."""
    mn = ins.mnemonic
    if mn in ("data", ".byte"):
        return True
    if mn.startswith("bl") or mn.startswith("bx"):
        return True
    if mn == "b":
        return True
    if mn == "pop" and "pc" in ins.op_str:
        return True
    if mn.startswith("ldm") and "pc" in ins.op_str:
        return True
    if mn == "mov" and "lr, pc" in ins.op_str:
        return True
    if mn.startswith("mov") and ins.op_str.strip() == "pc, lr":
        # R8: `mov pc, lr` (also `moveq pc, lr`, `movs pc, lr`) is
        # a return exactly like `bx lr`; the bytes above it belong
        # to another function.
        return True
    return False


def _is_prologue(ins):
    """True if this insn saves LR onto the stack (R7) -- the
    enclosing function's prologue, where a backward look-back must
    stop (INCLUSIVE: the prologue insn itself belongs to the
    enclosing function).

    ``push {..., lr}`` / ``stmdb sp!, {..., lr}`` (capstone spells a
    single-register STMDB ``stmdb``, multi-register ``push``) or the
    single-register form ``str lr, [sp, #-4]!``. A push that does not
    save LR, and ``mov r4, lr`` (LR to a register, not the stack),
    are not prologues."""
    mn = ins.mnemonic
    if mn in ("push", "stmdb", "stmfd"):
        # `push` implies writeback; an STMDB/STMFD prologue needs
        # the `sp!` writeback form (a bare `stmdb sp, {...}` stores
        # without adjusting sp and is not a frame setup).
        if mn != "push" and "sp!" not in ins.op_str:
            return False
        m = re.search(r"\{([^}]*)\}", ins.op_str)
        if not m:
            return False
        for reg in m.group(1).split(","):
            reg = reg.strip()
            if reg == "lr":
                return True
            if reg.endswith("-lr"):
                # Defensive: a printed range ending at lr.
                return True
        return False
    if mn == "str" and ins.op_str.strip() == "lr, [sp, #-4]!":
        return True
    return False


def build_window(insns, call_idx, max_back=18):
    """The call-setup window for the call at ``insns[call_idx]`` (R6, R7, R8).

    The ``max_back`` instructions before the call, in address order,
    stopping (exclusive) at the first control-flow barrier found
    walking back: any call, any return (incl. ``mov pc, lr``), any
    unconditional branch, any skipdata gap; and stopping
    (INCLUSIVE) at the first instruction that saves LR onto the
    stack (R7 prologue stop). Conditional branches do not stop the
    window. ``insns`` may be any sequence (list, deque snapshot) in
    address order; the call instruction itself is never in the window."""
    win = []
    lo = max(0, call_idx - max_back)
    for k in range(call_idx - 1, lo - 1, -1):
        pins = insns[k]
        if _is_barrier(pins):
            break
        win.append(pins)
        if _is_prologue(pins):
            break
        if len(win) >= max_back:
            break
    win.reverse()
    return win


def classify_window(window):
    """Classify the r0-r3 writes in a call-setup window (capstone
    instructions in address order, ending just before the call).

    Returns (class, stack_stores): class maps each written register to
    'USED-before-call' | 'DEAD-AT-CALL' | 'OVERWRITTEN-then-DEAD-AT-CALL';
    stack_stores is [(addr, sp_offset, stored_reg)] for
    ``str reg, [sp, #off]`` (R4: bare ``[sp]`` is offset 0)."""
    writes = {}
    uses = {}
    stack_stores = []
    for ins in window:
        if ins.mnemonic == "str" and "[sp" in ins.op_str:
            m = _SP_STORE_RE.search(ins.op_str)
            if m:
                off = int(m.group(1)) if m.group(1) is not None else 0
                sm = _STORE_REG_RE.match(ins.op_str)
                stack_stores.append(
                    (f"{ins.address:#x}", off, sm.group(1) if sm else "?"))
        for op in ins.operands:
            if op.type == ARM_OP_REG:
                name = ins.reg_name(op.reg)
                if name in ARG_REGS:
                    if op.access & 2:
                        writes.setdefault(name, []).append(
                            f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
                    elif op.access & 1:
                        uses.setdefault(name, []).append(
                            f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
            elif op.type == ARM_OP_MEM:
                for r in (op.mem.base, op.mem.index):
                    if r:
                        name = ins.reg_name(r)
                        if name in ARG_REGS:
                            uses.setdefault(name, []).append(
                                f"{ins.address:#x}: {ins.mnemonic} {ins.op_str} (mem)")
    cls = {}
    for reg, ws in writes.items():
        lw_addr = int(ws[-1].split(":")[0], 16)
        used_after = [u for u in uses.get(reg, [])
                      if int(u.split(":")[0], 16) > lw_addr]
        if used_after:
            cls[reg] = "USED-before-call"
        elif len(ws) > 1:
            cls[reg] = "OVERWRITTEN-then-DEAD-AT-CALL"
        else:
            cls[reg] = "DEAD-AT-CALL"
    return cls, stack_stores


def dead_regs(cls):
    """Sorted DEAD-AT-CALL registers from a classify_window class dict."""
    return sorted([r for r, c in cls.items() if c.endswith("DEAD-AT-CALL")],
                  key=lambda r: int(r[1:]))


_TUPLE_REG_RE = re.compile(r"\br([0-3])\b")
_TUPLE_MULTI_DEST = {"smull", "umull", "smlal", "umlal"}
# Mnemonics whose first operand is a source, not a destination
# (stores / pushes / compares read every register they mention).
_TUPLE_SRC_FIRST = {"str", "strb", "strh", "stm", "stmfd", "stmia",
                    "stmdb", "stmib", "stmda", "push", "cmp", "cmn",
                    "tst", "teq", "b", "bl", "blx", "bx"}
_TUPLE_LDM_POP = {"ldm", "ldmia", "ldmfd", "ldmib", "ldmda", "ldmdb",
                  "pop"}
_TUPLE_NO_DEST = _TUPLE_SRC_FIRST | {"stmfd", "stmia", "stmdb",
                                     "stmib", "stmda"}


def _tuple_reg_list(op_str: str) -> list[int]:
    """Register numbers in a '{...}' list, ranges expanded."""
    m = re.search(r"\{([^}]*)\}", op_str)
    if not m:
        return []
    out: list[int] = []
    for part in m.group(1).split(","):
        part = part.strip()
        mm = re.match(r"(r\d+|lr|pc|sp)-(r\d+|lr|pc)", part)
        if mm:
            def _num(x):
                return {"lr": 14, "pc": 15, "sp": 13}.get(x, int(x[1:]))
            out.extend(range(_num(mm.group(1)), _num(mm.group(2)) + 1))
        elif part in ("lr", "pc", "sp", "ip", "fp", "sl", "sb"):
            out.append({"lr": 14, "pc": 15, "sp": 13, "ip": 12,
                        "fp": 11, "sl": 10, "sb": 9}[part])
        elif re.match(r"r\d+$", part):
            out.append(int(part[1:]))
    return out


def _tuple_dest_regs(mnemonic: str, op_str: str) -> set[int]:
    """r0-r3 destination registers of one (mnemonic, op_str) tuple.

    Mirrors infer._dest_regs for tuple insns (the _scan_callsites
    sweep yields tuples, not capstone objects with detail)."""
    if mnemonic in _TUPLE_NO_DEST:
        return set()
    if mnemonic in _TUPLE_LDM_POP:
        return {r for r in _tuple_reg_list(op_str) if r <= 3}
    if mnemonic in _TUPLE_MULTI_DEST:
        parts = [p.strip() for p in op_str.split(",")]
        out = set()
        for p in parts[:2]:
            m = re.match(r"r(\d+)$", p)
            if m and int(m.group(1)) <= 3:
                out.add(int(m.group(1)))
        return out
    m = re.match(r"\s*(r\d+)\s*(?:,|\])", op_str)
    if m and int(m.group(1)[1:]) <= 3:
        return {int(m.group(1)[1:])}
    return set()


def _tuple_read_regs(mnemonic: str, op_str: str) -> set[int]:
    """r0-r3 registers read by one (mnemonic, op_str) tuple.

    Mirrors infer._read_regs for tuple insns, plus '{...}' range
    expansion (``push {r0-r3}`` reads all four, not just the two
    endpoints a bare regex finds). A read in the same instruction
    as a write of the same register (``sub r3, r3, #1``) reads the
    OLD value; classify_tuple_window only counts reads AFTER the
    last write, so same-instruction reads never kill a write."""
    if mnemonic in _TUPLE_SRC_FIRST:
        regs = {int(m.group(1)) for m in _TUPLE_REG_RE.finditer(op_str)}
        regs |= {r for r in _tuple_reg_list(op_str) if r <= 3}
        return regs
    if mnemonic in _TUPLE_LDM_POP:
        head = op_str.split("{")[0]
        return {int(m.group(1)) for m in _TUPLE_REG_RE.finditer(head)}
    parts = op_str.split(",")
    if mnemonic in _TUPLE_MULTI_DEST:
        src = ",".join(parts[2:])
    else:
        src = ",".join(parts[1:])
    return {int(m.group(1)) for m in _TUPLE_REG_RE.finditer(src)}


def classify_tuple_window(window):
    """R1 classification for a tuple call-setup window (round 25).

    ``window`` is a list of ``(mnemonic, op_str)`` in address
    order, ending just before the call -- the same window
    infer._callsite_evidence builds, but as the (mnemonic,
    op_str) tuples the _scan_callsites sweep yields (no capstone
    detail is available there, so classify_window's operand
    objects cannot be used; the read/dest extraction above mirrors
    infer._read_regs / infer._dest_regs instead).

    Returns (class, dead): class maps each written register number
    to 'USED-before-call' | 'DEAD-AT-CALL' |
    'OVERWRITTEN-then-DEAD-AT-CALL' (same strings as
    classify_window), dead is the sorted list of register numbers
    whose last write is still live at the call. A write counts as
    setup for THIS call only if it is DEAD-AT-CALL: a write whose
    value is read after its last write (null-check, deref base,
    struct-field store, vtable-dispatch target, ...) served
    another purpose and must not vote an argc."""
    writes: dict[int, list[int]] = {}
    uses: dict[int, list[int]] = {}
    for pos, (mnemonic, op_str) in enumerate(window):
        for r in _tuple_dest_regs(mnemonic, op_str):
            writes.setdefault(r, []).append(pos)
        for r in _tuple_read_regs(mnemonic, op_str):
            uses.setdefault(r, []).append(pos)
    cls: dict[int, str] = {}
    for reg, ws in writes.items():
        last = ws[-1]
        used_after = [u for u in uses.get(reg, []) if u > last]
        if used_after:
            cls[reg] = "USED-before-call"
        elif len(ws) > 1:
            cls[reg] = "OVERWRITTEN-then-DEAD-AT-CALL"
        else:
            cls[reg] = "DEAD-AT-CALL"
    dead = sorted(r for r, c in cls.items()
                  if c.endswith("DEAD-AT-CALL"))
    return cls, dead


def is_prologue_tuple(mnemonic: str, op_str: str) -> bool:
    """R7 prologue stop for a (mnemonic, op_str) tuple: True if this
    instruction saves LR onto the stack -- the enclosing
    function's prologue, where a backward look-back must stop
    (INCLUSIVE). Mirrors _is_prologue for tuple insns (the
    _scan_callsites sweep yields tuples, not capstone objects):
    ``push {..., lr}`` / ``stmdb sp!, {..., lr}`` / ``stmfd sp!,
    {..., lr}`` (a bare ``stmdb sp, {...}`` without writeback is
    not a frame setup) or ``str lr, [sp, #-4]!``. A push that
    does not save LR is not a frame boundary."""
    if mnemonic in ("push", "stmdb", "stmfd"):
        if mnemonic != "push" and "sp!" not in op_str:
            return False
        m = re.search(r"\{([^}]*)\}", op_str)
        if not m:
            return False
        for reg in m.group(1).split(","):
            reg = reg.strip()
            if reg == "lr" or reg.endswith("-lr"):
                return True
        return False
    if mnemonic == "str" and op_str.strip() == "lr, [sp, #-4]!":
        return True
    return False


def stack_prefix(offsets):
    """Length of the contiguous outgoing-arg prefix [sp,#0],[sp,#4],...
    in a set of stack-store offsets."""
    offs = set(offsets)
    n = 0
    while 4 * n in offs:
        n += 1
    return n


def top_dead(dead):
    """Highest DEAD-AT-CALL register index, or None if none."""
    idx = [int(r[1:]) for r in dead]
    return max(idx) if idx else None


def site_supports(dead, stack_prefix_len, kit_argc):
    """R2: does this site support kit argc K?"""
    if kit_argc == 0:
        return len(dead) == 0 and stack_prefix_len == 0
    if kit_argc <= 4:
        return top_dead(dead) == kit_argc - 1
    return top_dead(dead) == 3 and stack_prefix_len == kit_argc - 4


def site_contradicts(dead, stack_prefix_len, kit_argc):
    """R3: does this site contradict kit argc K (sets up MORE than K)?"""
    t = top_dead(dead)
    if t is None:
        return False
    if kit_argc == 0:
        # A dead write before a 0-arg call is ambiguous (it may be
        # setup for the NEXT call), never a contradiction.
        return False
    if kit_argc <= 4:
        return t > kit_argc - 1
    return t > 3 or stack_prefix_len > kit_argc - 4


_PC_LOAD_RE = re.compile(r"(\w+),\s*\[pc(?:,\s*#(-?0x[0-9a-fA-F]+|-?\d+))?\]")


def _is_import_stub_at(data, s_off, s_va, lit_va):
    """True if the bytes at ``s_off`` (VA ``s_va``) are an import stub
    whose literal is at ``lit_va`` (R5, R9).

    Accepted forms (REG is any register, used consistently):
      * ``ldr REG, [pc, #K]; ldr pc, [REG]`` (2 insns; literal is
        ``s_va + 8 + K`` -- K == 0 spells ``ldr REG, [pc]``);
      * ``ldr REG, [pc, #K]; ldr REG, [REG]; bx REG`` (3 insns).
    The PC-relative load target must equal ``lit_va`` exactly; a
    stub whose load reads a different literal is not a match.
    """
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    insns = list(md.disasm(data[s_off:s_off + 12], s_va))
    if len(insns) < 2:
        return False
    first = insns[0]
    if first.mnemonic != "ldr":
        return False
    m = _PC_LOAD_RE.match(first.op_str)
    if not m:
        return False
    reg, k = m.group(1), m.group(2)
    off = int(k, 0) if k is not None else 0
    if first.address + 8 + off != lit_va:
        return False
    second = insns[1]
    if second.mnemonic == "ldr" and second.op_str.strip() == f"pc, [{reg}]":
        return True
    if (len(insns) >= 3 and second.mnemonic == "ldr"
            and second.op_str.strip() == f"{reg}, [{reg}]"
            and insns[2].mnemonic == "bx"
            and insns[2].op_str.strip() == reg):
        return True
    return False


def find_import_stub(data, text_off, text_size, base_va, slot_va):
    """R5/R9: find the import stub for an IAT slot VA in raw file bytes.

    ``data`` is the whole file, ``text_off``/``text_size`` delimit
    .text, ``base_va`` is .text's load address. Returns the stub VA or
    None. The stub is ``ldr reg, [pc, #K]; ldr pc, [reg]`` (2 insns,
    literal 8+K bytes after the stub start) or ``ldr reg, [pc, #K];
    ldr reg, [reg]; bx reg`` (3 insns, literal 8+K bytes after the
    stub start) with the slot VA in the literal pool. Both stub
    starts (literal-12 for #4, literal-8 for #0) are tried, and the
    PC-relative load target must equal the literal VA.
    """
    needle = struct.pack("<I", slot_va)
    i = 0
    while True:
        j = data.find(needle, i)
        if j < 0:
            return None
        i = j + 1
        if not (text_off <= j < text_off + text_size):
            continue
        lit_va = base_va + (j - text_off)
        for s_off in (j - 12, j - 8):
            if s_off < text_off:
                continue
            s_va = base_va + (s_off - text_off)
            if _is_import_stub_at(data, s_off, s_va, lit_va):
                return s_va
    return None
