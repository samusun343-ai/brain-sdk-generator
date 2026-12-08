"""Target-body input-use analysis (round-10 rule).

Determines which argument registers (r0-r3) and stack slots a function
body genuinely reads, from capstone-disassembled ARM instructions.

Findings baked in here (round 10, Worker D):

F1. Capstone 5.x ARM leaves ``insn.regs_read`` / ``insn.regs_write``
    EMPTY (verified: ``str r0, [r3, #0x38]`` reports neither). Input-use
    analysis must use operand access flags (``CS_AC_READ`` = 1 /
    ``CS_AC_WRITE`` = 2), never ``regs_read``.

F2. Two-phase per instruction. A register that is both read and written
    by one instruction reads its INPUT value: the read happens before
    the write within the instruction. Processing the destination WRITE
    first suppresses the read. Real case: UpdateNLSInfoEx
    (0x8023b6f8) ``lsl r1, r1, #0x10`` and ``add r0, r1, r0, lsl #16``
    read input r1 and r0; a one-phase loop reported only r2/r3 and
    would have misjudged the body as a 2-arg function.

F3. MEM base/index registers are ALWAYS read: the address computation
    consumes the register value whether the access is a load or a
    store. Capstone reports a store's mem-operand access as WRITE, so
    testing ``access & READ`` on the mem operand misses
    store-through-pointer uses (e.g. GetSystemInfo's ``strh r3, [r0]``
    / ``str lr, [r0, #4]`` use of the r0 out-pointer).

F4. Entry values die at calls. r0-r3 are caller-saved (APCS): after any
    call -- ``bl``, ``blx``, or the indirect form ``mov lr,pc; bx reg``
    -- a later read of r0-r3 reads the callee's return value or
    scratch, not the entry value. The round-9 static analyzer killed
    entry values at ``bl`` but NOT at indirect calls, and miscounted
    ``mov r4,r0`` after ``mov lr,pc; bx r3`` as an entry-slot-0 read
    (proven on filesys LockEventLog / UnLockEventLog / CloseEventLog /
    DeregisterEventSource, round-10 C section 6). The same hole was in
    this module: it never killed entry liveness at any call. A tail
    call (``bx reg``, reg != lr) also ends the linear scan -- the bytes
    after it belong to another function. The branch-target register of
    ``blx reg`` / ``bx reg`` is control flow, not a data read.

F5 (round 16). ``mov pc, lr`` IS a return, exactly like ``bx lr``
    (the parallel of the caller-audit R8 rule, round 15). The
    forward scan stopped at ``bx lr`` but NOT at ``mov pc, lr``, so
    it could read past a ``mov pc, lr`` return into the next
    function and attribute that function's entry-register reads
    (and stack-arg loads) to this body. Conditional spellings
    (``moveq pc, lr``) and the SPSR-restoring form (``movs pc,
    lr``) are returns too: a return is a function boundary
    whatever its condition code, because fall-through past a
    return enters the next function. ``mov r4, lr`` (LR to a
    register) and ``mov lr, pc`` (the indirect-call half) are NOT
    returns and do not stop the scan. Safety direction: the new
    stop can only SHRINK the scanned body, so reads can only go
    present -> absent and classify_body can only move towards
    ZERO/CALLS from READS -- no new input attribution can appear.

A register counts as an input read only if it is read before any
instruction writes it (or any call clobbers it). The scan stops at the first return
(``bx lr`` or ``mov pc, lr``) or after 120 instructions (``NO-RETURN`` bodies).
"""

from capstone.arm import ARM_OP_MEM, ARM_OP_REG

ARG_REGS = ("r0", "r1", "r2", "r3")
MAX_INSNS = 120


def _insn_reads_writes(ins):
    """(reads, writes) for r0-r3 in one instruction, two-phase: collect
    all READS first, then apply WRITES (see F2). MEM bases/indexes are
    reads (see F3)."""
    reads_now = []
    writes_now = []
    for op in ins.operands:
        if op.type == ARM_OP_REG:
            name = ins.reg_name(op.reg)
            if name in ARG_REGS:
                if op.access & 1:
                    reads_now.append(name)
                if op.access & 2:
                    writes_now.append(name)
        elif op.type == ARM_OP_MEM:
            base = ins.reg_name(op.mem.base) if op.mem.base else None
            idx = ins.reg_name(op.mem.index) if op.mem.index else None
            for name in (base, idx):
                if name in ARG_REGS:
                    reads_now.append(name)
    return reads_now, writes_now


def _is_call(ins):
    """True for any call: ``bl``/``blx`` (incl. conditional forms) and
    ``bx reg`` (reg != lr -- a tail call; ``bx lr`` is the return and
    is handled by the caller). The ``mov lr,pc; bx reg`` indirect-call
    form is caught by the ``bx`` leg (see F4)."""
    mn = ins.mnemonic
    if mn.startswith("bl"):
        return True
    if mn.startswith("bx") and "lr" not in ins.op_str:
        return True
    return False


def _is_mov_pc_lr(ins):
    """True for ``mov pc, lr`` in any condition spelling or with the
    S bit (``moveq pc, lr``, ``movs pc, lr``) -- a return exactly
    like ``bx lr`` (see F5)."""
    return ins.mnemonic.startswith("mov") and ins.op_str.strip() == "pc, lr"


def _is_return(ins):
    """True for a function return: ``bx lr`` or ``mov pc, lr`` (F5)."""
    if ins.mnemonic == "bx" and "lr" in ins.op_str:
        return True
    return _is_mov_pc_lr(ins)


def input_reads(insns):
    """{reg: [sites]} for r0-r3 read before any write, over ``insns``
    (capstone instructions, in address order). Stops at the first
    return (``bx lr`` or ``mov pc, lr``)."""
    written = set()
    reads = {}
    for ins in insns:
        if _is_return(ins):
            break
        if _is_call(ins):
            # F4: the call clobbers r0-r3 (APCS); later reads are the
            # callee's return value, not entry values. The branch
            # target register is control flow, not a data read, so the
            # call instruction itself contributes no input read. A
            # tail call ends the scan (bytes after are another fn).
            written.update(ARG_REGS)
            if ins.mnemonic.startswith("bx"):
                break
            continue
        reads_now, writes_now = _insn_reads_writes(ins)
        for name in reads_now:
            if name not in written:
                reads.setdefault(name, []).append(
                    f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
        written.update(writes_now)
    return reads


def stack_arg_loads(insns):
    """[sites] for ``ldr reg, [sp, #off]`` loads (outgoing stack-arg
    reads), over ``insns``. Stops at the first return (``bx lr`` or
    ``mov pc, lr``)."""
    loads = []
    for ins in insns:
        if _is_return(ins):
            break
        if ins.mnemonic.startswith("ldr"):
            for op in ins.operands:
                if op.type == ARM_OP_MEM and op.mem.base:
                    if ins.reg_name(op.mem.base) == "sp":
                        loads.append(
                            f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
                        break
    return loads


def classify_body(insns):
    """'ZERO' | 'READS' | 'CALLS' | 'FORWARDER' | 'NO-RETURN' for a
    target body: ZERO reads no input register, makes no call and loads
    no stack arg before returning (the GetOwnerProcess pattern)."""
    written = set()
    reads = {}
    stack = []
    calls = []
    body = []
    for ins in insns:
        body.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
        if ins.mnemonic == "bx":
            if "lr" in ins.op_str:
                break  # normal return
            # Indirect branch: a tail-call / forwarder end. The linear
            # scan must stop here, not read on into the next function.
            calls.append(
                f"{ins.address:#x}: {ins.mnemonic} {ins.op_str} (indirect)")
            break
        if _is_mov_pc_lr(ins):
            break  # F5: `mov pc, lr` is a return exactly like `bx lr`;
            # the bytes after it belong to another function.
        if len(body) >= MAX_INSNS:
            return "NO-RETURN", reads, stack, calls
        if _is_call(ins):
            # F4: the call clobbers r0-r3; later reads are return
            # values, not entry values. The call instruction itself
            # contributes no input read (a blx target register is
            # control flow, not data). (The bx-non-lr leg above
            # already broke out for tail calls.)
            written.update(ARG_REGS)
        else:
            reads_now, writes_now = _insn_reads_writes(ins)
            for name in reads_now:
                if name not in written:
                    reads.setdefault(name, []).append(
                        f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
            written.update(writes_now)
        if ins.mnemonic.startswith("ldr"):
            for op in ins.operands:
                if op.type == ARM_OP_MEM and op.mem.base:
                    if ins.reg_name(op.mem.base) == "sp":
                        stack.append(
                            f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
                        break
        if ins.mnemonic.startswith(("bl", "blx")):
            calls.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    else:
        return "NO-RETURN", reads, stack, calls
    if reads or stack:
        return "READS", reads, stack, calls
    if calls:
        if len(body) <= 4 and not reads and not stack:
            return "FORWARDER", reads, stack, calls
        return "CALLS", reads, stack, calls
    return "ZERO", reads, stack, calls
