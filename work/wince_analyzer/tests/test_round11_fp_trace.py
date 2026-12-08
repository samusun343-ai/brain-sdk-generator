"""Round-11 Worker B engine rules (regression tests).

Pins the fp-relative stack-arg reading added to the live-trace
analyzer (work/inference/round11-scratch/trace_analyze11.py):

- The recorder must record fp (r11) -- and ip (r12), the static
  engine's second frame base -- per step (the round-10 traces record
  only r0-r3/sp/lr, so fp-relative reads cannot be recovered post-hoc).
- The analyzer counts [fp,#k] / [ip,#k] reads by mapping the LIVE
  base value at that step back to entry stack slots
  (slot = (base_val + disp - entry_sp)//4), exactly as [sp,#k].
- A frame base counts only while its live value is provenance-tracked
  as sp-derived: set by an executed `mov/add/sub fp|ip, sp [, #k]`,
  cleared by any other write (`mov fp, r3`, `mvn fp, #0`,
  `pop {.., fp, ..}`). The idle-context fp value is never trusted.
- Round-10 behaviour is preserved: re-analyzing the round-10 batch
  with the new analyzer reproduces 23/27 controls (stack-arg 3/6,
  no fp reads -- the old traces carry no fp).

No test here writes to the image, the kit, or any final file. The
analyzer tests use gwes.dll bytes directly (FILES injected) plus a
small hand-encoded synthetic module for cases gwes has no bytes for,
so they do not depend on the test runner's cwd.
"""
import importlib.util
import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_WORK = os.path.abspath(os.path.join(_HERE, '..', '..'))
_SCR10 = os.path.join(_WORK, 'inference', 'round10-scratch')
_SCR11 = os.path.join(_WORK, 'inference', 'round11-scratch')

sys.path.insert(0, _WORK)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TA11 = _load('trace_analyze11',
             os.path.join(_SCR11, 'trace_analyze11.py'))

ANALYSIS10 = json.load(open(os.path.join(
    _SCR11, 'rsp-batch10-analysis11.json')))
TRIAGE11 = json.load(open(os.path.join(_SCR11, 'triage11.json')))
BATCH11FP = json.load(open(os.path.join(
    _SCR11, 'rsp-batch11-fp-targets.json')))

_R8 = os.path.join(_WORK, 'inference', 'round8-scratch')
_FILES_SPEC = [
    ('nk', os.path.join(_R8, 'nk.exe'), 0x80200000),
    ('nkf', os.path.join(_R8, 'nk.exe'), 0xF1000000),
    ('kernel', os.path.join(_SCR10, 'kernel.dll'), 0x80218000),
    ('kcoredll', os.path.join(_R8, 'k.coredll.dll'), 0xC0020000),
    ('coredll', os.path.join(_R8, 'coredll.dll'), 0x40010000),
    ('filesys', os.path.join(_SCR10, 'filesys.dll'), 0xC00D0000),
    ('fsdmgr', os.path.join(_SCR10, 'fsdmgr.dll'), 0xC0330000),
    ('devmgr', os.path.join(_R8, 'devmgr.dll'), 0xC0250000),
    ('gwes', os.path.join(_SCR10, 'gwes.dll'), 0xC0130000),
]
TA11.FILES = {name: (open(path, 'rb').read(), base)
              for name, path, base in _FILES_SPEC}

SENTINEL = 0xDEADBEE0
ENTRY_SP = 0x80001000
# GetTextExtentExPointW frame: fp = entry_sp - 16 after the prologue
# (push r0-r3 + push 10 regs = 56 bytes, fp = sp+0x28).
GTE_FP = 0x80000FF0


def _regs(sp=ENTRY_SP, fp=0, ip=0, r0=0x8003C100, r1=0x8003C140,
          r2=0x8003C180, r3=0x8003C1C0):
    return {'r0': r0, 'r1': r1, 'r2': r2, 'r3': r3, 'sp': sp,
            'lr': SENTINEL, 'r11': fp, 'r12': ip}


def _trace(steps):
    """steps: list of (pc, regs-dict). Appends the sentinel step."""
    pcs = [pc for pc, _ in steps]
    regs = [r for _, r in steps]
    pcs.append(SENTINEL)
    regs.append(_regs())
    return {'n_steps': len(pcs), 'pcs': pcs, 'regs': regs,
            'final': {'pc': SENTINEL}}


def contiguous(read_slots):
    if not read_slots:
        return False
    return sorted(read_slots) == list(range(max(read_slots) + 1))


class TestFpReads(unittest.TestCase):
    def test_gettextextent_fp_reads_give_pred_7(self):
        # Prologue sets fp = sp+0x28 (fp = entry-16); the three stack
        # args then live at [fp,#0x10] (slot 0), [fp,#0x14] (slot 1),
        # [fp,#0x18] (slot 2). Real gwes bytes at each pc.
        steps = [
            (0xc013d744, _regs(sp=ENTRY_SP, fp=0)),          # mov ip, sp
            (0xc013d748, _regs(sp=ENTRY_SP, fp=0)),          # push r0-r3
            (0xc013d74c, _regs(sp=0x80000FF0, fp=0)),        # push 10 regs
            (0xc013d750, _regs(sp=0x80000FC8, fp=0)),        # add fp,sp,#0x28
            (0xc013d754, _regs(sp=0x80000FC8, fp=GTE_FP)),   # sub sp,#0xb8
            (0xc013d758, _regs(sp=0x80000F10, fp=GTE_FP)),   # str r3,[fp,#-0xb8]
            (0xc013d75c, _regs(sp=0x80000F10, fp=GTE_FP)),   # mov r4, r2
            (0xc013d760, _regs(sp=0x80000F10, fp=GTE_FP)),   # str r4,[fp,#-0x98]
            (0xc013d764, _regs(sp=0x80000F10, fp=GTE_FP)),   # str r4,[fp,#8]
            (0xc013d768, _regs(sp=0x80000F10, fp=GTE_FP)),   # mov r7, r1
            (0xc013d76c, _regs(sp=0x80000F10, fp=GTE_FP)),   # str r0,[fp,#-0xb4]
            (0xc013d7fc, _regs(sp=0x80000F10, fp=GTE_FP)),   # ldr r8,[fp,#0x18]
            (0xc013d82c, _regs(sp=0x80000F10, fp=GTE_FP)),   # ldr r0,[fp,#0x14]
            (0xc013d894, _regs(sp=0x80000F10, fp=GTE_FP)),   # ldr r5,[fp,#0x10]
        ]
        a = TA11.analyze_trace('GetTextExtentExPointW', _trace(steps),
                               SENTINEL, 7)
        self.assertEqual(a['read_entry_regs'], ['r0', 'r1', 'r2', 'r3'])
        self.assertEqual(a['read_stack_slots'], [0, 1, 2])
        self.assertEqual(a['read_stack_slots_fp'], [0, 1, 2])
        self.assertEqual(a['read_stack_slots_sp'], [])
        self.assertEqual(a['pred_argc'], 7)
        self.assertTrue(a['agree_known'])
        self.assertTrue(contiguous(a['read_slots']))
        self.assertEqual(len(a['frame_reads']), 3)

    def test_fp_value_without_provenance_is_not_counted(self):
        # Same fp value and same [fp,#0x18] read, but fp was never set
        # from sp on this path (idle-context value): the read must NOT
        # count, even though the address maps to stack slot 2. The
        # first step establishes entry_sp; the read itself is step 1.
        steps = [
            (0xc013d744, _regs(sp=ENTRY_SP, fp=GTE_FP)),  # mov ip, sp
            (0xc013d7fc, _regs(sp=0x80000F10, fp=GTE_FP)),  # ldr [fp,#0x18]
        ]
        a = TA11.analyze_trace('GetTextExtentExPointW', _trace(steps),
                               SENTINEL, 7)
        self.assertEqual(a['read_stack_slots'], [])
        self.assertEqual(a['read_stack_slots_fp'], [])
        self.assertEqual(a['pred_argc'], 0)

    def test_fp_overwritten_from_arg_is_not_counted(self):
        # MoveWindow's callee does `mov fp, r3`: fp becomes an arg
        # value, not a frame pointer. A later [fp,#k] read must not
        # count as a stack-arg read.
        steps = [
            (0xc0174218, _regs(sp=0x80000FE8, fp=0)),   # push (callee)
            (0xc017421c, _regs(sp=0x80000FC4, fp=0)),   # sub sp,#0x48
            (0xc0174220, _regs(sp=0x80000F7C, fp=0)),   # mov fp, r3
            (0xc013d7fc, _regs(sp=0x80000F7C, fp=GTE_FP)),
        ]
        a = TA11.analyze_trace('MoveWindow-callee-fp', _trace(steps),
                               SENTINEL, -1)
        self.assertEqual(a['read_stack_slots_fp'], [])
        self.assertNotIn(2, a['read_stack_slots'])

    def test_mvn_fp_zero_clears_frame_validity(self):
        # ImageList_CopyDitherImage does `mvn fp, #0` mid-body: fp is
        # no longer a frame pointer after that point.
        steps = [
            (0xc013d744, _regs(sp=ENTRY_SP, fp=0)),
            (0xc013d748, _regs(sp=ENTRY_SP, fp=0)),
            (0xc013d74c, _regs(sp=0x80000FF0, fp=0)),
            (0xc013d750, _regs(sp=0x80000FC8, fp=0)),   # add fp,sp,#0x28
            (0xc016773c, _regs(sp=0x80000F10, fp=GTE_FP)),  # mvn fp,#0
            # fp still holds the frame value here in this synthetic
            # trace so the address maps to slot 2: only the cleared
            # provenance flag may block the read.
            (0xc013d7fc, _regs(sp=0x80000F10, fp=GTE_FP)),
        ]
        a = TA11.analyze_trace('mvn-fp', _trace(steps), SENTINEL, -1)
        self.assertEqual(a['read_stack_slots_fp'], [])

    def test_roundrect_sp_large_disp_reads_give_pred_7(self):
        # RoundRect reads its stack args via sp with a large
        # displacement (frame: push 9 regs + sub 0xe4; sp = entry-264):
        # [sp,#0x108] slot 0, [sp,#0x10c] slot 1, [sp,#0x110] slot 2.
        sp = 0x80000EF8
        steps = [
            (0xc01ab470, _regs(sp=ENTRY_SP)),   # push 9 regs
            (0xc01ab474, _regs(sp=0x80000FDC)),  # sub sp,#0xe4
            (0xc01ab478, _regs(sp=sp)),  # mov r5, r3
            (0xc01ab47c, _regs(sp=sp)),  # mov r7, r2
            (0xc01ab480, _regs(sp=sp)),  # mov r6, r1
            (0xc01ab484, _regs(sp=sp)),  # mov r4, r0
            (0xc01ab504, _regs(sp=sp)),  # ldr r4, [sp,#0x108]
            (0xc01ab538, _regs(sp=sp)),  # ldr sl, [sp,#0x110]
            (0xc01ab53c, _regs(sp=sp)),  # ldr sb, [sp,#0x10c]
        ]
        a = TA11.analyze_trace('RoundRect', _trace(steps), SENTINEL, 7)
        self.assertEqual(a['read_entry_regs'], ['r0', 'r1', 'r2', 'r3'])
        self.assertEqual(a['read_stack_slots'], [0, 1, 2])
        self.assertEqual(a['read_stack_slots_sp'], [0, 1, 2])
        self.assertEqual(a['read_stack_slots_fp'], [])
        self.assertEqual(a['pred_argc'], 7)
        self.assertTrue(a['agree_known'])

    def test_movewindow_dropped_brepaint_stays_pred_5(self):
        # MoveWindow reads only stack slot 0 ([sp,#0x18]); its 6th
        # arg (bRepaint, slot 1) is never read by the body and never
        # forwarded to the callee. The analyzer must NOT invent it:
        # pred stays 5 (a lower bound, not 6).
        steps = [
            (0xc0174918, _regs(sp=ENTRY_SP)),   # push {r4,r5,lr}
            (0xc017491c, _regs(sp=0x80000FF4)),  # sub sp,#0xc
            (0xc0174920, _regs(sp=0x80000FE8)),  # mov r4, r3
            (0xc0174924, _regs(sp=0x80000FE8)),  # mov r3, r2
            (0xc0174928, _regs(sp=0x80000FE8)),  # mov r2, r1
            (0xc017492c, _regs(sp=0x80000FE8)),  # ldr lr,[sp,#0x18]
        ]
        a = TA11.analyze_trace('MoveWindow', _trace(steps), SENTINEL, 6)
        self.assertEqual(a['read_stack_slots'], [0])
        self.assertEqual(a['pred_argc'], 5)
        self.assertFalse(a['agree_known'])


class TestSyntheticFrameBases(unittest.TestCase):
    """Hand-encoded instructions in a synthetic module, for cases
    gwes.dll has no bytes for. ldr r0,[ip,#0x10] = 0xE59C0010,
    str r0,[fp,#0x10] = 0xE58B0010, ldr r1,[fp,#0x10] = 0xE59B1010,
    add fp,sp,#0x28 = 0xE28DB028, add ip,sp,#0x10 = 0xE28DC010."""

    BASE = 0xC0F00000

    def setUp(self):
        self.orig = TA11.bytes_at

        def fake(va, n=4):
            if self.BASE <= va < self.BASE + 0x40:
                blob = bytes([
                    0x28, 0xB0, 0x8D, 0xE2,  # +0x00 add fp,sp,#0x28
                    0x10, 0x00, 0x9C, 0xE5,  # +0x04 ldr r0,[ip,#0x10]
                    0x10, 0xC0, 0x8D, 0xE2,  # +0x08 add ip,sp,#0x10
                    0x10, 0x00, 0x8B, 0xE5,  # +0x0c str r0,[fp,#0x10]
                    0x10, 0x10, 0x9B, 0xE5,  # +0x10 ldr r1,[fp,#0x10]
                    0x10, 0x00, 0x9C, 0xE5,  # +0x14 ldr r0,[ip,#0x10]
                ])
                return blob[va - self.BASE:va - self.BASE + n]
            return self.orig(va, n)

        TA11.bytes_at = fake

    def tearDown(self):
        TA11.bytes_at = self.orig

    def test_ip_frame_read_counts_after_add_ip_sp(self):
        # ip = sp+0x10 with entry sp 0x80001000: [ip,#0x10] reads
        # 0x80001000+0x10+0x10 = entry+0x20 -> slot 8 is out of the
        # stack-arg window; use fp-style mapping instead: ip set to
        # sp-0x10 is not encodable here, so check the slot math with
        # ip = entry-0x10 via the regs: after `add ip,sp,#0x10` at
        # sp=0x80000FE0, ip=0x80000FF0; [ip,#0x10] = entry+0 -> slot 0.
        # NOTE: the first step's sp defines entry_sp, so each trace
        # below starts with a neutral step at ENTRY_SP (ldr [ip,#0x10]
        # with ip=0: no valid base, nothing counted) before the
        # frame is built at the lower sp.
        steps = [
            (self.BASE + 0x04, _regs(sp=ENTRY_SP, ip=0)),
            (self.BASE + 0x08, _regs(sp=0x80000FE0, ip=0)),
            (self.BASE + 0x14, _regs(sp=0x80000FE0, ip=0x80000FF0)),
        ]
        a = TA11.analyze_trace('ip-frame', _trace(steps), SENTINEL, -1)
        self.assertEqual(a['read_stack_slots_ip'], [0])
        self.assertEqual(a['read_stack_slots'], [0])

    def test_ip_without_provenance_is_not_counted(self):
        steps = [
            (self.BASE + 0x14, _regs(sp=0x80000FE0, ip=0x80000FF0)),
        ]
        a = TA11.analyze_trace('ip-noprov', _trace(steps), SENTINEL, -1)
        self.assertEqual(a['read_stack_slots_ip'], [])
        self.assertEqual(a['read_stack_slots'], [])

    def test_fp_write_then_read_does_not_count(self):
        # str to [fp,#0x10] marks the slot written; a later ldr of
        # the same slot is a spill read, not an entry-arg read.
        steps = [
            (self.BASE + 0x04, _regs(sp=ENTRY_SP, ip=0)),
            (self.BASE + 0x00, _regs(sp=0x80000FC8, fp=0)),
            (self.BASE + 0x0c, _regs(sp=0x80000FC8, fp=GTE_FP)),
            (self.BASE + 0x10, _regs(sp=0x80000FC8, fp=GTE_FP)),
        ]
        a = TA11.analyze_trace('fp-write-read', _trace(steps),
                               SENTINEL, -1)
        self.assertEqual(a['read_stack_slots_fp'], [])
        self.assertEqual(a['read_stack_slots'], [])

    def test_fp_read_counts_without_prior_write(self):
        # Same setup as above but without the str: the ldr of
        # [fp,#0x10] must count slot 0. This pins that the previous
        # test's zero is the write-suppression, not the validity flag.
        steps = [
            (self.BASE + 0x04, _regs(sp=ENTRY_SP, ip=0)),
            (self.BASE + 0x00, _regs(sp=0x80000FC8, fp=0)),
            (self.BASE + 0x10, _regs(sp=0x80000FC8, fp=GTE_FP)),
        ]
        a = TA11.analyze_trace('fp-read-only', _trace(steps),
                               SENTINEL, -1)
        self.assertEqual(a['read_stack_slots_fp'], [0])
        self.assertEqual(a['read_stack_slots'], [0])


class TestSpDerivedDetection(unittest.TestCase):
    def test_is_sp_derived_frame_set(self):
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.detail = True
        gwes = TA11.FILES['gwes'][0]

        def dis_at(va):
            # gwes.dll file offset: .text VA 0x1000 -> raw 0x200
            raw = 0x200 + (va - 0xC0130000 - 0x1000)
            return list(md.disasm(gwes[raw:raw + 4], va))[0]

        # add fp, sp, #0x28 (GetTextExtentExPointW prologue)
        self.assertTrue(TA11._is_sp_derived_frame_set(
            dis_at(0xc013d750), 'fp'))
        # add fp, sp, #0x18 (MoveWindow callee 0xc01560d4)
        self.assertTrue(TA11._is_sp_derived_frame_set(
            dis_at(0xc01560e0), 'fp'))
        # mov ip, sp (GetTextExtentExPointW entry)
        self.assertTrue(TA11._is_sp_derived_frame_set(
            dis_at(0xc013d744), 'ip'))
        # mov fp, r3 (MoveWindow callee): NOT sp-derived
        self.assertFalse(TA11._is_sp_derived_frame_set(
            dis_at(0xc0174220), 'fp'))
        # mvn fp, #0 (ImageList_CopyDitherImage): NOT sp-derived
        self.assertFalse(TA11._is_sp_derived_frame_set(
            dis_at(0xc016773c), 'fp'))
        # pop {.., fp, ..} (RoundRect epilogue): NOT sp-derived
        self.assertFalse(TA11._is_sp_derived_frame_set(
            dis_at(0xc01ab4d4), 'fp'))


class TestRound10BackwardCompat(unittest.TestCase):
    def test_reanalysis_reproduces_23_of_27(self):
        cv = ANALYSIS10['control_validation']
        self.assertEqual(cv['total'], 27)
        self.assertEqual(cv['agree'], 23)

    def test_stack_arg_controls_still_3_of_6(self):
        ctrls = ANALYSIS10['controls']
        stack = [a for a in ctrls.values()
                 if a.get('known_argc', 0) >= 5]
        self.assertEqual(len(stack), 6)
        self.assertEqual(sum(1 for a in stack if a.get('agree_known')), 3)

    def test_no_fp_reads_in_round10_traces(self):
        for bucket in ('controls', 'unknowns'):
            for a in ANALYSIS10[bucket].values():
                self.assertEqual(a.get('read_stack_slots_fp', []), [])

    def test_getwindowtextw_still_non_contiguous(self):
        a = ANALYSIS10['controls']['GetWindowTextW']
        self.assertEqual(a['read_entry_regs'], ['r3'])
        self.assertEqual(a['pred_argc'], 4)
        self.assertFalse(contiguous(a['read_slots']))


class TestTriageAndBatch(unittest.TestCase):
    def test_triage_pool_and_stack_plausible(self):
        self.assertEqual(TRIAGE11['pool_impls'], 139)
        self.assertEqual(TRIAGE11['pool_records'], 229)
        plaus = {impl: r for impl, r in TRIAGE11['impls'].items()
                 if r.get('static_used_max', -1) >= 4}
        self.assertEqual(set(plaus), {'0xc01530fc', '0xc0161480',
                                      '0xc01676cc'})
        self.assertEqual(plaus['0xc01530fc']['static_used_stack'],
                         [0, 1, 2])
        self.assertEqual(plaus['0xc01676cc']['static_used_stack'],
                         [0, 1, 2])

    def test_batch11fp_targets_cover_27_controls(self):
        batch = BATCH11FP['batch']
        ctrls = [t for t in batch if t['role'] == 'control']
        # 27 round-10 controls (v1 seeds) + the 3 failing controls
        # re-traced with seed profiles (v2 keys)
        self.assertEqual(len(ctrls), 30)
        v1 = [t for t in ctrls if not t['key'].startswith('v2-')]
        self.assertEqual(len(v1), 27)
        keys = {t['key'] for t in ctrls}
        for name in ('MoveWindow', 'GetTextExtentExPointW', 'RoundRect',
                     'v2-MoveWindow', 'v2-GetTextExtentExPointW',
                     'v2-RoundRect'):
            self.assertIn(name, keys)
        unks = [t for t in batch if t['role'] == 'unknown']
        self.assertEqual(len(unks), 3)
        self.assertEqual({t['key'] for t in unks},
                         {'coredll.dll!SendMessageTimeout',
                          'coredll.dll!ImageList_CopyDitherImage',
                          'k.coredll.dll!RegisterWindowMessageW'})
        for t in batch:
            self.assertEqual(int(t['ret_va'], 16), SENTINEL)
            self.assertEqual(int(t['ret_va'], 16) & 1, 0)


if __name__ == '__main__':
    unittest.main()
