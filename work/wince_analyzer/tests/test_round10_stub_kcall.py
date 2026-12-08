"""Round-10 Worker B engine rules (regression tests).

Pins the rules built for the 221 dispatch stubs' nk-entry targets
(work/inference/round10-scratch/):

- KCall resolution: the prefetch-abort handler (kernel.dll 0x8021E200)
  dispatches stub targets through NKDispatch (0x8023A8DC); a negative
  index N gives set_id=(N>>8)&0x7F and api_no=N&0xFF, and the set
  descriptor's user/kernel tables yield the implementation VA. The
  375 stub targets resolve to GWES implementations (0xC01xxxxx).
- Live-path arg-read rule on implementations: max entry-value arg slot
  read on the LIVE executed path + 1 == argc (round 9's rule, applied
  here to the KCall-resolved implementation VA directly, not to the
  stub). Validated 23/27 on controls (85%); register-only contiguous
  controls 16/16.
- Contiguity guard: a pred whose read slots are not exactly
  {0..pred-1} is not trusted (the GetWindowTextW overcount: the impl
  reads only r3 as a count on an error path, pred 4 vs known 3).
  pred 0 is never a verdict (error-path undercount).
- Even sentinel: the return sentinel lr must be EVEN. rsp_client.py
  used to set lr = LiveCall.SENTINEL_LR (0xDEADBEEF, odd); `bx lr`
  with an odd lr switches to Thumb (pc = sentinel-1 = 0xDEADBEEE), so
  the trace never stops and faults into the abort handler. The round-10
  driver monkey-patched LiveCall.SENTINEL_LR to 0xDEADBEE0 (even).
  Round 11 changed the class default itself to 0xDEADBEE0 (see
  round11-method-debt-report.md §2); the monkey-patch is no longer
  needed for new drivers.

No test here writes to the image, the kit, or any final file. The
analyzer test uses gwes.dll bytes directly (FILES injected), so it
does not depend on the test runner's cwd.
"""
import importlib.util
import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_WORK = os.path.abspath(os.path.join(_HERE, '..', '..'))
_SCR = os.path.join(_WORK, 'inference', 'round10-scratch')

sys.path.insert(0, _WORK)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TA10 = _load('trace_analyze10',
             os.path.join(_SCR, 'trace_analyze10.py'))

KC = json.load(open(os.path.join(_SCR, 'kcall-resolution.json')))
BATCH = json.load(open(os.path.join(_SCR, 'rsp-batch10-targets.json')))
ANALYSIS = json.load(open(os.path.join(_SCR,
                                      'rsp-batch10-analysis.json')))
CANDS = json.load(open(os.path.join(_WORK, 'inference',
                                   'round10-stub-candidates.json')))

GWES = open(os.path.join(_SCR, 'gwes.dll'), 'rb').read()
# bytes_at() iterates every module name, so inject the full set
# (same bases as trace_analyze10.load_files).
_R8 = os.path.join(_WORK, 'inference', 'round8-scratch')
_FILES_SPEC = [
    ('nk', os.path.join(_R8, 'nk.exe'), 0x80200000),
    ('nkf', os.path.join(_R8, 'nk.exe'), 0xF1000000),
    ('kernel', os.path.join(_SCR, 'kernel.dll'), 0x80218000),
    ('kcoredll', os.path.join(_R8, 'k.coredll.dll'), 0xC0020000),
    ('coredll', os.path.join(_R8, 'coredll.dll'), 0x40010000),
    ('filesys', os.path.join(_SCR, 'filesys.dll'), 0xC00D0000),
    ('fsdmgr', os.path.join(_SCR, 'fsdmgr.dll'), 0xC0330000),
    ('devmgr', os.path.join(_R8, 'devmgr.dll'), 0xC0250000),
    ('gwes', os.path.join(_SCR, 'gwes.dll'), 0xC0130000),
]
TA10.FILES = {name: (open(path, 'rb').read(), base)
              for name, path, base in _FILES_SPEC}

SENTINEL = 0xDEADBEE0
SCRATCH_SP = 0x80001000


def _trace(pcs, sp=SCRATCH_SP, r0=0x8003C100, r1=0x8003C140,
           r2=0x8003C180, r3=0x8003C1C0):
    regs = [{'r0': r0, 'r1': r1, 'r2': r2, 'r3': r3, 'sp': sp,
             'lr': SENTINEL} for _ in pcs]
    return {'n_steps': len(pcs), 'pcs': pcs, 'regs': regs,
            'final': {'pc': pcs[-1]} if pcs else None}


def contiguous(read_slots):
    """Guard: read slots must be exactly {0..pred-1} (pred>0)."""
    if not read_slots:
        return False
    return sorted(read_slots) == list(range(max(read_slots) + 1))


class TestKCallArithmetic(unittest.TestCase):
    def test_index_to_set_and_api(self):
        # target 0xf100bb74 (GetWindowTextW): index -20771, N=20771
        # set_id=(20771>>8)&0x7F=81, api_no=20771&0xFF=35
        n = 20771
        self.assertEqual((n >> 8) & 0x7F, 81)
        self.assertEqual(n & 0xFF, 35)

    def test_resolution_entries_match_arithmetic(self):
        for va, e in KC['targets'].items():
            n = e['n']
            self.assertEqual(e['set_id'], (n >> 8) & 0x7F,
                             f'{va} set_id')
            self.assertEqual(e['api_no'], n & 0xFF, f'{va} api_no')
            self.assertEqual(e['index'], -n, f'{va} index')

    def test_all_targets_resolved_to_gwes(self):
        self.assertEqual(len(KC['targets']), 375)
        for va, e in KC['targets'].items():
            self.assertTrue(e['impl_user'].startswith('0xc01'),
                            f'{va} impl_user {e["impl_user"]}')
            self.assertTrue(e['impl_kern'].startswith('0xc01'),
                            f'{va} impl_kern {e["impl_kern"]}')

    def test_user_kern_agree_370_of_375(self):
        agree = sum(1 for e in KC['targets'].values()
                    if e['impl_user'] == e['impl_kern'])
        self.assertEqual(agree, 370)

    def test_known_target_getwindowtextw(self):
        e = KC['targets']['0xf100bb74']
        self.assertEqual(e['impl_user'], '0xc0171df4')
        self.assertEqual(e['impl_kern'], '0xc0171df4')
        self.assertEqual(e['set_id'], 81)
        self.assertEqual(e['api_no'], 35)


class TestContiguityGuard(unittest.TestCase):
    def test_contiguous(self):
        self.assertTrue(contiguous([0]))
        self.assertTrue(contiguous([0, 1, 2]))
        self.assertTrue(contiguous([0, 1, 2, 3]))
        self.assertTrue(contiguous([0, 1, 2, 3, 4, 5]))

    def test_non_contiguous(self):
        # GetWindowTextW: reads only r3 (slot 3) -> pred 4, not trusted
        self.assertFalse(contiguous([3]))
        self.assertFalse(contiguous([0, 2]))
        self.assertFalse(contiguous([1, 2, 3]))
        self.assertFalse(contiguous([0, 1, 3]))

    def test_empty_is_not_a_verdict(self):
        # pred 0 (no reads) is never a candidate, even though it is
        # trivially "contiguous" as an empty set
        self.assertFalse(contiguous([]))

    def test_all_round10_candidates_are_contiguous(self):
        for c in CANDS['candidates']:
            slots = [int(r[1]) for r in c['read_entry_regs']] + \
                [4 + s for s in c['read_stack_slots']]
            self.assertTrue(contiguous(slots),
                            f"{c['module']}!{c['name']} slots {slots}")
            self.assertGreater(c['pred_argc'], 0)


class TestEvenSentinel(unittest.TestCase):
    def test_sentinel_is_even(self):
        self.assertEqual(SENTINEL & 1, 0)

    def test_odd_sentinel_would_thumb(self):
        # 0xDEADBEEF is odd: `bx lr` switches to Thumb and the pc
        # becomes sentinel-1, which never equals the sentinel, so a
        # trace using it can never stop cleanly at the return.
        odd = 0xDEADBEEF
        self.assertEqual(odd & 1, 1)
        self.assertEqual(odd - 1, 0xDEADBEEE)
        self.assertNotEqual(odd - 1, odd)

    def test_batch_targets_all_use_even_sentinel(self):
        self.assertEqual(len(BATCH['batch']), 76)
        for t in BATCH['batch']:
            ret = int(t['ret_va'], 16)
            self.assertEqual(ret, SENTINEL,
                             f"{t['key']} ret_va {t['ret_va']}")
            self.assertEqual(ret & 1, 0)


class TestLivePathAnalyzer(unittest.TestCase):
    def test_getdesktopwindow_reads_nothing(self):
        # impl: ldr r3,[pc,#4]; ldr r0,[r3]; bx lr -- reads no entry arg
        pcs = [0xc0160a54, 0xc0160a58, 0xc0160a5c, SENTINEL]
        a = TA10.analyze_trace('GetDesktopWindow', _trace(pcs),
                               SENTINEL, 0)
        self.assertEqual(a['pred_argc'], 0)
        self.assertTrue(a['clean_return'])
        self.assertTrue(a['agree_known'])

    def test_getdc_prologue_reads_r0(self):
        # impl prologue: push; sub sp,#8; mov r4,r0 -- reads r0 only
        pcs = [0xc0156e84, 0xc0156e88, 0xc0156e8c, SENTINEL]
        a = TA10.analyze_trace('GetDC', _trace(pcs), SENTINEL, 1)
        self.assertEqual(a['read_entry_regs'], ['r0'])
        self.assertEqual(a['pred_argc'], 1)
        self.assertTrue(a['agree_known'])

    def test_getpixel_prologue_reads_r0_r1_r2(self):
        # impl prologue: push; sub sp; mov r5,r2; mov r4,r1; mov r6,r0
        pcs = [0xc018142c, 0xc0181430, 0xc0181434, 0xc0181438,
               0xc018143c, SENTINEL]
        a = TA10.analyze_trace('GetPixel', _trace(pcs), SENTINEL, 3)
        self.assertEqual(a['read_entry_regs'], ['r0', 'r1', 'r2'])
        self.assertEqual(a['pred_argc'], 3)
        self.assertTrue(a['agree_known'])

    def test_r3_only_read_is_pred_4_but_non_contiguous(self):
        # GetWindowTextW live path: cmp r3,#0 then the error return.
        # The analyzer counts the r3 read (pred 4), but the guard
        # must reject it because slots 0-2 were never read.
        pcs = [0xc0171df4, 0xc0171df8, 0xc0171dfc, 0xc0171e00,
               0xc0171e38, 0xc0171e3c, SENTINEL]
        a = TA10.analyze_trace('GetWindowTextW', _trace(pcs), SENTINEL, 3)
        self.assertEqual(a['read_entry_regs'], ['r3'])
        self.assertEqual(a['pred_argc'], 4)
        self.assertFalse(a['agree_known'])
        self.assertFalse(contiguous(a['read_slots']))


class TestBatchResults(unittest.TestCase):
    def test_control_validation_23_of_27(self):
        cv = ANALYSIS['control_validation']
        self.assertEqual(cv['total'], 27)
        self.assertEqual(cv['agree'], 23)

    def test_all_76_traces_present(self):
        n = len(ANALYSIS['controls']) + len(ANALYSIS['unknowns'])
        self.assertEqual(n, 76)

    def test_unknowns_49_with_31_clean(self):
        unk = ANALYSIS['unknowns']
        self.assertEqual(len(unk), 49)
        clean = sum(1 for a in unk.values() if a.get('clean_return'))
        self.assertEqual(clean, 31)

    def test_candidates_cover_44_of_91_none_records(self):
        self.assertEqual(len(CANDS['candidates']), 44)
        self.assertEqual(
            CANDS['projected_impact']['of_91_none_resolved_target_records'],
            44)
        self.assertEqual(CANDS['projected_impact']['candidate_impls'], 23)


if __name__ == '__main__':
    unittest.main()
