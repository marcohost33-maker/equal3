#!/usr/bin/env python3
"""Exploratory cost measurement: what the witnessed floor adds to one STATUS and one SET cycle.

Plain = the ADR-003 candidate's AnchoredWriterCore; witnessed = WitnessedWriterCore with four
in-process lab witnesses (SQLite, synchronous=FULL) on the same disk, so the numbers contain the
witnesses' own commits but no network. Steady state: the witnesses already hold the checkpoint
(same-size re-cosign for STATUS; one consistency proof per witness for the SET cycle).
The history is built with the research store first; the lab anchor only accepts a genesis
position, so the benchmark sets its committed position to that head directly (bench-only).
The floor's release wait (about 2 * max_skew seconds once per new checkpoint, i.e. per SET cycle)
is not slept: floor and witnesses share a clock whose sleep() moves a virtual offset, and the
skipped seconds are reported separately. Wall clock, median of --repeat samples. Exploratory, one
host, not a benchmark claim.

Usage (repository root): python prototypes/witnessed_floor/bench_witnessed_floor.py [--history 0 200 1000]
                                                                                    [--repeat 7] [--json OUT]
"""
from __future__ import annotations

import argparse
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (ROOT / 'research', ROOT / 'prototypes/merkle_audit_log', ROOT / 'prototypes/engine_split',
          ROOT / 'prototypes/witness_lab', HERE):
    sys.path.insert(0, str(p))

import note as n  # noqa: E402
import state_store as r_store  # noqa: E402
import witness as witness_mod  # noqa: E402
import eq3_anchor_lab as lab  # noqa: E402
import eq3_anchored_writer as c_writer  # noqa: E402
import eq3_engine as engine_mod  # noqa: E402
from eq3_wire import SET, STATUS, ZERO_REQUEST  # noqa: E402
import eq3_commit_log as clog  # noqa: E402
import eq3_witness_floor as wf  # noqa: E402
import eq3_witnessed_writer as ww  # noqa: E402
from floor_lab import LocalTransport  # noqa: E402

KEY = b'K' * 32
REVIEWER = b'R' * 32
MAX_SKEW = 2


class VirtualClock:
    """Wall clock plus an offset that sleep() advances instead of sleeping."""

    def __init__(self):
        self.offset = 0

    def __call__(self):
        return int(time.time()) + self.offset

    def sleep(self, seconds):
        self.offset += max(1, int(-(-seconds // 1)))


def build(tmp: Path, history: int, witnessed: bool, clock: VirtualClock):
    path = tmp / ('%s-%d.sqlite' % ('w' if witnessed else 'p', history))
    r_store.StateStore.create(path, key=KEY, initial=b'genesis', journal_mode='DELETE')
    store = r_store.StateStore(path, key=KEY, journal_mode='DELETE')
    for i in range(history):
        proposal, _ = r_store.prepare_update(store, b'h%d' % i, request_id=(10**9 + i).to_bytes(16, 'big'))
        store.apply(proposal)
    with sqlite3.connect('file:%s?mode=ro' % path, uri=True) as db:
        sid, gen = db.execute('SELECT store_id, genesis_digest FROM meta').fetchone()
    anchor = lab.MemoryCASAnchor(lab.Position(sid.hex(), 0, gen.hex()), reviewer_key=REVIEWER)
    info = store.verify()
    anchor._committed = lab.Position(info['store_id'], info['version'], info['digest_sha256'])
    engine, cap = engine_mod.bind_writer(path, key=KEY, anchor=anchor)
    if not witnessed:
        return c_writer.AnchoredWriterCore(engine, cap, anchor), anchor, engine, cap
    origin = clog.origin_for('bench.example/log', sid.hex())
    signer = n.Signer(origin, n.TYPE_ED25519)
    endpoints = []
    for i in range(4):
        w = witness_mod.Witness(tmp / ('w%d-%d.sqlite' % (i, history)), n.Signer('bench.example/w%d' % i,
                                n.TYPE_COSIGNATURE_V1), {origin: [signer.verifier]}, clock=clock, create=True)
        endpoints.append(wf.WitnessEndpoint(w.signer.verifier, LocalTransport(w)))
    floor = wf.WitnessFloor(signer, endpoints, quorum=3, faults=1, max_skew=MAX_SKEW, clock=clock, sleep=clock.sleep,
                            monotonic=clock)
    return ww.WitnessedWriterCore(engine, cap, anchor, floor), anchor, engine, cap


def cycle(core, anchor, engine, cap, k):
    import eq3_coordinator as c_coord
    rid = (k + 1).to_bytes(16, 'big')
    assert core.dispatch(SET, rid, b'state %d' % k)['error'] == 'EXTERNAL_REVIEW_REQUIRED'
    pending = anchor.status().pending
    token = anchor.test_only_review_token(pending, 'FINALIZE_COMMIT')
    assert c_coord.CoordinatedStore(engine, cap, anchor).adjudicate('FINALIZE_COMMIT', token).code == 'MATCH'
    assert core.dispatch(SET, rid, b'state %d' % k)['ok']


def median_ms(samples):
    return round(statistics.median(samples) * 1000, 2)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--history', type=int, nargs='+', default=[0, 200, 1000])
    ap.add_argument('--repeat', type=int, default=7)
    ap.add_argument('--json')
    args = ap.parse_args(argv)
    rows = []
    with tempfile.TemporaryDirectory(prefix='eq3floorbench-') as t:
        tmp = Path(t)
        for history in args.history:
            row = {'history': history}
            for witnessed in (False, True):
                clock = VirtualClock()
                core, anchor, engine, cap = build(tmp, history, witnessed, clock)
                core.dispatch(STATUS, ZERO_REQUEST, b'')          # warm-up: witnesses learn the checkpoint
                status = []
                for _ in range(args.repeat):
                    start = time.perf_counter()
                    assert core.dispatch(STATUS, ZERO_REQUEST, b'')['ok']
                    status.append(time.perf_counter() - start)
                cycles = []
                for k in range(args.repeat):
                    start = time.perf_counter()
                    cycle(core, anchor, engine, cap, k)
                    cycles.append(time.perf_counter() - start)
                key = 'witnessed' if witnessed else 'plain'
                row[key + '_status_ms'] = median_ms(status)
                row[key + '_set_cycle_ms'] = median_ms(cycles)
                if witnessed:
                    row['release_wait_skipped_s'] = clock.offset
            rows.append(row)
            print(json.dumps(row))
    meta = {'python': sys.version.split()[0], 'sqlite': sqlite3.sqlite_version, 'platform': platform.platform(),
            'repeat': args.repeat, 'witnesses': 4, 'quorum': 3, 'max_skew': MAX_SKEW,
            'release_wait': 'not slept; about 2 * max_skew + 1 s once per new checkpoint, '
                            'counted in release_wait_skipped_s over all samples of a row', 'rows': rows}
    if args.json:
        Path(args.json).write_text(json.dumps(meta, indent=1) + '\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
