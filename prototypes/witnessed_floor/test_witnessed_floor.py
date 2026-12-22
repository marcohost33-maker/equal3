"""Tests of the witnessed floor (P0-3 prototype, NOT a research version). Release: NO-GO.

Run from the repository root:  python -m unittest -v prototypes/witnessed_floor/test_witnessed_floor.py
Needs Linux, Python >= 3.10 and `cryptography`. Every key is synthetic test material.

JointRollback    negative first: NR-01 (store, persistent anchor and the host's own witness restored
                 together) is accepted by the unchanged ADR-003 candidate; the witnessed core holds,
                 also against replayed cosignatures right after the acknowledgement
Forks            a rewritten history at, or past, the witnessed size is a fork hold
QuorumBound      2q > N + f, exhaustively, and a worst-case adversary (block or replay) against real
                 witnesses
Protocol         409 catch-up, spoofed 409/422, forged cosignatures, the request-bound freshness
                 window, the release wait
WitnessedWriter  same answers as the candidate while witnessed; every ok reply covered and released
CommitLogFormat  leaf encoding re-derived independently; origin bound to the store
Structure        no engine internals, no capability minting, no lab module in the writer path
HttpWitnesses    witnesses as separate processes over HTTP (witness_lab/http_witness.py)
HttpDeadline     a dripping witness is cut off at the request deadline: headers, body after the
                 response took the socket (Connection: close), TLS body and handshake
HttpBudget       EQ3-R7-02: the deadline also holds when the timer fires late, while a name lookup
                 hangs and over several addresses; the timeout itself is validated
UnixRelay        a writer without network reaches its witnesses through a local AF_UNIX relay
"""
from __future__ import annotations

import ast
from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# witness_lab before research: research/witness.py is another module with the same name
for p in (ROOT / 'research', ROOT / 'prototypes/merkle_audit_log', ROOT / 'prototypes/engine_split',
          ROOT / 'prototypes/witness_lab', HERE):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat  # noqa: E402

import anchor_protocol  # noqa: E402  research, unchanged (review message of the persistent anchor)
import anchor_wire  # noqa: E402  research, unchanged (PersistentCASAnchor)
import merkle_log  # noqa: E402
import note as n  # noqa: E402
import state_store as r_store  # noqa: E402
import witness as witness_mod  # noqa: E402

import eq3_anchored_writer as c_writer  # noqa: E402
import eq3_coordinator as c_coord  # noqa: E402
import eq3_engine as engine_mod  # noqa: E402
import eq3_provision as provision  # noqa: E402
from eq3_wire import SET, STATUS, ZERO_REQUEST, WriterError, check_reply  # noqa: E402

import eq3_commit_log as clog  # noqa: E402
import eq3_witness_floor as wf  # noqa: E402
import eq3_witnessed_writer as ww  # noqa: E402
from floor_lab import Clock, LocalTransport, Network  # noqa: E402

KEY = b'K' * 32                                    # synthetic store key
REVIEWER = b'Test-only reviewer key 32+ bytes!!'   # synthetic reviewer key
SEAL = b'S' * 32                                   # synthetic anchor seal key
GENESIS = b'genesis state ' * 8
PREFIX = 'equal3.example/commit-log'
T0 = 1_800_000_000
SKEW = 2           # max_skew of the floors in these tests (seconds)


def ed25519(label: str) -> Ed25519PrivateKey:
    """Deterministic synthetic key, so signatures and failures are reproducible."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b'eq3 floor test key ' + label.encode()).digest())


def rid(k: int) -> bytes:
    return bytes([k]) * 16


def sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tables(path):
    with closing(sqlite3.connect('file:%s?mode=ro' % path, uri=True)) as db:
        names = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        return {t: db.execute('SELECT * FROM "%s" ORDER BY 1' % t).fetchall() for t in names}


def make_witness(path, name, origin, log_verifier, clock):
    signer = n.Signer(name, n.TYPE_COSIGNATURE_V1, ed25519(name))
    return witness_mod.Witness(path, signer, {origin: [log_verifier]}, clock=clock, create=True)


GENESIS_DIGEST = sha(b'synthetic genesis')
SID = 'ab' * 16


def synthetic_log(versions: int, salt: bytes = b'', origin=None) -> clog.CommitLog:
    entries = [engine_mod.HistoryEntry(rid(v), sha(b'p%d' % v + salt), v - 1, v, sha(b'd%d' % v + salt))
               for v in range(1, versions + 1)]
    head = entries[-1].digest if entries else GENESIS_DIGEST
    return clog.CommitLog(origin or clog.origin_for(PREFIX, SID), SID, GENESIS_DIGEST, entries, versions, head)


class Tmp(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='eq3floor-')
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.clock = Clock(T0)
        self.net = Network()


class Host:
    """One writer host: state DB, persistent anchor and the host's own (local) witness in one
    private directory. Restoring that directory is the joint local rollback of NR-01."""

    def __init__(self, path: Path, *, genesis_file=None):
        self.path = path
        path.mkdir(mode=0o700)
        os.chmod(path, 0o700)
        self.db, self.anchor_db = path / 'state.sqlite', path / 'anchor.sqlite'
        if genesis_file is None:
            provision.create_store(self.db, key=KEY, initial=GENESIS)
        else:
            shutil.copyfile(genesis_file, self.db)
        engine = engine_mod.StateEngine(self.db, key=KEY)
        anchor_wire.PersistentCASAnchor.bootstrap(self.anchor_db, c_coord.position_for_genesis(engine),
                                                  reviewer_key=REVIEWER, seal_key=SEAL)
        self.store_id = engine.verify()['store_id']
        self.origin = clog.origin_for(PREFIX, self.store_id)
        self.log_signer = n.Signer(self.origin, n.TYPE_ED25519, ed25519('log ' + self.store_id))
        self.backups = {}

    def parts(self):
        engine = engine_mod.StateEngine(self.db, key=KEY)
        anchor = anchor_wire.PersistentCASAnchor(self.anchor_db, reviewer_key=REVIEWER, seal_key=SEAL)
        engine, cap = engine_mod.bind_writer(self.db, key=KEY, anchor=anchor)
        return engine, cap, anchor

    def backup(self, tag='backup'):
        self.backups[tag] = {p.name: p.read_bytes() for p in self.path.iterdir()}

    def restore(self, tag='backup', only=None):
        for name, data in self.backups[tag].items():
            if only is None or name in only:
                (self.path / name).write_bytes(data)

    def state(self):
        return tables(self.db), tables(self.anchor_db)


def finalize(engine, cap, anchor) -> str:
    pending = anchor.status().pending
    token = hmac.new(REVIEWER, anchor_protocol._review_message(pending, 'FINALIZE_COMMIT'), hashlib.sha256).digest()
    return c_coord.CoordinatedStore(engine, cap, anchor).adjudicate('FINALIZE_COMMIT', token).code


class Lab(Tmp):
    """A host with its local witness and three external witnesses: N = 4, f = 1, q = 3."""
    EXTERNAL = ('w1', 'w2', 'w3')

    def setUp(self):
        super().setUp()
        self.host = Host(self.dir / 'host')
        self.make_witnesses()

    def make_witnesses(self):
        """The host's own witness lives in the host directory; the external ones elsewhere."""
        self.remote = self.dir / ('remote-' + self.host.store_id)
        self.remote.mkdir()
        self.witnesses = {'local': make_witness(self.host.path / 'local-witness.sqlite', 'local.example/w0',
                                                self.host.origin, self.host.log_signer.verifier, self.clock)}
        for name in self.EXTERNAL:
            self.witnesses[name] = make_witness(self.remote / (name + '.sqlite'), 'remote.example/' + name,
                                                self.host.origin, self.host.log_signer.verifier, self.clock)

    def endpoints(self):
        return [wf.WitnessEndpoint(w.signer.verifier, self.net.wrap(name, LocalTransport(w)))
                for name, w in self.witnesses.items()]

    def floor(self, **kw):
        kw.setdefault('quorum', 3)
        kw.setdefault('faults', 1)
        kw.setdefault('max_skew', SKEW)
        return wf.WitnessFloor(self.host.log_signer, self.endpoints(), co_located=('local.example/w0',),
                               clock=self.clock, sleep=self.clock.sleep, monotonic=self.clock, **kw)

    def open(self, *, witnessed=True, host=None):
        host = host or self.host
        engine, cap, anchor = host.parts()
        if witnessed:
            core = ww.WitnessedWriterCore(engine, cap, anchor, self.floor())
        else:
            core = c_writer.AnchoredWriterCore(engine, cap, anchor)
        core.dispatch = self.as_the_client_sees_it(core.dispatch)
        return core, (engine, cap, anchor)

    @staticmethod
    def as_the_client_sees_it(dispatch):
        """Every reply of every core in this module, HOLDs with floor codes included, must pass the
        client's receipt check (EQ3-R7-01) after a JSON round trip."""
        def checked(op, request_id, body):
            reply = dispatch(op, request_id, body)
            check_reply(json.loads(json.dumps(reply)), op, request_id, body)
            return reply
        return checked

    def commit(self, core, parts, k, value, *, retry=True):
        reply = core.dispatch(SET, rid(k), value)
        self.assertEqual(reply['error'], 'EXTERNAL_REVIEW_REQUIRED', reply)
        self.assertEqual(finalize(*parts), 'MATCH')
        if retry:
            reply = core.dispatch(SET, rid(k), value)
            self.assertTrue(reply['ok'] and reply['already_committed'], reply)
        return reply

    def witnessed_rounds(self, size):
        """Cosignature timestamps the network recorded for the checkpoint of `size`."""
        out = []
        for (name, text), body in self.net.recorded.items():
            if n.parse_checkpoint_text(text).size == size:
                for line in body.decode().split('\n')[:-1]:
                    sig = n.parse_signature_line(line)
                    out.append(wf.WitnessOutcome(name, 'RECORDED', size, int.from_bytes(sig.payload[:8], 'big'), ''))
        return out

    def history_with_backup(self):
        """v1 witnessed, backup of the host, v2 witnessed by everyone (size 3)."""
        core, parts = self.open()
        self.commit(core, parts, 1, b'first')
        self.host.backup()
        self.clock.advance(60)
        self.commit(core, parts, 2, b'second')
        self.assertEqual(core.last_floor.code, wf.WITNESSED)
        self.assertEqual((core.last_floor.size, len(core.last_floor.confirmations)), (3, 4))
        self.clock.advance(60)
        return core, parts


class JointRollback(Lab):
    """NR-01: store, persistent anchor and the host's own witness are restored together."""

    def test_the_unchanged_candidate_accepts_the_joint_rollback(self):
        # negative first: nothing local can tell the restored host from an honest one
        self.history_with_backup()
        self.host.restore()
        core, parts = self.open(witnessed=False)
        self.assertEqual(c_coord.CoordinatedStore(*parts).diagnose().code, 'MATCH')
        status = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual((status['ok'], status['version']), (True, 1))       # stale state served
        reply = core.dispatch(SET, rid(9), b'written on the rolled-back base')
        self.assertEqual(reply['error'], 'EXTERNAL_REVIEW_REQUIRED')        # and a fork is committed
        self.assertEqual(parts[0].read().value, b'written on the rolled-back base')

    def test_the_witnessed_core_holds_with_authenticated_evidence(self):
        self.history_with_backup()
        self.host.restore()
        before = self.host.state()
        core, _ = self.open()
        first = None
        for op, k, body in ((STATUS, None, b''), (SET, 9, b'written on the rolled-back base')):
            reply = core.dispatch(op, ZERO_REQUEST if k is None else rid(k), body)
            self.assertEqual((reply['ok'], reply['assessment']), (False, wf.ROLLBACK_HOLD), reply)
            first = first or core.last_floor
        self.assertEqual(self.host.state(), before)          # nothing written, no intent prepared
        outcomes = {o.name: o for o in first.outcomes}
        self.assertEqual(outcomes['local.example/w0'].status, 'CONFIRMED')   # NR-01 at the local witness
        for name in self.EXTERNAL:
            outcome = outcomes['remote.example/' + name]
            self.assertEqual((outcome.status, outcome.size), ('LARGER', 3))
            evidence = n.parse_note(outcome.evidence)
            verified = n.verify_note(evidence, [self.host.log_signer.verifier, self.witnesses[name].signer.verifier])
            self.assertEqual(len(verified), 2)
            self.assertEqual(n.parse_checkpoint_text(evidence.text).size, 3)

    def test_withheld_evidence_still_holds(self):
        self.history_with_backup()
        self.host.restore()
        for name in self.EXTERNAL:
            self.net.mode[name] = 'block'
        core, _ = self.open()
        reply = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual(reply['assessment'], wf.UNWITNESSED_HOLD)
        self.assertEqual(reply['witness_floor'], {'code': wf.UNWITNESSED_HOLD, 'size': 2, 'quorum': 3,
                                                  'confirmations': 1})

    def test_replay_right_after_the_acknowledgement_is_stale(self):
        # a new writer process; the host is rolled back the moment v2 was acknowledged; honest clock
        core, parts = self.open()
        self.commit(core, parts, 1, b'first')
        self.host.backup()
        self.clock.advance(60)
        self.assertEqual(core.dispatch(SET, rid(2), b'second')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        recorded = self.clock.now             # the last size-2 round: its 200 answers are recorded
        self.assertEqual(finalize(*parts), 'MATCH')
        slept = self.clock.slept
        self.assertTrue(core.dispatch(SET, rid(2), b'second')['ok'])          # v2 acknowledged ...
        self.assertEqual(self.clock.slept - slept, 2 * SKEW + 1)              # ... after the release wait
        self.host.restore()
        for name in self.EXTERNAL:
            self.net.mode[name] = 'replay'    # the adversary answers with the recorded size-2 cosignatures
        core, _ = self.open()
        reply = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual(reply['assessment'], wf.UNWITNESSED_HOLD)
        self.assertEqual({(o.name, o.status, o.timestamp) for o in core.last_floor.outcomes if o.status != 'CONFIRMED'},
                         {('remote.example/' + name, 'STALE', recorded) for name in self.EXTERNAL})

    def test_without_the_release_wait_the_replay_window_is_open(self):
        # negative control: an acknowledgement at the recording time (no release wait) followed by a
        # rollback within max_skew lets the replayed cosignatures count; this was the first design,
        # whose freshness window was a maximum age of 300 s instead of the request-bound window
        self.history_with_backup()
        recorded = max(o.timestamp for o in self.witnessed_rounds(size=2))
        self.host.restore()
        for name in self.EXTERNAL:
            self.net.mode[name] = 'replay'
        self.clock.now = recorded + SKEW
        core, _ = self.open()
        reply = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual((reply['ok'], reply['version']), (True, 1))
        # negative result (threat model NR-09): a clock set back together with the state has the same effect
        self.clock.now = recorded
        core, _ = self.open()
        self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['version'], 1)

    def test_the_same_process_holds_from_memory(self):
        # the process that acknowledged v2 keeps running: its in-memory floor holds without asking anyone
        core, _ = self.history_with_backup()
        self.host.restore()
        for name in self.EXTERNAL:
            self.net.mode[name] = 'replay'
        before, seen = self.host.state(), dict(self.net.requests)
        for op, k in ((STATUS, None), (SET, 9)):
            reply = core.dispatch(op, ZERO_REQUEST if k is None else rid(k), b'on the rolled-back base')
            self.assertEqual(reply['assessment'], wf.ROLLBACK_HOLD, reply)
        self.assertEqual([(o.name, o.status, o.size) for o in core.last_floor.outcomes], [(wf.PROCESS, 'LARGER', 3)])
        self.assertEqual((self.net.requests, self.host.state()), (seen, before))
        # a same-size fork (v2' on v1) contradicts the remembered root
        plain, parts = self.open(witnessed=False)
        self.commit(plain, parts, 8, b'another second', retry=False)
        self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['assessment'], wf.FORK_HOLD)
        self.assertEqual([(o.name, o.status, o.size) for o in core.last_floor.outcomes], [(wf.PROCESS, 'FORK', 3)])
        self.assertEqual(self.net.requests, seen)


class Forks(Lab):
    def fork(self, *values):
        self.history_with_backup()
        self.host.restore()
        plain, parts = self.open(witnessed=False)
        for k, value in values:
            self.commit(plain, parts, k, value, retry=False)
        return self.open()[0]

    def assert_fork(self, core, size):
        reply = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual(reply['assessment'], wf.FORK_HOLD, reply)
        outcomes = {o.name: o for o in core.last_floor.outcomes}
        for name in self.EXTERNAL:
            self.assertEqual((outcomes['remote.example/' + name].status, outcomes['remote.example/' + name].size),
                             ('FORK', size))
        return outcomes

    def test_same_size_fork(self):
        outcomes = self.assert_fork(self.fork((9, b'another second')), 3)
        self.assertEqual(outcomes['local.example/w0'].status, 'CONFIRMED')

    def test_fork_past_the_witnessed_size(self):
        self.assert_fork(self.fork((9, b'fork one'), (10, b'fork two')), 3)
        # the witnesses kept the refused request as misbehaviour evidence (422, valid log signature)
        evidence = self.witnesses['w1'].evidence(self.host.origin)
        self.assertEqual(evidence[-1][0], 422)

    def test_fork_with_the_same_request_id_and_another_value(self):
        self.assert_fork(self.fork((2, b'second, rewritten')), 3)


class QuorumBound(Tmp):
    def test_bound_predicate_exhaustive(self):
        for N in range(0, 10):
            for q in range(0, N + 2):
                for f in range(0, N + 1):
                    expected = N >= 1 and q >= 1 and 2 * q > N + f and q <= N - f
                    self.assertEqual(wf.quorum_is_safe(N, q, f), expected, (N, q, f))
                    if expected:
                        self.assertGreaterEqual(N, 3 * f + 1)
        for bad in ((True, 1, 0), (3, 2.0, 0), (3, 2, None), ('3', 2, 0)):
            self.assertFalse(wf.quorum_is_safe(*bad))

    def endpoints(self, origin, signer, names):
        out = []
        for name in names:
            w = make_witness(self.dir / (name.replace('/', '_') + '.sqlite'), name, origin, signer.verifier, self.clock)
            out.append(wf.WitnessEndpoint(w.signer.verifier, LocalTransport(w)))
        return out

    def test_constructor_refuses_unsafe_and_ambiguous_configurations(self):
        origin = clog.origin_for(PREFIX, SID)
        signer = n.Signer(origin, n.TYPE_ED25519, ed25519('log'))
        eps = self.endpoints(origin, signer, ['x.example/a', 'x.example/b', 'x.example/c', 'x.example/d'])

        def make(endpoints=eps, **kw):
            args = dict(quorum=3, faults=1, max_skew=SKEW)
            args.update(kw)
            return wf.WitnessFloor(signer, endpoints, **args)

        make()   # positive control: N = 4, f = 1, q = 3
        for kw in (dict(quorum=2, faults=1), dict(quorum=2, faults=0), dict(quorum=4, faults=1),
                   dict(quorum=3, faults=2), dict(quorum=True, faults=0), dict(quorum=3, faults=-1)):
            with self.subTest(**kw), self.assertRaises(wf.FloorConfigError):
                make(**kw)
        with self.assertRaises(wf.FloorConfigError):
            make([eps[0], eps[0], eps[1], eps[2]])                         # one witness counted twice
        fresh_key = n.Signer('x.example/z', n.TYPE_COSIGNATURE_V1, ed25519('fresh')).verifier.public_key
        same_name = wf.WitnessEndpoint(n.Verifier(eps[0].verifier.name, n.TYPE_COSIGNATURE_V1, fresh_key),
                                       eps[0].transport)
        with self.assertRaises(wf.FloorConfigError):
            make([same_name] + eps[:3])                                     # two keys under one name
        renamed = wf.WitnessEndpoint(n.Verifier('x.example/e', n.TYPE_COSIGNATURE_V1, eps[0].verifier.public_key),
                                     eps[0].transport)
        with self.assertRaises(wf.FloorConfigError):
            make([renamed] + eps[:3])                                       # one key under two names
        as_log = wf.WitnessEndpoint(n.Verifier('x.example/e', n.TYPE_COSIGNATURE_V1, signer.verifier.public_key),
                                    eps[0].transport)
        with self.assertRaises(wf.FloorConfigError):
            make([as_log] + eps[1:])                                        # the log key as a witness
        wrong_type = wf.WitnessEndpoint(n.Verifier('x.example/e', n.TYPE_ED25519, eps[0].verifier.public_key),
                                        eps[0].transport)
        with self.assertRaises(wf.FloorConfigError):
            make([wrong_type] + eps[1:])
        with self.assertRaises(wf.FloorConfigError):
            wf.WitnessFloor(n.Signer(origin, n.TYPE_COSIGNATURE_V1, ed25519('log')), eps, quorum=3, faults=1,
                            max_skew=SKEW)
        for kw in (dict(max_skew=0), dict(max_skew=-1), dict(max_skew=1.5), dict(max_skew=True),
                   dict(max_skew=3601), dict(max_attempts=0)):
            with self.subTest(**kw), self.assertRaises(wf.FloorConfigError):
                make(**kw)
        # co-located witnesses roll back with the host: they count against f
        make(co_located=('x.example/a',))
        for kw in (dict(co_located=('x.example/a', 'x.example/b')), dict(co_located=('x.example/a', 'x.example/a')),
                   dict(co_located=('x.example/unknown',)),
                   dict(endpoints=eps[:3], quorum=2, faults=0, co_located=('x.example/a',))):
            with self.subTest(**{k: v for k, v in kw.items() if k != 'endpoints'}), \
                    self.assertRaises(wf.FloorConfigError):
                make(**kw)
        make(eps[:3], quorum=2, faults=0)      # the same N = 3 without the declaration: the hazard the flag covers
        with self.assertRaises(wf.FloorConfigError):
            make().witness(synthetic_log(1, origin=clog.origin_for('other.example', SID)))

    def simulate(self, N, q, a, *, attack_at=None, lead=0):
        """Worst case: q witnesses (Q1) saw the newer state, the others lag at the older one. The
        host rolls back to the older state; the adversary also rolls back `a` witnesses, from Q1
        first. The older checkpoint is recorded in the same second as the newer one is witnessed.
        Q1 clocks lead the floor's by `lead` seconds. The attack starts at `attack_at`, by default
        the floor's release point for the newer checkpoint (the earliest acknowledgement).
        Returns the codes with every witness reachable, with the honest Q1 members blocked, and with
        the honest Q1 members answered by replays of their own recorded older cosignatures."""
        d = self.dir / ('%d-%d-%d-%s-%d' % (N, q, a, attack_at, lead))
        d.mkdir()
        clock, net = Clock(T0), Network()
        origin = clog.origin_for(PREFIX, SID)
        signer = n.Signer(origin, n.TYPE_ED25519, ed25519('log'))
        ws = [make_witness(d / ('w%d.sqlite' % i), 'witness.example/w%d' % i, origin, signer.verifier,
                           (lambda i=i: clock.now + (lead if i < q else 0))) for i in range(N)]
        eps = [wf.WitnessEndpoint(w.signer.verifier, net.wrap('w%d' % i, LocalTransport(w))) for i, w in enumerate(ws)]

        def floor():
            # declared with the largest quorum the constructor accepts at f = 0, then set to q: below
            # N/2 + 1 this is the negative control the constructor would refuse
            made = wf.WitnessFloor(signer, eps, quorum=N, faults=0, max_skew=SKEW, clock=clock)
            made._quorum = q
            return made

        older, newer = synthetic_log(1), synthetic_log(2)
        self.assertEqual(floor().witness(older).code, wf.WITNESSED)
        snapshot = [Path(w.db_path).read_bytes() for w in ws]
        for i in range(q, N):
            net.mode['w%d' % i] = 'block'
        witnessed = floor()
        result = witnessed.witness(newer)
        self.assertEqual(result.code, wf.WITNESSED)
        clock.now = witnessed.release_at(result) if attack_at is None else attack_at
        for i in range(a):
            Path(ws[i].db_path).write_bytes(snapshot[i])
        net.mode.clear()
        reachable = floor().witness(older).code
        for i in range(min(a, q), q):
            net.mode['w%d' % i] = 'block'
        withheld = floor().witness(older).code
        for i in range(min(a, q), q):
            net.mode['w%d' % i] = 'replay'
        replayed = floor().witness(older).code
        return reachable, withheld, replayed

    def test_worst_case_rollback_is_caught_exactly_when_2q_exceeds_n_plus_a(self):
        cases = [(N, q, a) for N in range(1, 6) for q in range(1, N + 1) for a in range(0, N + 1)]
        cases += [(7, 5, a) for a in range(0, 8)]          # f = 2 needs N >= 7
        for N, q, a in cases:
            with self.subTest(N=N, q=q, a=a):
                reachable, withheld, replayed = self.simulate(N, q, a)
                self.assertEqual(withheld, wf.UNWITNESSED_HOLD if 2 * q > N + a else wf.WITNESSED)
                self.assertEqual(reachable, wf.ROLLBACK_HOLD if a < q else withheld)
                self.assertEqual(replayed, withheld)       # from the release point on, replays add nothing

    def test_replays_count_only_before_the_release_point(self):
        # negative control: Q1 clocks lead by the full max_skew, so their recordings carry T0 + SKEW;
        # one second before the release point the replays still count and the rollback is accepted
        for N, q in ((4, 3), (7, 5)):
            with self.subTest(N=N, q=q):
                release_at = T0 + 2 * SKEW + 1
                self.assertEqual(self.simulate(N, q, 0, lead=SKEW, attack_at=release_at - 1)[2], wf.WITNESSED)
                self.assertEqual(self.simulate(N, q, 0, lead=SKEW, attack_at=release_at)[2], wf.UNWITNESSED_HOLD)


class Protocol(Tmp):
    """Floor against lab witnesses on synthetic logs: N = 4, f = 1, q = 3."""
    NAMES = ('w1', 'w2', 'w3', 'w4')

    def setUp(self):
        super().setUp()
        self.origin = clog.origin_for(PREFIX, SID)
        self.signer = n.Signer(self.origin, n.TYPE_ED25519, ed25519('log'))
        self.skew = {}
        self.ws = {name: make_witness(self.dir / (name + '.sqlite'), 'witness.example/' + name, self.origin,
                                      self.signer.verifier, (lambda name=name: self.clock.now + self.skew.get(name, 0)))
                   for name in self.NAMES}
        self.transports = {name: LocalTransport(w) for name, w in self.ws.items()}

    def floor(self, **kw):
        eps = [wf.WitnessEndpoint(self.ws[name].signer.verifier, self.net.wrap(name, self.transports[name]))
               for name in self.NAMES]
        kw.setdefault('max_skew', SKEW)
        kw.setdefault('monotonic', self.clock)
        return wf.WitnessFloor(self.signer, eps, quorum=3, faults=1, clock=self.clock, **kw)

    def outcome(self, result, name):
        return {o.name: o for o in result.outcomes}['witness.example/' + name]

    def signed(self, log, signer=None, cosigner=None, timestamp=None):
        text = log.checkpoint().text()
        lines = (signer or self.signer).signature_line(text)
        if cosigner is not None:
            lines += cosigner.signature_line(text, timestamp or self.clock.now)
        return text + b'\n' + lines.encode()

    def test_first_contact_lagging_catch_up_and_hints(self):
        result = self.floor().witness(synthetic_log(1))
        self.assertEqual((result.code, len(result.confirmations)), (wf.WITNESSED, 4))
        self.assertEqual(self.net.requests, {name: 2 for name in self.NAMES})   # 409 "0", then old 0
        floor = self.floor()
        self.net.mode['w4'] = 'block'
        result = floor.witness(synthetic_log(2))
        self.assertEqual((result.code, self.outcome(result, 'w4').status), (wf.WITNESSED, 'NO_ANSWER'))
        self.net.requests.clear()
        self.net.mode.clear()
        result = floor.witness(synthetic_log(3))
        self.assertEqual(result.code, wf.WITNESSED)
        self.assertEqual(len(result.confirmations), 4)
        # w1..w3 confirmed size 3 last time: one request; w4 lags at size 2: 409, then a proof from 2
        self.assertEqual(self.net.requests, {'w1': 1, 'w2': 1, 'w3': 1, 'w4': 2})
        self.assertEqual(self.ws['w4'].latest(self.origin)[0], 4)
        # another writer process (a second floor) moves every witness to size 5; this floor's hints
        # still say 4, so each witness answers 409 "5": exactly the local size, not evidence
        self.assertEqual(self.floor().witness(synthetic_log(4)).code, wf.WITNESSED)
        self.net.requests.clear()
        result = floor.witness(synthetic_log(4))
        self.assertEqual((result.code, len(result.confirmations)), (wf.WITNESSED, 4))
        self.assertEqual(self.net.requests, {name: 2 for name in self.NAMES})

    def test_a_spoofed_larger_409_is_not_evidence(self):
        self.floor().witness(synthetic_log(2))
        real = self.transports['w1']
        larger = synthetic_log(6)
        foreign = n.Signer(self.origin, n.TYPE_ED25519, ed25519('not the log key'))
        answers = {
            '404': (404, b'never cosigned\n'),
            'garbage': (200, b'\xff not a note'),
            'other key, same name': (200, self.signed(larger, foreign, self.ws['w1'].signer)),
            'genuine but smaller': (200, self.signed(synthetic_log(2), cosigner=self.ws['w1'].signer)),
        }
        for label, answer in answers.items():
            with self.subTest(answer=label):
                class Spoof:
                    def add_checkpoint(self, body):
                        return 409, b'999\n'

                    def checkpoint(self, origin, answer=answer):
                        return answer
                self.transports['w1'] = Spoof()
                result = self.floor().witness(synthetic_log(3))
                self.assertEqual(result.code, wf.WITNESSED)
                self.assertIn(self.outcome(result, 'w1').status, ('UNVERIFIED_CLAIM', 'BEHIND'))
        self.transports['w1'] = real

    def test_a_log_signed_larger_checkpoint_is_evidence_with_or_without_cosignature(self):
        larger = synthetic_log(5)
        for cosigner in (None, self.ws['w1'].signer):
            with self.subTest(cosigned=cosigner is not None):
                class Larger:
                    def add_checkpoint(self, body):
                        return 409, b'6\n'

                    def checkpoint(self, origin, data=self.signed(larger, cosigner=cosigner)):
                        return 200, data
                self.transports['w1'] = Larger()
                result = self.floor().witness(synthetic_log(2))
                self.assertEqual(result.code, wf.ROLLBACK_HOLD)
                self.assertEqual((self.outcome(result, 'w1').status, self.outcome(result, 'w1').size), ('LARGER', 6))

    def test_a_spoofed_smaller_409_ends_without_confirmation(self):
        self.floor().witness(synthetic_log(3))
        real = self.transports['w1']

        class Smaller:
            def add_checkpoint(self, body):
                status, data = real.add_checkpoint(body)
                return (409, b'1\n') if status == 200 else (status, data)

            def checkpoint(self, origin):
                return real.checkpoint(origin)
        self.transports['w1'] = Smaller()
        result = self.floor().witness(synthetic_log(4))
        self.assertEqual(result.code, wf.WITNESSED)
        self.assertEqual(self.outcome(result, 'w1').status, 'REFUSED')
        self.assertEqual(self.net.requests['w1'], 2 + 2)        # bounded: max_attempts per round

    def test_a_spoofed_422_with_a_consistent_checkpoint_is_not_a_fork(self):
        self.floor().witness(synthetic_log(3))
        real = self.transports['w1']

        class Spoof422:
            def add_checkpoint(self, body):
                return 422, b'consistency proof does not verify\n'

            def checkpoint(self, origin):
                return real.checkpoint(origin)
        self.transports['w1'] = Spoof422()
        result = self.floor().witness(synthetic_log(3))
        self.assertEqual((result.code, self.outcome(result, 'w1').status), (wf.WITNESSED, 'BEHIND'))

    def test_a_fork_below_the_local_size_is_a_fork_hold(self):
        # the log key signed a forked size 3 (the same key, another history), and the witnesses hold it
        self.assertEqual(self.floor().witness(synthetic_log(2, salt=b'fork')).code, wf.WITNESSED)
        result = self.floor().witness(synthetic_log(4))    # honest history, size 5: 409 "3", then 422
        self.assertEqual(result.code, wf.FORK_HOLD)
        self.assertEqual({o.status for o in result.outcomes}, {'FORK'})
        self.assertEqual({o.size for o in result.outcomes}, {3})

    def test_forged_misdirected_and_malformed_cosignatures_do_not_count(self):
        self.floor().witness(synthetic_log(2))
        log = synthetic_log(3)
        w1 = self.ws['w1'].signer
        genuine = w1.signature_line(log.checkpoint().text(), self.clock.now)
        sig = n.parse_signature_line(genuine[:-1])
        forged = '%s %s %s\n' % (n.EM_DASH, sig.name, n.b64encode(sig.key_id + sig.payload[:-1] + bytes([sig.payload[-1] ^ 1])))
        impostor = n.Signer(w1.name, n.TYPE_COSIGNATURE_V1, ed25519('impostor'))
        bodies = {
            'forged signature under the witness key ID': forged.encode(),
            'valid signature from an unknown key': impostor.signature_line(log.checkpoint().text(), self.clock.now).encode(),
            'genuine cosignature on another checkpoint': w1.signature_line(synthetic_log(2).checkpoint().text(),
                                                                           self.clock.now).encode(),
            'genuine line followed by a forged one': (genuine + forged).encode(),
            'empty': b'',
            'not UTF-8': b'\xff\xfe\n',
            'no newline': genuine[:-1].encode(),
        }
        self.net.mode['w4'] = 'block'
        for label, body in bodies.items():
            with self.subTest(body=label):
                class Answer:
                    def add_checkpoint(self, request, body=body):
                        return 200, body

                    def checkpoint(self, origin):
                        return 404, b''
                self.transports['w1'] = Answer()
                result = self.floor().witness(log)
                self.assertEqual(self.outcome(result, 'w1').status, 'INVALID_COSIGNATURE')
                self.assertEqual(result.code, wf.UNWITNESSED_HOLD)       # w2, w3 only: 2 < 3

    def test_two_cosignatures_of_one_witness_count_once(self):
        self.floor().witness(synthetic_log(2))
        log = synthetic_log(3)
        text = log.checkpoint().text()
        w1 = self.ws['w1'].signer
        body = (w1.signature_line(text, self.clock.now) + w1.signature_line(text, self.clock.now - 1)).encode()

        class Twice:
            def add_checkpoint(self, request):
                return 200, body

            def checkpoint(self, origin):
                return 404, b''
        self.transports['w1'] = Twice()
        self.net.mode['w3'] = self.net.mode['w4'] = 'block'
        result = self.floor().witness(log)
        self.assertEqual((result.code, result.confirmations), (wf.UNWITNESSED_HOLD, ('witness.example/w1',
                                                                                     'witness.example/w2')))

    def test_lines_of_other_keys_under_the_witness_name_are_ignored(self):
        # C2SP: a cosigner may sign with several keys under one name (e.g. Ed25519 and ML-DSA-44);
        # the floor matches lines by name AND key ID, so the other key's line neither counts nor fails
        self.floor().witness(synthetic_log(2))
        log = synthetic_log(3)
        text = log.checkpoint().text()
        w1 = self.ws['w1'].signer
        second_key = n.Signer(w1.name, n.TYPE_COSIGNATURE_V1, ed25519('second key of w1'))
        body = (second_key.signature_line(synthetic_log(1).checkpoint().text(), self.clock.now)
                + w1.signature_line(text, self.clock.now)).encode()

        class Both:
            def add_checkpoint(self, request):
                return 200, body

            def checkpoint(self, origin):
                return 404, b''
        self.transports['w1'] = Both()
        result = self.floor().witness(log)
        self.assertEqual(self.outcome(result, 'w1').status, 'CONFIRMED')

    def test_freshness_window_is_bound_to_each_request(self):
        self.floor().witness(synthetic_log(2))
        cases = {'w1': -SKEW, 'w2': -SKEW - 1, 'w3': SKEW, 'w4': SKEW + 1}
        self.skew.update(cases)
        result = self.floor().witness(synthetic_log(3))
        self.assertEqual({name: self.outcome(result, name).status for name in cases},
                         {'w1': 'CONFIRMED', 'w2': 'STALE', 'w3': 'CONFIRMED', 'w4': 'STALE'})
        self.assertEqual(result.code, wf.UNWITNESSED_HOLD)
        self.skew.clear()
        # 100 s pass while w2 answers: its timestamp is fresh against the time its answer arrived,
        # and the requests after it are measured from their own send time
        self.net.hook = lambda name: self.clock.advance(100) if name == 'w2' else None
        result = self.floor().witness(synthetic_log(3))
        self.assertEqual((result.code, len(result.confirmations)), (wf.WITNESSED, 4))
        self.assertEqual(result.finished, T0 + 100)

    def test_release_needs_a_witnessed_result_and_waits_once_per_checkpoint(self):
        floor = self.floor(sleep=self.clock.sleep)
        result = floor.witness(synthetic_log(3))
        self.assertEqual(floor.release_at(result), self.clock.now + 2 * SKEW + 1)
        self.assertEqual(floor.release(result), 2 * SKEW + 1)
        self.assertEqual(self.clock.now, result.finished + 2 * SKEW + 1)
        self.assertEqual(floor.release(floor.witness(synthetic_log(3))), 0)     # the same checkpoint again
        self.assertEqual(floor.release(floor.witness(synthetic_log(4))), 2 * SKEW + 1)
        for name in self.NAMES:
            self.net.mode[name] = 'block'
        held = floor.witness(synthetic_log(5))
        self.assertEqual(held.code, wf.UNWITNESSED_HOLD)
        with self.assertRaises(wf.FloorConfigError):
            floor.release(held)

    def test_fork_evidence_shown_once_is_remembered(self):
        self.floor().witness(synthetic_log(4, b'other'))
        for name in ('w2', 'w3', 'w4'):                          # only w1 remembers the other history
            self.ws[name] = make_witness(self.dir / (name + '-new.sqlite'), 'witness.example/' + name, self.origin,
                                         self.signer.verifier, self.clock)
            self.transports[name] = LocalTransport(self.ws[name])
        floor, log = self.floor(), synthetic_log(5)
        self.assertEqual(floor.witness(log).code, wf.FORK_HOLD)
        self.net.mode['w1'] = 'block'
        again = floor.witness(log)
        self.assertEqual((again.code, again.outcomes[0].name), (wf.FORK_HOLD, wf.PROCESS))
        # positive control: without the memory the three others are a quorum
        self.assertEqual(self.floor().witness(log).code, wf.WITNESSED)

    def hanging(self, name):
        """The transport of one witness waits for the returned event before it answers."""
        inner, go = self.transports[name], threading.Event()
        asked = []

        class Hanging:
            def add_checkpoint(self, body):
                asked.append(threading.current_thread())
                go.wait(30)
                return inner.add_checkpoint(body)

            def checkpoint(self, origin):
                return inner.checkpoint(origin)
        self.transports[name] = Hanging()

        def finish():                              # before the directory below the witness goes away
            go.set()
            for thread in asked:
                thread.join(10)
        self.addCleanup(finish)
        return go, asked

    def test_f_silent_witnesses_cost_the_grace_and_not_the_timeout(self):
        go, asked = self.hanging('w1')
        floor = self.floor(round_timeout=20, grace=0.05)
        for version in (1, 2, 3):
            begin = time.monotonic()
            result = floor.witness(synthetic_log(version))
            self.assertLess(time.monotonic() - begin, 10)
            self.assertEqual((result.code, len(result.confirmations)), (wf.WITNESSED, 3))
            self.assertEqual((result.outcomes[0].name, result.outcomes[0].status), ('witness.example/w1', 'NO_ANSWER'))
        self.assertEqual(len(asked), 1)            # one worker, not one thread per round
        go.set()
        asked[0].join(10)
        self.assertFalse(asked[0].is_alive())
        self.assertEqual(floor.witness(synthetic_log(3)).outcomes[0].status, 'CONFIRMED')    # it is back

    def test_without_a_quorum_the_round_ends_at_its_timeout(self):
        self.hanging('w1')
        self.hanging('w2')
        begin = time.monotonic()
        result = self.floor(round_timeout=0.3, grace=0).witness(synthetic_log(1))
        took = time.monotonic() - begin
        self.assertTrue(0.3 <= took < 10, took)
        self.assertEqual((result.code, len(result.confirmations)), (wf.UNWITNESSED_HOLD, 2))

    def test_evidence_that_comes_after_the_round_is_kept(self):
        self.ws['w1'].add_checkpoint(self.request(synthetic_log(4)))
        go, asked = self.hanging('w1')
        floor = self.floor(round_timeout=20, grace=0.01)
        self.assertEqual(floor.witness(synthetic_log(2)).code, wf.WITNESSED)
        go.set()
        asked[0].join(10)
        held = floor.witness(synthetic_log(2))
        self.assertEqual((held.code, held.outcomes[0].name, held.outcomes[0].size), (wf.ROLLBACK_HOLD, wf.PROCESS, 5))
        self.assertEqual(floor.witness(synthetic_log(4)).code, wf.WITNESSED)      # the log that has size 5 is fine

    def test_all_witnesses_are_asked_at_the_same_time(self):
        together = threading.Barrier(4, timeout=10)           # breaks when they are asked in turn
        self.net.hook = lambda name: together.wait()
        self.assertEqual(self.floor(round_timeout=20).witness(synthetic_log(1)).code, wf.WITNESSED)

    def test_round_limits_are_checked(self):
        for kw in ({'round_timeout': 0}, {'round_timeout': float('nan')}, {'round_timeout': float('inf')},
                   {'round_timeout': '3'}, {'round_timeout': True}, {'grace': -1}, {'grace': float('nan')}, {'grace': None}):
            with self.subTest(**kw), self.assertRaises(wf.FloorConfigError):
                self.floor(**kw)

    def request(self, log):
        text = log.checkpoint().text()
        return wf.build_request(0, [], text + b'\n' + self.signer.signature_line(text).encode())

    def test_the_release_wait_survives_a_step_of_the_wall_clock(self):
        """NTP moves the wall clock forward during the wait and back later: the reply must not leave
        early, or recordings made before it are fresh again once the clock is right."""
        elapsed = Clock(0)
        jumped = []

        def sleep(seconds):
            elapsed.sleep(seconds)
            self.clock.sleep(seconds)
            if not jumped:
                jumped.append(1)
                self.clock.sleep(3600)
        floor = self.floor(sleep=lambda s: sleep(min(s, 1)), monotonic=elapsed)
        floor.release(floor.witness(synthetic_log(3)))
        self.assertGreaterEqual(elapsed(), 2 * SKEW + 1)

    def test_a_wall_clock_set_back_a_little_lengthens_the_wait(self):
        elapsed = Clock(0)
        slept = []

        def sleep(seconds):
            slept.append(seconds)
            elapsed.advance(seconds)
            self.clock.advance(seconds - 2 if len(slept) == 1 else seconds)
        floor = self.floor(sleep=sleep, monotonic=elapsed)
        result = floor.witness(synthetic_log(3))
        floor.release(result)
        self.assertEqual(self.clock(), floor.release_at(result))
        self.assertEqual(slept, [2 * SKEW + 1, 2])

    def test_a_wall_clock_set_back_during_the_wait_holds_instead_of_waiting_for_hours(self):
        elapsed = Clock(0)
        slept = []

        def sleep(seconds):
            slept.append(seconds)
            elapsed.sleep(seconds)
            self.clock.advance(seconds - 3600 if len(slept) == 1 else seconds)
        floor = self.floor(sleep=sleep, monotonic=elapsed)
        with self.assertRaises(wf.ClockStepped):
            floor.release(floor.witness(synthetic_log(3)))
        self.assertLessEqual(sum(slept), 2 * SKEW + 1)
        # the next round starts from the clock as it is now, and its reply waits in full
        before = elapsed()
        floor.release(floor.witness(synthetic_log(3)))
        self.assertGreaterEqual(elapsed() - before, 2 * SKEW + 1)

    def test_a_cosignature_delayed_past_a_newer_round_does_not_count(self):
        # Codex review, 2026-12-07 (P1). The lab witness took the timestamp after its COMMIT: four
        # requests for `old` paused there while a writer process witnessed `new` and released its
        # reply; resumed, they cosigned `old` with a time after the release wait, and a fresh
        # process rolled back to `old` collected those recordings as four fresh confirmations.
        # Now each witness signs under its write lock, so `new` waits for the four signatures.
        arrived, go = threading.Semaphore(0), threading.Event()

        def clock():
            if threading.current_thread().name.startswith('delayed '):
                arrived.release()
                go.wait(10)
            return self.clock.now
        self.ws = {name: make_witness(self.dir / ('delayed-%s.sqlite' % name), 'witness.example/' + name,
                                      self.origin, self.signer.verifier, clock) for name in self.NAMES}
        self.transports = {name: LocalTransport(w) for name, w in self.ws.items()}
        old, new = synthetic_log(1), synthetic_log(2)
        request, delayed = wf.build_request(0, [], self.signed(old)), {}
        threads = [threading.Thread(name='delayed ' + name, daemon=True, target=lambda name=name: delayed.__setitem__(
            name, self.ws[name].add_checkpoint(request))) for name in self.NAMES]
        for thread in threads:
            thread.start()
        for _ in self.NAMES:
            self.assertTrue(arrived.acquire(timeout=5))
        newer = {}

        def witness_and_release():
            floor = self.floor(sleep=self.clock.sleep)
            newer['result'] = floor.witness(new)
            newer['slept'] = floor.release(newer['result'])
        runner = threading.Thread(target=witness_and_release, daemon=True)
        runner.start()
        runner.join(1.0)
        go.set()
        for thread in threads + [runner]:
            thread.join(15)
        self.assertEqual((newer['result'].code, len(newer['result'].confirmations)), (wf.WITNESSED, 4))
        self.assertEqual(newer['slept'], 2 * SKEW + 1)
        for name, (status, text) in delayed.items():     # the network recorded the delayed answers
            self.assertEqual(status, 200)
            self.net.recorded[(name, old.checkpoint().text())] = text.encode()
            self.net.mode[name] = 'replay'
        result = self.floor().witness(old)                # a fresh process, rolled back to `old`
        self.assertEqual({self.outcome(result, name).status for name in self.NAMES}, {'STALE'})
        self.assertEqual(result.code, wf.UNWITNESSED_HOLD)

    def test_unreachable_and_malformed_answers_give_no_confirmation(self):
        answers = {'raises': None, 'status not int': ('200', b''), 'body not bytes': (200, 'text'),
                   'oversized': (200, b'x' * (wf.MAX_RESPONSE + 1)), 'unknown status': (500, b'oops\n'),
                   'malformed 409': (409, b'12 \n')}
        expected = {'raises': 'NO_ANSWER', 'unknown status': 'REFUSED', 'malformed 409': 'REFUSED'}
        for label, answer in answers.items():
            with self.subTest(answer=label):
                class Broken:
                    def add_checkpoint(self, body, answer=answer):
                        if answer is None:
                            raise TimeoutError('no answer')
                        return answer

                    def checkpoint(self, origin):
                        raise TimeoutError('no answer')
                self.transports['w1'] = Broken()
                result = self.floor().witness(synthetic_log(1))
                self.assertEqual(self.outcome(result, 'w1').status, expected.get(label, 'REFUSED'))
                self.assertEqual(result.code, wf.WITNESSED)

    def test_no_answer_of_one_witness_aborts_the_round(self):
        # Codex review, 2026-12-07: a 409 body of 5000 digits raised ValueError (CPython's int()
        # limit) past the parser and aborted the round, so one faulty witness defeated f = 1.
        # Every answer of the faulty w4, here also as its checkpoint, must end in a non-confirming
        # outcome while the three honest witnesses carry the round.
        bodies = [b'9' * 5000 + b'\n', b'9' * 20 + b'\n', b'%d\n' % (n.MAX_U63 + 1), b'%d\n' % n.MAX_U63, b'',
                  b'\n', b'-1\n', b'0x1\n', b'\xff\n', b'1\n2\n', b'\xe2\x80\x94 witness.example/w4 ' + b'A' * 5000 + b'\n',
                  self.signed(synthetic_log(1))[:-1], b'x' * (wf.MAX_RESPONSE + 1)]
        floor = None
        for status in (200, 409, 422, 500, '200', None):
            for body in bodies:
                class Faulty:
                    def add_checkpoint(self, request, answer=(status, body)):
                        return answer

                    def checkpoint(self, origin, data=body):
                        return 200, data
                self.transports['w4'] = Faulty()
                floor = self.floor()
                with self.subTest(status=status, body=body[:24]):
                    result = floor.witness(synthetic_log(1))
                    self.assertIn(self.outcome(result, 'w4').status,
                                  {'INVALID_COSIGNATURE', 'REFUSED', 'UNVERIFIED_CLAIM', 'BEHIND'})
                    self.assertEqual((result.code, len(result.confirmations)), (wf.WITNESSED, 3))

    def test_request_and_409_formats(self):
        log = synthetic_log(3)
        body = wf.build_request(2, log.consistency_proof(2), self.signed(log))
        self.assertEqual(witness_mod.parse_request(body)[:2], (2, log.consistency_proof(2)))
        self.assertEqual(wf.build_request(0, [], b'N'), witness_mod.build_request(0, [], b'N'))
        for raw, value in ((b'7\n', 7), (b'0\n', 0), (b'07\n', None), (b'7', None), (b'7\n\n', None),
                           (b'+7\n', None), (b'\xff\n', None), (b'99999999999999999999\n', None),
                           (b'9' * 5000 + b'\n', None), (b'%d\n' % n.MAX_U63, n.MAX_U63)):
            self.assertEqual(wf.parse_size_body(raw), value, raw)


class WitnessedWriter(Lab):
    def test_evidence_shown_once_outlives_its_witness_going_silent(self):
        """v2 is finalized but only w1 and the local witness see it. After the rollback w1 shows the
        larger log once; then it is silenced. q honest-looking answers must not count any more."""
        core, parts = self.open()
        self.commit(core, parts, 1, b'first')
        self.host.backup()
        self.clock.advance(60)
        self.assertEqual(core.dispatch(SET, rid(2), b'second')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(finalize(*parts), 'MATCH')
        self.net.mode.update(w2='block', w3='block')
        self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['assessment'], wf.UNWITNESSED_HOLD)
        self.host.restore()
        self.clock.advance(60)
        self.net.mode.clear()
        core, parts = self.open()
        self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['assessment'], wf.ROLLBACK_HOLD)
        self.net.mode['w1'] = 'block'
        before = self.host.state()
        for op, k, body in ((STATUS, None, b''), (SET, 7, b'fork')):
            reply = core.dispatch(op, ZERO_REQUEST if k is None else rid(k), body)
            self.assertEqual((reply['ok'], reply['assessment']), (False, wf.ROLLBACK_HOLD), reply)
        self.assertEqual(self.host.state(), before)
        held = core.last_floor.outcomes[0]
        self.assertEqual((held.name, held.status, held.size), (wf.PROCESS, 'LARGER', 3))
        n.verify_note(n.parse_note(held.evidence), [self.host.log_signer.verifier])    # and it still has the proof

    def test_no_commit_without_a_floor_round_when_a_review_ends_in_between(self):
        core, parts = self.open()
        self.commit(core, parts, 1, b'first')
        self.assertEqual(core.dispatch(SET, rid(2), b'second')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        for name in self.witnesses:
            self.net.mode[name] = 'block'
        diagnose = core._diagnosis.diagnose

        def then_review():
            found = diagnose()
            if found.code != 'MATCH':
                finalize(*parts)
            return found
        with patch.object(core._diagnosis, 'diagnose', then_review):
            reply = core.dispatch(SET, rid(3), b'third')
        self.assertEqual((reply['assessment'], reply['request_id']), ('COMMITTED_PENDING_HOLD', rid(3).hex()))
        self.assertEqual(parts[0].read().version, 2)

    def test_a_commit_that_no_review_has_seen_is_not_shown_to_witnesses(self):
        core, parts = self.open()
        self.commit(core, parts, 1, b'first')
        other = c_writer.AnchoredWriterCore(*self.host.parts())
        diagnose, once = core._diagnosis.diagnose, [1]

        def then_commit():
            found = diagnose()
            if once:
                once.pop()
                self.assertEqual(other.dispatch(SET, rid(5), b'x')['error'], 'EXTERNAL_REVIEW_REQUIRED')
            return found
        with patch.object(core._diagnosis, 'diagnose', then_commit):
            reply = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual(reply['assessment'], 'UNANCHORED_LOG_HOLD', reply)
        self.assertEqual({w.latest(self.host.origin)[0] for w in self.witnesses.values()}, {2})

    def test_a_request_waits_only_so_long_for_the_ones_before_it(self):
        core, parts = self.open()
        self.commit(core, parts, 1, b'first')
        entered, go = threading.Event(), threading.Event()

        def slow(name):
            entered.set()
            go.wait(20)
        self.net.hook = slow
        core._floor._round_timeout = 20
        first = threading.Thread(target=core.dispatch, args=(STATUS, ZERO_REQUEST, b''))
        first.start()
        try:
            self.assertTrue(entered.wait(10))
            with patch.object(ww, 'QUEUE_BUDGET', 0.05):
                status = core.dispatch(STATUS, ZERO_REQUEST, b'')
                reply = core.dispatch(SET, rid(2), b'second')
        finally:
            go.set()
            first.join()
        self.net.hook = None
        self.assertEqual(status, {'ok': False, 'error': 'HOLD', 'assessment': 'BUSY_HOLD', 'anchored_version': 1})
        self.assertEqual((reply['assessment'], reply['request_id']), ('BUSY_HOLD', rid(2).hex()))
        self.assertEqual(parts[0].read().version, 1)                          # it changed nothing
        self.assertTrue(core.dispatch(STATUS, ZERO_REQUEST, b'')['ok'])       # and the lock is free again

    def test_a_reply_during_a_clock_step_is_held_and_the_next_one_waits_in_full(self):
        core, parts = self.open()
        floor, elapsed = core._floor, self.clock.now
        real_sleep, steps = floor._sleep, []

        def sleep(seconds):
            steps.append(seconds)
            real_sleep(seconds)
            if len(steps) == 1:
                self.clock.advance(-3600)
        monotonic = lambda: elapsed + sum(steps)            # noqa: E731  never goes back
        with patch.object(floor, '_sleep', sleep), patch.object(floor, '_monotonic', monotonic):
            held = core.dispatch(STATUS, ZERO_REQUEST, b'')
            self.assertEqual((held['ok'], held['error'], held['assessment']), (False, 'HOLD', 'CLOCK_STEP_HOLD'), held)
            self.clock.advance(3600)                        # the clock is right again
            self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['ok'], True)
        self.assertEqual(steps, [2 * SKEW + 1] * 2)

    def test_answers_equal_the_candidate_while_witnessed(self):
        genesis = self.dir / 'genesis.sqlite'
        provision.create_store(genesis, key=KEY, initial=GENESIS)
        hosts = {'plain': Host(self.dir / 'plain', genesis_file=genesis),
                 'witnessed': Host(self.dir / 'witnessed', genesis_file=genesis)}
        self.host = hosts['witnessed']
        self.make_witnesses()

        def script(core, parts):
            out = []

            def call(*args):
                try:
                    out.append(core.dispatch(*args))
                except Exception as exc:
                    out.append(type(exc).__name__)
            call(STATUS, ZERO_REQUEST, b'')
            call(SET, rid(1), b'one')
            call(STATUS, ZERO_REQUEST, b'')                 # pending review: HOLD
            call(SET, rid(2), b'two')                       # pending review: HOLD
            out.append(finalize(*parts))
            call(SET, rid(1), b'one')                       # idempotent success
            call(SET, rid(1), b'other')                     # same request id, other target
            call(STATUS, ZERO_REQUEST, b'')
            call(STATUS, rid(3), b'')                       # noncanonical STATUS
            call(SET, ZERO_REQUEST, b'x')                   # invalid request id
            call(SET, b'short', b'x')
            call(b'X', rid(4), b'')                         # unknown operation
            call(SET, rid(5), b'')                          # empty target
            out.append(finalize(*parts))
            call(STATUS, ZERO_REQUEST, b'')
            return out

        plain = script(*self.open(witnessed=False, host=hosts['plain']))
        witnessed = script(*self.open(host=hosts['witnessed']))
        self.assertEqual(witnessed, plain)
        self.assertEqual(plain[-1]['version'], 2)
        self.assertEqual(tables(hosts['witnessed'].db), tables(hosts['plain'].db))
        self.assertEqual(self.witnesses['w1'].latest(self.host.origin)[0], 3)

    def test_floor_hold_blocks_reads_and_writes(self):
        core, parts = self.open()
        self.commit(core, parts, 1, b'first')
        before = self.host.state()
        for name in self.witnesses:
            self.net.mode[name] = 'block'
        for op, k in ((STATUS, None), (SET, 2)):
            reply = core.dispatch(op, ZERO_REQUEST if k is None else rid(k), b'two')
            self.assertEqual((reply['ok'], reply['assessment']), (False, wf.UNWITNESSED_HOLD))
        self.assertEqual(self.host.state(), before)

    def test_states_other_than_match_never_reach_the_witnesses(self):
        core, parts = self.open()
        reply = core.dispatch(SET, rid(1), b'pending')
        self.assertEqual(reply['assessment'], 'COMMITTED_PENDING_HOLD')
        seen = dict(self.net.requests)
        self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['assessment'], 'COMMITTED_PENDING_HOLD')
        self.assertEqual(self.net.requests, seen)
        self.assertEqual(finalize(*parts), 'MATCH')
        self.assertTrue(core.dispatch(SET, rid(1), b'pending')['ok'])
        # a legacy writer commits around the anchor: the writer holds, the witnesses never see it
        store = r_store.StateStore(self.host.db, key=KEY, journal_mode='DELETE')
        proposal, _ = r_store.prepare_update(store, b'unanchored', request_id=rid(2))
        store.apply(proposal)
        seen = dict(self.net.requests)
        self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['assessment'], 'DIVERGENCE_HOLD')
        self.assertEqual(self.net.requests, seen)
        self.assertEqual(self.witnesses['w1'].latest(self.host.origin)[0], 2)

    def test_the_floor_must_belong_to_this_store(self):
        engine, cap, anchor = self.host.parts()
        other = n.Signer(clog.origin_for(PREFIX, 'cd' * 16), n.TYPE_ED25519, ed25519('other'))
        floor = wf.WitnessFloor(other, self.endpoints(), quorum=3, faults=1, max_skew=SKEW, clock=self.clock)
        with self.assertRaises(WriterError):
            ww.WitnessedWriterCore(engine, cap, anchor, floor)
        with self.assertRaises(WriterError):
            ww.WitnessedWriterCore(engine, cap, anchor, object())

    def swap_during_the_floor_round(self, tag='backup'):
        def hook(name):
            if name == 'w3' and not swapped:
                swapped.append(name)
                self.host.restore(tag, only=('state.sqlite', 'anchor.sqlite'))
        swapped = []
        self.net.hook = hook

    def same_version_fork(self):
        """Backups 'honest' (v2, witnessed) and 'fork' (v2' on the same v1); the host stays honest."""
        self.history_with_backup()
        self.host.backup('honest')
        self.host.restore('backup')
        plain, parts = self.open(witnessed=False)
        self.commit(plain, parts, 8, b'another second', retry=False)
        self.host.backup('fork')
        self.host.restore('honest')

    def test_a_status_reply_must_name_the_witnessed_head(self):
        core, _ = self.history_with_backup()
        self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['version'], 2)     # positive control
        self.swap_during_the_floor_round()
        reply = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual(reply['assessment'], 'UNWITNESSED_REPLY_HOLD')
        self.assertEqual(core.last_floor.size, 3)

    def test_a_status_reply_of_the_same_version_but_another_state_is_held(self):
        self.same_version_fork()
        core, _ = self.open()
        self.swap_during_the_floor_round('fork')
        reply = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual(reply['assessment'], 'UNWITNESSED_REPLY_HOLD')

    def test_an_idempotent_success_must_be_in_the_witnessed_log(self):
        self.history_with_backup()
        self.host.backup('honest')
        self.host.restore('backup')
        plain, parts = self.open(witnessed=False)
        self.commit(plain, parts, 2, b'second, rewritten', retry=False)    # same request id, other value
        self.host.backup('fork')
        self.host.restore('honest')
        core, _ = self.open()
        self.assertTrue(core.dispatch(SET, rid(2), b'second')['ok'])            # positive control
        self.swap_during_the_floor_round('fork')
        reply = core.dispatch(SET, rid(2), b'second, rewritten')
        self.assertEqual(reply['assessment'], 'UNWITNESSED_REPLY_HOLD')
        self.assertEqual(core.last_floor.code, wf.WITNESSED)

    def test_a_commit_on_a_swapped_base_is_flagged(self):
        core, _ = self.history_with_backup()
        self.swap_during_the_floor_round()
        reply = core.dispatch(SET, rid(7), b'on the swapped base')
        self.assertEqual(reply['assessment'], 'UNWITNESSED_BASE_HOLD')
        self.assertEqual(self.host.parts()[0].read().version, 2)                    # it did commit (v1 -> v2')

    def test_a_commit_on_a_same_size_fork_is_flagged(self):
        # size alone would pass here (3 -> 4); only the root at size 3 shows the base is not witnessed
        self.same_version_fork()
        core, _ = self.open()
        self.swap_during_the_floor_round('fork')
        reply = core.dispatch(SET, rid(7), b'on the forked base')
        self.assertEqual(reply['assessment'], 'UNWITNESSED_BASE_HOLD')
        self.assertEqual(self.host.parts()[0].read().version, 3)

    def test_a_commit_on_a_base_ahead_of_the_witnessed_tree_is_flagged(self):
        # another committer finalized v3 on the witnessed v2 during the round: root at the witnessed
        # size and the receipt both pass; only "exactly one leaf more" shows the base is not witnessed
        core, _ = self.history_with_backup()
        self.host.backup('honest')
        plain, parts = self.open(witnessed=False)
        self.commit(plain, parts, 8, b'third, by another committer', retry=False)
        self.host.backup('ahead')
        self.host.restore('honest')
        self.swap_during_the_floor_round('ahead')
        reply = core.dispatch(SET, rid(7), b'on top of it')
        self.assertEqual(reply['assessment'], 'UNWITNESSED_BASE_HOLD')
        self.assertEqual((core.last_floor.size, self.host.parts()[0].read().version), (3, 4))

    def test_the_first_ok_reply_on_a_new_checkpoint_waits_once(self):
        core, parts = self.open()
        for expected in (2 * SKEW + 1, 0):
            slept = self.clock.slept
            self.assertTrue(core.dispatch(STATUS, ZERO_REQUEST, b'')['ok'])
            self.assertEqual(self.clock.slept - slept, expected)
        slept = self.clock.slept
        self.assertEqual(core.dispatch(SET, rid(1), b'one')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(self.clock.slept, slept)                       # not an acknowledgement: no wait
        self.assertEqual(finalize(*parts), 'MATCH')
        self.assertTrue(core.dispatch(SET, rid(1), b'one')['ok'])
        self.assertEqual(self.clock.slept - slept, 2 * SKEW + 1)
        for name in self.witnesses:
            self.net.mode[name] = 'block'
        slept = self.clock.slept
        self.assertEqual(core.dispatch(STATUS, ZERO_REQUEST, b'')['assessment'], wf.UNWITNESSED_HOLD)
        self.assertEqual(self.clock.slept, slept)                       # holds never wait

    def test_a_commit_on_the_witnessed_base_is_not_flagged(self):
        core, _ = self.history_with_backup()
        reply = core.dispatch(SET, rid(7), b'on the witnessed base')
        self.assertEqual((reply['error'], reply['assessment']), ('EXTERNAL_REVIEW_REQUIRED', 'COMMITTED_PENDING_HOLD'))


class CommitLogFormat(Tmp):
    def test_leaves_re_derived_independently(self):
        log = synthetic_log(3)
        sid = bytes.fromhex(SID)
        leaves = [b'EQ3-COMMIT-LOG-V1\x00G' + sid + GENESIS_DIGEST]
        for v in range(1, 4):
            leaves.append(b'EQ3-COMMIT-LOG-V1\x00C' + sid + v.to_bytes(8, 'big') + (v - 1).to_bytes(8, 'big')
                          + rid(v) + sha(b'p%d' % v) + sha(b'd%d' % v))
        self.assertEqual({len(leaf) for leaf in leaves[1:]}, {18 + 1 + 16 + 16 + 16 + 32 + 32})
        hashes = [hashlib.sha256(b'\x00' + leaf).digest() for leaf in leaves]
        self.assertEqual((log.size, log.root), (4, merkle_log.mth(hashes)))
        for size in range(0, 5):
            self.assertEqual(log.root_at(size), merkle_log.mth(hashes[:size]))
        self.assertEqual(log.checkpoint().text().decode().split('\n')[:2], [clog.origin_for(PREFIX, SID), '4'])

    def test_every_field_changes_the_root(self):
        base = synthetic_log(2)
        origin = clog.origin_for(PREFIX, SID)

        def variant(**change):
            entries = [engine_mod.HistoryEntry(rid(v), sha(b'p%d' % v), v - 1, v, sha(b'd%d' % v)) for v in (1, 2)]
            last = entries[-1]
            entries[-1] = engine_mod.HistoryEntry(change.get('request_id', last.request_id),
                                                  change.get('proposal_hash', last.proposal_hash),
                                                  last.base_version, last.version,
                                                  change.get('digest', last.digest))
            return clog.CommitLog(origin, SID, change.get('genesis', GENESIS_DIGEST), entries, 2, entries[-1].digest)

        self.assertEqual(variant().root, base.root)
        for change in (dict(request_id=rid(9)), dict(proposal_hash=sha(b'x')), dict(digest=sha(b'x')),
                       dict(genesis=sha(b'x'))):
            with self.subTest(change=sorted(change)):
                self.assertNotEqual(variant(**change).root, base.root)
        other_store = clog.CommitLog(clog.origin_for(PREFIX, 'cd' * 16), 'cd' * 16, GENESIS_DIGEST,
                                     [engine_mod.HistoryEntry(rid(v), sha(b'p%d' % v), v - 1, v, sha(b'd%d' % v))
                                      for v in (1, 2)], 2, sha(b'd2'))
        self.assertNotEqual(other_store.root, base.root)

    def test_malformed_histories_and_origins_are_refused(self):
        origin = clog.origin_for(PREFIX, SID)
        good = [engine_mod.HistoryEntry(rid(v), sha(b'p%d' % v), v - 1, v, sha(b'd%d' % v)) for v in (1, 2)]
        bad = {
            'gap': ([good[0], engine_mod.HistoryEntry(rid(3), sha(b'p3'), 2, 3, sha(b'd3'))], 2, sha(b'd3')),
            'starts at 2': ([good[1]], 1, sha(b'd2')),
            'head behind': (good, 1, sha(b'd2')),
            'head digest': (good, 2, sha(b'd1')),
            'repeated request id': ([good[0], engine_mod.HistoryEntry(rid(1), sha(b'p2'), 1, 2, sha(b'd2'))], 2, sha(b'd2')),
            'short digest': ([engine_mod.HistoryEntry(rid(1), sha(b'p1'), 0, 1, b'\0' * 31)], 1, b'\0' * 31),
        }
        for label, (entries, head, digest) in bad.items():
            with self.subTest(label), self.assertRaises(clog.CommitLogError):
                clog.CommitLog(origin, SID, GENESIS_DIGEST, entries, head, digest)
        with self.assertRaises(clog.CommitLogError):
            clog.CommitLog(clog.origin_for(PREFIX, 'cd' * 16), SID, GENESIS_DIGEST, good, 2, sha(b'd2'))
        for prefix, sid in (('with space', SID), ('plus+sign', SID), (PREFIX, SID.upper()), (PREFIX, 'ab' * 15)):
            with self.subTest(prefix=prefix, sid=sid), self.assertRaises(clog.CommitLogError):
                clog.origin_for(prefix, sid)

    def test_derived_from_the_engine_in_one_verified_read(self):
        host = Host(self.dir / 'host')
        engine, cap, anchor = host.parts()
        core = c_writer.AnchoredWriterCore(engine, cap, anchor)
        for k, value in ((1, b'one'), (2, b'two')):
            core.dispatch(SET, rid(k), value)
            finalize(engine, cap, anchor)
        log = clog.CommitLog.from_engine(engine, host.origin)
        report, head = engine.verified_history()
        manual = clog.CommitLog(host.origin, report['store_id'], bytes.fromhex(report['genesis_digest']),
                                report['history'], head.version, head.digest)
        self.assertEqual((log.size, log.root, log.head_version), (manual.size, manual.root, 2))
        self.assertEqual(log.receipt(rid(2)), (2, engine_mod.digest(b'two')))
        with closing(sqlite3.connect(str(host.db), isolation_level=None)) as db:
            db.execute('UPDATE receipts SET digest=? WHERE committed_version=1', (b'\0' * 32,))
        with self.assertRaises(engine_mod.IntegrityError):
            clog.CommitLog.from_engine(engine, host.origin)


class Structure(unittest.TestCase):
    MODULES = ('eq3_commit_log.py', 'eq3_witness_floor.py', 'eq3_witnessed_writer.py')

    def test_witness_module_is_the_lab_witness(self):
        self.assertTrue(os.path.samefile(Path(witness_mod.__file__).parent, ROOT / 'prototypes/witness_lab'))

    def test_no_engine_internals_no_capability_minting_no_lab_imports(self):
        internal = {'_commit', '_key', '_engine', '_anchor', '_capability'}
        minting = {'CommitCapability', 'bind_writer'}
        allowed_imports = {'__future__', 'hashlib', 'hmac', 'http.client', 'queue', 'socket', 'ssl', 'struct', 'threading', 'time',
                           'urllib.parse', 'dataclasses', 'typing', 'merkle_log', 'note', 'eq3_commit_log',
                           'eq3_witness_floor', 'eq3_anchored_writer', 'eq3_coordinator', 'eq3_engine', 'eq3_wire'}
        for name in self.MODULES:
            tree = ast.parse((HERE / name).read_text(encoding='utf-8'))
            used = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)} & internal
            calls = {(c.func.id if isinstance(c.func, ast.Name) else getattr(c.func, 'attr', None))
                     for c in ast.walk(tree) if isinstance(c, ast.Call)} & minting
            imports = {a.name for node in ast.walk(tree) if isinstance(node, ast.Import) for a in node.names}
            imports |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
            with self.subTest(module=name):
                self.assertEqual(used, set())
                self.assertEqual(calls, set())
                self.assertLessEqual(imports, allowed_imports)


class HttpWitnesses(Lab):
    """Two of the four witnesses run as separate processes over HTTP."""

    def setUp(self):
        super().setUp()
        self.clock = RealClock()
        self.procs = []
        for name in ('w2', 'w3'):
            keyfile = self.remote / (name + '.key')
            keyfile.write_bytes(ed25519('http ' + name).private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
            os.chmod(keyfile, 0o600)
            proc = subprocess.Popen([sys.executable, str(ROOT / 'prototypes/witness_lab/http_witness.py'),
                                     '--db', str(self.remote / (name + '-http.sqlite')), '--port', '0',
                                     '--init', '--name', 'http.example/' + name, '--witness-key-file', str(keyfile),
                                     '--log-vkey', self.host.log_signer.verifier.vkey()],
                                    stdout=subprocess.PIPE, text=True, cwd=str(ROOT / 'prototypes/witness_lab'))
            self.procs.append(proc)
            self.addCleanup(self.stop, proc)
            first = proc.stdout.readline().split()
            self.assertEqual(first[0], 'LISTENING', first)
            self.witnesses[name] = HttpWitness(n.Verifier.from_vkey(first[2]), int(first[1]))
        for w in self.witnesses.values():
            if isinstance(w, witness_mod.Witness):
                w.clock = self.clock

    @staticmethod
    def stop(proc):
        proc.terminate()
        proc.wait(timeout=10)
        proc.stdout.close()

    def floor(self, **kw):
        kw.setdefault('max_skew', 1)          # real waits: about 2 * max_skew seconds per release
        return super().floor(**kw)

    def endpoints(self):
        out = []
        for name, w in self.witnesses.items():
            if isinstance(w, HttpWitness):
                out.append(wf.WitnessEndpoint(w.verifier, self.net.wrap(name, wf.HttpTransport(
                    'http://127.0.0.1:%d' % w.port, timeout=10))))
            else:
                out.append(wf.WitnessEndpoint(w.signer.verifier, self.net.wrap(name, LocalTransport(w))))
        return out

    def test_rollback_hold_with_evidence_fetched_over_http(self):
        self.history_with_backup()
        self.host.restore()
        core, _ = self.open()
        reply = core.dispatch(STATUS, ZERO_REQUEST, b'')
        self.assertEqual(reply['assessment'], wf.ROLLBACK_HOLD)
        outcomes = {o.name: o for o in core.last_floor.outcomes}
        for name in ('http.example/w2', 'http.example/w3'):
            self.assertEqual((outcomes[name].status, outcomes[name].size), ('LARGER', 3))
            self.assertTrue(outcomes[name].detail.endswith(', cosigned'), outcomes[name].detail)

    def test_http_transport_rejects_other_urls(self):
        for url in ('ftp://x/', 'http://', 'http://h/p?q=1', 'http://h/#f'):
            with self.subTest(url=url), self.assertRaises(wf.FloorConfigError):
                wf.HttpTransport(url)


class RealClock(Clock):
    """Wall clock shared with the HTTP witness processes: advance() does nothing, sleep() sleeps."""

    def __init__(self):
        super().__init__(0)

    def __call__(self):
        return int(time.time())

    def advance(self, seconds):
        pass

    def sleep(self, seconds):
        time.sleep(seconds)
        self.slept += seconds


class DrippingWitness:
    """Mixin: a faulty witness that sends its body one byte at a time."""

    def dripping_witness(self, head: bytes, drops: int, interval: float, tls=None) -> int:
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        stop = threading.Event()

        def drip():
            conn, _ = server.accept()
            try:
                if tls is not None:
                    conn = tls.wrap_socket(conn, server_side=True)
                with conn:
                    conn.recv(65536)
                    conn.sendall(head)
                    for _ in range(drops):
                        if stop.wait(interval):
                            return
                        conn.sendall(b'x')
                    # wait for the client to close: closing first with request bytes unread would
                    # reset the connection and could destroy the last drops
                    conn.settimeout(5)
                    while conn.recv(65536):
                        pass
            except OSError:
                return
        thread = threading.Thread(target=drip, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 15)
        self.addCleanup(stop.set)
        return server.getsockname()[1]


class HttpDeadline(DrippingWitness, unittest.TestCase):
    """The per-operation socket timeout never fires against a dripping witness, so only the
    whole-request deadline (a timer that shuts the sockets down) ends the request."""

    def tls_pair(self):
        """A synthetic self-signed certificate for 127.0.0.1: server context, client context pinned to it."""
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import datetime
        import ipaddress
        key = ec.derive_private_key(int.from_bytes(sha(b'eq3 floor test tls key'), 'big') % (2 ** 255), ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'synthetic test witness')])
        ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(datetime.datetime(2020, 1, 1))
                .not_valid_after(datetime.datetime(2100, 1, 1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, True, False, False, False), critical=True)
                .add_extension(ski, critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),
                               critical=False)
                .sign(key, hashes.SHA256()))
        tmp = tempfile.TemporaryDirectory(prefix='eq3tls-')
        self.addCleanup(tmp.cleanup)
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        (Path(tmp.name) / 'cert.pem').write_bytes(cert_pem)
        (Path(tmp.name) / 'key.pem').write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(Path(tmp.name) / 'cert.pem', Path(tmp.name) / 'key.pem')
        client = ssl.create_default_context(cadata=cert_pem.decode('ascii'))
        return server, client

    def transport(self, url, **kw):
        return wf.HttpTransport(url, **kw)

    def assertCutOff(self, url, timeout, bound, context=None):
        transport = self.transport(url, timeout=timeout, context=context)
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            transport.add_checkpoint(b'old 0\n\n')
        self.assertLess(time.monotonic() - start, bound)

    def test_a_dripping_witness_is_cut_off_at_the_deadline(self):
        port = self.dripping_witness(b'HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n', 40, 0.25)
        self.assertCutOff('http://127.0.0.1:%d' % port, 1.0, 3.0)

    def test_a_dripping_body_is_cut_off_after_the_response_took_the_socket(self):
        # Codex review, 2026-12-07: with "Connection: close" (the lab witness sends it) or a
        # close-delimited body, http.client hands the socket to the response and clears conn.sock,
        # so the timer found nothing to shut down: a 0.3 s deadline took 2.01 s (Codex) or 4.0 s
        heads = {'HTTP/1.1, Connection: close': b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 40\r\n\r\n',
                 'HTTP/1.0, close-delimited': b'HTTP/1.0 200 OK\r\n\r\n'}
        for label, head in heads.items():
            with self.subTest(response=label):
                port = self.dripping_witness(head, 40, 0.1)
                self.assertCutOff('http://127.0.0.1:%d' % port, 0.3, 1.5)

    def test_a_cut_off_status_line_is_reported_as_the_deadline(self):
        # http.client sees a truncated status line and would raise BadStatusLine
        port = self.dripping_witness(b'HTTP/1.1 ', 40, 0.1)
        self.assertCutOff('http://127.0.0.1:%d' % port, 0.3, 1.5)

    def test_a_dripping_body_over_tls_is_cut_off(self):
        # the same over TLS: the timer must shut down the TLS socket (the raw one is detached by
        # the handshake); every TLS read has its own deadline in CPython, a dripping body does not
        server, client = self.tls_pair()
        head = b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 40\r\n\r\n'
        port = self.dripping_witness(head, 40, 0.1, tls=server)
        self.assertCutOff('https://127.0.0.1:%d' % port, 0.5, 1.8, context=client)

    def test_a_dripping_tls_handshake_is_cut_off(self):
        # a TLS record header announcing 16 KiB, then one byte every 0.1 s. Not a regression test of
        # this round: CPython also bounds one do_handshake() call by the socket timeout
        port = self.dripping_witness(b'\x16\x03\x03\x40\x00', 40, 0.1)
        self.assertCutOff('https://127.0.0.1:%d' % port, 0.3, 1.5)


class Relay:
    """Forwards one AF_UNIX listener to one TCP port, like systemd-socket-proxyd. Records what it
    could read of the client's bytes."""

    def __init__(self, path, port):
        self.path, self.port, self.seen, self.connections = str(path), port, b'', 0
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(8)
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            up = socket.create_connection(('127.0.0.1', self.port), 10)
            pumps = [threading.Thread(target=self._pump, args=a, daemon=True)
                     for a in ((conn, up, True), (up, conn, False))]
            for t in pumps:
                t.start()
            for t in pumps:
                t.join(20)
            conn.close(); up.close()

    def _pump(self, source, sink, record):
        try:
            while data := source.recv(65536):
                if record:
                    self.seen += data
                sink.sendall(data)
        except OSError:
            pass
        try:
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        try:
            self.listener.shutdown(socket.SHUT_RDWR)      # wakes accept()
        except OSError:
            pass
        self.listener.close()
        self.thread.join(25)


class UnixRelay(HttpDeadline):
    """The OS policy (ADR-003 item 3) leaves the writer AF_UNIX only: PrivateNetwork=yes. The floor
    then needs a relay. HttpDeadline's tests run again, now with every byte through the relay."""

    def relay(self, port):
        tmp = tempfile.TemporaryDirectory(prefix='eq3relay-')
        self.addCleanup(tmp.cleanup)
        relay = Relay(Path(tmp.name) / 'w.sock', port)
        self.addCleanup(relay.close)
        return relay

    def dripping_witness(self, *args, **kw):
        port = super().dripping_witness(*args, **kw)
        self.current = self.relay(port)
        return port

    def transport(self, url, **kw):
        return wf.HttpTransport(url, unix_socket=self.current.path, **kw)

    HEAD = b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\n'

    def test_neither_a_lookup_nor_a_tcp_connection(self):
        self.dripping_witness(self.HEAD, 5, 0.01)
        transport = self.transport('http://witness.invalid/log', timeout=5)
        refuse = AssertionError('the transport used the network')
        with patch.object(transport, '_addresses', side_effect=refuse):    # every TCP path starts there
            self.assertEqual(transport.add_checkpoint(b'old 0\n\n'), (200, b'xxxxx'))
        self.assertIn(b'POST /log/add-checkpoint HTTP/1.1\r\nHost: witness.invalid\r\n', self.current.seen)

    def test_tls_stays_end_to_end(self):
        server, client = self.tls_pair()
        self.dripping_witness(self.HEAD, 5, 0.01, tls=server)
        transport = self.transport('https://127.0.0.1', timeout=5, context=client)
        self.assertEqual(transport.add_checkpoint(b'old 0\n\n'), (200, b'xxxxx'))
        self.assertNotIn(b'add-checkpoint', self.current.seen)
        self.assertIn(b'\x16\x03', self.current.seen[:2])          # a TLS handshake record

    def test_a_relay_to_the_wrong_host_fails_the_certificate_check(self):
        server, client = self.tls_pair()                            # the certificate names 127.0.0.1
        self.dripping_witness(self.HEAD, 5, 0.01, tls=server)
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.transport('https://witness.invalid', timeout=5, context=client).add_checkpoint(b'old 0\n\n')

    def test_a_relay_that_accepts_nothing_is_cut_off(self):
        tmp = tempfile.TemporaryDirectory(prefix='eq3relay-')
        self.addCleanup(tmp.cleanup)
        path = str(Path(tmp.name) / 'w.sock')
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(path)
        listener.listen(0)
        filler = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)      # fills the backlog
        self.addCleanup(filler.close)
        filler.connect(path)
        done = []

        def ask():
            try:
                done.append(wf.HttpTransport('http://witness.invalid', timeout=0.3, unix_socket=path).checkpoint('o'))
            except OSError as exc:      # TimeoutError, or EAGAIN from the non-blocking connect
                done.append(exc)
        thread = threading.Thread(target=ask, daemon=True)
        thread.start()
        thread.join(3)
        self.assertFalse(thread.is_alive(), 'connect() to the relay is not bounded')
        self.assertIsInstance(done[0], OSError)

    def test_no_relay_no_answer(self):
        with tempfile.TemporaryDirectory(prefix='eq3relay-') as tmp:
            with self.assertRaises(FileNotFoundError):
                wf.HttpTransport('http://witness.invalid', unix_socket=tmp + '/w.sock').checkpoint('origin')

    def test_relay_paths(self):
        for bad in ('relative.sock', '', b'/run/w.sock', Path('/run/w.sock'), '/run/w\x00', '/' + 'x' * 107):
            with self.subTest(path=bad):
                with self.assertRaises(wf.FloorConfigError):
                    wf.HttpTransport('http://witness.invalid', unix_socket=bad)
        wf.HttpTransport('http://witness.invalid', unix_socket='/' + 'x' * 106)


class RelayedWitnesses(HttpWitnesses):
    """HttpWitnesses again, with both HTTP witnesses behind a relay."""

    def endpoints(self):
        out = []
        for endpoint in super().endpoints():
            inner = endpoint.transport
            witness = self.witnesses[endpoint.verifier.name.rsplit('/', 1)[1].replace('w0', 'local')]
            if isinstance(witness, HttpWitness):
                if not hasattr(witness, 'relay'):
                    witness.relay = Relay(self.remote / ('r%d.sock' % witness.port), witness.port)
                    self.addCleanup(witness.relay.close)
                inner = wf.HttpTransport('http://witness.invalid', unix_socket=witness.relay.path)
            out.append(wf.WitnessEndpoint(endpoint.verifier, inner))
        return out

    def test_rollback_hold_with_evidence_fetched_over_http(self):
        super().test_rollback_hold_with_evidence_fetched_over_http()
        for name in ('w2', 'w3'):
            self.assertGreater(self.witnesses[name].relay.connections, 2)

    test_http_transport_rejects_other_urls = None


class HttpBudget(DrippingWitness, unittest.TestCase):
    """EQ3-R7-02 (cross-family review R7, 2026-12-08). The timer is a second thread: nothing
    guarantees when it runs. And a lookup or a connect loop has no socket it could shut down."""

    HEAD = b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\n'

    class NeverFires:
        """threading.Timer whose callback is delayed past the end of the request."""

        def __init__(self, interval, function):
            pass

        def start(self):
            pass

        def cancel(self):
            pass

    def ask(self, url, timeout):
        """(answer or exception, seconds)"""
        start = time.monotonic()
        try:
            got = wf.HttpTransport(url, timeout=timeout).add_checkpoint(b'old 0\n\n')
        except Exception as exc:  # noqa: BLE001
            got = exc
        return got, time.monotonic() - start

    def test_the_timeout_is_a_number_of_seconds(self):
        for bad in (0, 0.0, -1, True, None, '1', float('nan'), float('inf'), 86400.5, 10 ** 400):
            with self.subTest(timeout=bad):
                with self.assertRaises(wf.FloorConfigError):
                    wf.HttpTransport('http://127.0.0.1:1', timeout=bad)
        for good in (0.001, 5, 86400):
            wf.HttpTransport('http://127.0.0.1:1', timeout=good)

    def test_a_late_reply_is_dropped_when_the_timer_does_not_fire(self):
        port = self.dripping_witness(self.HEAD, 5, 0.12)      # complete after 0.6 s, no gap over 0.3 s
        with patch.object(wf.threading, 'Timer', self.NeverFires):
            got, _ = self.ask('http://127.0.0.1:%d' % port, 0.3)
        self.assertIsInstance(got, TimeoutError, repr(got))

    def test_a_reply_within_the_budget_is_returned_without_the_timer(self):
        port = self.dripping_witness(self.HEAD, 5, 0.01)
        with patch.object(wf.threading, 'Timer', self.NeverFires):
            got, _ = self.ask('http://127.0.0.1:%d' % port, 5)
        self.assertEqual(got, (200, b'xxxxx'))

    def test_a_hanging_name_lookup_ends_at_the_budget(self):
        release, calls, real = threading.Event(), [], socket.getaddrinfo
        self.addCleanup(release.set)

        def hanging(host, *args, **kw):
            if host != 'witness.invalid' or kw.get('flags'):
                return real(host, *args, **kw)
            calls.append(host)
            release.wait(3)
            raise socket.gaierror(socket.EAI_AGAIN, 'model: resolver gave up')
        with patch.object(socket, 'getaddrinfo', hanging):
            transport = wf.HttpTransport('http://witness.invalid', timeout=0.3)
            for _ in range(3):          # a hanging lookup is not started again and again
                start = time.monotonic()
                with self.assertRaises(TimeoutError):
                    transport.checkpoint('origin')
                self.assertLess(time.monotonic() - start, 1.5)
            self.assertEqual(len(calls), 1)
            release.set()
            transport._lookup.join(5)
            with self.assertRaises(socket.gaierror):     # the next request asks again
                transport.checkpoint('origin')
            self.assertEqual(len(calls), 2)

    def addresses(self, *found):
        real = socket.getaddrinfo

        def fake(host, *args, **kw):
            if host != 'witness.invalid':
                return real(host, *args, **kw)
            if kw.get('flags'):
                raise socket.gaierror(socket.EAI_NONAME, 'not numeric')
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', a) for a in found]

        connect = socket.socket.connect

        def silent(sock, address):
            if not address[0].startswith('192.0.2.'):
                return connect(sock, address)
            time.sleep(sock.gettimeout())             # TEST-NET-1: no answer to the SYN
            raise TimeoutError('timed out')
        patches = patch.object(socket, 'getaddrinfo', fake), patch.object(socket.socket, 'connect', silent, create=True)
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_several_silent_addresses_share_one_budget(self):
        self.addresses(*(('192.0.2.%d' % i, 80) for i in range(1, 6)))
        got, elapsed = self.ask('http://witness.invalid', 0.4)
        self.assertIsInstance(got, TimeoutError, repr(got))
        self.assertLess(elapsed, 1.2)                 # five times 0.4 s before the fix

    def test_a_silent_first_address_leaves_time_for_the_next(self):
        port = self.dripping_witness(self.HEAD, 5, 0.01)
        self.addresses(('192.0.2.1', port), ('127.0.0.1', port))
        got, _ = self.ask('http://witness.invalid:%d' % port, 2)
        self.assertEqual(got, (200, b'xxxxx'))

    def test_an_unreachable_witness_reports_the_connection_error(self):
        with socket.socket() as unused:
            unused.bind(('127.0.0.1', 0))
            got, _ = self.ask('http://127.0.0.1:%d' % unused.getsockname()[1], 5)
        self.assertIsInstance(got, ConnectionRefusedError, repr(got))


class HttpWitness:
    def __init__(self, verifier, port):
        self.verifier, self.port = verifier, port


if __name__ == '__main__':
    unittest.main()
