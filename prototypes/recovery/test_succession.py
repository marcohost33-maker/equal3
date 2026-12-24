"""Tests of the witnessed succession (ADR-006 prototype, NOT a research version). Release: NO-GO.

Run from the repository root:  python -m unittest -v prototypes/recovery/test_succession.py
Needs Python >= 3.10 and `cryptography`. Every key is synthetic test material. The stores are real
(engine_split), the witnesses are real lab witnesses (witness_lab) in one process.

Procedure   lost state, lost key, two successions in a row; the old origin stays held
Backups     a backup without a quorum checkpoint cannot be continued; CURRENT needs no succession
Evidence    every part of a statement that a client must not take on trust
Chain       a second statement at the same position, withheld and stale chains
Client      what a client has seen itself outweighs a statement
Policy      configurations that the argument does not cover are refused
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
# witness_lab before research: research/witness.py is another module with the same name
for p in (ROOT / 'research', ROOT / 'prototypes/merkle_audit_log', ROOT / 'prototypes/engine_split',
          ROOT / 'prototypes/witness_lab', ROOT / 'prototypes/witnessed_floor', HERE):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

import note as n  # noqa: E402
import witness as witness_mod  # noqa: E402
from eq3_engine import StateEngine  # noqa: E402
import eq3_provision as provision  # noqa: E402
import eq3_commit_log as clog  # noqa: E402
import eq3_witness_floor as wf  # noqa: E402
from floor_lab import Clock, LocalTransport, Network  # noqa: E402
import eq3_succession as s  # noqa: E402

KEY = b'K' * 32                                    # synthetic store key
PREFIX = 'equal3.example/commit-log'
RECOVERY = 'equal3.example/recovery'
T0 = 1_800_000_000
DAY = 86400


def ed25519(label: str) -> Ed25519PrivateKey:
    """Deterministic synthetic key, so signatures and failures are reproducible."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b'eq3 recovery test key ' + label.encode()).digest())


def rid(k: int) -> bytes:
    return bytes([k]) * 16


class Store:
    """A provisioned store with its log key. commit() uses the engine's write primitive\n    directly: anchor and review are tested in engine_split and witnessed_floor, not here."""

    def __init__(self, path: Path, initial: bytes, label: str):
        self.path = path
        self.engine = provision.create_store(path, key=KEY, initial=initial)
        self.signer = n.Signer(clog.origin_for(PREFIX, self.engine.store_id.hex()), n.TYPE_ED25519, ed25519(label))
        self.origin = self.signer.name

    def commit(self, k: int, value: bytes):
        self.engine._commit(self.engine.prepare_update(value, request_id=rid(k))[0])

    def restored(self) -> s.Restored:
        return s.Restored.from_engine(StateEngine(self.path, key=KEY), self.origin)


class Case(unittest.TestCase):
    N, Q, F = 4, 3, 1

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='eq3rec-', ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.dir, self.clock, self.net = Path(tmp.name), Clock(T0), Network()
        self.recovery = n.Signer(RECOVERY, n.TYPE_ED25519, ed25519('recovery'))
        self.store = Store(self.dir / 'store.db', b'genesis state ' * 8, 'log 0')
        self.witnesses, self.endpoints = [], []
        for i in range(self.N):
            signer = n.Signer('witness-%d.example' % i, n.TYPE_COSIGNATURE_V1, ed25519('witness %d' % i))
            trusted = {self.store.origin: [self.store.signer.verifier], RECOVERY: [self.recovery.verifier]}
            witness = witness_mod.Witness(self.dir / ('w%d.db' % i), signer, trusted, clock=self.clock, create=True)
            self.witnesses.append(witness)
            self.endpoints.append(wf.WitnessEndpoint(signer.verifier, self.net.wrap(signer.name, LocalTransport(witness))))
        self.policy = self.policy_with()

    def policy_with(self, **changes) -> s.RecoveryPolicy:
        fields = dict(first_origin=self.store.origin, first_log=self.store.signer.verifier,
                      recovery=self.recovery.verifier, witnesses=tuple(e.verifier for e in self.endpoints),
                      quorum=self.Q, faults=self.F, window=DAY)
        return s.RecoveryPolicy(**{**fields, **changes})

    def refused(self, message: str, call, *args, **kwargs):
        try:
            result = call(*args, **kwargs)
        except s.SuccessionError as exc:
            self.assertIn(message, str(exc))
        else:
            self.fail('accepted: %r' % (result,))

    # --- the procedure ---

    def floor(self, store) -> wf.WitnessFloor:
        return wf.WitnessFloor(store.signer, self.endpoints, quorum=self.Q, faults=self.F, max_skew=2,
                               clock=self.clock, sleep=self.clock.sleep, monotonic=self.clock,
                               round_timeout=60, grace=30)     # real seconds: a loaded machine must not lose a witness

    def witness(self, store, ok=True):
        result = self.floor(store).witness(store.restored().log)
        if ok:
            self.assertEqual(result.code, wf.WITNESSED, result)
        return result

    def backup(self, store, name='backup.db') -> tuple:
        """Copy the store file together with its sealed checkpoint."""
        sealed = s.seal_backup(store.restored().log, self.endpoints, self.policy, store.signer.verifier)
        shutil.copy2(store.path, self.dir / name)
        return self.dir / name, sealed

    def lose(self, commits=2, kept=3):
        """`kept` commits, a sealed backup, `commits` more witnessed commits, then the restore."""
        for k in range(1, kept + 1):
            self.store.commit(k, b'state %d' % k)
            self.witness(self.store)
        path, sealed = self.backup(self.store)
        for k in range(kept + 1, kept + commits + 1):
            self.store.commit(k, b'state %d' % k)
            self.witness(self.store)
        self.seen = self.store.restored().log.checkpoint()
        self.clock.advance(3600)
        shutil.copy2(path, self.store.path)
        return sealed

    def successor(self, store, name='new.db', label='log 1') -> Store:
        """A new store that starts with the restored state, known to the witnesses."""
        new = Store(self.dir / name, store.engine.read().value, label)
        for witness in self.witnesses:
            witness.trusted[new.origin] = [new.signer.verifier]
        return new

    def propose(self, sealed, new, chain=(), store=None, **changes) -> bytes:
        store = store or self.store
        args = dict(statements=list(chain), restored=store.restored(), retained=sealed,
                    latest=s.ask_latest(self.endpoints, store.signer.verifier), asked_at=self.clock.now,
                    new_log=new.signer.verifier, policy=self.policy, now=self.clock.now)
        return s.propose(**{**args, **changes})

    def chain_note(self, chain):
        return s.witness_chain(chain, self.recovery, self.endpoints, self.policy)

    def follow(self, chain, note=None, **kwargs):
        note = self.chain_note(chain) if note is None else note
        return s.follow(chain, note, kwargs.pop('policy', self.policy), now=kwargs.pop('now', self.clock.now), **kwargs)

    def altered(self, statement: bytes, **changes) -> bytes:
        return s._encode({**json.loads(statement), **changes})

    def signed_chain(self, chain) -> bytes:
        """Any bytes, signed by the recovery key and cosigned by every witness: the first statement a
        holder of the recovery key can get cosigned. Made without the witnesses' state, so that one
        test can try several."""
        checkpoint = n.Checkpoint(RECOVERY, *s._tree(chain).checkpoint())
        return n.sign_checkpoint(checkpoint, [self.recovery]) + ''.join(
            w.signer.signature_line(checkpoint.text(), self.clock.now) for w in self.witnesses).encode()


class Procedure(Case):
    def test_lost_state_continues_under_a_new_origin(self):
        sealed = self.lose()
        held = self.witness(self.store, ok=False)
        self.assertEqual(held.code, wf.ROLLBACK_HOLD)
        new = self.successor(self.store)
        chain = [self.propose(sealed, new)]
        (found,) = self.follow(chain, seen=self.seen)
        self.assertEqual((found.origin, found.log, found.retained_version, found.lost_at_most),
                         (new.origin, new.signer.verifier, 3, 2))
        self.assertTrue(found.starts_here(new.restored().log.checkpoint()))
        self.witness(new)
        new.commit(1, b'after recovery')
        self.witness(new)
        log = new.restored().log
        self.assertTrue(found.starts_here(log.checkpoint(), log.consistency_proof(1)))
        # the old origin is not reopened
        self.assertEqual(self.witness(self.store, ok=False).code, wf.ROLLBACK_HOLD)

    def test_lost_key_loses_no_commit(self):
        self.store.commit(1, b'one')
        self.witness(self.store)
        _, sealed = self.backup(self.store)
        new = self.successor(self.store)
        self.refused('nothing is lost', self.propose, sealed, new)
        (found,) = self.follow([self.propose(sealed, new, key_lost=True)])
        self.assertEqual((found.origin, found.retained_version, found.lost_at_most), (new.origin, 1, 0))

    def test_a_store_without_commits_can_be_continued(self):
        self.witness(self.store)
        _, sealed = self.backup(self.store)
        new = self.successor(self.store)
        (found,) = self.follow([self.propose(sealed, new, key_lost=True)])
        self.assertEqual((found.retained_version, found.lost_at_most), (0, 0))
        self.assertTrue(found.starts_here(new.restored().log.checkpoint()))

    def test_two_successions_in_a_row(self):
        sealed = self.lose()
        first = self.successor(self.store)
        chain = [self.propose(sealed, first)]
        self.follow(chain)
        self.witness(first)
        _, sealed = self.backup(first, 'a-backup.db')
        second = self.successor(first, 'b.db', 'log b')
        chain.append(self.propose(sealed, second, chain, first, key_lost=True))
        one, two = self.follow(chain, seen=self.seen)
        self.assertEqual((one.origin, two.origin), (first.origin, second.origin))
        self.assertEqual((one.lost_at_most, two.lost_at_most), (2, 0))

    def test_a_store_that_starts_from_another_state_is_not_the_successor(self):
        (found,) = self.follow([self.propose(self.lose(), self.successor(self.store))])
        other = Store(self.dir / 'other.db', b'another state', 'log other')
        self.assertFalse(found.starts_here(other.restored().log.checkpoint()))
        foreign = clog.CommitLog(found.origin, found.origin[-32:], b'x' * 32, [], 0, b'x' * 32)
        self.assertFalse(found.starts_here(foreign.checkpoint()))

    def test_one_silent_witness_does_not_block_recovery(self):
        sealed = self.lose()
        self.net.mode['witness-0.example'] = 'block'
        (found,) = self.follow([self.propose(sealed, self.successor(self.store))])
        self.assertEqual(found.lost_at_most, 2)


class Backups(Case):
    def test_a_backup_that_was_never_witnessed_cannot_be_sealed(self):
        self.witness(self.store)
        self.store.commit(1, b'not witnessed')
        self.refused('no witness holds', self.backup, self.store)

    def test_a_backup_below_a_quorum_cannot_be_sealed(self):
        self.witness(self.store)
        self.net.mode.update({'witness-0.example': 'block', 'witness-1.example': 'block'})
        self.refused('fewer than a quorum', self.backup, self.store)

    def test_a_backup_with_every_commit_needs_no_succession(self):
        self.store.commit(1, b'one')
        self.witness(self.store)
        _, sealed = self.backup(self.store)
        latest = s.ask_latest(self.endpoints, self.store.signer.verifier)
        self.assertEqual(s.assess(self.store.restored().log, latest, self.store.signer.verifier, self.policy), s.CURRENT)
        self.store.commit(2, b'committed, not yet witnessed')
        self.assertEqual(s.assess(self.store.restored().log, latest, self.store.signer.verifier, self.policy), s.CURRENT)

    def test_a_restored_store_with_another_history_is_a_fork(self):
        sealed = self.lose(commits=1)
        self.store.commit(4, b'another state 4')
        latest = s.ask_latest(self.endpoints, self.store.signer.verifier)
        self.assertEqual(s.assess(self.store.restored().log, latest, self.store.signer.verifier, self.policy), s.FORK)
        self.refused('contradicts', self.propose, sealed, self.successor(self.store), key_lost=True)

    def test_the_sealed_checkpoint_belongs_to_the_restored_log(self):
        sealed = self.lose()
        self.store.commit(9, b'written after the restore')
        self.refused('not the one of this log', self.propose, sealed, self.successor(self.store))


class Evidence(Case):
    def setUp(self):
        super().setUp()
        self.sealed = self.lose()
        self.new = self.successor(self.store)
        # Asked a minute ago: the witnesses did not all answer in the first second of the window.
        self.good = self.propose(self.sealed, self.new, asked_at=self.clock.now - 60)
        self.latest = [n.b64encode(v) for v in s.ask_latest(self.endpoints, self.store.signer.verifier)]

    def accepts(self, **changes):
        try:
            return s._walk([self.altered(self.good, **changes)], self.policy)[-1]
        except s.SuccessionError as exc:
            self.fail('refused: %s' % exc)

    def rejects(self, message, **changes):
        """The holder of the recovery key signs a statement with these fields, and witnesses cosign it."""
        chain = [self.altered(self.good, **changes)]
        self.refused(message, s.follow, chain, self.signed_chain(chain), self.policy, now=self.clock.now)

    def test_the_unaltered_statement_is_accepted(self):
        chain = [self.altered(self.good)]
        self.assertEqual(chain, [self.good])
        self.assertEqual(s.follow(chain, self.signed_chain(chain), self.policy, now=self.clock.now)[0].origin,
                         self.new.origin)

    def test_too_few_witnesses(self):
        self.rejects('fewer than a quorum of witnesses stated', latest=self.latest[:2])

    def test_one_witness_counts_once(self):
        again = s.ask_latest(self.endpoints[:1], self.store.signer.verifier)
        self.rejects('fewer than a quorum of witnesses stated', latest=self.latest[:2] + [n.b64encode(again[0])])

    def test_statements_older_than_asked_at(self):
        self.rejects('fewer than a quorum of witnesses stated', asked_at=self.clock.now + 1)

    def test_statements_after_the_window(self):
        self.rejects('fewer than a quorum of witnesses stated', asked_at=self.clock.now - DAY - 1)

    def test_statements_at_both_ends_of_the_window(self):
        for asked_at in (self.clock.now, self.clock.now - DAY):
            self.accepts(asked_at=asked_at)

    def test_a_retained_checkpoint_without_a_quorum(self):
        parsed = n.parse_note(self.sealed)
        few = ''.join('%s %s %s\n' % (n.EM_DASH, x.name, n.b64encode(x.key_id + x.payload)) for x in parsed.signatures[:3])
        self.rejects('retained checkpoint has no quorum', retained=n.b64encode(parsed.text + b'\n' + few.encode()))

    def test_a_retained_checkpoint_beyond_the_latest(self):
        largest = s.merge_notes([n.b64decode_canonical(v) for v in self.latest])
        old = [n.b64encode(self.sealed)]
        self.rejects('larger than the latest', retained=n.b64encode(largest), latest=old, asked_at=T0)

    def test_the_largest_of_different_latest_checkpoints_counts(self):
        """One witness lags behind: the loss is measured against the witnesses that saw more."""
        behind = n.b64encode(self.sealed)
        for latest in ([behind, *self.latest], [*self.latest, behind]):
            self.assertEqual(self.accepts(latest=latest).lost_at_most, 2)

    def test_two_histories_of_one_size(self):
        forged = n.Checkpoint(self.store.origin, self.seen.size, b'y' * 32)
        signed = n.sign_checkpoint(forged, [self.store.signer]) \
            + self.witnesses[0].signer.signature_line(forged.text(), self.clock.now).encode()
        self.rejects('two histories', latest=self.latest + [n.b64encode(signed)])

    def test_a_latest_checkpoint_the_log_never_signed(self):
        text = self.seen.text()
        only = text + b'\n' + self.witnesses[0].signer.signature_line(text, self.clock.now).encode()
        self.rejects('not signed by its log', latest=[n.b64encode(only)] + self.latest)

    def test_a_checkpoint_of_another_log(self):
        self.witness(self.new)
        foreign = s.ask_latest(self.endpoints, self.new.signer.verifier)
        self.rejects('checkpoint of another log', latest=[n.b64encode(v) for v in foreign])

    def test_a_checkpoint_the_old_log_key_signed_for_another_origin(self):
        """The signature verifies: only the origin line tells that this is not the old log."""
        other = n.Checkpoint(self.new.origin, self.seen.size, self.seen.root)
        signed = n.sign_checkpoint(other, [self.store.signer]) + ''.join(
            w.signer.signature_line(other.text(), self.clock.now) for w in self.witnesses).encode()
        self.rejects('checkpoint of another log', latest=[n.b64encode(signed)])

    def test_a_leaf_that_is_not_in_the_retained_log(self):
        leaf = bytearray(n.b64decode_canonical(json.loads(self.good)['leaf']))
        leaf[-1] ^= 1
        self.rejects('not in the retained log', leaf=n.b64encode(bytes(leaf)))

    def test_an_earlier_leaf_is_not_the_head(self):
        restored = self.store.restored()
        report, _ = self.store.engine.verified_history()
        sid = bytes.fromhex(report['store_id'])
        leaves = [clog.genesis_leaf(sid, bytes.fromhex(report['genesis_digest'])),
                  *(clog.commit_leaf(sid, e) for e in report['history'])]
        hashes = [s.merkle_log.leaf_hash(x) for x in leaves]
        path = s.merkle_log.inclusion_path(1, hashes)
        self.assertTrue(s.merkle_log.verify_inclusion(1, 4, hashes[1], path, restored.log.root))
        self.rejects('not in the retained log', leaf=n.b64encode(leaves[1]), path=[n.b64encode(p) for p in path])

    def test_successor_names_and_keys_are_new(self):
        old = self.store.signer.verifier
        fresh = clog.origin_for(PREFIX, 'ab' * 16)
        for name, key in ((old.name, ed25519('other')), (fresh, ed25519('log 0')), (fresh, ed25519('recovery')),
                          (fresh, ed25519('witness 0')), ('elsewhere.example/' + old.name[-32:], ed25519('other'))):
            new = n.Signer(name, n.TYPE_ED25519, key).verifier
            with self.subTest(name=name, key=new.public_key[:4].hex()):
                self.rejects('reuses', new_origin=new.name, new_log=new.vkey())

    def test_the_log_key_names_the_origin(self):
        self.rejects('named after its origin', new_origin=clog.origin_for(PREFIX, 'cd' * 16))
        cosigner = n.Signer(self.new.origin, n.TYPE_COSIGNATURE_V1, ed25519('x')).verifier
        self.rejects('named after its origin', new_log=cosigner.vkey())

    def test_format_position_and_predecessor(self):
        self.rejects('another format', v=2)
        self.rejects('another format', index=1)
        self.rejects('another store', old=self.new.origin)

    def test_only_the_canonical_form_is_a_statement(self):
        for data in (self.good + b' ', self.good.replace(b'"v":1', b'"v":1,"v":1'), b'{', b'[]', b'[' * 100_000,
                     self.good.replace(b'"v":1', b'"v":true'), self.good.replace(b'"v":1', b'"v":' + b'1' * 5000),
                     self.good[:-1] + b',"x":1}', b' ' * (s.MAX_STATEMENT + 1), 'text'):
            with self.subTest(data[:20]):
                self.refused('statement', s._decode, data)

    def test_the_size_of_a_statement_is_bounded(self):
        for spare, call in ((0, self.assertTrue), (1, None)):
            grown = self.altered(self.good, old='')
            grown = self.altered(self.good, old='x' * (s.MAX_STATEMENT - len(grown) + spare))
            self.assertEqual(len(grown), s.MAX_STATEMENT + spare)
            if call:
                call(s._decode(grown))
            else:
                self.refused('too large', s._decode, grown)


class Chain(Case):
    def setUp(self):
        super().setUp()
        self.sealed = self.lose()
        self.chain = [self.propose(self.sealed, self.successor(self.store))]
        self.note = self.chain_note(self.chain)

    def test_a_second_statement_at_the_same_position_finds_no_quorum(self):
        rival = [self.propose(self.sealed, self.successor(self.store, 'rival.db', 'log rival'))]
        self.assertNotEqual(rival, self.chain)
        self.refused('cosigned the recovery log', self.chain_note, rival)
        self.refused('holds other statements', self.follow, rival, self.note)

    def test_faulty_witnesses_alone_do_not_carry_a_second_statement(self):
        """f = 1 witness forgets its state; the rival still misses the quorum."""
        lost = self.witnesses[0]
        fresh = witness_mod.Witness(self.dir / 'w0-new.db', lost.signer, lost.trusted, clock=self.clock, create=True)
        self.endpoints[0] = wf.WitnessEndpoint(lost.signer.verifier, LocalTransport(fresh))
        rival = [self.propose(self.sealed, self.successor(self.store, 'rival.db', 'log rival'))]
        self.refused('only 1 of 3', self.chain_note, rival)

    def test_the_chain_stays_usable_with_refreshed_cosignatures(self):
        self.follow(self.chain, self.note)
        self.follow(self.chain, self.note, now=T0 + 3600 + DAY)
        self.clock.advance(DAY + 60)
        self.refused('no fresh quorum', self.follow, self.chain, self.note)
        self.follow(self.chain, self.chain_note(self.chain))

    def test_cosignatures_from_the_future_are_not_fresh(self):
        self.follow(self.chain, self.note, now=self.clock.now - 2)
        self.refused('no fresh quorum', self.follow, self.chain, self.note, now=self.clock.now - 60)

    def test_a_chain_that_no_quorum_cosigned(self):
        parsed = n.parse_note(self.note)
        few = ''.join('%s %s %s\n' % (n.EM_DASH, x.name, n.b64encode(x.key_id + x.payload)) for x in parsed.signatures[:3])
        self.refused('no fresh quorum', self.follow, self.chain, parsed.text + b'\n' + few.encode())

    def test_only_the_recovery_key_signs_the_chain(self):
        thief = n.Signer(RECOVERY, n.TYPE_ED25519, ed25519('thief'))
        self.refused('only the recovery key', s.witness_chain, self.chain, thief, self.endpoints, self.policy)
        forged = n.sign_checkpoint(n.parse_checkpoint_text(n.parse_note(self.note).text), [thief])
        lines = b''.join(line + b'\n' for line in self.note.split(b'\n\n')[1].split(b'\n')[1:-1])
        self.refused('not signed by its log', self.follow, self.chain, forged + lines)

    def test_an_empty_chain_replaces_nothing(self):
        self.refused('empty chain', self.follow, [], self.note)

    def test_the_length_of_a_chain_is_bounded(self):
        self.refused('too many', s._walk, self.chain * (s.MAX_CHAIN + 1), self.policy)

    def test_old_answers_are_not_proposed(self):
        latest, asked = s.ask_latest(self.endpoints, self.store.signer.verifier), self.clock.now
        new = self.successor(self.store, 'late.db', 'log late')
        self.propose(self.sealed, new, latest=latest, asked_at=asked, now=asked + DAY)
        for now in (asked + DAY + 1, asked - 1):
            self.refused('ask the witnesses again', self.propose, self.sealed, new, latest=latest, asked_at=asked, now=now)


class Client(Case):
    def setUp(self):
        super().setUp()
        self.sealed = self.lose()
        self.new = self.successor(self.store)
        self.chain = [self.propose(self.sealed, self.new)]
        self.note = self.chain_note(self.chain)

    def known(self, size, root):
        return n.Checkpoint(self.store.origin, size, root)

    def test_a_client_that_saw_the_latest_reply_follows(self):
        self.follow(self.chain, self.note, seen=self.seen)
        self.follow(self.chain, self.note, seen=self.new.restored().log.checkpoint())

    def test_a_client_that_saw_more_refuses(self):
        self.refused('seen more', self.follow, self.chain, self.note, seen=self.known(self.seen.size + 1, b'z' * 32))

    def test_a_client_that_saw_another_history_refuses(self):
        for size in (self.seen.size, 4):
            with self.subTest(size=size):
                self.refused('another history', self.follow, self.chain, self.note, seen=self.known(size, b'z' * 32))

    def test_a_client_of_an_unknown_store_refuses(self):
        other = n.Checkpoint(clog.origin_for(PREFIX, 'ef' * 16), 1, b'z' * 32)
        self.refused('not in the chain', self.follow, self.chain, self.note, seen=other)

    def test_a_later_commit_of_a_running_old_writer_is_noticed(self):
        """The procedure needs the old writer stopped. If it was not, its client finds out."""
        self.assertEqual(self.seen.size, 6)
        late = self.known(self.seen.size + 1, b'l' * 32)
        self.refused('seen more', self.follow, self.chain, self.note, seen=late)


class Policy(Case):
    def test_configurations_outside_the_argument(self):
        w = self.policy.witnesses
        rec = self.policy.recovery
        twin = n.Signer('witness-0.example', n.TYPE_COSIGNATURE_V1, ed25519('twin')).verifier
        same_key = n.Signer('other.example', n.TYPE_COSIGNATURE_V1, ed25519('witness 0')).verifier
        for message, changes in (
                ('quorum', dict(quorum=2)), ('quorum', dict(quorum=4)), ('quorum', dict(faults=2)),
                ('distinct', dict(witnesses=w[:3] + (twin,))), ('distinct', dict(witnesses=w[:3] + (same_key,))),
                ('distinct', dict(recovery=n.Signer(RECOVERY, n.TYPE_ED25519, ed25519('log 0')).verifier)),
                ('type 0x04', dict(witnesses=w[:3] + (rec,))), ('type 0x01', dict(recovery=w[0])),
                ('type 0x01', dict(first_log=w[0])), ('named after', dict(first_origin=PREFIX + '/' + 'ab' * 16)),
                ('verifiers', dict(witnesses=list(w))), ('verifiers', dict(recovery=None)),
                ('window', dict(window=0)), ('window', dict(window=s.MAX_WINDOW + 1)), ('window', dict(window=True)),
                ('max_skew', dict(max_skew=0)), ('max_skew', dict(max_skew=3601))):
            with self.subTest(changes=str(changes)[:60]):
                self.refused(message, self.policy_with, **changes)
        self.policy_with(window=1, max_skew=1)
        self.policy_with(window=s.MAX_WINDOW, max_skew=3600)

    def test_an_origin_ends_with_a_store_id(self):
        for origin in ('ab' * 16, '/' + 'ab' * 16, PREFIX + '/' + 'AB' * 16, PREFIX + '/' + 'ab' * 15, PREFIX + '/'):
            with self.subTest(origin):
                self.refused('store id', s._store_id, origin)


if __name__ == '__main__':
    unittest.main()
