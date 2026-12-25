"""P0-3 prototype: recovery after a witnessed rollback hold, by a witnessed succession.

Witnesses never accept a smaller log (ADR-004). After a real loss of committed state, or of the log
key, the old origin therefore stays held for ever. This module does not weaken that. The retained
state continues under a new store, a new origin and a new log key, and a signed *succession
statement* links the two. ADR-006 explains the choice.

Three roles:

- **Host.** seal_backup() gives every backup the checkpoint a quorum of witnesses cosigned for it.
  assess() compares a restored log with what the witnesses hold now. CURRENT means nothing is lost
  and no succession is needed.
- **Recovery key holder** (a key that is never on the host). propose() builds a statement,
  witness_chain() appends it to the recovery log and has the witnesses cosign it.
- **Client.** follow() verifies the chain of statements against a pinned policy and names the
  origin and log key that are valid now, and how many commits acknowledged before which moment may
  be gone.

Why the evidence is sufficient. Two quorums share more than f witnesses, because 2q > N + f; so
they share an honest one.

- `latest`: at least q witnesses each state their largest checkpoint, cosigned at or after
  `asked_at`. One of them is an honest witness of any checkpoint a quorum held before `asked_at`.
  So no reply acknowledged before `asked_at` lies beyond the largest size stated.
- `retained`: a checkpoint cosigned by a quorum. It shares an honest witness with the quorum of
  every later one, and that witness checked consistency. So the retained log is a true beginning of
  what was witnessed. A consistency proof cannot show this: it needs the lost leaves.
- `start`: from the second statement on, a consistency proof from the start that the statement before
  promised (Successor.genesis_root) to `retained`. So the store between the two did continue the state
  kept for it. This needs no trust in witnesses or operators, and cosignatures do not show it: they
  prove that one origin only grew, not from which state.
- The recovery log is append-only and cosigned by the same quorum. A second statement at the same
  position is a fork that honest witnesses refuse.

Trusted: the holder of the recovery key (see ADR-006, Consequences), and at most f faulty witnesses.
A *stolen* log key is out of scope: whoever has it can keep the old origin from being continued.
Not part of any research version. Release decision: NO-GO.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Sequence, Tuple

import merkle_log
import note as n
from eq3_commit_log import COMMIT_TAG, GENESIS_TAG, LEAF_DOMAIN, CommitLog, commit_leaf, genesis_leaf
from eq3_witness_floor import MAX_RESPONSE, WitnessEndpoint, build_request, parse_size_body, quorum_is_safe

STATEMENT_DOMAIN = b'EQ3-SUCCESSION-V1\x00'
FORMAT = 2                   # 1 had no `start`; it is refused, because a client could not check such a chain
MAX_STATEMENT = 256 * 1024
MAX_CHAIN = 64
MAX_WINDOW = 7 * 86400
GENESIS_LEAF = len(LEAF_DOMAIN) + 1 + 16 + 32
COMMIT_LEAF = len(LEAF_DOMAIN) + 1 + 16 + 16 + 16 + 32 + 32

CURRENT = 'CURRENT'          # the restored log contains everything the witnesses hold
STATE_LOST = 'STATE_LOST'    # witnesses hold a larger log
FORK = 'FORK'                # the restored log contradicts a witnessed checkpoint


class SuccessionError(ValueError):
    pass


def _need(condition, message: str):
    if not condition:
        raise SuccessionError(message)


# --- policy -------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RecoveryPolicy:
    """What a client pins when the first store is provisioned. `window` bounds, in seconds, how old
    the witnesses' statements may be; `max_skew` is the allowed difference between clocks."""
    first_origin: str
    first_log: n.Verifier
    recovery: n.Verifier
    witnesses: Tuple[n.Verifier, ...]
    quorum: int
    faults: int
    window: int
    max_skew: int = 2

    def __post_init__(self):
        _need(isinstance(self.first_log, n.Verifier) and isinstance(self.recovery, n.Verifier)
              and type(self.witnesses) is tuple and all(isinstance(w, n.Verifier) for w in self.witnesses),
              'the policy needs verifiers')
        _need(self.first_log.sig_type == n.TYPE_ED25519 and self.recovery.sig_type == n.TYPE_ED25519,
              'log and recovery key are Ed25519 log keys (type 0x01)')
        _need(all(w.sig_type == n.TYPE_COSIGNATURE_V1 for w in self.witnesses),
              'every witness needs a cosignature key (type 0x04)')
        _need(self.first_log.name == self.first_origin, 'the log key is named after its origin')
        _store_id(self.first_origin)
        everyone = (self.first_log, self.recovery, *self.witnesses)
        _need(len({v.name for v in everyone}) == len(everyone)
              and len({v.public_key for v in everyone}) == len(everyone),
              'log, recovery and witness keys and names must be distinct')
        _need(quorum_is_safe(len(self.witnesses), self.quorum, self.faults),
              'the quorum violates 2q > N + f or q <= N - f')
        _need(type(self.window) is int and 1 <= self.window <= MAX_WINDOW, 'window outside 1 s to 7 days')
        _need(type(self.max_skew) is int and 1 <= self.max_skew <= 3600, 'max_skew outside 1 s to 1 h')


def _store_id(origin: str) -> bytes:
    """The store id at the end of an origin `<prefix>/<32 lowercase hex characters>`."""
    prefix, slash, tail = origin.rpartition('/')
    _need(prefix and slash and len(tail) == 32 and all(c in '0123456789abcdef' for c in tail),
          'an origin ends with a store id')
    return bytes.fromhex(tail)


@dataclass(frozen=True)
class Restored:
    """One authenticated read of a restored store: its commit log, the last leaf and its path."""
    log: CommitLog
    leaf: bytes
    path: Tuple[bytes, ...]

    @classmethod
    def from_engine(cls, engine, origin: str) -> 'Restored':
        report, head = engine.verified_history()
        genesis, store_id = bytes.fromhex(report['genesis_digest']), bytes.fromhex(report['store_id'])
        log = CommitLog(origin, report['store_id'], genesis, report['history'], head.version, head.digest)
        leaves = [genesis_leaf(store_id, genesis), *(commit_leaf(store_id, e) for e in report['history'])]
        path = merkle_log.inclusion_path(len(leaves) - 1, [merkle_log.leaf_hash(leaf) for leaf in leaves])
        return cls(log, leaves[-1], tuple(path))


# --- checkpoints with evidence ------------------------------------------------------------------

@dataclass(frozen=True)
class Seen:
    """A checkpoint signed by its log, with the cosignature times of each witness that signed it."""
    checkpoint: n.Checkpoint
    times: dict


def _read_checkpoint(data: bytes, log: n.Verifier, witnesses: Sequence[n.Verifier]) -> Seen:
    _need(type(data) is bytes, 'checkpoint is not bytes')
    try:
        parsed = n.parse_note(data)
        checkpoint = n.parse_checkpoint_text(parsed.text)
        verified = n.verify_note_signatures(parsed, [log, *witnesses])
    except (n.NoteError, UnicodeDecodeError) as exc:
        raise SuccessionError('checkpoint does not verify') from exc
    _need(checkpoint.origin == log.name and not checkpoint.extensions, 'checkpoint of another log')
    _need(any(v == log for v, _ in verified), 'checkpoint is not signed by its log')
    times = {}
    for verifier, facts in verified:
        if verifier != log:
            times.setdefault(verifier.name, []).append(facts['timestamp'])
    return Seen(checkpoint, times)


def _line(sig: n.SignatureLine) -> str:
    return '%s %s %s\n' % (n.EM_DASH, sig.name, n.b64encode(sig.key_id + sig.payload))


def _own_lines(data: bytes, log: n.Verifier, witness: n.Verifier) -> bytes:
    """The note with one signature of the log and the newest cosignature of this witness. A faulty
    witness can add lines in the name of others, or thousands of its own; neither may travel on."""
    parsed, best = n.parse_note(data), {}
    known = [sig for sig in parsed.signatures if (sig.name, sig.key_id) in
             {(v.name, v.key_id) for v in (log, witness)}]
    for sig, (verifier, facts) in zip(known, n.verify_note_signatures(parsed, [log, witness])):
        stamp = facts.get('timestamp', 0)
        if verifier not in best or stamp > best[verifier][0]:
            best[verifier] = stamp, sig
    return parsed.text + b'\n' + ''.join(_line(sig) for _, sig in best.values()).encode('utf-8')


def merge_notes(notes: Sequence[bytes]) -> bytes:
    """One note with the signature lines of several notes on the same text."""
    _need(notes, 'nothing to merge')
    texts, lines = set(), []
    for data in notes:
        parsed = n.parse_note(data)
        texts.add(parsed.text)
        for sig in parsed.signatures:
            line = _line(sig)
            if line not in lines:
                lines.append(line)
    _need(len(texts) == 1, 'the notes cover different checkpoints')
    return texts.pop() + b'\n' + ''.join(lines).encode('utf-8')


def ask_latest(endpoints: Sequence[WitnessEndpoint], log: n.Verifier) -> Tuple[bytes, ...]:
    """The latest checkpoint each reachable witness holds for `log`, freshly cosigned by it. A witness
    that does not answer, or answers with anything else, is left out; follow() counts the rest."""
    found = []
    for endpoint in endpoints:
        try:
            status, data = endpoint.transport.checkpoint(log.name)
            if status != 200 or type(data) is not bytes or len(data) > MAX_RESPONSE:
                continue
            if endpoint.verifier.name in _read_checkpoint(data, log, [endpoint.verifier]).times:
                found.append(_own_lines(data, log, endpoint.verifier))
        except Exception:   # unreachable, malformed, wrong signature: no statement
            continue
    return tuple(found)


def _largest(notes, log, policy) -> n.Checkpoint:
    """The largest of the witnessed checkpoints. Two different roots at one size are refused."""
    roots, largest = {}, None
    for data in notes:
        checkpoint = _read_checkpoint(data, log, policy.witnesses).checkpoint
        _need(roots.setdefault(checkpoint.size, checkpoint.root) == checkpoint.root,
              'witnesses hold two histories of the same size')
        if largest is None or checkpoint.size > largest.size:
            largest = checkpoint
    _need(largest is not None, 'no witness answered')
    return largest


def _need_quorum_since(notes, log, asked_at: int, policy) -> None:
    """At least a quorum of witnesses cosigned one of these checkpoints in the window after `asked_at`."""
    said = set()
    for data in notes:
        said |= {name for name, stamps in _read_checkpoint(data, log, policy.witnesses).times.items()
                 if any(asked_at <= t <= asked_at + policy.window for t in stamps)}
    _need(len(said) >= policy.quorum, 'fewer than a quorum of witnesses stated their latest checkpoint in time')


def seal_backup(log: CommitLog, endpoints: Sequence[WitnessEndpoint], policy: RecoveryPolicy,
                verifier: n.Verifier) -> bytes:
    """The quorum-cosigned checkpoint that has to be stored with a backup of `log`. Raises if fewer
    than a quorum of witnesses hold exactly this checkpoint: such a backup cannot be continued."""
    text = log.checkpoint().text()
    notes = [d for d in ask_latest(endpoints, verifier) if n.parse_note(d).text == text]
    _need(notes, 'no witness holds the checkpoint of this backup')
    sealed = merge_notes(notes)
    _need(len(_read_checkpoint(sealed, verifier, policy.witnesses).times) >= policy.quorum,
          'fewer than a quorum of witnesses hold the checkpoint of this backup')
    return sealed


def assess(log: CommitLog, latest: Sequence[bytes], verifier: n.Verifier, policy: RecoveryPolicy, *,
           asked_at: int) -> str:
    """Compare a restored log with what a quorum of witnesses stated since `asked_at`. Try every backup,
    and the disk itself, before a succession: CURRENT continues the old origin and loses nothing.
    Raises without that quorum: too few or older answers do not show that nothing is lost."""
    _need_quorum_since(latest, verifier, asked_at, policy)
    size = _largest(latest, verifier, policy).size
    for data in latest:
        checkpoint = _read_checkpoint(data, verifier, policy.witnesses).checkpoint
        if checkpoint.size <= log.size and log.root_at(checkpoint.size) != checkpoint.root:
            return FORK
    return CURRENT if log.size >= size else STATE_LOST


# --- statements ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class Successor:
    """The store that is valid after the last statement of a chain."""
    origin: str
    log: n.Verifier
    retained_version: int | None    # version of the predecessor that became version 0; None: no succession
    lost_at_most: int               # commits of the predecessor, acknowledged before asked_at, that may be gone
    asked_at: int | None            # commits acknowledged later are not counted; a quorum answered since then
    genesis_root: bytes | None      # root of the new commit log at size 1

    def starts_here(self, checkpoint: n.Checkpoint, proof: Sequence[bytes] = ()) -> bool:
        """The new store's checkpoint grew from exactly the retained state."""
        if self.genesis_root is None or checkpoint.origin != self.origin:
            return False
        return merkle_log.verify_consistency(1, checkpoint.size, self.genesis_root, checkpoint.root, proof)


_FIELDS = {'v': int, 'index': int, 'asked_at': int, 'old': str, 'latest': list, 'retained': str,
           'start': list, 'leaf': str, 'path': list, 'new_origin': str, 'new_log': str}


def _encode(fields: dict) -> bytes:
    return json.dumps(fields, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _decode(data: bytes) -> dict:
    _need(type(data) is bytes and len(data) <= MAX_STATEMENT, 'statement is not bytes or too large')
    try:
        fields = json.loads(data.decode('ascii'))
    except (ValueError, RecursionError) as exc:
        raise SuccessionError('statement is not JSON') from exc
    _need(type(fields) is dict and set(fields) == set(_FIELDS)
          and all(type(fields[k]) is t for k, t in _FIELDS.items())
          and all(type(v) is str for k in ('latest', 'start', 'path') for v in fields[k]), 'statement has other fields')
    _need(_encode(fields) == data, 'statement is not in canonical form')
    return fields


def _unb64(text: str) -> bytes:
    try:
        return n.b64decode_canonical(text)
    except n.NoteError as exc:
        raise SuccessionError('invalid base64 in statement') from exc


def _head_digest(leaf: bytes, store_id: bytes, version: int) -> bytes:
    """The state digest of the last leaf of a commit log with head `version`."""
    head = LEAF_DOMAIN + (COMMIT_TAG if version else GENESIS_TAG) + store_id
    _need(len(leaf) == (COMMIT_LEAF if version else GENESIS_LEAF) and leaf.startswith(head)
          and (not version or leaf[len(head):len(head) + 8] == version.to_bytes(8, 'big')),
          'the leaf is not the head of the retained log')
    return leaf[-32:]


def _verify(data: bytes, index: int, before: Successor, used: set, policy: RecoveryPolicy) -> Successor:
    f, old = _decode(data), before.log
    _need(f['v'] == FORMAT and f['index'] == index, 'statement of another format or position')
    _need(f['old'] == old.name, 'statement continues another store')

    latest = [_unb64(v) for v in f['latest']]
    _need_quorum_since(latest, old, f['asked_at'], policy)
    largest = _largest(latest, old, policy)

    retained = _read_checkpoint(_unb64(f['retained']), old, policy.witnesses)
    kept = retained.checkpoint
    _need(len(retained.times) >= policy.quorum, 'the retained checkpoint has no quorum of cosignatures')
    _need(1 <= kept.size <= largest.size, 'the retained checkpoint is larger than the latest one')
    _largest([*latest, _unb64(f['retained'])], old, policy)      # same size, same root
    start = [_unb64(p) for p in f['start']]
    if index:
        _need(before.starts_here(kept, start), 'the store did not start from the state the statement before promised')
    else:
        _need(not start, 'no statement promised how the first store starts')

    leaf = _unb64(f['leaf'])
    _need(merkle_log.verify_inclusion(kept.size - 1, kept.size, merkle_log.leaf_hash(leaf),
                                      [_unb64(p) for p in f['path']], kept.root),
          'the leaf is not in the retained log')
    digest = _head_digest(leaf, _store_id(old.name), kept.size - 1)

    try:
        new = n.Verifier.from_vkey(f['new_log'])
    except (n.NoteError, UnicodeError) as exc:      # JSON can spell a lone surrogate
        raise SuccessionError('invalid log key of the successor') from exc
    _need(new.sig_type == n.TYPE_ED25519 and new.name == f['new_origin'], 'the log key is named after its origin')
    _need(new.name not in used and new.public_key not in used, 'the successor reuses a name or key')
    new_id = _store_id(new.name)
    _need(new_id not in used, 'the successor reuses a store id')
    used |= {new.name, new.public_key, new_id}
    return Successor(new.name, new, kept.size - 1, largest.size - kept.size, f['asked_at'],
                     merkle_log.leaf_hash(genesis_leaf(new_id, digest)))


def _used(policy: RecoveryPolicy) -> set:
    everyone = (policy.first_log, policy.recovery, *policy.witnesses)
    return {v.name for v in everyone} | {v.public_key for v in everyone} | {_store_id(policy.first_origin)}


def _walk(statements: Sequence[bytes], policy: RecoveryPolicy) -> Tuple[Successor, ...]:
    _need(len(statements) <= MAX_CHAIN, 'too many statements')
    used, chain = _used(policy), [Successor(policy.first_origin, policy.first_log, None, 0, None, None)]
    for index, data in enumerate(statements):
        chain.append(_verify(data, index, chain[-1], used, policy))
    return tuple(chain)


def propose(statements: Sequence[bytes], restored: Restored, retained: bytes, latest: Sequence[bytes], asked_at: int,
            new_log: n.Verifier, policy: RecoveryPolicy, *, now: int, key_lost: bool = False) -> bytes:
    """The next statement of the chain, checked like a client checks it.

    restored         the restored store (Restored.from_engine)
    retained         the checkpoint sealed with that backup (seal_backup)
    latest           ask_latest(), called at or after `asked_at` with the old writer stopped
    key_lost         the log key is gone (not: stolen); else a log that is CURRENT is refused, because
                     the old origin can simply continue

    Keep the statement before witness_chain() sees it. Once one witness has cosigned it, only the same
    bytes can still reach a quorum at this position.
    """
    old, log = _walk(statements, policy)[-1].log, restored.log
    _need(asked_at <= now <= asked_at + policy.window, 'ask the witnesses again: the answers are too old')
    state = assess(log, latest, old, policy, asked_at=asked_at)
    _need(state != FORK, 'the restored log contradicts a witnessed checkpoint')
    _need(state == STATE_LOST or key_lost, 'nothing is lost: continue the old origin with this backup')
    checkpoint = _read_checkpoint(retained, old, policy.witnesses).checkpoint
    _need((checkpoint.size, checkpoint.root) == (log.size, log.root), 'the sealed checkpoint is not the one of this log')
    start = log.consistency_proof(1) if statements and log.size > 1 else []     # size 1 is the start itself
    data = _encode({
        'v': FORMAT, 'index': len(statements), 'asked_at': asked_at, 'old': old.name,
        'latest': [n.b64encode(v) for v in latest], 'retained': n.b64encode(retained),
        'start': [n.b64encode(p) for p in start],
        'leaf': n.b64encode(restored.leaf), 'path': [n.b64encode(p) for p in restored.path],
        'new_origin': new_log.name, 'new_log': new_log.vkey()})
    _walk([*statements, data], policy)
    return data


# --- the recovery log ---------------------------------------------------------------------------

def _tree(statements: Sequence[bytes]) -> merkle_log.MerkleLog:
    tree = merkle_log.MerkleLog()
    for data in statements:
        _need(type(data) is bytes and len(data) <= MAX_STATEMENT, 'statement is not bytes or too large')
        tree.append(STATEMENT_DOMAIN + data)
    return tree


def witness_chain(statements: Sequence[bytes], signer: n.Signer, endpoints: Sequence[WitnessEndpoint],
                  policy: RecoveryPolicy) -> bytes:
    """Have the witnesses cosign the recovery log with exactly these statements; returns its checkpoint
    note. Also used to refresh the cosignatures of an unchanged chain. Raises without a quorum; then
    try again with the same statements, because some witnesses may already hold them."""
    _need(statements and signer.verifier == policy.recovery, 'only the recovery key signs a non-empty chain')
    _walk(statements, policy)
    tree = _tree(statements)
    text = n.Checkpoint(policy.recovery.name, *tree.checkpoint()).text()
    signed = text + b'\n' + signer.signature_line(text).encode('utf-8')
    notes, agreed = [signed], set()
    for endpoint in endpoints:
        old = len(tree)
        for _ in range(2):          # the second try uses the size the witness named
            proof = [] if old in (0, len(tree)) else tree.consistency_proof(old)
            try:
                status, body = endpoint.transport.add_checkpoint(build_request(old, proof, signed))
                if status == 200:
                    candidate = signed + body
                    if endpoint.verifier.name in _read_checkpoint(candidate, policy.recovery, [endpoint.verifier]).times:
                        notes.append(_own_lines(candidate, policy.recovery, endpoint.verifier))
                        agreed.add(endpoint.verifier.name)
            except Exception:       # unreachable or malformed: no cosignature from this witness
                break
            named = parse_size_body(body) if status == 409 else None
            if named is None or named >= len(tree):
                break
            old = named
    _need(len(agreed) >= policy.quorum, 'only %d of %d witnesses cosigned the recovery log; try again with '
          'the same statements, never with others' % (len(agreed), policy.quorum))
    return merge_notes(notes)


def follow(statements: Sequence[bytes], checkpoint: bytes, policy: RecoveryPolicy, *, now: int,
           seen: bytes | None = None, seen_proof: Sequence[bytes] = ()) -> Tuple[Successor, ...]:
    """Client side: the successions in order; the last one is the store that is valid now. Raises
    SuccessionError on anything unproven.

    seen: the largest checkpoint this client knows, of whichever store it used last, as the signed
    note. If that store was replaced, a statement that admits less than the client has seen, or
    another history, is refused. The note has to be comparable with the statement: it has a quorum of
    cosignatures (then the overlap argument covers it), or a size the statement names, or `seen_proof`
    shows that the retained log grew from it. The store that is valid now is not judged here: compare
    it with the last checkpoint of the same origin, the first one with starts_here().
    """
    _need(type(now) is int, 'now is an integer')
    _need(statements, 'an empty chain replaces nothing')
    head = _read_checkpoint(checkpoint, policy.recovery, policy.witnesses)
    _need((head.checkpoint.size, head.checkpoint.root) == _tree(statements).checkpoint(),
          'the recovery log holds other statements')
    chain = _walk(statements, policy)       # costly, so only for statements the recovery key signed
    fresh = [name for name, stamps in head.times.items()
             if any(now - policy.window <= t <= now + policy.max_skew for t in stamps)]
    _need(len(fresh) >= policy.quorum, 'the recovery log has no fresh quorum: a later statement may be withheld')
    if seen is not None:
        _compare(seen, seen_proof, statements, chain, policy)
    return chain[1:]


def _compare(seen: bytes, proof: Sequence[bytes], statements, chain, policy) -> None:
    """follow(): the client's own checkpoint against the statement that replaced its store."""
    signers = [name for name in (store.origin for store in chain) if _signed_by(seen, name)]
    _need(len(signers) == 1, 'this client knows a store that is not in the chain')
    at = [store.origin for store in chain].index(signers[0])
    known = _read_checkpoint(seen, chain[at].log, policy.witnesses)
    if at == len(chain) - 1:
        return
    mine, f = known.checkpoint, _decode(statements[at])
    retained = _unb64(f['retained'])
    notes = [*(_unb64(v) for v in f['latest']), retained]
    _need(mine.size <= _largest(notes, chain[at].log, policy).size, 'this client has seen more than the statement admits')
    named = [_read_checkpoint(data, chain[at].log, policy.witnesses).checkpoint for data in notes]
    _need(all(c.root == mine.root for c in named if c.size == mine.size), 'this client has seen another history')
    kept = named[-1]
    _need(len(known.times) >= policy.quorum or any(c.size == mine.size for c in named)
          or merkle_log.verify_consistency(mine.size, kept.size, mine.root, kept.root, proof),
          'the checkpoint of this client cannot be compared with the statement')


def _signed_by(data: bytes, origin: str) -> bool:
    try:
        return type(data) is bytes and n.parse_checkpoint_text(n.parse_note(data).text).origin == origin
    except (n.NoteError, UnicodeDecodeError):
        return False
