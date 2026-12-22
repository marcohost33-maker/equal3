"""Research v0.7.24, adopted from prototypes/witness_lab/witness.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

C2SP tlog-witness add-checkpoint logic with atomic SQLite state (lab prototype).

Follows c2sp.org/tlog-witness (editor's copy @ fea9004): the request body is "old <size>",
up to 63 consistency-proof lines, an empty line and a checkpoint. Status codes:
400 malformed / old > size, 403 no valid trusted log signature, 404 unknown origin,
409 old size differs from the latest cosigned size (body: that size), 422 proof, empty-tree or
same-size root mismatch, 200 with timestamped Ed25519 cosignature lines.

Checking the old size and recording the new checkpoint happen in one BEGIN IMMEDIATE
transaction, so the rollback race described by the spec (a smaller checkpoint cosigned
after a larger one) cannot occur. The cosignature, timestamp included, is made inside that
transaction, before COMMIT: a cosignature states that "as of the specified time, this is the
largest consistent tree the cosigner has observed" (c2sp.org/tlog-cosignature), so no
request may persist a larger checkpoint between the check and the timestamp. GET checkpoint
signs under the same lock (cosigned_latest). Rejected but validly signed requests are kept as
misbehaviour evidence (the spec allows this) - that is the raw material for fork detection.
"""
from __future__ import annotations

import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Tuple

import tlog_note_v0724 as n

import merkle_log_v0724 as merkle_log

MAX_PROOF_LINES = 63
EMPTY_ROOT = merkle_log.mth([])

Response = Tuple[int, str]


class WitnessStateError(RuntimeError):
    """The witness has no state to remember; starting anyway would make it confirm rolled-back logs."""


class Witness:
    def __init__(self, db_path, signer: n.Signer, trusted_logs: Dict[str, Iterable[n.Verifier]],
                 clock: Callable[[], int] = lambda: int(time.time()), *, create: bool = False):
        """The state must exist unless create=True. A witness that starts with an empty state has
        forgotten every size it cosigned and confirms a rolled-back log: it counts as faulty."""
        if signer.sig_type != n.TYPE_COSIGNATURE_V1:
            raise ValueError('a witness signs with Ed25519 checkpoint cosignatures (type 0x04)')
        self.db_path, self.signer, self.clock = str(Path(db_path).absolute()), signer, clock
        self.trusted = {origin: list(keys) for origin, keys in trusted_logs.items()}
        if not create:
            self._require_state()
            return
        with closing(sqlite3.connect(self.db_path, timeout=10)):
            pass                                    # creates the file; _connect() never does
        with closing(self._connect()) as db:
            db.execute('CREATE TABLE IF NOT EXISTS latest (origin TEXT PRIMARY KEY, size INTEGER NOT NULL, '
                       'root BLOB NOT NULL, note BLOB NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS evidence (id INTEGER PRIMARY KEY, origin TEXT NOT NULL, '
                       'status INTEGER NOT NULL, reason TEXT NOT NULL, request BLOB NOT NULL)')
            db.commit()

    def _require_state(self):
        try:
            with closing(self._connect()) as db:
                names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        except sqlite3.Error as exc:
            raise WitnessStateError('witness state %s cannot be read (%s)' % (self.db_path, exc)) from exc
        if not {'latest', 'evidence'} <= names:
            raise WitnessStateError('witness state %s is empty; it was never set up or it was lost' % self.db_path)

    def _connect(self):
        # mode=rw: a state file that vanished is an error, never a new empty state
        db = sqlite3.connect(Path(self.db_path).as_uri() + '?mode=rw', uri=True, timeout=10, isolation_level=None)
        try:
            db.execute('PRAGMA journal_mode=DELETE')
            # EXTRA also syncs the directory after the journal is deleted. With FULL a power loss can
            # bring the journal back and undo the commit of a size this witness already cosigned.
            db.execute('PRAGMA synchronous=EXTRA')
        except BaseException:
            db.close()
            raise
        return db

    def latest(self, origin: str):
        with closing(self._connect()) as db:
            row = db.execute('SELECT size, root, note FROM latest WHERE origin=?', (origin,)).fetchone()
        return row

    def cosigned_latest(self, origin: str):
        """The stored note of the latest checkpoint with a fresh cosignature line, or None. Read and
        signed while holding the write lock, like add_checkpoint, so the timestamp never postdates
        the persistence of a larger checkpoint."""
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute('SELECT note FROM latest WHERE origin=?', (origin,)).fetchone()
                served = None if row is None else row[0] + self.signer.signature_line(
                    n.parse_note(row[0]).text, self.clock()).encode('utf-8')
            finally:
                db.execute('ROLLBACK')
        return served

    def evidence(self, origin: str) -> List[tuple]:
        with closing(self._connect()) as db:
            return db.execute('SELECT status, reason, request FROM evidence WHERE origin=? ORDER BY id',
                              (origin,)).fetchall()

    def add_checkpoint(self, body: bytes) -> Response:
        try:
            old, proof, note_bytes = parse_request(body)
            note = n.parse_note(note_bytes)
            checkpoint = n.parse_checkpoint_text(note.text)
        except (n.NoteError, UnicodeDecodeError, ValueError) as exc:
            return 400, 'malformed request: %s\n' % exc
        keys = self.trusted.get(checkpoint.origin)
        if not keys:
            return 404, 'unknown origin\n'
        try:
            verified = n.verify_note(note, [k for k in keys if k.sig_type == n.TYPE_ED25519])
        except n.NoteError as exc:
            return 403, '%s\n' % exc
        # store and later serve only the log signatures verified here: a request may carry extra
        # lines, e.g. a forged one under this witness's own key ID, that would break the served note
        # Invariant: the stored note plus this witness's cosignature must still parse. So keep at most
        # one line per verified key (a repeated public signature adds nothing) and leave one slot free.
        kept = {(v.name, v.key_id) for v in verified}
        lines, seen = [], set()
        for sig in note.signatures:
            ident = (sig.name, sig.key_id)
            if ident in kept and ident not in seen:
                seen.add(ident)
                lines.append('%s %s %s\n' % (n.EM_DASH, sig.name, n.b64encode(sig.key_id + sig.payload)))
        if len(lines) > n.MAX_SIGNATURES - 1:
            return 400, 'too many log signatures to add a cosignature\n'
        note_bytes = note.text + b'\n' + ''.join(lines).encode('utf-8')
        if old > checkpoint.size:
            return 400, 'old size larger than checkpoint size\n'
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute('SELECT size, root FROM latest WHERE origin=?', (checkpoint.origin,)).fetchone()
                stored_size, stored_root = (row[0], row[1]) if row else (0, EMPTY_ROOT)
                status, reason = self._check(old, proof, checkpoint, stored_size, stored_root)
                if status != 200:
                    db.execute('INSERT INTO evidence (origin, status, reason, request) VALUES (?,?,?,?)',
                               (checkpoint.origin, status, reason, body))
                    db.execute('COMMIT')
                    return status, ('%d\n' % stored_size) if status == 409 else reason + '\n'
                db.execute('INSERT INTO latest VALUES (?,?,?,?) ON CONFLICT(origin) DO UPDATE SET '
                           'size=excluded.size, root=excluded.root, note=excluded.note',
                           (checkpoint.origin, checkpoint.size, checkpoint.root, note_bytes))
                # timestamp and signature under the write lock: once COMMIT lets the next request
                # in, this cosignature exists, so it cannot carry a time after a larger checkpoint
                cosignature = self.signer.signature_line(note.text, self.clock())
                db.execute('COMMIT')  # persisted before the cosignature leaves the witness
            except BaseException:
                if db.in_transaction:
                    db.execute('ROLLBACK')
                raise
        return 200, cosignature

    @staticmethod
    def _check(old, proof, checkpoint, stored_size, stored_root) -> Tuple[int, str]:
        if old != stored_size:
            return 409, 'old size %d differs from latest cosigned size %d' % (old, stored_size)
        if checkpoint.size == 0 and checkpoint.root != EMPTY_ROOT:
            return 422, 'size zero needs the empty-tree root'
        if old == 0:
            return (422, 'proof must be empty for old size 0') if proof else (200, '')
        if old == checkpoint.size:
            if proof or checkpoint.root != stored_root:
                return 422, 'same size, different root (or non-empty proof)'
            return 200, ''
        if not merkle_log.verify_consistency(old, checkpoint.size, stored_root, checkpoint.root, proof):
            return 422, 'consistency proof does not verify'
        return 200, ''


def parse_request(body: bytes):
    text = body.decode('utf-8')
    head, sep, rest = text.partition('\n\n')
    if not sep:
        raise ValueError('missing empty line before the checkpoint')
    lines = head.split('\n')
    if not lines[0].startswith('old '):
        raise ValueError('first line must be "old <size>"')
    old = n.parse_decimal(lines[0][4:])
    proof_lines = lines[1:]
    if len(proof_lines) > MAX_PROOF_LINES:
        raise ValueError('more than 63 proof lines')
    proof = [n.b64decode_canonical(p) for p in proof_lines]
    if any(len(p) != 32 for p in proof):
        raise ValueError('proof hashes must be 32 bytes')
    return old, proof, rest.encode('utf-8')


def build_request(old: int, proof: List[bytes], note_bytes: bytes) -> bytes:
    lines = ['old %d' % old] + [n.b64encode(p) for p in proof]
    return ('\n'.join(lines) + '\n\n').encode('utf-8') + note_bytes
