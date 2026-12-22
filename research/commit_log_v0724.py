"""Research v0.7.24, adopted from prototypes/witnessed_floor/eq3_commit_log.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

P0-3 prototype: the commit log of one Equal3 store as an RFC 9162 Merkle tree.

The leaves are derived from the store's authenticated receipt history
(StateEngine.verified_history(), one read transaction):

  leaf 0       LEAF_DOMAIN || "G" || store_id (16) || genesis digest (32)
  leaf v >= 1  LEAF_DOMAIN || "C" || store_id (16) || uint64 version || uint64 base_version
               || request_id (16) || proposal_hash (32) || target digest (32)

Every leaf has a fixed length, so the encoding is unambiguous. The tree at version v has
v + 1 leaves, and its root commits to the genesis and to every committed state digest in order.
Only checkpoints (origin, size, root) and consistency proofs leave the host; leaves, request ids
and values do not.

The origin is "<prefix>/<store id hex>", so one log key and one origin never cover two stores.
Not part of any research version. Release decision: NO-GO.
"""
from __future__ import annotations

import hmac
import struct
from typing import Iterable, Tuple

import merkle_log_v0724 as merkle_log
import tlog_note_v0724 as n

LEAF_DOMAIN = b'EQ3-COMMIT-LOG-V1\x00'
GENESIS_TAG = b'G'
COMMIT_TAG = b'C'
MAX_VERSION = (1 << 63) - 1


class CommitLogError(ValueError):
    pass


def _fixed(value, size: int, what: str) -> bytes:
    if type(value) is not bytes or len(value) != size:
        raise CommitLogError('%s must be %d bytes' % (what, size))
    return value


def origin_for(prefix: str, store_id_hex: str) -> str:
    """The checkpoint origin (and log key name) for one store."""
    _store_id_bytes(store_id_hex)
    origin = '%s/%s' % (prefix, store_id_hex)
    try:
        n.check_key_name(origin)
    except n.NoteError as exc:
        raise CommitLogError('invalid origin prefix') from exc
    return origin


def _store_id_bytes(store_id_hex: str) -> bytes:
    if (type(store_id_hex) is not str or len(store_id_hex) != 32 or store_id_hex != store_id_hex.lower()
            or any(c not in '0123456789abcdef' for c in store_id_hex)):
        raise CommitLogError('store id must be 32 lowercase hex characters')
    return bytes.fromhex(store_id_hex)


def genesis_leaf(store_id: bytes, genesis_digest: bytes) -> bytes:
    return LEAF_DOMAIN + GENESIS_TAG + _fixed(store_id, 16, 'store id') + _fixed(genesis_digest, 32, 'genesis digest')


def commit_leaf(store_id: bytes, entry) -> bytes:
    version, base = entry.version, entry.base_version
    if type(version) is not int or type(base) is not int or not 0 <= base < version <= MAX_VERSION \
            or version != base + 1:
        raise CommitLogError('commit versions must be consecutive')
    return (LEAF_DOMAIN + COMMIT_TAG + _fixed(store_id, 16, 'store id') + struct.pack('>QQ', version, base)
            + _fixed(entry.request_id, 16, 'request id') + _fixed(entry.proposal_hash, 32, 'proposal hash')
            + _fixed(entry.digest, 32, 'digest'))


class CommitLog:
    """The tree for one verified snapshot. Immutable after construction."""

    def __init__(self, origin: str, store_id_hex: str, genesis_digest: bytes, entries: Iterable,
                 head_version: int, head_digest: bytes):
        sid = _store_id_bytes(store_id_hex)
        if type(origin) is not str or not origin.endswith('/' + store_id_hex):
            raise CommitLogError('origin is not bound to this store')
        n.check_key_name(origin)
        self.origin, self.store_id = origin, store_id_hex
        self._tree = merkle_log.MerkleLog()
        self._tree.append(genesis_leaf(sid, genesis_digest))
        self._receipts = {}
        last = genesis_digest
        for expected, entry in enumerate(entries, 1):
            if entry.version != expected:
                raise CommitLogError('history is not dense from version 1')
            self._tree.append(commit_leaf(sid, entry))
            self._receipts[entry.request_id] = (entry.version, entry.digest)
            last = entry.digest
        if len(self._receipts) != len(self._tree) - 1:
            raise CommitLogError('request id committed twice')
        if (type(head_version) is not int or head_version != len(self._tree) - 1
                or type(head_digest) is not bytes or not hmac.compare_digest(head_digest, last)):
            raise CommitLogError('head does not end the history')
        self.head_version, self.head_digest = head_version, head_digest
        self.size, self.root = self._tree.checkpoint()

    @classmethod
    def from_engine(cls, engine, origin: str) -> 'CommitLog':
        """Derive the log from one authenticated read of the store (read only)."""
        report, head = engine.verified_history()
        return cls(origin, report['store_id'], bytes.fromhex(report['genesis_digest']), report['history'],
                   head.version, head.digest)

    def checkpoint(self) -> n.Checkpoint:
        return n.Checkpoint(self.origin, self.size, self.root)

    def root_at(self, size: int) -> bytes:
        if type(size) is not int or not 0 <= size <= self.size:
            raise CommitLogError('size outside the log')
        return merkle_log.mth(self._tree.leaves[:size])

    def consistency_proof(self, old_size: int):
        if type(old_size) is not int or not 0 < old_size < self.size:
            raise CommitLogError('consistency proofs need 0 < old size < size')
        return self._tree.consistency_proof(old_size)

    def receipt(self, request_id: bytes) -> Tuple[int, bytes] | None:
        """(version, digest) of the commit of request_id in this log, or None."""
        return self._receipts.get(request_id)
