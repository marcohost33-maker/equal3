"""P0-3 prototype: the witnessed floor, a client of C2SP tlog-witness for the Equal3 commit log.

Before the writer serves a read or accepts a write, it asks every configured witness to cosign
the current checkpoint of its commit log (`add-checkpoint`, c2sp.org/tlog-witness). The floor
holds unless

- at least `quorum` distinct witnesses return a valid, fresh cosignature on exactly this
  checkpoint, and
- no witness presents a checkpoint, signed with this log's key, that is larger than the local log
  (local rollback) or that the local log contradicts (fork).

Quorum bound (dissemination quorums, Malkhi and Reiter 1998): with N witnesses of which up to f
may be faulty or rolled back together with the host, a rolled-back state can collect at most
(N - q) lagging honest confirmations plus f faulty ones. It stays below q exactly when
2q > N + f. Liveness with f silent witnesses needs q <= N - f. Both together need N >= 3f + 1.
The constructor refuses any configuration outside these bounds.

What a response proves:
- 200: the body must carry a cosignature of this witness's key over this checkpoint text, with a
  timestamp inside [now - max_age, now + max_future] of the floor's clock. Nothing else counts.
- 409 / 422: the status code and the size in a 409 body are not authenticated. A 409 with a
  smaller size only selects the old size of one retry (with a consistency proof). A 409 with a
  larger size, or a 422, makes the floor fetch the witness's latest checkpoint (GET
  /<sha256(origin)>/checkpoint); only a checkpoint signed with this log's key is evidence.
  Anyone on the network can withhold confirmations; nobody without the log key can fake evidence.
- No answer, other statuses, malformed bodies: no confirmation.

Freshness depends on the floor's clock (threat model NR-09): a clock set back together with the
state lets a recorded response count again. Not part of any research version. Release: NO-GO.
"""
from __future__ import annotations

import hashlib
import http.client
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Sequence, Tuple

import note as n
from eq3_commit_log import CommitLog

MAX_RESPONSE = 64 * 1024
WITNESSED = 'WITNESSED'
ROLLBACK_HOLD = 'WITNESSED_ROLLBACK_HOLD'
FORK_HOLD = 'WITNESSED_FORK_HOLD'
UNWITNESSED_HOLD = 'UNWITNESSED_HOLD'


class FloorConfigError(ValueError):
    pass


def quorum_is_safe(witnesses: int, quorum: int, faults: int) -> bool:
    """2q > N + f (a rolled-back state cannot reach q) and q <= N - f (f silent witnesses cannot block)."""
    if any(type(v) is not int for v in (witnesses, quorum, faults)):
        return False
    return witnesses >= 1 and quorum >= 1 and faults >= 0 and 2 * quorum > witnesses + faults \
        and quorum <= witnesses - faults


def build_request(old: int, proof: Sequence[bytes], signed_note: bytes) -> bytes:
    """add-checkpoint request body (tlog-witness): old size, proof lines, empty line, signed note."""
    lines = ['old %d' % old] + [n.b64encode(p) for p in proof]
    return ('\n'.join(lines) + '\n\n').encode('ascii') + signed_note


def parse_size_body(body: bytes) -> int | None:
    """text/x.tlog.size of a 409: one ASCII decimal and a newline, else None."""
    try:
        text = body.decode('ascii')
    except UnicodeDecodeError:
        return None
    if not text.endswith('\n') or '\n' in text[:-1]:
        return None
    try:
        return n.parse_decimal(text[:-1])
    except n.NoteError:
        return None


@dataclass(frozen=True)
class WitnessEndpoint:
    """A witness's cosignature key (type 0x04) and a transport with
    add_checkpoint(body) -> (status, bytes) and checkpoint(origin) -> (status, bytes)."""
    verifier: n.Verifier
    transport: object


@dataclass(frozen=True)
class WitnessOutcome:
    name: str
    status: str            # CONFIRMED, STALE, INVALID_COSIGNATURE, LARGER, FORK, BEHIND, NO_ANSWER,
                           # REFUSED, UNVERIFIED_CLAIM
    size: int | None       # authenticated size of the witness's checkpoint, when known
    timestamp: int | None  # cosignature time (CONFIRMED / STALE)
    detail: str
    evidence: bytes | None = None   # the log-signed note behind LARGER / FORK


@dataclass(frozen=True)
class FloorResult:
    code: str
    origin: str
    size: int
    root: bytes
    quorum: int
    confirmations: Tuple[str, ...]
    outcomes: Tuple[WitnessOutcome, ...]

    def summary(self) -> dict:
        return {'code': self.code, 'size': self.size, 'quorum': self.quorum,
                'confirmations': len(self.confirmations)}


class WitnessFloor:
    def __init__(self, log_signer: n.Signer, witnesses: Sequence[WitnessEndpoint], *, quorum: int, faults: int,
                 max_age: int, max_future: int = 0, clock: Callable[[], int] = lambda: int(time.time()),
                 max_attempts: int = 2):
        if not isinstance(log_signer, n.Signer) or log_signer.sig_type != n.TYPE_ED25519:
            raise FloorConfigError('the log signs its checkpoints with an Ed25519 log key (type 0x01)')
        witnesses = tuple(witnesses)
        if any(not isinstance(w, WitnessEndpoint) or not isinstance(w.verifier, n.Verifier)
               or w.verifier.sig_type != n.TYPE_COSIGNATURE_V1 for w in witnesses):
            raise FloorConfigError('every witness needs an Ed25519 cosignature key (type 0x04)')
        names = [w.verifier.name for w in witnesses]
        keys = [w.verifier.public_key for w in witnesses] + [log_signer.verifier.public_key]
        if len(set(names)) != len(names) or len(set(keys)) != len(keys) or log_signer.name in names:
            raise FloorConfigError('witness names and keys must be distinct, and differ from the log key')
        if not quorum_is_safe(len(witnesses), quorum, faults):
            raise FloorConfigError('quorum %r with %d witnesses and %r faults violates 2q > N + f or q <= N - f'
                                   % (quorum, len(witnesses), faults))
        for value in (max_age, max_future):
            if type(value) is not int or not 0 <= value <= n.MAX_U63:
                raise FloorConfigError('max_age and max_future are non-negative integers (seconds)')
        if type(max_attempts) is not int or max_attempts < 1:
            raise FloorConfigError('max_attempts must be a positive integer')
        self._signer = log_signer
        self.log_verifier = log_signer.verifier
        self.origin = log_signer.name
        self._witnesses = witnesses
        self._quorum, self._faults = quorum, faults
        self._max_age, self._max_future = max_age, max_future
        self._clock = clock
        self._max_attempts = max_attempts
        self._hints = {}   # last size a witness confirmed; saves a 409 round trip, never a safety input

    @property
    def quorum(self) -> int:
        return self._quorum

    def witness(self, log: CommitLog) -> FloorResult:
        """Ask every witness to cosign the log's checkpoint and classify the answers."""
        if not isinstance(log, CommitLog) or log.origin != self.origin:
            raise FloorConfigError('commit log origin differs from the log key name')
        text = log.checkpoint().text()
        signed = text + b'\n' + self._signer.signature_line(text).encode('utf-8')
        outcomes = tuple(self._ask(w, log, text, signed) for w in self._witnesses)
        confirmed = tuple(sorted({o.name for o in outcomes if o.status == 'CONFIRMED'}))
        if any(o.status == 'FORK' for o in outcomes):
            code = FORK_HOLD
        elif any(o.status == 'LARGER' for o in outcomes):
            code = ROLLBACK_HOLD
        elif len(confirmed) >= self._quorum:
            code = WITNESSED
        else:
            code = UNWITNESSED_HOLD
        return FloorResult(code, self.origin, log.size, log.root, self._quorum, confirmed, outcomes)

    # --- one witness ----------------------------------------------------------------------------

    def _ask(self, endpoint: WitnessEndpoint, log: CommitLog, text: bytes, signed: bytes) -> WitnessOutcome:
        name = endpoint.verifier.name
        old = min(self._hints.get(name, log.size), log.size)
        for _ in range(self._max_attempts):
            proof = [] if old in (0, log.size) else log.consistency_proof(old)
            try:
                status, body = endpoint.transport.add_checkpoint(build_request(old, proof, signed))
            except Exception as exc:   # unreachable, timeout, broken transport: no confirmation
                return WitnessOutcome(name, 'NO_ANSWER', None, None, type(exc).__name__)
            if type(status) is not int or type(body) is not bytes or len(body) > MAX_RESPONSE:
                return WitnessOutcome(name, 'REFUSED', None, None, 'malformed response')
            if status == 200:
                outcome = self._cosigned(endpoint, text, body)
                if outcome.status == 'CONFIRMED':
                    self._hints[name] = log.size
                return outcome
            if status == 409:
                claimed = parse_size_body(body)
                if claimed is None:
                    return WitnessOutcome(name, 'REFUSED', None, None, 'malformed 409 body')
                if claimed > log.size:
                    return self._evidence(endpoint, log, '409 claims size %d' % claimed)
                if claimed == old:
                    return WitnessOutcome(name, 'REFUSED', None, None, '409 repeats the old size')
                old = claimed
                continue
            if status == 422:
                return self._evidence(endpoint, log, '422')
            return WitnessOutcome(name, 'REFUSED', None, None, 'status %d' % status)
        return WitnessOutcome(name, 'REFUSED', None, None, 'no agreement on the old size')

    def _cosigned(self, endpoint: WitnessEndpoint, text: bytes, body: bytes) -> WitnessOutcome:
        name, verifier = endpoint.verifier.name, endpoint.verifier
        try:
            lines = body.decode('utf-8').split('\n')
            if lines[-1] != '' or len(lines) < 2:
                raise n.NoteError('cosignature lines must end with a newline')
            stamps = []
            for line in lines[:-1]:
                sig = n.parse_signature_line(line)
                if (sig.name, sig.key_id) == (verifier.name, verifier.key_id):
                    stamps.append(verifier.verify(text, sig.payload)['timestamp'])
        except Exception as exc:   # UnicodeDecodeError, NoteError, InvalidSignature
            return WitnessOutcome(name, 'INVALID_COSIGNATURE', None, None, type(exc).__name__)
        if not stamps:
            return WitnessOutcome(name, 'INVALID_COSIGNATURE', None, None, 'no cosignature from this witness')
        now = self._clock()
        fresh = [t for t in stamps if now - self._max_age <= t <= now + self._max_future]
        if not fresh:
            return WitnessOutcome(name, 'STALE', None, max(stamps), 'outside [%d, %d]' % (
                now - self._max_age, now + self._max_future))
        return WitnessOutcome(name, 'CONFIRMED', None, max(fresh), 'cosigned')

    def _evidence(self, endpoint: WitnessEndpoint, log: CommitLog, why: str) -> WitnessOutcome:
        """Fetch the witness's latest checkpoint; only a note signed with this log's key is evidence."""
        name = endpoint.verifier.name
        try:
            status, data = endpoint.transport.checkpoint(self.origin)
        except Exception as exc:
            return WitnessOutcome(name, 'UNVERIFIED_CLAIM', None, None, '%s; no checkpoint (%s)' % (
                why, type(exc).__name__))
        if status != 200 or type(data) is not bytes or len(data) > MAX_RESPONSE:
            return WitnessOutcome(name, 'UNVERIFIED_CLAIM', None, None, '%s; checkpoint status %r' % (why, status))
        try:
            parsed = n.parse_note(data)
            checkpoint = n.parse_checkpoint_text(parsed.text)
            verified = n.verify_note_signatures(parsed, [self.log_verifier, endpoint.verifier])
        except Exception as exc:
            return WitnessOutcome(name, 'UNVERIFIED_CLAIM', None, None, '%s; checkpoint does not verify (%s)' % (
                why, type(exc).__name__))
        if checkpoint.origin != self.origin or self.log_verifier not in {v for v, _ in verified}:
            return WitnessOutcome(name, 'UNVERIFIED_CLAIM', None, None, '%s; checkpoint not signed by this log' % why)
        cosigned = 'cosigned' if endpoint.verifier in {v for v, _ in verified} else 'not cosigned'
        if checkpoint.size > log.size:
            return WitnessOutcome(name, 'LARGER', checkpoint.size, None, '%s; log-signed size %d > local %d, %s'
                                  % (why, checkpoint.size, log.size, cosigned), data)
        if checkpoint.root != log.root_at(checkpoint.size):
            return WitnessOutcome(name, 'FORK', checkpoint.size, None, '%s; log-signed root at size %d differs, %s'
                                  % (why, checkpoint.size, cosigned), data)
        return WitnessOutcome(name, 'BEHIND', checkpoint.size, None, '%s; consistent checkpoint of size %d, %s'
                              % (why, checkpoint.size, cosigned))


class HttpTransport:
    """tlog-witness over HTTP(S): POST <base>/add-checkpoint, GET <base>/<sha256(origin)>/checkpoint."""

    def __init__(self, base_url: str, *, timeout: float = 5.0):
        url = urllib.parse.urlsplit(base_url)
        if url.scheme not in ('http', 'https') or not url.hostname or url.query or url.fragment:
            raise FloorConfigError('witness URL must be http(s)://host[:port][/prefix]')
        self._scheme, self._host, self._port = url.scheme, url.hostname, url.port
        self._prefix = url.path.rstrip('/')
        self._timeout = timeout

    def _request(self, method: str, path: str, body: bytes | None = None) -> Tuple[int, bytes]:
        cls = http.client.HTTPSConnection if self._scheme == 'https' else http.client.HTTPConnection
        conn = cls(self._host, self._port, timeout=self._timeout)
        try:
            headers = {'Connection': 'close'}
            if body is not None:
                headers['Content-Type'] = 'text/plain; charset=utf-8'
            conn.request(method, self._prefix + path, body=body, headers=headers)
            response = conn.getresponse()
            data = response.read(MAX_RESPONSE + 1)
            return response.status, data
        finally:
            conn.close()

    def add_checkpoint(self, body: bytes) -> Tuple[int, bytes]:
        return self._request('POST', '/add-checkpoint', body)

    def checkpoint(self, origin: str) -> Tuple[int, bytes]:
        return self._request('GET', '/%s/checkpoint' % hashlib.sha256(origin.encode('utf-8')).hexdigest())
