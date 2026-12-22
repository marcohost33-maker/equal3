"""Research v0.7.24, adopted from prototypes/witnessed_floor/eq3_witness_floor.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

P0-3 prototype: the witnessed floor, a client of C2SP tlog-witness for the Equal3 commit log.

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
  timestamp inside [sent - max_skew, received + max_skew], where sent and received are the floor's
  clock just before this request and just after its answer. Nothing else counts. The window is
  bound to the request, not to a maximum age: a recorded 200 can only be replayed for max_skew
  seconds (tlog-witness has no challenge, and C2SP advises against extension lines).
- 409 / 422: the status code and the size in a 409 body are not authenticated. A 409 with a
  smaller size only selects the old size of one retry (with a consistency proof). A 409 with a
  larger size, or a 422, makes the floor fetch the witness's latest checkpoint (GET
  /<sha256(origin)>/checkpoint); only a checkpoint signed with this log's key is evidence.
  Anyone on the network can withhold confirmations or replay recorded ones (bounded below);
  nobody without the log key can fake evidence.
- No answer, other statuses, malformed bodies: no confirmation.

Release wait (commit wait): a cosignature states that, as of its timestamp, the checkpoint is the
largest consistent tree the witness has observed (c2sp.org/tlog-cosignature). So an honest witness
makes no cosignature on a smaller checkpoint after it has answered for size n, and each of its
cosignatures on an older checkpoint carries a timestamp of at most (end of the round that
witnessed n) + max_skew. That is a property of the witness implementation, which the floor cannot
check from outside: the timestamp must be taken under the same lock as the state (the lab witness
took it after its COMMIT until the Codex review of 2026-12-07). release() therefore holds the first
reply that names a newly witnessed checkpoint until the floor's clock is past finished + 2 * max_skew. A
request sent after that rejects every such recording as stale, so a joint rollback after an
acknowledgement cannot collect replayed cosignatures. This costs one wait of about 2 * max_skew
seconds per new checkpoint per process.

In memory, each floor also keeps the largest checkpoint it has witnessed and the log-signed evidence
(LARGER, FORK) that any witness ever showed it. A log that is smaller than or contradicts one of them
is held at once without asking anyone, so a witness that showed evidence once cannot be silenced
afterwards. This is a second line, independent of clocks, that a restart clears; it is never
persisted, because a file on the host is in the rollback domain.

All witnesses are asked at the same time, one worker thread each. A round ends when all have
answered, `grace` seconds after the quorum confirmed, or after `round_timeout` seconds; whoever is
missing then counts as NO_ANSWER. So f silent witnesses cost `grace` per round, not a full timeout
each. A worker that is still busy finishes its request and keeps any evidence it brings.

Both the wall clock and the monotonic clock must show the full wait, so a forward step of the wall
clock (NTP) cannot cut it short; a backward step holds the reply.

Assumptions: the floor's clock is correct; an honest witness's timestamps are within max_skew of
it, rounding to whole seconds included (threat model NR-09), and are taken atomically with its state
(above). A clock set back together with the state lets recorded responses count again. Not part
of any research version. Release: NO-GO.
"""
from __future__ import annotations

import hashlib
import http.client
import queue
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Sequence, Tuple

import tlog_note_v0724 as n
from commit_log_v0724 import CommitLog

MAX_RESPONSE = 64 * 1024
MAX_TIMEOUT = 86400     # seconds; a larger, infinite or NaN request timeout is refused
MAX_UNIX_PATH = 107     # sun_path is 108 bytes with the terminating NUL (Linux)
WITNESSED = 'WITNESSED'
ROLLBACK_HOLD = 'WITNESSED_ROLLBACK_HOLD'
FORK_HOLD = 'WITNESSED_FORK_HOLD'
UNWITNESSED_HOLD = 'UNWITNESSED_HOLD'


class FloorConfigError(ValueError):
    pass


class ClockStepped(RuntimeError):
    """The wall clock went back during the release wait; the reply must not leave."""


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
    finished: int = 0      # the floor's clock after the last answer of the round

    def summary(self) -> dict:
        return {'code': self.code, 'size': self.size, 'quorum': self.quorum,
                'confirmations': len(self.confirmations)}


PROCESS = '(this process)'   # outcome name of the in-memory floor


def _seconds(value, low, what):
    if type(value) not in (int, float) or not low <= value <= MAX_TIMEOUT:
        raise FloorConfigError('%s must be a number of seconds up to %d' % (what, MAX_TIMEOUT))
    return value


class _Round:
    """One question to all witnesses; the workers put their outcomes into `answers`."""

    def __init__(self, log: CommitLog, text: bytes, signed: bytes):
        self.log, self.text, self.signed = log, text, signed
        self.answers = queue.SimpleQueue()
        self.closed = False


class WitnessFloor:
    """co_located: names of witnesses that share the host's rollback domain (for example the host's
    own witness). They are faulty by assumption, so faults must be at least their number."""

    def __init__(self, log_signer: n.Signer, witnesses: Sequence[WitnessEndpoint], *, quorum: int, faults: int,
                 max_skew: int, co_located: Sequence[str] = (), clock: Callable[[], int] = lambda: int(time.time()),
                 sleep: Callable[[float], None] = time.sleep, monotonic: Callable[[], float] = time.monotonic,
                 max_attempts: int = 2, round_timeout: float = 3.0, grace: float = 0.5):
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
        co_located = tuple(co_located)
        if len(set(co_located)) != len(co_located) or not set(co_located) <= set(names):
            raise FloorConfigError('co_located names must be distinct names of configured witnesses')
        if faults < len(co_located):
            raise FloorConfigError('%d co-located witnesses roll back with the host; faults must count them'
                                   % len(co_located))
        if type(max_skew) is not int or not 1 <= max_skew <= 3600:
            raise FloorConfigError('max_skew is an integer from 1 to 3600 seconds (timestamps are whole seconds)')
        if type(max_attempts) is not int or max_attempts < 1:
            raise FloorConfigError('max_attempts must be a positive integer')
        self._round_timeout = _seconds(round_timeout, 0.001, 'round_timeout')
        self._grace = _seconds(grace, 0, 'grace')
        self._signer = log_signer
        self.log_verifier = log_signer.verifier
        self.origin = log_signer.name
        self._witnesses = witnesses
        self._quorum, self._faults = quorum, faults
        self._max_skew = max_skew
        self._clock, self._sleep, self._monotonic = clock, sleep, monotonic
        self._max_attempts = max_attempts
        self._hints = {}   # last size a witness confirmed; saves a 409 round trip, never a safety input
        self._high = None       # (size, root): the largest checkpoint this process saw WITNESSED; memory only
        self._evidence_seen = {}   # 'LARGER' / 'FORK' -> (size, root, log-signed note); memory only
        self._mutex = threading.Lock()   # guards _evidence_seen, _next and _working
        self._next, self._working = {}, set()   # per witness: the round to ask about next; busy workers
        self._released = None   # (size, root) of the last checkpoint release() let replies out for

    @property
    def quorum(self) -> int:
        return self._quorum

    def witness(self, log: CommitLog) -> FloorResult:
        """Ask every witness to cosign the log's checkpoint and classify the answers."""
        if not isinstance(log, CommitLog) or log.origin != self.origin:
            raise FloorConfigError('commit log origin differs from the log key name')
        below = self._below_seen(log)
        if below is not None:
            return FloorResult(ROLLBACK_HOLD if below.status == 'LARGER' else FORK_HOLD, self.origin, log.size,
                               log.root, self._quorum, (), (below,), self._clock())
        text = log.checkpoint().text()
        signed = text + b'\n' + self._signer.signature_line(text).encode('utf-8')
        outcomes = self._ask_all(_Round(log, text, signed))
        confirmed = tuple(sorted({o.name for o in outcomes if o.status == 'CONFIRMED'}))
        if any(o.status == 'FORK' for o in outcomes):
            code = FORK_HOLD
        elif any(o.status == 'LARGER' for o in outcomes):
            code = ROLLBACK_HOLD
        elif len(confirmed) >= self._quorum:
            code = WITNESSED
            if self._high is None or log.size >= self._high[0]:
                self._high = (log.size, log.root)
        else:
            code = UNWITNESSED_HOLD
        return FloorResult(code, self.origin, log.size, log.root, self._quorum, confirmed, outcomes, self._clock())

    def _below_seen(self, log: CommitLog) -> WitnessOutcome | None:
        """Compare the log with everything this process knows: its largest witnessed checkpoint and
        the evidence of earlier rounds."""
        with self._mutex:
            seen = list(self._evidence_seen.values())
        if self._high is not None:
            seen.insert(0, (*self._high, None))
        smaller = None
        for size, root, note in seen:
            if log.size < size:
                smaller = smaller or WitnessOutcome(PROCESS, 'LARGER', size, None, 'this process has seen size %d, '
                                                    'local log %d' % (size, log.size), note)
            elif log.root_at(size) != root:
                return WitnessOutcome(PROCESS, 'FORK', size, None, 'local log contradicts the size %d this process '
                                      'has seen' % size, note)
        return smaller

    def _remember(self, outcome: WitnessOutcome, root: bytes) -> WitnessOutcome:
        """Keep the largest LARGER and the first FORK. Only notes signed with the log's key get here."""
        with self._mutex:
            kept = self._evidence_seen.get(outcome.status)
            if kept is None or (outcome.status == 'LARGER' and outcome.size > kept[0]):
                self._evidence_seen[outcome.status] = (outcome.size, root, outcome.evidence)
        return outcome

    def release_at(self, result: FloorResult) -> int:
        """First clock value at which a reply covered by `result` may leave (see the module docstring)."""
        return result.finished + 2 * self._max_skew + 1

    def release(self, result: FloorResult) -> int:
        """Wait, once per newly witnessed checkpoint, until replies covered by it may leave.
        Returns the seconds asked of sleep(). The wait must pass on both clocks: a wall clock that
        steps forward does not shorten it. One that steps back raises ClockStepped, because waiting
        for it to catch up could block the writer for hours."""
        if not isinstance(result, FloorResult) or result.code != WITNESSED or result.origin != self.origin:
            raise FloorConfigError('only a WITNESSED result of this floor can release a reply')
        if self._released == (result.size, result.root):
            return 0
        wait = 2 * self._max_skew + 1
        deadline, elapsed_at, asked = self.release_at(result), self._monotonic() + wait, 0
        while (left := max(deadline - self._clock(), elapsed_at - self._monotonic())) > 0:
            if left > wait:
                raise ClockStepped('the wall clock went back during the release wait')
            self._sleep(left)
            asked += left
        self._released = (result.size, result.root)
        return asked

    # --- one round ------------------------------------------------------------------------------

    def _ask_all(self, round_: _Round) -> Tuple[WitnessOutcome, ...]:
        """One outcome per witness, in the configured order. Real time, not the injected clocks:
        this bounds how long the writer waits, nothing about freshness."""
        deadline = time.monotonic() + self._round_timeout
        for endpoint in self._witnesses:
            self._post(endpoint, round_)
        answered, confirmed = {}, 0
        while len(answered) < len(self._witnesses):
            try:
                outcome = round_.answers.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                break
            answered[outcome.name] = outcome
            confirmed += outcome.status == 'CONFIRMED'
            if outcome.status == 'CONFIRMED' and confirmed == self._quorum:
                deadline = min(deadline, time.monotonic() + self._grace)
        round_.closed = True
        return tuple(answered.get(w.verifier.name) or WitnessOutcome(
            w.verifier.name, 'NO_ANSWER', None, None, 'no answer within the round') for w in self._witnesses)

    def _post(self, endpoint: WitnessEndpoint, round_: _Round):
        """Hand the round to the witness's worker. A busy worker takes only the latest round, so
        there is never more than one thread per witness."""
        name = endpoint.verifier.name
        with self._mutex:
            self._next[name] = round_
            if name in self._working:
                return
            self._working.add(name)
        try:
            threading.Thread(target=self._work, args=(endpoint,), daemon=True).start()
        except BaseException:
            with self._mutex:
                self._working.discard(name)
            raise

    def _work(self, endpoint: WitnessEndpoint):
        name = endpoint.verifier.name
        while True:
            with self._mutex:
                round_ = self._next.pop(name, None)
                if round_ is None:
                    self._working.discard(name)
                    return
            if round_.closed:
                continue
            try:
                outcome = self._ask(endpoint, round_.log, round_.text, round_.signed)
            except Exception as exc:   # a defect here must not look like silence for ever
                outcome = WitnessOutcome(name, 'NO_ANSWER', None, None, 'worker failed: ' + type(exc).__name__)
            round_.answers.put(outcome)

    # --- one witness ----------------------------------------------------------------------------

    def _ask(self, endpoint: WitnessEndpoint, log: CommitLog, text: bytes, signed: bytes) -> WitnessOutcome:
        name = endpoint.verifier.name
        old = min(self._hints.get(name, log.size), log.size)
        for _ in range(self._max_attempts):
            proof = [] if old in (0, log.size) else log.consistency_proof(old)
            sent = self._clock()
            try:
                status, body = endpoint.transport.add_checkpoint(build_request(old, proof, signed))
            except Exception as exc:   # unreachable, timeout, broken transport: no confirmation
                return WitnessOutcome(name, 'NO_ANSWER', None, None, type(exc).__name__)
            if type(status) is not int or type(body) is not bytes or len(body) > MAX_RESPONSE:
                return WitnessOutcome(name, 'REFUSED', None, None, 'malformed response')
            if status == 200:
                outcome = self._cosigned(endpoint, text, body, sent)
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

    def _cosigned(self, endpoint: WitnessEndpoint, text: bytes, body: bytes, sent: int) -> WitnessOutcome:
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
        received = self._clock()
        low, high = sent - self._max_skew, received + self._max_skew
        fresh = [t for t in stamps if low <= t <= high]
        if not fresh:
            return WitnessOutcome(name, 'STALE', None, max(stamps), 'outside [%d, %d]' % (low, high))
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
            return self._remember(WitnessOutcome(
                name, 'LARGER', checkpoint.size, None, '%s; log-signed size %d > local %d, %s'
                % (why, checkpoint.size, log.size, cosigned), data), checkpoint.root)
        if checkpoint.root != log.root_at(checkpoint.size):
            return self._remember(WitnessOutcome(
                name, 'FORK', checkpoint.size, None, '%s; log-signed root at size %d differs, %s'
                % (why, checkpoint.size, cosigned), data), checkpoint.root)
        return WitnessOutcome(name, 'BEHIND', checkpoint.size, None, '%s; consistent checkpoint of size %d, %s'
                              % (why, checkpoint.size, cosigned))


class HttpTransport:
    """tlog-witness over HTTP(S): POST <base>/add-checkpoint, GET <base>/<sha256(origin)>/checkpoint.

    `timeout` is a budget for the whole request on the monotonic clock, name lookup and connect
    included (finding EQ3-R7-02, cross-family review 2026-12-08). Three things keep it:
    - An answer that is complete after the deadline is dropped, whatever happened before.
    - A timer shuts down every socket of the request (the TLS socket too) at the deadline, so a
      witness that drips bytes is cut off in the TLS handshake, the headers or the body, also after
      http.client has handed the socket over to the response (`Connection: close`, close-delimited
      bodies). The transport opens the connection itself for that reason. The timer only ends the
      waiting; the first rule does not depend on when its thread runs.
    - getaddrinfo() has no timeout, so it runs in its own daemon thread. A lookup that hangs is
      abandoned at the deadline and keeps its one thread; until it returns, further requests of
      this transport fail at once. The addresses found share the remaining time evenly.
    `unix_socket` is the path of a local relay that forwards the byte stream to the witness (for
    example systemd-socket-proxyd). The OS policy of ADR-003 item 3 gives the writer no network
    (PrivateNetwork=yes, AF_UNIX only), so under it a relay is the only way out. The transport then
    makes no name lookup and no TCP connection; `base_url` still names the witness for the Host
    header and, for https, for the certificate check, which stays end to end. The relay is trusted
    with availability only: it can withhold and replay answers like the network can.
    `context` (https only)
    replaces the default TLS context, for example to pin a witness's CA. One connection per request
    (`Connection: close`); tlog-witness recommends keep-alive, which this prototype skips.
    """

    def __init__(self, base_url: str, *, timeout: float = 5.0, context: ssl.SSLContext | None = None,
                 unix_socket: str | None = None):
        if type(timeout) not in (int, float) or not 0 < timeout <= MAX_TIMEOUT:
            raise FloorConfigError('timeout must be a number of seconds in (0, %d]' % MAX_TIMEOUT)
        url = urllib.parse.urlsplit(base_url)
        if url.scheme not in ('http', 'https') or not url.hostname or url.query or url.fragment:
            raise FloorConfigError('witness URL must be http(s)://host[:port][/prefix]')
        self._host = url.hostname
        self._port = url.port or (443 if url.scheme == 'https' else 80)
        self._prefix = url.path.rstrip('/')
        self._timeout = timeout
        self._lookup, self._lookup_lock = None, threading.Lock()   # the last name lookup's thread
        if unix_socket is not None and (type(unix_socket) is not str or not unix_socket.startswith('/')
                                        or '\x00' in unix_socket or len(unix_socket.encode('utf-8', 'surrogateescape')) > MAX_UNIX_PATH):
            raise FloorConfigError('the relay socket must be an absolute path of at most %d bytes' % MAX_UNIX_PATH)
        self._relay = unix_socket
        self._tls = None
        if url.scheme == 'https':
            self._tls = context
            if context is None:
                self._tls = ssl.create_default_context()
                self._tls.set_alpn_protocols(['http/1.1'])

    def _addresses(self, left: Callable[[], float]) -> list:
        """The (address, port) pairs of the witness, within the time left."""
        try:
            found = socket.getaddrinfo(self._host, self._port, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST)
            return [entry[4][:2] for entry in found]     # a literal address: no lookup, cannot block
        except socket.gaierror:
            pass
        answer = []

        def look_up():
            try:
                answer.append(socket.getaddrinfo(self._host, self._port, type=socket.SOCK_STREAM))
            except Exception as exc:   # handed to the request that asked
                answer.append(exc)
        with self._lookup_lock:
            if self._lookup is not None and self._lookup.is_alive():
                raise TimeoutError('an earlier lookup of the witness name still hangs')
            thread = threading.Thread(target=look_up, daemon=True)
            thread.start()
            self._lookup = thread
        thread.join(left())
        if not answer:
            raise TimeoutError('witness name lookup exceeded the request budget')
        if isinstance(answer[0], Exception):
            raise answer[0]
        return [entry[4][:2] for entry in answer[0]]

    def _connect(self, left: Callable[[], float]) -> socket.socket:
        if self._relay is not None:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.settimeout(left())
                sock.connect(self._relay)
            except BaseException:
                sock.close()
                raise
            return sock
        addresses = self._addresses(left)
        error = OSError('the witness name has no address')
        for i, address in enumerate(addresses):
            try:
                return socket.create_connection(address, left() / (len(addresses) - i))
            except OSError as exc:     # the next address may answer; TimeoutError is an OSError
                error = exc
        raise error

    def _request(self, method: str, path: str, body: bytes | None = None) -> Tuple[int, bytes]:
        deadline = time.monotonic() + self._timeout
        held, lock, expired = [], threading.Lock(), threading.Event()

        def late():
            return TimeoutError('witness request exceeded %.1f s' % self._timeout)

        def left():
            remaining = deadline - time.monotonic()
            if expired.is_set() or not remaining > 0:
                raise late()
            return remaining

        def cut(sock):
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)   # also under TLS: the fd, not the session
            except OSError:
                pass

        def hold(sock):
            with lock:
                held.append(sock)
            if expired.is_set():      # appeared after the deadline: cut at once
                cut(sock)
            return sock

        def expire():
            expired.set()
            with lock:
                sockets = list(held)
            for sock in sockets:
                cut(sock)

        cls = http.client.HTTPSConnection if self._tls is not None else http.client.HTTPConnection
        conn, response = cls(self._host, self._port, timeout=self._timeout), None
        timer = threading.Timer(self._timeout, expire)
        timer.daemon = True
        timer.start()
        try:
            sock = hold(self._connect(left))
            sock.settimeout(left())
            if self._tls is not None:
                sock = hold(self._tls.wrap_socket(sock, server_hostname=self._host, do_handshake_on_connect=False))
                sock.do_handshake()
            left()
            conn.sock = sock
            headers = {'Connection': 'close'}
            if body is not None:
                headers['Content-Type'] = 'text/plain; charset=utf-8'
            conn.request(method, self._prefix + path, body=body, headers=headers)
            response = conn.getresponse()
            data = response.read(MAX_RESPONSE + 1)
            left()                    # complete, but too late: dropped, also if the timer has not run yet
            return response.status, data
        except Exception:
            left()                    # past the deadline every error is the deadline's
            raise
        finally:
            timer.cancel()
            if response is not None:
                response.close()
            conn.close()
            for sock in held:
                sock.close()

    def add_checkpoint(self, body: bytes) -> Tuple[int, bytes]:
        return self._request('POST', '/add-checkpoint', body)

    def checkpoint(self, origin: str) -> Tuple[int, bytes]:
        return self._request('GET', '/%s/checkpoint' % hashlib.sha256(origin.encode('utf-8')).hexdigest())
