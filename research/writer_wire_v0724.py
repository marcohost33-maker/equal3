"""Research v0.7.24, adopted from prototypes/engine_split/eq3_wire.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

ADR-003 candidate (prototype): writer RPC framing, leaf of the writer distribution.

Copied from research/writer_service_v0714.py (v0.7.22): frame constants, WriterError, the
bounded reader, request parsing, the JSON reply and client_request. In the research tree
anchored_writer_v0715 imports these constants from the service module; as a leaf they let the
service import the anchored writer without a cycle. Release: NO-GO.

One change against the research copy (finding EQ3-RPC-01, cross-family review 2026-12-03): a
socket timeout bounds each recv, not the request, so a peer that sends one byte just before
every timeout could hold a server slot or a client call indefinitely. The limits are now total
budgets on the monotonic clock, independent of how the peer fragments the bytes:
  - server: header and body of one request together within REQUEST_BUDGET; the reply is then
    written under REPLY_BUDGET (sendall, a total since Python 3.5), as before;
  - client: connect, send and the whole reply within one `timeout`, which must be a number of
    seconds in (0, 86400];
  - a SET whose frame may have reached the writer and that got no valid reply raises
    OutcomeUnknown, never an error that reads as "refused" or "not committed".
The wire format is unchanged; read_exact without a deadline behaves as before.

Second change (finding EQ3-R7-01, cross-family review 2026-12-08): the client checked only that a
reply is a JSON object with a boolean `ok`. check_reply() now holds it to the writer's contract:
  - a SET success names this request id, SHA-256 of this target, a version >= 1 and
    already_committed, and nothing else; a STATUS success names version, digest and size;
  - a SET HOLD names this request id. The service answers an unbound {'ok': false, 'error': 'HOLD'}
    for any exception, also for one raised after the commit, so for a SET it is OutcomeUnknown;
  - replies are strict ASCII JSON without constants, floats or duplicate keys.
A bound HOLD is not proof that nothing was committed (EXTERNAL_REVIEW_REQUIRED says the opposite).
These checks bind a reply to the request; they do not authenticate the writer. That is the
socket's job (root-provisioned path, peer UID), and a writer that lies consistently passes.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import math
import re
import socket
import struct
import time

from state_engine_v0724 import MAX_STORED_STATE

MAGIC = b'EQW1'
HEADER = struct.Struct('>4sB16sI')
STATUS = 1
SET = 2
MAX_REPLY = 2048
MAX_REQUEST = MAX_STORED_STATE
ZERO_REQUEST = bytes(16)
REQUEST_BUDGET = 4          # seconds for header + body of one request, in total (was: per recv)
REPLY_BUDGET = 4            # seconds for writing the reply (unchanged value)
DEFAULT_CLIENT_TIMEOUT = 30  # seconds
MAX_CLIENT_TIMEOUT = 86400  # seconds; a larger, infinite or NaN client timeout is refused
MAX_VERSION = (1 << 63) - 1  # versions are SQLite integers
HEX_DIGEST = re.compile(r'[0-9a-f]{64}')
STATUS_RECEIPT = frozenset(('ok', 'version', 'digest', 'bytes'))
SET_RECEIPT = frozenset(('ok', 'version', 'digest', 'request_id', 'already_committed'))


class WriterError(ValueError):
    pass


class OutcomeUnknown(TimeoutError):
    """A SET frame may have reached the writer, but no complete valid reply came back.

    The write may or may not be committed, or may still be waiting in the writer and commit later;
    this is never a refusal. Recover by sending the same target again under the SAME request_id (the
    writer answers a repeat from the receipt and does not commit twice), never under a new request
    id. STATUS does not settle it: an old version may only mean "not yet". client_request
    does not retry by itself. A TimeoutError, so callers that caught the old per-recv timeout
    still catch it; deliberately not a WriterError, which callers may read as a refusal."""

    def __init__(self, request_id: bytes):
        super().__init__('SET outcome unknown: repeat with the same request_id')
        self.request_id = request_id


def _check_deadline(deadline):
    """Seconds left until the monotonic deadline; TimeoutError if there are none."""
    remaining = deadline - time.monotonic()
    if not remaining > 0:
        raise TimeoutError('I/O budget exhausted')
    return remaining


def _arm(sock, deadline):
    """Give the next socket operation only the time left until the monotonic deadline."""
    sock.settimeout(_check_deadline(deadline))


def read_exact(sock: socket.socket, count: int, *, deadline=None) -> bytes:
    """Exactly `count` bytes. With `deadline` (a time.monotonic() value) the whole read ends by
    then, however the peer fragments the bytes, or raises TimeoutError, also when the last recv
    returned late; without it each recv only has the socket's own timeout, as before."""
    if deadline is not None and (type(deadline) not in (int, float) or not math.isfinite(deadline)):
        raise WriterError('deadline must be a finite time.monotonic() value')
    result = bytearray()
    while len(result) < count:
        if deadline is not None:
            _arm(sock, deadline)
        part = sock.recv(min(65536, count-len(result)))
        if not part:
            raise WriterError('incomplete frame')
        result.extend(part)
    if deadline is not None:
        _check_deadline(deadline)
    return bytes(result)


def json_reply(sock, payload):
    b = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    if len(b) > MAX_REPLY:
        raise WriterError('internal response too large')
    sock.sendall(struct.pack('>I', len(b)) + b)


def read_request(sock):
    """Header and body of one request within REQUEST_BUDGET seconds in total (one monotonic
    deadline for both reads). Afterwards, also on error, the socket timeout is REPLY_BUDGET,
    which bounds json_reply's sendall as a whole."""
    deadline = time.monotonic() + REQUEST_BUDGET
    try:
        magic, op, rid, n = HEADER.unpack(read_exact(sock, HEADER.size, deadline=deadline))
        if magic != MAGIC or op not in (STATUS, SET):
            raise WriterError('invalid request type')
        if op == STATUS and (n or rid != ZERO_REQUEST):
            raise WriterError('noncanonical status frame')
        if op == SET and (rid == ZERO_REQUEST or n > MAX_REQUEST):
            raise WriterError('invalid set frame or excessive state')
        return op, rid, read_exact(sock, n, deadline=deadline)
    finally:
        sock.settimeout(REPLY_BUDGET)


def _unique(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise WriterError('duplicate JSON response')
        d[k] = v
    return d


def _not_in_protocol(literal):
    raise WriterError('JSON response with a constant or a float')


def _read_reply(s, deadline):
    size = struct.unpack('>I', read_exact(s, 4, deadline=deadline))[0]
    if size < 2 or size > MAX_REPLY:
        raise WriterError('invalid reply length')
    raw = read_exact(s, size, deadline=deadline)
    try:
        # decoded here, because json.loads(bytes) would also accept UTF-8, UTF-16 and UTF-32
        data = json.loads(raw.decode('ascii'), object_pairs_hook=_unique,
                          parse_constant=_not_in_protocol, parse_float=_not_in_protocol)
    except WriterError:
        raise
    except (ValueError, RecursionError) as exc:
        raise WriterError('reply is not strict JSON') from exc
    if type(data) is not dict or type(data.get('ok')) is not bool:
        raise WriterError('invalid reply schema')
    return data


def _is_version(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX_VERSION


def _is_digest(value):
    return type(value) is str and HEX_DIGEST.fullmatch(value) is not None


def _check_success(data, op, request_id, target):
    if op == SET:
        if (data.keys() != SET_RECEIPT or data['request_id'] != request_id.hex()
                or data['digest'] != hashlib.sha256(target).hexdigest()
                or data['already_committed'] is not True or not _is_version(data['version'], 1)):
            raise WriterError('SET success is no receipt for this request and target')
    elif (data.keys() != STATUS_RECEIPT or not _is_version(data['version']) or not _is_digest(data['digest'])
            or type(data['bytes']) is not int or not 0 <= data['bytes'] <= MAX_REQUEST):
        raise WriterError('invalid STATUS receipt')


def _check_hold(data, op, request_id):
    """The reasons are closed, the assessment codes and further fields are not: a wrapping core
    (the witnessed writer) adds its own, and a HOLD never grants anything."""
    reason = data.get('error')
    if reason not in ('HOLD', 'EXTERNAL_REVIEW_REQUIRED') or 'already_committed' in data:
        raise WriterError('invalid HOLD reason')
    if op == SET and 'request_id' not in data:
        raise WriterError('SET HOLD is not bound to this request')
    if data.get('request_id', request_id.hex()) != request_id.hex():
        raise WriterError('HOLD names another request')
    if op == STATUS and data == {'ok': False, 'error': 'HOLD'}:
        return                      # the service's answer to an exception; a STATUS changes nothing
    code = data.get('assessment')
    if type(code) is not str or not code or not _is_version(data.get('anchored_version')):
        raise WriterError('invalid HOLD metadata')
    if reason == 'EXTERNAL_REVIEW_REQUIRED' and (op != SET or code != 'COMMITTED_PENDING_HOLD'):
        raise WriterError('invalid pending-review reply')


def check_reply(data, op, request_id, target):
    """Return `data` if it is a reply to exactly this request (EQ3-R7-01), else raise WriterError."""
    if data['ok']:
        _check_success(data, op, request_id, target)
    else:
        _check_hold(data, op, request_id)
    return data


def client_request(socket_path, *, op, request_id=ZERO_REQUEST, target=b'', timeout=DEFAULT_CLIENT_TIMEOUT):
    """One call; connect, send and the whole reply end within `timeout` seconds (monotonic).

    For SET, every failure from the moment the frame is handed to the socket raises
    OutcomeUnknown (the writer may have committed). Any other exception means the frame was
    not completely sent, so the writer cannot have read it. A returned dict has passed
    check_reply(). OutcomeUnknown can repeat: a request id already bound to another target is
    answered with an unbound HOLD every time, so retry a bounded number of times, then stop and have
    it reviewed.

    The default timeout leaves room for a witnessed writer: queue, floor round and release wait
    (2 * max_skew + 1 seconds) all happen before the reply. Pass more for a larger max_skew."""
    if type(request_id) is not bytes or len(request_id) != 16:
        raise WriterError('bad request_id')
    if op not in (SET, STATUS) or type(target) is not bytes or len(target) > MAX_REQUEST:
        raise WriterError('bad request')
    if op == STATUS and (target or request_id != ZERO_REQUEST):
        raise WriterError('noncanonical status request')
    if op == SET and request_id == ZERO_REQUEST:
        raise WriterError('SET requires nonzero stable request ID')
    if type(timeout) not in (int, float) or not 0 < timeout <= MAX_CLIENT_TIMEOUT:
        raise WriterError('timeout must be a number of seconds in (0, %d]' % MAX_CLIENT_TIMEOUT)
    deadline = time.monotonic() + timeout
    frame = HEADER.pack(MAGIC, op, request_id, len(target)) + target
    with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as s:
        _arm(s, deadline)
        s.connect(str(socket_path))
        _arm(s, deadline)
        try:
            s.sendall(frame)
            reply = check_reply(_read_reply(s, deadline), op, request_id, target)
            _check_deadline(deadline)       # an answer that is checked too late is no answer
            return reply
        except Exception as exc:
            if op == SET:
                raise OutcomeUnknown(request_id) from exc
            raise
