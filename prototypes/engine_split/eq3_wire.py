"""ADR-003 candidate (prototype): writer RPC framing, leaf of the writer distribution.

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
"""
from __future__ import annotations

from contextlib import closing
import json
import math
import socket
import struct
import time

from eq3_engine import MAX_STORED_STATE

MAGIC = b'EQW1'
HEADER = struct.Struct('>4sB16sI')
STATUS = 1
SET = 2
MAX_REPLY = 2048
MAX_REQUEST = MAX_STORED_STATE
ZERO_REQUEST = bytes(16)
REQUEST_BUDGET = 4          # seconds for header + body of one request, in total (was: per recv)
REPLY_BUDGET = 4            # seconds for writing the reply (unchanged value)
MAX_CLIENT_TIMEOUT = 86400  # seconds; a larger, infinite or NaN client timeout is refused


class WriterError(ValueError):
    pass


class OutcomeUnknown(TimeoutError):
    """A SET frame may have reached the writer, but no complete valid reply came back.

    The write may or may not be committed; this is never a refusal. Recover by asking STATUS
    or by sending the same target again under the SAME request_id (the writer answers a repeat
    from the receipt and does not commit twice), never under a new request id. client_request
    does not retry by itself. A TimeoutError, so callers that caught the old per-recv timeout
    still catch it; deliberately not a WriterError, which callers may read as a refusal."""

    def __init__(self, request_id: bytes):
        super().__init__('SET outcome unknown: ask STATUS or repeat with the same request_id')
        self.request_id = request_id


def _arm(sock, deadline):
    """Give the next socket operation only the time left until the monotonic deadline."""
    remaining = deadline - time.monotonic()
    if not remaining > 0:
        raise TimeoutError('I/O budget exhausted')
    sock.settimeout(remaining)


def read_exact(sock: socket.socket, count: int, *, deadline=None) -> bytes:
    """Exactly `count` bytes. With `deadline` (a time.monotonic() value) the whole read ends by
    then, however the peer fragments the bytes; without it each recv only has the socket's own
    timeout, as before."""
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


def _read_reply(s, deadline):
    size = struct.unpack('>I', read_exact(s, 4, deadline=deadline))[0]
    if size < 2 or size > MAX_REPLY:
        raise WriterError('invalid reply length')

    def unique(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise WriterError('duplicate JSON response')
            d[k] = v
        return d
    data = json.loads(read_exact(s, size, deadline=deadline), object_pairs_hook=unique)
    if type(data) is not dict or type(data.get('ok')) is not bool:
        raise WriterError('invalid reply schema')
    return data


def client_request(socket_path, *, op, request_id=ZERO_REQUEST, target=b'', timeout=5):
    """One call; connect, send and the whole reply end within `timeout` seconds (monotonic).

    For SET, every failure from the moment the frame is handed to the socket raises
    OutcomeUnknown (the writer may have committed). Any other exception means the frame was
    not completely sent, so the writer cannot have read it."""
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
            return _read_reply(s, deadline)
        except Exception as exc:
            if op == SET:
                raise OutcomeUnknown(request_id) from exc
            raise
