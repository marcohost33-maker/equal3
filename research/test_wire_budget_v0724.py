"""Research v0.7.24, adopted from prototypes/engine_split/test_wire_budget.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

EQ3-RPC-01: the writer RPC limits are total budgets, not timeouts per socket operation.

Run from the repository root:
    python -B -W error::ResourceWarning -m unittest -v prototypes/engine_split/test_wire_budget.py

Invariant under test: every server request (header + body) and every client call (connect + send
+ reply) ends after a fixed budget on the monotonic clock, however the peer fragments the bytes;
a client SET that fails after its frame may have reached the writer is reported as
OutcomeUnknown, never as an error that reads as "refused" or "not committed".

DeadlineTests   the seven cases of the cross-family candidate (GPT, 2026-12-03, review bundle
                SHA-256 65d301db...136a), bodies unchanged except that test_valid_client_response
                now answers with a valid STATUS receipt (EQ3-R7-01); a shim gives socket.AF_UNIX on
                Windows, where the client is only driven through a patched socket constructor
Model           own cases on the same model clock: outcome classification, timeout bounds,
                read_exact compatibility, reply budget after an error
RealSocket      slow peers on real sockets (socketpair; AF_UNIX listener on Linux only): one
                byte every 0.5 s must end at the budget, a slow but valid frame and an 8 MiB
                body must pass

Only writer_wire_v0724 (a leaf) is imported, so this module also runs where test_engine_split cannot
(no AF_UNIX socketserver, e.g. Windows). Release: NO-GO.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import writer_wire_v0724 as wire  # noqa: E402

HAVE_AF_UNIX = hasattr(socket, 'AF_UNIX') and sys.platform != 'win32'


@contextmanager
def unix_shim():
    """client_request names socket.AF_UNIX; Windows has none. The constructor is patched in
    every test that uses this, so the value is never handed to the operating system."""
    with patch.object(wire.socket, 'AF_UNIX', getattr(socket, 'AF_UNIX', 1), create=True):
        yield


# ---- the cross-family candidate's model and seven cases (bodies as delivered) --------------

class Clock:
    now = 0.0

    def monotonic(self):
        return self.now


class SocketModel:
    def __init__(self, clock, data, delay, chunk=1):
        self.clock, self.data, self.delay, self.chunk = clock, data, delay, chunk
        self.timeout = None
        self.sent = b''

    def settimeout(self, value):
        self.timeout = value

    def recv(self, count):
        if self.timeout is not None and self.delay >= self.timeout:
            self.clock.now += self.timeout
            raise TimeoutError('socket timeout')
        self.clock.now += self.delay
        n = min(count, self.chunk)
        part, self.data = self.data[:n], self.data[n:]
        return part

    def connect(self, address):
        self.clock.now += self.delay

    def sendall(self, data):
        self.sent += data
        self.clock.now += self.delay

    def close(self):
        pass


# valid receipts (EQ3-R7-01 refuses anything less); REPLY below stays the short frame whose length
# the slow-peer timings are built on, and is only used where the budget ends the call first
STATUS_REPLY = json.dumps({'ok': True, 'version': 0, 'digest': hashlib.sha256(b'').hexdigest(), 'bytes': 0}).encode()
SET_REPLY = json.dumps({'ok': True, 'version': 1, 'digest': hashlib.sha256(b'new').hexdigest(),
                        'request_id': '31' * 16, 'already_committed': True}).encode()


class DeadlineTests(unittest.TestCase):
    def test_fragmented_header_cannot_exceed_budget(self):
        clock = Clock()
        frame = wire.HEADER.pack(wire.MAGIC, wire.STATUS, wire.ZERO_REQUEST, 0)
        sock = SocketModel(clock, frame, 0.25)
        with patch('time.monotonic', clock.monotonic):
            with self.assertRaises(TimeoutError):
                wire.read_request(sock)
        self.assertLessEqual(clock.now, 4.0)

    def test_header_and_body_share_budget(self):
        clock = Clock()
        frame = wire.HEADER.pack(wire.MAGIC, wire.SET, b'x'*16, 5) + b'hello'
        sock = SocketModel(clock, frame, 0.15)
        with patch('time.monotonic', clock.monotonic):
            with self.assertRaises(TimeoutError):
                wire.read_request(sock)
        self.assertLessEqual(clock.now, 4.0)

    def test_valid_fragmented_request(self):
        clock = Clock()
        frame = wire.HEADER.pack(wire.MAGIC, wire.SET, b'x'*16, 5) + b'hello'
        sock = SocketModel(clock, frame, 0.03)
        with patch('time.monotonic', clock.monotonic):
            self.assertEqual(wire.read_request(sock), (wire.SET, b'x'*16, b'hello'))
        self.assertEqual(sock.timeout, 4)

    def test_client_connect_send_and_response_share_budget(self):
        clock = Clock()
        data = b'{"ok":true}'
        sock = SocketModel(clock, struct.pack('>I', len(data))+data, 0.2)
        with unix_shim(), patch('time.monotonic', clock.monotonic), patch.object(wire.socket, 'socket', return_value=sock):
            with self.assertRaises(TimeoutError):
                wire.client_request('unused', op=wire.STATUS, timeout=1)
        self.assertLessEqual(clock.now, 1.0)

    def test_valid_client_response(self):
        clock = Clock()
        data = STATUS_REPLY
        sock = SocketModel(clock, struct.pack('>I', len(data))+data, 0.01, chunk=64)
        with unix_shim(), patch('time.monotonic', clock.monotonic), patch.object(wire.socket, 'socket', return_value=sock):
            self.assertEqual(wire.client_request('unused', op=wire.STATUS, timeout=1), json.loads(STATUS_REPLY))

    def test_real_socket_read_timeout(self):
        left, right = socket.socketpair()
        with left, right:
            with self.assertRaises(TimeoutError):
                wire.read_exact(left, 1, deadline=time.monotonic() + 0.03)

    def test_invalid_client_timeout(self):
        for invalid in (True, None, 0, -1, math.nan, math.inf, 10**1000, 86401):
            with self.subTest(invalid=invalid):
                with unix_shim(), patch.object(wire.socket, 'socket', side_effect=AssertionError('invalid timeout reached socket construction')) as constructor:
                    with self.assertRaises(wire.WriterError):
                        wire.client_request('unused', op=wire.STATUS, timeout=invalid)
                    constructor.assert_not_called()


# ---- own cases on the model clock -----------------------------------------------------------

REPLY = b'{"ok":true}'
RID = b'\x31' * 16


def raised(fn, *args, **kw):
    """The exception fn raised, or None. The own cases assert on it, so a wrong exception type
    fails as an assertion of this test instead of escaping as an unrelated error."""
    try:
        fn(*args, **kw)
    except Exception as exc:  # noqa: BLE001
        return exc
    return None


class SocketConstructed(Exception):
    pass


class RecordingModel(SocketModel):
    """Also records every timeout handed to the socket and refuses a connect when asked."""

    def __init__(self, *args, refuse_connect=False, **kw):
        super().__init__(*args, **kw)
        self.timeouts = []
        self.refuse_connect = refuse_connect
        self.recv_calls = 0

    def settimeout(self, value):
        self.timeouts.append(value)
        super().settimeout(value)

    def recv(self, count):
        self.recv_calls += 1
        return super().recv(count)

    def connect(self, address):
        if self.refuse_connect:
            raise ConnectionRefusedError('model: no listener')
        super().connect(address)


class Model(unittest.TestCase):
    def call(self, sock, clock, **kw):
        with unix_shim(), patch('time.monotonic', clock.monotonic), \
                patch.object(wire.socket, 'socket', return_value=sock):
            return wire.client_request('unused', **kw)

    def test_imports_from_this_tree(self):
        self.assertEqual(Path(wire.__file__).resolve().parent, HERE)

    def set_call(self, sock, clock):
        return raised(self.call, sock, clock, op=wire.SET, request_id=RID, target=b'new', timeout=1)

    def test_set_timeout_is_outcome_unknown(self):
        clock = Clock()
        sock = RecordingModel(clock, struct.pack('>I', len(REPLY)) + REPLY, 0.2)
        exc = self.set_call(sock, clock)
        self.assertIsInstance(exc, wire.OutcomeUnknown, repr(exc))
        self.assertIsInstance(exc, TimeoutError)
        self.assertNotIsInstance(exc, wire.WriterError)
        self.assertEqual(exc.request_id, RID)
        self.assertIsInstance(exc.__cause__, TimeoutError)
        self.assertEqual(sock.sent, wire.HEADER.pack(wire.MAGIC, wire.SET, RID, 3) + b'new')
        self.assertLessEqual(clock.now, 1.0)

    def test_set_eof_after_send_is_outcome_unknown(self):
        clock = Clock()
        sock = RecordingModel(clock, b'', 0.01)      # the writer closes without a reply
        exc = self.set_call(sock, clock)
        self.assertIsInstance(exc, wire.OutcomeUnknown, repr(exc))
        self.assertIsInstance(exc.__cause__, wire.WriterError)

    def test_set_invalid_reply_is_outcome_unknown(self):
        clock = Clock()
        sock = RecordingModel(clock, struct.pack('>I', 1) + b'x', 0.01)
        exc = self.set_call(sock, clock)
        self.assertIsInstance(exc, wire.OutcomeUnknown, repr(exc))
        self.assertIn('invalid reply length', str(exc.__cause__))

    def test_set_refused_connect_is_not_outcome_unknown(self):
        """Nothing was sent, so the writer cannot have committed: a plain error is truthful."""
        clock = Clock()
        sock = RecordingModel(clock, b'', 0.01, refuse_connect=True)
        exc = self.set_call(sock, clock)
        self.assertIsInstance(exc, ConnectionRefusedError, repr(exc))
        self.assertNotIsInstance(exc, wire.OutcomeUnknown)
        self.assertEqual(sock.sent, b'')

    def test_status_timeout_is_a_plain_timeout(self):
        clock = Clock()
        sock = RecordingModel(clock, struct.pack('>I', len(REPLY)) + REPLY, 0.2)
        exc = raised(self.call, sock, clock, op=wire.STATUS, timeout=1)
        self.assertIsInstance(exc, TimeoutError, repr(exc))
        self.assertNotIsInstance(exc, wire.OutcomeUnknown)

    def test_set_valid_reply_is_returned(self):
        clock = Clock()
        sock = RecordingModel(clock, struct.pack('>I', len(SET_REPLY)) + SET_REPLY, 0.01, chunk=64)
        self.assertEqual(self.call(sock, clock, op=wire.SET, request_id=RID, target=b'new', timeout=1),
                         json.loads(SET_REPLY))

    def refused_before_socket(self, timeout):
        with unix_shim(), patch.object(wire.socket, 'socket', side_effect=SocketConstructed) as c:
            exc = raised(wire.client_request, 'unused', op=wire.STATUS, timeout=timeout)
        self.assertIsInstance(exc, wire.WriterError, repr(exc))
        self.assertRegex(str(exc), r'timeout must be .* \(0, 86400\]')
        c.assert_not_called()

    def test_nan_timeout_refused_before_socket(self):
        self.refused_before_socket(math.nan)

    def test_more_invalid_timeouts(self):
        for invalid in (0.0, -0.0, -math.inf, 86400.0001, 86400 + 1e-9 * 86400, '5', b'5',
                        -(10**1000), 1j):
            with self.subTest(invalid=invalid):
                self.refused_before_socket(invalid)

    def test_timeout_86400_accepted(self):
        for valid in (86400, 86400.0):
            with self.subTest(valid=valid):
                clock = Clock()
                sock = RecordingModel(clock, struct.pack('>I', len(STATUS_REPLY)) + STATUS_REPLY, 0.01)
                try:
                    got = self.call(sock, clock, op=wire.STATUS, timeout=valid)
                except wire.WriterError as exc:
                    self.fail('timeout %r refused: %s' % (valid, exc))
                self.assertEqual(got, json.loads(STATUS_REPLY))
                self.assertTrue(sock.timeouts)
                self.assertTrue(all(0 < t <= 86400 for t in sock.timeouts), sock.timeouts)

    def test_small_timeout_accepted(self):
        clock = Clock()
        sock = RecordingModel(clock, struct.pack('>I', len(STATUS_REPLY)) + STATUS_REPLY, 0.001)
        self.assertEqual(self.call(sock, clock, op=wire.STATUS, timeout=0.5), json.loads(STATUS_REPLY))

    def test_read_exact_without_deadline_keeps_old_behaviour(self):
        clock = Clock()
        sock = RecordingModel(clock, b'abcdef', 10.0)     # 60 s on the model clock: no budget
        with patch('time.monotonic', clock.monotonic):
            self.assertEqual(wire.read_exact(sock, 6), b'abcdef')
        self.assertEqual(sock.timeouts, [])

    def test_read_exact_refuses_a_bad_deadline(self):
        for bad in (math.nan, math.inf, -math.inf, True, '1', b'1'):
            with self.subTest(bad=bad):
                sock = RecordingModel(Clock(), b'abc', 0.0)
                exc = raised(wire.read_exact, sock, 3, deadline=bad)
                self.assertIsInstance(exc, wire.WriterError, repr(exc))
                self.assertEqual(sock.recv_calls, 0)

    def test_read_exact_expired_deadline_raises_before_recv(self):
        clock = Clock(); clock.now = 10.0
        sock = RecordingModel(clock, b'abc', 0.0)
        with patch('time.monotonic', clock.monotonic):
            exc = raised(wire.read_exact, sock, 3, deadline=10.0)
        self.assertIsInstance(exc, TimeoutError, repr(exc))
        self.assertEqual(sock.recv_calls, 0)

    def test_read_request_restores_the_reply_budget_after_an_error(self):
        clock = Clock()
        sock = RecordingModel(clock, b'XXXX' + bytes(21), 0.01)
        with patch('time.monotonic', clock.monotonic):
            exc = raised(wire.read_request, sock)
        self.assertIsInstance(exc, wire.WriterError, repr(exc))
        self.assertEqual(sock.timeout, wire.REPLY_BUDGET)

    def test_budgets_are_the_documented_values(self):
        self.assertEqual((wire.REQUEST_BUDGET, wire.REPLY_BUDGET, wire.MAX_CLIENT_TIMEOUT), (4, 4, 86400))


# ---- real sockets ---------------------------------------------------------------------------

INTERVAL = 0.5      # seconds between two pieces of a slow peer
GIVE_UP = 8.0       # a slow peer stops and closes after this, so a broken reader cannot hang


class Trickle(threading.Thread):
    """Send `pieces` one every INTERVAL seconds, then close; stops early when told to."""

    def __init__(self, sock, pieces, interval=INTERVAL, read_first=0):
        super().__init__(daemon=True)
        self.sock, self.pieces, self.interval, self.read_first = sock, pieces, interval, read_first
        self.stop = threading.Event()
        self.error = None

    def run(self):
        start = time.monotonic()
        try:
            if self.read_first:
                self.sock.settimeout(GIVE_UP)
                wire.read_exact(self.sock, self.read_first)
            for piece in self.pieces:
                if self.stop.is_set() or time.monotonic() - start > GIVE_UP:
                    break
                self.sock.sendall(piece)
                if self.stop.wait(self.interval):
                    break
        except (OSError, ValueError) as exc:     # the reader may close first
            self.error = exc
        finally:
            self.sock.close()

    def finish(self):
        self.stop.set()
        self.join(GIVE_UP + 2)


def single_bytes(data):
    return [data[i:i+1] for i in range(len(data))]


class _Connected(socket.socket):
    """One end of a socketpair, already connected; connect() is a no-op."""

    def connect(self, address):
        pass


class RealSocket(unittest.TestCase):
    TOLERANCE = 1.0     # scheduler and timer slack on a loaded runner

    def serve_request(self, pieces):
        server, peer = socket.socketpair()
        sender = Trickle(peer, pieces)
        with server:
            sender.start()
            start = time.monotonic()
            try:
                result = wire.read_request(server)
                return result, time.monotonic() - start, server.gettimeout()
            finally:
                sender.finish()

    def test_slow_loris_header_ends_at_the_budget(self):
        frame = wire.HEADER.pack(wire.MAGIC, wire.SET, RID, 20) + b'x' * 20   # 22.5 s at 0.5 s/byte
        start = time.monotonic()
        exc = raised(self.serve_request, single_bytes(frame))
        elapsed = time.monotonic() - start
        self.assertIsInstance(exc, TimeoutError, '%r after %.2f s' % (exc, elapsed))
        self.assertGreaterEqual(elapsed, wire.REQUEST_BUDGET - 0.25)
        self.assertLess(elapsed, wire.REQUEST_BUDGET + self.TOLERANCE)

    def test_slow_body_after_a_slow_header_shares_one_budget(self):
        header = wire.HEADER.pack(wire.MAGIC, wire.SET, RID, 20)
        pieces = [header[i:i+5] for i in range(0, len(header), 5)] + single_bytes(b'y' * 20)
        start = time.monotonic()
        exc = raised(self.serve_request, pieces)   # header complete after about 2 s
        elapsed = time.monotonic() - start
        self.assertIsInstance(exc, TimeoutError, '%r after %.2f s' % (exc, elapsed))
        self.assertLess(elapsed, wire.REQUEST_BUDGET + self.TOLERANCE)

    def test_slow_but_valid_request_within_the_budget_passes(self):
        header = wire.HEADER.pack(wire.MAGIC, wire.SET, RID, 5)
        pieces = [header[i:i+5] for i in range(0, len(header), 5)] + [b'hello']
        sender_interval = 0.3                     # about 1.5 s in total
        server, peer = socket.socketpair()
        sender = Trickle(peer, pieces, interval=sender_interval)
        with server:
            sender.start()
            try:
                self.assertEqual(wire.read_request(server), (wire.SET, RID, b'hello'))
                self.assertEqual(server.gettimeout(), wire.REPLY_BUDGET)
            finally:
                sender.finish()

    def test_largest_body_passes_within_the_budget(self):
        body = bytes(range(256)) * (wire.MAX_REQUEST // 256)
        self.assertEqual(len(body), wire.MAX_REQUEST)
        (op, rid, got), elapsed, after = self.serve_request(
            [wire.HEADER.pack(wire.MAGIC, wire.SET, RID, len(body)) + body])
        self.assertEqual((op, rid, got == body), (wire.SET, RID, True))
        self.assertLess(elapsed, wire.REQUEST_BUDGET)
        self.assertEqual(after, wire.REPLY_BUDGET)

    def client_against_slow_reply(self, op, **kw):
        """client_request on a real socket whose peer reads the request and then sends the
        reply one byte every 0.5 s (7.5 s for the whole reply)."""
        client_end, server_end = socket.socketpair()
        frame_len = wire.HEADER.size + len(kw.get('target', b''))
        replier = Trickle(server_end, single_bytes(struct.pack('>I', len(REPLY)) + REPLY),
                          read_first=frame_len)
        conn = _Connected(fileno=client_end.detach())
        replier.start()
        start = time.monotonic()
        try:
            with unix_shim(), patch.object(wire.socket, 'socket', return_value=conn):
                wire.client_request('unused', op=op, timeout=2, **kw)
        finally:
            elapsed = time.monotonic() - start
            conn.close()
            replier.finish()
        return elapsed

    def test_client_slow_reply_to_set_ends_at_the_budget_as_outcome_unknown(self):
        start = time.monotonic()
        exc = raised(self.client_against_slow_reply, wire.SET, request_id=RID, target=b'new')
        elapsed = time.monotonic() - start
        self.assertIsInstance(exc, wire.OutcomeUnknown, '%r after %.2f s' % (exc, elapsed))
        self.assertEqual(exc.request_id, RID)
        self.assertGreaterEqual(elapsed, 2 - 0.25)
        self.assertLess(elapsed, 2 + self.TOLERANCE)

    def test_client_slow_reply_to_status_ends_at_the_budget(self):
        start = time.monotonic()
        exc = raised(self.client_against_slow_reply, wire.STATUS)
        elapsed = time.monotonic() - start
        self.assertIsInstance(exc, TimeoutError, '%r after %.2f s' % (exc, elapsed))
        self.assertNotIsInstance(exc, wire.OutcomeUnknown)
        self.assertLess(elapsed, 2 + self.TOLERANCE)

    def test_client_send_to_a_peer_that_never_reads_ends_at_the_budget(self):
        """The largest SET to a peer that neither reads nor replies: send and reply wait share the
        one budget, and the outcome is unknown (bytes may have reached the writer)."""
        client_end, silent_end = socket.socketpair()
        conn = _Connected(fileno=client_end.detach())
        with silent_end:
            start = time.monotonic()
            with unix_shim(), patch.object(wire.socket, 'socket', return_value=conn):
                exc = raised(wire.client_request, 'unused', op=wire.SET, request_id=RID,
                             target=b'z' * wire.MAX_REQUEST, timeout=1)
            elapsed = time.monotonic() - start
            conn.close()
        self.assertIsInstance(exc, wire.OutcomeUnknown, '%r after %.2f s' % (exc, elapsed))
        self.assertLess(elapsed, 1 + self.TOLERANCE)

    @unittest.skipUnless(HAVE_AF_UNIX, 'needs an AF_UNIX listener (Linux)')
    def test_client_against_a_real_unix_listener(self):
        """connect + send + reply over a bound AF_UNIX socket; the listener trickles the reply."""
        with tempfile.TemporaryDirectory(prefix='eq3b-') as d:
            path = os.path.join(d, 's')
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            with listener:
                listener.bind(path); listener.listen(1)
                box = {}

                def accept_and_trickle():
                    listener.settimeout(GIVE_UP)
                    try:
                        conn, _ = listener.accept()
                    except OSError as exc:
                        box['error'] = exc
                        return
                    t = Trickle(conn, single_bytes(struct.pack('>I', len(REPLY)) + REPLY),
                                read_first=wire.HEADER.size + 3)
                    box['t'] = t
                    t.run()
                acceptor = threading.Thread(target=accept_and_trickle, daemon=True)
                acceptor.start()
                start = time.monotonic()
                try:
                    exc = raised(wire.client_request, path, op=wire.SET, request_id=RID,
                                 target=b'new', timeout=2)
                    elapsed = time.monotonic() - start
                    self.assertIsInstance(exc, wire.OutcomeUnknown, '%r after %.2f s' % (exc, elapsed))
                    self.assertLess(elapsed, 2 + self.TOLERANCE)
                finally:
                    if 't' in box:
                        box['t'].stop.set()
                    acceptor.join(GIVE_UP + 2)


if __name__ == '__main__':
    unittest.main()
