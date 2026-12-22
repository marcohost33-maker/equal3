"""Research v0.7.24, adopted from prototypes/engine_split/test_wire_receipt.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

EQ3-R7-01: the client accepts a writer reply only if it is a receipt for this very request.

Run from the repository root:
    python -B -W error::ResourceWarning -m unittest -v prototypes/engine_split/test_wire_receipt.py

Finding (cross-family review R7, 2026-12-08, issue #8): client_request checked only that the reply
is a JSON object with a boolean `ok`. A SET "success" for another request, another target or no
version at all was returned as success. Invariant under test: a SET returns a dict only when that
dict names this request id (and, on success, SHA-256 of this target); every other answer after the
frame was sent is OutcomeUnknown. A STATUS answer outside the contract is a WriterError.

Success     the closed success contract, field by field
Hold        a HOLD must be bound to the request; its vocabulary stays open
Json        strict JSON: ASCII, no constants, no floats, no duplicate keys
Budget      a last recv or a validation that ends past the deadline is not a success
RealWriter  every reply of the real anchored writer service passes the check over a real AF_UNIX
            listener (compatibility), and an unbound HOLD of the service is OutcomeUnknown

The first four classes need only writer_wire_v0724. Keys are synthetic. Release: NO-GO.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import eq3_anchor_lab as lab  # noqa: E402
import anchored_writer_v0724 as writer  # noqa: E402
import commit_coordinator_v0724 as coord  # noqa: E402
import state_engine_v0724 as engine_mod  # noqa: E402
import eq3_provision as provision  # noqa: E402
import writer_wire_v0724 as wire  # noqa: E402
import writer_service_v0724 as service  # noqa: E402

RID = b'\x31' * 16
OTHER = b'\x32' * 16
TARGET = b'candidate'
DIGEST = hashlib.sha256(TARGET).hexdigest()
SET_OK = {'ok': True, 'version': 1, 'digest': DIGEST, 'request_id': RID.hex(), 'already_committed': True}
STATUS_OK = {'ok': True, 'version': 0, 'digest': hashlib.sha256(b'').hexdigest(), 'bytes': 0}
PENDING = {'ok': False, 'error': 'EXTERNAL_REVIEW_REQUIRED', 'assessment': 'COMMITTED_PENDING_HOLD',
           'anchored_version': 0, 'request_id': RID.hex()}
HELD = {'ok': False, 'error': 'HOLD', 'assessment': 'DIVERGENCE_HOLD', 'anchored_version': 3,
        'request_id': RID.hex()}


def without(d, *keys):
    return {k: v for k, v in d.items() if k not in keys}


def encode(payload):
    return payload if type(payload) is bytes else json.dumps(payload).encode()


class _Connected(socket.socket):
    def connect(self, address):
        pass


class Reply(unittest.TestCase):
    """client_request over a real socketpair whose peer answers with a fixed frame."""

    def ask(self, payload, op=wire.SET, *, target=TARGET):
        body = encode(payload)
        client_end, server_end = socket.socketpair()
        conn = _Connected(fileno=client_end.detach())
        with server_end, conn, patch.object(wire.socket, 'socket', return_value=conn):
            server_end.sendall(struct.pack('>I', len(body)) + body)   # fits the socket buffer
            kw = dict(request_id=RID, target=target) if op == wire.SET else {}
            return wire.client_request('unused', op=op, timeout=5, **kw)

    def outcome(self, payload, op=wire.SET, **kw):
        """The returned dict, or the exception. Assertions name what happened instead of erroring."""
        try:
            return self.ask(payload, op, **kw)
        except Exception as exc:  # noqa: BLE001
            return exc

    def assertUnknown(self, cases, **kw):
        for name, payload in cases.items():
            with self.subTest(case=name):
                got = self.outcome(payload, **kw)
                self.assertIsInstance(got, wire.OutcomeUnknown, repr(got))
                self.assertEqual(got.request_id, RID)
                self.assertIsInstance(got.__cause__, wire.WriterError, repr(got.__cause__))

    def assertRefusedStatus(self, cases):
        for name, payload in cases.items():
            with self.subTest(case=name):
                got = self.outcome(payload, wire.STATUS)
                self.assertIsInstance(got, wire.WriterError, repr(got))
                self.assertNotIsInstance(got, wire.OutcomeUnknown)

    def assertReturned(self, payload, op=wire.SET, **kw):
        self.assertEqual(self.outcome(payload, op, **kw), payload)


class Success(Reply):
    def test_the_receipts_of_the_contract_are_returned(self):
        self.assertReturned(SET_OK)
        self.assertReturned({**SET_OK, 'version': 2**63 - 1})
        self.assertReturned({**SET_OK, 'digest': hashlib.sha256(b'').hexdigest()}, target=b'')
        self.assertReturned(STATUS_OK, wire.STATUS)
        self.assertReturned({**STATUS_OK, 'version': 2**63 - 1, 'bytes': wire.MAX_REQUEST}, wire.STATUS)

    def test_set_success_binds_the_request_id(self):
        self.assertUnknown({'missing': without(SET_OK, 'request_id'), 'other': {**SET_OK, 'request_id': OTHER.hex()},
                            'null': {**SET_OK, 'request_id': None}, 'zero': {**SET_OK, 'request_id': '00' * 16}})

    def test_set_success_binds_the_target(self):
        self.assertUnknown({'missing': without(SET_OK, 'digest'), 'other': {**SET_OK, 'digest': '00' * 32},
                            'upper': {**SET_OK, 'digest': DIGEST.upper()}, 'null': {**SET_OK, 'digest': None}})

    def test_set_success_names_a_committed_version(self):
        self.assertUnknown({'missing': without(SET_OK, 'version'), 'bool': {**SET_OK, 'version': True},
                            'zero': {**SET_OK, 'version': 0}, 'negative': {**SET_OK, 'version': -1},
                            'string': {**SET_OK, 'version': '1'}, 'null': {**SET_OK, 'version': None},
                            'beyond SQLite': {**SET_OK, 'version': 2**63}})

    def test_set_success_says_committed(self):
        self.assertUnknown({'missing': without(SET_OK, 'already_committed'),
                            'false': {**SET_OK, 'already_committed': False}, 'one': {**SET_OK, 'already_committed': 1}})

    def test_a_status_receipt_is_no_set_receipt_and_vice_versa(self):
        self.assertUnknown({'status': STATUS_OK, 'bare': {'ok': True}, 'both': {**STATUS_OK, **SET_OK}})
        self.assertRefusedStatus({'set': SET_OK, 'bare': {'ok': True}, 'both': {**STATUS_OK, **SET_OK}})

    def test_a_contradictory_success_is_refused(self):
        self.assertUnknown({'error': {**SET_OK, 'error': 'HOLD'}, 'assessment': {**SET_OK, 'assessment': 'FORK_HOLD'}})
        self.assertRefusedStatus({'error': {**STATUS_OK, 'error': 'HOLD'}})

    def test_status_success_fields(self):
        cases = {}
        for field, bad in (('version', (None, True, -1, '0', 2**63)), ('bytes', (None, True, -1, '0', wire.MAX_REQUEST + 1)),
                           ('digest', (None, 'x', 'A' * 64, 'a' * 63, 'a' * 64 + '\n', 7))):
            cases['no ' + field] = without(STATUS_OK, field)
            for value in bad:
                cases['%s=%r' % (field, value)] = {**STATUS_OK, field: value}
        self.assertRefusedStatus(cases)


class Hold(Reply):
    def test_bound_holds_are_returned(self):
        self.assertReturned(PENDING)
        self.assertReturned(HELD)
        # the anchor refused prepare: the state is still MATCH, and the writer says HOLD
        self.assertReturned({**HELD, 'assessment': 'MATCH'})

    def test_the_hold_vocabulary_is_open(self):
        """The witnessed writer adds codes and a summary; a HOLD never grants anything."""
        extra = {'code': 'UNWITNESSED_HOLD', 'size': 4, 'quorum': 3, 'confirmations': 1}
        self.assertReturned({**HELD, 'assessment': 'UNWITNESSED_HOLD', 'witness_floor': extra})
        self.assertReturned({**without(HELD, 'request_id'), 'request_id': '00' * 16, 'witness_floor': extra}, wire.STATUS)

    def test_status_holds_are_returned(self):
        self.assertReturned({'ok': False, 'error': 'HOLD'}, wire.STATUS)
        self.assertReturned(without(HELD, 'request_id'), wire.STATUS)

    def test_an_unbound_set_hold_is_outcome_unknown(self):
        """The service answers {'ok': false, 'error': 'HOLD'} for any exception, also one raised
        after the commit; it is no statement about this request."""
        self.assertUnknown({'generic': {'ok': False, 'error': 'HOLD'}, 'no error': {'ok': False},
                            'no id': without(HELD, 'request_id'), 'other id': {**HELD, 'request_id': OTHER.hex()},
                            'pending, other id': {**PENDING, 'request_id': OTHER.hex()},
                            'id only': {'ok': False, 'error': 'HOLD', 'request_id': RID.hex()}})

    def test_malformed_holds(self):
        bad = {'unknown reason': {**HELD, 'error': 'COMMITTED'}, 'no reason': without(HELD, 'error'),
               'no code': without(HELD, 'assessment'), 'empty code': {**HELD, 'assessment': ''},
               'code type': {**HELD, 'assessment': 1}, 'no version': without(HELD, 'anchored_version'),
               'bool version': {**HELD, 'anchored_version': True}, 'negative version': {**HELD, 'anchored_version': -1},
               'committed': {**HELD, 'already_committed': True}}
        self.assertUnknown(bad)
        self.assertRefusedStatus({k: {f: v for f, v in d.items() if f != 'request_id'} for k, d in bad.items()})
        self.assertRefusedStatus({'someone\'s id': HELD})

    def test_pending_review_needs_the_pending_assessment(self):
        self.assertUnknown({'match': {**PENDING, 'assessment': 'MATCH'}, 'none': without(PENDING, 'assessment')})
        self.assertRefusedStatus({'status': without(PENDING, 'request_id')})


class Json(Reply):
    def bad_replies(self, success, held):
        success, held = json.dumps(success)[:-1], json.dumps(held)[:-1]
        cases = {
            'NaN': held + ', "x": NaN}', 'Infinity': held + ', "x": Infinity}', '-Infinity': held + ', "x": -Infinity}',
            # json turns an overflowing literal into inf without calling parse_constant
            'float overflow': held + ', "x": 1e999}', 'float': held + ', "x": 1.0}',
            'duplicate': success + ', "ok": true}', 'nested duplicate': held + ', "x": {"a": 1, "a": 2}}',
            'array': '[]', 'string': '"ok"', 'no json': 'xx', 'trailing': success + '}x', 'ok=1': '{"ok": 1}',
            'raw UTF-8': held + ', "x": "\u00e9"}'}
        cases = {k: v.encode() for k, v in cases.items()}
        cases['UTF-16'] = (success + '}').encode('utf-16')   # json.loads(bytes) would detect and accept it
        return cases

    def test_a_set_reply_that_is_not_strict_json_is_outcome_unknown(self):
        self.assertUnknown(self.bad_replies(SET_OK, HELD))

    def test_a_parser_recursion_error_is_a_classified_error(self):
        # 2048 bytes of '[' stay below CPython 3.13's C limit; other builds and versions differ
        with patch.object(wire.json, 'loads', side_effect=RecursionError('model')):
            self.assertUnknown({'set': SET_OK})
            self.assertRefusedStatus({'status': STATUS_OK})

    def test_a_status_reply_that_is_not_strict_json_is_refused(self):
        self.assertRefusedStatus(self.bad_replies(STATUS_OK, without(HELD, 'request_id')))


class Clock:
    now = 0.0

    def monotonic(self):
        return self.now


class TimedSocket:
    """Serves one frame; the clock advances by delays[i] during the i-th recv."""

    armed, seen = None, ()       # the socket timeout now, and at each recv

    def __init__(self, clock, payload, delays):
        body = encode(payload)
        self.clock, self.data, self.delays = clock, struct.pack('>I', len(body)) + body, list(delays)

    def settimeout(self, value):
        self.armed = value

    def connect(self, address):
        pass

    def sendall(self, data):
        pass

    def close(self):
        pass

    def recv(self, count):
        self.seen = (*self.seen, self.armed)
        self.clock.now += self.delays.pop(0) if self.delays else 0.0
        part, self.data = self.data[:count], self.data[count:]
        return part


class Budget(unittest.TestCase):
    """The socket timeout fires late or never here, as after a suspended or starved client."""

    def ask(self, clock, sock, op):
        kw = dict(request_id=RID, target=TARGET) if op == wire.SET else {}
        with patch('time.monotonic', clock.monotonic), patch.object(wire.socket, 'socket', return_value=sock):
            try:
                return wire.client_request('unused', op=op, timeout=1, **kw)
            except Exception as exc:  # noqa: BLE001
                return exc

    def test_a_last_recv_past_the_deadline_is_no_success(self):
        for finish in (1.0, 1.5):
            for op, payload in ((wire.SET, SET_OK), (wire.STATUS, STATUS_OK)):
                with self.subTest(finish=finish, op=op):
                    clock = Clock()
                    got = self.ask(clock, TimedSocket(clock, payload, [0.0, finish]), op)
                    self.assertIsInstance(got, TimeoutError, repr(got))
                    self.assertEqual(isinstance(got, wire.OutcomeUnknown), op == wire.SET)

    def test_a_last_recv_within_the_deadline_is_returned(self):
        clock = Clock()
        self.assertEqual(self.ask(clock, TimedSocket(clock, SET_OK, [0.5, 0.25]), wire.SET), SET_OK)

    def test_every_recv_may_wait_only_for_the_time_left(self):
        # one recv for the length, one for the body; the send already used nothing on this clock
        clock = Clock()
        sock = TimedSocket(clock, STATUS_OK, [0.75, 0.125])
        self.assertEqual(self.ask(clock, sock, wire.STATUS), STATUS_OK)
        self.assertEqual(sock.seen, (1.0, 0.25))

    def test_the_default_timeout_outlasts_a_witnessed_writer(self):
        # queue, floor round and release wait with max_skew = 2 come before the reply; 5 s did not
        default = inspect.signature(wire.client_request).parameters['timeout'].default
        self.assertGreaterEqual(default, 10 + 3 + 5)

    def test_an_unknown_outcome_does_not_send_the_caller_to_status(self):
        # the SET may still wait in the writer: an old version in STATUS is no proof that it is lost
        self.assertNotIn('STATUS', str(wire.OutcomeUnknown(RID)))

    def test_a_check_that_ends_past_the_deadline_is_no_success(self):
        clock, real = Clock(), json.loads

        def slow(*args, **kw):
            clock.now += 2.0
            return real(*args, **kw)
        with patch.object(wire.json, 'loads', slow):
            got = self.ask(clock, TimedSocket(clock, STATUS_OK, []), wire.STATUS)
        self.assertIsInstance(got, TimeoutError, repr(got))

    def test_read_exact_past_the_deadline_with_nothing_left_to_read(self):
        clock = Clock(); clock.now = 2.0
        with patch('time.monotonic', clock.monotonic):
            with self.assertRaises(TimeoutError):
                wire.read_exact(TimedSocket(clock, b'', []), 0, deadline=1.0)


class RealWriter(unittest.TestCase):
    KEY = b'K' * 32
    REVIEWER = b'Test-only reviewer key 32+ bytes!!'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='eq3r-')
        self.addCleanup(tmp.cleanup)
        db, self.sock = Path(tmp.name) / 'db.sqlite', os.path.join(tmp.name, 's')
        provision.create_store(db, key=self.KEY, initial=b'genesis')
        engine = engine_mod.StateEngine(db, key=self.KEY)
        self.anchor = lab.MemoryCASAnchor(coord.position_for_genesis(engine), reviewer_key=self.REVIEWER)
        self.engine, self.cap = engine_mod.bind_writer(db, key=self.KEY, anchor=self.anchor)
        server = service.Server(self.sock, service.Handler)
        self.addCleanup(server.server_close)
        server.core = self.core = writer.AnchoredWriterCore(self.engine, self.cap, self.anchor)
        server.writer_uid = os.geteuid()
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)

    def set(self, rid, target):
        return wire.client_request(self.sock, op=wire.SET, request_id=rid, target=target)

    def status(self):
        return wire.client_request(self.sock, op=wire.STATUS)

    def finalize(self):
        pending = self.anchor.status().pending
        token = self.anchor.test_only_review_token(pending, 'FINALIZE_COMMIT')
        return coord.CoordinatedStore(self.engine, self.cap, self.anchor).adjudicate('FINALIZE_COMMIT', token).code

    def test_every_reply_of_a_write_cycle_passes(self):
        self.assertEqual((self.status()['version'], self.status()['bytes']), (0, 7))
        pending = self.set(RID, b'one')
        self.assertEqual((pending['error'], pending['request_id']), ('EXTERNAL_REVIEW_REQUIRED', RID.hex()))
        self.assertEqual(self.status()['assessment'], 'COMMITTED_PENDING_HOLD')
        held = self.set(OTHER, b'two')                      # another request while one is pending
        self.assertEqual((held['error'], held['request_id']), ('HOLD', OTHER.hex()))
        self.assertEqual(self.finalize(), 'MATCH')
        done = self.set(RID, b'one')
        self.assertEqual((done['ok'], done['version'], done['digest']),
                         (True, 1, hashlib.sha256(b'one').hexdigest()))
        self.set(OTHER, b'two')
        self.finalize()
        self.assertEqual(self.set(RID, b'one'), done)       # an older receipt, now below the head
        self.assertEqual(self.status()['version'], 2)

    def test_the_unbound_hold_of_the_service_is_outcome_unknown(self):
        self.set(RID, b'one')
        self.finalize()
        with self.assertRaises(wire.OutcomeUnknown) as ctx:
            self.set(RID, b'another target under the same id')
        self.assertIsInstance(ctx.exception.__cause__, wire.WriterError)

    def test_an_error_after_the_commit_is_outcome_unknown_and_recoverable(self):
        """Why the generic HOLD may not read as a refusal: here the write IS committed."""
        real = self.core._set

        def commit_then_fail(rid, body):
            real(rid, body)
            raise OSError('model: failure after the commit')
        with patch.object(self.core, '_set', commit_then_fail):
            with self.assertRaises(wire.OutcomeUnknown) as ctx:
                self.set(RID, b'one')
        self.assertEqual(ctx.exception.request_id, RID)
        self.assertEqual(self.finalize(), 'MATCH')
        self.assertTrue(self.set(RID, b'one')['already_committed'])


if __name__ == '__main__':
    unittest.main()
