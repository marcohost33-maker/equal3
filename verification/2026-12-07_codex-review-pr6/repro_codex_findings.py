"""Reproduce the three Codex findings on PR #6 (review of 4bfcfa8, 2026-12-07) on any checkout.

Run from the repository root:  python -B verification/2026-12-07_codex-review-pr6/repro_codex_findings.py
It prints one line per finding; it asserts nothing, so the same script runs before and after the fix.
Synthetic keys only (from the floor's test module). Release decision: NO-GO.
"""
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, 'prototypes/witnessed_floor')
import test_witnessed_floor as t   # noqa: E402  (also puts the lab modules on sys.path)
from floor_lab import Clock, LocalTransport, Network  # noqa: E402

wf, n, clog = t.wf, t.n, t.clog
NAMES = ('w1', 'w2', 'w3', 'w4')


def lab(tmp, clock):
    origin = clog.origin_for(t.PREFIX, t.SID)
    signer = n.Signer(origin, n.TYPE_ED25519, t.ed25519('log'))
    ws = {name: t.make_witness(Path(tmp) / (name + '.sqlite'), 'witness.example/' + name, origin,
                               signer.verifier, clock) for name in NAMES}
    return signer, ws


def signed(signer, log):
    text = log.checkpoint().text()
    return text + b'\n' + signer.signature_line(text).encode()


def c1_delayed_cosignature():
    """Four witnesses get a request for `old` and pause just before their timestamp; meanwhile a
    writer process witnesses `new` and releases. The delayed answers are replayed to a fresh process."""
    clk, arrived, go = Clock(t.T0), threading.Semaphore(0), threading.Event()

    def clock():
        if threading.current_thread().name.startswith('delayed '):
            arrived.release()
            go.wait(10)
        return clk.now
    with tempfile.TemporaryDirectory() as tmp:
        signer, ws = lab(tmp, clock)
        old, new = t.synthetic_log(1), t.synthetic_log(2)
        request, delayed = wf.build_request(0, [], signed(signer, old)), {}
        threads = [threading.Thread(name='delayed ' + name, daemon=True, target=lambda name=name: delayed.__setitem__(
            name, ws[name].add_checkpoint(request))) for name in NAMES]
        for thread in threads:
            thread.start()
        for _ in NAMES:
            arrived.acquire(timeout=5)
        net, newer = Network(), {}

        def floor(sleep=None):
            eps = [wf.WitnessEndpoint(ws[k].signer.verifier, net.wrap(k, LocalTransport(ws[k]))) for k in NAMES]
            return wf.WitnessFloor(signer, eps, quorum=3, faults=1, max_skew=t.SKEW, clock=clk, sleep=sleep or clk.sleep)

        def witness_and_release():
            f = floor()
            newer['result'] = f.witness(new)
            f.release(newer['result'])
        runner = threading.Thread(target=witness_and_release, daemon=True)
        runner.start()
        runner.join(1.0)
        finished_while_paused = not runner.is_alive()
        go.set()
        for thread in threads + [runner]:
            thread.join(15)
        for name, (status, text) in delayed.items():
            net.recorded[(name, old.checkpoint().text())] = text.encode()
            net.mode[name] = 'replay'
        result = floor().witness(old)
        print('C1 delayed cosignature: newer round finished while the four were paused: %s; newer %s; '
              'replay of the delayed answers to a fresh process at `old`: %s, %s' % (
                  finished_while_paused, newer['result'].code, result.code,
                  sorted(o.status for o in result.outcomes)))


def c2_huge_decimal():
    clk = Clock(t.T0)
    with tempfile.TemporaryDirectory() as tmp:
        signer, ws = lab(tmp, clk)

        class Faulty:
            def add_checkpoint(self, body):
                return 409, b'9' * 5000 + b'\n'

            def checkpoint(self, origin):
                return 404, b''
        eps = [wf.WitnessEndpoint(ws[k].signer.verifier, LocalTransport(ws[k])) for k in NAMES[:3]]
        eps.append(wf.WitnessEndpoint(ws['w4'].signer.verifier, Faulty()))
        floor = wf.WitnessFloor(signer, eps, quorum=3, faults=1, max_skew=t.SKEW, clock=clk, sleep=clk.sleep)
        try:
            result = floor.witness(t.synthetic_log(1))
            print('C2 409 of 5000 digits from w4: round %s with %d confirmations, w4 %s' % (
                result.code, len(result.confirmations), result.outcomes[-1].status))
        except Exception as exc:
            print('C2 409 of 5000 digits from w4: round aborted by %s' % type(exc).__name__)


def c3_connection_close():
    for label, head in (('HTTP/1.1, Connection: close', b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 40\r\n\r\n'),
                        ('HTTP/1.0, close-delimited', b'HTTP/1.0 200 OK\r\n\r\n'),
                        ('HTTP/1.1, keep-alive (control)', b'HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n')):
        server = socket.socket()
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        stop = threading.Event()

        def drip():
            conn, _ = server.accept()
            with conn:
                try:
                    conn.recv(65536)
                    conn.sendall(head)
                    for _ in range(40):
                        if stop.wait(0.1):
                            return
                        conn.sendall(b'x')
                except OSError:
                    return
        thread = threading.Thread(target=drip, daemon=True)
        thread.start()
        transport = wf.HttpTransport('http://127.0.0.1:%d' % server.getsockname()[1], timeout=0.3)
        start = time.monotonic()
        try:
            transport.add_checkpoint(b'old 0\n\n')
            outcome = 'returned'
        except Exception as exc:
            outcome = type(exc).__name__
        print('C3 dripping body, %s, deadline 0.3 s: %s after %.2f s' % (label, outcome, time.monotonic() - start))
        stop.set()
        thread.join(5)
        server.close()


if __name__ == '__main__':
    c1_delayed_cosignature()
    c2_huge_decimal()
    c3_connection_close()
