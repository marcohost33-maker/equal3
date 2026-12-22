"""Research v0.7.24, adopted from prototypes/witnessed_floor/floor_lab.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

Test doubles for the witnessed floor (lab only, never part of a writer distribution).

LocalTransport  an in-process witness_lab.Witness behind the two tlog-witness routes, with the
                same answers as http_witness_lab_v0724.py (POST add-checkpoint, GET latest checkpoint
                with a fresh cosignature line).
Network         a network the adversary controls: per witness it can pass, block or replay
                recorded 200 answers (keyed by checkpoint text, because a cosignature does not
                cover the old size of the request), and it can run a hook while a witness is
                being asked (to swap files during a floor round).
Relay           a local AF_UNIX listener that forwards the byte stream to one TCP port, like
                systemd-socket-proxyd; in the prototype it is part of the test.
Clock           one settable clock for the floor and every witness; sleep() advances it, so the
                floor's release wait costs no real time in tests.
"""
from __future__ import annotations

import socket
import threading

import tlog_note_v0724 as n
import witness_lab_v0724 as witness_mod


class Clock:
    def __init__(self, now: int):
        self.now = now
        self.slept = 0

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: int):
        self.now += seconds

    def sleep(self, seconds):
        step = max(1, int(-(-seconds // 1)))     # whole seconds, at least one
        self.now += step
        self.slept += step


class LocalTransport:
    def __init__(self, witness: witness_mod.Witness):
        self.witness = witness

    def add_checkpoint(self, body: bytes):
        status, text = self.witness.add_checkpoint(body)
        return status, text.encode('utf-8')

    def checkpoint(self, origin: str):
        served = self.witness.cosigned_latest(origin)
        return (404, b'never cosigned\n') if served is None else (200, served)


def checkpoint_text(body: bytes) -> bytes:
    _, _, signed = witness_mod.parse_request(body)
    return n.parse_note(signed).text


class Network:
    """Wraps transports. mode per name: 'pass', 'block' or 'replay'. Counts requests."""

    def __init__(self):
        self.mode = {}
        self.recorded = {}       # (name, checkpoint text) -> 200 body
        self.requests = {}       # name -> number of add-checkpoint requests that reached the network
        self.hook = None         # called as hook(name) before each request

    def wrap(self, name: str, transport):
        network = self

        class Wrapped:
            def add_checkpoint(self, body):
                network.requests[name] = network.requests.get(name, 0) + 1
                if network.hook is not None:
                    network.hook(name)
                mode = network.mode.get(name, 'pass')
                if mode == 'block':
                    raise ConnectionRefusedError('blocked by the lab network')
                key = (name, checkpoint_text(body))
                if mode == 'replay':
                    if key in network.recorded:
                        return 200, network.recorded[key]
                    raise ConnectionRefusedError('nothing recorded to replay')
                status, data = transport.add_checkpoint(body)
                if status == 200:
                    network.recorded[key] = data
                return status, data

            def checkpoint(self, origin):
                if network.mode.get(name, 'pass') != 'pass':
                    raise ConnectionRefusedError('blocked by the lab network')
                return transport.checkpoint(origin)

        return Wrapped()


class Relay:
    """Forwards one AF_UNIX listener to one TCP port, like systemd-socket-proxyd. Records what it
    could read of the client's bytes."""

    def __init__(self, path, port):
        self.path, self.port, self.seen, self.connections = str(path), port, b'', 0
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(8)
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            up = socket.create_connection(('127.0.0.1', self.port), 10)
            pumps = [threading.Thread(target=self._pump, args=a, daemon=True)
                     for a in ((conn, up, True), (up, conn, False))]
            for t in pumps:
                t.start()
            for t in pumps:
                t.join(20)
            conn.close(); up.close()

    def _pump(self, source, sink, record):
        try:
            while data := source.recv(65536):
                if record:
                    self.seen += data
                sink.sendall(data)
        except OSError:
            pass
        try:
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        try:
            self.listener.shutdown(socket.SHUT_RDWR)      # wakes accept()
        except OSError:
            pass
        self.listener.close()
        self.thread.join(25)
