"""Test doubles for the witnessed floor (lab only, never part of a writer distribution).

LocalTransport  an in-process witness_lab.Witness behind the two tlog-witness routes, with the
                same answers as http_witness.py (POST add-checkpoint, GET latest checkpoint
                with a fresh cosignature line).
Network         a network the adversary controls: per witness it can pass, block or replay
                recorded 200 answers (keyed by checkpoint text, because a cosignature does not
                cover the old size of the request), and it can run a hook while a witness is
                being asked (to swap files during a floor round).
Clock           one settable clock for the floor and every witness; sleep() advances it, so the
                floor's release wait costs no real time in tests.
"""
from __future__ import annotations

import note as n
import witness as witness_mod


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
        row = self.witness.latest(origin)
        if row is None:
            return 404, b'never cosigned\n'
        note = n.parse_note(row[2])
        return 200, row[2] + self.witness.signer.signature_line(note.text, self.witness.clock()).encode('utf-8')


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
