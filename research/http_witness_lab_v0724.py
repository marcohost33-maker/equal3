"""Research v0.7.24, adopted from prototypes/witness_lab/http_witness.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

Minimal HTTP front end for the lab witness (c2sp.org/tlog-witness routes), stdlib only.

POST /add-checkpoint            body as in witness.parse_request; 409 uses text/x.tlog.size
GET  /<sha256(origin) hex>/checkpoint   latest cosigned checkpoint with the stored log note
                                         and a fresh witness cosignature (404 if none)

Request framing follows RFC 9112 section 6 strictly: one Content-Length of ASCII digits, no
Transfer-Encoding, at most MAX_BODY bytes, the whole body read before the witness sees it, and a
socket timeout (408 if the body stalls). Every response sends "Connection: close" and closes the
connection, also 200 and also with protocol_version HTTP/1.1, so unread body bytes are never parsed
as a request and no connection is reused (RFC 9112 sections 9.3 and 9.6). Errors raised by
BaseHTTPRequestHandler itself (send_error) close as well.

Lab use only: binds to 127.0.0.1, no TLS, no rate limits. Run:
  python http_witness_lab_v0724.py --db DIR/witness.sqlite --port 0 --witness-key-file KEY \
         --name witness.example/w1 --log-vkey <vkey> [--log-vkey ...]
It prints "LISTENING <port> <witness vkey>" once ready.
"""
from __future__ import annotations

import argparse
import os
import hashlib
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import tlog_note_v0724 as n
from witness_lab_v0724 import Witness

MAX_BODY = 64 * 1024
DIGITS = re.compile(r'[0-9]{1,20}')
OWS = ' \t'


def body_length(headers):
    """Return (status, message) for a request whose body cannot be framed, else (None, length).

    RFC 9112 section 6: Content-Length = 1*DIGIT, a single value; Transfer-Encoding is not supported
    here, and together with Content-Length it is a framing error (section 6.3, item 3).
    """
    if headers.get_all('Transfer-Encoding'):
        if headers.get_all('Content-Length'):
            return 400, 'Transfer-Encoding with Content-Length\n'
        return 501, 'Transfer-Encoding not supported\n'
    values = headers.get_all('Content-Length') or []
    if not values:
        return 411, 'Content-Length required\n'
    if len(values) != 1:
        return 400, 'more than one Content-Length\n'
    value = values[0].strip(OWS)
    if len(value) > 20 and value.isascii() and value.isdigit():
        return 413, 'body too large\n'
    if not DIGITS.fullmatch(value):
        return 400, 'invalid Content-Length\n'
    length = int(value)
    if length == 0:
        return 400, 'empty body\n'
    if length > MAX_BODY:
        return 413, 'body too large\n'
    return None, length


def make_handler(witness: Witness, timeout: float = 5.0):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: str, content_type: str = 'text/plain; charset=utf-8'):
            # One request per connection, whatever the status and protocol_version: an early answer
            # can leave request body bytes unread, and those must never be parsed as a next request
            # (RFC 9112 section 9.3). A server without persistent connections sends "close" in every
            # non-1xx response (section 9.6). close_connection is the documented switch that ends
            # handle(); the header only tells the client.
            self.close_connection = True
            data = body.encode('utf-8')
            self.send_response(status)
            self.send_header('Connection', 'close')
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path != '/add-checkpoint':
                return self._send(404, 'not found\n')
            status, length_or_error = body_length(self.headers)
            if status is not None:
                return self._send(status, length_or_error)
            length = length_or_error
            try:
                data = self.rfile.read(length)
            except TimeoutError:
                return self._send(408, 'request body timed out\n')
            if len(data) != length:
                return self._send(400, 'incomplete body\n')
            status, body = witness.add_checkpoint(data)
            self._send(status, body, 'text/x.tlog.size' if status == 409 else 'text/plain; charset=utf-8')

        def do_GET(self):
            parts = self.path.strip('/').split('/')
            if len(parts) != 2 or parts[1] != 'checkpoint':
                return self._send(404, 'not found\n')
            for origin in witness.trusted:
                if hashlib.sha256(origin.encode('utf-8')).hexdigest() == parts[0]:
                    served = witness.cosigned_latest(origin)
                    if served is None:
                        break
                    return self._send(200, served.decode('utf-8'))
            return self._send(404, 'never cosigned\n')

        def log_message(self, *args):  # keep test output clean
            pass

    Handler.timeout = timeout  # socket timeout for request line, headers and body (StreamRequestHandler)
    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--db', required=True)
    ap.add_argument('--port', type=int, default=0)
    ap.add_argument('--name', required=True)
    ap.add_argument('--witness-key-file', required=True, help='32-byte raw Ed25519 private key')
    ap.add_argument('--log-vkey', action='append', required=True)
    ap.add_argument('--init', action='store_true',
                    help='set up a new, empty state; refused when --db exists. Without it the state must exist')
    args = ap.parse_args(argv)
    if args.init and os.path.lexists(args.db):
        ap.error('--init: %s exists already' % args.db)
    key = Ed25519PrivateKey.from_private_bytes(Path(args.witness_key_file).read_bytes())
    signer = n.Signer(args.name, n.TYPE_COSIGNATURE_V1, key)
    trusted = {}
    for vkey in args.log_vkey:
        v = n.Verifier.from_vkey(vkey)
        trusted.setdefault(v.name, []).append(v)
    witness = Witness(args.db, signer, trusted, create=args.init)
    server = ThreadingHTTPServer(('127.0.0.1', args.port), make_handler(witness))
    print('LISTENING %d %s' % (server.server_address[1], signer.verifier.vkey()), flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
