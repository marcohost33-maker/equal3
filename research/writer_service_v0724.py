"""Research v0.7.24, adopted from prototypes/engine_split/eq3_writer_service.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO.

v0.7.24 joins what v0.7.23 and the prototypes had side by side:
- serve() first checks the OS policy of its own process (os_hardening_v0724.harden_process, ADR-003
  item 3): not root, no capabilities, not dumpable since execve, no_new_privs;
- the listening socket must come from root (socket activation). The service no longer binds a
  socket itself: a process of the same UID could replace it and answer in the writer's name;
- replies come from WitnessedWriterCore (ADR-004): without a witness floor serve() HOLDs, and no
  success leaves unless a quorum of witnesses holds the checkpoint that covers it. The core behind
  it is the AnchoredWriterCore of the text below. The policy leaves the process no network; the
  floor's transports use local relay sockets (HttpTransport unix_socket=).

The text below is the prototype's docstring.

ADR-003 candidate (prototype): Linux writer service, entry point of the writer distribution.

Derived from research/writer_service_v0714.py (v0.7.22). File, socket and UID checks, the
signed runtime gate, the handler and the bounded threaded server are carried over without
semantic change. Differences:
- every SET goes through AnchoredWriterCore (engine + commit capability + anchor); the
  unanchored WriterCore and the `_research_unanchored` flag, which let serve() call
  StateStore.apply directly, are gone;
- serve() HOLDs unless a research anchor object is passed explicitly, because an independently
  operated anchor does not exist (roadmap P0-3); the lab anchor is not part of DISTRIBUTION.txt;
- imports form no cycle: writer_wire_v0724 and eq3_wal_gate are leaves (ADR-003 item 4).
Release decision: NO-GO.
"""
from __future__ import annotations

import os
from pathlib import Path
import socket
import socketserver
import stat
import struct
import sys
import threading

from state_engine_v0724 import bind_writer
from eq3_runtime_gate import verify_signed_runtime_policy
from os_hardening_v0724 import harden_process
from witnessed_writer_v0724 import WitnessedWriterCore
from writer_wire_v0724 import WriterError, json_reply, read_request


def peer_uid(sock):
    if sys.platform != 'linux' or not hasattr(socket, 'SO_PEERCRED'):
        raise WriterError('Linux SO_PEERCRED required')
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    _, uid, _ = struct.unpack('3i', creds)
    return uid


# O_NONBLOCK: a FIFO in place of a file is refused by the type check instead of blocking the open
_OPEN = os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)


def bounded_file(path, limit, *, name):
    """The content of a regular file of at most `limit` bytes. For files whose content is verified
    by a signature afterwards, so owner and mode do not matter here."""
    fd = os.open(path, _OPEN)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise WriterError(f'{name} is not a regular file')
        data = b''
        while len(data) <= limit and (part := os.read(fd, limit + 1 - len(data))):
            data += part
        if len(data) > limit:
            raise WriterError(f'{name} is too large')
        return data
    finally:
        os.close(fd)


def private_file(path, *, name):
    path = Path(path).absolute()
    if not hasattr(os, 'O_NOFOLLOW'):
        raise WriterError('O_NOFOLLOW required')
    fd = os.open(path, _OPEN)
    try:
        s = os.fstat(fd); l = os.lstat(path)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or
                stat.S_IMODE(s.st_mode) != 0o600 or (s.st_ino, s.st_dev) != (l.st_ino, l.st_dev)):
            raise WriterError(f'{name} is not a private, owner-controlled regular file')
        if s.st_size > 4096 or s.st_size < 32:
            raise WriterError(f'{name} size invalid')
        data = os.read(fd, 4097)
        if len(data) < 32 or len(data) > 4096:
            raise WriterError(f'{name} size changed')
        return data
    finally:
        os.close(fd)


def root_provisioned_public_key(path):
    p = Path(path).absolute()
    if not hasattr(os, 'O_NOFOLLOW'):
        raise WriterError('O_NOFOLLOW required for public-key trust root')
    parent = os.lstat(p.parent)
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or stat.S_IMODE(parent.st_mode) & 0o022:
        raise WriterError('public key parent not root managed')
    _root_controlled_directory(p.parent)
    fd = os.open(p, _OPEN)
    try:
        st = os.fstat(fd); ls = os.lstat(p)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o022 or
                (st.st_ino, st.st_dev) != (ls.st_ino, ls.st_dev) or st.st_size != 32):
            raise WriterError('public key not root provisioned')
        key = os.read(fd, 33)
        if len(key) != 32:
            raise WriterError('public key truncated')
        return key
    finally:
        os.close(fd)


def private_parent(p):
    p = Path(p).absolute()
    s = os.lstat(p)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid():
        raise WriterError('directory not privately owned by service UID')
    if stat.S_IMODE(s.st_mode) != 0o700:
        raise WriterError('directory permissions fail closed')


def _root_controlled_directory(p):
    """Every directory from p up to / is root-owned and not group/world-writable (or sticky), so
    no unprivileged process can rename, replace or unlink an entry below it."""
    p = Path(p).absolute()
    for d in (p, *p.parents):
        s = os.lstat(d)
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0:
            raise WriterError('directory chain must be root-owned')
        if stat.S_IMODE(s.st_mode) & 0o022 and not s.st_mode & stat.S_ISVTX:
            raise WriterError('directory chain must not be group/world-writable')


def root_provisioned_socket(listen_fd, sock, socket_gid):
    """Socket activation (ADR-003 item 3): root bound the listening socket (systemd .socket unit)
    in a root-controlled directory and passed only the descriptor. A process of the service UID
    can then neither replace nor unlink the socket path, so it cannot impersonate the writer to
    the client. Fails closed and closes the descriptor on any mismatch."""
    if type(listen_fd) is not int or listen_fd < 3:
        raise WriterError('inherited listening socket descriptor required')
    sock = Path(sock).absolute()
    try:
        inherited = socket.socket(fileno=listen_fd)
    except OSError as exc:
        try:
            os.close(listen_fd)
        except OSError:
            pass        # it was not open
        raise WriterError('inherited descriptor is not a socket') from exc
    try:
        if (inherited.family != socket.AF_UNIX or inherited.type != socket.SOCK_STREAM or
                inherited.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
            raise WriterError('inherited socket must be a listening AF_UNIX stream socket')
        if inherited.getsockname() != str(sock):
            raise WriterError('inherited socket is not bound to the configured path')
        s = os.lstat(sock)
        if (not stat.S_ISSOCK(s.st_mode) or s.st_uid != 0 or s.st_gid != socket_gid or
                stat.S_IMODE(s.st_mode) != 0o660):
            raise WriterError('activated socket must be root-owned, group socket GID, mode 0660')
        _root_controlled_directory(sock.parent)
    except BaseException:
        inherited.close()
        raise
    return inherited


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        try:
            if peer_uid(self.request) != server.writer_uid:
                return  # refuse before reading attacker-controlled framing
            op, rid, body = read_request(self.request)
            try:
                ans = server.core.dispatch(op, rid, body)
            except Exception:   # anchors and SQLite raise their own types; none may cost the reply
                ans = {'ok': False, 'error': 'HOLD'}
            json_reply(self.request, ans)
        except (OSError, ValueError, TimeoutError):
            return


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    allow_reuse_address = False
    request_queue_size = 8
    # With daemon threads block_on_close would have no effect: server_close() must not return while
    # a request is still being served. Every step of a request has its own time limit.
    daemon_threads = False
    block_on_close = True

    def server_activate(self):
        self._slots = threading.BoundedSemaphore(8)
        super().server_activate()

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def serve(socket_path, *, listen_fd, **kw):
    """Production-shaped entry point. HOLDs: no independent anchor and no operated witnesses exist
    (P0-3), and the runtime gate needs a signed policy (P0-4).

    listen_fd: the listening socket that root bound at socket_path and passed in (a systemd .socket
    unit). See _serve for the other arguments."""
    harden_process()     # before any file is opened; HardeningError when the launch policy is missing
    _serve(socket_path, listen_fd=listen_fd, **kw)


def _serve(socket_path, *, listen_fd, database_path, key_file, writer_uid, socket_gid,
           policy_file, signature_file, public_key_file, deployment_id,
           _research_anchor=None, _research_floor=None, _research_stop_event=None):
    """serve() without the check of the process's own OS policy. Only tests and the lab's ablation
    runs call it directly: they run in a process that is root or lacks one measure on purpose."""
    if sys.platform != 'linux' or not hasattr(socket, 'SO_PEERCRED'):
        raise WriterError('Linux peer credentials required')
    if _research_anchor is None:
        raise WriterError('P0 independent anchor and commit attestation missing; HOLD')
    if _research_floor is None:
        raise WriterError('P0 witness floor missing; HOLD')
    if type(writer_uid) is not int or writer_uid <= 0 or writer_uid == os.geteuid():
        raise WriterError('writer UID must be distinct non-root UID')
    if type(socket_gid) is not int or socket_gid < 0:
        raise WriterError('dedicated writer socket GID required')
    db = Path(database_path).absolute(); sock = Path(socket_path).absolute()
    private_parent(db.parent)
    dbstat = os.lstat(db)
    if (not stat.S_ISREG(dbstat.st_mode) or dbstat.st_uid != os.geteuid() or
            stat.S_IMODE(dbstat.st_mode) != 0o600):
        raise WriterError('database file must be private service-owned file')
    inherited = root_provisioned_socket(listen_fd, sock, socket_gid)
    try:
        policy = bounded_file(policy_file, 16384, name='runtime policy')
        signature = bounded_file(signature_file, 64, name='policy signature')
        trusted_public = root_provisioned_public_key(public_key_file)
        approved = verify_signed_runtime_policy(policy, signature, trusted_public, deployment_id=deployment_id)
        if approved.get('runtime_gate') != 'SIGNED_POLICY_AND_RUNTIME_MATCH':
            raise WriterError('signed runtime gate did not pass')
        key = private_file(key_file, name='StateStore key')
        engine, capability = bind_writer(db, key=key, anchor=_research_anchor)
        core = WitnessedWriterCore(engine, capability, _research_anchor, _research_floor)
        server = Server(str(sock), Handler, bind_and_activate=False)
        server.socket.close()
        server.socket = inherited
        server.server_activate()
    except BaseException:
        inherited.close()
        raise
    with server:      # closes the descriptor; the socket path belongs to root and stays
        server.core = core; server.writer_uid = writer_uid
        if _research_stop_event is not None:
            threading.Thread(target=lambda: (_research_stop_event.wait(), server.shutdown()),
                             daemon=True).start()
        server.serve_forever(poll_interval=0.1)
