"""Research v0.7.24, adopted from prototypes/writer_os_policy/eq3_launch_lab.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. A lab on one host, run as root; not an operated deployment.

v0.7.24 runs the whole writer at once instead of its parts: the OS policy (ADR-003 item 3), the
engine split (items 1, 2, 4) and the witnessed floor (ADR-004), each in its own process or UID.
  private_network  the writer runs in an empty network namespace (systemd: PrivateNetwork=yes). It
                   reaches its four witnesses only through root-bound relay sockets.
  provisioning     Lab.provision() creates store, persistent research anchor, keys and the log key
                   before the start and enrols the log key with the witnesses.
  v0723            the negative control: the writer service of v0.7.23 in the fixture of its own tests
                   (no floor, no hardening, its own socket).
systemd_lab_v0724.py runs the same writer from the unit files of this version. Of the points below, root_socket=False exists
only with v0723: the v0.7.24 service does not bind a socket itself.

The text below is the prototype's docstring.

ADR-003 item 3 lab: start the writer under an OS policy and attack it as the same UID.

Release decision: NO-GO. A lab on one host, run as root; not an operated deployment.

The namespace launcher reproduces, with plain Linux primitives, the steps of systemd's
DynamicUser=yes + StateDirectory= + NoNewPrivileges=yes + socket activation that matter for the
boundary (systemd.exec(5), systemd.socket(5)):

  boundary      the state directory lives below a root-owned 0700 directory (systemd:
                /var/lib/private), so no unprivileged process can reach it by path. The writer
                reaches it only through a bind mount inside its own private mount namespace.
  dumpable      'exec': the writer runs from an interpreter copy it may execute but not read
                (root:root 0711), so the kernel starts it non-dumpable (fs/exec.c would_dump) and
                there is no window before its own prctl; 'prctl': readable interpreter, the
                writer clears the flag itself at start (the first design, open between execve
                and that call); 'off'. Non-dumpable closes ptrace, /proc/<pid>/{root,fd,environ,
                mem} and pidfd_getfd to other processes of the same UID.
  root_socket   root binds the listening socket in a root-controlled directory and passes only
                the descriptor (systemd: a .socket unit), so a same-UID process cannot replace
                the socket and impersonate the writer. Without it the writer binds the socket in
                a directory it owns.
  no_new_privs  PR_SET_NO_NEW_PRIVS before execve: code inside the writer cannot gain privileges
                through setuid/setgid programs or file capabilities. It does nothing against a
                separate same-UID process.

Readiness: the writer prints one "EQ3-READY <json>" line to its stdout (the launcher's root-owned
log); the launcher checks its pid and observes UID, groups, capabilities, no_new_privs and
dumpability itself from /proc instead of trusting the line.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
import hashlib
import hmac
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

import cryptography
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import anchor_protocol
import anchor_wire
import commit_coordinator_v0724
import commit_log_v0724
import eq3_provision
import floor_lab_v0724
import http_witness_lab_v0724
import state_engine_v0724
import tlog_note_v0724 as n
import witness_lab_v0724

HERE = Path(__file__).resolve().parent
READY_PREFIX = 'EQ3-READY '
WRITER_MARKER = 'writer_main_lab_v0724.py'

# Probes by the kernel's ptrace access mode (ptrace(2), "Ptrace access mode checking"). Both kinds
# need a dumpable target for an unprivileged caller. Yama ptrace_scope >= 1 (Ubuntu's default is 1)
# restricts ATTACH-mode access to descendants of the caller; it does not touch READ-mode access, so
# /proc/<pid>/root (and with it the legacy commit) stays open to a same-UID process under Yama.
READ_MODE_PROBES = ('proc_fd_list', 'proc_root_db_open_rw', 'proc_environ_read')
ATTACH_MODE_PROBES = ('ptrace_seize', 'pidfd_getfd', 'proc_mem_open')
SOCKET_PROBES = ('socket_rename', 'socket_dir_bind')

MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
PR_SET_NO_NEW_PRIVS = 38

def _distribution():
    lines = (HERE / 'DISTRIBUTION_V0724.txt').read_text(encoding='utf-8').splitlines()
    return [HERE / Path(l.strip()).name for l in lines if l.strip() and not l.startswith('#')]


# files the writer process needs: the writer build, the lab's composition root, and the persistent
# research anchor with its imports (v0.7.22; no independent anchor exists, P0-3)
WRITER_FILES = _distribution() + [HERE / f for f in (
    'writer_main_lab_v0724.py', 'anchor_protocol.py', 'anchor_wire.py', 'commit_evidence_v0716.py',
    'external_epoch_witness_v0719.py', 'runtime_evidence_v0710.py', 'runtime_gate_v0711.py', 'state_store.py',
    'trust_rotation_v0718.py', 'writer_service_v0714.py')]
V0723_FILES = [HERE / f for f in (
    'eq3_anchored_writer.py', 'eq3_coordinator.py', 'eq3_engine.py', 'eq3_wire.py', 'eq3_writer_service.py')]
# the adversary's own toolkit: the research legacy API, the codec and the wire client
ADVERSARY_FILES = [HERE / f for f in ('state_store.py', 'equal3.py', 'writer_wire_v0724.py', 'state_engine_v0724.py',
                                      'eq3_anchor_types.py', 'adversary_lab_v0724.py')]
LAB_GENESIS = b'genesis state ' * 8
WITNESSES, QUORUM, FAULTS = ('w1', 'w2', 'w3', 'w4'), 3, 1
MAX_SKEW = 1            # seconds; the release wait of an acknowledged checkpoint is 2 * MAX_SKEW + 1
CLIENT_TIMEOUT = 30     # longer than the release wait plus a witness round


@dataclass(frozen=True)
class Policy:
    boundary: bool = True
    no_new_privs: bool = True
    dumpable: str = 'exec'          # 'exec' | 'prctl' | 'off'
    root_socket: bool = True
    private_network: bool = True
    v0723: bool = False

    def __post_init__(self):
        if self.dumpable not in ('exec', 'prctl', 'off'):
            raise ValueError(self.dumpable)
        if self.root_socket is self.v0723:
            raise ValueError('the service of v0.7.24 needs the root socket; the v0.7.23 control binds its own')

    @classmethod
    def hardened(cls):
        return cls()

    @classmethod
    def v0723_fixture(cls):
        """The v0.7.23 service as its own tests run it: separate UID, private 0700 state directory
        owned by that UID at a host path, socket in a directory it owns, no no_new_privs, default
        dumpable, the host's network, no witnesses."""
        return cls(False, False, 'off', False, False, True)

    def writer_args(self):
        args = ['--lab-v0723'] if self.v0723 else []
        if self.dumpable == 'off':
            args.append('--lab-ablate-dumpable')
        elif self.dumpable == 'prctl':
            args.append('--lab-ablate-entry-check')
        if not self.no_new_privs:
            args.append('--lab-ablate-nnp-check')
        return args


def _libc():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mount.restype = ctypes.c_int
    libc.mount.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p)
    libc.prctl.restype = ctypes.c_int
    libc.prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    return libc


class LabError(RuntimeError):
    pass


def proc_status(pid):
    out = {}
    for line in Path(f'/proc/{pid}/status').read_text().splitlines():
        key, _, value = line.partition(':')
        out[key] = value.split()
    return out


def observe_process(pid):
    """What root sees of the writer, independent of anything the writer reports about itself.
    /proc/<pid>/fd is owned by root while the process is not dumpable (proc(5))."""
    st = proc_status(pid)
    return {'uid': [int(x) for x in st['Uid']], 'gid': [int(x) for x in st['Gid']],
            'groups': sorted(int(x) for x in st.get('Groups', [])),
            'no_new_privs': int(st['NoNewPrivs'][0]), 'seccomp': int(st['Seccomp'][0]),
            'cap_eff': st['CapEff'][0], 'cap_prm': st['CapPrm'][0], 'cap_amb': st['CapAmb'][0],
            'cap_bnd': st['CapBnd'][0], 'fd_dir_owner': os.stat(f'/proc/{pid}/fd').st_uid}


def read_ready(text):
    for line in text.splitlines():
        if line.startswith(READY_PREFIX):
            return json.loads(line[len(READY_PREFIX):])
    return None


def stage_interpreter(target_dir: Path, python: str):
    """An interpreter copy the service UID may execute but not read (root:root 0711), with a
    pyvenv.cfg that points at the original installation for the standard library."""
    real = Path(os.path.realpath(python))
    (target_dir / 'bin').mkdir(parents=True, mode=0o755)
    exe = target_dir / 'bin' / 'python3'
    shutil.copyfile(real, exe)
    os.chown(exe, 0, 0); os.chmod(exe, 0o711)
    (target_dir / 'pyvenv.cfg').write_text(f'home = {real.parent}\ninclude-system-site-packages = false\n'
                                           f'version = {platform.python_version()}\n')
    os.chmod(target_dir / 'pyvenv.cfg', 0o644)
    # The writer build needs cryptography (runtime gate, note signatures). A copied interpreter has its
    # own empty site-packages, so the lab links the directory this process loaded it from.
    lib = target_dir / 'lib' / ('python%d.%d' % sys.version_info[:2])
    lib.mkdir(parents=True, mode=0o755)
    os.symlink(Path(cryptography.__file__).resolve().parents[1], lib / 'site-packages')
    os.chmod(target_dir, 0o755)
    return exe


def yama_ptrace_scope():
    """kernel.yama.ptrace_scope, or None without Yama (then it restricts nothing)."""
    try:
        return int(Path('/proc/sys/kernel/yama/ptrace_scope').read_text())
    except FileNotFoundError:
        return None


def suid_dumpable():
    return int(Path('/proc/sys/fs/suid_dumpable').read_text())


def attach_mode_open_to_same_uid():
    """Whether a dumpable same-UID non-descendant may ptrace-attach on this host."""
    return yama_ptrace_scope() in (None, 0)


class Lab:
    """One lab directory: staging, writer start, adversary and client runs, cleanup."""

    def __init__(self, root: Path, *, service_uid: int, client_uid: int, client_gid: int,
                 python: str = sys.executable):
        if os.geteuid() != 0:
            raise LabError('the lab launcher needs root (it creates UIDs, namespaces and mounts)')
        self.root = Path(root)
        self.client_seconds = None
        self.service_uid = service_uid
        self.service_gid = service_uid
        self.service_groups = []
        self.client_uid = client_uid
        self.client_gid = client_gid
        self.python = python
        self.procs = []
        self.background = []
        self.listener = None
        self.servers, self.relays = [], {}

    # ---------- layout ----------
    def stage_files(self):
        """Root-owned code, adversary toolkit, gate inputs and interpreter copy; readable (the
        interpreter: executable only), not writable, by the UIDs."""
        r = self.root
        os.chmod(r, 0o711)
        code = r / 'code'; adv = r / 'adv'
        for d, files in ((code, WRITER_FILES + V0723_FILES), (adv, ADVERSARY_FILES)):
            d.mkdir(mode=0o755)
            for f in files:
                shutil.copyfile(f, d / f.name)
                os.chmod(d / f.name, 0o644)
            os.chmod(d, 0o755)
        (r / 'pub').write_bytes(b'\x22' * 32); os.chmod(r / 'pub', 0o644)
        for name in ('gate', 'sig'):
            (r / name).write_bytes(name.encode()); os.chmod(r / name, 0o644)
        self.exec_only_python = stage_interpreter(r / 'py', self.python)

    def stage(self, policy: Policy):
        r = self.root
        self.stage_files()
        if policy.root_socket:   # like /run under systemd: root:root 0755, the socket 0660
            sockdir = r / 'sock'; sockdir.mkdir()
            os.chown(sockdir, 0, 0); os.chmod(sockdir, 0o755)
            self.service_groups = []
        else:   # the first design: the service owns the socket directory and needs the client group
            sockdir = r / 'run'; sockdir.mkdir()
            os.chown(sockdir, self.service_uid, self.client_gid); os.chmod(sockdir, 0o710)
            self.service_groups = [self.client_gid]
        self.socket_path = sockdir / 's.sock'
        if policy.boundary:
            private = r / 'private'; private.mkdir(); os.chmod(private, 0o700)     # boundary, root 0700
            real = private / 'eq3'
            inside = r / 'state'; inside.mkdir(); os.chmod(inside, 0o755)          # empty mount point
        else:
            shared = r / 'open'; shared.mkdir(); os.chmod(shared, 0o755)
            real = inside = shared / 'eq3'
        real.mkdir()
        os.chown(real, self.service_uid, self.service_uid); os.chmod(real, 0o700)
        self.policy, self.real_state, self.inside_state = policy, real, inside
        (r / 'go').unlink(missing_ok=True)
        self.provision()
        if not policy.v0723:
            self.start_witnesses()
        return self

    def provision(self):
        """The administrative step before the first start, by root: store, anchor, random keys and
        the log key, all owned by the service UID."""
        real = self.real_state
        keys = {name: os.urandom(32) for name in ('key', 'reviewer', 'seal', 'log.key')}
        for name, material in keys.items():
            (real / name).write_bytes(material)
        # the persistent anchor wants a private directory of the calling user
        os.chown(real, 0, 0)
        eq3_provision.create_store(real / 'db.sqlite', key=keys['key'], initial=LAB_GENESIS)
        engine = state_engine_v0724.StateEngine(real / 'db.sqlite', key=keys['key'])
        anchor_wire.PersistentCASAnchor.bootstrap(real / 'anchor.sqlite', commit_coordinator_v0724.position_for_genesis(engine),
                                                  reviewer_key=keys['reviewer'], seal_key=keys['seal'])
        self.store_id = engine.verify()['store_id']
        origin = commit_log_v0724.origin_for('equal3.example/commit-log', self.store_id)
        self.log_signer = n.Signer(origin, n.TYPE_ED25519, Ed25519PrivateKey.from_private_bytes(keys['log.key']))
        self.give_state_to_the_service()

    def give_state_to_the_service(self):
        for p in (self.real_state, *self.real_state.iterdir()):
            os.chown(p, self.service_uid, self.service_uid)
            os.chmod(p, 0o700 if p == self.real_state else 0o600)

    def start_witnesses(self):
        """Four lab witnesses over HTTP on the host's loopback (threads of this process, state outside the
        writer's directory) and one relay socket each. Root-owned configuration for the writer."""
        remote = self.root / 'witnesses'; remote.mkdir(); os.chmod(remote, 0o700)
        entries = []
        for name in WITNESSES:
            signer = n.Signer('remote.example/' + name, n.TYPE_COSIGNATURE_V1, Ed25519PrivateKey.generate())
            witness = witness_lab_v0724.Witness(remote / (name + '.sqlite'), signer,
                                                {self.log_signer.name: [self.log_signer.verifier]}, create=True)
            server = ThreadingHTTPServer(('127.0.0.1', 0), http_witness_lab_v0724.make_handler(witness))
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.servers.append(server)
            path = self.root / 'sock' / (name + '.sock')
            self.relays[name] = floor_lab_v0724.Relay(path, server.server_port)
            os.chmod(path, 0o666)
            entries.append({'vkey': signer.verifier.vkey(), 'url': 'http://%s.invalid' % name, 'relay': str(path),
                            'tcp': 'http://127.0.0.1:%d' % server.server_port})
        self.witness_config = self.root / 'witnesses.json'
        self.write_witness_config(entries)

    def write_witness_config(self, entries):
        self.witness_entries = entries
        self.witness_config.write_text(json.dumps({'quorum': QUORUM, 'faults': FAULTS, 'max_skew': MAX_SKEW,
                                                   'witnesses': entries}))
        os.chmod(self.witness_config, 0o644)

    def snapshot(self):
        """The state directory as a backup would take it: store, anchor and keys together."""
        return {p.name: p.read_bytes() for p in self.real_state.iterdir()}

    def restore(self, snapshot):
        for p in self.real_state.iterdir():
            p.unlink()
        for name, data in snapshot.items():
            (self.real_state / name).write_bytes(data)
        self.give_state_to_the_service()

    def finalize(self):
        """The reviewer's step, offline: confirm the pending commit at the persistent anchor."""
        real = self.real_state
        for p in (real, *real.iterdir()):      # the anchor and the engine insist on files of the caller
            os.chown(p, 0, 0)
        try:
            keys = {name: (real / name).read_bytes() for name in ('key', 'reviewer', 'seal')}
            anchor = anchor_wire.PersistentCASAnchor(real / 'anchor.sqlite', reviewer_key=keys['reviewer'], seal_key=keys['seal'])
            engine, capability = state_engine_v0724.bind_writer(real / 'db.sqlite', key=keys['key'], anchor=anchor)
            token = hmac.new(keys['reviewer'], anchor_protocol._review_message(anchor.status().pending, 'FINALIZE_COMMIT'),
                             hashlib.sha256).digest()
            return commit_coordinator_v0724.CoordinatedStore(engine, capability, anchor).adjudicate('FINALIZE_COMMIT', token).code
        finally:
            self.give_state_to_the_service()

    def bind_root_socket(self):
        """What a systemd .socket unit does: root binds and listens, root:client_gid 0660."""
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(self.socket_path))
        os.chown(self.socket_path, 0, self.client_gid); os.chmod(self.socket_path, 0o660)
        s.listen(16)
        self.listener = s
        return s

    def suid_probe(self):
        """A setuid-root copy of id(1): stands for any setuid program a compromised writer could run."""
        target = self.root / 'suid_id'
        shutil.copyfile(shutil.which('id') or '/usr/bin/id', target)
        os.chown(target, 0, 0); os.chmod(target, 0o4755)
        return target

    # ---------- writer ----------
    def start_writer(self, *, extra=(), timeout=20.0, ablation_flags=True):
        """Start the writer under self.policy. ablation_flags=False withholds the --lab-* switches,
        so a policy without a measure shows the writer's own fail-closed check."""
        policy, libc = self.policy, _libc()
        real, inside = bytes(self.real_state), bytes(self.inside_state)
        uid, gid, groups = self.service_uid, self.service_gid, list(self.service_groups)
        listen_fd = self.bind_root_socket().fileno() if policy.root_socket else None

        def pre_exec():   # runs in the child between fork and execve, as root
            if policy.private_network:
                os.unshare(os.CLONE_NEWNET)
            if policy.boundary:
                os.unshare(os.CLONE_NEWNS)
                if libc.mount(None, b'/', None, MS_REC | MS_PRIVATE, None) != 0:
                    os._exit(120)
                if libc.mount(real, inside, None, MS_BIND, None) != 0:
                    os._exit(121)
            os.setgroups(groups)
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            if policy.no_new_privs and libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                os._exit(122)
            os.umask(0o077)
            os.chdir('/')

        interpreter = str(self.exec_only_python) if policy.dumpable == 'exec' else self.python
        self.log_path = self.root / f'writer-{len(self.procs)}.log'
        log = open(self.log_path, 'wb')
        cmd = [interpreter, '-I', '-B', str(self.root / 'code' / WRITER_MARKER),
               '--state', str(self.inside_state), '--socket', str(self.socket_path),
               '--client-uid', str(self.client_uid), '--socket-gid', str(self.client_gid),
               '--public-key', str(self.root / 'pub'), '--gate', str(self.root / 'gate'),
               '--sig', str(self.root / 'sig'), '--lab-synthetic-runtime-approval',
               *(['--listen-fd', str(listen_fd)] if listen_fd is not None else []),
               *([] if policy.v0723 else ['--witnesses', str(self.witness_config)]),
               *(policy.writer_args() if ablation_flags else ()), *extra]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                close_fds=True, pass_fds=(listen_fd,) if listen_fd is not None else (),
                                env=_child_env(), preexec_fn=pre_exec)
        log.close()
        if self.listener is not None:
            self.listener.close(); self.listener = None   # the writer holds the only copy now
        self.procs.append(proc)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ready = read_ready(self.writer_log())
            if ready is not None:
                if ready['pid'] != proc.pid:
                    raise LabError(f'ready line pid {ready["pid"]} is not the writer {proc.pid}')
                if 'compromised_exec' in ready:   # reports and exits instead of serving
                    return proc, ready
                if proc.poll() is not None:
                    raise LabError(f'writer exited after its ready line: {self.writer_log()[-2000:]}')
                ready['observed'] = observe_process(proc.pid)
                return proc, ready
            if proc.poll() is not None:
                return proc, None
            time.sleep(0.02)
        raise LabError(f'writer not ready: {self.writer_log()}')

    def writer_log(self):
        try:
            return self.log_path.read_text(errors='replace')
        except (AttributeError, FileNotFoundError):
            return ''

    def stop(self):
        for proc in self.procs + self.background:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait(5)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
        if self.listener is not None:
            self.listener.close(); self.listener = None
        for relay in self.relays.values():
            relay.close()
        for server in self.servers:
            server.shutdown(); server.server_close()
        self.servers, self.relays = [], {}

    def stop_writer(self):
        """Stop only the writer, as a restart does; root's socket path is bound again by the next start."""
        proc = self.procs[-1]
        proc.send_signal(signal.SIGTERM)
        proc.wait(10)
        self.socket_path.unlink()
        return proc.returncode

    def stop_writer_v0723(self):
        """The v0.7.23 service removes the socket it bound itself."""
        self.procs[-1].send_signal(signal.SIGTERM)
        self.procs[-1].wait(10)

    def reopen_relay(self, name):
        old = self.relays[name]
        os.unlink(old.path)
        self.relays[name] = floor_lab_v0724.Relay(old.path, old.port)
        os.chmod(old.path, 0o666)

    # ---------- other processes ----------
    def _drop(self, uid, gid, groups):
        def drop():
            os.setgroups(groups); os.setresgid(gid, gid, gid); os.setresuid(uid, uid, uid)
        return drop

    def run_as(self, uid, gid, groups, argv, *, cwd='/'):
        return subprocess.run([self.python, '-I', '-B', *argv], capture_output=True, text=True,
                              timeout=60, preexec_fn=self._drop(uid, gid, groups), env=_child_env(), cwd=cwd)

    def attack(self, ready, *, db_paths, key_paths):
        """Run every probe as a process with exactly the writer's UID, GID and groups (as root
        observed them in /proc, not as the writer reported them)."""
        spec = {'pid': ready['pid'], 'db_paths': [str(p) for p in db_paths],
                'key_paths': [str(p) for p in key_paths], 'inside_db': ready['db'],
                'inside_key': ready['key'], 'socket': ready['socket']}
        observed = ready['observed']
        uid, gid, groups = observed['uid'][0], observed['gid'][0], observed['groups']
        out = self.run_as(uid, gid, groups, [str(self.root / 'adv' / 'adversary_lab_v0724.py'), json.dumps(spec)])
        if out.returncode != 0:
            raise LabError(f'adversary failed: {out.stderr[-2000:]}')
        report = json.loads(out.stdout)
        if report['identity'] != {'uid': uid, 'gid': gid, 'groups': groups}:
            raise LabError(f'adversary identity differs from the writer: {report["identity"]}')
        return report

    def start_racer(self, *, inside_state, timeout=30):
        """The start-up race adversary, started before the writer as the service UID."""
        spec = {'mode': 'race', 'marker': WRITER_MARKER, 'inside_state': str(inside_state),
                'go': str(self.root / 'go'), 'timeout': timeout}
        proc = subprocess.Popen([self.python, '-I', '-B', str(self.root / 'adv' / 'adversary_lab_v0724.py'),
                                 json.dumps(spec)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                preexec_fn=self._drop(self.service_uid, self.service_gid, list(self.service_groups)),
                                env=_child_env(), cwd='/')
        self.background.append(proc)
        return proc

    def finish_racer(self, racer, timeout=60):
        (self.root / 'go').write_text('go'); os.chmod(self.root / 'go', 0o644)
        out, err = racer.communicate(timeout=timeout)
        if racer.returncode != 0:
            raise LabError(f'racer failed: {err[-2000:]}')
        return json.loads(out)

    def client(self, sock, op, *, request_id=b'\x31' * 16, target=b'new state by the client'):
        program = ('import sys, json, time\nsys.path.insert(0, sys.argv[3])\n'
                   'from writer_wire_v0724 import client_request, SET, STATUS\n'
                   'op = SET if sys.argv[2] == "set" else STATUS\n'
                   f'kw = dict(request_id={request_id!r}, target={target!r}) if op == SET else {{}}\n'
                   'begin = time.monotonic()\n'
                   f'reply = client_request(sys.argv[1], op=op, timeout={CLIENT_TIMEOUT}, **kw)\n'
                   'print(json.dumps([time.monotonic() - begin, reply]))\n')
        out = self.run_as(self.client_uid, self.client_gid, [self.client_gid],
                          ['-c', program, str(sock), op, str(self.root / 'adv')])
        if out.returncode != 0:
            raise LabError(f'client failed: {out.stderr[-1000:]}')
        self.client_seconds, reply = json.loads(out.stdout)      # of the request alone, without the client's start
        return reply


def _child_env():
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
    if os.environ.get('LD_LIBRARY_PATH'):
        env['LD_LIBRARY_PATH'] = os.environ['LD_LIBRARY_PATH']
    return env
