"""ADR-003 item 3 lab: start the writer under an OS policy and attack it as the same UID.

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
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
ENGINE_SPLIT = ROOT / 'prototypes' / 'engine_split'
RESEARCH = ROOT / 'research'
UNIT_TEMPLATE = HERE / 'eq3-writer.service'
SOCKET_TEMPLATE = HERE / 'eq3-writer.socket'
READY_PREFIX = 'EQ3-READY '
WRITER_MARKER = 'lab_writer_main.py'

# Probes by the kernel's ptrace access mode (ptrace(2), "Ptrace access mode checking"). Both kinds
# need a dumpable target for an unprivileged caller. Yama ptrace_scope >= 1 (Ubuntu's default is 1)
# restricts ATTACH-mode access to descendants of the caller; it does not touch READ-mode access, so
# /proc/<pid>/root (and with it the legacy commit) stays open to a same-UID process under Yama.
READ_MODE_PROBES = ('proc_fd_list', 'proc_root_db_open_rw', 'proc_environ_read')
ATTACH_MODE_PROBES = ('ptrace_seize', 'pidfd_getfd', 'proc_mem_open')
SOCKET_PROBES = ('socket_rename', 'socket_dir_bind')
# systemd's DynamicUser= range (systemd.exec(5), "DynamicUser=")
DYNAMIC_UID_MIN, DYNAMIC_UID_MAX = 61184, 65519

MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
PR_SET_NO_NEW_PRIVS = 38

# files the writer process needs (candidate service + codec + hardening + lab composition root)
WRITER_FILES = sorted(ENGINE_SPLIT.glob('eq3_*.py')) + [RESEARCH / 'equal3.py',
                                                        HERE / 'eq3_os_hardening.py',
                                                        HERE / 'lab_writer_main.py']
# the adversary's own toolkit: the research legacy API, the codec and the wire client
ADVERSARY_FILES = [RESEARCH / 'state_store.py', RESEARCH / 'equal3.py',
                   ENGINE_SPLIT / 'eq3_wire.py', ENGINE_SPLIT / 'eq3_engine.py',
                   ENGINE_SPLIT / 'eq3_anchor_types.py', HERE / 'lab_adversary.py']


@dataclass(frozen=True)
class Policy:
    boundary: bool = True
    no_new_privs: bool = True
    dumpable: str = 'exec'          # 'exec' | 'prctl' | 'off'
    root_socket: bool = True

    def __post_init__(self):
        if self.dumpable not in ('exec', 'prctl', 'off'):
            raise ValueError(self.dumpable)

    @classmethod
    def hardened(cls):
        return cls(True, True, 'exec', True)

    @classmethod
    def first_design(cls):
        """The policy of PR #5's first commit: non-dumpable only after the writer's own prctl,
        socket in a directory the service owns."""
        return cls(True, True, 'prctl', False)

    @classmethod
    def today(cls):
        """The research fixture of ADR-003 'Context': separate UID, private 0700 state directory
        owned by that UID at a host path, socket in a directory it owns, no no_new_privs,
        default dumpable."""
        return cls(False, False, 'off', False)

    def writer_args(self):
        args = []
        if self.dumpable == 'off':
            args.append('--lab-ablate-dumpable')
        elif self.dumpable == 'prctl':
            args.append('--lab-allow-dumpable-start')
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
        self.service_uid = service_uid
        self.service_gid = service_uid
        self.service_groups = []
        self.client_uid = client_uid
        self.client_gid = client_gid
        self.python = python
        self.procs = []
        self.background = []
        self.listener = None

    # ---------- layout ----------
    def stage_files(self):
        """Root-owned code, adversary toolkit, gate inputs and interpreter copy; readable (the
        interpreter: executable only), not writable, by the UIDs."""
        r = self.root
        os.chmod(r, 0o711)
        code = r / 'code'; adv = r / 'adv'
        for d, files in ((code, WRITER_FILES), (adv, ADVERSARY_FILES)):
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
        return self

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
        out = self.run_as(uid, gid, groups, [str(self.root / 'adv' / 'lab_adversary.py'), json.dumps(spec)])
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
        proc = subprocess.Popen([self.python, '-I', '-B', str(self.root / 'adv' / 'lab_adversary.py'),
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
        program = ('import sys, json\nsys.path.insert(0, sys.argv[3])\n'
                   'from eq3_wire import client_request, SET, STATUS\n'
                   'op = SET if sys.argv[2] == "set" else STATUS\n'
                   f'kw = dict(request_id={request_id!r}, target={target!r}) if op == SET else {{}}\n'
                   'print(json.dumps(client_request(sys.argv[1], op=op, **kw)))\n')
        out = self.run_as(self.client_uid, self.client_gid, [self.client_gid],
                          ['-c', program, str(sock), op, str(self.root / 'adv')])
        if out.returncode != 0:
            raise LabError(f'client failed: {out.stderr[-1000:]}')
        return json.loads(out.stdout)


_SYSTEMD_UNSAFE = set(' \t\n"\'\\%$;')


def render_unit(template: str, replace: dict, *, environment=None):
    """A lab copy of a unit template: the named directives replaced (each must occur exactly
    once), Environment= lines added after ExecStart=, every other line byte-identical."""
    for key, value in replace.items():
        if key == 'Description':
            continue
        for arg in value.split(' '):
            if not arg or set(arg) & _SYSTEMD_UNSAFE:
                raise LabError(f'value not safe for {key}= without quoting: {arg!r}')
    seen = dict.fromkeys(replace, 0)
    out = []
    for line in template.splitlines():
        key = line.split('=', 1)[0] if '=' in line and not line.startswith('#') else None
        if key in replace:
            seen[key] += 1
            out.append(f'{key}={replace[key]}')
            if key == 'ExecStart':
                for env_key, env_value in sorted((environment or {}).items()):
                    if set(env_value) & _SYSTEMD_UNSAFE:
                        raise LabError(f'environment value not safe for Environment=: {env_value!r}')
                    out.append(f'Environment={env_key}={env_value}')
        else:
            out.append(line)
    if any(n != 1 for n in seen.values()):
        raise LabError(f'template directives not exactly once: {seen}')
    return '\n'.join(out) + '\n'


def systemd_is_pid1():
    try:
        return Path('/proc/1/comm').read_text().strip() == 'systemd'
    except OSError:
        return False


class SystemdLab(Lab):
    """The same lab with systemd as the launcher: rendered copies of eq3-writer.socket and
    eq3-writer.service in /run/systemd/system, a dynamic UID, state below /var/lib/private, the
    socket bound by systemd. Needs systemd as PID 1.

    The staging directory must be visible inside the unit's namespace: not below /tmp or
    /var/tmp (PrivateTmp=yes) nor /home, /root (ProtectHome=yes)."""

    UNIT_DIR = Path('/run/systemd/system')

    def __init__(self, root: Path, *, client_uid: int, client_gid: int, python: str = sys.executable):
        super().__init__(root, service_uid=-1, client_uid=client_uid, client_gid=client_gid, python=python)
        if not systemd_is_pid1():
            raise LabError('systemd is not PID 1 on this host')
        self.name = 'eq3-oslab-' + os.urandom(4).hex()
        self.unit = self.UNIT_DIR / f'{self.name}.service'
        self.socket_unit = self.UNIT_DIR / f'{self.name}.socket'
        self.state = Path('/var/lib/private') / self.name
        self.state_link = Path('/var/lib') / self.name
        self.socket_path = Path('/run') / f'{self.name}.sock'
        self.started = False

    def stage(self):
        self.stage_files()
        return self

    def systemctl(self, *args, check=True):
        out = subprocess.run(['systemctl', *args], capture_output=True, text=True, timeout=60)
        if check and out.returncode != 0:
            raise LabError(f'systemctl {" ".join(args)}: {out.stderr.strip()}')
        return out

    def journal(self):
        out = subprocess.run(['journalctl', '--no-pager', '-o', 'cat', '-u', self.unit.name],
                             capture_output=True, text=True, timeout=30)
        return out.stdout

    def render(self, extra=(), *, interpreter=None):
        exec_start = [str(interpreter or self.exec_only_python), '-I', '-B', str(self.root / 'code' / WRITER_MARKER),
                      '--socket', str(self.socket_path),
                      '--client-uid', str(self.client_uid), '--socket-gid', str(self.client_gid),
                      '--public-key', str(self.root / 'pub'), '--gate', str(self.root / 'gate'),
                      '--sig', str(self.root / 'sig'), '--lab-synthetic-runtime-approval', *extra]
        env = {'LD_LIBRARY_PATH': os.environ['LD_LIBRARY_PATH']} if os.environ.get('LD_LIBRARY_PATH') else None
        service = render_unit(UNIT_TEMPLATE.read_text(), {
            'ExecStart': ' '.join(exec_start), 'StateDirectory': self.name,
            'Requires': f'{self.name}.socket', 'After': f'{self.name}.socket',
            'Description': f'Equal3 writer OS-policy lab {self.name} (research prototype, release NO-GO)'},
            environment=env)
        sock = render_unit(SOCKET_TEMPLATE.read_text(), {
            'ListenStream': str(self.socket_path), 'SocketGroup': str(self.client_gid),
            'Description': f'Equal3 writer socket, OS-policy lab {self.name}'})
        return service, sock

    def start_writer(self, *, extra=(), timeout=30.0, interpreter=None):
        service, sock = self.render(extra, interpreter=interpreter)
        self.unit.write_text(service); os.chmod(self.unit, 0o644)
        self.socket_unit.write_text(sock); os.chmod(self.socket_unit, 0o644)
        self.systemctl('daemon-reload')
        self.started = True
        self.systemctl('start', self.socket_unit.name)
        self.systemctl('start', self.unit.name)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ready = read_ready(self.journal())
            if ready is not None:
                main_pid = int(self.systemctl('show', '-p', 'MainPID', '--value', self.unit.name).stdout)
                if ready['pid'] != main_pid:
                    raise LabError(f'ready line pid {ready["pid"]} is not the unit MainPID {main_pid}')
                ready['observed'] = observe_process(main_pid)
                o = ready['observed']
                self.service_uid, self.service_gid, self.service_groups = o['uid'][0], o['gid'][0], o['groups']
                return ready
            if self.systemctl('is-failed', '--quiet', self.unit.name, check=False).returncode == 0:
                break
            time.sleep(0.05)
        raise LabError(f'unit not ready: {self.journal()[-4000:]}')

    def stop(self):
        if self.started:
            for unit in (self.unit, self.socket_unit):
                self.systemctl('stop', unit.name, check=False)
                self.systemctl('reset-failed', unit.name, check=False)
        removed = False
        for unit in (self.unit, self.socket_unit):
            if unit.exists():
                unit.unlink(); removed = True
        if removed:
            self.systemctl('daemon-reload', check=False)
        if self.state_link.is_symlink():
            self.state_link.unlink()
        shutil.rmtree(self.state, ignore_errors=True)
        if self.socket_path.is_socket():
            self.socket_path.unlink()


def _child_env():
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
    if os.environ.get('LD_LIBRARY_PATH'):
        env['LD_LIBRARY_PATH'] = os.environ['LD_LIBRARY_PATH']
    return env
