"""ADR-003 item 3 lab: start the writer under an OS policy and attack it as the same UID.

Release decision: NO-GO. A lab on one host, run as root; not an operated deployment.

The launcher reproduces, with plain Linux primitives, the steps of systemd's DynamicUser=yes +
StateDirectory= + NoNewPrivileges=yes that matter for the boundary (systemd.exec(5)):

  boundary      the state directory lives below a root-owned 0700 directory (systemd:
                /var/lib/private), so no unprivileged process can reach it by path. The writer
                reaches it only through a bind mount inside its own private mount namespace.
  no_new_privs  PR_SET_NO_NEW_PRIVS before execve: nothing the writer executes can gain
                privileges through setuid/setgid bits or file capabilities.
  non_dumpable  done by the writer itself after execve (eq3_os_hardening.harden_process), because
                execve resets the flag; it closes ptrace, /proc/<pid>/{fd,root,mem,environ} and
                pidfd_getfd to other processes of the same UID.

Each measure can be switched off (Policy) so the tests can show that it is necessary. The
eq3-writer.service unit is the deployment shape of the same policy; on a host where systemd is
PID 1 the tests also run the writer from a rendered copy of that unit.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
ENGINE_SPLIT = ROOT / 'prototypes' / 'engine_split'
RESEARCH = ROOT / 'research'

UNIT_TEMPLATE = HERE / 'eq3-writer.service'

# Probes by the kernel's ptrace access mode (ptrace(2), "Ptrace access mode checking"). Both kinds
# need a dumpable target for an unprivileged caller. Yama ptrace_scope >= 1 (Ubuntu's default is 1)
# restricts ATTACH-mode access to descendants of the caller; it does not touch READ-mode access, so
# /proc/<pid>/root (and with it the legacy commit) stays open to a same-UID process under Yama.
READ_MODE_PROBES = ('proc_fd_list', 'proc_root_db_open_rw', 'proc_environ_read')
ATTACH_MODE_PROBES = ('ptrace_seize', 'pidfd_getfd', 'proc_mem_open')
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
    non_dumpable: bool = True

    @classmethod
    def hardened(cls):
        return cls(True, True, True)

    @classmethod
    def today(cls):
        """The research fixture of ADR-003 'Context': separate UID, private 0700 state directory
        owned by that UID at a host path, no no_new_privs, default dumpable."""
        return cls(False, False, False)

    def writer_args(self):
        args = []
        if not self.non_dumpable:
            args.append('--lab-ablate-dumpable')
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


class Lab:
    """One lab directory: staging, writer start, adversary and client runs, cleanup."""

    def __init__(self, root: Path, *, service_uid: int, client_uid: int, client_gid: int,
                 python: str = sys.executable):
        if os.geteuid() != 0:
            raise LabError('the lab launcher needs root (it creates UIDs, namespaces and mounts)')
        self.root = Path(root)
        self.service_uid = service_uid
        self.service_gid = service_uid
        self.service_groups = [client_gid]
        self.client_uid = client_uid
        self.client_gid = client_gid
        self.python = python
        self.procs = []

    # ---------- layout ----------
    def stage_files(self):
        """Root-owned code, adversary toolkit and gate inputs; readable, not writable, by the UIDs."""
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

    def stage(self, policy: Policy):
        r = self.root
        self.stage_files()
        run = r / 'run'; run.mkdir()
        os.chown(run, self.service_uid, self.client_gid); os.chmod(run, 0o710)
        if policy.boundary:
            private = r / 'private'; private.mkdir(); os.chmod(private, 0o700)     # boundary, root 0700
            real = private / 'eq3'
            inside = r / 'state'; inside.mkdir(); os.chmod(inside, 0o755)          # empty mount point
        else:
            shared = r / 'open'; shared.mkdir(); os.chmod(shared, 0o755)
            real = inside = shared / 'eq3'
        real.mkdir()
        os.chown(real, self.service_uid, self.service_uid); os.chmod(real, 0o700)
        self.policy, self.real_state, self.inside_state, self.run = policy, real, inside, run
        return self

    def suid_probe(self):
        """A setuid-root copy of id(1): stands for any setuid program a compromised writer could run."""
        target = self.root / 'suid_id'
        shutil.copyfile(shutil.which('id') or '/usr/bin/id', target)
        os.chown(target, 0, 0); os.chmod(target, 0o4755)
        return target

    # ---------- writer ----------
    def start_writer(self, *, extra=(), wait_socket=True, timeout=20.0, ablation_flags=True):
        """Start the writer under self.policy. ablation_flags=False withholds the --lab-ablate-*
        switches, so a policy without no_new_privs shows the writer's own fail-closed check."""
        policy, libc = self.policy, _libc()
        real, inside = bytes(self.real_state), bytes(self.inside_state)
        uid, gid, groups = self.service_uid, self.service_uid, [self.client_gid]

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

        log = open(self.root / f'writer-{len(self.procs)}.log', 'wb')
        cmd = [self.python, '-I', '-B', str(self.root / 'code' / 'lab_writer_main.py'),
               '--state', str(self.inside_state), '--run', str(self.run),
               '--client-uid', str(self.client_uid), '--socket-gid', str(self.client_gid),
               '--public-key', str(self.root / 'pub'), '--gate', str(self.root / 'gate'),
               '--sig', str(self.root / 'sig'), '--lab-synthetic-runtime-approval',
               *(policy.writer_args() if ablation_flags else ()), *extra]
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                close_fds=True, env=_child_env(), preexec_fn=pre_exec)
        log.close()
        self.procs.append(proc)
        ready_file = self.run / 'ready.json'
        sock = self.run / 's.sock'
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None and not ready_file.exists():
                return proc, None
            if ready_file.exists() and (not wait_socket or sock.exists()):
                return proc, json.loads(ready_file.read_text())
            time.sleep(0.02)
        raise LabError(f'writer not ready: {self.writer_log()}')

    def writer_log(self, index=-1):
        logs = sorted(self.root.glob('writer-*.log'))
        return logs[index].read_text(errors='replace')[-2000:] if logs else ''

    def stop(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait(5)

    # ---------- other processes ----------
    def run_as(self, uid, gid, groups, argv, *, cwd='/'):
        def drop():
            os.setgroups(groups); os.setresgid(gid, gid, gid); os.setresuid(uid, uid, uid)
        out = subprocess.run([self.python, '-I', '-B', *argv], capture_output=True, text=True,
                             timeout=60, preexec_fn=drop, env=_child_env(), cwd=cwd)
        return out

    def attack(self, ready, *, db_paths, key_paths):
        """Run every probe as a process with exactly the writer's UID, GID and groups."""
        spec = {'pid': ready['pid'], 'db_paths': [str(p) for p in db_paths],
                'key_paths': [str(p) for p in key_paths], 'inside_db': ready['db'],
                'inside_key': ready['key'], 'socket': ready['socket']}
        out = self.run_as(self.service_uid, self.service_gid, self.service_groups,
                          [str(self.root / 'adv' / 'lab_adversary.py'), json.dumps(spec)])
        if out.returncode != 0:
            raise LabError(f'adversary failed: {out.stderr[-2000:]}')
        report = json.loads(out.stdout)
        writer = ready['hardening']
        if report['identity'] != {'uid': writer['uid'], 'gid': writer['gid'], 'groups': writer['groups']}:
            raise LabError(f'adversary identity differs from the writer: {report["identity"]}')
        return report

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


def yama_ptrace_scope():
    """kernel.yama.ptrace_scope, or None without Yama (then it restricts nothing)."""
    try:
        return int(Path('/proc/sys/kernel/yama/ptrace_scope').read_text())
    except FileNotFoundError:
        return None


def attach_mode_open_to_same_uid():
    """Whether a dumpable same-UID non-descendant may ptrace-attach on this host."""
    return yama_ptrace_scope() in (None, 0)


_SYSTEMD_UNSAFE = set(' \t\n"\'\\%$;')


def render_unit(template: str, *, name: str, exec_start, supplementary_group: int, environment=None):
    """A lab copy of eq3-writer.service: ExecStart, directory names and the client group replaced,
    every other line byte-identical. Each replaced directive must occur exactly once."""
    for arg in exec_start:
        if not arg or set(arg) & _SYSTEMD_UNSAFE:
            raise LabError(f'argument not safe for ExecStart= without quoting: {arg!r}')
    replace = {'ExecStart': ' '.join(exec_start), 'StateDirectory': name, 'RuntimeDirectory': name,
               'SupplementaryGroups': str(supplementary_group),
               'Description': f'Equal3 writer OS-policy lab {name} (research prototype, release NO-GO)'}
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
    """The same lab with systemd as the launcher: a rendered copy of eq3-writer.service in
    /run/systemd/system, a dynamic UID, state below /var/lib/private. Needs systemd as PID 1.

    The staging directory must be visible inside the unit's namespace: not below /tmp or
    /var/tmp (PrivateTmp=yes) nor /home, /root (ProtectHome=yes)."""

    UNIT_DIR = Path('/run/systemd/system')

    def __init__(self, root: Path, *, client_uid: int, client_gid: int, python: str = sys.executable):
        super().__init__(root, service_uid=-1, client_uid=client_uid, client_gid=client_gid, python=python)
        if not systemd_is_pid1():
            raise LabError('systemd is not PID 1 on this host')
        self.name = 'eq3-oslab-' + os.urandom(4).hex()
        self.unit = self.UNIT_DIR / f'{self.name}.service'
        self.state = Path('/var/lib/private') / self.name
        self.state_link = Path('/var/lib') / self.name
        self.run = Path('/run') / self.name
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
        out = subprocess.run(['journalctl', '--no-pager', '-o', 'cat', '-n', '60', '-u', self.unit.name],
                             capture_output=True, text=True, timeout=30)
        return out.stdout[-4000:]

    def render(self, extra=()):
        exec_start = [self.python, '-I', '-B', str(self.root / 'code' / 'lab_writer_main.py'),
                      '--client-uid', str(self.client_uid), '--socket-gid', str(self.client_gid),
                      '--public-key', str(self.root / 'pub'), '--gate', str(self.root / 'gate'),
                      '--sig', str(self.root / 'sig'), '--prepare-socket-dir',
                      '--lab-synthetic-runtime-approval', *extra]
        env = {'LD_LIBRARY_PATH': os.environ['LD_LIBRARY_PATH']} if os.environ.get('LD_LIBRARY_PATH') else None
        return render_unit(UNIT_TEMPLATE.read_text(), name=self.name, exec_start=exec_start,
                           supplementary_group=self.client_gid, environment=env)

    def start_writer(self, *, extra=(), timeout=30.0):
        self.unit.write_text(self.render(extra)); os.chmod(self.unit, 0o644)
        self.systemctl('daemon-reload')
        self.started = True
        self.systemctl('start', self.unit.name)
        ready_file, sock = self.run / 'ready.json', self.run / 's.sock'
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if ready_file.exists() and sock.exists():
                ready = json.loads(ready_file.read_text())
                main_pid = int(self.systemctl('show', '-p', 'MainPID', '--value', self.unit.name).stdout)
                if ready['pid'] != main_pid:
                    raise LabError(f'ready.json pid {ready["pid"]} is not the unit MainPID {main_pid}')
                h = ready['hardening']
                self.service_uid, self.service_gid, self.service_groups = h['uid'], h['gid'], h['groups']
                return ready
            if self.systemctl('is-failed', '--quiet', self.unit.name, check=False).returncode == 0:
                break
            time.sleep(0.05)
        raise LabError(f'unit not ready: {self.journal()}')

    def process_status(self, pid):
        fields = {}
        for line in Path(f'/proc/{pid}/status').read_text().splitlines():
            key, _, value = line.partition(':')
            fields[key] = value.split()
        return fields

    def stop(self):
        if self.started:
            self.systemctl('stop', self.unit.name, check=False)
            self.systemctl('reset-failed', self.unit.name, check=False)
        if self.unit.exists():
            self.unit.unlink()
            self.systemctl('daemon-reload', check=False)
        if self.state_link.is_symlink():
            self.state_link.unlink()
        shutil.rmtree(self.state, ignore_errors=True)


def _child_env():
    env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}
    if os.environ.get('LD_LIBRARY_PATH'):
        env['LD_LIBRARY_PATH'] = os.environ['LD_LIBRARY_PATH']
    return env
