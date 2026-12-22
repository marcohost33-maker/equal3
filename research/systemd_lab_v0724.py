"""Research v0.7.24. Release decision: NO-GO. A lab on one host, run as root; not an operated deployment.

Runs the v0.7.24 writer from the unit files of this version with systemd as the launcher: eq3-writer.service
and .socket, and one eq3-witness@.service/.socket pair per witness. launch_lab_v0724.py reproduces the
boundary with namespaces; what it does not have is what only the units bring (seccomp filter, read-only
file system, private /tmp, no writable-executable memory, one dynamic UID per relay).

The units are installed in /run/systemd/system under lab names. Only the lines in render() differ from
the shipped files; each must occur exactly once in the template. The unit files are otherwise the ones
that test_writer_os_policy_v0724.UnitFile compares directive by directive.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import time

import launch_lab_v0724 as launch

HERE = Path(__file__).resolve().parent
UNIT_DIR = Path('/run/systemd/system')
_UNSAFE = set(' \t\n"\'\\%$;')


def systemd_is_pid1():
    try:
        return Path('/proc/1/comm').read_text().strip() == 'systemd'
    except OSError:
        return False


def render(name: str, replace: dict) -> str:
    """The shipped unit `name` with the given directives replaced, every other line byte-identical."""
    seen, out = dict.fromkeys(replace, 0), []
    for line in (HERE / name).read_text(encoding='utf-8').splitlines():
        key = line.split('=', 1)[0]
        if key in replace:
            seen[key] += 1
            line = '%s=%s' % (key, replace[key])
        out.append(line)
    if any(count != 1 for count in seen.values()):
        raise launch.LabError('template directives not exactly once: %s' % seen)
    return '\n'.join(out) + '\n'


class SystemdLab(launch.Lab):
    """The staging directory must be visible inside the units: not below /tmp, /var/tmp, /home or /root."""

    def __init__(self, root: Path, **kw):
        super().__init__(root, service_uid=0, **kw)
        if not systemd_is_pid1():
            raise launch.LabError('systemd is not PID 1 on this host')
        self.name = 'eq3-lab-' + os.urandom(4).hex()
        self.writer, self.writer_socket = self.name + '.service', self.name + '.socket'
        self.socket_path = Path('/run') / (self.name + '.sock')
        self.units = {}

    # ---------- layout ----------
    def stage(self, policy=None):
        self.policy = policy or launch.Policy.hardened()
        self.stage_files()
        self.real_state = Path('/var/lib/private') / self.name      # what StateDirectory= will use
        self.inside_state = Path('/var/lib') / self.name
        self.real_state.parent.mkdir(mode=0o700, exist_ok=True)
        self.real_state.mkdir(mode=0o700)
        (self.root / 'sock').mkdir()                                # of the lab's own relays, replaced below
        self.provision()                                            # systemd hands it to the dynamic UID
        self.start_witnesses()
        for name, entry in zip(launch.WITNESSES, self.witness_entries):
            self.relays.pop(name).close()
            entry['relay'] = str(self.relay_path(name))
            (self.root / (name + '.conf')).write_text('WITNESS=%s\n' % entry['tcp'].removeprefix('http://'))
        self.write_witness_config(self.witness_entries)
        return self

    def relay_unit(self, name, kind):
        return '%s-witness@%s.%s' % (self.name, name, kind)

    def relay_path(self, name):
        return Path('/run') / ('%s-%s.sock' % (self.name, name))

    def give_state_to_the_service(self):
        for p in self.real_state.iterdir():
            os.chmod(p, 0o600)                                      # StateDirectory= changes the owner

    # ---------- units ----------
    def render_units(self, extra):
        r = self.root
        command = [self.exec_only_python, '-I', '-B', r / 'code' / launch.WRITER_MARKER,
                   '--socket', self.socket_path, '--client-uid', self.client_uid, '--socket-gid', self.client_gid,
                   '--public-key', r / 'pub', '--gate', r / 'gate', '--sig', r / 'sig',
                   '--lab-synthetic-runtime-approval', '--witnesses', self.witness_config, *extra]
        command = [str(arg) for arg in command]
        if any(not arg or set(arg) & _UNSAFE for arg in command):
            raise launch.LabError('argument needs quoting in a unit file: %r' % command)
        start = ' '.join(command)
        if os.environ.get('LD_LIBRARY_PATH'):
            start += '\nEnvironment=LD_LIBRARY_PATH=' + os.environ['LD_LIBRARY_PATH']
        units = {
            self.writer: render('eq3-writer.service', {
                'ExecStart': start, 'StateDirectory': self.name, 'Requires': self.writer_socket, 'After': self.writer_socket}),
            self.writer_socket: render('eq3-writer.socket', {
                'ListenStream': self.socket_path, 'SocketGroup': self.client_gid})}
        # installed as templates, like the shipped files: the dynamic user of an instance comes from there
        sock = self.relay_unit('%i', 'socket')
        units[self.relay_unit('', 'service')] = render('eq3-witness@.service', {
            'EnvironmentFile': r / '%i.conf', 'User': self.name + '-%i', 'Requires': sock, 'After': sock})
        units[self.relay_unit('', 'socket')] = render('eq3-witness@.socket', {
            'ListenStream': self.relay_path('%i'), 'Before': self.writer,
            'WantedBy': 'sockets.target ' + self.writer})
        return units

    def started_units(self):
        return [self.writer, self.writer_socket,
                *(self.relay_unit(name, kind) for name in launch.WITNESSES for kind in ('service', 'socket'))]

    def systemctl(self, *args, check=True):
        out = subprocess.run(['systemctl', *args], capture_output=True, text=True, timeout=60)
        if check and out.returncode != 0:
            raise launch.LabError('systemctl %s: %s' % (' '.join(args), out.stderr.strip()))
        return out

    def show(self, unit, key):
        return self.systemctl('show', '-p', key, '--value', unit).stdout.strip()

    def start_writer(self, *, extra=(), timeout=30.0):
        self.units = self.render_units(extra)
        for unit, text in self.units.items():
            (UNIT_DIR / unit).write_text(text)
            os.chmod(UNIT_DIR / unit, 0o644)
        # only the relay sockets are enabled: the writer has to pull them in by itself
        self.systemctl('daemon-reload')
        self.systemctl('enable', '--runtime', *(self.relay_unit(n, 'socket') for n in launch.WITNESSES))
        self.systemctl('start', self.writer)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ready = launch.read_ready(self.writer_log())
            if ready is not None:
                if ready['pid'] != int(self.show(self.writer, 'MainPID')):
                    raise launch.LabError('the ready line is not from the main process: ' + self.writer_log()[-4000:])
                ready['observed'] = launch.observe_process(ready['pid'])
                return None, ready
            if self.systemctl('is-failed', '--quiet', self.writer, check=False).returncode == 0:
                break
            time.sleep(0.05)
        raise launch.LabError('unit not ready: ' + self.writer_log()[-4000:])

    def writer_log(self):
        subprocess.run(['journalctl', '--sync'], capture_output=True, timeout=30)
        return subprocess.run(['journalctl', '--no-pager', '-o', 'cat', '-u', self.writer],
                              capture_output=True, text=True, timeout=30).stdout

    def relay_pids(self):
        return {n: int(self.show(self.relay_unit(n, 'service'), 'MainPID')) for n in launch.WITNESSES}

    def stop(self):
        installed = [u for u in self.units if (UNIT_DIR / u).exists()]
        if installed:
            self.systemctl('disable', '--runtime', *(self.relay_unit(n, 'socket') for n in launch.WITNESSES), check=False)
            self.systemctl('stop', *self.started_units(), check=False)
            self.systemctl('reset-failed', *self.started_units(), check=False)
            for unit in installed:
                (UNIT_DIR / unit).unlink(missing_ok=True)
            self.systemctl('daemon-reload', check=False)
        if getattr(self, 'real_state', None) is not None:
            if self.inside_state.is_symlink():
                self.inside_state.unlink()
            shutil.rmtree(self.real_state, ignore_errors=True)
        super().stop()


# Run inside the relay's UID: may it take over another relay?
TAKEOVER = '''import errno, json, os, sys
out = {}
for pid in map(int, sys.argv[1:]):
    try:
        os.kill(pid, 0); signal = 'ok'
    except OSError as exc:
        signal = errno.errorcode[exc.errno]
    try:
        os.listdir('/proc/%d/fd' % pid); fds = 'ok'
    except OSError as exc:
        fds = errno.errorcode[exc.errno]
    out[pid] = [signal, fds]
print(json.dumps(out))
'''


def takeover(lab, uid, gid, pids):
    out = lab.run_as(uid, gid, [], ['-c', TAKEOVER, *map(str, pids)])
    if out.returncode != 0:
        raise launch.LabError(out.stderr[-1000:])
    return {int(pid): tuple(found) for pid, found in json.loads(out.stdout).items()}
