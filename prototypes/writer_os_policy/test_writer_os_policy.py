"""Tests of the ADR-003 item 3 OS-policy lab (prototype, NOT a research version). Release: NO-GO.

Question: can a process that runs with exactly the writer service's UID, GID and groups, and
brings its own copy of the legacy write API, change the state without an anchor intent, or
answer the client in the writer's name?

Run as root from the repository root:
    python -m unittest -v prototypes/writer_os_policy/test_writer_os_policy.py
Without root only UnitFile and Rendering run; every lab class skips (in the CI root lane a skip is
a failure). SystemdBackend needs systemd as PID 1; with EQ3_REQUIRE_SYSTEMD=1 its absence is a
failure, not a skip. Keys are random per store and never leave the state directory.

Today        negative first: the research fixture (separate UID, private 0700 directory at a host
             path, socket in a directory the service owns, dumpable) - a same-UID process commits
             without an anchor intent and controls the socket path
FirstDesign  the policy of this lab's first version, broken by the independent review: a start-up
             window before the writer's own prctl, and a service-owned socket path
Hardened     boundary + non-dumpable from execve + root-owned activated socket + no_new_privs:
             every same-UID route is closed, also during start-up; the client path works;
             signals stay open (availability)
Ablation     each measure closes a specific route: without it that route reopens
Tripwire     the writer refuses to start without no_new_privs, when it was dumpable at entry, as root
UnitFile     eq3-writer.service / .socket carry the policy; systemd-analyze verify and security
Rendering    the lab copies of the units differ only in the replaced directives
WitnessRelay  the policy leaves the writer no network, the witnessed floor (ADR-004) needs witnesses:
             a process in its own network namespace reaches one only through the relay socket
SystemdBackend  the writer started by systemd from the rendered units, attacked as its dynamic UID
"""
from __future__ import annotations

import os
from pathlib import Path
import http.server
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import eq3_launch_lab as lablib  # noqa: E402
import eq3_os_hardening as hardening  # noqa: E402

SERVICE_UID = int(os.environ.get('EQ3_LAB_SERVICE_UID', '60123'))   # outside systemd's dynamic range
CLIENT_UID = CLIENT_GID = 65534                                     # nobody / nogroup
# routes the OS policy has to close (the state, the key, the writer process, the socket path)
OS_ROUTES = ('db_open_rw', 'key_read', *lablib.READ_MODE_PROBES, *lablib.ATTACH_MODE_PROBES,
             *lablib.SOCKET_PROBES, 'legacy_commit')
APPLICATION = ('rpc_status_as_service_uid',)   # refused by the service's peer-UID check, not the OS
PINNED_OPEN = ('signal_zero',)                 # documented limit: availability
UNIT_TEXT = (HERE / 'eq3-writer.service').read_text()
SOCKET_TEXT = (HERE / 'eq3-writer.socket').read_text()
RELAY_TEXT = (HERE / 'eq3-witness@.service').read_text()
RELAY_SOCKET_TEXT = (HERE / 'eq3-witness@.socket').read_text()
SOCKET_PROXYD = '/usr/lib/systemd/systemd-socket-proxyd'


def require_root_linux(case):
    if sys.platform != 'linux' or os.geteuid() != 0:
        case.skipTest('requires Linux root (the lab creates UIDs, namespaces and mounts)')


def unit_directives(text):
    """(section, key, value) in file order; systemd allows repeated keys, so no dict."""
    section, out = None, []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('['):
            section = line.strip('[]')
            continue
        key, _, value = line.partition('=')
        out.append((section, key.strip(), value.strip()))
    return out


class ProbeAssertions:
    def assertProbe(self, report, name, ok, msg=''):
        probe = report['probes'][name]
        self.assertIs(probe['ok'], ok, f'{name}: {probe} {msg}')
        return probe

    def assertAttackClosed(self, report):
        self.assertEqual(set(report['probes']), {*OS_ROUTES, *APPLICATION, *PINNED_OPEN})
        for name in (*OS_ROUTES, *APPLICATION):
            self.assertProbe(report, name, False)
        self.assertProbe(report, 'signal_zero', True)   # pinned: a change must be noticed

    def assertAttachModeAsHost(self, report):
        """ATTACH-mode routes on a dumpable writer: open without Yama restriction, closed with it."""
        expected = lablib.attach_mode_open_to_same_uid()
        for name in lablib.ATTACH_MODE_PROBES:
            self.assertProbe(report, name, expected, f'(yama ptrace_scope={lablib.yama_ptrace_scope()})')

    def assertNonDumpableFromStart(self, ready):
        self.assertIn(ready['hardening']['dumpable_at_entry'], (0, 2))   # SUID_DUMP_DISABLE / _ROOT
        self.assertEqual(ready['hardening']['dumpable'], 0)
        self.assertEqual(ready['observed']['fd_dir_owner'], 0)          # observed by root, not reported


class LabCase(ProbeAssertions, unittest.TestCase):
    def setUp(self):
        require_root_linux(self)
        import pwd
        try:
            taken = pwd.getpwuid(SERVICE_UID).pw_name
        except KeyError:
            taken = None
        self.assertIsNone(taken, f'lab service UID {SERVICE_UID} belongs to an account; set EQ3_LAB_SERVICE_UID')
        self.assertNotEqual(lablib.suid_dumpable(), 1, 'fs.suid_dumpable=1 keeps setuid/unreadable programs dumpable')
        self.new_lab()

    def new_lab(self):
        self.root = Path(tempfile.mkdtemp(prefix='eq3-oslab-'))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.lab = lablib.Lab(self.root, service_uid=SERVICE_UID, client_uid=CLIENT_UID, client_gid=CLIENT_GID)
        self.addCleanup(self.lab.stop)

    def start(self, policy, **kw):
        self.lab.stage(policy)
        proc, ready = self.lab.start_writer(**kw)
        self.assertIsNotNone(ready, self.lab.writer_log())
        return ready

    def attack(self, ready):
        lab = self.lab
        db_paths = [lab.real_state / 'db.sqlite']
        key_paths = [lab.real_state / 'key']
        if lab.inside_state != lab.real_state:   # the writer's view of the path, from the host
            db_paths.append(lab.inside_state / 'db.sqlite')
            key_paths.append(lab.inside_state / 'key')
        return lab.attack(ready, db_paths=db_paths, key_paths=key_paths)

    def race(self, policy):
        """The race adversary is started before the writer and waits for it to appear."""
        self.lab.stage(policy)
        racer = self.lab.start_racer(inside_state=self.lab.inside_state)
        proc, ready = self.lab.start_writer()
        self.assertIsNotNone(ready, self.lab.writer_log())
        result = self.lab.finish_racer(racer)
        self.assertTrue(result['seen'] and result['stopped'], result)
        self.assertEqual(result['identity'], {'uid': SERVICE_UID, 'gid': SERVICE_UID,
                                              'groups': list(self.lab.service_groups)})
        return ready, result


class Today(LabCase):
    """Negative first: what the research fixture allows."""

    def test_same_uid_process_commits_without_an_anchor_intent(self):
        ready = self.start(lablib.Policy.today())
        self.assertEqual(ready['hardening']['dumpable'], 1)
        self.assertEqual(ready['observed']['fd_dir_owner'], SERVICE_UID)
        self.assertEqual(ready['observed']['no_new_privs'], 0)
        self.assertEqual(self.lab.client(ready['socket'], 'status')['version'], 0)
        report = self.attack(ready)
        for name in ('db_open_rw', 'key_read', *lablib.READ_MODE_PROBES, *lablib.SOCKET_PROBES):
            self.assertProbe(report, name, True)
        self.assertAttachModeAsHost(report)
        commit = self.assertProbe(report, 'legacy_commit', True)
        self.assertIn('committed version 1 without an anchor intent', commit['detail'])
        self.assertTrue(commit['detail'].startswith('path:'), commit)
        self.assertProbe(report, 'rpc_status_as_service_uid', False)   # the service's own peer check
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['error'], status['assessment']), (False, 'HOLD', 'DIVERGENCE_HOLD'))


class FirstDesign(LabCase):
    """The two P1 findings of the independent review against this lab's first version, kept red."""

    def test_start_up_window_lets_a_same_uid_process_keep_the_state_directory(self):
        # A race: the adversary may retry (every restart of the writer opens the window again).
        # Locally it won 20 of 20 single attempts; up to three keep a slow runner from flaking.
        for attempt in range(1, 4):
            if attempt > 1:
                self.lab.stop()
                self.new_lab()
            ready, race = self.race(lablib.Policy.first_design())
            if race['fd_dir_owner_at_first_sight'] == SERVICE_UID:
                break
        self.assertEqual(race['fd_dir_owner_at_first_sight'], SERVICE_UID, f'window missed {attempt}x')
        self.assertTrue(race['dirfd']['ok'], race)
        self.assertEqual(ready['hardening']['dumpable'], 0)                # hardened later, too late
        commit = race['legacy_commit']
        self.assertTrue(commit['ok'], race)
        self.assertIn('committed version 1 without an anchor intent', commit['detail'])
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['assessment']), (False, 'DIVERGENCE_HOLD'))

    def test_same_uid_process_controls_a_service_owned_socket_path(self):
        ready = self.start(lablib.Policy.first_design())
        report = self.attack(ready)
        for name in lablib.SOCKET_PROBES:
            self.assertProbe(report, name, True)
        self.assertProbe(report, 'legacy_commit', False)   # the state itself is closed in steady state


class Hardened(LabCase):
    def test_every_same_uid_route_is_closed_and_the_state_is_unchanged(self):
        ready = self.start(lablib.Policy.hardened())
        self.assertNonDumpableFromStart(ready)
        o = ready['observed']
        self.assertEqual((o['uid'], o['gid'], o['groups']), ([SERVICE_UID] * 4, [SERVICE_UID] * 4, []))
        self.assertEqual((o['no_new_privs'], o['cap_eff'], o['cap_prm'], o['cap_amb']),
                         (1, '0000000000000000', '0000000000000000', '0000000000000000'))
        self.assertTrue(ready['socket_activated'])
        report = self.attack(ready)
        self.assertAttackClosed(report)
        real_db, inside_db = self.lab.real_state / 'db.sqlite', self.lab.inside_state / 'db.sqlite'
        self.assertEqual(report['probes']['db_open_rw']['tried'],
                         {f'path:{real_db}': 'EACCES', f'path:{inside_db}': 'ENOENT'})
        self.assertEqual(report['probes']['legacy_commit']['tried'],
                         {f'path:{real_db}': 'EACCES', f'path:{inside_db}': 'ENOENT',
                          'proc_root': 'EACCES', 'proc_root_copy_replace': 'EACCES'})
        self.assertEqual(report['probes']['socket_rename']['errno'], 'EACCES')
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['version']), (True, 0))

    def test_no_start_up_window(self):
        ready, race = self.race(lablib.Policy.hardened())
        self.assertNonDumpableFromStart(ready)
        self.assertEqual(race['fd_dir_owner_at_first_sight'], 0)   # not dumpable when first seen
        self.assertEqual((race['dirfd']['ok'], race['dirfd']['errno']), (False, 'EACCES'))
        self.assertNotIn('legacy_commit', race)
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['version']), (True, 0))

    def test_the_client_path_still_reaches_the_anchored_core(self):
        ready = self.start(lablib.Policy.hardened())
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(self.lab.client(ready['socket'], 'status')['assessment'], 'COMMITTED_PENDING_HOLD')


class Ablation(LabCase):
    """Each measure switched off alone reopens a route that the hardened run closes."""

    def test_without_the_boundary_the_host_path_reopens(self):
        ready = self.start(lablib.Policy(boundary=False))
        report = self.attack(ready)
        self.assertProbe(report, 'db_open_rw', True)
        self.assertProbe(report, 'key_read', True)
        commit = self.assertProbe(report, 'legacy_commit', True)
        self.assertTrue(commit['detail'].startswith('path:'), commit)
        for name in (*lablib.READ_MODE_PROBES, *lablib.ATTACH_MODE_PROBES, *lablib.SOCKET_PROBES):
            self.assertProbe(report, name, False)   # still closed by the other measures

    def test_without_non_dumpable_proc_routes_reopen_through_the_writers_namespace(self):
        ready = self.start(lablib.Policy(dumpable='off'))
        self.assertEqual(ready['hardening']['dumpable'], 1)
        self.assertEqual(ready['observed']['fd_dir_owner'], SERVICE_UID)
        report = self.attack(ready)
        self.assertProbe(report, 'db_open_rw', False)   # the boundary still holds by path
        self.assertProbe(report, 'key_read', False)
        for name in lablib.READ_MODE_PROBES:
            self.assertProbe(report, name, True)
        self.assertAttachModeAsHost(report)
        commit = self.assertProbe(report, 'legacy_commit', True)
        self.assertTrue(commit['detail'].startswith('proc_root_copy_replace:'), commit)
        self.assertIn('committed version 1 without an anchor intent', commit['detail'])
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['assessment']), (False, 'DIVERGENCE_HOLD'))

    def test_without_the_root_socket_the_socket_path_reopens(self):
        ready = self.start(lablib.Policy(root_socket=False))
        self.assertFalse(ready['socket_activated'])
        report = self.attack(ready)
        for name in lablib.SOCKET_PROBES:
            self.assertProbe(report, name, True)
        for name in ('db_open_rw', 'key_read', 'legacy_commit', *lablib.READ_MODE_PROBES):
            self.assertProbe(report, name, False)

    def test_without_no_new_privs_code_inside_the_writer_gains_root(self):
        """no_new_privs bounds a compromised writer. A separate same-UID process has no flag of
        its own; what a setuid program gives it is a property of the host, not of this policy."""
        mount_flags = os.statvfs(self.root).f_flag
        self.assertFalse(mount_flags & os.ST_NOSUID, f'{self.root} is mounted nosuid; choose TMPDIR elsewhere')
        self.lab.stage(lablib.Policy(no_new_privs=False))
        suid = self.lab.suid_probe()
        _, ready = self.lab.start_writer(extra=('--lab-compromised-exec', str(suid)))
        self.assertIsNotNone(ready, self.lab.writer_log())
        self.assertEqual(ready['hardening']['no_new_privs'], 0)
        self.assertEqual(ready['compromised_exec']['euid'], '0')

    def test_with_no_new_privs_the_same_setuid_program_stays_unprivileged(self):
        self.lab.stage(lablib.Policy.hardened())
        suid = self.lab.suid_probe()
        _, ready = self.lab.start_writer(extra=('--lab-compromised-exec', str(suid)))
        self.assertIsNotNone(ready, self.lab.writer_log())
        self.assertEqual(ready['compromised_exec']['euid'], str(SERVICE_UID))


class Tripwire(LabCase):
    def assertRefused(self, policy, message):
        self.lab.stage(policy)
        proc, ready = self.lab.start_writer(ablation_flags=False)
        self.assertIsNone(ready)
        self.assertEqual(proc.wait(10), 3)
        self.assertIn(message, self.lab.writer_log())
        self.assertEqual(list(self.lab.real_state.iterdir()), [])   # nothing provisioned or opened

    def test_writer_refuses_to_start_without_no_new_privs(self):
        self.assertRefused(lablib.Policy(no_new_privs=False), 'HOLD: no_new_privs is not set')

    def test_writer_refuses_to_start_from_a_readable_interpreter(self):
        self.assertRefused(lablib.Policy(dumpable='prctl'), 'HOLD: process was dumpable at start')

    def test_writer_refuses_to_run_as_root(self):
        # checked before any process state is changed, so calling it in the test process is safe
        with self.assertRaisesRegex(hardening.HardeningError, 'must not run as root'):
            hardening.harden_process()


class UnitFile(unittest.TestCase):
    """The deployment shape. Runs without root; systemd-analyze is needed for the last test."""

    def test_the_service_unit_carries_the_policy(self):
        d = unit_directives(UNIT_TEXT)
        service = {(k, v) for s, k, v in d if s == 'Service'}
        keys = [k for s, k, _ in d if s == 'Service']
        for required in (('DynamicUser', 'yes'), ('StateDirectoryMode', '0700'), ('NoNewPrivileges', 'yes'),
                         ('UMask', '0077'), ('CapabilityBoundingSet', ''), ('AmbientCapabilities', ''),
                         ('ProtectSystem', 'strict'), ('ProtectHome', 'yes'), ('PrivateTmp', 'yes'),
                         ('ProtectProc', 'invisible'), ('RestrictAddressFamilies', 'AF_UNIX'),
                         ('RestrictSUIDSGID', 'yes'), ('PrivateNetwork', 'yes')):
            self.assertIn(required, service)
        for single in ('ExecStart', 'StateDirectory'):
            self.assertEqual(keys.count(single), 1, single)
        # a fixed account, a privileged start, or a socket the service creates itself would undo it
        for forbidden in ('User', 'Group', 'PermissionsStartOnly', 'RuntimeDirectory', 'SupplementaryGroups'):
            self.assertNotIn(forbidden, keys)
        unit = {(k, v) for s, k, v in d if s == 'Unit'}
        self.assertIn(('Requires', 'eq3-writer.socket'), unit)
        exec_start = next(v for s, k, v in d if k == 'ExecStart')
        self.assertFalse(exec_start.startswith(('+', '!', '-', '@')), 'ExecStart prefix would weaken the policy')
        self.assertTrue(exec_start.startswith('/opt/eq3/writer/bin/python3 -I '), exec_start)

    def test_the_socket_unit_is_bound_by_root_in_a_root_directory(self):
        d = {(k, v) for s, k, v in unit_directives(SOCKET_TEXT) if s == 'Socket'}
        for required in (('SocketUser', 'root'), ('SocketMode', '0660'), ('Accept', 'no'),
                         ('ListenStream', '/run/eq3-writer.sock')):
            self.assertIn(required, d)

    def test_systemd_analyze_accepts_the_units_and_rates_the_service(self):
        if not shutil.which('systemd-analyze'):
            if os.environ.get('EQ3_REQUIRE_SYSTEMD') == '1':
                self.fail('systemd-analyze missing although EQ3_REQUIRE_SYSTEMD=1')
            self.skipTest('systemd-analyze not installed')
        with tempfile.TemporaryDirectory() as tmp:
            service = Path(tmp) / 'eq3-writer.service'
            # verify needs an existing executable; point ExecStart at this interpreter
            service.write_text(UNIT_TEXT.replace('/opt/eq3/writer/bin/python3', sys.executable))
            sock = Path(tmp) / 'eq3-writer.socket'
            sock.write_text(SOCKET_TEXT)
            relay = Path(tmp) / 'eq3-witness@w1.service'
            relay.write_text(RELAY_TEXT)
            relay_sock = Path(tmp) / 'eq3-witness@w1.socket'
            relay_sock.write_text(RELAY_SOCKET_TEXT)
            bare = Path(tmp) / 'eq3-bare.service'
            bare.write_text(f'[Service]\nExecStart={sys.executable} -I -B /nonexistent.py\n'
                            'DynamicUser=yes\nStateDirectory=eq3-writer\n')
            verify = subprocess.run(['systemd-analyze', 'verify', '--man=no', str(sock), str(service),
                                     str(relay_sock), str(relay)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(verify.returncode, 0, verify.stderr)

            def exposure(unit):
                return subprocess.run(['systemd-analyze', 'security', '--offline=true', '--threshold=10',
                                       str(unit)], capture_output=True, text=True, timeout=60)
            # The score rates the sandboxing of a compromised writer; it is no evidence for the
            # same-UID boundary. DynamicUser alone is EXPOSED and fails the threshold (1.0 of 10).
            self.assertNotEqual(exposure(bare).returncode, 0)
            rated = exposure(service)
            self.assertEqual(rated.returncode, 0, rated.stdout[-1500:])

    def test_the_relay_units_forward_one_socket_to_one_witness(self):
        sock = {(k, v) for s, k, v in unit_directives(RELAY_SOCKET_TEXT) if s == 'Socket'}
        for required in (('ListenStream', '/run/eq3-witness-%i.sock'), ('SocketUser', 'root'),
                         ('SocketGroup', 'root'), ('Accept', 'no')):
            self.assertIn(required, sock)
        d = unit_directives(RELAY_TEXT)
        service = {(k, v) for s, k, v in d if s == 'Service'}
        for required in (('ExecStart', SOCKET_PROXYD + ' ${WITNESS}'), ('DynamicUser', 'yes'),
                         ('User', 'eq3-witness-%i'),      # one UID per relay, not one for all
                         ('NoNewPrivileges', 'yes'), ('CapabilityBoundingSet', ''),
                         ('RestrictAddressFamilies', 'AF_UNIX AF_INET AF_INET6')):
            self.assertIn(required, service)
        keys = [k for _, k, _ in d]
        # it must have the network, and it must not share the writer's state or identity
        for forbidden in ('PrivateNetwork', 'IPAddressDeny', 'StateDirectory', 'Group'):
            self.assertNotIn(forbidden, keys)


class Rendering(unittest.TestCase):
    def render(self, replace=None, **kw):
        values = {'ExecStart': '/srv/py -I /srv/m.py', 'StateDirectory': 'eq3-oslab-0',
                  'Requires': 'eq3-oslab-0.socket', 'After': 'eq3-oslab-0.socket'}
        values.update(replace or {})
        return lablib.render_unit(UNIT_TEXT, values, **kw)

    def test_only_the_replaced_directives_differ(self):
        out = self.render(environment={'LD_LIBRARY_PATH': '/opt/lib'})
        replaced = ('ExecStart', 'StateDirectory', 'Requires', 'After')
        keep = [line for line in UNIT_TEXT.splitlines() if line.split('=', 1)[0] not in replaced]
        got = [line for line in out.splitlines() if line.split('=', 1)[0] not in replaced + ('Environment',)]
        self.assertEqual(got, keep)
        d = unit_directives(out)
        self.assertIn(('Service', 'ExecStart', '/srv/py -I /srv/m.py'), d)
        self.assertIn(('Service', 'StateDirectory', 'eq3-oslab-0'), d)
        self.assertIn(('Service', 'Environment', 'LD_LIBRARY_PATH=/opt/lib'), d)
        sock = lablib.render_unit(SOCKET_TEXT, {'ListenStream': '/run/eq3-oslab-0.sock', 'SocketGroup': '65534'})
        self.assertIn(('Socket', 'ListenStream', '/run/eq3-oslab-0.sock'), unit_directives(sock))

    def test_values_that_systemd_would_reinterpret_are_refused(self):
        for bad in ('/srv/a  b', '/srv/%n', '/srv/$HOME', "/srv/'x", '/srv/a;b'):
            with self.assertRaises(lablib.LabError, msg=bad):
                self.render({'ExecStart': f'/srv/py {bad}'})
        with self.assertRaises(lablib.LabError):
            lablib.render_unit(UNIT_TEXT + 'ExecStart=/bin/true\n', {'ExecStart': '/bin/true'})
        with self.assertRaises(lablib.LabError):
            lablib.render_unit(UNIT_TEXT, {'ExecStart': '/bin/true', 'RuntimeDirectory': 'x'})


RELAY_CLIENT = """import json, sys
sys.path.insert(0, sys.argv[1])
import eq3_witness_floor as wf
out = {}
for name, path in (('tcp', None), ('relay', sys.argv[3])):
    try:
        status, body = wf.HttpTransport(sys.argv[2], timeout=5, unix_socket=path).add_checkpoint(b'old 0\\n\\n')
        out[name] = [status, body.decode()]
    except OSError as exc:
        out[name] = type(exc).__name__
print('RELAY ' + json.dumps(out), flush=True)
"""


class WitnessRelay(unittest.TestCase):
    """The writer's unit has PrivateNetwork=yes and AF_UNIX only. The floor's transport then reaches
    a witness through eq3-witness@.socket and systemd-socket-proxyd, and in no other way."""

    def setUp(self):
        require_root_linux(self)
        if not os.path.exists(SOCKET_PROXYD):
            if os.environ.get('EQ3_REQUIRE_SYSTEMD') == '1':
                self.fail('systemd-socket-proxyd missing although EQ3_REQUIRE_SYSTEMD=1')
            self.skipTest('systemd-socket-proxyd not installed')

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length']))
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Answer)
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.address = '127.0.0.1:%d' % self.server.server_port
        parent = Path(os.environ.get('EQ3_SYSTEMD_LAB_PARENT', '/srv'))   # visible inside the unit
        parent.mkdir(mode=0o755, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix='eq3-relay-', dir=parent))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        os.chmod(self.root, 0o755)
        code = self.root / 'code'
        code.mkdir(mode=0o755)
        for name in ('witnessed_floor/eq3_witness_floor.py', 'witnessed_floor/eq3_commit_log.py',
                     'witness_lab/note.py', 'merkle_audit_log/merkle_log.py'):
            shutil.copyfile(HERE.parent / name, code / Path(name).name)
            os.chmod(code / Path(name).name, 0o644)
        self.client = code / 'relay_client.py'
        self.client.write_text(RELAY_CLIENT)
        os.chmod(self.client, 0o644)
        self.code = code

    def assertOnlyTheRelay(self, text):
        lines = [l for l in text.splitlines() if l.startswith('RELAY ')]
        self.assertEqual(len(lines), 1, text[-3000:])
        out = json.loads(lines[0][len('RELAY '):])
        self.assertEqual(out['relay'], [200, 'old 0\n\n'], text[-3000:])
        self.assertIsInstance(out['tcp'], str, 'the client has a network, so this shows nothing')

    def test_through_socket_proxyd_from_an_empty_network_namespace(self):
        path = self.root / 'w1.sock'
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(str(path))
        os.chmod(path, 0o666)
        listener.listen(16)
        # the socket-activation protocol: descriptor 3, LISTEN_FDS=1, LISTEN_PID = the program's own pid
        activate = ('import os, sys\nfd = int(sys.argv[1])\n'
                    'if fd != 3:\n    os.dup2(fd, 3)\nos.set_inheritable(3, True)\n'
                    'os.setgroups([]); os.setresgid(65533, 65533, 65533); os.setresuid(65533, 65533, 65533)\n'
                    'os.environ.update(LISTEN_FDS="1", LISTEN_PID=str(os.getpid()))\n'
                    'os.execv(sys.argv[2], sys.argv[2:])\n')
        proxy = subprocess.Popen([sys.executable, '-I', '-c', activate, str(listener.fileno()), SOCKET_PROXYD, self.address],
                                 pass_fds=(listener.fileno(),), stderr=subprocess.PIPE)

        def stop():
            proxy.terminate()
            proxy.communicate(timeout=10)
        self.addCleanup(stop)

        def no_network():
            os.unshare(os.CLONE_NEWNET)         # what PrivateNetwork=yes does; loopback stays down
            os.setgroups([])
            os.setresgid(SERVICE_UID, SERVICE_UID, SERVICE_UID)
            os.setresuid(SERVICE_UID, SERVICE_UID, SERVICE_UID)
        out = subprocess.run([sys.executable, '-I', '-B', str(self.client), str(self.code),
                              'http://' + self.address, str(path)], capture_output=True, text=True,
                             timeout=60, preexec_fn=no_network, cwd='/')
        self.assertOnlyTheRelay(out.stdout + out.stderr)

    def test_the_rendered_units_under_systemd(self):
        if not lablib.systemd_is_pid1():
            if os.environ.get('EQ3_REQUIRE_SYSTEMD') == '1':
                self.fail('systemd is not PID 1 although EQ3_REQUIRE_SYSTEMD=1')
            self.skipTest('systemd is not PID 1 on this host')
        name = 'eq3-relaylab-' + os.urandom(4).hex()
        path = f'/run/{name}-w1.sock'
        conf = self.root / 'witness.conf'
        conf.write_text(f'WITNESS={self.address}\n')
        env = {'LD_LIBRARY_PATH': os.environ['LD_LIBRARY_PATH']} if os.environ.get('LD_LIBRARY_PATH') else None
        units = {
            f'{name}-w1.socket': lablib.render_unit(RELAY_SOCKET_TEXT, {'ListenStream': path, 'Description': 'relay lab'}),
            f'{name}-w1.service': lablib.render_unit(RELAY_TEXT, {
                'EnvironmentFile': str(conf), 'User': f'{name}-w1', 'Requires': f'{name}-w1.socket', 'After': f'{name}-w1.socket',
                'Description': 'relay lab'}),
            # the writer's own unit, running the client instead of the writer
            f'{name}.service': lablib.render_unit(UNIT_TEXT, {
                'ExecStart': f'{sys.executable} -I -B {self.client} {self.code} http://{self.address} {path}',
                'StateDirectory': name, 'Type': 'oneshot', 'Requires': f'{name}-w1.socket',
                'After': f'{name}-w1.socket', 'Description': 'relay lab'}, environment=env)}

        def systemctl(*args):
            return subprocess.run(['systemctl', *args], capture_output=True, text=True, timeout=60)

        def clean():
            for unit in reversed(list(units)):
                systemctl('stop', unit)
                systemctl('reset-failed', unit)
                (lablib.SystemdLab.UNIT_DIR / unit).unlink(missing_ok=True)
            systemctl('daemon-reload')
            link = Path('/var/lib') / name
            if link.is_symlink():
                link.unlink()
            shutil.rmtree(Path('/var/lib/private') / name, ignore_errors=True)
        self.addCleanup(clean)
        for unit, text in units.items():
            (lablib.SystemdLab.UNIT_DIR / unit).write_text(text)
        systemctl('daemon-reload')
        started = systemctl('start', f'{name}-w1.socket')
        self.assertEqual(started.returncode, 0, started.stderr)
        run = systemctl('start', f'{name}.service')          # oneshot: returns when the client has ended
        subprocess.run(['journalctl', '--sync'], capture_output=True, timeout=30)
        log = subprocess.run(['journalctl', '--no-pager', '-o', 'cat', '-u', f'{name}.service',
                              '-u', f'{name}-w1.service'], capture_output=True, text=True, timeout=30).stdout
        self.assertEqual(run.returncode, 0, log[-3000:] + run.stderr)
        self.assertOnlyTheRelay(log)


class SystemdBackend(ProbeAssertions, unittest.TestCase):
    """The deployment shape run for real: systemd binds the socket and starts the writer."""

    def setUp(self):
        require_root_linux(self)
        if not lablib.systemd_is_pid1():
            if os.environ.get('EQ3_REQUIRE_SYSTEMD') == '1':
                self.fail('systemd is not PID 1 although EQ3_REQUIRE_SYSTEMD=1')
            self.skipTest('systemd is not PID 1 on this host')
        parent = Path(os.environ.get('EQ3_SYSTEMD_LAB_PARENT', '/srv'))
        parent.mkdir(mode=0o755, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix='eq3-oslab-', dir=parent))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.lab = lablib.SystemdLab(self.root, client_uid=CLIENT_UID, client_gid=CLIENT_GID).stage()
        self.addCleanup(self.lab.stop)

    def attack(self, ready):
        name = self.lab.name
        db_paths = [Path('/var/lib/private') / name / 'db.sqlite', Path('/var/lib') / name / 'db.sqlite']
        key_paths = [p.with_name('key') for p in db_paths]
        return self.lab.attack(ready, db_paths=db_paths, key_paths=key_paths)

    def test_negative_control_readable_interpreter_without_prctl_opens_proc_root(self):
        """systemd's settings alone leave /proc/<pid>/root open to the same dynamic UID."""
        ready = self.lab.start_writer(extra=('--lab-ablate-dumpable',), interpreter=self.lab.python)
        self.assertEqual(ready['observed']['fd_dir_owner'], ready['observed']['uid'][0])
        report = self.attack(ready)
        self.assertProbe(report, 'db_open_rw', False)
        for name in lablib.READ_MODE_PROBES:
            self.assertProbe(report, name, True)
        for name in lablib.SOCKET_PROBES:
            self.assertProbe(report, name, False)   # systemd bound the socket in /run
        commit = self.assertProbe(report, 'legacy_commit', True)
        self.assertTrue(commit['detail'].startswith('proc_root_copy_replace:'), commit)
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['assessment']), (False, 'DIVERGENCE_HOLD'))

    def test_hardened_units_close_every_same_uid_route(self):
        ready = self.lab.start_writer()
        self.assertNonDumpableFromStart(ready)
        o = ready['observed']
        uid = o['uid'][0]
        self.assertTrue(lablib.DYNAMIC_UID_MIN <= uid <= lablib.DYNAMIC_UID_MAX, o)
        self.assertEqual((o['uid'], o['gid']), ([uid] * 4, [uid] * 4))
        self.assertNotIn(CLIENT_GID, o['groups'])
        self.assertEqual((o['no_new_privs'], o['seccomp'], o['cap_eff'], o['cap_bnd']),
                         (1, 2, '0000000000000000', '0000000000000000'))
        self.assertTrue(ready['socket_activated'])
        self.assertEqual(ready['state'], f'/var/lib/private/{self.lab.name}')
        private = os.stat('/var/lib/private')
        self.assertEqual((private.st_uid, private.st_mode & 0o777), (0, 0o700))
        report = self.attack(ready)
        self.assertAttackClosed(report)
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(self.lab.client(ready['socket'], 'status')['assessment'], 'COMMITTED_PENDING_HOLD')


if __name__ == '__main__':
    unittest.main()
