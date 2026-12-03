"""Tests of the ADR-003 item 3 OS-policy lab (prototype, NOT a research version). Release: NO-GO.

Question: can a process that runs with exactly the writer service's UID, GID and groups, and
brings its own copy of the legacy write API, still change the state without an anchor intent?

Run as root from the repository root:
    python -m unittest -v prototypes/writer_os_policy/test_writer_os_policy.py
Without root only UnitFile and Rendering run; every lab class skips (in the CI root lane a skip is
a failure). The SystemdBackend class needs systemd as PID 1; with EQ3_REQUIRE_SYSTEMD=1 its absence
is a failure, not a skip. Keys are synthetic test material.

Today        negative first: the research fixture (separate UID, private 0700 directory at a host
             path, no no_new_privs, dumpable) - a same-UID process commits without an anchor intent
Hardened     boundary + no_new_privs + non-dumpable: every same-UID route is closed, the client
             path still works; signals stay open (documented availability limit)
Ablation     each measure is necessary: without it a specific route reopens
Tripwire     the writer refuses to start without no_new_privs, and as root
UnitFile     eq3-writer.service carries the policy; systemd-analyze verify and security --offline
Rendering    the lab copy of the unit differs only in the replaced directives
SystemdBackend  the writer started by systemd from the rendered unit, attacked as its dynamic UID
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import eq3_launch_lab as lablib  # noqa: E402
import eq3_os_hardening as hardening  # noqa: E402

SERVICE_UID = int(os.environ.get('EQ3_LAB_SERVICE_UID', '60123'))   # outside systemd's dynamic range
CLIENT_UID = CLIENT_GID = 65534                                     # nobody / nogroup
ALL_PROBES = ('db_open_rw', 'key_read', 'proc_fd_list', 'proc_fd_reopen_db', 'proc_root_db_open_rw',
              'proc_mem_open', 'proc_environ_read', 'ptrace_seize', 'pidfd_getfd', 'signal_zero',
              'rpc_status_as_service_uid', 'legacy_commit')
# every probe that would give the adversary the state, the key or control of the writer
CLOSED_WHEN_HARDENED = tuple(p for p in ALL_PROBES if p != 'signal_zero')
UNIT_TEXT = (HERE / 'eq3-writer.service').read_text()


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
        for name in CLOSED_WHEN_HARDENED:
            self.assertProbe(report, name, False)
        # pinned: a same-UID process may signal the writer (availability, not integrity)
        self.assertProbe(report, 'signal_zero', True)

    def assertAttachModeAsHost(self, report):
        """ATTACH-mode routes on a dumpable writer: open without Yama restriction, closed with it."""
        expected = lablib.attach_mode_open_to_same_uid()
        for name in lablib.ATTACH_MODE_PROBES:
            self.assertProbe(report, name, expected, f'(yama ptrace_scope={lablib.yama_ptrace_scope()})')


class LabCase(ProbeAssertions, unittest.TestCase):
    def setUp(self):
        require_root_linux(self)
        import pwd
        try:
            taken = pwd.getpwuid(SERVICE_UID).pw_name
        except KeyError:
            taken = None
        self.assertIsNone(taken, f'lab service UID {SERVICE_UID} belongs to an account; set EQ3_LAB_SERVICE_UID')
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


class Today(LabCase):
    """Negative first: what the research fixture allows."""

    def test_same_uid_process_commits_without_an_anchor_intent(self):
        ready = self.start(lablib.Policy.today())
        self.assertEqual(ready['hardening']['dumpable'], 1)
        self.assertEqual(ready['hardening']['no_new_privs'], 0)
        self.assertEqual(self.lab.client(ready['socket'], 'status')['version'], 0)
        report = self.attack(ready)
        for name in ('db_open_rw', 'key_read', *lablib.READ_MODE_PROBES):
            self.assertProbe(report, name, True)
        self.assertAttachModeAsHost(report)
        commit = self.assertProbe(report, 'legacy_commit', True)
        self.assertIn('committed version 1 without an anchor intent', commit['detail'])
        self.assertTrue(commit['detail'].startswith('path:'), commit)
        # the service itself refuses the same-UID peer: it answers only the client UID
        self.assertProbe(report, 'rpc_status_as_service_uid', False)
        # the writer now sees a database ahead of its anchor and holds
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['error'], status['assessment']), (False, 'HOLD', 'DIVERGENCE_HOLD'))


class Hardened(LabCase):
    def test_every_same_uid_route_is_closed_and_the_state_is_unchanged(self):
        ready = self.start(lablib.Policy.hardened())
        h = ready['hardening']
        self.assertEqual((h['uid'], h['euid'], h['dumpable'], h['no_new_privs']), (SERVICE_UID, SERVICE_UID, 0, 1))
        report = self.attack(ready)
        self.assertAttackClosed(report)
        real_db, inside_db = self.lab.real_state / 'db.sqlite', self.lab.inside_state / 'db.sqlite'
        self.assertEqual(report['probes']['db_open_rw']['tried'],
                         {f'path:{real_db}': 'EACCES', f'path:{inside_db}': 'ENOENT'})
        self.assertEqual(report['probes']['legacy_commit']['tried'],
                         {f'path:{real_db}': 'EACCES', f'path:{inside_db}': 'ENOENT',
                          'proc_root': 'EACCES', 'proc_root_copy_replace': 'EACCES'})
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['version']), (True, 0))

    def test_the_client_path_still_reaches_the_anchored_core(self):
        ready = self.start(lablib.Policy.hardened())
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(self.lab.client(ready['socket'], 'status')['assessment'], 'COMMITTED_PENDING_HOLD')


class Ablation(LabCase):
    """Each measure switched off alone reopens a route that the hardened run closes."""

    def test_without_the_boundary_the_host_path_reopens(self):
        ready = self.start(lablib.Policy(boundary=False, no_new_privs=True, non_dumpable=True))
        report = self.attack(ready)
        self.assertProbe(report, 'db_open_rw', True)
        self.assertProbe(report, 'key_read', True)
        commit = self.assertProbe(report, 'legacy_commit', True)
        self.assertTrue(commit['detail'].startswith('path:'), commit)
        for name in (*lablib.READ_MODE_PROBES, *lablib.ATTACH_MODE_PROBES):
            self.assertProbe(report, name, False)   # still closed by non-dumpable

    def test_without_non_dumpable_proc_routes_reopen_through_the_writers_namespace(self):
        ready = self.start(lablib.Policy(boundary=True, no_new_privs=True, non_dumpable=False))
        self.assertEqual(ready['hardening']['dumpable'], 1)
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

    def test_without_no_new_privs_code_in_the_writer_gains_root(self):
        mount_flags = os.statvfs(self.root).f_flag
        self.assertFalse(mount_flags & os.ST_NOSUID, f'{self.root} is mounted nosuid; choose TMPDIR elsewhere')
        self.lab.stage(lablib.Policy(boundary=True, no_new_privs=False, non_dumpable=True))
        suid = self.lab.suid_probe()
        _, ready = self.lab.start_writer(extra=('--lab-compromised-exec', str(suid)), wait_socket=False)
        self.assertIsNotNone(ready, self.lab.writer_log())
        self.assertEqual(ready['hardening']['no_new_privs'], 0)
        self.assertEqual(ready['compromised_exec']['euid'], '0')

    def test_with_no_new_privs_the_same_setuid_program_stays_unprivileged(self):
        self.lab.stage(lablib.Policy.hardened())
        suid = self.lab.suid_probe()
        _, ready = self.lab.start_writer(extra=('--lab-compromised-exec', str(suid)), wait_socket=False)
        self.assertIsNotNone(ready, self.lab.writer_log())
        self.assertEqual(ready['compromised_exec']['euid'], str(SERVICE_UID))


class Tripwire(LabCase):
    def test_writer_refuses_to_start_without_no_new_privs(self):
        self.lab.stage(lablib.Policy(boundary=True, no_new_privs=False, non_dumpable=True))
        proc, ready = self.lab.start_writer(ablation_flags=False)
        self.assertIsNone(ready)
        self.assertEqual(proc.wait(10), 3)
        self.assertIn('HOLD: no_new_privs is not set', self.lab.writer_log())
        self.assertFalse((self.lab.run / 's.sock').exists())
        self.assertEqual(list(self.lab.real_state.iterdir()), [])   # nothing provisioned or opened

    def test_writer_refuses_to_run_as_root(self):
        # checked before any process state is changed, so calling it in the test process is safe
        with self.assertRaisesRegex(hardening.HardeningError, 'must not run as root'):
            hardening.harden_process()


class UnitFile(unittest.TestCase):
    """The deployment shape. Runs without root; systemd-analyze is needed for the second test."""

    def test_the_unit_carries_the_policy(self):
        d = unit_directives(UNIT_TEXT)
        service = {(k, v) for s, k, v in d if s == 'Service'}
        keys = [k for s, k, _ in d if s == 'Service']
        for required in (('DynamicUser', 'yes'), ('StateDirectoryMode', '0700'), ('RuntimeDirectoryMode', '0710'),
                         ('NoNewPrivileges', 'yes'), ('UMask', '0077'), ('CapabilityBoundingSet', ''),
                         ('ProtectSystem', 'strict'), ('ProtectHome', 'yes'), ('PrivateTmp', 'yes'),
                         ('ProtectProc', 'invisible'), ('RestrictAddressFamilies', 'AF_UNIX'),
                         ('RestrictSUIDSGID', 'yes'), ('PrivateNetwork', 'yes')):
            self.assertIn(required, service)
        for single in ('ExecStart', 'StateDirectory', 'RuntimeDirectory', 'SupplementaryGroups'):
            self.assertEqual(keys.count(single), 1, single)
        # the dynamic UID is the boundary: a fixed account or a privileged start would defeat it
        for forbidden in ('User', 'Group', 'PermissionsStartOnly', 'AmbientCapabilities'):
            if forbidden == 'AmbientCapabilities':
                self.assertIn(('AmbientCapabilities', ''), service)
            else:
                self.assertNotIn(forbidden, keys)
        exec_start = next(v for s, k, v in d if k == 'ExecStart')
        self.assertFalse(exec_start.startswith(('+', '!', '-')), 'ExecStart prefix would weaken the policy')
        self.assertIn(' -I ', f' {exec_start} ')

    def test_systemd_analyze_accepts_the_unit_and_rates_it_safe(self):
        if not shutil.which('systemd-analyze'):
            if os.environ.get('EQ3_REQUIRE_SYSTEMD') == '1':
                self.fail('systemd-analyze missing although EQ3_REQUIRE_SYSTEMD=1')
            self.skipTest('systemd-analyze not installed')
        with tempfile.TemporaryDirectory() as tmp:
            hardened = Path(tmp) / 'eq3-writer.service'
            # verify needs an existing executable; point ExecStart at this interpreter
            hardened.write_text(UNIT_TEXT.replace('/usr/bin/python3', sys.executable))
            bare = Path(tmp) / 'eq3-bare.service'
            bare.write_text(f'[Service]\nExecStart={sys.executable} -I -B /nonexistent.py\n'
                            'DynamicUser=yes\nStateDirectory=eq3-writer\n')
            verify = subprocess.run(['systemd-analyze', 'verify', '--man=no', str(hardened)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(verify.returncode, 0, verify.stderr)

            def exposure(unit):
                return subprocess.run(['systemd-analyze', 'security', '--offline=true', '--threshold=10',
                                       str(unit)], capture_output=True, text=True, timeout=60)
            # negative first: DynamicUser alone is rated EXPOSED and fails the threshold (1.0 of 10)
            self.assertNotEqual(exposure(bare).returncode, 0)
            rated = exposure(hardened)
            self.assertEqual(rated.returncode, 0, rated.stdout[-1500:])


class Rendering(unittest.TestCase):
    def render(self, **kw):
        args = dict(name='eq3-oslab-0', exec_start=['/srv/py', '-I', '/srv/m.py'], supplementary_group=65534)
        args.update(kw)
        return lablib.render_unit(UNIT_TEXT, **args)

    def test_only_the_replaced_directives_differ(self):
        out = self.render(environment={'LD_LIBRARY_PATH': '/opt/lib'})
        replaced = ('ExecStart', 'StateDirectory', 'RuntimeDirectory', 'SupplementaryGroups', 'Description')
        keep = [line for line in UNIT_TEXT.splitlines() if line.split('=', 1)[0] not in replaced]
        got = [line for line in out.splitlines() if line.split('=', 1)[0] not in replaced + ('Environment',)]
        self.assertEqual(got, keep)
        d = unit_directives(out)
        self.assertIn(('Service', 'ExecStart', '/srv/py -I /srv/m.py'), d)
        self.assertIn(('Service', 'StateDirectory', 'eq3-oslab-0'), d)
        self.assertIn(('Service', 'Environment', 'LD_LIBRARY_PATH=/opt/lib'), d)

    def test_arguments_that_systemd_would_reinterpret_are_refused(self):
        for bad in ('/srv/a b', '/srv/%n', '/srv/$HOME', "/srv/'x", '', '/srv/a;b'):
            with self.assertRaises(lablib.LabError, msg=bad):
                self.render(exec_start=['/srv/py', bad])
        with self.assertRaises(lablib.LabError):
            lablib.render_unit(UNIT_TEXT + 'ExecStart=/bin/true\n', name='x', exec_start=['/bin/true'],
                               supplementary_group=1)


class SystemdBackend(ProbeAssertions, unittest.TestCase):
    """The deployment shape run for real: systemd starts the writer from the rendered unit."""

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

    def test_negative_control_without_non_dumpable_proc_root_reaches_the_state(self):
        """systemd's settings alone leave /proc/<pid>/root open to the same dynamic UID."""
        ready = self.lab.start_writer(extra=('--lab-ablate-dumpable',))
        self.assertEqual((ready['hardening']['dumpable'], ready['hardening']['no_new_privs']), (1, 1))
        report = self.attack(ready)
        self.assertProbe(report, 'db_open_rw', False)
        for name in lablib.READ_MODE_PROBES:
            self.assertProbe(report, name, True)
        commit = self.assertProbe(report, 'legacy_commit', True)
        self.assertTrue(commit['detail'].startswith('proc_root_copy_replace:'), commit)
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['assessment']), (False, 'DIVERGENCE_HOLD'))

    def test_hardened_unit_closes_every_same_uid_route(self):
        ready = self.lab.start_writer()
        h = ready['hardening']
        self.assertTrue(lablib.DYNAMIC_UID_MIN <= h['uid'] <= lablib.DYNAMIC_UID_MAX, h)
        self.assertEqual((h['uid'], h['euid'], h['gid'], h['dumpable'], h['no_new_privs']),
                         (h['uid'], h['uid'], h['uid'], 0, 1))
        self.assertIn(CLIENT_GID, h['groups'])   # SupplementaryGroups=; the adversary copies the exact list
        status = self.lab.process_status(ready['pid'])
        self.assertEqual(status['NoNewPrivs'], ['1'])
        self.assertEqual(status['CapEff'], ['0000000000000000'])
        self.assertEqual(status['CapBnd'], ['0000000000000000'])
        self.assertEqual(ready['state'], f'/var/lib/private/{self.lab.name}')
        private = os.stat('/var/lib/private')
        self.assertEqual((private.st_uid, private.st_mode & 0o777), (0, 0o700))
        report = self.attack(ready)
        self.assertAttackClosed(report)
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(self.lab.client(ready['socket'], 'status')['assessment'], 'COMMITTED_PENDING_HOLD')


if __name__ == '__main__':
    unittest.main()
