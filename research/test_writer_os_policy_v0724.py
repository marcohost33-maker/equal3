"""Research v0.7.24, adopted from prototypes/writer_os_policy/test_writer_os_policy.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO.

The writer of v0.7.24 as a whole: OS policy (ADR-003 item 3), engine split (items 1, 2, 4) and witnessed
floor (ADR-004) in real processes. Two questions:
- Can a process with exactly the writer's UID, GID and groups, which brings its own copy of the legacy
  write API, change the state without an anchor intent, or answer the client in the writer's name?
- Does the writer still notice a joint rollback of store, anchor and keys (NR-01) when it has no network?

Run as root in research/ (tools/run_test_groups.py, group writer_os_policy). Without root only UnitFile
runs. Keys are random per store.

Today        negative first: the service of v0.7.23 in the fixture of its own tests. A same-UID process
             commits without an anchor intent and controls the socket path; a joint rollback is served
Hardened     the v0.7.24 writer: every same-UID route is closed, also during start-up; the client path
             works through the witnesses; signals stay open (availability)
Integrated   joint rollback, unreachable witnesses, a witness configuration over TCP, the release wait
Ablation     each measure closes a specific route: without it that route reopens
Tripwire     serve() and the lab main refuse to start without the policy, and open nothing
UnitFile     the systemd units of this version, directive by directive (the CI root lane runs them with
             test_systemd_units_v0724)
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import launch_lab_v0724 as lablib  # noqa: E402
import os_hardening_v0724 as hardening  # noqa: E402

SERVICE_UID = int(os.environ.get('EQ3_LAB_SERVICE_UID', '60123'))   # outside systemd's dynamic range
CLIENT_UID = CLIENT_GID = 65534                                     # nobody / nogroup
# routes the OS policy has to close (the state, the key, the writer process, the socket path)
OS_ROUTES = ('db_open_rw', 'key_read', *lablib.READ_MODE_PROBES, *lablib.ATTACH_MODE_PROBES,
             *lablib.SOCKET_PROBES, 'legacy_commit')
# Refused at connect() by the socket's mode, before the service's peer-UID check, which only the v0.7.23
# fixture reaches (test_engine_split_v0724 covers the check of this version)
APPLICATION = ('rpc_status_as_service_uid',)
PINNED_OPEN = ('signal_zero', 'prlimit_set')   # documented limits: availability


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
        for name in PINNED_OPEN:
            self.assertProbe(report, name, True)        # pinned: a change must be noticed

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
    """Negative first: what v0.7.23 allows in the fixture of its own tests."""

    def test_same_uid_process_commits_without_an_anchor_intent(self):
        ready = self.start(lablib.Policy.v0723_fixture())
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

    def test_a_joint_rollback_is_served(self):
        """NR-01 against v0.7.23: the client is told version 1, then version 0 as if nothing had been."""
        ready = self.start(lablib.Policy.v0723_fixture())
        backup = self.lab.snapshot()
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.lab.stop_writer_v0723()
        self.assertEqual(self.lab.finalize(), 'MATCH')
        _, ready = self.lab.start_writer()
        self.assertEqual(self.lab.client(ready['socket'], 'status')['version'], 1)
        self.lab.stop_writer_v0723()
        self.lab.restore(backup)
        _, ready = self.lab.start_writer()
        status = self.lab.client(ready['socket'], 'status')
        self.assertEqual((status['ok'], status['version']), (True, 0))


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
        self.assertEqual(report['probes']['rpc_status_as_service_uid']['errno'], 'EACCES')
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

    def test_a_writer_that_hardens_itself_only_after_execve_loses_the_race(self):
        """Positive control of the race: with a readable interpreter the racer must win the window
        before the writer's own prctl. A race: up to three attempts keep a slow machine from flaking."""
        for attempt in range(1, 4):
            if attempt > 1:
                self.lab.stop()
                self.new_lab()
            ready, race = self.race(lablib.Policy(dumpable='prctl'))
            if race['fd_dir_owner_at_first_sight'] == SERVICE_UID:
                break
        self.assertEqual(race['fd_dir_owner_at_first_sight'], SERVICE_UID, f'window missed {attempt}x')
        self.assertEqual(ready['hardening']['dumpable'], 0)                # hardened later, too late
        self.assertTrue(race['dirfd']['ok'], race)
        self.assertIn('committed version 1 without an anchor intent', race['legacy_commit']['detail'])
        self.assertEqual(self.lab.client(ready['socket'], 'status')['assessment'], 'DIVERGENCE_HOLD')

    def test_the_client_path_still_reaches_the_anchored_core(self):
        ready = self.start(lablib.Policy.hardened())
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(self.lab.client(ready['socket'], 'status')['assessment'], 'COMMITTED_PENDING_HOLD')


class Integrated(LabCase):
    """The floor inside the policy. Every reply that reaches the client went through the witnesses."""

    def acknowledged_version_1(self):
        """Backup at version 0; then version 1 committed, reviewed, and acknowledged to the client."""
        ready = self.start(lablib.Policy.hardened())
        backup = self.lab.snapshot()
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(self.lab.stop_writer(), 0)
        self.assertEqual(self.lab.finalize(), 'MATCH')
        ready = self.restart()
        reply = self.lab.client(ready['socket'], 'set')           # the same request again
        self.assertEqual((reply['ok'], reply['version'], reply['already_committed']), (True, 1, True), reply)
        # the release wait of a new checkpoint, measured in the client around the request alone
        self.assertGreaterEqual(self.lab.client_seconds, 2 * lablib.MAX_SKEW + 1)
        return backup

    def restart(self, **kw):
        _, ready = self.lab.start_writer(**kw)
        self.assertIsNotNone(ready, self.lab.writer_log())
        return ready

    def test_a_joint_rollback_is_held_without_a_network(self):
        backup = self.acknowledged_version_1()
        self.lab.stop_writer()
        self.lab.restore(backup)                                  # store, anchor and all keys of the host
        ready = self.restart()
        before = self.lab.snapshot()
        for op in ('status', 'set'):
            reply = self.lab.client(ready['socket'], op, request_id=b'\x32' * 16, target=b'fork')
            self.assertEqual((reply['ok'], reply['error'], reply['assessment']), (False, 'HOLD', 'WITNESSED_ROLLBACK_HOLD'), reply)
        self.assertEqual(self.lab.snapshot(), before)             # held before anything was written
        self.assertAttackClosed(self.attack(ready))

    def test_unreachable_relays_hold_and_come_back(self):
        ready = self.start(lablib.Policy.hardened())
        relays = self.lab.relays
        for name in ('w1', 'w2'):                                 # 2 of 4 left, the quorum is 3
            relays[name].close()
        reply = self.lab.client(ready['socket'], 'set')
        self.assertEqual((reply['ok'], reply['assessment']), (False, 'UNWITNESSED_HOLD'), reply)
        self.assertEqual(reply['witness_floor'], {'code': 'UNWITNESSED_HOLD', 'size': 1, 'quorum': 3, 'confirmations': 2})
        self.lab.reopen_relay('w1')
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')

    def test_witnesses_over_tcp_are_unreachable_under_the_policy(self):
        """Why the relays exist: the same floor with TCP transports holds, although all four answer."""
        self.lab.stage(lablib.Policy.hardened())
        ready = self.restart(extra=('--lab-tcp-witnesses',))
        reply = self.lab.client(ready['socket'], 'status')
        self.assertEqual((reply['ok'], reply['assessment'], reply['witness_floor']['confirmations']),
                         (False, 'UNWITNESSED_HOLD', 0), reply)

    def test_with_the_hosts_network_the_tcp_transports_work(self):
        """Positive control for the test above."""
        self.lab.stage(lablib.Policy(private_network=False))
        ready = self.restart(extra=('--lab-tcp-witnesses',))
        self.assertEqual(self.lab.client(ready['socket'], 'status')['version'], 0)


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
        """The policy is the first thing checked: the state is unreadable here, and a writer that
        touched it before the check would fail with that error instead."""
        self.lab.stage(policy)
        before = self.lab.snapshot()
        os.chmod(self.lab.real_state, 0)
        proc, ready = self.lab.start_writer(ablation_flags=False)
        self.assertIsNone(ready)
        self.assertEqual(proc.wait(10), 3)
        self.assertIn(message, self.lab.writer_log())
        self.assertEqual(self.lab.snapshot(), before)

    def test_writer_refuses_to_start_without_no_new_privs(self):
        self.assertRefused(lablib.Policy(no_new_privs=False), 'HOLD: no_new_privs is not set')

    def test_writer_refuses_to_start_from_a_readable_interpreter(self):
        self.assertRefused(lablib.Policy(dumpable='off'), 'HOLD: process was dumpable at start')

    def test_writer_refuses_to_run_as_root(self):
        # checked before any process state is changed, so calling it in the test process is safe
        with self.assertRaisesRegex(hardening.HardeningError, 'must not run as root'):
            hardening.harden_process()


class UnitFile(unittest.TestCase):
    """The deployment shape. Runs without root."""
    # Every directive of every unit, in order. A later line overrides or resets an earlier one, so it is
    # not enough to look for the good lines. Whoever changes a unit changes this list knowingly.
    EXPECTED = {
        'eq3-writer.service': [
            'Unit: Description=Equal3 writer (research prototype, release NO-GO)',
            'Unit: Documentation=https://github.com/marcohost33-maker/equal3/blob/main/docs/ADR-003_production-surface-legacy-bypass.md',
            'Unit: Requires=eq3-writer.socket', 'Unit: After=eq3-writer.socket', 'Service: Type=simple',
            'Service: ExecStart=/opt/eq3/writer/bin/python3 -I -B /opt/eq3/writer/eq3_writer_main.py',
            'Service: DynamicUser=yes', 'Service: StateDirectory=eq3-writer',
            'Service: StateDirectoryMode=0700', 'Service: UMask=0077', 'Service: NoNewPrivileges=yes',
            'Service: CapabilityBoundingSet=', 'Service: AmbientCapabilities=', 'Service: ProtectSystem=strict',
            'Service: ProtectHome=yes', 'Service: PrivateTmp=yes', 'Service: PrivateDevices=yes',
            'Service: PrivateNetwork=yes', 'Service: PrivateUsers=no', 'Service: ProtectProc=invisible',
            'Service: ProcSubset=pid', 'Service: ProtectKernelTunables=yes',
            'Service: ProtectKernelModules=yes', 'Service: ProtectKernelLogs=yes',
            'Service: ProtectControlGroups=yes', 'Service: ProtectClock=yes', 'Service: ProtectHostname=yes',
            'Service: RestrictAddressFamilies=AF_UNIX', 'Service: RestrictNamespaces=yes',
            'Service: RestrictRealtime=yes', 'Service: RestrictSUIDSGID=yes', 'Service: LockPersonality=yes',
            'Service: MemoryDenyWriteExecute=yes', 'Service: SystemCallArchitectures=native',
            'Service: SystemCallFilter=@system-service', 'Service: SystemCallFilter=~@resources',
            'Service: SystemCallErrorNumber=EPERM', 'Service: IPAddressDeny=any',
            'Service: DevicePolicy=closed', 'Service: KeyringMode=private',
        ],
        'eq3-writer.socket': [
            'Unit: Description=Equal3 writer socket (research prototype, release NO-GO)',
            'Socket: ListenStream=/run/eq3-writer.sock', 'Socket: SocketUser=root',
            'Socket: SocketGroup=eq3-clients', 'Socket: SocketMode=0660', 'Socket: RemoveOnStop=yes',
            'Socket: Accept=no', 'Install: WantedBy=sockets.target',
        ],
        'eq3-witness@.service': [
            'Unit: Description=Equal3 witness relay %i (research prototype, release NO-GO)',
            'Unit: Documentation=https://github.com/marcohost33-maker/equal3/blob/main/docs/ADR-004_witnessed-floor.md',
            'Unit: Requires=eq3-witness@%i.socket', 'Unit: After=eq3-witness@%i.socket', 'Service: Type=notify',
            'Service: EnvironmentFile=/etc/eq3/witness-%i.conf',
            'Service: ExecStart=/usr/lib/systemd/systemd-socket-proxyd ${WITNESS}', 'Service: DynamicUser=yes',
            'Service: User=eq3-witness-%i', 'Service: UMask=0077', 'Service: NoNewPrivileges=yes',
            'Service: CapabilityBoundingSet=', 'Service: AmbientCapabilities=', 'Service: ProtectSystem=strict',
            'Service: ProtectHome=yes', 'Service: PrivateTmp=yes', 'Service: PrivateDevices=yes',
            'Service: ProtectProc=invisible', 'Service: ProcSubset=pid', 'Service: ProtectKernelTunables=yes',
            'Service: ProtectKernelModules=yes', 'Service: ProtectKernelLogs=yes',
            'Service: ProtectControlGroups=yes', 'Service: ProtectClock=yes', 'Service: ProtectHostname=yes',
            'Service: RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6', 'Service: RestrictNamespaces=yes',
            'Service: RestrictRealtime=yes', 'Service: RestrictSUIDSGID=yes', 'Service: LockPersonality=yes',
            'Service: MemoryDenyWriteExecute=yes', 'Service: SystemCallArchitectures=native',
            'Service: SystemCallFilter=@system-service', 'Service: SystemCallFilter=~@resources',
            'Service: SystemCallErrorNumber=EPERM', 'Service: DevicePolicy=closed',
            'Service: KeyringMode=private',
        ],
        'eq3-witness@.socket': [
            'Unit: Description=Equal3 witness relay socket %i (research prototype, release NO-GO)',
            'Unit: Before=eq3-writer.service', 'Socket: ListenStream=/run/eq3-witness-%i.sock',
            'Socket: SocketUser=root', 'Socket: SocketGroup=root', 'Socket: SocketMode=0666',
            'Socket: RemoveOnStop=yes', 'Socket: Accept=no',
            'Install: WantedBy=sockets.target eq3-writer.service',
        ],
    }

    def test_the_units_are_exactly_the_reviewed_directives(self):
        for name, expected in self.EXPECTED.items():
            with self.subTest(name):
                found = ['%s: %s=%s' % d for d in unit_directives((HERE / name).read_text(encoding='utf-8'))]
                self.assertEqual(found, expected)

    def test_no_unit_continues_a_line(self):
        for name in self.EXPECTED:         # unit_directives() does not join lines that end with a backslash
            self.assertNotIn('\\\n', (HERE / name).read_text(encoding='utf-8'), name)


if __name__ == '__main__':
    unittest.main()
