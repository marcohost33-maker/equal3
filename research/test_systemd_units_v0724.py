"""Research v0.7.24: the writer and its witness relays, started by systemd from the unit files of this
version. Release decision: NO-GO.

Needs root and systemd as PID 1 (CI job writer-os-policy, EQ3_REQUIRE_SYSTEMD=1 turns the skip into a
failure). Not part of the test groups, whose hosts mostly have no systemd. What the units add to the
namespace lab is described in systemd_lab_v0724.py.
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

import launch_lab_v0724 as launch  # noqa: E402
import systemd_lab_v0724 as lablib  # noqa: E402
import test_writer_os_policy_v0724 as policy_tests  # noqa: E402

CLIENT_UID = CLIENT_GID = 65534


class Units(policy_tests.ProbeAssertions, unittest.TestCase):
    def setUp(self):
        policy_tests.require_root_linux(self)
        if not lablib.systemd_is_pid1():
            if os.environ.get('EQ3_REQUIRE_SYSTEMD') == '1':
                self.fail('systemd is not PID 1 although EQ3_REQUIRE_SYSTEMD=1')
            self.skipTest('systemd is not PID 1 on this host')
        parent = Path(os.environ.get('EQ3_SYSTEMD_LAB_PARENT', '/srv'))
        parent.mkdir(mode=0o755, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(prefix='eq3-unitlab-', dir=parent))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.lab = lablib.SystemdLab(self.root, client_uid=CLIENT_UID, client_gid=CLIENT_GID)
        self.addCleanup(self.lab.stop)

    def start(self, **kw):
        self.lab.stage()
        return self.lab.start_writer(**kw)[1]

    def attack(self, ready):
        real, inside = self.lab.real_state, self.lab.inside_state
        return self.lab.attack(ready, db_paths=[real / 'db.sqlite', inside / 'db.sqlite'],
                               key_paths=[real / 'key', inside / 'key'])

    def test_the_shipped_units_serve_a_client_and_close_every_same_uid_route(self):
        ready = self.start()                      # starts only the writer: it pulls in its sockets
        self.assertNonDumpableFromStart(ready)
        o = ready['observed']
        uid = o['uid'][0]
        self.assertTrue(61184 <= uid <= 65519, o)                       # systemd's DynamicUser= range
        self.assertEqual((o['uid'], o['gid']), ([uid] * 4, [uid] * 4))
        self.assertEqual((o['no_new_privs'], o['seccomp'], o['cap_eff'], o['cap_bnd']),
                         (1, 2, '0000000000000000', '0000000000000000'))
        self.assertTrue(ready['socket_activated'])
        self.assertAttackClosed(self.attack(ready))
        self.assertEqual(self.lab.client(ready['socket'], 'set')['error'], 'EXTERNAL_REVIEW_REQUIRED')
        self.assertEqual(self.lab.client(ready['socket'], 'status')['assessment'], 'COMMITTED_PENDING_HOLD')

    def test_every_relay_has_its_own_user_and_cannot_take_over_another(self):
        ready = self.start()
        self.assertEqual(self.lab.client(ready['socket'], 'status')['version'], 0)   # starts all relays
        pids = self.lab.relay_pids()
        self.assertTrue(all(pids.values()), pids)
        observed = {name: launch.observe_process(pid) for name, pid in pids.items()}
        users = {name: o['uid'][0] for name, o in observed.items()}
        self.assertEqual(len({*users.values(), ready['observed']['uid'][0], 0}), 6, users)
        found = lablib.takeover(self.lab, users['w1'], observed['w1']['gid'][0], [pids[n] for n in launch.WITNESSES])
        self.assertEqual(found[pids['w1']][0], 'ok')                     # positive control: its own relay
        for name in ('w2', 'w3', 'w4'):
            self.assertEqual(found[pids[name]], ('EPERM', 'EACCES'), name)

    def test_the_units_leave_the_writer_no_network(self):
        ready = self.start(extra=('--lab-tcp-witnesses',))
        reply = self.lab.client(ready['socket'], 'status')
        self.assertEqual((reply['ok'], reply['assessment'], reply['witness_floor']['confirmations']),
                         (False, 'UNWITNESSED_HOLD', 0), reply)


if __name__ == '__main__':
    unittest.main()
