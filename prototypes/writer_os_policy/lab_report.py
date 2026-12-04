"""Evidence run of the ADR-003 item 3 OS-policy lab: every scenario once, one JSON report.

Release decision: NO-GO. A lab on one host, run as root; the tests in test_writer_os_policy.py
are the pass/fail check, this file only records what each scenario observed.

    sudo python prototypes/writer_os_policy/lab_report.py OUT.json [--systemd]

--systemd adds the scenarios that start the writer from rendered copies of eq3-writer.socket and
eq3-writer.service (systemd must be PID 1; the staging directory goes below /srv, see SystemdLab).
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import eq3_launch_lab as lablib  # noqa: E402

SERVICE_UID = int(os.environ.get('EQ3_LAB_SERVICE_UID', '60123'))
CLIENT = 65534
RACE_ATTEMPTS = 3


def summary(report):
    return {name: {k: v for k, v in probe.items() if k in ('ok', 'errno', 'detail', 'tried')}
            for name, probe in report['probes'].items()}


def policy_dict(policy):
    return {'boundary': policy.boundary, 'no_new_privs': policy.no_new_privs, 'dumpable': policy.dumpable,
            'root_socket': policy.root_socket}


class NamespaceRun:
    def __enter__(self):
        self.root = Path(tempfile.mkdtemp(prefix='eq3-oslab-'))
        self.lab = lablib.Lab(self.root, service_uid=SERVICE_UID, client_uid=CLIENT, client_gid=CLIENT)
        return self.lab

    def __exit__(self, *exc):
        self.lab.stop()
        shutil.rmtree(self.root, ignore_errors=True)


def state_paths(lab):
    db = [lab.real_state / 'db.sqlite']; key = [lab.real_state / 'key']
    if lab.inside_state != lab.real_state:
        db.append(lab.inside_state / 'db.sqlite'); key.append(lab.inside_state / 'key')
    return db, key


def namespace_scenario(policy, *, client_ops=('status',)):
    with NamespaceRun() as lab:
        lab.stage(policy)
        _, ready = lab.start_writer()
        out = {'backend': 'namespace', 'policy': policy_dict(policy), 'hardening': ready['hardening'],
               'observed': ready['observed'], 'socket_activated': ready['socket_activated'],
               'client_before': lab.client(ready['socket'], 'status')}
        db, key = state_paths(lab)
        out['probes'] = summary(lab.attack(ready, db_paths=db, key_paths=key))
        out['client_after'] = {op: lab.client(ready['socket'], op) for op in client_ops}
        return out


def race_scenario(policy):
    """The start-up race adversary, up to RACE_ATTEMPTS writer starts; stops at the first start
    in which it saw the writer dumpable (the hardened policy never is, so it runs every attempt)."""
    attempts = []
    for _ in range(RACE_ATTEMPTS):
        with NamespaceRun() as lab:
            lab.stage(policy)
            racer = lab.start_racer(inside_state=lab.inside_state)
            _, ready = lab.start_writer()
            race = lab.finish_racer(racer)
            race['client_after'] = lab.client(ready['socket'], 'status')
            race['writer_dumpable_at_entry'] = ready['hardening']['dumpable_at_entry']
            attempts.append(race)
            if race.get('fd_dir_owner_at_first_sight') == SERVICE_UID:
                break
    return {'backend': 'namespace', 'policy': policy_dict(policy), 'attempts': attempts}


def compromised_exec_scenario(policy):
    with NamespaceRun() as lab:
        lab.stage(policy)
        suid = lab.suid_probe()
        _, ready = lab.start_writer(extra=('--lab-compromised-exec', str(suid)))
        nosuid = bool(os.statvfs(lab.root).f_flag & os.ST_NOSUID)
        return {'backend': 'namespace', 'policy': policy_dict(policy), 'lab_mount_nosuid': nosuid,
                'hardening': ready['hardening'], 'compromised_exec': ready['compromised_exec']}


def tripwire_scenario(policy):
    """The policy without one measure and without the --lab-* switch: the writer's own check."""
    with NamespaceRun() as lab:
        lab.stage(policy)
        proc, ready = lab.start_writer(ablation_flags=False)
        return {'backend': 'namespace', 'policy': policy_dict(policy), 'started': ready is not None,
                'exit_code': proc.wait(10), 'log_tail': lab.writer_log()[-400:],
                'state_dir_entries': sorted(p.name for p in lab.real_state.iterdir())}


def systemd_scenario(*, extra=(), readable_interpreter=False):
    parent = Path(os.environ.get('EQ3_SYSTEMD_LAB_PARENT', '/srv'))
    parent.mkdir(mode=0o755, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix='eq3-oslab-', dir=parent))
    lab = lablib.SystemdLab(root, client_uid=CLIENT, client_gid=CLIENT)
    try:
        lab.stage()
        ready = lab.start_writer(extra=extra, interpreter=lab.python if readable_interpreter else None)
        out = {'backend': 'systemd', 'unit': lab.name, 'writer_args': list(extra),
               'interpreter': 'readable' if readable_interpreter else 'exec-only 0711',
               'hardening': ready['hardening'], 'observed': ready['observed'], 'state': ready['state'],
               'socket_activated': ready['socket_activated'],
               'client_before': lab.client(ready['socket'], 'status')}
        db = [Path('/var/lib/private') / lab.name / 'db.sqlite', Path('/var/lib') / lab.name / 'db.sqlite']
        out['probes'] = summary(lab.attack(ready, db_paths=db, key_paths=[p.with_name('key') for p in db]))
        out['client_after'] = {op: lab.client(ready['socket'], op) for op in ('set', 'status')}
        return out
    finally:
        lab.stop()
        shutil.rmtree(root, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('out')
    ap.add_argument('--systemd', action='store_true')
    args = ap.parse_args(argv)
    P = lablib.Policy
    host = {'kernel': platform.release(), 'machine': platform.machine(), 'python': platform.python_version(),
            'sqlite': sqlite3.sqlite_version, 'yama_ptrace_scope': lablib.yama_ptrace_scope(),
            'suid_dumpable': lablib.suid_dumpable(), 'systemd_pid1': lablib.systemd_is_pid1(),
            'commit': os.environ.get('GITHUB_SHA'), 'pr_head': os.environ.get('EQ3_PR_HEAD_SHA')}
    s = {}
    s['today'] = namespace_scenario(P.today())
    s['first_design'] = namespace_scenario(P.first_design())
    s['first_design_start_up_race'] = race_scenario(P.first_design())
    s['hardened'] = namespace_scenario(P.hardened(), client_ops=('set', 'status'))
    s['hardened_start_up_race'] = race_scenario(P.hardened())
    s['ablate_boundary'] = namespace_scenario(P(boundary=False))
    s['ablate_dumpable'] = namespace_scenario(P(dumpable='off'))
    s['ablate_root_socket'] = namespace_scenario(P(root_socket=False))
    s['ablate_no_new_privs_compromised_exec'] = compromised_exec_scenario(P(no_new_privs=False))
    s['hardened_compromised_exec'] = compromised_exec_scenario(P.hardened())
    s['tripwire_no_new_privs'] = tripwire_scenario(P(no_new_privs=False))
    s['tripwire_dumpable_at_start'] = tripwire_scenario(P(dumpable='prctl'))
    if args.systemd:
        s['systemd_negative_control'] = systemd_scenario(extra=('--lab-ablate-dumpable',),
                                                         readable_interpreter=True)
        s['systemd_hardened'] = systemd_scenario()
    report = {'subject': 'ADR-003 item 3 OS-policy lab (prototypes/writer_os_policy)', 'release': 'NO-GO',
              'service_uid': SERVICE_UID, 'client_uid': CLIENT, 'host': host, 'scenarios': s}
    Path(args.out).write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    for name, sc in s.items():
        if 'attempts' in sc:
            last = sc['attempts'][-1]
            line = (f'attempts={len(sc["attempts"])} fd_dir_owner_at_first_sight='
                    f'{last.get("fd_dir_owner_at_first_sight")} dirfd={last.get("dirfd", {}).get("ok")} '
                    f'legacy_commit={last.get("legacy_commit", {}).get("ok")}')
        elif 'probes' in sc:
            p = sc['probes']
            line = (f'legacy_commit={p["legacy_commit"]["ok"]} socket_rename={p["socket_rename"]["ok"]} '
                    f'proc_root={p["proc_root_db_open_rw"]["ok"]} fd_dir_owner={sc["observed"]["fd_dir_owner"]}')
        elif 'compromised_exec' in sc:
            line = f'compromised_euid={sc["compromised_exec"]["euid"]}'
        else:
            line = f'started={sc["started"]} exit={sc["exit_code"]} state_dir={sc["state_dir_entries"]}'
        print(f'{name:40s} {line}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
