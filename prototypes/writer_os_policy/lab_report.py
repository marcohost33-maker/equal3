"""Evidence run of the ADR-003 item 3 OS-policy lab: every scenario once, one JSON report.

Release decision: NO-GO. A lab on one host, run as root; the tests in test_writer_os_policy.py
are the pass/fail check, this file only records what each scenario observed.

    sudo python prototypes/writer_os_policy/lab_report.py OUT.json [--systemd]

--systemd adds the scenarios that start the writer from a rendered eq3-writer.service (systemd
must be PID 1; the staging directory goes below /srv, see SystemdLab).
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


def summary(report):
    return {name: {k: v for k, v in probe.items() if k in ('ok', 'errno', 'detail', 'tried')}
            for name, probe in report['probes'].items()}


def namespace_scenario(policy, *, extra=(), ablation_flags=True, attack=True, client_ops=('status',)):
    root = Path(tempfile.mkdtemp(prefix='eq3-oslab-'))
    lab = lablib.Lab(root, service_uid=SERVICE_UID, client_uid=CLIENT, client_gid=CLIENT)
    try:
        lab.stage(policy)
        wait_socket = not any(a == '--lab-compromised-exec' for a in extra)
        proc, ready = lab.start_writer(extra=extra, ablation_flags=ablation_flags, wait_socket=wait_socket)
        out = {'backend': 'namespace', 'policy': policy.__dict__, 'writer_args': list(extra)}
        if ready is None:
            out.update(started=False, exit_code=proc.wait(10), log_tail=lab.writer_log()[-400:],
                       state_dir_entries=sorted(p.name for p in lab.real_state.iterdir()))
            return out
        out.update(started=True, hardening=ready['hardening'])
        if 'compromised_exec' in ready:
            out['compromised_exec'] = ready['compromised_exec']
            return out
        out['client_before'] = lab.client(ready['socket'], 'status')
        if attack:
            db = [lab.real_state / 'db.sqlite']; key = [lab.real_state / 'key']
            if lab.inside_state != lab.real_state:
                db.append(lab.inside_state / 'db.sqlite'); key.append(lab.inside_state / 'key')
            out['probes'] = summary(lab.attack(ready, db_paths=db, key_paths=key))
        out['client_after'] = {op: lab.client(ready['socket'], op) for op in client_ops}
        return out
    finally:
        lab.stop()
        shutil.rmtree(root, ignore_errors=True)


def systemd_scenario(extra=()):
    parent = Path(os.environ.get('EQ3_SYSTEMD_LAB_PARENT', '/srv'))
    parent.mkdir(mode=0o755, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix='eq3-oslab-', dir=parent))
    lab = lablib.SystemdLab(root, client_uid=CLIENT, client_gid=CLIENT)
    try:
        lab.stage()
        ready = lab.start_writer(extra=extra)
        status = lab.process_status(ready['pid'])
        out = {'backend': 'systemd', 'unit': lab.name, 'writer_args': list(extra), 'hardening': ready['hardening'],
               'state': ready['state'],
               'proc_status': {k: status[k] for k in ('Uid', 'Gid', 'Groups', 'NoNewPrivs', 'CapEff', 'CapBnd',
                                                       'Seccomp')},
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
            'systemd_pid1': lablib.systemd_is_pid1(), 'commit': os.environ.get('GITHUB_SHA'),
            'pr_head': os.environ.get('EQ3_PR_HEAD_SHA')}
    scenarios = {}
    root_tmp = Path(tempfile.gettempdir())
    suid_note = 'nosuid' if os.statvfs(root_tmp).f_flag & os.ST_NOSUID else 'suid allowed'
    scenarios['today'] = namespace_scenario(P.today())
    scenarios['hardened'] = namespace_scenario(P.hardened(), client_ops=('set', 'status'))
    scenarios['ablate_boundary'] = namespace_scenario(P(False, True, True))
    scenarios['ablate_non_dumpable'] = namespace_scenario(P(True, True, False))
    for name, policy in (('ablate_no_new_privs_compromised_exec', P(True, False, True)),
                         ('hardened_compromised_exec', P.hardened())):
        root = Path(tempfile.mkdtemp(prefix='eq3-oslab-'))
        lab = lablib.Lab(root, service_uid=SERVICE_UID, client_uid=CLIENT, client_gid=CLIENT)
        try:
            lab.stage(policy)
            suid = lab.suid_probe()
            _, ready = lab.start_writer(extra=('--lab-compromised-exec', str(suid)), wait_socket=False)
            scenarios[name] = {'backend': 'namespace', 'policy': policy.__dict__, 'tmp_mount': suid_note,
                               'hardening': ready['hardening'], 'compromised_exec': ready['compromised_exec']}
        finally:
            lab.stop(); shutil.rmtree(root, ignore_errors=True)
    scenarios['tripwire_no_new_privs'] = namespace_scenario(P(True, False, True), ablation_flags=False)
    if args.systemd:
        scenarios['systemd_ablate_dumpable'] = systemd_scenario(('--lab-ablate-dumpable',))
        scenarios['systemd_hardened'] = systemd_scenario()
    report = {'subject': 'ADR-003 item 3 OS-policy lab (prototypes/writer_os_policy)', 'release': 'NO-GO',
              'service_uid': SERVICE_UID, 'client_uid': CLIENT, 'host': host, 'scenarios': scenarios}
    Path(args.out).write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    for name, s in scenarios.items():
        commit = s.get('probes', {}).get('legacy_commit', {})
        print(f'{name:40s} legacy_commit={commit.get("ok")} compromised_euid='
              f'{s.get("compromised_exec", {}).get("euid")} started={s.get("started", True)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
