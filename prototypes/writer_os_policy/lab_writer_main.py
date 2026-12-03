"""Lab composition root of the writer process (ADR-003 item 3 lab). NOT a deployment entry point.

Started by eq3_launch_lab.py (Linux namespace emulation) or by systemd from a rendered copy of
eq3-writer.service. It runs the ADR-003 candidate service (prototypes/engine_split,
eq3_writer_service.serve) as the service UID, after harden_process():

1. harden_process(): non-dumpable, no_new_privs required, not root (eq3_os_hardening.py);
2. provision a genesis store and a synthetic key in the state directory if none exists
   (lab only; eq3_provision is not in the writer distribution);
3. build the volatile lab anchor (eq3_anchor_lab, test double; no independent anchor exists, P0-3);
4. write ready.json into the runtime directory, then serve() until SIGTERM.

Lab-only parts, all named and recorded in ready.json:
- the signed runtime gate is replaced by a synthetic approval, exactly as in the research and
  candidate root tests (a real approval needs a signed policy for the deployed libsqlite3);
- --lab-ablate-* switch off one hardening measure so the lab can show that it is necessary;
- --lab-compromised-exec stands for code execution inside the writer: after hardening the
  process runs the given program (a setuid-root copy of id(1) in the lab) and records its
  effective UID instead of serving.

Release decision: NO-GO. Keys are synthetic test material.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading

# -I does not put the script directory on sys.path. The staged code directory is root-owned and
# not writable by the service UID, so adding it here does not let that UID inject modules.
CODE = Path(__file__).resolve().parent
sys.path.insert(0, str(CODE))

import eq3_os_hardening as hardening  # noqa: E402

LAB_KEY = b'K' * 32                                   # synthetic test key
LAB_REVIEWER = b'Test-only reviewer key 32+ bytes!!'   # synthetic test key
LAB_GENESIS = b'genesis state ' * 8


def write_json_atomic(path: Path, payload):
    tmp = path.with_name(path.name + '.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, 'w') as fh:
        json.dump(payload, fh, sort_keys=True)
        fh.flush(); os.fsync(fh.fileno())
    os.replace(tmp, path)


def provision_if_missing(db: Path, key: Path):
    if db.exists() and key.exists():
        return False
    import eq3_provision  # lab only: genesis creation is an administrative step
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(LAB_KEY)
    eq3_provision.create_store(db, key=LAB_KEY, initial=LAB_GENESIS)
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--state', help='state directory (default: $STATE_DIRECTORY from systemd)')
    ap.add_argument('--run', help='runtime directory for socket and ready.json (default: $RUNTIME_DIRECTORY)')
    ap.add_argument('--client-uid', type=int, required=True, help='the one peer UID the service answers')
    ap.add_argument('--socket-gid', type=int, required=True)
    ap.add_argument('--public-key', required=True)
    ap.add_argument('--gate', required=True)
    ap.add_argument('--sig', required=True)
    ap.add_argument('--prepare-socket-dir', action='store_true',
                    help='chgrp the runtime directory to --socket-gid and chmod 0710 (systemd backend)')
    ap.add_argument('--lab-synthetic-runtime-approval', action='store_true', required=True)
    ap.add_argument('--lab-ablate-dumpable', action='store_true')
    ap.add_argument('--lab-ablate-nnp-check', action='store_true')
    ap.add_argument('--lab-compromised-exec')
    args = ap.parse_args(argv)

    try:
        observed = hardening.harden_process(_lab_ablate_dumpable=args.lab_ablate_dumpable,
                                            _lab_ablate_nnp_check=args.lab_ablate_nnp_check)
    except hardening.HardeningError as exc:
        print(f'HOLD: {exc}', file=sys.stderr)
        return 3

    state = Path(os.path.realpath(args.state or os.environ['STATE_DIRECTORY']))
    run = Path(os.path.realpath(args.run or os.environ['RUNTIME_DIRECTORY']))
    if args.prepare_socket_dir:
        os.chown(run, -1, args.socket_gid)
        os.chmod(run, 0o710)
    db, key, sock = state / 'db.sqlite', state / 'key', run / 's.sock'
    provisioned = provision_if_missing(db, key)

    ready = {'pid': os.getpid(), 'hardening': observed, 'state': str(state), 'db': str(db),
             'key': str(key), 'socket': str(sock), 'provisioned_now': provisioned,
             'synthetic_runtime_approval': True,
             'ablated': sorted(k for k in ('lab_ablate_dumpable', 'lab_ablate_nnp_check') if getattr(args, k))}

    if args.lab_compromised_exec:
        out = subprocess.run([args.lab_compromised_exec, '-u'], capture_output=True, text=True, timeout=10)
        ready['compromised_exec'] = {'returncode': out.returncode, 'euid': out.stdout.strip(),
                                     'stderr': out.stderr.strip()[-200:]}
        write_json_atomic(run / 'ready.json', ready)
        return 0

    import eq3_anchor_lab
    import eq3_coordinator
    import eq3_engine
    import eq3_writer_service as service

    engine = eq3_engine.StateEngine(db, key=LAB_KEY)
    anchor = eq3_anchor_lab.MemoryCASAnchor(eq3_coordinator.position_for_genesis(engine),
                                            reviewer_key=LAB_REVIEWER)
    del engine
    # synthetic runtime approval, as in the research and candidate root tests; not a release approval
    service.verify_signed_runtime_policy = lambda *a, **k: {'runtime_gate': 'SIGNED_POLICY_AND_RUNTIME_MATCH'}
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    write_json_atomic(run / 'ready.json', ready)
    service.serve(sock, database_path=db, key_file=key, writer_uid=args.client_uid,
                  socket_gid=args.socket_gid, policy_file=args.gate, signature_file=args.sig,
                  public_key_file=args.public_key, deployment_id='oslab',
                  _research_anchor=anchor, _research_stop_event=stop)
    return 0


if __name__ == '__main__':
    sys.exit(main())
