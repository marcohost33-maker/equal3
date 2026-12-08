"""Lab composition root of the writer process (ADR-003 item 3 lab). NOT a deployment entry point.

Started by eq3_launch_lab.py (Linux namespace launcher) or by systemd from a rendered copy of
eq3-writer.service. It runs the ADR-003 candidate service (prototypes/engine_split,
eq3_writer_service.serve) as the service UID:

1. harden_process() (eq3_os_hardening.py): not root, no capabilities, not dumpable since execve,
   no_new_privs required;
2. provision a genesis store and a random key in the state directory if none exists (lab only;
   eq3_provision is not in the writer distribution);
3. build the volatile lab anchor (eq3_anchor_lab, test double; no independent anchor exists, P0-3);
4. print one line "EQ3-READY <json>" to stdout (the launcher's log, or the journal under systemd),
   then serve() on the socket that root bound and passed in (socket activation: --listen-fd or
   systemd's LISTEN_FDS), until SIGTERM. Without an inherited socket the service binds its own
   socket at --socket in a directory it owns (the earlier design, kept for the ablation).

Lab-only parts, all named in the ready line:
- the signed runtime gate is replaced by a synthetic approval, exactly as in the research and
  candidate root tests (a real approval needs a signed policy for the deployed libsqlite3);
- --lab-ablate-dumpable / --lab-allow-dumpable-start / --lab-ablate-nnp-check leave out one
  measure so that the lab can show which route it closes;
- --lab-compromised-exec stands for code execution inside the writer: after hardening the
  process runs the given program (a setuid-root copy of id(1) in the lab) and reports its
  effective UID instead of serving.

Release decision: NO-GO. The key is random per store and lives only in the state directory.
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

LAB_GENESIS = b'genesis state ' * 8
READY_PREFIX = 'EQ3-READY '


def provision_if_missing(db: Path, key: Path):
    if db.exists() and key.exists():
        return False
    import eq3_provision  # lab only: genesis creation is an administrative step
    material = os.urandom(32)
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(material)
    eq3_provision.create_store(db, key=material, initial=LAB_GENESIS)
    return True


def inherited_listen_fd(explicit):
    """--listen-fd (namespace launcher) or the systemd socket-activation protocol (sd_listen_fds)."""
    if explicit is not None:
        return explicit
    if os.environ.get('LISTEN_PID') == str(os.getpid()) and os.environ.get('LISTEN_FDS') == '1':
        for name in ('LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES'):
            os.environ.pop(name, None)
        return 3
    return None


def harden(args):
    """harden_process(), or the lab composition of it with exactly one measure left out."""
    if not (args.lab_ablate_dumpable or args.lab_allow_dumpable_start or args.lab_ablate_nnp_check):
        return hardening.harden_process()
    hardening.check_identity()
    entry = hardening.dumpable()
    if not args.lab_ablate_dumpable:
        if not args.lab_allow_dumpable_start:
            hardening.require_non_dumpable_start()
        hardening.make_non_dumpable()
    if not args.lab_ablate_nnp_check:
        hardening.require_no_new_privs()
    os.umask(0o077)
    return hardening.observe(entry)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--state', help='state directory (default: $STATE_DIRECTORY from systemd)')
    ap.add_argument('--socket', required=True, help='socket path (bound by root when activated)')
    ap.add_argument('--listen-fd', type=int, help='inherited listening socket (namespace launcher)')
    ap.add_argument('--client-uid', type=int, required=True, help='the one peer UID the service answers')
    ap.add_argument('--socket-gid', type=int, required=True)
    ap.add_argument('--public-key', required=True)
    ap.add_argument('--gate', required=True)
    ap.add_argument('--sig', required=True)
    ap.add_argument('--lab-synthetic-runtime-approval', action='store_true', required=True)
    ap.add_argument('--lab-ablate-dumpable', action='store_true')
    ap.add_argument('--lab-allow-dumpable-start', action='store_true')
    ap.add_argument('--lab-ablate-nnp-check', action='store_true')
    ap.add_argument('--lab-compromised-exec')
    args = ap.parse_args(argv)

    try:
        observed = harden(args)
    except hardening.HardeningError as exc:
        print(f'HOLD: {exc}', file=sys.stderr, flush=True)
        return 3

    state = Path(os.path.realpath(args.state or os.environ['STATE_DIRECTORY']))
    db, key, sock = state / 'db.sqlite', state / 'key', Path(args.socket)
    listen_fd = inherited_listen_fd(args.listen_fd)
    provisioned = provision_if_missing(db, key)
    ablated = sorted(k for k in ('lab_ablate_dumpable', 'lab_allow_dumpable_start', 'lab_ablate_nnp_check')
                     if getattr(args, k))
    ready = {'pid': os.getpid(), 'hardening': observed, 'state': str(state), 'db': str(db),
             'key': str(key), 'socket': str(sock), 'socket_activated': listen_fd is not None,
             'provisioned_now': provisioned, 'synthetic_runtime_approval': True, 'ablated': ablated}

    if args.lab_compromised_exec:
        out = subprocess.run([args.lab_compromised_exec, '-u'], capture_output=True, text=True, timeout=10)
        ready['compromised_exec'] = {'returncode': out.returncode, 'euid': out.stdout.strip(),
                                     'stderr': out.stderr.strip()[-200:]}
        print(READY_PREFIX + json.dumps(ready, sort_keys=True), flush=True)
        return 0

    import eq3_anchor_lab
    import eq3_coordinator
    import eq3_engine
    import eq3_writer_service as service

    material = key.read_bytes()
    engine = eq3_engine.StateEngine(db, key=material)
    anchor = eq3_anchor_lab.MemoryCASAnchor(eq3_coordinator.position_for_genesis(engine),
                                            reviewer_key=os.urandom(32))
    del engine, material
    # synthetic runtime approval, as in the research and candidate root tests; not a release approval
    service.verify_signed_runtime_policy = lambda *a, **k: {'runtime_gate': 'SIGNED_POLICY_AND_RUNTIME_MATCH'}
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    print(READY_PREFIX + json.dumps(ready, sort_keys=True), flush=True)
    service.serve(sock, database_path=db, key_file=key, writer_uid=args.client_uid,
                  socket_gid=args.socket_gid, policy_file=args.gate, signature_file=args.sig,
                  public_key_file=args.public_key, deployment_id='oslab', listen_fd=listen_fd,
                  _research_anchor=anchor, _research_stop_event=stop)
    return 0


if __name__ == '__main__':
    sys.exit(main())
