"""Research v0.7.24, adopted from prototypes/writer_os_policy/lab_writer_main.py (ADR-005, evidence/v0.7.24/adoption.json).
Lab composition root of the writer process. NOT a deployment entry point. Release decision: NO-GO.

Started by launch_lab_v0724.py as the service UID. It
1. checks the OS policy (os_hardening_v0724.harden_process) before it opens anything;
2. opens the provisioned state directory: store key, persistent research anchor, log signing key;
3. builds the witness floor from the root-owned --witnesses file: one HttpTransport per witness, over
   its relay socket (or over TCP with --lab-tcp-witnesses, to show that the policy forbids it);
4. prints one line "EQ3-READY <json>" and runs writer_service_v0724.serve() on the inherited socket until
   SIGTERM.

Lab-only parts, all named in the ready line:
- the signed runtime gate is replaced by a synthetic approval, as in the other root tests (a real
  approval needs a signed policy for the deployed libsqlite3);
- the anchor is the persistent research anchor: a file in the state directory, with the reviewer key in
  this process. It is not independent (P0-3), which is why the witnesses are needed;
- --lab-ablate-dumpable / --lab-ablate-entry-check / --lab-ablate-nnp-check leave out one measure, so that the lab can show which
  route it closes; the service then runs through _serve(), because serve() would refuse;
- --lab-compromised-exec stands for code execution inside the writer: after hardening the process runs the
  given program and reports its effective UID instead of serving;
- --lab-v0723 runs the service of v0.7.23 instead (negative control).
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

import os_hardening_v0724 as hardening  # noqa: E402

READY_PREFIX = 'EQ3-READY '


def inherited_listen_fd(explicit):
    """--listen-fd (namespace launcher) or the systemd socket-activation protocol (sd_listen_fds)."""
    if explicit is not None:
        return explicit
    if os.environ.get('LISTEN_PID') == str(os.getpid()) and os.environ.get('LISTEN_FDS') == '1':
        for name in ('LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES'):
            os.environ.pop(name, None)
        return 3
    return None


def ablates_a_measure(args):
    return args.lab_ablate_dumpable or args.lab_ablate_entry_check or args.lab_ablate_nnp_check


def harden(args):
    """harden_process(), or the lab composition of it with exactly one measure left out."""
    if not ablates_a_measure(args):
        return hardening.harden_process()
    hardening.check_identity()
    entry = hardening.dumpable()
    if not args.lab_ablate_dumpable:
        if not args.lab_ablate_entry_check:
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
    ap.add_argument('--lab-ablate-entry-check', action='store_true')
    ap.add_argument('--witnesses', help='root-owned JSON: quorum, faults, max_skew, witnesses')
    ap.add_argument('--lab-tcp-witnesses', action='store_true')
    ap.add_argument('--lab-v0723', action='store_true')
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
    ablated = sorted(k for k in ('lab_ablate_dumpable', 'lab_ablate_entry_check', 'lab_ablate_nnp_check', 'lab_tcp_witnesses', 'lab_v0723')
                     if getattr(args, k))
    ready = {'pid': os.getpid(), 'hardening': observed, 'state': str(state), 'db': str(db),
             'key': str(key), 'socket': str(sock), 'socket_activated': listen_fd is not None,
             'synthetic_runtime_approval': True, 'ablated': ablated}

    if args.lab_compromised_exec:
        out = subprocess.run([args.lab_compromised_exec, '-u'], capture_output=True, text=True, timeout=10)
        ready['compromised_exec'] = {'returncode': out.returncode, 'euid': out.stdout.strip(),
                                     'stderr': out.stderr.strip()[-200:]}
        print(READY_PREFIX + json.dumps(ready, sort_keys=True), flush=True)
        return 0

    import anchor_wire
    if args.lab_v0723:
        import eq3_writer_service as service
        run, extra = service.serve, {}
    else:
        import writer_service_v0724 as service
        # serve() repeats the policy check; an ablated run has to go around it
        run = service._serve if ablates_a_measure(args) else service.serve
        extra = {'listen_fd': listen_fd, '_research_floor': witness_floor(args, state / 'log.key')}
    anchor = anchor_wire.PersistentCASAnchor(state / 'anchor.sqlite', reviewer_key=(state / 'reviewer').read_bytes(),
                                             seal_key=(state / 'seal').read_bytes())
    # synthetic runtime approval, as in the other root tests; not a release approval
    service.verify_signed_runtime_policy = lambda *a, **k: {'runtime_gate': 'SIGNED_POLICY_AND_RUNTIME_MATCH'}
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    print(READY_PREFIX + json.dumps(ready, sort_keys=True), flush=True)
    run(sock, database_path=db, key_file=key, writer_uid=args.client_uid,
        socket_gid=args.socket_gid, policy_file=args.gate, signature_file=args.sig,
        public_key_file=args.public_key, deployment_id='oslab',
        _research_anchor=anchor, _research_stop_event=stop, **extra)
    return 0


def witness_floor(args, log_key):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import commit_log_v0724
    import state_engine_v0724
    import tlog_note_v0724 as n
    import witness_floor_v0724 as wf
    config = json.loads(Path(args.witnesses).read_text())
    state = log_key.parent
    store_id = state_engine_v0724.StateEngine(state / 'db.sqlite', key=(state / 'key').read_bytes()).verify()['store_id']
    signer = n.Signer(commit_log_v0724.origin_for('equal3.example/commit-log', store_id), n.TYPE_ED25519,
                      Ed25519PrivateKey.from_private_bytes(log_key.read_bytes()))
    endpoints = [wf.WitnessEndpoint(n.Verifier.from_vkey(w['vkey']),
                                    wf.HttpTransport(w['tcp'], timeout=2) if args.lab_tcp_witnesses else
                                    wf.HttpTransport(w['url'], timeout=2, unix_socket=w['relay']))
                 for w in config['witnesses']]
    return wf.WitnessFloor(signer, endpoints, quorum=config['quorum'], faults=config['faults'],
                           max_skew=config['max_skew'])


if __name__ == '__main__':
    sys.exit(main())
