# Equal3 v0.7.24 — OS policy and witnessed floor adopted into the research tree (NO-GO)

Release decision: **NO-GO**. v0.7.24 extends v0.7.23; it is not an audited, deployable service.

Second research version produced in this repository (docs/ADR-005). It adopts what v0.7.23 left out:
the OS policy for the writer UID (ADR-003 item 3), the witnessed floor (ADR-004) with the RFC 9162
log it signs (ADR-002, the format only), and the fixes of the cross-family reviews of the RPC client
and server. It is the first version in which these parts run together in one writer process. Every
file of v0.7.23 is unchanged.

## New in the research tree

| file | what |
|---|---|
| `state_engine_v0724.py`, `commit_coordinator_v0724.py`, `anchored_writer_v0724.py` | the engine split of v0.7.23 plus a read-only `verified_history()`; the start-up check cannot block on a FIFO |
| `writer_wire_v0724.py` | the wire client accepts only reply forms bound to its request; one deadline per request on both sides; a SET that fails after it was sent is `OutcomeUnknown` |
| `merkle_log_v0724.py`, `tlog_note_v0724.py`, `commit_log_v0724.py` | RFC 9162 tree, C2SP signed notes, the checkpoint of a store's receipt history |
| `witness_floor_v0724.py`, `witnessed_writer_v0724.py` | the floor: an answer leaves the writer only while a quorum of witnesses cosigns exactly this history |
| `os_hardening_v0724.py`, `writer_service_v0724.py` | the writer entry point: refuses to start without the OS policy, an anchor and a floor; accepts only a socket bound by root |
| `eq3-writer.service/.socket`, `eq3-witness@.service/.socket` | systemd units of the writer and of one relay per witness; the writer has no network |
| `DISTRIBUTION_V0724.txt` | allowlist of the writer build: 16 files |
| `witness_lab_v0724.py`, `http_witness_lab_v0724.py`, `log_lab_v0724.py`, `floor_lab_v0724.py`, `launch_lab_v0724.py`, `writer_main_lab_v0724.py`, `adversary_lab_v0724.py`, `systemd_lab_v0724.py` | labs: witnesses, network adversary, launcher, same-UID adversary; **not** part of the writer build |
| `test_*_v0724.py` | 278 tests in three groups, and 3 tests of the units under systemd (CI root job) |
| `mutate_v0724.py` | 157 hand mutants |

All but four of these files come from `prototypes/`. `evidence/v0.7.24/adopt_prototypes.py` renames the
modules mechanically; `adoption.json` and `changes_after_rename.diff` show every other difference.

## What changes for the writer path

| | v0.7.23 entry `eq3_writer_service` | v0.7.24 entry `writer_service_v0724` |
|---|---|---|
| joint rollback of store, anchor and all local keys | served: the client is told version 1, then version 0 | held (`WITNESSED_ROLLBACK_HOLD`), before anything is written |
| process with the writer's UID and its own copy of the legacy API | commits without an anchor intent; controls the socket path | every tested route refused, also during the writer's start; signals and resource limits stay open (availability) |
| reply that does not belong to the request | accepted | refused; after a SET `OutcomeUnknown` |
| import closure | 10 modules, 0 violations | 16 modules, 0 violations, no baseline |

## Verification

Run from the repository root (Linux, Python 3.13, cryptography from `tools/requirements-ci.lock`):

```sh
python tools/verify_provenance.py                       # v0.7.22 import + native manifests
python tools/run_test_groups.py --expect-total 740 --expect-reported
python tools/check_import_closure.py --entry writer_service_v0724 --forbid '*_lab' --forbid '*_lab_*' --forbid eq3_provision
sudo python research/mutate_v0724.py OUT.json           # 157 of 157 must be killed; root
```

Counts of the new groups: `engine_split_v0724` 113, `witnessed_floor` 146, `writer_os_policy` 19.
Measured 2026-12-22 (`evidence/v0.7.24/`): 16 groups, **740 tests, 740 passed, 0 skipped as root**; as
UID 65534, 740 run with the 26 root-only tests skipped; mutation run 157 of 157 killed by a failing
test (a run that does not end is not counted as killed); the shipped units under systemd 3 of 3.
Python 3.13.18, SQLite 3.45.1 (system library), cryptography 46.0.4.

## Limitations

- **The witnesses are lab witnesses on the same host.** The floor is as good as the independence of
  its witnesses. Gate `independent_monotone_witness` stays open.
- **The anchor is the research anchor.** It is a file next to the store, and the lab writer holds the
  reviewer key in its own process. An operated anchor must not work like this.
- **Clocks.** The floor needs the writer's wall clock right to within `max_skew`. A clock set back
  during the release wait is noticed (`CLOCK_STEP_HOLD`); a clock set back together with the state
  before the start is not (NR-09). Then replayed cosignatures count again.
- **Same host, same kernel.** Root, the kernel and code inside the writer process are out of scope.
  A process with the writer's UID can still stop the writer or set its resource limits.
- **Availability is traded for safety.** The writer holds when fewer than a quorum of witnesses answer.
  An acknowledged SET takes at least `2 * max_skew + 1` seconds. More than 10 seconds in the queue
  is answered with `BUSY_HOLD`.
- **An unanswered SET may still commit.** Only the same request id again settles it; STATUS does not.
- **Evidence of a fork is remembered in memory only.** After a restart the witnesses must show it again.
- **v0.7.23 modules keep their faults** (ADR-005): the `eq3_` client accepts foreign replies and has a
  timeout per read. Use the `_v0724` entry point.
- **Same channel.** Code, tests, manifest and the audit of this version come from one channel. Parts of
  the prototypes had reviews by another model family; this version as a whole has not.
- SQLite: CI stays on 3.54.1. 3.55.0 was released on 2026-12-07; its SHA3 pins are not yet confirmed here.
