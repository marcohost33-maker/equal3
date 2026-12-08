# Equal3 v0.7.23 — Engine split adopted into the research tree (NO-GO)

Release decision: **NO-GO**. v0.7.23 extends v0.7.22; it is not an audited, deployable service.

The first research version produced in this repository instead of imported from a bundle
(docs/ADR-005). It adopts the ADR-003 implementation candidate, decision items 1, 2 and 4, which
was built and reviewed as `prototypes/engine_split` (PR #4, merged 2026-11-30, main `63f9510`).
Every file of v0.7.22 is unchanged.

## New in the research tree

| file | what |
|---|---|
| `eq3_engine.py` | `StateEngine`: read/verify side only; the commit primitive is reachable only through `CommitCapability`, bound to the anchor's PREPARED intent and compared inside the write transaction |
| `eq3_anchor_types.py`, `eq3_coordinator.py`, `eq3_anchored_writer.py` | anchor types as a leaf; coordinator and anchored writer that commit through the capability |
| `eq3_wire.py`, `eq3_wal_gate.py` | frame constants, reader and client; the WAL-reset gate as a leaf (the import that closed the 6-module cycle) |
| `eq3_runtime_gate.py`, `eq3_runtime_evidence.py` | the v0.7.11 gate with two imports changed; runtime evidence that HOLDs (classified) on a built-in `_sqlite3` |
| `eq3_writer_service.py` | the writer entry point: no unanchored core, `serve()` HOLDs without an anchor |
| `eq3_provision.py`, `eq3_anchor_lab.py` | genesis creation and the volatile lab anchor; **not** part of the writer build |
| `DISTRIBUTION_V0723.txt` | allowlist of the writer build: 10 files |
| `test_engine_split_v0723.py` | 32 tests (1 root-only): the prototype's tests with the paths changed |
| `mutate_engine_split_v0723.py` | the prototype's 25 hand mutants, applied to a copy of `research/` |

The eleven `eq3_*.py` modules are byte-identical to `prototypes/engine_split/` at `63f9510`
(`evidence/v0.7.23/adoption_identity.json`). The prototype stays where it is, as the history of
the decision; later changes there are not part of v0.7.23.

## What changes for the writer path

| | v0.7.22 entry `anchored_writer_v0715` | v0.7.23 entry `eq3_writer_service` |
|---|---|---|
| import closure (`tools/check_import_closure.py`) | 11 modules, **5 violations** (4 legacy mutators via `state_store`, one cycle of 6 modules) | 10 modules, **0 violations**, no baseline |
| write without an anchor intent | `StateStore.apply` commits | refused before anything is written (`AnchorHold`) |
| writer build | none | `DISTRIBUTION_V0723.txt`; legacy, lab and provisioning modules raise `ImportError` |
| built-in `_sqlite3` (static SQLite) | `AttributeError` in the runtime inventory (5 tests error) | classified HOLD (`RuntimeEvidenceError`) |

## Verification

Run from the repository root (Linux, Python 3.13, cryptography from `tools/requirements-ci.lock`):

```sh
python tools/verify_provenance.py                       # v0.7.22 import + native v0.7.23 manifest
python tools/run_test_groups.py --expect-total 462 --expect-reported
python tools/check_import_closure.py --entry eq3_writer_service --forbid '*_lab' --forbid eq3_provision
python research/mutate_engine_split_v0723.py OUT.json   # 25 of 25 must be killed
```

Measured 2026-12-08 (`evidence/v0.7.23/`): 13 groups, **462 tests, 462 passed, 0 skipped as root**;
as UID 65534, 462 run with the 5 root-only tests skipped; mutation run 25 of 25 killed. Python
3.13.18, SQLite 3.45.1 (system library, dynamically linked), cryptography 46.0.4 (the lock).
The engine-split group also passes on a Python with a built-in `_sqlite3` (SQLite 3.53.1); three
v0.7.22 groups error there, as before.

The test module needs the repository's `tools/` next to `research/` (the distribution tests run
the import-closure check and the PEP 578 witness).

## Limitations

- **ADR-003 item 3 is not adopted.** There is no OS policy for the writer UID and no adversarial
  same-UID test in this version (prototype in PR #5, not merged). Gate
  `legacy_bypass_elimination` stays open.
- **The legacy tree is still in `research/`.** It is excluded from the writer build, not from the
  research tree, because the v0.7.22 tests need it. Only a build from `DISTRIBUTION_V0723.txt`
  is free of legacy modules.
- **Not a boundary inside the process.** Same-process code can reach `engine._commit` or mint a
  capability with an anchor object of its choice; the capability is a discipline, the boundary
  stays the OS (separate UID) and an authenticated anchor (P0-3).
- **No independent anchor.** NR-01 (joint rollback of store, anchor and local witness) is
  untouched in this version. The witnessed floor (ADR-004, PR #6) is not merged.
- **v0.7.22 modules keep their faults.** They are inherited byte for byte; the built-in
  `_sqlite3` crash of `runtime_evidence_v0710` is fixed only on the `eq3_` path.
- **Same channel.** Code, tests, manifest and the audit of this version come from one channel;
  the audit outside this channel that ADR-003 requires is still open.
- SQLite pin: 3.54.2 is not released (the `branch-3.54` head is unchanged since 2026-11-12); CI
  stays on 3.54.1.
