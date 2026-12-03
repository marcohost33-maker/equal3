# 2026-12-03: ADR-003 item 3, OS policy against a same-UID process (lab)

Subject: `prototypes/writer_os_policy/` on top of `main` @ `63f9510`, PR head `38705da`. No file
under `research/` changed; `tools/verify_provenance.py` passes (405 files). Release decision:
**NO-GO**; no gate closed (`legacy_bypass_elimination` stays open).

Two environments, same maintenance channel (not an independent review):
- **local:** Linux container, kernel 6.18, Python 3.13.18, SQLite 3.53.1, root. No Yama, and
  systemd is not PID 1, so the two systemd-backend tests skip here.
- **CI:** GitHub Actions `ubuntu-24.04`, run 47203161661 on PR #5. systemd 255 is PID 1, and the
  root job runs every test with `EQ3_REQUIRE_SYSTEMD=1` and no skip allowed.

| file | content | result |
|---|---|---|
| `test_writer_os_policy_root_local.log` | `python -B -W error::ResourceWarning -m unittest -v prototypes/writer_os_policy/test_writer_os_policy.py`, root | 15 run, 13 OK, 2 skipped (systemd backend) |
| `test_writer_os_policy_uid65534_local.log` | the same as UID 65534 on a world-readable staged copy (CI non-root lane emulated) | 4 OK, 11 skipped (every lab class needs root) |
| `test_writer_os_policy_root_ci_run47203161661.log` | the root job's test step, copied from the job log | **15 OK, 0 skipped**, systemd backend included |
| `lab_report_namespace_local.json` | `lab_report.py`: every namespace scenario once, all probe results | see table below |
| `lab_report_ci_run47203161661_summary.txt` | `lab_report.py --systemd` in the root job, summary lines from the job log | the same as local, plus both systemd scenarios |
| `lab_report_ci_run47203752929.json` | the full report of the next run (head `03c2e40`), printed into the job log by the CI step | runner: kernel 7.0 (aws), Yama `ptrace_scope=1`, systemd PID 1, SQLite 3.45.1; same outcomes |

The JSON artifact of the first CI run could not be fetched from this environment (the artifact
store host is blocked). Since `03c2e40` the CI step also prints the JSON into the job log.

On the runner, Yama `ptrace_scope=1` already closes the ATTACH-mode probes (`ptrace`,
`/proc/<pid>/mem`, `pidfd_getfd`) in the unhardened scenarios. The READ-mode probes and the
legacy commit through `/proc/<pid>/root` stay open until the writer is non-dumpable. Under
systemd, the writer runs with a dynamic UID (62190 and 62715 in the two scenarios),
`Groups` = its own GID + 65534, `NoNewPrivs 1`, `Seccomp 2`, and `CapEff`/`CapBnd` 0.

## Result

The adversary is `lab_adversary.py`: a process with exactly the writer's UID, GID and groups, with
its own copy of `research/state_store.py`.

| scenario | legacy commit without anchor intent | other observations |
|---|---|---|
| today: separate UID, `0700` dir at a host path, dumpable, no no_new_privs | **yes**, by host path; the writer then reports `DIVERGENCE_HOLD` | `/proc/<pid>/{root,fd,environ,mem}`, `ptrace`, `pidfd_getfd` open (no Yama here) |
| hardened: boundary + non-dumpable + no_new_privs | no: `EACCES` on host path, `ENOENT` on the writer's path, `EACCES` through `/proc/<pid>/root` | every probe refused except `kill(pid, 0)`; client `SET` → `EXTERNAL_REVIEW_REQUIRED`, `STATUS` → `COMMITTED_PENDING_HOLD` |
| boundary off | **yes**, by host path | the `/proc` and ptrace routes stay closed (non-dumpable) |
| non-dumpable off | **yes**, through `/proc/<pid>/root`: copy out, legacy apply, rename in place | host path still refused |
| no_new_privs off, code in the writer runs a setuid-root `id` | **euid 0** | hardened: euid stays the service UID (60123) |
| start without no_new_privs | writer exits 3: `HOLD: no_new_privs is not set`; the state directory stays empty | |
| systemd: rendered `eq3-writer.service`, dynamic UID, writer non-dumpable off (CI) | **yes**, through `/proc/<pid>/root` | systemd's settings alone do not close this route |
| systemd: rendered unit, hardened (CI) | no | every probe refused except the signal. Dynamic UID in 61184–65519, `NoNewPrivs 1`, `CapEff`/`CapBnd` 0; the client path works |

The service socket refuses the same-UID process in every scenario: it answers only the client UID.

## Negative first

- The today scenario is the first test (`Today`). It reproduces the bypass that ADR-003
  describes before any measure is applied.
- Every ablation test switches off one measure and requires that a specific route reopens. A
  hardened run that passed because the probes are broken would fail the ablations.
- The hardened test pins the error of every route (`tried`), not just "failed".
- First version of the adversary: the `/proc/<pid>/root` commit failed with
  `sqlite3.OperationalError` even without non-dumpable. The cause is that SQLite resolves symlinks
  when it canonicalises a path. `/proc/<pid>/root` reads as `/`, so SQLite opened the adversary's
  own view (an empty mount point). That is not a protection: copying the database out and renaming
  the result in place reaches the same state. The probe now does that, and the ablation shows the
  commit and the writer's `DIVERGENCE_HOLD`.
- Expectation corrected: in the hardened run the `/proc/<pid>/root` route fails with `EACCES`, not
  `OperationalError`. The key read through the writer's root is refused before SQLite runs.

## Yama

Yama `ptrace_scope=1` (Ubuntu's default) restricts only ATTACH-mode ptrace access (`ptrace`,
`/proc/<pid>/mem`, `pidfd_getfd`) to descendants. READ-mode access (`/proc/<pid>/root`, `fd`,
`environ`) stays open to a dumpable same-UID process, and the legacy commit goes through
`/proc/<pid>/root`. The tests read `ptrace_scope` from the host and expect ATTACH-mode probes open
only without Yama restriction. The hardened result does not depend on Yama.

## Reproduce

```sh
sudo python -B -m unittest -v prototypes/writer_os_policy/test_writer_os_policy.py
sudo python -B prototypes/writer_os_policy/lab_report.py out.json            # add --systemd where systemd is PID 1
```

## Limits

- A same-UID process can still signal the writer (availability). Pinned in the tests.
- Root, the kernel, and code that runs inside the writer process are out of scope.
- No operated deployment. `eq3-writer.service` has a placeholder `ExecStart`, because no
  production entry point exists (P0-3).
- One run per environment; no timing claims.
