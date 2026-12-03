# 2026-12-03: ADR-003 item 3, OS policy against a same-UID process (lab)

Subject: `prototypes/writer_os_policy/` and the activated-socket change in
`prototypes/engine_split/eq3_writer_service.py`, on top of `main` @ `63f9510`, code head `ea8a53f`.
No file under `research/` changed; `tools/verify_provenance.py` passes (405 files). Release
decision: **NO-GO**; no gate closed (`legacy_bypass_elimination` stays open).

Two environments, same maintenance channel (not an independent review):
- **local:** Linux container, kernel 6.18, Python 3.13.18, SQLite 3.53.1, root, no Yama,
  `fs.suid_dumpable=0`. systemd is not PID 1, so the two systemd-backend tests skip here.
- **CI:** GitHub Actions `ubuntu-24.04`, run 47210933959 on PR #5 (head `ea8a53f`, merge commit
  `ce2d028`): kernel 7.0 (azure), Yama `ptrace_scope=1`, `fs.suid_dumpable=2`, systemd 255 as
  PID 1, SQLite 3.45.1. The root job runs every lab test with `EQ3_REQUIRE_SYSTEMD=1` and no skip
  allowed, a second time with Yama set to 0, then the evidence report.

| file | content | result |
|---|---|---|
| `test_writer_os_policy_root_local.log` | `python -B -W error::ResourceWarning -m unittest -v prototypes/writer_os_policy/test_writer_os_policy.py`, root | 21 run, 19 OK, 2 skipped (systemd backend) |
| `test_writer_os_policy_uid65534_local.log` | the same as UID 65534 on a world-readable staged copy (CI non-root lane emulated) | 5 OK, 16 skipped (every lab class needs root) |
| `test_writer_os_policy_root_ci_run47210933959_yama1.log` | the root job's test step, copied from the job log | **21 OK, 0 skipped**, systemd backend included |
| `test_writer_os_policy_root_ci_run47210933959_yama0.log` | the same suite after `sysctl kernel.yama.ptrace_scope=0`, restored afterwards | **21 OK, 0 skipped** |
| `test_engine_split_root_local.log`, `test_engine_split_root_ci_run47210933959.log` | `prototypes/engine_split` tests as root (5 new activated-socket tests) | 37 OK, local and CI |
| `engine_split_mutants_local.json` | `mutate_engine_split.py` (M26 new: a refused activated socket stays open) | 26 of 26 killed; also as UID 65534 |
| `lab_report_namespace_local.json` | `lab_report.py`: every namespace scenario once, all probe results | see table below |
| `lab_report_ci_run47210933959.json`, `..._summary.txt` | `lab_report.py --systemd` in the CI root job, printed into the job log | the same outcomes, plus both systemd scenarios |
| `first_version_38705da/` | evidence of the first lab version (CI runs 47203161661, 47203752929) | superseded; kept as history, see "Review" |

## Result

The adversary is `lab_adversary.py`: a process with exactly the writer's UID, GID and groups (as
root observes them in `/proc`), with its own copy of `research/state_store.py`. In race mode it is
started before the writer and polls the newest PIDs (`kernel.ns_last_pid`) for it.

| scenario | legacy commit without anchor intent | other observations |
|---|---|---|
| today: separate UID, `0700` dir at a host path, service-owned socket dir, dumpable, no no_new_privs | **yes**, by host path; the writer then reports `DIVERGENCE_HOLD` | `/proc/<pid>/{root,fd,environ}` open; socket renamed and rebound; ATTACH-mode probes open locally (no Yama), `EPERM`/`EACCES` in CI (Yama 1) |
| first design: boundary, writer clears dumpable itself, service-owned socket dir, no_new_privs | steady state: no. **Start-up race: yes**, through a directory descriptor taken while the writer was still dumpable (`/proc/<pid>/fd` owned by 60123 when first seen); won at the first attempt locally and in CI | socket renamed and rebound |
| hardened: boundary + exec-only interpreter + root-bound socket + no_new_privs | no: `EACCES` on host path and through `/proc/<pid>/root`, `ENOENT` on the writer's path | every probe refused except `kill(pid, 0)`. Race adversary: `/proc/<pid>/fd` already root-owned at first sight, `EACCES` on the directory, in 3 of 3 attempts. The service UID can no longer even connect (`EACCES`, socket `root:65534 0660`). Client `SET` → `EXTERNAL_REVIEW_REQUIRED`, `STATUS` → `COMMITTED_PENDING_HOLD` |
| boundary off | **yes**, by host path | `/proc`, ptrace and socket routes stay closed |
| non-dumpable off (readable interpreter, no `prctl`) | **yes**, through `/proc/<pid>/root`: copy out, legacy apply, rename in place | host path still refused |
| root socket off | no | socket renamed and rebound by the same UID |
| no_new_privs off, code in the writer runs a setuid-root `id` | **euid 0** | hardened: euid stays the service UID (60123) |
| start without no_new_privs / from a readable interpreter | writer exits 3: `HOLD: no_new_privs is not set` / `HOLD: process was dumpable at start`; the state directory stays empty | |
| systemd negative control: rendered units, readable interpreter, no hardening (CI) | **yes**, through `/proc/<pid>/root` | dynamic UID 61361; systemd's settings alone do not close this route; the activated socket is closed |
| systemd hardened: rendered units (CI) | no | every probe refused except the signal. Dynamic UID 64479, groups only its own GID, `dumpable_at_entry` 2 (the kernel's `suid_dumpable`), `NoNewPrivs 1`, `Seccomp 2`, `CapEff`/`CapBnd` 0, socket activated, state under `/var/lib/private`; the client path works |

## Review

A read-only review of the first version (head `38705da`), in the same maintenance channel, found
two P1 gaps and seven smaller issues (F1-F9, listed with their status in
[`prototypes/writer_os_policy/README.md`](../../prototypes/writer_os_policy/README.md)). The first
version's evidence (`first_version_38705da/`) is correct for the scenarios it ran, but its claim
"every route closed" was wrong: it had no adversary that runs during start-up and no probe of the
socket path.

## Negative first

- `Today` reproduces the bypass that ADR-003 describes before any measure is applied.
- `FirstDesign` keeps both review findings reproducible: the start-up race commits, and the
  socket path is replaceable. The reviewer showed both against the first version before any fix;
  the tests run the first version's policy unchanged.
- Every ablation switches off one measure and requires that a specific route reopens. A hardened
  run that passed because the probes are broken would fail the ablations.
- The hardened test pins the error of every route (`tried`), not just "failed".
- The engine_split tests for the activated socket were checked against two hand mutants (no
  `close()` on refusal in `root_provisioned_socket`, and in `serve()`). The first version of the
  serve test passed the mutant, because `assertRaises` clears the traceback's frames and garbage
  collection then closed the socket. The test now holds the exception, so only an explicit close
  passes. M26 is in the mutation gate; the `serve()` mutant needs root and is killed in the root
  lane's test run.
- The race adversary first found itself (its spec contains the marker) and stopped itself; it now
  skips its own PID and matches an argv element. A full `/proc` scan missed the window in 3 of 15
  attempts; polling the newest PIDs won 20 of 20.

## Yama

Yama `ptrace_scope=1` (Ubuntu's default) restricts only ATTACH-mode ptrace access (`ptrace`,
`/proc/<pid>/mem`, `pidfd_getfd`) to descendants. READ-mode access (`/proc/<pid>/root`, `fd`,
`environ`) stays open to a dumpable same-UID process, and the legacy commit goes through
`/proc/<pid>/root`. The tests read `ptrace_scope` from the host and expect ATTACH-mode probes open
only without Yama restriction. CI runs the suite with Yama 1 and 0; the hardened result does not
depend on it.

## Reproduce

```sh
sudo python -B -m unittest -v prototypes/writer_os_policy/test_writer_os_policy.py
sudo python -B prototypes/writer_os_policy/lab_report.py out.json            # add --systemd where systemd is PID 1
```

## Limits

- A same-UID process can still signal the writer (availability). Pinned in the tests.
- The policy assumes no setuid/setcap program reachable by the service UID is exploitable.
- Root, the kernel, and code that runs inside the writer process are out of scope.
- No operated deployment. `eq3-writer.service` has a placeholder `ExecStart`, because no
  production entry point exists (P0-3).
- One run per environment; no timing claims. The start-up race is timing-dependent for the
  negative case only.
