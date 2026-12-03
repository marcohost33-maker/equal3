# ADR-003 item 3: OS policy against a same-UID process (lab)

Prototype next to the research tree. It is **not** a research version and closes no release gate.
Release decision: **NO-GO** (docs/ROADMAP.md). Keys are synthetic test material.

## Question

The ADR-003 candidate (`prototypes/engine_split`) removed every public mutator from the writer
distribution. Code that runs **as the service UID** can still bring its own copy of the legacy
write API (`research/state_store.py`), open the database and commit without an anchor intent.
ADR-003 item 3 asks for an OS policy that stops this. The lab measures whether a concrete policy
does, and whether each part of it is needed.

## Policy under test

| measure | how | what it closes |
|---|---|---|
| boundary | state directory below a root-owned `0700` directory; the writer reaches it only through a bind mount in its own mount namespace (systemd: `DynamicUser=yes` + `StateDirectory=`, state under `/var/lib/private`) | every host path to the database and key |
| non-dumpable | the writer calls `prctl(PR_SET_DUMPABLE, 0)` itself at start (`eq3_os_hardening.py`); `execve` resets the flag and systemd has no unit setting for it | `/proc/<pid>/{root,fd,environ,mem}`, `ptrace`, `pidfd_getfd` from the same UID |
| no_new_privs | set by the launcher (systemd: `NoNewPrivileges=yes`); the writer refuses to start without it | privilege gain through a setuid program that code in the writer runs |

`eq3-writer.service` is the deployment shape (`systemd-analyze security --offline`: 0.5 of 10,
"SAFE"). No production entry point exists: `serve()` HOLDs without an independent anchor (P0-3).

## Files

| file | role |
|---|---|
| `eq3_os_hardening.py` | `harden_process()`: refuse root, set non-dumpable, require no_new_privs (fail closed) |
| `eq3-writer.service` | systemd unit with the policy; `ExecStart` is a placeholder |
| `eq3_launch_lab.py` | lab launcher: Linux namespace backend (`Lab`, `Policy`) and systemd backend (`SystemdLab`, `render_unit`) |
| `lab_writer_main.py` | lab composition root of the writer (provisions a synthetic store, volatile lab anchor, synthetic runtime approval; all recorded in `ready.json`) |
| `lab_adversary.py` | the adversary: same UID, GID and groups as the writer, its own legacy API, 12 probes |
| `lab_report.py` | evidence run: every scenario once, one JSON report |
| `test_writer_os_policy.py` | the pass/fail check (15 tests) |

## Result (namespace backend, local root run 2026-12-03; systemd backend in the CI root lane)

| scenario | legacy commit without anchor intent | other routes |
|---|---|---|
| today (separate UID, private `0700` dir at a host path, dumpable, no no_new_privs) | **succeeds** by host path; the writer then reports `DIVERGENCE_HOLD` | all `/proc` and ptrace routes open (ATTACH-mode ones only without Yama restriction) |
| hardened | refused (`EACCES` on every route) | all closed; client `SET`/`STATUS` work; **signals stay open** |
| boundary off | succeeds by host path | `/proc` routes closed by non-dumpable |
| non-dumpable off | succeeds through `/proc/<pid>/root` (copy out, legacy apply, rename in place) | READ-mode `/proc` routes open even under Yama `ptrace_scope=1` |
| no_new_privs off | code in the writer runs a setuid-root program with **euid 0** | with no_new_privs: euid stays the service UID |
| launch without no_new_privs | writer exits 3 (`HOLD`), creates nothing | |

SQLite follows symlinks when it canonicalises a path, so `sqlite3.connect('/proc/<pid>/root/…')`
opens the adversary's own view of the path. That is not a protection: the copy-and-rename route
reaches the same state.

## Limits (what the lab does not show)

- **Availability:** a same-UID process can still signal the writer (`kill`). Pinned in the tests.
- **Root and the kernel** are outside the model; so is code that runs **inside** the writer
  process (it has the key in memory); no_new_privs only stops it from gaining more privilege.
- One host, one kernel per run; the namespace backend reproduces the steps of systemd that matter
  for the boundary, it is not systemd. The systemd backend needs systemd as PID 1.
- `ptrace_scope` (Yama) changes which ATTACH-mode probes are open in the unhardened runs; the
  tests read it from the host. The hardened result does not depend on Yama.
- An independent anchor (P0-3) is still missing; with it, a forged commit would be detected as
  divergence, not prevented. The OS policy is the prevention layer.

## Run

```sh
sudo python -m unittest -v prototypes/writer_os_policy/test_writer_os_policy.py   # root: all; non-root: unit file only
sudo python prototypes/writer_os_policy/lab_report.py out.json [--systemd]
```

`EQ3_REQUIRE_SYSTEMD=1` turns a missing systemd (PID 1 or `systemd-analyze`) into a failure.
`EQ3_LAB_SERVICE_UID` (default 60123) must not belong to an account.
