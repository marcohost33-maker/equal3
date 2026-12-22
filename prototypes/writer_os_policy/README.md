# ADR-003 item 3: OS policy against a same-UID process (lab)

Prototype next to the research tree. It is **not** a research version and closes no release gate.
Release decision: **NO-GO** (docs/ROADMAP.md). Keys are random per store and never leave the
lab's state directory.

## Question

The ADR-003 candidate (`prototypes/engine_split`) removed every public mutator from the writer
distribution. Code that runs **as the service UID** can still bring its own copy of the legacy
write API (`research/state_store.py`), open the database and commit without an anchor intent.
ADR-003 item 3 asks for an OS policy that stops this. The lab measures whether a concrete policy
does, and whether each part of it is needed.

The adversary is a separate process with exactly the writer's UID, GID and groups (as root
observes them in `/proc`), running from the start of the writer. Root, the kernel and code that
runs inside the writer process are out of scope.

## Policy under test

| measure | how | what it closes |
|---|---|---|
| boundary | state directory below a root-owned `0700` directory; the writer reaches it only through a bind mount in its own mount namespace (systemd: `DynamicUser=yes` + `StateDirectory=`, state under `/var/lib/private`) | every host path to the database and key |
| non-dumpable from `execve` | the writer runs from an interpreter copy it may execute but not read (`root:root 0711`), so the kernel starts it non-dumpable (`fs/exec.c`, `would_dump`); it refuses to start if it was dumpable at entry (`eq3_os_hardening.py`). Needs `fs.suid_dumpable` 0 or 2 | `/proc/<pid>/{root,fd,environ,mem}`, `ptrace`, `pidfd_getfd` from the same UID, **including the start-up window** |
| root-bound socket | root binds the listening socket in a root-controlled directory and passes only the descriptor (systemd: `eq3-writer.socket`, socket activation); `serve(listen_fd=...)` checks it (`root_provisioned_socket`) | renaming, replacing or unlinking the socket path to answer clients in the writer's name |
| no_new_privs | set by the launcher (systemd: `NoNewPrivileges=yes`, also implied by the unit's other settings); the writer refuses to start without it | privilege gain through a setuid program that code **inside a compromised writer** runs. It does nothing against a separate same-UID process |

`eq3-writer.service` + `eq3-writer.socket` are the deployment shape. `systemd-analyze security
--offline` rates the service 0.5 of 10; that score rates sandboxing of a compromised writer and is
no evidence for the same-UID boundary. No production entry point exists: `serve()` HOLDs without
an independent anchor (P0-3), so `ExecStart` names a placeholder.

## Independent review of the first version (2026-12-03)

The first version of this lab (head `38705da`) claimed that every same-UID route was closed. A
read-only review in the same maintenance channel (not an independent party) found that wrong:

| # | finding | status |
|---|---|---|
| F1 P1 | start-up window: the writer cleared its dumpable flag itself, after `execve`, imports and argument parsing. A same-UID process that stops it in that window (`SIGSTOP` is allowed) keeps a directory descriptor through `/proc/<pid>/root` and commits later | **fixed**: exec-only interpreter, fail-closed entry check. `FirstDesign` reproduces the window, `Hardened.test_no_start_up_window` shows it closed |
| F2 P1 | the service bound its socket in a directory it owns; the same UID renamed it aside, bound its own socket and answered the client's `SET` | **fixed**: root-bound activated socket. `FirstDesign` reproduces it, `socket_rename`/`socket_dir_bind` probes and the `root_socket` ablation pin it |
| F3 P2 | the no_new_privs ablation shows code inside the writer gaining root, not the external process | **reworded**: no_new_privs bounds a compromised writer only. The policy assumes no setuid program is exploitable by the service UID (host property) |
| F4 P2 | probes that cannot discriminate: `proc_fd_reopen_db` was closed in every scenario; `rpc_status_as_service_uid` is the application's peer check; ATTACH-mode probes are closed by Yama on the CI runner | `proc_fd_reopen_db` removed (`proc_fd_list` covers the same kernel check); the RPC probe is counted as application, not OS; CI runs the root lab a second time with Yama `ptrace_scope=0` |
| F5 P3 | the lab key was a constant in world-readable code | **fixed**: random per store, written only to the state directory |
| F6 P3 | the launcher trusted the writer's self-report | **fixed**: pid checked; UID, groups, caps, no_new_privs and `/proc/<pid>/fd` ownership observed by root |
| F7 P3 | `NoNewPrivileges=yes` is implied by other unit settings; the exposure score is no boundary evidence | documented (above, and in the unit) |
| F8 P3 | `harden_process` checked only uid/euid and shipped ablation switches | **fixed**: gid, group 0 and capabilities checked; ablation lives only in the lab entry point |
| F9 P3 | wording overclaimed ("every route closed", "only this namespace can reach it by path") | **fixed** in this README, the unit and the tests |

## Files

| file | role |
|---|---|
| `eq3_os_hardening.py` | `harden_process()`: refuse root/group 0/capabilities, require a non-dumpable start and no_new_privs (fail closed) |
| `eq3-writer.service`, `eq3-writer.socket` | systemd units with the policy; `ExecStart` is a placeholder |
| `eq3-witness@.socket`, `eq3-witness@.service` | since 2026-12-22: one relay per witness (`systemd-socket-proxyd`). The writer has no network, the witnessed floor (ADR-004) needs its witnesses; the writer connects to `/run/eq3-witness-<n>.sock`. The relay is untrusted: TLS and the cosignature check end in the writer |
| `eq3_launch_lab.py` | lab launcher: Linux namespace backend (`Lab`, `Policy`) and systemd backend (`SystemdLab`, `render_unit`) |
| `lab_writer_main.py` | lab composition root of the writer (provisions a store with a random key, volatile lab anchor, synthetic runtime approval; all named in its `EQ3-READY` line) |
| `lab_adversary.py` | the adversary: same UID, GID and groups as the writer, its own legacy API; 13 probes, and a start-up race mode |
| `lab_report.py` | evidence run: every scenario once, one JSON report |
| `test_writer_os_policy.py` | the pass/fail check (24 tests) |

## Result (namespace backend, local root run 2026-12-03; systemd backend in the CI root lane)

| scenario | legacy commit without anchor intent | other routes |
|---|---|---|
| today (separate UID, private `0700` dir at a host path, service-owned socket dir, dumpable, no no_new_privs) | **succeeds** by host path; the writer then reports `DIVERGENCE_HOLD` | `/proc` routes open (ATTACH-mode ones only without Yama restriction); socket path replaceable |
| first design (boundary, `prctl` after start, service-owned socket dir, no_new_privs) | refused in steady state; **succeeds** through a directory descriptor taken in the start-up window | socket path replaceable |
| hardened | refused on every route, also by the race adversary (`/proc/<pid>/fd` already root-owned when first seen) | all closed; client `SET`/`STATUS` work; **signals stay open** |
| boundary off | succeeds by host path | `/proc` routes and socket closed by the other measures |
| non-dumpable off | succeeds through `/proc/<pid>/root` (copy out, legacy apply, rename in place) | READ-mode `/proc` routes open even under Yama `ptrace_scope=1` |
| root socket off | refused | socket path renamed and rebound by the same UID |
| no_new_privs off | code in the writer runs a setuid-root program with **euid 0** | with no_new_privs: euid stays the service UID |
| launch without no_new_privs, or from a readable interpreter | writer exits 3 (`HOLD`), creates nothing | |

SQLite follows symlinks when it canonicalises a path, so `sqlite3.connect('/proc/<pid>/root/…')`
opens the adversary's own view of the path. That is not a protection: the copy-and-rename route
reaches the same state.

**Witness relay** (2026-12-22). In an empty network namespace, as the service UID, the floor's
`HttpTransport` fails over TCP and gets its answer through the relay socket and the real
`systemd-socket-proxyd`. In the CI root lane the same client also runs from the rendered
`eq3-writer.service` itself, against the rendered relay units.

## Recheck of 2026-12-22

- All instances of `eq3-witness@.service` had one dynamic UID, because systemd derives it from the template
  name. One compromised relay could attach to the others. Each instance now has `User=eq3-witness-%i`.
- Enabling a relay socket now makes the writer unit pull it in.
- The writer of research v0.7.24 runs from these unit files in `research/test_systemd_units_v0724.py`.

## Limits (what the lab does not show)

- **Signals:** a same-UID process can still signal the writer: stop it, kill it, and so force
  restarts (availability). With the hardened policy a stopped writer leaks nothing; pinned in the
  tests (`signal_zero`).
- **Setuid programs on the host:** a same-UID process has no no_new_privs of its own. The policy
  assumes that no setuid/setcap program reachable by the service UID is exploitable.
- **Resource limits** (`prlimit(2)`) and scheduling of the writer are open to its own UID as well, because
  the kernel checks only the UIDs there. A file size limit of 0 makes every SET fail (availability;
  measured in research v0.7.24, probe `prlimit_set`).
- **Root and the kernel** are outside the model; so is code that runs **inside** the writer
  process (it has the key in memory); no_new_privs only stops it from gaining more privilege.
- One host, one kernel per run; the namespace backend reproduces the steps of systemd that matter
  for the boundary, it is not systemd. The systemd backend needs systemd as PID 1.
- The start-up race is a race: the negative test (`FirstDesign`) retries up to three writer
  starts; locally the adversary won 20 of 20 single attempts. The hardened result does not depend
  on timing: the writer is never dumpable as the service UID.
- `ptrace_scope` (Yama) changes which ATTACH-mode probes are open in the unhardened runs; the
  tests read it from the host, and CI runs them with Yama 1 and 0. The hardened result does not
  depend on Yama.
- An independent anchor (P0-3) is still missing; with it, a forged commit would be detected as
  divergence, not prevented. The OS policy is the prevention layer.

## Run

```sh
sudo python -m unittest -v prototypes/writer_os_policy/test_writer_os_policy.py   # root: all; non-root: unit files only
sudo python prototypes/writer_os_policy/lab_report.py out.json [--systemd]
```

`EQ3_REQUIRE_SYSTEMD=1` turns a missing systemd (PID 1 or `systemd-analyze`) into a failure.
`EQ3_LAB_SERVICE_UID` (default 60123) must not belong to an account. `fs.suid_dumpable` must not
be 1.
