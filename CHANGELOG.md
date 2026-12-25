# Changelog

All research versions keep the release decision **NO-GO**. Version history of the research itself:
[docs/AUDIT_HISTORY.md](docs/AUDIT_HISTORY.md) and the lineage table in the [README](README.md).

## [Unreleased]

### Added
- Prototype `prototypes/recovery` and [ADR-006](docs/ADR-006_recovery.md) (proposed): after a real loss of state or
  of the log key, the retained state continues under a new origin; a statement cosigned by the same witnesses links
  the two and names how many witnessed commits are gone. Each later statement proves that the store it continues
  started from the promised state. 62 tests, 77 of 77 mutants (`verification/2026-12-24_witnessed-succession/`,
  `verification/2026-12-25_succession-start/`). Not part of a research version; no gate is closed.

## [0.7.24-research] — 2026-12-22 — OS policy and witnessed floor adopted (NO-GO)

### Added
- Research v0.7.24: the writer `writer_service_v0724` with the engine split, the OS policy (ADR-003
  item 3) and the witnessed floor (ADR-004) in one process; systemd units for the writer and one relay
  per witness; `DISTRIBUTION_V0724.txt` (16 files); three test groups (278 tests); 157 mutants; a lab that
  runs the shipped units under systemd.
- Reports `README_V0724`, `AUDIT_V0724` (self-audit), `ROADMAP_V0724`, `RELEASE_GATES_V0724.json` (NO_GO;
  every P0 gate open); evidence in `evidence/v0.7.24/`; `MANIFEST_V0724.sha256`, pinned in
  `tools/verify_provenance.py`.

### Fixed (prototypes and v0.7.24, recheck of 2026-12-22)
- Witnessed floor: the release wait needs the wall and the monotonic clock (`CLOCK_STEP_HOLD`); witnesses are
  asked in parallel, with a limit for the round; evidence of a fork is kept until the restart; a log
  whose head is not the anchor's position is held (`UNANCHORED_LOG_HOLD`); requests that wait too long get
  `BUSY_HOLD`; a failed floor round no longer reaches the core.
- Lab witness: a missing or foreign database is refused instead of starting empty; `--init` creates one;
  `synchronous=EXTRA`.
- Service: start-up files are opened without blocking, with size limits; an unexpected error is answered
  with a HOLD; the client's default timeout is 30 s; only the same request id settles `OutcomeUnknown`.
- Relay units: one user per instance; enabling a relay makes the writer pull it in.
- Tests: refusals of every start-up check, the full directive list of each unit, a positive control of
  the start-up race. Evidence: `verification/2026-12-22_critical-recheck/`.

### Changed
- CI: 16 groups, 740 tests in all three lanes, 26 root-only skip ids in the non-root lane; the writer
  closure of v0.7.24; the shipped units under systemd, also with Yama 0; a job for the 157 mutants.

### Not changed
- No file of v0.7.22 or v0.7.23 (checked). Release gates: all open.

## [0.7.23-research] — 2026-12-08 — first native research version (NO-GO)

### Added
- Research v0.7.23 ([ADR-005](docs/ADR-005_native-research-versions.md)): the ADR-003 engine split
  (items 1, 2 and 4) adopted into `research/`. The eleven `eq3_*.py` modules are byte-identical to
  `prototypes/engine_split` at `63f9510`; `test_engine_split_v0723.py` (32 tests, 1 root-only),
  `mutate_engine_split_v0723.py` (25 mutants), `DISTRIBUTION_V0723.txt` (writer build, 10 files).
- Reports `README_V0723`, `AUDIT_V0723` (self-audit), `ROADMAP_V0723`, `RELEASE_GATES_V0723.json`
  (NO_GO; every P0 gate open); evidence in `evidence/v0.7.23/`: adoption identity, import closure
  of both writer entries, negative-first logs, test groups as root and as UID 65534, mutants.
- `evidence/manifests/MANIFEST_V0723.sha256`: snapshot of the whole record, pinned in
  `tools/verify_provenance.py` (`NATIVE_VERSIONS`).

### Changed
- `tools/verify_provenance.py`: checks native versions (pinned hash and count, every entry inside
  the record, inherited files listed unchanged) and accepts their files as mapped; `--snapshot`
  writes the manifest of a new version (only under `evidence/manifests/`, never over an existing
  file). The walk over the record is fail-closed (`record_files`): symlinks, other non-regular
  entries, unreadable directories and file names the manifest format cannot carry fail;
  `__pycache__` may hold only `*.pyc` files that are neither unchecked-hash (PEP 552) nor tracked
  by git. Manifest paths must be in normal form. 28 new tests (51 in total).
- `tools/run_test_groups.py`: group `engine_split` (13 groups, 462 tests); the evidence JSON names
  `reported` and `reported_in` instead of `reported_v0722`.
- CI: 462 tests in all three lanes, the fifth root-only skip id in the non-root lane, the
  v0.7.23 writer closure without a baseline in the provenance job, the mutation run of the
  research copy.

### Not changed
- No file of v0.7.22 (checked). `prototypes/engine_split` stays as it is, with its own CI steps.
- Release gates: all open. ADR-003 item 3 (OS policy, PR #5) and ADR-004 (witnessed floor,
  PR #6) are not part of this version.

## [Unreleased] — repository tooling, research content unchanged

### Fixed (2026-12-22, cross-family review R7, issue #8, on `ed31806`)
- EQ3-R7-01, `prototypes/engine_split/eq3_wire.py`: the client accepted any JSON object with a boolean
  `ok`. `check_reply` now accepts only the writer's own reply forms, bound to the operation, the
  request id and the target; strict JSON; no success past the deadline. 24 tests, 26 mutants.
- EQ3-R7-02, `prototypes/witnessed_floor/eq3_witness_floor.py`: one absolute deadline per witness
  request, name lookup and all addresses included; timeouts validated.
- Own finding: the writer's OS policy (no network) and the witnessed floor (TCP) could not work
  together. `HttpTransport(unix_socket=...)` and the relay units
  `prototypes/writer_os_policy/eq3-witness@.socket/.service`.
- Tests: witnessed floor 72 (was 52), OS-policy lab 24 (was 21); mutation gates 61 of 61 and 52 of
  52. Evidence: `verification/2026-12-22_r7-findings/`.

### Fixed (2026-12-07, Codex review of PR #6 at `4bfcfa8`)
- Lab witness (`prototypes/witness_lab/witness.py`): the cosignature, timestamp included, is now
  made inside the `BEGIN IMMEDIATE` transaction, before COMMIT; the monitoring GET signs under the
  same lock (`cosigned_latest`). Before, a request paused after its COMMIT could cosign an older
  checkpoint with a time after a newer checkpoint was persisted and cosigned, against
  tlog-cosignature; the witnessed floor then accepted replayed cosignatures after its release wait.
- `note.parse_decimal` checks the length before `int()`: 5000 digits raised a plain `ValueError`
  (CPython's conversion limit), and one witness's 409 body aborted the whole floor round.
- `HttpTransport` opens the connection itself and holds every socket of a request (TLS included), so
  the deadline also cuts a body after http.client moved the socket to the response
  (`Connection: close`); optional `context` for a pinned TLS trust store.
- The floor's docstring, README, ADR-004 and the threat model state the witness assumption.
- Tests: witnessed floor 52 (was 47), mutation gate 50 of 50 (W46 to W50, two of them in the lab
  witness and note parser), witness lab 43 (was 42) and four more hand mutants.
  Evidence: `verification/2026-12-07_codex-review-pr6/`.

### Changed (2026-12-04)
- `prototypes/engine_split/eq3_wire.py`, finding EQ3-RPC-01 of the cross-family review of PR #5:
  a timeout per recv let a peer that sends one byte just before each timeout hold a server slot
  or a client call indefinitely; the eight slots bound concurrency, not dwell time.
  - Server: header and body of one request share one 4 s deadline on the monotonic clock; the
    reply write keeps its 4 s budget (`sendall`, a total since Python 3.5).
  - Client: connect, send and the whole reply within one `timeout`, now validated to (0, 86400]
    seconds (before: anything `settimeout` took, including `None`).
  - A SET that fails after its frame was handed to the socket raises `OutcomeUnknown` (a
    `TimeoutError` carrying the request id), never a `WriterError`; recovery is STATUS or the same
    request id again. A failure before sending stays a plain error.
  - Wire format unchanged; `read_exact` without a deadline behaves as before.
  - Tests: `test_wire_budget.py`, 31 (the candidate's 7 plus 24 own; 1 Linux-only); CI step with
    no skip allowed. Discrimination: 16 hand mutants (per-recv budget, header-only, body-only,
    separate deadlines, NaN accepted, timeout reported as a refusal, ...) each turn the named test
    red. The mutation run of `mutate_engine_split.py` does not include them yet.

### Added (2026-12-03)
- P0-2, ADR-003 item 3 OS-policy lab: `prototypes/writer_os_policy/`, a prototype next to the
  research tree; no research file changed.
  - `eq3_os_hardening.harden_process()`: the writer refuses root, group 0 and capabilities,
    refuses to start if it was dumpable at entry or without `no_new_privs`.
  - `eq3-writer.service` + `eq3-writer.socket`: the deployment shape (`DynamicUser=yes`,
    `StateDirectory=`, an execute-only interpreter copy, socket activation with a root-owned
    socket, `NoNewPrivileges=yes` and sandboxing). The exposure score (0.5) rates sandboxing of a
    compromised writer, not the same-UID boundary.
  - `eq3_launch_lab.py`: a namespace launcher whose four measures can each be switched off, and a
    systemd backend that runs the writer from rendered copies of both units. The launcher checks
    the writer's pid and observes its UID, groups, capabilities, no_new_privs and dumpability in
    `/proc` instead of trusting its report.
  - `lab_adversary.py`: same UID, GID and groups as the writer, its own legacy API, 13 probes
    (host paths, `/proc/<pid>/*`, ptrace, pidfd_getfd, socket rename/rebind, legacy commit with a
    copy-and-rename route because SQLite canonicalises symlinked paths) and a start-up race mode.
  - 21 tests, negative first (`Today`, `FirstDesign`), then `Hardened`, ablation of each measure,
    tripwires, unit files and rendering, systemd backend.
  - `prototypes/engine_split`: `serve(listen_fd=...)` takes a root-bound listening socket and
    checks it (`root_provisioned_socket`); 5 tests, mutation M26 (26 of 26 killed).
  - CI: unit-file tests in the non-root job; the root job runs the lab and the systemd backend
    with no skip allowed, a second time with Yama `ptrace_scope=0`, and keeps the evidence report.
  - Evidence: `verification/2026-12-03_writer-os-policy/`.
- Changed after a read-only review of the first lab version (same channel, F1-F9): the first
  version claimed every same-UID route closed. Two P1 gaps were reproduced and closed: a start-up
  window before the writer's own `prctl` (fix: execute-only interpreter, the kernel starts the
  writer non-dumpable) and a socket in a service-owned directory (fix: socket activation). Also a
  random key per store instead of a constant, and no_new_privs reworded as a bound on a
  compromised writer only.

### Added (2026-12-03, P0-3)
- Witnessed floor: `prototypes/witnessed_floor/` and [ADR-004](docs/ADR-004_witnessed-floor.md),
  a prototype next to the research tree; no research file changed.
  - `eq3_commit_log`: RFC 9162 tree over the authenticated receipt history, origin per store.
  - `eq3_witness_floor`: tlog-witness client with quorum bound (2q > N + f, q ≤ N − f), freshness,
    bounded 409 catch-up, and only log-signed checkpoints as evidence.
  - `eq3_witnessed_writer`: the candidate's writer core behind the floor; every ok reply is bound
    to the witnessed checkpoint.
  - `StateEngine.verified_history()` (read only) in the ADR-003 candidate; it is pinned in its
    public surface (33 tests, 25 of 25 mutants).
  - 47 tests, negative first (NR-01 on the unchanged candidate), and a hand-mutation gate (45 of 45)
    in the non-root CI job.
  - After an independent review (same model family) of the first version `2ac264d`:
    - freshness is bound to each request (`[sent − max_skew, received + max_skew]`) instead of a
      maximum age, which had left a replay window after every acknowledgement;
    - a release wait (commit wait) runs once per new checkpoint;
    - an in-memory floor per process;
    - a deadline per HTTP request;
    - `max_skew` is required (at least 1 s);
    - co-located witnesses count against f;
    - a test for "exactly one leaf".
  - Corrected: the witness lab's age bound of 2026-11-18 stops replays only after `max_age` (ROADMAP).
  - Evidence: `verification/2026-12-03_witnessed-floor/`.
- SQLite patch releases 3.53.6 / 3.50.8 / 3.44.7 (2026-11-13) checked: an F2FS batch-atomic-write
  fix; Equal3's builds do not compile that code path; `verification/2026-12-03_sqlite-patch-releases/`.

### Added (2026-11-26)
- P0-2, ADR-003 implementation candidate: `prototypes/engine_split/`, a prototype next to the
  research tree; no research file changed.
  - `eq3_engine.StateEngine` has no public mutator. Its write primitive is reachable only
    through `CommitCapability`, which commits exactly the proposal of the anchor's PREPARED
    intent. All intent fields are compared before the write. The key is not an attribute.
  - Genesis creation (`eq3_provision`) and the in-process anchor double (`eq3_anchor_lab`) are
    outside the writer distribution.
  - Leaves `eq3_wal_gate` and `eq3_wire` remove the six-module cycle.
  - The writer entry point `eq3_writer_service` passes `check_import_closure.py` without a
    baseline: 10 modules, 0 violations. v0.7.15 on the same tree: 5.
  - Tests: negative first against the v0.7.22 bypass; a differential against v0.7.15
    (answers and tables equal); fault points; compatibility in both directions; allowlist build
    with a PEP 578 witness and `ImportError` for legacy, lab and provisioning modules; the RPC
    handler; derivation pins.
  - After an independent read-only review (F1-F6), the capability also re-reads the anchor
    inside the write transaction, checks the intent base against the anchor position, and
    `adjudicate` forwards `evidence`. Each fix has a test that was red before it.
  - A second self-check pass:
    - measured the cost: 10 vs 9 full-history verifications per SET, fixed by comparing base
      and target digest inside the write transaction (now 9 vs 9);
    - validated the persistent and attested research anchors with a differential;
    - classified a built-in `_sqlite3` (static SQLite) as a HOLD in `eq3_runtime_evidence`;
    - ported the root separate-UID test, with a CI root-lane step that allows no skip;
    - added a same-target conflict test.
  - 32 tests; mutation run: 25 of 25 killed. Since 2026-11-30 the mutation run is a CI gate in
    the non-root job (about 1 min); a survivor that is not recorded as equivalent fails it. Exploratory cost benchmark
    `bench_engine_split.py`.
  - Evidence: `verification/2026-11-26_engine-split/`. CI runs the tests and the full-tree
    closure in the non-root job.
- `--forbid PATTERN` (repeatable) for `tools/check_import_closure.py` and
  `tools/runtime_import_witness.py`. It adds forbidden module patterns to the defaults. Three
  negative-first tests, red on the unchanged tools (argparse exit 2).
- `check_import_closure.py`: the legacy-API table also names `StateEngine` (review F5). One
  negative-first test, red before. The tool tests now count 31 (closure) and 10 (run-time witness).

### Added
- `tools/run_test_groups.py` with tests: single source for the 12 test groups, one process group
  per group, 300 s hang limit (timeout and helper processes killed, counted as failure), fail-closed
  summary parsing, `--require-no-skips`, `--expect-total`, JSON evidence.
- `verification/2026-10-27_linux/`: Linux re-run from a byte-identical bundle reconstruction:
  430/430 as root with 0 skips, `anchor_wire` 10/10 (about 11 s each); tested hang hypotheses
  (`hang_hypotheses.json`).
- `tools/requirements-ci.lock`: hash lock of `cryptography==46.0.4` and its dependencies.
- Runner hardening after self-review: output to a temporary file instead of a pipe (a detached
  helper made a passing group block and report a timeout; negative-first test), `waitid(WNOWAIT)`
  before killing the process group (no PGID reuse), recorded skipped test ids and leftover helper
  processes, `--allow-skip`, `--expect-reported`, preflight for TMPDIR length (max 73, AF_UNIX)
  and, as root, paths reachable by UID 65534.

- P0-4: CI job that builds SQLite 3.54.1 from the official amalgamation with the unmodified research
  builder and runs all 430 tests as root on it (0 skips); `tools/check_sqlite_runtime.py` (+ tests)
  pins version, source id, mapped library path and SHA-256 and checks that the WAL-reset gate opens;
  negative control on the system SQLite (gate holds). Evidence: `verification/2026-10-27_sqlite-3.54.1/`.
- P1: `tools/bench_history_scaling.py` and `verification/2026-10-27_history-scaling/` (P50/P95/P99 of the
  O(n) audit digest and authenticated read at 1k/10k/100k; anchor HOLD at the 100k-row cap);
  `docs/ADR-002` (proposed RFC 9162 checkpointed log); `prototypes/merkle_audit_log/` (RFC 9162 tree,
  inclusion and consistency proofs, known-answer, exhaustive, tamper and mutation-checked tests).
- Runner: records the mapped libsqlite3 and source id, `--expect-sqlite`; as root the loaded library
  must be readable by other users (the loader otherwise falls back silently, measured).

- After the GPT-6 cross-family review: `check_sqlite_runtime.py --check-child-uid` (a child dropped
  to UID 65534 must map the same libsqlite3 as the parent; both root jobs); runner evidence records
  `GITHUB_SHA` (merge commit on pull requests) and the PR head SHA, ref and run id; ADR-002 states
  that a local seal gives no anti-rewrite protection without an external checkpoint and that the
  audit interval must be derived from RPO/RTO and the threat model; benchmarks labelled exploratory.

- P0-3 mechanism: `prototypes/witness_lab/`, covering C2SP signed-note, tlog-checkpoint,
  tlog-cosignature (Ed25519, timestamped) and the tlog-witness `add-checkpoint` protocol with atomic
  state, misbehaviour evidence and an HTTP front end. 33 tests:
  - spec known answer (vkey `530d903a`);
  - all status codes and a concurrency race;
  - NR-01 joint-rollback lab, witness rollback with quorum, fork evidence;
  - a separate-process HTTP witness;
  - HTTP request framing (RFC 9112 section 6) and connection reuse (sections 9.3 and 9.6).
  Seventeen mutants were killed by hand, five more for the R12 connection close by
  `diskriminierung.py` (one further mutant is equivalent on CPython 3.14). The HTTP test found a vkey parsing bug, fixed with a
  regression test. Runs in the non-root CI job.

- P0-2, first ADR-003 acceptance test (2026-11-18): `tools/check_import_closure.py` (+ 23 tests; 28 since the E3-V1 follow-up `2dc2dce`, 2026-11-19).
  Static (AST) import closure of the writer entry point `anchored_writer_v0715`; reports reachable
  legacy modules, the legacy write API (`StateStore.create/apply/checkpoint/backup_verified`),
  import cycles, and dynamic imports or file loaders it cannot resolve (fail closed). Red on the
  v0.7.22 tree as ADR-003 requires (5 violations). CI compares against
  `verification/2026-11-18_import-closure/baseline.json`: a new violation fails, and so does an
  improvement that was not recorded. 22 hand-made mutants of the tool are killed by its tests.
- P0-2, run-time complement (2026-11-21, cross-family review A7-R8): `tools/runtime_import_witness.py`
  (+ 9 tests). Imports the entry modules in a child interpreter under a PEP 578 audit hook
  (`import` and `open` events) and fails when a first-party module is loaded that the static
  closure does not contain or whose name is forbidden; `--deny` also raises in the child. Ten
  bypass routes are covered, five of which the static check cannot see by design (exec of
  base64 / compiled source, string annotations, pickle, executing a source file). A witness of
  one run, not a sandbox; the scope of the static check is now stated in ADR-003 as a structure
  contract for the project's own code.
- P0-3, cosignature freshness in the witness lab (2026-11-18): `lab_log.Freshness` and the
  `freshness` argument of `accept_checkpoint`. Only cosignatures with a timestamp inside
  `[now - max_age, now + max_future]` (both inclusive) count towards the quorum; otherwise
  `StaleCosignatures`. Six tests, written first and failing on `7d104ea` (the names did not exist;
  the first assertion of the replay test documents that the unchanged client accepts the replayed
  checkpoint). 15 mutants killed, one equivalent mutant recorded. The lab then had 39 tests; 42 after the Codex
  follow-ups of 2026-11-19 (`f4822e7`, `dafc6ec`).

### Changed (2026-11-18)
- `docs/ADR-003`: the import cycle has six modules, not four; it includes `writer_service_v0714`
  and `runtime_gate_v0711`. Found by the new check, verified in the sources.

### Fixed
- `prototypes/witness_lab/http_witness.py` request framing, reported by the cross-family review
  R3/R5 (P1). `int(Content-Length or 0)` accepted `+5` and `5_0`, raised an unhandled `ValueError`
  on non-numeric values, used the first of duplicate headers, ignored `Transfer-Encoding`, and
  passed a truncated body to the witness. Now: exactly one Content-Length of ASCII digits, no
  Transfer-Encoding (400 together with Content-Length, else 501), 411 / 413 / 400 for a missing,
  oversized or incomplete body, 408 after a socket timeout, connection closed on every framing
  error. Nine negative-first tests were red on the unchanged server (14 failing cases) and are green
  after the fix; eight mutants of the fix are killed.
- `http_witness.py` connection reuse, reported by the cross-family reviews R5/R9/R10 (latent: the
  server speaks HTTP/1.0). With HTTP/1.1 keep-alive enabled, a 404 for a wrong path left the request
  body unread and the server parsed it as a second request (two responses). Every error response
  (>= 400) now sends `Connection: close` and closes the connection (RFC 9112 section 9.3). Two tests:
  red on `a7c6e50` (3 failing cases), green after the fix; one mutant killed.
- `http_witness.py` connection reuse after a 200, reported by the cross-family review R12. On
  `8c22517` HTTP/1.1 still served a pipelined request after POST 200 and GET 200 (it reached the
  witness), and HTTP/1.0 sent no `Connection: close` with a 200. Every response now sets
  `close_connection` and sends `Connection: close` (RFC 9112 sections 9.3 and 9.6), so the lab
  serves one request per connection. New test over 16 request paths under HTTP/1.0 and HTTP/1.1
  with a pipelined canary: red on `8c22517` (8 failing cases), green after the fix. The earlier
  check that keep-alive still answers two pipelined well-formed requests contradicts this and is
  inverted. Green on Windows, on Linux as root and non-root, and in CI run 40931419436.
- `witness.py` stored note, reported by the Codex review of `5e1828d` (P2). A same-size
  resubmission of the public checkpoint with an extra signature line forged under the witness's own
  name and key ID was stored and served by the monitoring GET, so the served note no longer
  verified. The witness now stores only the checkpoint text and the log signature lines it verified.
  Test red on `5e1828d`, green after; the mutant without the filter is killed.

- P0-2 analysis: `docs/ADR-003` (proposed). Measured import graph: every service path imports
  `state_store` (legacy API), and there is an import cycle among the anchor modules. No production
  path exists today; the OS boundary is the current enforcement. The ADR proposes an engine/legacy
  split, a writer capability, an allowlist distribution with an import-closure check, and OS policy,
  with negative-first acceptance tests.

### Changed
- CI runners pinned to ubuntu-24.04.
- CI runs `anchor_wire` on every push/PR (was manual-only and never started) and adds a root job
  that must run all 430 tests with no skip, so the 4 separate-UID isolation tests run in CI for
  the first time. The non-root job allows exactly those 4 skips by test id; both jobs check
  per-group counts, install dependencies hash-locked (wheels only) and upload their JSON
  evidence. The release decision stays NO-GO.

## [0.7.22-research] — repository assembled 2026-10-26

### Added
- Import of the v0.7.22 research bundle (`EQUAL3_v0722_REQUEST_LINEAGE_REAUDIT_2026-10-25.zip`,
  382 files) and of 23 Equal3 files from the 007acc2 review channel whose content is not in the
  bundle (2026-10-17 audits, transfer notes, fresh-zip rerun logs, v0.7.4 release gates).
  All byte-identical; paths reordered (see docs/PATH_MAPPING.md).
- `tools/verify_provenance.py` with tests: checks every imported file against the mapping table
  and the shipped `MANIFEST_V0722.sha256`, and rejects unmapped files.
- Documentation: README, docs/AUDIT_HISTORY.md, docs/ROADMAP.md, docs/THREAT_MODEL.md,
  docs/ADR-001, docs/PATH_MAPPING.md; LICENSE (Apache-2.0), CITATION.cff, SECURITY.md,
  CONTRIBUTING.md.
- CI on ubuntu-latest / Python 3.13: provenance check and the research test groups; the
  multi-process `anchor_wire` group only on manual dispatch.

### Research content of v0.7.22 (from the bundle, 2026-10-25)
- The guarded writer verifies that the receipt at the head version carries exactly the
  `request_id` stored in the signed commit witness; genesis requires a null request id.
- Negative-first test `test_commit_request_binding_v0722.py`; 29 focused tests reported passing;
  full suite not completed (`anchor_wire` timeout).
