# Equal3 v0.7.24 — critical self-audit of the integrated writer (2026-12-22)

**Who wrote this:** the same channel that wrote the code, the tests and the manifest (Claude Code,
Coworker Research). It is a self-audit, not an independent or external security review. Two read-only
passes by subagents of this channel attacked the version before publication; they are part of the
self-audit. The review outside this channel is **open**.

## Overall verdict

Research **NO-GO**. In the lab, v0.7.24 notices the joint rollback that every earlier version served
(NR-01), and a process with the writer's UID no longer reaches the state. Both results depend on
things this version does not provide: witnesses operated by someone else, a correct clock, an
independent anchor and an operated host. No P0 gate closes.

## Confirmed faults (negative first)

Recorded in `evidence/v0.7.24/negative_first.log` against the v0.7.23 service in the fixture of its own
tests (`test_writer_os_policy_v0724.Today`):

1. A joint restore of store, anchor and keys is served: a client that was told version 1 is then told
   version 0.
2. A process with the writer's UID, with its own copy of `state_store.py`, commits without an anchor
   intent and can replace the writer's socket.
3. The v0.7.23 client accepts replies that belong to another request (EQ3-R7-01, issue #8;
   `verification/2026-12-22_r7-findings/`).

## What was wrong in the first form of this version

The version was attacked again before publication. The faults below were in the prototypes as reviewed
earlier. Faults of the code were fixed in both places, each with a test that is red on the old code;
gaps of the tests were closed here (`verification/2026-12-22_critical-recheck/`).

| finding | severity | effect | now |
|---|---|---|---|
| the release wait used the wall clock only | P2 | a clock step forward ended the wait after 1 s instead of 5; recorded cosignatures could be replayed | wall and monotonic clock must both show the wait; a step back is `CLOCK_STEP_HOLD` |
| a lab witness whose database is missing started empty | P2 | after a loss of its file it cosigned size 4 after size 6 | refuses to start (`WitnessStateError`); a new state needs `--init`; `synchronous=EXTRA` |
| signed evidence of a fork was forgotten after the round | P2 | a later round without that witness answered again | remembered until the restart, also as text in the reply |
| a silent witness cost every client the full timeout, one after the other | P2 | clients gave up, the outcome of their SET was unknown | witnesses asked in parallel; the round ends shortly after the quorum |
| the documentation sent an unknown SET to STATUS | P2 | STATUS cannot tell which request committed | only the same request id settles it |
| all four witness relays ran under one dynamic UID | P2 | one compromised relay could attach to the others and silence the quorum | `User=eq3-witness-%i`; test under real systemd with template instances |
| most of the service's start-up checks could be removed without a failing test | P2 | a later edit could lose the signature check of the runtime policy | one refusal test and one mutant per check (V19 to V29) |
| the unit test looked for good lines only | P2 | an appended line that switches a protection off passed | the full ordered list of directives is compared |
| the start-up race had no positive control after the adoption | P2 | a racer that never wins would have passed | a writer that hardens itself after `execve` must lose the race |
| a SET whose floor round had failed reached the inner core | P3 | an avoidable pending intent | answered with its own hold before the core is asked |
| a log whose head the anchor does not have was sent to the witnesses | P3 | an unanchored commit could become the witnessed state | `UNANCHORED_LOG_HOLD` |
| start-up files were opened without limits | P3 | a FIFO or a huge file blocked the start | `O_NONBLOCK`, regular files only, size limits |
| errors in the service closed the connection without an answer | P3 | the client saw an unknown outcome | a HOLD reply |
| the writer unit did not pull in its relays | P3 | it started and held forever | `WantedBy=eq3-writer.service` in the relay socket |
| `prlimit(2)` on the writer is open to its own UID | P3 | a file size limit of 0 makes every SET fail | documented and pinned by a test; not closed |

One test written for this audit was itself wrong at first. The systemd lab gave every relay its own
unit name, and systemd derived four UIDs from that, so the test passed without the fix. It now installs
template units as shipped, and fails without `User=`.

## Limits of the proof

- **Mutants:** 157 hand-written mutants show that these 157 faults would be noticed, nothing more. A
  run that does not end counts as "stopped", not as killed.
- **Same-UID adversary:** the listed routes are refused on the kernels tested (Linux 6.18 here, the CI
  runner's kernel with Yama 1 and 0). The list is not complete by construction.
- **Joint rollback:** noticed if a quorum of witnesses is honest and reachable, their clocks and the
  writer's are right to within `max_skew`, and each witness takes its time inside its state lock.
- **systemd units:** run with systemd 255 in a private namespace here and on the CI runner; the lab
  replaces the command line, names, paths and the client group, nothing else.
- **Not tested:** power loss, a full disk on real hardware, an operated deployment, long operation.
- `serve()` refuses to start without an anchor object and a floor, and no production anchor exists.

## Adoption checks (this round)

| check | result |
|---|---|
| research files against the prototypes at the recorded commit | equal after the mechanical rename, or listed in `changes_after_rename.diff`; files of this version without a prototype are listed in `adoption.json` |
| writer closure | 16 modules, 0 violations, no baseline; the PEP 578 witness loads the same modules |
| hand mutants | 157 of 157 killed (`mutants.json`) |
| full regression, 16 groups | 740/740 as root, 0 skips; 740 as UID 65534 with the 26 root-only tests skipped |
| inherited files | every file of v0.7.22 and v0.7.23 listed unchanged by `MANIFEST_V0724.sha256` |

## Positive blind spots (looked for, not found, with the limit of the search)

- The second pass found no way from the writer's UID to the state, the key or the socket, with more
  than thirty further probes besides the listed ones (its own scripts, not part of the record); root and the kernel were out of scope.
- The first pass found no reply that a client accepts for the wrong request, no crash point that loses
  an acknowledged commit, and no error in the proofs and the note parser.
- The 13 inherited groups pass with their reported counts (462) on the tree that contains the new files.

## Open / production P0

All eight gates. `independent_monotone_witness`: mechanism in the research tree, no operated witness.
`legacy_bypass_elimination`: items 1 to 4 of ADR-003 adopted; an operated deployment and the external
review are missing, and the legacy modules stay in the research tree. `patched_sqlite_runtime`: CI
builds 3.54.1. The rest is unchanged from v0.7.23.

## Provenance

`evidence/manifests/MANIFEST_V0724.sha256` lists every file of the record at this version; its SHA-256
and entry count are pinned in `tools/verify_provenance.py` (ADR-005). It is unsigned and produced in
this channel (NR-08 unchanged).
