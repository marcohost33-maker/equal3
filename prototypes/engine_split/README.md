# ADR-003 implementation candidate: engine without public mutators, cycle-free writer closure

Status: **prototype, not a research version, not operated, not reviewed by a third party.**
It sits next to the research tree. No file under `research/` changed, and it closes no release gate.
Release decision: **NO-GO**.

Roadmap item **P0-2**: restrict the production interface to the attested writer, exclude legacy
modules from the start path, adversarial bypass test. It implements decision items 1, 2 and 4 of
[ADR-003](../../docs/ADR-003_production-surface-legacy-bypass.md) and the acceptance tests
"import closure" and "distribution". It does not implement item 3, the OS policy for the writer
UID; see "Not shown" below.

## What it shows

| | research v0.7.22 (`anchored_writer_v0715`) | this candidate (`eq3_writer_service`) |
|---|---|---|
| import closure of the writer entry point | 11 modules, **5 violations**: 4 legacy mutators via `state_store`, one cycle of 6 modules | 10 modules, **0 violations**, no baseline |
| write without an anchor intent | `StateStore.apply(proposal)` commits; the anchor sees it only afterwards (`DIVERGENCE_HOLD`) | no public method writes; `CommitCapability.commit` refuses (`AnchorHold`) |
| what the commit is bound to | a validly signed proposal | the anchor's PREPARED intent: proposal hash, request id and store from the authenticated header; base, base digest and target digest **inside the write transaction**, on the values the CAS writes (a storage-side fence check); the intent's base must equal the anchor position; the anchor is re-read inside the transaction |
| master key | public attribute `StateStore.key` | not an attribute; signing and authenticated decoding are engine methods |
| unanchored service path | `WriterCore` behind `_research_unanchored=True` | none; `serve()` HOLDs unless an anchor object is passed |
| allowlist build | – | `DISTRIBUTION.txt`: 10 files; `state_store`, `anchor_protocol`, `anchor_wire`, `writer_service_v0714`, `store_cli`, the lab anchor and provisioning raise `ImportError` from it |
| anchors driven | MemoryCASAnchor, PersistentCASAnchor, EvidenceRequiredCASAnchor | the same three; answers and tables equal research (differential tests) |
| built-in `_sqlite3` (static SQLite, e.g. python-build-standalone) | runtime inventory raises an unclassified `AttributeError` | classified HOLD (`RuntimeEvidenceError`): nothing separate to attest |
| cost of one SET + FINALIZE | 9 full-history verifications | 9, wall clock ratio 1.00 to 1.04 at 0/200/1000 commits (`bench_engine_split.py`, exploratory) |

Measured on 2026-11-26 (Linux, Python 3.13.18, SQLite 3.53.1; as root and as UID 65534; cryptography 50.0.1 and the locked 46.0.4):
[verification/2026-11-26_engine-split](../../verification/2026-11-26_engine-split/README.md).

## Modules

| module | derived from (v0.7.22, unchanged there) | change |
|---|---|---|
| `eq3_anchor_types.py` | `anchor_protocol.py`: exceptions, dataclasses, review message | leaf module, so engine, coordinator and lab share them without a cycle |
| `eq3_engine.py` | `state_store.py` | `StateEngine`: read/verify side only; `_commit` (= `StateStore.apply`) reachable only through `CommitCapability`, minted by `bind_writer(path, key=, anchor=)`; DELETE journal and schema v2 only |
| `eq3_provision.py` | `StateStore.create` | genesis creation; **not** in the distribution, forbidden in the closure check |
| `eq3_coordinator.py` | `anchor_protocol.CoordinatedStore`, `position_for_genesis` | same assessment codes and HOLD rules; commits through the capability |
| `eq3_anchor_lab.py` | `anchor_protocol.MemoryCASAnchor` | volatile test double; **not** in the distribution, forbidden in the closure check |
| `eq3_anchored_writer.py` | `anchored_writer_v0715.py` | built from `(engine, capability, anchor)`; same `dispatch` answers |
| `eq3_wire.py` | `writer_service_v0714.py`: frame constants, reader, client | leaf; the service can import the anchored writer without a cycle. Since 2026-12-04 (EQ3-RPC-01) the limits are total budgets on the monotonic clock instead of a timeout per recv: request header + body 4 s together, reply write 4 s as before, client connect + send + reply within one `timeout` in (0, 86400] s; a SET without a valid reply after sending raises `OutcomeUnknown`. Since 2026-12-22 (EQ3-R7-01) the client accepts a reply only if it is one of the writer's own reply forms and belongs to this request (`check_reply`). Wire format unchanged |
| `eq3_wal_gate.py` | `anchor_wire.sqlite_wal_reset_safe` | leaf; in the research tree this import closes the 6-module cycle |
| `eq3_runtime_gate.py` | `runtime_gate_v0711.py` | byte-identical except two imports (pinned by a test) |
| `eq3_runtime_evidence.py` | `runtime_evidence_v0710.py` | a built-in `_sqlite3` gives a classified HOLD instead of `AttributeError`; 11 changed lines, pinned |
| `eq3_writer_service.py` | `writer_service_v0714.py` | without `WriterCore` and `_research_unanchored`; SET goes through the anchored core |

`equal3.py` (the codec, a leaf) is used unchanged from `research/`.

## Tests

```sh
python -B -W error::ResourceWarning -m unittest -v prototypes/engine_split/test_engine_split.py   # 38 tests (3 root-only)
python prototypes/engine_split/mutate_engine_split.py                                             # 52 hand mutants (26 of the wire client)
python prototypes/engine_split/bench_engine_split.py                                              # cost per SET, exploratory
python -B -W error::ResourceWarning -m unittest -v prototypes/engine_split/test_wire_budget.py    # 31 tests (1 Linux-only), RPC budgets
python -B -W error::ResourceWarning -m unittest -v prototypes/engine_split/test_wire_receipt.py   # 24 tests, reply validation
```

- **Wire budgets** (`test_wire_budget.py`, EQ3-RPC-01; imports only `eq3_wire`, so it also runs
  on Windows): the seven cases of the cross-family candidate on a model clock, then own cases. A
  slow peer that sends one byte every 0.5 s ends at the 4 s request budget on a real socketpair,
  also when a slow header is followed by a slow body; a slow reply ends a client call at its
  timeout; a SET that fails after sending is `OutcomeUnknown` (not a `WriterError`), a refused
  connect is not; timeouts 0, negative, NaN, infinite and above 86400 s are refused before a
  socket exists, 86400 is accepted; a slow but valid frame and an 8 MiB body pass.
  `OutcomeUnknown` means: ask STATUS or repeat the SET with the same request id (the writer
  answers a repeat from its receipt), never send the target under a new id. Not shown: a bound on
  the time `dispatch` takes, a fair slot admission, throughput on slow hardware.

- **Reply validation** (`test_wire_receipt.py`, EQ3-R7-01, negative first: 102 of its cases were
  accepted by the client of `ed31806`): before, any JSON object with a boolean `ok` was a success,
  also a STATUS receipt for a SET, a receipt of another request, or `{"ok":true}` alone.
  - Success: closed key set; a SET receipt must name this request id, the SHA-256 of this target,
    a version from 1 and `already_committed: true` (the only success the anchored core sends).
  - HOLD: the two reasons are a closed set, assessment codes and extra diagnosis fields are not. A
    HOLD never carries `already_committed`; a SET HOLD with details must name this request id.
  - JSON: ASCII, no duplicate keys, no NaN, Infinity or floats (`1e999` parses to infinity), no
    unclassified parser error.
  - A reply that ends or is checked past the deadline is no success.
  - Whatever fails after a SET was sent is `OutcomeUnknown`, for STATUS a `WriterError`. An answer
    such as `HOLD` without details after a commit is `OutcomeUnknown` too: ask STATUS.
  - `OutcomeUnknown` can repeat for the same id when the id is bound to another target: bound the
    retries, then ask STATUS.
  - What this is not: authentication. The socket path and the peer UID are; a writer that lies
    consistently is believed.

- **LegacyBypass** (negative first): v0.7.22 commits without an anchor intent. The candidate
  refuses, each time before anything is written:
  - without an intent;
  - for a different proposal;
  - for an intent whose digest, request id or proposal hash does not fit;
  - for an intent not based on the anchor position;
  - when an ABORT lands between the intent check and the write.

  A second capability that commits the same intent first does not let the outer call report
  success, and `adjudicate` forwards `evidence`, as research does for the attested anchors.
- **EngineSurface**: the public surface is a reviewed read-only set; calling every public method
  leaves the database file byte-identical; the write primitive and the key are used only inside
  `eq3_engine` (AST check over the candidate sources).
  - Since 2026-12-03 the set includes `verified_history()`. It returns the head and every receipt
    authenticated by the same chain audit, in one read transaction. It is used by
    [`prototypes/witnessed_floor`](../witnessed_floor/README.md); a test pins it against the
    receipts table and a tampered receipt.
- **Differential**: one genesis file, copied; the same 14 operations through research
  `AnchoredWriterCore` (v0.7.15) and through the candidate. This covers SET, HOLD while
  pending, review, replay, conflicting replay, malformed frames and an empty target. The
  answers are equal, and the four SQLite tables are equal row for row.
- **ResearchAnchors**: the same differential through the persistent `anchor_wire.PersistentCASAnchor`
  and the attested `commit_evidence_v0716.EvidenceRequiredCASAnchor`, with a signed observation from
  an observer that reads with the research store. FINALIZE without evidence is refused in both, and
  the answers and tables are equal.
- **Faults**: an interruption after anchor PREPARE or after the SQLite commit gives the same HOLD
  state (`NOT_COMMITTED_HOLD` / `COMMITTED_PENDING_HOLD`) and the same recovery as research.
  - When a legacy writer commits the same target under the same request id with another
    proposal, both implementations say `CONFLICT_HOLD` and refuse FINALIZE.
- **Compatibility**: research `StateStore` verifies and extends what the candidate wrote, and vice
  versa; WAL stores, wrong keys and a tampered receipt are refused.
- **Distribution**: allowlist build, static closure clean without a baseline (every listed file
  is needed), full-tree closure clean while research v0.7.15 stays red on the same tree, four
  mutants (legacy, lab, provisioning and cycle edges) turn it red, PEP 578 run-time witness clean
  with `--deny`, and legacy, lab and provisioning modules are not importable.
- **Service**: `serve()` HOLDs without an anchor; the RPC handler reaches the anchored core over a
  real AF_UNIX socket and refuses another peer UID.
- **RootBoundary** (root only; CI root lane, no skip allowed): a port of the v0.7.14 separate-UID
  test.
  - The candidate `serve()` runs with a synthetic runtime approval, as the research test does.
  - A client dropped to UID 65534 gets `EXTERNAL_REVIEW_REQUIRED`, then `COMMITTED_PENDING_HOLD`.
  - UID 65533 gets no answer, and UID 65534 cannot read the key.
- **ActivatedSocket** (added 2026-12-03 for ADR-003 item 3, see
  [`prototypes/writer_os_policy`](../writer_os_policy/README.md)): `serve(listen_fd=...)` takes a
  listening socket that root bound (systemd socket activation) instead of binding its own in a
  directory the service UID owns, where a process of that UID could replace it.
  `root_provisioned_socket` refuses a descriptor that is not a listening AF_UNIX stream socket at
  the configured path, a socket that is not `root:<socket GID> 0660`, and a directory chain that is
  not root-owned or is group/world-writable; it closes every refused descriptor, and `serve()`
  closes an accepted one when start-up fails later. Two of the five tests need root.
- **RuntimeEvidence** (negative first): the research inventory raises `AttributeError` on a
  built-in `_sqlite3`; the candidate HOLDs with `RuntimeEvidenceError`, also through the signed gate.
- **Derivation**: the WAL gate equals the research function on 192 versions; the runtime gate is
  the research file with two imports changed; the runtime evidence differs in exactly 11 lines.

Mutation run: **25 of 25 killed** (26 of 26 since 2026-12-03: M26, a refused activated socket
stays open; 52 of 52 since 2026-12-22: R01 to R26 are mutants of the wire client, killed by
`test_wire_receipt.py` or the model-clock classes of `test_wire_budget.py`). Since 2026-11-30 CI runs it in the non-root job as a gate
(about 1 min): a surviving mutant that is not recorded as equivalent fails the build, so later
changes cannot weaken the tests without notice.

An independent read-only review of the first version (2026-11-26) found five issues; each now has
a test that was red before its fix:
- an ABORT racing the write (F2);
- a mislabelled mutant M05 that was not equivalent (F3);
- `evidence` dropped by `adjudicate` (F4);
- an intent base not checked against the anchor position (F6);
- capability minting not pinned (F1).

A second self-check pass found and closed four more:
- an extra O(N) verification per SET;
- the base/target-digest comparison sitting outside the write transaction;
- the unclassified built-in `_sqlite3` failure;
- a missing test for a same-target conflict (mutant M25).

## Not shown (scope)

- **Not a boundary inside the process.** Same-process code can reach `engine._commit` or
  `engine._key`. It can also mint `CommitCapability(engine, fake_anchor)` with an anchor that
  reports whatever intent it likes, because the binding is only as good as the anchor object
  passed in.
  - The capability is a discipline, not an enforcement. The static closure check forbids
    introspection and dynamic imports, and an AST test pins which modules use the internals and
    where capabilities are minted (engine and composition root only).
  - The boundary stays the OS: a separate writer UID, key and DB 0600 (ADR-003 item 3), plus an
    authenticated anchor (P0-3).
- **Remote anchors need more.** The version CAS plus the in-transaction comparison act as a
  storage-side fence for every field that changes with the version.
  - An ABORT does not change the version, so the in-transaction re-read covers it only for an
    anchor whose pending intent cannot change between that read and COMMIT.
  - A remote anchor needs a lease with a monotonic fencing token, checked by the store atomically
    with the write (Kleppmann 2016, "How to do distributed locking"; roadmap P0-3).
- "0 violations" in the closure check covers legacy modules, cycles and the four legacy mutator
  names on `StateStore` **and** `StateEngine` (the tool's table, since 2026-11-26). Other public
  writers on the engine are excluded by `EngineSurface`.
- **ADR-003 item 3 is not implemented.** The adversarial same-UID test (systemd unit with
  `NoNewPrivileges` / `ProtectSystem`, no other code as the writer UID) needs a host with systemd.
- **No independent anchor.** The lab anchor is the v0.7.5 in-process test double. NR-01 (joint
  rollback) is untouched; that needs P0-3 (`prototypes/witness_lab`).
- **No new research version.** Adopting this needs a research round with its own manifest,
  evidence and an audit outside this channel (CONTRIBUTING rule 1).
- **The runtime gate is mocked in the root test**, as in research. A real signed approval needs a
  dynamically linked libsqlite3; a static build HOLDs by design.
- **CI:** GitHub Actions run 45831597898 (2026-11-30, PR #4 head `a70e6ce`, merge commit
  `71b9c73`) is green in all four jobs:
  - root lane: the candidate tests ran with no skip allowed;
  - non-root lane: 32 OK, 1 skipped (the root-only test);
  - the full-tree closure passes;
  - research 430/430 in all three lanes, including SQLite 3.54.1.
