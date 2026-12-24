# Roadmap and release gates (state of v0.7.24)

Source: [`reports/roadmaps/ROADMAP_V0722.md`](../reports/roadmaps/ROADMAP_V0722.md),
[`reports/release-gates/RELEASE_GATES_V0722.json`](../reports/release-gates/RELEASE_GATES_V0722.json)
and the exit criteria G0–G6 of
[`reports/audits/AUDIT_GESAMT_V0721_2026-10-25.md`](../reports/audits/AUDIT_GESAMT_V0721_2026-10-25.md)
§9. Translated from German; the originals are authoritative. v0.7.23 (written in English in this
repository): [`reports/roadmaps/ROADMAP_V0723.md`](../reports/roadmaps/ROADMAP_V0723.md); current:
[`ROADMAP_V0724.md`](../reports/roadmaps/ROADMAP_V0724.md).

The v0.7.22 roadmap ends with: *"Status: NO-GO. Keine Produktion und kein GitHub-Push."*
("No production and no GitHub push.") The owner later decided to publish the material as a
research record; that decision does not change the NO-GO status and does not create a release
(see [ADR-001](ADR-001_research-publication-without-release.md)).

## Prioritised roadmap (v0.7.22)

| ID | Item |
|---|---|
| P0-1 | Keep the security test `same value + different request_id` permanently in independent CI; stabilise the complete `anchor_wire` suite and deliver the 430-test regression from a fresh package. |
| P0-2 | Restrict the production interface to the attested writer, enforce OS access rights (separate UID), exclude all legacy modules from the production start path; adversarial bypass test. |
| P0-3 | Independently operated monotonic witness/trust register, replay and fork gossip protocol, signed checkpoints, inclusion/consistency proofs and rollback lab tests. |
| P0-4 | Officially patched SQLite binary with independent signature/build evidence in the actual Python process; complete new regression. |
| P0-5 | End-to-end observer fencing, crash recovery and durable commit proof at a real separate identity; offline/timeout partition tests. |
| P0-6 | KMS/HSM, data-protection inventory / Swiss FADP (CH-DSG), complete encryption at rest including backups, log privacy, VFS/power-loss lab. |
| P1 | Runtime cost of the O(n) historical audit; authenticated checkpoints with adversarial proof tests; P50/P95/P99 at 10k/100k history. |

### Status notes after the import (not part of the v0.7.22 roadmap)

- **P0-1, 2026-10-27, partly addressed.** The negative-first request-binding test runs in CI on every
  push/PR (it did since the import); `anchor_wire` now runs there too, and a root job runs the
  separate-UID tests. The 430-test regression from a byte-identical reconstruction of the bundle
  passed on Linux ([verification/2026-10-27_linux](../verification/2026-10-27_linux/README.md)).
  Still open: why `anchor_wire` hung in the audit environment, and a run by someone outside
  this channel ("independent CI" in the sense of the audits).
- **P0-4, 2026-10-27, partly addressed.** CI builds SQLite 3.54.1 from the official amalgamation with
  the unmodified research builder (SHA3 pins, also listed by sqlite.org). It shows that the test
  processes map exactly that library, and runs the full regression on it: 430/430 as root, 0 skips.
  The WAL-reset gate opens without override there and holds on the unpatched system SQLite
  ([verification/2026-10-27_sqlite-3.54.1](../verification/2026-10-27_sqlite-3.54.1/README.md)).
  Still open: signed/independently reproduced build evidence and a real deployment.
- **P1, 2026-10-27, measured and designed, not implemented.**
  - P50/P95/P99 at 1k/10k/100k: an anchor operation takes about 0.9 s at the 100k-row cap, after
    which the anchor HOLDs; an authenticated read takes about 1.7 s at 100k commits
    ([verification/2026-10-27_history-scaling](../verification/2026-10-27_history-scaling/README.md)).
  - Proposed fix: RFC 9162 checkpointed log ([ADR-002](ADR-002_checkpointed-audit-log.md)), with a
    tested prototype in `prototypes/merkle_audit_log/`.
  - Implementation needs its own research round.
- **P0-3, 2026-10-27, mechanism prototyped, not operated.** `prototypes/witness_lab/` implements C2SP
  signed checkpoints, Ed25519 checkpoint cosignatures and the tlog-witness `add-checkpoint` protocol
  (atomic state, misbehaviour evidence). Its lab tests reproduce NR-01 (a joint local rollback is
  cosigned by the restored local witness) and show the detection by external witnesses (409,
  quorum, newer checkpoint visible). Still open:
  - independently operated witnesses in another administrative domain;
  - gossip between clients and monitors;
  - integration into the anchor (research round).

  2026-11-18, client freshness policy added to the lab: only cosignatures inside
  `[now - max_age, now + max_future]` count towards the quorum. A replayed old checkpoint with
  genuine signatures is then refused by a client whose state was rolled back, and the witnesses
  answer 409 when asked to cosign the old size again. Limits: the bound depends on the client's own
  clock (no trusted time, same as the threat model), and the witnesses are still not operated
  independently. Correction 2026-12-03 (review of the witnessed floor): an age bound refuses only
  replays older than `max_age`. Within `max_age` after the old checkpoint was last cosigned, a
  replayed one still counts, with an honest clock. The witnessed floor replaces the age bound by a
  request-bound window and a release wait. C2SP now recommends ML-DSA-44 cosignatures for new deployments; the lab implements
  the Ed25519 format only.

  2026-12-03, integrated with the ADR-003 candidate as a prototype,
  [`prototypes/witnessed_floor`](../prototypes/witnessed_floor/README.md) ([ADR-004](ADR-004_witnessed-floor.md)):
  - The writer answers STATUS and SET only while q of N witnesses cosign exactly the checkpoint of
    its authenticated receipt history.
    - The bound 2q > N + f, q ≤ N − f is enforced.
    - Only log-signed checkpoints count as evidence.
    - Every ok reply is bound to the witnessed checkpoint.
  - Negative first: after a joint restore of state DB, persistent anchor and the host's own witness,
    the unchanged candidate serves the old version and commits a fork; the witnessed core holds
    (`WITNESSED_ROLLBACK_HOLD`, or `UNWITNESSED_HOLD` with the evidence withheld).
  - A worst-case adversary against real lab witnesses is caught exactly when 2q > N + a, also
    when it replays recorded cosignatures from the release point on.
  - An independent review (same model family) found a replay window of `max_age` after every
    acknowledgement in the first version. It is closed by three rules:
    - cosignatures count only inside `[sent − max_skew, received + max_skew]` of their request;
    - a release wait of 2 · `max_skew` + 1 s runs once per new checkpoint;
    - an in-memory floor holds smaller or contradicting logs.
    The review also led to a deadline per HTTP request and to declaring co-located witnesses.
  - The Codex review of `4bfcfa8` (another model family, 2026-12-07) found three more, all
    reproduced and fixed: the lab witness took its cosignature time after its COMMIT, so a delayed
    cosignature on an older checkpoint outlived the release wait (P1); one witness's 409 of 5000
    digits aborted the round; the request deadline missed bodies after `Connection: close`.
    The floor's trust base now names the witness property it relies on: timestamps taken
    atomically with the witness's state (tlog-cosignature semantics).
  - 52 tests, 50 of 50 mutants killed, run in CI; engine change: read-only `verified_history()`.
  - 2026-12-22, cross-family review R7 (issue #8) and one own finding, fixed in the prototypes
    ([verification/2026-12-22_r7-findings](../verification/2026-12-22_r7-findings/README.md)): the
    witness request deadline is absolute (name lookup and all addresses included); the RPC client
    accepts only reply forms bound to its request; the floor reaches its witnesses through local
    relays, because the writer's OS policy leaves it no network. 72 tests, 61 of 61 mutants.
  - Limits:
    - clocks (a clock set back with the state readmits replayed cosignatures; witness clocks must
      stay within `max_skew`) and witness implementations (timestamps under the state lock);
    - the release wait adds about 5 s per acknowledged write (`max_skew` = 2);
    - `UNWITNESSED_BASE_HOLD` is advisory: the review path can still finalize a flagged commit;
    - no gossip;
    - the floor sits outside the write transaction (P0-5);
    - no recovery procedure;
    - lab witnesses only.
  - Evidence: [verification/2026-12-03_witnessed-floor](../verification/2026-12-03_witnessed-floor/README.md).
    The gate `independent_monotone_witness` stays open: it needs operated, independent witnesses
    and a research round with an external audit.
- **P0-2, 2026-10-27, analysed, design proposed** ([ADR-003](ADR-003_production-surface-legacy-bypass.md)).
  - No production start path exists: `serve()` HOLDs without the research flag.
  - Every service module imports `state_store`, which is also the legacy direct-write API, so
    excluding legacy modules by import is impossible in the current layout.
  - The boundary today is the OS: separate UID, DB 0600 owned by the writer. The UID tests now run
    as root in CI.
  - Remaining bypass: code running as the writer UID can call `StateStore.apply()`.
  - 2026-11-18: the first ADR-003 acceptance test exists as a tool, `tools/check_import_closure.py`
    ([verification/2026-11-18_import-closure](../verification/2026-11-18_import-closure/README.md)).
    It is red today, as the ADR requires, and CI pins that red state. It also showed that the
    import cycle has six modules and includes the writer service (ADR-003 corrected). The gate
    `legacy_bypass_elimination` stays open: nothing in the research code changed.
  - Proposed: split engine and legacy shim, writer capability, allowlist distribution with an
    import-closure check, OS policy for the writer UID.
  - 2026-11-26: implementation candidate of ADR-003 items 1, 2 and 4 as a prototype,
    [`prototypes/engine_split`](../prototypes/engine_split/README.md).
    - Its writer entry point `eq3_writer_service` has a clean import closure **without a
      baseline**: 10 modules, no legacy mutator, no cycle. v0.7.15 on the same tree still has
      5 violations.
    - The commit is bound to the anchor's prepared intent, and the key is no longer an attribute.
    - An allowlist build (`DISTRIBUTION.txt`) cannot import any legacy module.
    - Behaviour equals v0.7.15 on a differential operation sequence and on two fault points.
      Mutation run: 25 of 25 killed, after an independent read-only review (F1-F6) and a
      second self-check.
    - It drives the persistent and attested research anchors with the same results.
    - The cost per SET equals v0.7.15 (9 full-history verifications).
    - The binding to the anchor is caller discipline inside the process, not a boundary.
    - Evidence: [verification/2026-11-26_engine-split](../verification/2026-11-26_engine-split/README.md).
    - Still open: adoption in a research round with an external audit, and an independent anchor
      (P0-3). The gate `legacy_bypass_elimination` stays open.
  - 2026-12-03: OS-policy lab for ADR-003 item 3,
    [`prototypes/writer_os_policy`](../prototypes/writer_os_policy/README.md).
    - A process with the writer's exact UID, GID and groups brings the legacy API.
    - Research fixture: it commits without an anchor intent.
    - Hardened (`0700` root boundary + private mount namespace, writer non-dumpable from `execve`
      via an execute-only interpreter, root-bound activated socket, `no_new_privs`): every route
      is refused, also by an adversary that races the writer's start; the client path works.
    - A read-only review of the first version (same channel) found a start-up window and a
      replaceable socket. Both are reproduced as tests and closed.
    - Ablation: each of the four measures is needed.
    - The systemd units run in the CI root lane with the same result, with Yama 1 and 0.
    - Signals stay open (availability). Root, the kernel and code inside the writer process are
      out of scope.
    - Evidence: [verification/2026-12-03_writer-os-policy](../verification/2026-12-03_writer-os-policy/README.md).
    - The gate stays open. Missing: a research round with an external audit, and an operated
      deployment.
  - 2026-12-08: **adopted as research v0.7.23** ([ADR-005](ADR-005_native-research-versions.md),
    [README_V0723](../reports/readmes/README_V0723.md), [AUDIT_V0723](../reports/audits/AUDIT_V0723.md)).
    - The eleven `eq3_*.py` modules are part of `research/`, byte-identical to the prototype at
      `63f9510`; the writer entry point `eq3_writer_service` passes the import-closure check on
      the research tree without a baseline, and CI runs that check on every push.
    - 13 groups, 462/462 as root without skips; 25 of 25 mutants killed on the research copy.
    - Still open: item 3 (the OS-policy lab above is not part of v0.7.23), an independent
      anchor, and the review outside this channel (the v0.7.23 audit is a self-audit). The gate
      stays open.
- **P0-2 and P0-3, 2026-12-22: adopted as research v0.7.24**
  ([README_V0724](../reports/readmes/README_V0724.md), [AUDIT_V0724](../reports/audits/AUDIT_V0724.md)).
  - One writer process now has the engine split, the OS policy and the witnessed floor. It has no
    network and reaches its witnesses through one relay each.
  - In the lab a joint rollback of store, anchor and keys is held; v0.7.23 serves it.
  - 16 groups, 740/740 as root without skips; 157 of 157 mutants killed; the shipped units run under
    systemd in CI.
  - Still open: witnesses operated by others, an independent anchor, a recovery procedure, an operated
    deployment, the review outside this channel. Both gates stay open.
- **P0-3, 2026-12-24: recovery procedure prototyped, not adopted**
  ([ADR-006](ADR-006_recovery.md), [`prototypes/recovery`](../prototypes/recovery/README.md)).
  - After a real loss of state or log key, the retained state continues under a new origin. A statement
    cosigned by the same witnesses names how many witnessed commits are gone.
  - 55 tests, 66 of 66 mutants
    ([evidence](../verification/2026-12-24_witnessed-succession/README.md)).
  - Still open: the replacement of a lost witness, adoption in a research version, independent witnesses.
- P0-5 and P0-6 are unchanged and open.

## Release gates (RELEASE_GATES_V0722.json)

v0.7.24 keeps every open gate below: [`RELEASE_GATES_V0724.json`](../reports/release-gates/RELEASE_GATES_V0724.json).
So did v0.7.23: [`RELEASE_GATES_V0723.json`](../reports/release-gates/RELEASE_GATES_V0723.json)
(462 tests in 13 groups, the writer entry closure clean, `legacy_bypass_elimination` open with a note).

| Field | Value |
|---|---|
| version | `0.7.22-research` |
| release | `NO_GO` |
| date | 2026-10-25 |
| local_request_lineage_invariant | PASS: negative-first source-pinned fork test |
| focused_29_tests | PASS |
| full_legacy_suite | INCOMPLETE: anchor_wire multiprocess timeout |

Open P0 gates (`p0_open`):

| Gate | Meaning (editorial gloss derived from the roadmap above, not part of the JSON) |
|---|---|
| `independent_monotone_witness` | a witness outside the rollback domain of store, anchor and commit witness |
| `legacy_bypass_elimination` | no importable research/legacy write path in a production package |
| `patched_sqlite_runtime` | patched, attested SQLite actually loaded by the process |
| `independent_observer_and_recovery` | observer at a separate identity, fencing, recovery |
| `kms_keys_encryption` | key management (KMS/HSM), rotation, encryption at rest |
| `hardware_vfs_powerloss` | power-loss, torn-write, ENOSPC and VFS fault evidence |
| `privacy_regulatory_review` | data inventory, retention, DPIA under Swiss FADP |
| `independent_security_review` | external security review / penetration test |

Evidence listed by the gate file: `evidence/v0.7.22/test_evidence.json`, `focused_tests.log`,
`ABBA_request_binding.json`, `source_diff.patch` (originally under `EVIDENCE_V0722/`).

## Exit criteria G0–G6 (v0.7.21 overall audit)

| Gate | Exit criterion |
|---|---|
| G0 external monotonicity | separate hardware/admin domain, more than one independent mirror/monitor or an HSM monotonic counter, evidence against joint snapshots, no silent bootstrap/re-key paths |
| G1 mandatory writer | production distribution without importable research-only bypass APIs; direct store/key access blocked at OS level; per-UID/mTLS/authz |
| G2 reliable commit observation | attenuated witness chains, trusted clock/sequence/fencing, complete recovery and network-partition matrix; idempotent replay |
| G3 supply chain | patched, actually loaded SQLite library; builder attestation; no signing key in the repository |
| G4 data-protection evidence | data flow, data-subject rights, retention, deletion, incident and DPIA screening |
| G5 robustness | fsync/ENOSPC/torn-write/power-loss, two different host/administration zones, P95/P99 and 10k/100k history |
| G6 independent review | threat model, security audit, Swiss FADP review, documented acceptance |

"Release may switch to GO only when all mandatory P0 gates are met." Green tests, self-signed
metadata or a process-local simulator cannot change the NO-GO
(`promotion_policy` in `reports/release-gates/RELEASE_GATES.json`, v0.7.5).
