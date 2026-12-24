# ADR-004: A witnessed floor in front of the writer (joint local rollback, NR-01)

- Status: **proposed** (2026-12-03). A prototype exists next to the research tree,
  [`prototypes/witnessed_floor`](../prototypes/witnessed_floor/README.md), on top of the ADR-003
  candidate. It is not part of any research version; adopting it needs a research round with its own
  manifest, evidence and audit (CONTRIBUTING rule 1). Release decision: **NO-GO**.
  **2026-12-22:** **adopted as research v0.7.24** ([AUDIT_V0724](../reports/audits/AUDIT_V0724.md),
  self-audit), with lab witnesses. The recheck of that day changed the floor: the release wait needs both
  the wall and the monotonic clock, witnesses are asked in parallel, signed evidence of a fork is kept
  until the restart, and a log whose head is not the anchor's position is never sent out.
- Addresses: roadmap **P0-3**, the integration step of ADR-002 item 4, finding **NR-01**, and release
  gate `independent_monotone_witness` (not closed: the gate needs operated, independent witnesses).

## Context

NR-01: store, anchor and commit witness are rolled back together; any older valid position is then
accepted again. Every local check passes, because every local component tells the same, older,
consistent story. The ADR-003 candidate behaves exactly like research here: after a joint restore
of the state DB and the persistent anchor it answers STATUS with the old version and commits a new
request on top of it (`JointRollback.test_the_unchanged_candidate_accepts_the_joint_rollback`).

The witness lab (2026-10-27, freshness 2026-11-18) showed the protocol side: C2SP signed
checkpoints, tlog-witness `add-checkpoint`, cosignatures that leave the rollback domain. It was not
connected to the writer. Three questions were open:

1. **What the log is.** It must be derived from state the writer already authenticates. A second,
   separately written log would be another local component that can be rolled back on its own.
2. **When the writer asks.** Asking only after a commit leaves reads of a rolled-back state open.
3. **What a witness answer proves.** tlog-witness status codes and the size in a 409 body are not
   signed. A client that trusts them can be stalled, or fooled into a "catch-up" that is really a
   rollback.

## Decision (proposed)

1. **The commit log is a view of the authenticated receipt history.**
   - It is an RFC 9162 tree over `StateEngine.verified_history()`: one read transaction, the HMAC
     chain checked as in `verify()`, the head returned together with the history.
   - Leaf 0 binds the store id and the genesis digest. Leaf v binds store id, version, base version,
     request id, proposal hash and target digest. Every leaf has a fixed length and a domain
     prefix.
   - The tree at version v has v + 1 leaves.
   - The origin, which is also the log key name, is `<prefix>/<store id>`, so one key never speaks
     for two stores.
   - Leaves never leave the host. Only `(origin, size, root)` and consistency proofs do. (The proposed recovery
     procedure, [ADR-006](ADR-006_recovery.md), would make one exception: the last retained leaf.)
2. **Every reply is behind the floor.**
   - Before STATUS or SET, the writer sends the current checkpoint to all N witnesses.
   - It serves only with at least q valid, fresh cosignatures on exactly that checkpoint.
   - It serves only if no witness presents evidence of a larger or contradicting checkpoint.
   - States other than `MATCH` (pending review, divergence, local rollback against the anchor) are
     never sent to witnesses, so an unanchored write is never witnessed.
3. **Quorum bound: 2q > N + f and q ≤ N − f** (so N ≥ 3f + 1), where f counts witnesses that may be
   faulty *or rolled back with the host*.
   - A rolled-back state collects at most (N − q) lagging honest confirmations plus f faulty ones,
     which stays below q exactly under the first inequality.
   - The second keeps the writer live while f witnesses are silent.
   - Configurations outside the bound, duplicate witnesses and the log key used as a witness key
     are refused at construction.
   - Witnesses that share the host's rollback domain are declared `co_located`, and f must count
     them; otherwise the host's own witness could make up for a missing honest one.
4. **Only signed statements are evidence.**
   - A 200 counts only with a cosignature of the configured witness key, matched by name *and*
     key ID, over exactly this checkpoint text.
   - A 409 with a smaller size only selects the old size for one retry with a consistency proof
     (bounded attempts).
   - A 409 with a larger size, or a 422, makes the writer fetch the witness's latest checkpoint.
     Only a checkpoint signed with this log's key is evidence: larger than the local tree means
     `WITNESSED_ROLLBACK_HOLD`, contradicted by the local tree means `WITNESSED_FORK_HOLD`.
   - A network adversary can withhold confirmations, and it can replay recorded ones (item 5
     bounds that). It cannot fabricate evidence without the log key.
5. **Freshness, bound to the request; release wait; in-memory floor.** tlog-witness has no
   challenge, so every 200 can be replayed. Three rules limit that:
   - A cosignature counts only with a timestamp in `[sent − max_skew, received + max_skew]`, where
     sent and received are the writer's clock around this request.
   - A cosignature states that, as of its timestamp, the checkpoint is the largest consistent
     tree the witness has observed (tlog-cosignature). So an honest witness makes no cosignature on
     a smaller checkpoint after it has answered for size n, and each of its older cosignatures is
     timestamped at most `finished + max_skew`, where finished is the end of the round that
     witnessed n. The first ok reply that names a newly witnessed checkpoint
     is therefore held until the clock is past `finished + 2 · max_skew` (commit wait, as in
     Spanner). After that, every recording of an older checkpoint is stale for any request.
   - Each floor keeps the largest checkpoint it witnessed in memory, never on disk, and holds a
     smaller or contradicting log without asking anyone.
   - Assumptions: a correct writer clock, honest witness timestamps within `max_skew` of it
     (NR-09), and witnesses that take the timestamp atomically with their state. All three are part
     of the trust base and are stated as such. The last one is a property of each witness
     implementation that the writer cannot observe; the lab witness lacked it until 2026-12-07
     (Codex review, below). tlog-witness does not prescribe it: it follows from the statement a
     cosignature makes under tlog-cosignature, and taking the time under the write lock is one way
     to keep that statement true. For third-party witnesses it remains an assumption.
   - A first version used a maximum age instead (`[now − max_age, now + max_future]`). The review
     (below) showed that a rollback within `max_age` after the old checkpoint was last cosigned
     collected replayed confirmations with an honest clock.
6. **Replies are bound to the witnessed checkpoint.**
   - A STATUS reply must name the witnessed head (version and digest).
   - An idempotent SET success must name the commit of that request id inside the witnessed tree.
   - A new commit must extend the witnessed tree by exactly one leaf; the root at the old size is
     compared, not only the size. Otherwise the reply is `UNWITNESSED_BASE_HOLD`. That is a flag
     for the reviewer; `adjudicate()` does not enforce it (open, see Consequences).

## Alternatives considered

- **Persist per-witness state on the host** (last cosigned size per witness). Rejected: it lives in
  the rollback domain and is restored with everything else. The prototype keeps hints in memory,
  only to save round trips; they are never a safety input.
- **Trust the 409 body for catch-up.** Rejected: unauthenticated. A spoofed larger size would cost
  availability at best, and a spoofed smaller one must not be able to make the writer accept less
  than the witnessed floor. Both are tested.
- **A nonce in a checkpoint extension line** (challenge-response freshness without a clock). Not
  taken. C2SP tlog-checkpoint says the use of extension lines is NOT RECOMMENDED, and ML-DSA-44
  cosignatures do not cover them. The clock dependency is documented instead.
- **A maximum cosignature age** (the witness lab's 2026-11-18 rule). Rejected after the review: it
  leaves a replay window of `max_age` after every acknowledgement.
- **Trusted hardware counters or enclave quorums**, such as ROTE (USENIX Security 2017), Nimble
  (OSDI 2023) and Narrator (CCS 2022). They solve state continuity with TEEs and a counter or
  endorser quorum. The quorum logic is the same, but the deployment assumptions differ.
  Transparency-log witnesses need no TEE, have an open protocol and public operators
  (witness-network.org).
- **Witness only after FINALIZE.** Insufficient: reads would be served from an unwitnessed state,
  and a rollback between commit and witnessing would go unnoticed. The floor gate before every
  reply covers both, because nothing leaves the writer before it is witnessed.

## Consequences

- Availability now depends on q of N witnesses. More than N − q unreachable witnesses mean HOLD, by
  design.
- A genuine loss of committed state (restore after disk failure) is indistinguishable from an
  attack and also holds. Recovery needs a reviewed procedure, for example a new store and origin
  with a signed link to the old one. Not designed here.
- Cost per request in the prototype: the O(n) log derivation (ADR-002 would make it O(log n))
  plus N sequential round trips, each bounded by a request deadline. Measured without network:
  STATUS 2.5 ms instead of 0.4 ms at 0 commits, 27 ms instead of 11 ms at 1000.
- The release wait adds about 2 · `max_skew` + 1 s to each acknowledged write and to the first
  reply of each writer process (5 s with `max_skew` = 2).
- `UNWITNESSED_BASE_HOLD` is advisory. If the reviewer finalizes a flagged commit anyway, every
  later round is a fork hold. A review check (the pending commit must extend a checkpoint that q
  witnesses hold) and a fence in the write transaction (P0-5) are open.
- The floor check is not inside the SQLite write transaction. A commit on a swapped base is never
  acknowledged and is flagged; a storage-side fence belongs to P0-5.

## Acceptance tests (prototype status in brackets)

- Negative first: the unchanged candidate accepts the joint rollback; the witnessed core holds with
  authenticated evidence, and also when the evidence is withheld. [done, `JointRollback`]
- Forks at, past and with the witnessed request ids. [done, `Forks`]
- The worst-case adversary is caught exactly when 2q > N + a, against real witnesses; the
  constructor refuses everything else. [done, `QuorumBound`, N ≤ 5 exhaustive, N = 7 for f = 2]
- Replay right after an acknowledgement: stale in a new process, held from memory in the same
  process; negative controls without the release wait and with the clock set back. [done,
  `JointRollback`, `QuorumBound`]
- Protocol attacks: spoofed 409/422, forged and misdirected cosignatures, the request-bound
  window, the release wait, catch-up, a cosignature delayed past a newer round, one witness's
  malformed answers, a dripping witness (also after the response took the socket, and over TLS).
  [done, `Protocol`, `HttpDeadline`]
- Same answers as the candidate while witnessed; every ok reply covered; swaps during the round
  detected, including a base ahead of the witnessed tree. [done, `WitnessedWriter`]
- One absolute deadline per witness request, name lookup and all addresses included. [done,
  `HttpBudget`, 2026-12-22]
- Witnesses reachable under the writer's OS policy (ADR-003 item 3: no network, AF_UNIX only),
  through an untrusted local relay per witness. [done, `UnixRelay`, and
  `prototypes/writer_os_policy`, 2026-12-22]
- Mutation run with every mutant killed. [done, 61 of 61, CI gate]
- **Open:**
  - operated witnesses in other administrative domains (at least N − f);
  - gossip and monitors (NR-11);
  - ML-DSA-44 cosignatures;
  - a recovery procedure (2026-12-24: proposed in [ADR-006](ADR-006_recovery.md), as a prototype);
  - a review check for flagged commits, and a fence inside the write transaction (P0-5);
  - parallel witness requests and the checkpointed log of ADR-002;
  - an audit outside this model family (the Codex review below covers one pass over `4bfcfa8`;
    the 007acc2 cross-family round is open).

## Review

An independent read-only review of the first version (`2ac264d`, same model family, 2026-12-03)
found:

1. The replay window of a maximum age (high).
2. A per-operation HTTP timeout that let a dripping witness stall the round.
3. A zero future tolerance with whole-second timestamps.
4. The advisory base flag.
5. An untested "exactly one leaf" check.
6. Spec details, and an unflagged local witness.

Items 1, 2, 3, 5 and the local witness are fixed and tested. Item 4 and the spec details are
documented. Details: [prototypes/witnessed_floor/README.md](../prototypes/witnessed_floor/README.md#review-same-model-family-2026-12-03).

The Codex review of `4bfcfa8` on PR #6 (another model family, 2026-12-07) found:

1. The lab witness took the cosignature timestamp after its COMMIT (P1). A request paused there
   cosigned an older checkpoint with a time after a newer round's release wait; replayed to a fresh
   process rolled back to that checkpoint, four such cosignatures gave `WITNESSED`.
2. A 409 body of 5000 digits aborted the whole round with a `ValueError` (P2).
3. The request deadline could not cut a body once http.client had moved the socket to the
   response (`Connection: close`) (P2).

All three were reproduced against `4bfcfa8`, fixed and tested; mutants W46 to W50 restore them and
are killed. Item 1 is also why the witness assumption in item 5 is now explicit. Details:
[prototypes/witnessed_floor/README.md](../prototypes/witnessed_floor/README.md#review-by-another-model-family-codex-2026-12-07)
and [verification/2026-12-07_codex-review-pr6](../verification/2026-12-07_codex-review-pr6/README.md).

The cross-family review R7 of `main` (2026-12-08, issue #8) found that a witness request could exceed
its deadline (P2). Reproduced on `ed31806` and fixed on 2026-12-22, with the two parts that the review
had left as a residual risk (hanging name lookup, several addresses)
([verification/2026-12-22_r7-findings](../verification/2026-12-22_r7-findings/README.md)).

## References

- C2SP tlog-checkpoint, tlog-cosignature, tlog-witness (editor's copies, read 2026-12-03; the lab's
  behaviour on 403 and on the same-size rule (422) was re-checked against them).
- RFC 9162, section 2.1 (Merkle tree, consistency proofs).
- Byzantine quorum systems, Distributed Computing 11(4), 1998, DOI 10.1007/s004460050050
  (dissemination quorums: intersection of two quorums contains more than f servers).
- ROTE: Rollback Protection for Trusted Execution, USENIX Security 2017. Nimble: Rollback
  Protection for Confidential Cloud Services, OSDI 2023. Narrator: Secure and Practical State
  Continuity for Trusted Execution in the Cloud, ACM CCS 2022.
- How to do distributed locking (fencing tokens), 2016.
- Spanner: Google's Globally-Distributed Database, OSDI 2012 (commit wait).
