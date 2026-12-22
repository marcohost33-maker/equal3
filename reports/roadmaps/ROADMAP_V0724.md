# Equal3 v0.7.24 – prioritised verifiable roadmap

Status: **NO-GO**. Items as in v0.7.22 (`ROADMAP_V0722.md`, unchanged); this file records what
v0.7.24 changed and what comes next. Release may switch to GO only when every P0 gate is met.

| ID | Item | State after v0.7.24 |
|---|---|---|
| P0-1 | request-binding test permanently in independent CI; full `anchor_wire` suite; full regression from a fresh tree | CI runs all 16 groups on every push/PR (740 tests); a run outside this channel is still open |
| P0-2 | production interface restricted to the attested writer, OS rights (separate UID), legacy modules out of the start path, adversarial bypass test | **items 1 to 4 of ADR-003 adopted**: writer entry `writer_service_v0724` with a clean closure, OS policy, units and a same-UID adversary. Open: an operated deployment, the external review |
| P0-3 | independently operated monotonic witness, gossip, signed checkpoints, proofs, rollback lab tests | **mechanism adopted** (ADR-004): signed checkpoints, consistency proofs, a quorum of witnesses, rollback tests with the whole writer. Open: witnesses operated by others, gossip, a recovery procedure, an independent anchor |
| P0-4 | patched SQLite in the real process, independent build evidence, new regression | CI builds 3.54.1 from the official amalgamation and runs the full regression on it. Open: attested build, deployment, move to 3.55 |
| P0-5 | observer fencing, crash recovery, durable commit proof at a separate identity; partition tests | open; the floor sits outside the write transaction |
| P0-6 | KMS/HSM, data-protection inventory (CH-DSG), encryption at rest, log privacy, VFS/power-loss lab | open |
| P1 | O(n) audit cost; authenticated checkpoints; P50/P95/P99 at 10k/100k | log format adopted, the O(n) verification not replaced (ADR-002) |

## Next research round (v0.7.25), in order

1. External review of v0.7.24 (another model family or a person); findings first.
2. Recovery: what an operator does after `WITNESSED_ROLLBACK_HOLD`, after the loss of a witness and
   after the loss of the log key. Until it exists, a hold is final.
3. An anchor whose reviewer key is not in the writer's process.
4. ADR-002: replace the full verification by checkpoints, with adversarial proof tests and timings.
5. Cosignatures with ML-DSA-44, which tlog-cosignature recommends for new deployments; the lab has the
   Ed25519 format only.
6. SQLite: move the CI pin to 3.55 once its SHA3 pins are confirmed on sqlite.org and the regression
   passes on it.
