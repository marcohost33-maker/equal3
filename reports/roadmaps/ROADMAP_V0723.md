# Equal3 v0.7.23 – prioritised verifiable roadmap

Status: **NO-GO**. Items as in v0.7.22 (`ROADMAP_V0722.md`, unchanged); this file records what
v0.7.23 changed and what comes next. Release may switch to GO only when every P0 gate is met.

| ID | Item | State after v0.7.23 |
|---|---|---|
| P0-1 | request-binding test permanently in independent CI; full `anchor_wire` suite; full regression from a fresh tree | CI runs all 13 groups on every push/PR (462 tests); a run outside this channel is still open |
| P0-2 | production interface restricted to the attested writer, OS rights (separate UID), legacy modules out of the start path, adversarial bypass test | **items 1, 2, 4 of ADR-003 adopted**: writer entry `eq3_writer_service` with a clean closure and an allowlist build. Open: item 3, OS policy for the writer UID with an adversarial same-UID test (PR #5) |
| P0-3 | independently operated monotonic witness, gossip, signed checkpoints, proofs, rollback lab tests | unchanged in the research tree; witnessed floor in front of the engine split exists as a prototype (ADR-004, PR #6) |
| P0-4 | patched SQLite in the real process, independent build evidence, new regression | CI builds 3.54.1 from the official amalgamation and runs the full regression on it; 3.54.2 not released |
| P0-5 | observer fencing, crash recovery, durable commit proof at a separate identity; partition tests | open |
| P0-6 | KMS/HSM, data-protection inventory (CH-DSG), encryption at rest, log privacy, VFS/power-loss lab | open |
| P1 | O(n) audit cost; authenticated checkpoints; P50/P95/P99 at 10k/100k | designed (ADR-002, prototype), not adopted |

## Next research round (v0.7.24), in order

1. External review of v0.7.23 (007acc2, another model family); findings first.
2. After PR #5 and PR #6 are merged (order: #5, then #6): adopt ADR-003 item 3 (OS policy lab) and
   the witnessed floor (ADR-004) as new modules next to the `eq3_` path, each negative first.
3. SQLite: move the CI pin to the next 3.54 maintenance release once it is published and its SHA3
   pins are confirmed on sqlite.org.
