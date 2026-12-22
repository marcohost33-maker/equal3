# 2026-12-22: critical recheck of the witnessed writer before v0.7.24

Subject: the prototypes at `d775b43` and the first form of research v0.7.24. Two read-only passes (subagents
of this channel, given the code and not the conclusions) and a check of our own. It is a self-audit, not an
independent review. Release decision: **NO-GO**; no gate closed. The findings and what became of them are in
[AUDIT_V0724](../../reports/audits/AUDIT_V0724.md); this folder has the runs.

Environment: Linux container (kernel 6.18), root, Python 3.13.18, SQLite 3.45.1, cryptography 46.0.4,
systemd 255 in a private namespace for `relay_users.log`. All keys are synthetic.

| file | content | result |
|---|---|---|
| `repro_release_clock_step.py`, `release_clock_step.log` | the wall clock steps forward by an hour during the release wait | before: 1 s of 5 waited; after: 5 of 5 |
| `repro_witness_amnesia.py`, `witness_amnesia.log` | the lab witness restarts without its database | before: cosigns size 4 after size 6; after: refuses to start |
| `red_witnessed_floor.log` | the 85 new floor tests on the code before the first pass's fixes | 3 failures, 14 errors |
| `red_engine_split.log` | the 45 engine and service tests on the same code | 4 failures, 6 errors |
| `red_wire_receipt.log` | the 27 receipt tests on the same code | 2 failures |
| `relay_users.log` | the shipped units under systemd without and with `User=eq3-witness-%i` | without: one UID for four relays; with: 3 of 3 pass |
| `mutants_engine_split.json`, `mutants_witnessed_floor.json` | mutation runs of the two prototypes after the fixes | 52 of 52, 76 of 76 killed |

Part of the errors in the red runs only say that a function or parameter did not exist yet (the round
limits, `bounded_file`). They are no proof of a fault. The proof is in the failures, in the two scripts and
in the errors where the old code raised or blocked: a FIFO in place of the key and the public key, and an
exception of the core that closed the connection.

The green runs are those of the version: `evidence/v0.7.24/`.
