# 2026-12-03: witnessed floor in front of the ADR-003 candidate (P0-3, NR-01), measured

> **2026-12-07:** this folder records `4bfcfa8`. The Codex review of that head found three issues
> (the lab witness timestamped after its COMMIT, a 5000-digit 409 aborted the round, the deadline
> missed bodies after `Connection: close`); fixes, new counts and the before/after runs are in
> [2026-12-07_codex-review-pr6](../2026-12-07_codex-review-pr6/README.md).

Subject: `prototypes/witnessed_floor/` and the read-only `StateEngine.verified_history()` in
`prototypes/engine_split/eq3_engine.py`, on top of `main` @ `63f9510`. The logs, the mutation run and
the benchmark below are from the version after the review fixes (section "Review"). No file under `research/`
changed; `tools/verify_provenance.py` passes (405 files). Release decision: **NO-GO**; no gate closed.

Environment: Linux container (kernel 6.18, glibc 2.39), Python 3.13.18, SQLite 3.53.1 (system
library), cryptography 50.0.1 and, in a venv from `tools/requirements-ci.lock`, the locked 46.0.4.
Same maintenance channel; not an independent review. All keys are synthetic.

| file | content | result |
|---|---|---|
| `test_witnessed_floor_root.log` | `python -B -W error::ResourceWarning -m unittest -v prototypes/witnessed_floor/test_witnessed_floor.py`, root, cryptography 50.0.1 | 47 OK |
| `test_witnessed_floor_root_crypto4604.log` | the same with the locked cryptography 46.0.4 | 47 OK |
| `test_witnessed_floor_uid65534.log` | the same as UID 65534 (`setpriv --reuid=65534 --regid=65534 --clear-groups`), including the two HTTP witness processes | 47 OK |
| `test_engine_split_root.log` | the candidate's suite with `verified_history()` pinned in the public surface, root | 33 OK |
| `test_engine_split_uid65534.log` | the same as UID 65534 | 33 OK, 1 skipped (the root-only boundary test) |
| `mutants_witnessed_floor.json`, `.log` | `prototypes/witnessed_floor/mutate_witnessed_floor.py`; the unmutated copy passes first | 45 of 45 killed |
| `mutants_engine_split.json`, `.log` | `prototypes/engine_split/mutate_engine_split.py` after the engine change | 25 of 25 killed |
| `bench_witness_cost.json` | `prototypes/witnessed_floor/bench_witnessed_floor.py` (exploratory, median of 7, four in-process witnesses, no network; the release wait is counted, not slept) | STATUS 0.37 → 2.53 ms (0 commits), 10.6 → 26.8 ms (1000); SET + FINALIZE + retry 5.8 → 18.0 ms, 67.2 → 117.6 ms, plus a release wait of 5 s per acknowledged SET (`max_skew` = 2) |

The witness lab (42 tests), the candidate (33 tests) and the RFC 9162 prototype tests pass
unchanged on the same tree. CI run 47216036749 on the first version (`2ac264d`) was green in all
four jobs (40 tests, 32 of 32 mutants on the runner).

Reproduce from the repository root:

```sh
python -B -W error::ResourceWarning -m unittest -v prototypes/witnessed_floor/test_witnessed_floor.py
python -B -W error::ResourceWarning -m unittest -v prototypes/engine_split/test_engine_split.py
python prototypes/witnessed_floor/mutate_witnessed_floor.py OUT.json
python prototypes/engine_split/mutate_engine_split.py OUT.json
python prototypes/witnessed_floor/bench_witnessed_floor.py --json OUT.json
python tools/verify_provenance.py
```

## Negative first

- `JointRollback.test_the_unchanged_candidate_accepts_the_joint_rollback`: the host directory
  holds the state DB, the persistent research anchor (`anchor_wire.PersistentCASAnchor`, unchanged)
  and the host's own witness. It is restored to v1 after v2 was acknowledged and witnessed. The
  candidate's diagnosis is `MATCH`, STATUS serves version 1, and a new SET commits a fork on v1.
  This is NR-01 on the ADR-003 candidate.
- On the same restored files the witnessed core answers `WITNESSED_ROLLBACK_HOLD`.
  - Each of the three external witnesses presents a checkpoint of size 3 that verifies under the
    log key and its own cosignature key.
  - The restored local witness confirms the old checkpoint, i.e. it reproduces NR-01 for itself.
  - State and anchor tables are unchanged after STATUS and SET.
- In the quorum matrix, the floor is constructed with the bound bypassed (q ≤ N/2, negative
  control). The rollback is then accepted, as the bound predicts.

- Replay right after the acknowledgement of v2 (review finding R1). The adversary replays the
  size-2 cosignatures recorded in the last size-2 round:
  - In a new writer process they are `STALE` (`UNWITNESSED_HOLD`), because v2 was acknowledged
    only after the release wait.
  - The process that acknowledged v2 holds from its in-memory floor (`WITNESSED_ROLLBACK_HOLD`)
    without a network request.
  - In the quorum matrix the attack starts at the release point; replays give the same result as
    blocked witnesses, for every N, q and a.

## Negative results (limits, not passes)

- **First design** (before the review). A maximum cosignature age of 300 s let the same running
  writer serve v1 and send a fork to review, 60 s after v2 was acknowledged, with an honest clock.
  Mutant W34 restores that rule and is killed.
- **Without the release wait** (negative control). If a reply had left at the recording time and
  the host were rolled back within `max_skew`, the replays would count; with witness clocks
  `max_skew` ahead, the same holds until one second before the release point.
- **Clock** (NR-09). With the writer's clock set back to the recording time, the replays count
  again, and the rolled-back state is served. The window is only as good as the clock.
- **Swaps during the floor round.** A commit can still land on a swapped base, because the floor
  is not inside the SQLite write transaction. It is not acknowledged; the reply is
  `UNWITNESSED_BASE_HOLD`, but the commit exists. The review path can still finalize it (finding
  R4, reproduced); every later round is then a fork hold. A review check and a storage-side fence
  (P0-5) are open.
- **Cost.** The overhead is O(n) per request (log derivation) plus one round trip per witness, in
  sequence. Over a network this adds N round trips per request, each bounded by the request
  deadline, and about 2 · `max_skew` + 1 s per acknowledged write.

## Review (same model family)

A separate agent reviewed `2ac264d` read-only, with its own reproduction scripts, and was not given
the expected results. Its findings, the reproduction before the fix (re-run here against `2ac264d`)
and the result after it:

| | finding | before | after |
|---|---|---|---|
| R1 | replay within `max_age` | same process serves v1, fork sent to review | `WITNESSED_ROLLBACK_HOLD` from memory; new process `STALE` |
| R2 | per-operation HTTP timeout | 6.0 s for a 1 s timeout (12 bytes, one per 0.5 s) | `TimeoutError` at the 1 s deadline |
| R3 | `max_future = 0`, whole seconds | witness clocks 0.3 s ahead: 37 to 64 of 160 answers `STALE`, 9 to 16 of 40 rounds held (three wall-clock runs) | `max_skew` = 2: 0 of 160 |
| R4 | base flag advisory | flagged commit finalized, then `WITNESSED_FORK_HOLD` | unchanged; documented as open |
| R5 | "exactly one leaf" untested | the mutant survived | test added, W33 killed |
| R6 | local witness not declared; spec details | N = 3, q = 2, f = 0 accepted | `co_located` refused; spec details documented |

The same model family wrote and reviewed this code. A review by another model family is still
open.

## Spec and literature checks done for this round

- C2SP tlog-witness, tlog-checkpoint and tlog-cosignature (editor's copies, read 2026-12-03):
  - 403 for a failing known key and 422 for same size with another root, as the lab implements.
  - The use of extension lines is NOT RECOMMENDED, and ML-DSA-44 cosignatures do not sign them.
    This is why no nonce extension is used.
  - ML-DSA-44 is recommended for new deployments; the lab has Ed25519 only.
- Byzantine dissemination quorums (DOI 10.1007/s004460050050): the bound 2q > N + f, and
  q ≤ N − f for availability. The matrix test reproduces both on real witnesses.
- State-continuity systems with TEEs (ROTE, Nimble, Narrator) use the same quorum logic with other
  trust assumptions; see ADR-004, "Alternatives".
