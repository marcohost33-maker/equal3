# 2026-12-03: witnessed floor in front of the ADR-003 candidate (P0-3, NR-01), measured

Subject: `prototypes/witnessed_floor/` and the read-only `StateEngine.verified_history()` in
`prototypes/engine_split/eq3_engine.py`, on top of `main` @ `63f9510`. No file under `research/`
changed; `tools/verify_provenance.py` passes (405 files). Release decision: **NO-GO**; no gate closed.

Environment: Linux container (kernel 6.18, glibc 2.39), Python 3.13.18, SQLite 3.53.1 (system
library), cryptography 50.0.1 and, in a venv from `tools/requirements-ci.lock`, the locked 46.0.4.
Same maintenance channel; not an independent review. All keys are synthetic.

| file | content | result |
|---|---|---|
| `test_witnessed_floor_root.log` | `python -B -W error::ResourceWarning -m unittest -v prototypes/witnessed_floor/test_witnessed_floor.py`, root, cryptography 50.0.1 | 40 OK |
| `test_witnessed_floor_root_crypto4604.log` | the same with the locked cryptography 46.0.4 | 40 OK |
| `test_witnessed_floor_uid65534.log` | the same as UID 65534 (`setpriv --reuid=65534 --regid=65534 --clear-groups`), including the two HTTP witness processes | 40 OK |
| `test_engine_split_root.log` | the candidate's suite with `verified_history()` pinned in the public surface, root | 33 OK |
| `test_engine_split_uid65534.log` | the same as UID 65534 | 33 OK, 1 skipped (the root-only boundary test) |
| `mutants_witnessed_floor.json`, `.log` | `prototypes/witnessed_floor/mutate_witnessed_floor.py`; the unmutated copy passes first | 32 of 32 killed |
| `mutants_engine_split.json`, `.log` | `prototypes/engine_split/mutate_engine_split.py` after the engine change | 25 of 25 killed |
| `bench_witness_cost.json` | `prototypes/witnessed_floor/bench_witnessed_floor.py` (exploratory, median of 7, four in-process witnesses, no network) | STATUS 0.36 → 2.53 ms (0 commits), 10.8 → 25.4 ms (1000); SET + FINALIZE + retry 5.6 → 18.5 ms, 69.0 → 116.6 ms |

The witness lab (42 tests) and the RFC 9162 prototype tests pass unchanged on the same tree.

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

## Negative results (limits, not passes)

- **Clock** (NR-09). The adversary replays cosignatures it recorded when size 2 was witnessed.
  - An hour later they are `STALE` and the floor holds.
  - With the writer's clock set back to 10 s after the recording, they count again, and the
    rolled-back state is served. The freshness bound is only as good as the clock.
- **Swaps during the floor round.** A commit can still land on a swapped base, because the floor
  is not inside the SQLite write transaction. It is not acknowledged; the reply is
  `UNWITNESSED_BASE_HOLD`, but the commit exists. A storage-side fence is P0-5.
- **Cost.** The overhead is O(n) per request (log derivation) plus one round trip per witness, in
  sequence. Over a network this adds N round trips per request.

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
