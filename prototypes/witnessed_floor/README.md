# Witnessed floor: the ADR-003 candidate behind external witnesses (roadmap P0-3, NR-01)

Status: **prototype, not a research version, not operated, not reviewed by a third party.**
It sits next to the research tree; no file under `research/` changed and it closes no release gate.
Release decision: **NO-GO**. Design record: [ADR-004](../../docs/ADR-004_witnessed-floor.md).

Finding **NR-01**: store, anchor and local witness are rolled back together, and any older valid
position is accepted again. No local mechanism can see this. [`witness_lab`](../witness_lab/README.md)
showed the protocol side (C2SP signed checkpoints, tlog-witness cosigning) in isolation. This
prototype puts it in front of the writer of the ADR-003 candidate
([`engine_split`](../engine_split/README.md)): the writer answers only while a quorum of witnesses
holds exactly the checkpoint of its authenticated history.

## What it shows

Joint rollback of the host (state DB, persistent research anchor `anchor_wire.PersistentCASAnchor`,
the host's own witness) to v1 after clients were told v2:

| | ADR-003 candidate (`AnchoredWriterCore`) | witnessed core (`WitnessedWriterCore`, N = 4, f = 1, q = 3) |
|---|---|---|
| anchor diagnosis | `MATCH` | `MATCH` (the local view is consistent) |
| STATUS | `ok`, version 1: the rolled-back state is served | `WITNESSED_ROLLBACK_HOLD`; each external witness presents its log-signed, cosigned checkpoint of size 3 |
| SET of a new request | commits v2' on v1 (a fork), `EXTERNAL_REVIEW_REQUIRED` | HOLD before anything is written; state and anchor tables unchanged |
| external witnesses blocked | – | `UNWITNESSED_HOLD`: 1 confirmation (the restored local witness) < 3 |
| old cosignatures replayed from the network | – | `STALE`, HOLD; accepted again only if the clock is set back with the state (NR-09, negative result) |
| history rewritten after the rollback (same size, longer, same request id) | – | `WITNESSED_FORK_HOLD`, evidence: the log-signed checkpoint the local tree contradicts |

## Mechanism

1. **Commit log** (`eq3_commit_log.py`). An RFC 9162 tree over the receipt history that
   `StateEngine.verified_history()` authenticated in one read transaction (new, read-only engine
   method). Leaf 0 binds store id and genesis digest; leaf v binds store id, version, base version,
   request id, proposal hash and target digest, at a fixed length. The origin, and the log key name,
   is `<prefix>/<store id>`.
2. **Witnessed floor** (`eq3_witness_floor.py`). It sends the signed checkpoint to every witness
   (`add-checkpoint`, c2sp.org/tlog-witness):
   - **200:** a 200 counts only with a valid cosignature of that witness's key (matched by
     name *and* key ID) over exactly this checkpoint, with a timestamp in
     `[now - max_age, now + max_future]`.
   - **409:** status codes and the size in a 409 body are not authenticated. A smaller size only
     selects the old size for one retry with a consistency proof (catch-up of a lagging witness);
     the number of attempts is bounded.
   - **Evidence:** a larger size, or a 422, makes the floor fetch the witness's latest checkpoint.
     Only a checkpoint signed with this log's key is evidence: larger than the local tree means a
     local rollback, a root that the local tree contradicts means a fork.
   - **Result:** `WITNESSED` needs at least q confirmations and no evidence.
3. **Witnessed writer core** (`eq3_witnessed_writer.py`), same `dispatch()` as the candidate's core.
   - **Gate:** STATUS and SET first run the read-only anchor diagnosis. Only in `MATCH` is the log
     sent to the witnesses: pending reviews, divergences or local rollbacks are never witnessed.
   - **Covered replies:** an `ok` reply leaves only if the checkpoint witnessed in the same call
     covers it. A STATUS reply must name the witnessed version *and* digest. An idempotent SET
     success must name the commit of that request id in the witnessed log.
   - **Commit base:** a commit must extend the witnessed tree by exactly one leaf (root at the
     old size compared, not only the size). Otherwise the reply is `UNWITNESSED_BASE_HOLD`, so the
     reviewer does not finalize it.

**Quorum bound.** With N witnesses of which up to f are faulty or rolled back together with the
host, a rolled-back state can collect at most (N − q) lagging honest confirmations plus f faulty
ones. That stays below q exactly when **2q > N + f**. This is the intersection condition of
dissemination quorums (Malkhi and Reiter 1998). Liveness with f silent witnesses needs
**q ≤ N − f**; together N ≥ 3f + 1. `WitnessFloor` refuses any other configuration. It also
refuses duplicate witness names or keys, and the log key as a witness key.

## Modules

| module | role |
|---|---|
| `eq3_commit_log.py` | leaf encoding, origin per store, tree, roots and proofs, receipt lookup |
| `eq3_witness_floor.py` | `WitnessFloor` (client of tlog-witness), `quorum_is_safe`, `HttpTransport` |
| `eq3_witnessed_writer.py` | `WitnessedWriterCore`: floor gate, reply and base binding |
| `floor_lab.py` | test doubles: in-process transport with the routes of `http_witness.py`, an adversarial network (block, record and replay, hooks), a settable clock; never in the writer path |
| `test_witnessed_floor.py` | 40 tests, below |
| `mutate_witnessed_floor.py` | 32 hand mutants; the unmutated copy must pass first |
| `bench_witnessed_floor.py` | exploratory cost per STATUS and per SET cycle |

`prototypes/engine_split/eq3_engine.py` gained one read-only method, `verified_history()`; the
candidate's tests pin it in the reviewed public surface (33 tests, 25 of 25 mutants still killed).

## Tests

```sh
python -B -W error::ResourceWarning -m unittest -v prototypes/witnessed_floor/test_witnessed_floor.py   # 40 tests
python prototypes/witnessed_floor/mutate_witnessed_floor.py                                             # 32 hand mutants
python prototypes/witnessed_floor/bench_witnessed_floor.py                                              # exploratory
```

- **JointRollback** (negative first): the table above. The unchanged candidate serves version 1 and
  commits a fork on it; the witnessed core holds. The evidence verifies under the log key and the
  witness key. Withheld evidence still holds. Replayed cosignatures are stale after an hour; with
  the clock set back to the recording time they count again (limit, not a pass).
- **Forks:** same-size rewrite, rewrite past the witnessed size (the witness keeps the refused 422
  request as misbehaviour evidence), same request id with another value: `WITNESSED_FORK_HOLD`. The
  restored local witness cosigns the fork each time (NR-01 at the local witness).
- **QuorumBound:**
  - the predicate, exhaustively for N ≤ 9;
  - the constructor's refusals;
  - a worst-case adversary against real lab witnesses, for every N ≤ 5, every q ≤ N and every
    number a of compromised witnesses, plus N = 7, q = 5:
    - q witnesses saw the newer state and the others lag;
    - the host and a witnesses roll back, Q1 first;
    - the honest Q1 witnesses are blocked.
  
  The rollback is caught **exactly when 2q > N + a**. For q ≤ N/2 the constructor is bypassed on
  purpose (negative control). With the Q1 witnesses reachable it is caught whenever a < q.
- **Protocol:**
  - first contact and catch-up with consistency proofs;
  - hints that save a round trip, and a 409 at exactly the local size (another writer process
    was first);
  - spoofed 409 with a larger size: 404, garbage, another key under the log's name, or a genuine
    smaller checkpoint. None is evidence;
  - a log-signed larger checkpoint is evidence with or without a cosignature;
  - a spoofed smaller 409 ends after the bounded attempts;
  - a spoofed 422 over a consistent checkpoint;
  - a fork below the local size;
  - forged, misdirected, truncated or non-UTF-8 cosignatures;
  - a second key under the witness's name, which neither counts nor fails;
  - two cosignatures of one witness count once;
  - inclusive freshness bounds;
  - unreachable and malformed answers;
  - request and `text/x.tlog.size` formats against the lab witness's own parser.
- **WitnessedWriter:**
  - a differential script (13 calls and two reviews: SET, HOLD while pending, idempotent and
    conflicting replay, malformed frames, empty target): with the floor witnessed, the answers and
    the SQLite tables equal the candidate's;
  - floor HOLD writes nothing;
  - `COMMITTED_PENDING_HOLD` and a legacy `DIVERGENCE_HOLD` never reach a witness;
  - a floor of another store is refused;
  - files swapped *during* the floor round: older state, same-version fork, foreign idempotent
    success, commit on a swapped or forked base. Each gives an `UNWITNESSED_*_HOLD`, with
    positive controls.
- **CommitLogFormat:**
  - the leaves are re-derived independently in the test;
  - every field changes the root;
  - malformed histories (gap, not starting at 1, head behind, wrong head digest, repeated request
    id) and origins are refused;
  - a tampered receipt fails `verified_history()`.
- **Structure:** no engine internals, no capability minting, imports only from an allowlist (no
  lab, no legacy module); `witness` is the lab module, not `research/witness.py` (same name).
- **HttpWitnesses:** two of the four witnesses run `witness_lab/http_witness.py` as separate
  processes; the rollback evidence is fetched over HTTP GET.

**Mutation run: 32 of 32 killed** (quorum bound, duplicates, evidence rules, cosignature
verification and key-ID matching, both freshness bounds, catch-up proof, 409 parsing, origin and
store binding, reply and base binding, MATCH-only witnessing, leaf encoding, history checks).
Before the first mutation run, a review of the first test version against the planned mutants
found five gaps; each got a test, and each of those five mutants is killed only by its new test:
key-ID matching (W09), digest in the STATUS binding (W22), root in the base check (W25), a 409 at
exactly the local size (W15), density of the history (W32).

**Cost** (exploratory, one host, four in-process SQLite witnesses, no network, median of 7):

| commits | STATUS plain / witnessed | SET + FINALIZE + retry plain / witnessed |
|---|---|---|
| 0 | 0.36 / 2.53 ms | 5.6 / 18.5 ms |
| 200 | 2.43 / 6.96 ms | 18.1 / 36.6 ms |
| 1000 | 10.8 / 25.4 ms | 69.0 / 116.6 ms |

The O(n) part is the log derivation from the full history (P1, ADR-002). The witnesses are asked
one after the other, so over a network the round trip time adds up N times.

## Not shown (scope)

- **Independence is operational, not code.** All witnesses here run on one machine, two of them in
  separate processes. Detection holds only if at least N − f witnesses are run by other parties in
  other administrative domains, with their own keys and storage.
- **Freshness depends on the writer's clock** (NR-09). A clock set back together with the state
  lets recorded cosignatures count again; the replay test records this as a negative result.
  A challenge inside the checkpoint (an extension line carrying a nonce) would remove the clock.
  C2SP says the use of extension lines is NOT RECOMMENDED, and ML-DSA-44 cosignatures do not sign
  them, so the prototype does not use one.
- **No gossip** (NR-11). The witnesses see only what this writer sends; a split view towards other
  verifiers needs monitors that compare checkpoints.
- **Not inside the write transaction.** Between the floor round and the SQLite commit, swapped
  files can still produce a commit on an unwitnessed base. It is never acknowledged, it is flagged
  `UNWITNESSED_BASE_HOLD`, and the next round holds. A fence inside the transaction (fencing
  token, Kleppmann 2016) belongs to P0-5.
- **Recovery is not designed.** A genuine loss of committed state (restore from backup after disk
  failure) also gives `WITNESSED_ROLLBACK_HOLD`. Witnesses never accept going back. Continuing
  needs a reviewed procedure, for example a new store and origin with a signed link to the old
  one.
- **Sequential witness requests and O(n) per request** (cost table above); production would ask in
  parallel, and use the checkpointed log of ADR-002.
- **Ed25519 cosignatures only.** C2SP recommends ML-DSA-44 (`subtree/v1`) for new deployments.
- **Not wired into the service.** `eq3_writer_service.serve()` still builds the candidate's core;
  the witnessed core is a drop-in with the same `dispatch()`. Keys are synthetic.
- **No new research version.** Adopting this needs a research round with its own manifest,
  evidence and an audit outside this channel (CONTRIBUTING rule 1).

Evidence: [verification/2026-12-03_witnessed-floor](../../verification/2026-12-03_witnessed-floor/README.md).
