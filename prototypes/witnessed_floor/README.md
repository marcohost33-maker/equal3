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
| recorded cosignatures replayed by the network, rollback right after the acknowledgement | – | new process: `STALE`, `UNWITNESSED_HOLD` (release wait); same process: `WITNESSED_ROLLBACK_HOLD` from its in-memory floor, nobody asked. Accepted again with the clock set back (NR-09), and in the first design within `max_age` (review finding R1, fixed) |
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
     `[sent - max_skew, received + max_skew]`: the floor's clock just before this request and just
     after its answer. The window belongs to the request, so a recorded 200 can be replayed for
     `max_skew` seconds at most. tlog-witness has no challenge; C2SP advises against extension
     lines, and ML-DSA-44 cosignatures do not sign them.
   - **409:** status codes and the size in a 409 body are not authenticated. A smaller size only
     selects the old size for one retry with a consistency proof (catch-up of a lagging witness);
     the number of attempts is bounded.
   - **Evidence:** a larger size, or a 422, makes the floor fetch the witness's latest checkpoint.
     Only a checkpoint signed with this log's key is evidence: larger than the local tree means a
     local rollback, a root that the local tree contradicts means a fork.
   - **Result:** `WITNESSED` needs at least q confirmations and no evidence.
   - **Release wait:** a cosignature states that, as of its timestamp, the checkpoint is the
     largest consistent tree the witness has observed (c2sp.org/tlog-cosignature). So an honest
     witness makes no cosignature on a smaller checkpoint after it has answered for size n, and all
     its cosignatures on older checkpoints carry timestamps of at most `finished + max_skew` (the
     end of the round that witnessed n). The floor cannot check this from outside: the witness must
     take the timestamp under the same lock as its state (the lab witness did not, until the Codex
     review of 2026-12-07). `release()` holds the first ok
     reply naming a newly witnessed checkpoint until the clock is past `finished + 2 * max_skew`.
     From then on every recording of an older checkpoint is stale. This is commit wait as in
     Spanner, at a cost of about 2 · `max_skew` + 1 s once per new checkpoint per process.
   - **In-memory floor:** each floor keeps the largest checkpoint it witnessed and holds a smaller
     or contradicting log at once, without asking anyone. It does not depend on the clock, a
     restart clears it, and it is never written to disk (disk is in the rollback domain).
3. **Witnessed writer core** (`eq3_witnessed_writer.py`), same `dispatch()` as the candidate's core.
   - **Gate:** STATUS and SET first run the read-only anchor diagnosis. Only in `MATCH` is the log
     sent to the witnesses: pending reviews, divergences or local rollbacks are never witnessed.
   - **Covered replies:** an `ok` reply leaves only if the checkpoint witnessed in the same call
     covers it. A STATUS reply must name the witnessed version *and* digest. An idempotent SET
     success must name the commit of that request id in the witnessed log.
   - **Release:** a covered ok reply passes the floor's release wait before it leaves.
   - **Commit base:** a commit must extend the witnessed tree by exactly one leaf (root at the
     old size compared, not only the size). Otherwise the reply is `UNWITNESSED_BASE_HOLD`. This
     is a flag for the reviewer, not a lock: `CoordinatedStore.adjudicate()` does not see it.

**Quorum bound.** With N witnesses of which up to f are faulty or rolled back together with the
host, a rolled-back state can collect at most (N − q) lagging honest confirmations plus f faulty
ones. That stays below q exactly when **2q > N + f**. This is the intersection condition of
dissemination quorums (Malkhi and Reiter 1998). Liveness with f silent witnesses needs
**q ≤ N − f**; together N ≥ 3f + 1. `WitnessFloor` refuses any other configuration. It also
refuses duplicate witness names or keys, and the log key as a witness key. Witnesses that share the
host's rollback domain (the host's own witness) are declared as `co_located`, and f must count
them: N = 3 with one local witness, q = 2 and f = 0 is refused, because the local witness plus
one lagging witness would reach q.

## Modules

| module | role |
|---|---|
| `eq3_commit_log.py` | leaf encoding, origin per store, tree, roots and proofs, receipt lookup |
| `eq3_witness_floor.py` | `WitnessFloor` (client of tlog-witness), `quorum_is_safe`, `HttpTransport` |
| `eq3_witnessed_writer.py` | `WitnessedWriterCore`: floor gate, reply and base binding |
| `floor_lab.py` | test doubles: in-process transport with the routes of `http_witness.py`, an adversarial network (block, record and replay, hooks), a settable clock whose `sleep()` advances it; never in the writer path |
| `test_witnessed_floor.py` | 86 tests, below |
| `mutate_witnessed_floor.py` | 76 hand mutants (five of them in the lab witness and note parser the tests use); the unmutated copy must pass first |
| `bench_witnessed_floor.py` | exploratory cost per STATUS and per SET cycle |

`prototypes/engine_split/eq3_engine.py` gained one read-only method, `verified_history()`; the
candidate's tests pin it in the reviewed public surface (33 tests, 25 of 25 mutants still killed).

## Tests

```sh
python -B -W error::ResourceWarning -m unittest -v prototypes/witnessed_floor/test_witnessed_floor.py   # 86 tests
python prototypes/witnessed_floor/mutate_witnessed_floor.py                                             # 76 hand mutants
python prototypes/witnessed_floor/bench_witnessed_floor.py                                              # exploratory
```

- **JointRollback** (negative first): the table above.
  - The unchanged candidate serves version 1 and commits a fork on it; the witnessed core holds.
  - The evidence verifies under the log key and the witness key. Withheld evidence still holds.
  - Replay right after the acknowledgement: stale in a new process, held from memory in the same
    process (state, anchor and network untouched).
  - Negative control: a reply released at the recording time, followed by a rollback within
    `max_skew`, lets the replays count. So does a clock set back to the recording (limit, not a
    pass).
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
  - The attack starts at the release point of the newer checkpoint, and the older one was recorded
    in the same second. Replays of the honest Q1 witnesses' own recordings then give the same
    result as blocking them.
  - Negative control: with Q1 clocks `max_skew` ahead, one second before the release point the
    replays count and the rollback is accepted.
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
  - the freshness window per request, both bounds inclusive, measured from each request's own
    send and receive time;
  - the release wait: once per new checkpoint, never for a held result;
  - a cosignature delayed past a newer round: four lab witnesses pause between check and
    signature while another process witnesses and releases the next checkpoint; replayed to a
    fresh process rolled back to the old one, all four are `STALE` (with the witness of `4bfcfa8`,
    which signed after its COMMIT: four confirmations, `WITNESSED`);
  - unreachable and malformed answers; no answer of one faulty witness aborts the round
    (13 bodies, among them 5000 digits, under 6 statuses, also as its checkpoint);
  - request and `text/x.tlog.size` formats against the lab witness's own parser.
- **WitnessedWriter:**
  - a differential script (13 calls and two reviews: SET, HOLD while pending, idempotent and
    conflicting replay, malformed frames, empty target): with the floor witnessed, the answers and
    the SQLite tables equal the candidate's;
  - floor HOLD writes nothing;
  - `COMMITTED_PENDING_HOLD` and a legacy `DIVERGENCE_HOLD` never reach a witness;
  - a floor of another store is refused;
  - files swapped *during* the floor round: older state, same-version fork, foreign idempotent
    success, commit on a swapped or forked base, and commit on a base one finalized commit ahead
    of the witnessed tree (another committer). Each gives an `UNWITNESSED_*_HOLD`, with positive
    controls;
  - the first ok reply on a new checkpoint waits once; holds and `EXTERNAL_REVIEW_REQUIRED` never
    wait.
- **CommitLogFormat:**
  - the leaves are re-derived independently in the test;
  - every field changes the root;
  - malformed histories (gap, not starting at 1, head behind, wrong head digest, repeated request
    id) and origins are refused;
  - a tampered receipt fails `verified_history()`.
- **Structure:** no engine internals, no capability minting, imports only from an allowlist (no
  lab, no legacy module); `witness` is the lab module, not `research/witness.py` (same name).
- **HttpWitnesses:** two of the four witnesses run `witness_lab/http_witness.py` as separate
  processes; the rollback evidence is fetched over HTTP GET; real release waits with
  `max_skew = 1`.
- **HttpDeadline:** a witness that drips one byte at a time is cut off at the request deadline,
  although no single socket operation times out: in the body with keep-alive (1 s deadline), after
  http.client handed the socket to the response (`Connection: close`, and a close-delimited
  HTTP/1.0 body; 0.3 s), in a TLS body behind a synthetic self-signed certificate (0.5 s), and in
  the TLS handshake (CPython bounds one handshake call by itself as well).

- **HttpBudget** (EQ3-R7-02, 14 cases red on `ed31806`): the request deadline is absolute.
  - A reply that ends after it is dropped, also when the timer thread fires late or not at all.
  - A name lookup that hangs is cut off; it runs in one daemon thread that is not started again
    while it hangs. `getaddrinfo` has no timeout of its own.
  - Several addresses share the remaining time (`create_connection` applies its timeout to each).
  - Zero, negative, NaN, infinite, boolean and oversized timeouts are refused at construction.
- **UnixRelay**, **RelayedWitnesses**: `HttpTransport(unix_socket=...)` sends the same requests
  through a local relay. No name lookup, no TCP connect; the TLS check stays end to end (the relay
  sees no plaintext, and a relay to the wrong host fails the certificate check); all HttpDeadline
  cases and the rollback evidence over HTTP run again through the relay. The relay under the real
  writer unit is tested in [`writer_os_policy`](../writer_os_policy/README.md).

The lab checks every reply of every core with the client's own `check_reply`, so the floor cannot
send a form that the client refuses.

**Mutation run: 76 of 76 killed** (61 up to 2026-12-22, W62 to W76 from the recheck of that day):
- quorum bound, duplicates, co-located witnesses;
- evidence rules, cosignature verification and key-ID matching;
- the request-bound freshness window, including the first design's maximum age (W34);
- release wait, in-memory floor, HTTP deadline;
- from the Codex review: the lab witness signing after its COMMIT (W46), the decimal converted
  before its length check (W47), sockets not held (W48), the TLS socket not held (W49), the
  deadline cutting only the connection's socket, i.e. the design of `4bfcfa8` (W50);
- from the R7 review: timeout validation, the absolute deadline, name lookup, address share, error
  type (W51 to W58); the relay (W59 to W61);
- catch-up proof, 409 parsing, origin and store binding;
- reply and base binding, including "exactly one leaf" (W33);
- MATCH-only witnessing, leaf encoding, history checks.
Before the first mutation run, a review of the first test version against the planned mutants
found five gaps; each got a test, and each of those five mutants is killed only by its new test:
key-ID matching (W09), digest in the STATUS binding (W22), root in the base check (W25), a 409 at
exactly the local size (W15), density of the history (W32).

**Cost** (exploratory, one host, four in-process SQLite witnesses, no network, median of 7). The
release wait is not slept here: with `max_skew = 2` it adds 5 s once per new checkpoint, i.e. per
acknowledged SET.

| commits | STATUS plain / witnessed | SET + FINALIZE + retry plain / witnessed (without the release wait) |
|---|---|---|
| 0 | 0.37 / 2.53 ms | 5.8 / 18.0 ms |
| 200 | 2.44 / 7.34 ms | 18.0 / 37.9 ms |
| 1000 | 10.6 / 26.8 ms | 67.2 / 117.6 ms |

The O(n) part is the log derivation from the full history (P1, ADR-002). The witnesses are asked
one after the other, so over a network the round trip time adds up N times; the HTTP deadline
bounds a round at N × timeout (name lookup and connect included since 2026-12-22; up to three
requests per witness when it lags or disagrees).

**Client timeout.** `client_request` waits 5 s by default. A SET that is acknowledged on a new
checkpoint waits for the witness round plus the release wait, 2 · `max_skew` + 1 s = 5 s with the
default skew. With the default timeout such a SET ends as `OutcomeUnknown`, although it committed.
The client's timeout must exceed the release wait plus the worst witness round.

## Recheck of 2026-12-22

Two read-only passes of the same channel against the merged state of this prototype; details, scripts and
logs in [verification/2026-12-22_critical-recheck](../../verification/2026-12-22_critical-recheck/README.md).

- The release wait counted wall-clock time only. A clock stepping forward ended it early. Now the wall and
  the monotonic clock must both show it; a step back is `CLOCK_STEP_HOLD`.
- Witnesses are asked in parallel, one worker each. The round ends `grace` seconds after the quorum, at
  the latest after `round_timeout`. A silent witness no longer delays every client.
- Signed evidence of a larger log or a fork is kept until the restart, with a note in the reply.
- A log whose head is not the anchor's position is held and not sent to the witnesses
  (`UNANCHORED_LOG_HOLD`). A failed round is answered without asking the core. A request that waits
  longer than `QUEUE_BUDGET` gets `BUSY_HOLD`.

## Not shown (scope)

- **Independence is operational, not code.** All witnesses here run on one machine, two of them in
  separate processes. Detection holds only if at least N − f witnesses are run by other parties in
  other administrative domains, with their own keys and storage.
- **Freshness depends on clocks** (NR-09) **and on the witness implementation.** The writer's clock
  must be correct, and honest witnesses' timestamps must stay within `max_skew` of it. Each witness
  must also take its timestamp atomically with its state. tlog-witness does not say how; the
  requirement follows from what tlog-cosignature says a cosignature states (as of its time, the
  largest consistent tree observed), and holding the write lock, as the lab witness now does, is
  one way to keep that true. The floor cannot tell from the outside, so for third-party witnesses
  this stays a trust assumption, to be checked when witnesses are chosen and reviewed. A clock set
  back together with the state lets recorded cosignatures count again; the replay test records this as a negative
  result. A challenge inside the checkpoint (an extension line carrying a nonce) would remove the
  clock. C2SP says the use of extension lines is NOT RECOMMENDED, and ML-DSA-44 cosignatures do
  not sign them, so the prototype does not use one.
- **The release wait costs latency:** about 2 · `max_skew` + 1 s per acknowledged write, and for
  the first reply of each process. It runs under the writer's lock.
- **No gossip** (NR-11). The witnesses see only what this writer sends; a split view towards other
  verifiers needs monitors that compare checkpoints.
- **Not inside the write transaction.** Between the floor round and the SQLite commit, swapped
  files can still produce a commit on an unwitnessed base.
  - It is never acknowledged, and it is flagged `UNWITNESSED_BASE_HOLD`.
  - The flag is not enforced: the review path (`adjudicate()`) can still finalize it, and every
    later round is then a `WITNESSED_FORK_HOLD` without a designed recovery.
  - Two fixes belong together: a review check that the pending commit extends a checkpoint that q
    witnesses hold, and a fence inside the transaction (fencing token, Kleppmann 2016; P0-5).
- **Recovery is not designed.** A genuine loss of committed state (restore from backup after disk
  failure) also gives `WITNESSED_ROLLBACK_HOLD`. Witnesses never accept going back. Continuing
  needs a reviewed procedure, for example a new store and origin with a signed link to the old
  one.
- **Sequential witness requests and O(n) per request** (cost table above); production would ask in
  parallel, stop once the outcome is decided, and use the checkpointed log of ADR-002.
- **tlog-witness details not covered:**
  - one base URL per witness (the spec allows separate submission and monitoring prefixes);
  - one connection per request (the spec recommends keep-alive);
  - a witness's GET checkpoint may lag by up to an hour, so genuine rollback evidence can show up
    as `BEHIND` and give `UNWITNESSED_HOLD` instead of `WITNESSED_ROLLBACK_HOLD`. This costs
    diagnosis, not safety.
- **Ed25519 cosignatures only.** C2SP recommends ML-DSA-44 (`subtree/v1`) for new deployments.
- **The writer's OS policy cuts the network.** `eq3-writer.service` (ADR-003 item 3) has
  `PrivateNetwork=yes` and AF_UNIX only. A floor with TCP transports under it would hold forever
  (`UNWITNESSED_HOLD`). Use `unix_socket=` with the relay units `eq3-witness@.socket/.service`. The
  relay is untrusted; it can withhold and replay like the network.
- **Not wired into the service.** `eq3_writer_service.serve()` still builds the candidate's core;
  the witnessed core is a drop-in with the same `dispatch()`. Keys are synthetic.
- **No new research version.** Adopting this needs a research round with its own manifest,
  evidence and an audit outside this channel (CONTRIBUTING rule 1).

## Review (same model family, 2026-12-03)

An independent read-only review of `2ac264d` found the following. Fixes are in this directory and
in the evidence folder.

| | finding | status |
|---|---|---|
| R1 | High: a joint rollback was accepted within `max_age` after the old checkpoint was last cosigned, with an honest clock, by replaying recorded 200 answers. The earlier claim "only if the clock is set back" was wrong. | fixed: request-bound window, release wait, in-memory floor; W34 restores the first design and is killed |
| R2 | Medium: the HTTP timeout was per socket operation; a dripping witness stalled the sequential round for hours | fixed: deadline per request (W44) |
| R3 | Medium: `max_future = 0` by default with whole-second timestamps made honest witnesses 0.3 s ahead `STALE` in 37 to 64 of 160 answers | fixed: `max_skew` is required, at least 1 s; with 2 s, 0 of 160 |
| R4 | Low: `UNWITNESSED_BASE_HOLD` is only a reply code | documented (above); review check and fence open |
| R5 | Test gap: "exactly one leaf" was untested | test added (W33) |
| R6 | Minor: spec details, and N = 3 with a local witness passed the constructor | `co_located` added (W43); the spec details are documented above |

Evidence: [verification/2026-12-03_witnessed-floor](../../verification/2026-12-03_witnessed-floor/README.md).

## Review by another model family (Codex, 2026-12-07)

The Codex review of `4bfcfa8` on PR #6 reported three findings. Each was reproduced against
`4bfcfa8` before it was fixed (`verification/2026-12-07_codex-review-pr6/`).

| | finding | before (`4bfcfa8`) | after |
|---|---|---|---|
| C1 | P1: the lab witness took the cosignature timestamp after its COMMIT, so a request that paused there could cosign the old checkpoint with a time after a newer round's release wait | delayed size-1 cosignatures replayed to a fresh process: `WITNESSED`, four confirmations | the witness signs under its write lock (add-checkpoint and the monitoring GET); the newer round waits; replay `STALE` (W46) |
| C2 | P2: a 409 body of 5000 digits raised `ValueError` past the parser (CPython's int conversion limit) and aborted the round | round aborted although three honest witnesses confirmed | `note.parse_decimal` checks the length first (W47); the faulty witness is `REFUSED`, the round `WITNESSED` |
| C3 | P2: with `Connection: close`, http.client moves the socket to the response and clears `conn.sock`; the timer found nothing to shut down | 0.3 s deadline: 4.0 s (Codex measured 2.01 s) | every socket of the request is held and shut down at the deadline, TLS included (W48 to W50) |

The TLS handshake was not an open window: CPython bounds one `do_handshake()` call by the socket
timeout. The handshake test stays as a guard; it is not a regression test of this round. The cross-family round in Drive
(007acc2, `4bfcfa8`) is still open; it should look at the new head.
