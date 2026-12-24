# ADR-006: Recovery after a witnessed hold, by a witnessed succession

- Status: **proposed** (2026-12-24). A prototype exists next to the research tree,
  [`prototypes/recovery`](../prototypes/recovery/README.md). It is not part of any research version;
  adopting it needs a research round with its own manifest, evidence and audit (CONTRIBUTING rule 1).
  Release decision: **NO-GO**.
- Addresses: item 2 of [ROADMAP_V0724](../reports/roadmaps/ROADMAP_V0724.md) ("what an operator does after
  `WITNESSED_ROLLBACK_HOLD`"), the open point "a recovery procedure" of [ADR-004](ADR-004_witnessed-floor.md),
  and one part of the gate `independent_observer_and_recovery` (not closed).

## Context

ADR-004 makes the writer hold when witnesses know a larger log than the host. That is right after an
attack and also after an honest restore from a backup. Until now the hold was final: witnesses never
accept a smaller log for an origin, so after a real loss the store could not go on. An operator under
pressure would then switch the floor off or delete the witnesses' state, and both remove the protection
exactly when it is needed.

Three cases have to be told apart:

| Case | What is left | Answer |
|---|---|---|
| Backup is complete | the restored log contains every witnessed checkpoint | no recovery procedure: continue the old origin (`assess() == CURRENT`) |
| State or log key lost | an older backup, or the full state without its key | succession (this ADR) |
| Witness lost | the log, and fewer witnesses | replacement of a witness; **open**, see Consequences |

## Decision (proposed)

1. **An origin is never rewound.** The retained state continues as a new store with a new store id, a new
   origin and a new log key. Witnesses need no new rule and no reset.
2. **A backup carries its own proof.** `seal_backup()` stores the checkpoint that a quorum cosigned for
   exactly this state next to the backup. A backup without it cannot be continued. This cannot be made up
   for later: a consistency proof from the backup to the witnesses' checkpoint needs the lost leaves.
3. **A succession statement names the loss.** It holds the witnesses' latest checkpoints of the old log, the
   sealed checkpoint of the backup, the last retained leaf with its inclusion proof, and the new origin and
   log key. The size difference is the largest number of witnessed commits that may be gone. A client reads
   it from `lost_at_most`; nobody has to be believed about it.
4. **Statements form their own witnessed log.** A recovery key, which is never on the host, signs an
   append-only log of statements, and the same witnesses cosign it. A second statement at the same position
   is a fork that honest witnesses refuse.
5. **Clients follow by themselves.** A client pins the first origin, the recovery key, the witnesses and the
   quorum once. `follow()` checks the whole chain and returns the store that is valid now. A client that has
   seen more commits than the statement admits, or another history, refuses.

### Why the evidence is sufficient

Two quorums of size q out of N share at least 2q − N witnesses. With 2q > N + f that is more than f, so at
least one of them is honest.

- **Latest.** At least q witnesses state their largest checkpoint, cosigned at or after `asked_at`. One of
  them is an honest member of the quorum that witnessed any earlier acknowledged reply. So no reply
  acknowledged before `asked_at` lies beyond the largest size stated.
- **Retained.** The sealed checkpoint has a quorum. Every later witnessed checkpoint shares an honest witness
  with it, and that witness checked consistency. So the retained log is a true beginning of the old one.
- **Order.** Two different recovery logs of one size cannot both have a quorum.

## Alternatives considered

- **Reset the witnesses for the old origin.** Rejected: a reset is exactly what a rollback attacker wants, and
  witnesses run by others would have to judge the reason.
- **Let the operator sign "accept version v again".** Rejected: the loss would be a claim and not a
  measurement, and the old origin would have two histories.
- **Ask the witnesses for the missing leaves.** Impossible by design: they hold sizes and roots only.
- **Sign statements with the log key of the store.** Rejected: that key is on the host, and its loss is one of
  the two cases.
- **Restore the newest backup and only log the event.** This is today's usual practice. Clients that saw a
  lost commit would not learn that it is gone.

## Consequences

- **The recovery key holder is trusted, within limits.** They can replace the store at any time and can choose
  which sealed backup to continue. They cannot hide how many witnessed commits that costs, and they cannot make
  two chains valid. They *can* wait with the statement: `asked_at` is their own claim. A chosen `asked_at` in
  the past lets old answers count, for at most `window` seconds.
- **The old writer has to be stopped first.** Commits it makes after the witnesses were asked are not counted.
  The client that got such a reply notices (`seen`), others do not.
- **"Lost" means witnessed and lost.** Commits that never reached a quorum were never acknowledged under
  ADR-004 and are not counted.
- **Freshness has a price.** A chain is accepted for `window` seconds after its cosignatures. The recovery log
  has to be cosigned again in that interval, or clients refuse it. A shorter window finds a withheld later
  statement sooner.
- **Witness operators have work to do.** They must add the recovery log and each new origin with its key. That
  takes a decision outside this protocol.
- **The recovery key itself has no successor.** Its loss ends the procedure for all clients that pinned it.
- **Open: the loss of a witness.** A replacement starts without memory. It counts as faulty (within f) until
  it has cosigned the current checkpoint of every origin, and the store should be paused meanwhile. Changing the
  set of witnesses changes the policy that clients pinned. This needs its own decision.
- **Open:** adoption in a research version, witnesses run by others, storage of the recovery key, a rehearsal
  with a real backup system, review by a third party.
