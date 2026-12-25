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
| Backup is complete | the restored log contains every checkpoint that a fresh quorum states | no recovery procedure: continue the old origin (`assess() == CURRENT`) |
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
   log key. From the second statement on it also holds a consistency proof (`start`) from the first tree that the
   statement before promised to the sealed checkpoint; the first statement has none, because nothing was
   promised. The size difference is the largest number of commits acknowledged before `asked_at` that may be
   gone. A client reads both, `lost_at_most` and `asked_at`. The witnesses' signatures prove the pair; what was
   acknowledged after `asked_at` is not counted (see Consequences).
4. **Statements form their own witnessed log.** A recovery key, which is never on the host, signs an
   append-only log of statements, and the same witnesses cosign it. A second statement at the same position
   is a fork that honest witnesses refuse.
5. **Clients follow by themselves.** A client pins the first origin, the recovery key, the witnesses and the
   quorum once. `follow()` checks the whole chain and returns the store that is valid now. A client keeps the
   signed note of the largest checkpoint it has seen. It refuses if that is larger than the statement admits, if
   it shows another history, or if it cannot be compared: it needs a quorum of cosignatures, a size the statement
   names, or a consistency proof to the retained log.

### Why the evidence is sufficient

Two quorums of size q out of N share at least 2q − N witnesses. With 2q > N + f that is more than f, so at
least one of them is honest.

- **Latest.** At least q witnesses state their largest checkpoint, cosigned at or after `asked_at`. One of
  them is an honest member of the quorum that witnessed any earlier acknowledged reply. So no reply
  acknowledged before `asked_at` lies beyond the largest size stated. "Acknowledged" means released under
  ADR-004, whose `release()` waits out the clock skew of the witnesses. Without that wait a reply can be older
  than its cosignatures say, and the argument fails.
- **Retained.** The sealed checkpoint has a quorum. Every later witnessed checkpoint shares an honest witness
  with it, and that witness checked consistency. So the retained log is a true beginning of the old one.
- **Start.** A statement fixes the first leaf of the new log: the new store id and the digest of the retained
  state. The next statement proves that the log it continues grew from exactly this leaf. That is a hash
  computation over the statements and needs no honest witness. Cosignatures do not show it: they prove that
  one origin only grew, not from which state. For the store that is valid now there is no next statement yet;
  there a client checks it with `starts_here()`.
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
  which sealed backup to continue. They cannot make two chains valid, and they cannot hide what was
  acknowledged before `asked_at`. They *can* use old answers of the witnesses, of any age: the statement is
  valid, `lost_at_most` is too small for today, and `asked_at` shows it. A client has to compare `asked_at` with
  the time of the interruption; an operator whose clock was set back produces the same picture. Enforcing an age
  was rejected for now: a statement that some witnesses hold and others do not could then expire, and that
  position would be blocked for good.
- **A statement is final once one witness has cosigned it.** If the run stops before the quorum, the same bytes
  have to be presented again; that always works. A *different* statement at that position can take the remaining
  witnesses, and then neither ever reaches a quorum: the procedure ends for all clients. So the statement is
  stored before it is presented, and one recovery key serves exactly one store.
- **A stolen log key is out of scope.** The procedure covers a key that is gone. A thief can show honest witnesses
  different checkpoints of the old origin, so that no quorum agrees on its latest state, also after a succession.
- **A successor provisioned with another state cannot be continued.** The statement does not show the mistake, and
  once witnesses hold a checkpoint of that store, no later statement can repair it. So the operator checks
  `starts_here()` before the first checkpoint of the new store goes to the witnesses.
- **The start of the first store is not promised by anyone.** The policy pins its origin and log key, not its
  first state.
- **Statements of format 1 are refused.** They have no `start`. The prototype was never operated, so there is no
  recovery log to migrate; an existing one could not be continued.
- **The old writer has to be stopped first.** Commits it makes after the witnesses were asked are not counted.
  The client that got such a reply notices (`seen`), others do not.
- **"Lost" means witnessed and lost.** Commits that never reached a quorum were never acknowledged under
  ADR-004 and are not counted.
- **Freshness has a price.** A chain is accepted for `window` seconds after its cosignatures. The recovery log
  has to be cosigned again in that interval, or clients refuse it. A shorter window finds a withheld later
  statement sooner.
- **Witness operators have work to do.** They must add the recovery log and each new origin with its key. That
  takes a decision outside this protocol.
- **The recovery key itself has no successor.** Its loss ends the procedure for all clients that pinned it. A
  thief can also end it, by having any root cosigned as the recovery log.
- **A withheld first succession is not visible.** A client that is never shown a chain keeps the old origin. It
  notices only that this origin stops.
- **One leaf leaves the host.** ADR-004 keeps all leaves local. A statement discloses the last retained one: a
  request id and the unsalted SHA-256 of the state. A state that can be guessed can be confirmed that way.
- **Open: the loss of a witness.** A replacement starts without memory. It counts as faulty (within f) until
  it has cosigned the current checkpoint of every origin, and the store should be paused meanwhile. Changing the
  set of witnesses changes the policy that clients pinned. This needs its own decision.
- **Open:** adoption in a research version, witnesses run by others, storage of the recovery key, a rehearsal
  with a real backup system, review by a third party, a bound on the age of `asked_at` that cannot block the chain.

## Review history

2026-12-24, second review round on `9c3da9d` (same model family, own attack scripts). It found that a faulty
witness could block sealing and recovery with one broken line, that `assess()` answered `CURRENT` without a quorum,
that a client accepted a checkpoint of another history if the statement did not name its size, and that this
document promised a limit on `asked_at` that the code did not have. The first three are fixed and have tests and
mutants. The fourth is stated above as what it is.

2026-12-25, external review of `16c86bf` (Codex). A chain of two successions was accepted although the store
between them had been provisioned with another state than the first statement promised: only its log key was passed
on, not its promised first root. Reproduced, then closed with the field `start` (format 2), tests and mutants.
