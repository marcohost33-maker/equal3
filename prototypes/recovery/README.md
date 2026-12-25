# Recovery: a witnessed succession after the loss of state or key (roadmap P0-3)

Status: **prototype, not a research version, not operated, not reviewed by a third party.**
It sits next to the research tree; no file under `research/` changed and it closes no release gate.
Release decision: **NO-GO**. Design record: [ADR-006](../../docs/ADR-006_recovery.md).

After a restore from an older backup, the witnessed floor ([ADR-004](../../docs/ADR-004_witnessed-floor.md))
holds for ever, because witnesses never accept a smaller log. This prototype does not weaken that. The retained
state continues as a new store under a new origin, and a signed statement, cosigned by the same witnesses, links
the two and states how many witnessed commits are gone.

## Procedure

1. **With every backup:** `seal_backup()` fetches the checkpoint a quorum cosigned for this state. Store it with
   the backup.
2. **After a hold:** stop the old writer. Restore, ask the witnesses (`ask_latest()`), and compare (`assess()`):
   - `CURRENT`: a fresh quorum knows nothing beyond this log. Continue the old origin. No succession.
     With fewer or older answers `assess()` raises.
   - `FORK`: the restored log contradicts the witnesses. Do not continue it; try another backup.
   - `STATE_LOST`: try every other backup and the old disk first. If none is `CURRENT`, go on.
3. Provision a new store with the restored value, a new store id and a new log key. The witness operators add
   its origin.
4. **At the recovery key, away from the host:** `propose()` builds the statement and checks it like a client
   does. **Store the statement.** `witness_chain()` appends it to the recovery log and has it cosigned. If that ends
   without a quorum, repeat it with the same statement, never with a new one: two statements that share the witnesses
   between them block the recovery log for good.
5. **Clients:** `follow()` returns the valid origin, its log key, `lost_at_most` and `asked_at`: commits acknowledged
   after `asked_at` are not counted, so compare it with the time of the interruption. After several successions the
   losses add up; each entry names only its own. `starts_here()` ties the first checkpoint of the new store to the
   retained state. The operator checks it too, before that checkpoint goes to the witnesses: a store that was
   provisioned with another state cannot be continued later. For every earlier store of the chain `follow()` checks
   this itself, with the proof in the next statement.

If only the log key is lost (not stolen, see ADR-006), the same steps apply with `key_lost=True`, and `lost_at_most` is 0.

## What the tests show

62 tests with real stores of the engine split and real lab witnesses (N = 4, f = 1, q = 3):

- two lost commits are named as 2, and the client moves to the new origin; two successions in a row;
- a lost key costs no commit; one silent or faulty witness blocks neither the backup nor the recovery;
- `CURRENT` needs a quorum of answers from now; an interrupted statement is completed with the same bytes;
- refused: a backup without a quorum, a restored store with another history, answers that are too old, too few or
  from one witness twice, a checkpoint of another log, a leaf that is not the head, reused names, keys or store ids;
- a store between two successions that did not start from the promised state is refused, with 0, 1 and 3 commits of its
  own; chains of one, two and three successions are accepted;
- a second statement at the same position finds no quorum, also if one witness forgot its state;
- a client that saw a lost commit follows only if the statement admits the loss; one that saw more, another
  history, or something that cannot be compared with the statement, refuses.

`mutate_succession.py` removes or weakens one check at a time: 77 of 77 mutants are killed by an assertion
([evidence](../../verification/2026-12-25_succession-start/README.md),
[first round](../../verification/2026-12-24_witnessed-succession/README.md)).

```
python -B -W error::ResourceWarning -m unittest -v prototypes/recovery/test_succession.py
python prototypes/recovery/mutate_succession.py
```

Linux only (the engine needs `O_NOFOLLOW`), with the packages of `tools/requirements-ci.lock`.

## Limits

- Lab witnesses only, all in one process. Nobody else has operated or reviewed this.
- The tests commit through the engine's write primitive. Anchor, review and writer process are not part of them,
  and the restore copies the database file; no real backup system is involved.
- The recovery key holder is trusted for the choice of the backup. They can use old answers of the witnesses;
  `asked_at` shows it, nothing forbids it (ADR-006, Consequences).
- A stolen log key is not covered. One recovery key serves one store.
- The replacement of a lost witness is not solved.
