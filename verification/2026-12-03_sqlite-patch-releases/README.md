# 2026-12-03: SQLite patch releases of 2026-11-13 (3.53.6, 3.50.8, 3.44.7), checked for Equal3

Question: do the SQLite patch releases dated 2026-11-13 change anything for the WAL-reset gate
(P0-4) or for the CI pin (official 3.54.1 build)?

Source: the SQLite git mirror (github.com/sqlite/sqlite), maintenance branches `branch-3.44`,
`branch-3.50`, `branch-3.53`, `branch-3.54` and `master`, fetched 2026-12-03. sqlite.org itself was
not reachable from this environment; the mirror carries the Fossil check-in names
(`FossilOrigin-Name`). Read, not built.

## Findings

| branch | `VERSION` at the head | head | contains the fix |
|---|---|---|---|
| `branch-3.44` | 3.44.7 | `ae23492` (2026-11-13) | yes, `9951185` (2026-11-12) |
| `branch-3.50` | 3.50.8 | `7cd02d6` (2026-11-13) | yes, `65933e4` (2026-11-12) |
| `branch-3.53` | 3.53.6 | `a226eee` "Version 3.53.6" (2026-11-13) | yes, `e9d59b1` (2026-11-12), Fossil `272d90d7f3fb0e3d7211dc1a7fa543c07cf93c866162cc6e6b346d826b59d4f1` |
| `branch-3.54` | 3.54.2 (no release commit on the branch) | `21933e7` (2026-11-12) | **no** |
| `master` (3.55.0 in development) | 3.55.0 | `f063a17` (2026-12-03) | yes, the same five lines in `src/pager.c` |

- **What the releases contain.** The common change of the three releases: when a
  batch-atomic-write (F2FS) commit fails and SQLite falls back to a rollback journal, it now syncs
  the journal before any page is written to the database file. The change is in
  `sqlite3PagerCommitPhaseOne`, `src/pager.c`, plus `test/atomic3.test`, and was reported
  2026-11-10.
  - On `branch-3.44` and `branch-3.50` it is the only change since the previous version bump
    (3.44.6, 3.50.7, both 2026-03-05).
  - On `branch-3.53` the version went to 3.53.5 on 2026-08-17 without a release commit. About 30
    fixes follow until 2026-10-05, among them `cff8801` (2026-08-16): a WAL frame read when the WAL
    and database page sizes disagree now initializes the whole page.
  - Which of them shipped in a 3.53.5 release cannot be told from the mirror, which has no tags.
  - The `cff8801` change is in the code of `branch-3.54` and `master`. The mirror's
    `branch-3.54` history starts at 2026-10-19, so whether the 3.54.1 release contains it is not
    decidable here.
  - Equal3 refuses WAL for the store and the anchor, so this WAL fix does not apply to them
    either.
- **The code is compiled only with `SQLITE_ENABLE_BATCH_ATOMIC_WRITE`.** It sits inside
  `#ifdef SQLITE_ENABLE_BATCH_ATOMIC_WRITE`. The research builder (`build_sqlite_v0711.py`, used
  unchanged by CI) compiles with `-DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_FTS5=1
  -DSQLITE_ENABLE_RTREE=1 -DSQLITE_ENABLE_MATH_FUNCTIONS=1` only. The system SQLite of this
  container (3.53.1) lists no `BATCH` compile option. Equal3's builds are therefore **not
  affected**.
- **WAL-reset gate unchanged.** The fix touches the rollback-journal fallback of batch atomic
  writes, not WAL. The gate (`anchor_wire.sqlite_wal_reset_safe`, copied as
  `eq3_wal_gate.sqlite_wal_reset_safe`) accepts 3.51.3 and later, 3.50.7+ and 3.44.6+, never
  3.52.x; the new releases fall inside it and need no change.
- **CI pin.** The 3.54 line does not contain the fix yet, and 3.54.1 is not affected (option not
  compiled). When 3.54.2 is released, moving the pin there keeps the CI build on the newest maintenance line
  (new SHA3 pins in the builder's allowlist; a research-tree change, so for the next research
  round).

Open: confirm the release dates and SHA3 pins on sqlite.org once it is reachable; this note
relies on the git mirror.
