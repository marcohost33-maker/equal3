# Equal3 v0.7.23 — critical self-audit of the engine-split adoption (2026-12-08)

**Who wrote this:** the same channel that wrote the code, the tests and the manifest (Claude Code,
Coworker Research). It is a self-audit, not an independent or external security review. The
review outside this channel that ADR-003 requires for adoption is **open**.

## Overall verdict

Research **NO-GO**. v0.7.23 removes the legacy write path and the import cycle from the writer
entry point of the research tree, but the boundary that makes this matter (separate writer UID
with an OS policy, ADR-003 item 3) and an independent anchor (P0-3) are not part of this version.
Gate `legacy_bypass_elimination` stays **open**; no P0 gate closes.

## Confirmed fault (negative first, v0.7.22)

On the v0.7.22 tree the writer entry point `anchored_writer_v0715` reaches the legacy
direct-write API: its static import closure has 11 modules and 5 violations (`StateStore.apply`,
`create`, `checkpoint`, `backup_verified` through `state_store`, and a 6-module import cycle
`anchor_wire → commit_evidence_v0716 → external_epoch_witness_v0719 → runtime_gate_v0711 →
trust_rotation_v0718 → writer_service_v0714`). A caller with the store key commits with
`StateStore.apply(proposal)` without any anchor intent; the anchor learns of it only afterwards
(`DIVERGENCE_HOLD`). Recorded on the v0.7.23 tree, where these files are unchanged:
`evidence/v0.7.23/import_closure.log` (rc 1), `negative_first_legacy_bypass_and_distribution.log`
(the LegacyBypass tests assert this v0.7.22 behaviour first).

Second fault: `runtime_evidence_v0710.runtime_inventory` raises an unclassified `AttributeError` when
`_sqlite3` is built into the interpreter (static SQLite, e.g. python-build-standalone). Three
v0.7.22 groups error there in 5 tests (`test_groups_builtin_sqlite_negative.log`).

## Correction and limits of the proof

- **Writer entry point `eq3_writer_service`:** 10 modules, 0 violations, no baseline; the PEP 578
  witness loads exactly those 10 on the full tree. A commit needs a `CommitCapability` bound to
  the anchor's PREPARED intent. The comparison of proposal hash, request id, store, base and
  target digest happens inside the write transaction, and the anchor is re-read there. Every
  refusal happens before anything is written (13 LegacyBypass and Distribution tests).
- **Writer build:** `DISTRIBUTION_V0723.txt`, 10 files; from it, `state_store`, `anchor_protocol`,
  `anchor_wire`, `writer_service_v0714`, `store_cli`, the lab anchor and provisioning raise
  `ImportError`.
- **Built-in `_sqlite3`:** the `eq3_` runtime evidence HOLDs with `RuntimeEvidenceError`.
- **Behaviour:** answers and the four SQLite tables equal v0.7.15 on a 14-operation differential
  sequence, through the memory, persistent and attested research anchors, and at the two fault
  points (after anchor PREPARE, after the SQLite commit).
- **Not proven:** that nothing else runs as the writer UID (no OS policy); that the anchor object
  passed in is honest (in-process discipline only); anything about joint rollback (NR-01).
- `serve()` HOLDs without an anchor object, and there is no production anchor: the v0.7.23 writer
  runs only with a research anchor, in tests.

## Adoption checks (this round)

| check | result |
|---|---|
| the eleven `eq3_*.py` modules equal `prototypes/engine_split` at `63f9510` | byte-identical (`adoption_identity.json`) |
| the adapted test checks what the prototype test checked | only paths changed (`source_diff.patch`): module and reference both in `research/`, the allowlist file renamed, the full-tree closure no longer merges two directories |
| hand mutants | 25 of 25 killed on the research copy (`mutants.json`) |
| full regression, 13 groups | 462/462 as root, 0 skips; 462 as UID 65534 with the 5 root-only tests skipped |
| inherited files | every v0.7.22 file listed unchanged by `MANIFEST_V0723.sha256` (checked by `tools/verify_provenance.py`) |
| legacy entry still red | 5 violations, equal to the recorded baseline of 2026-11-18 |

## Review of the provenance checker before publication (2026-12-08)

A second pass in this channel (an independent subagent given the code, not the conclusions; still
the same channel, not the external review) attacked `tools/verify_provenance.py` as changed for
ADR-005. Every finding was first written as a failing test (red on the reviewed code), then fixed.

| finding | severity | effect on the reviewed code | now |
|---|---|---|---|
| symlinked directory in the record | P1 | `rglob` does not descend into it: a package planted as `research/x -> /elsewhere` was invisible | every symlink fails (`record_files`, `os.walk` without following links) |
| any file under `__pycache__` exempt | P1 | an unchecked-hash pyc (PEP 552) runs instead of its verified source; any other file there passed too | only `*.pyc`, not unchecked-hash, not tracked by git; nothing else, no subdirectories |
| unreadable directory | P1 | `rglob` swallows the `OSError`; its files were never looked at | fails (`cannot read`) |
| aliased path spellings | P2 | `research//x.py` and `research/./x.py` were accepted as a second spelling of a file | only the normal form is accepted |
| native manifest path | P2 | symlink, a path outside `evidence/manifests/` or a file already in the record were accepted | refused (regular file in `evidence/manifests/`, not part of the record) |
| file names with line separators | P2 | `\u2028`, `\x85` or `\n` in a name broke the manifest line format | the walk and the snapshot fail on them |
| `--snapshot` overwrote files | P2 | an existing file (a pinned manifest, a report) could be replaced | refuses an existing target and any target outside `evidence/manifests/` |
| `REPORTED_IN` unchecked | P3 | a group name missing from `GROUPS` went unnoticed | tested |
| wording of ADR-005 and the docstring | P3 | claimed checks for rules that only reviewers can check | corrected: items 2 and 5 are conventions, item 4 lists exactly what fails |

The manifest `MANIFEST_V0723.sha256` was re-created after these fixes (the version was not yet
published); no file of v0.7.22 and none of the adopted `eq3_*.py` modules changed. A run as
UID 65534 on a copy owned by another user still reads the git index (`safe.directory` for the
root only) and rejects a tracked pyc.

## Positive blind spots (looked for, not found, with the limit of the search)

- The new modules do not change any v0.7.22 test result: the 12 inherited groups pass with their
  reported counts (430) on the tree that contains them.
- No inherited module imports an `eq3_` module (closure of `anchored_writer_v0715` unchanged).
- The search was static (AST closure) plus one PEP 578 run; `exec`/`eval` of source text and
  C extensions are outside both (tool contract).

## Open / production P0

Unchanged from v0.7.22 except for the note on `legacy_bypass_elimination`: OS policy for the
writer UID (ADR-003 item 3, PR #5), independent operated witnesses and the witnessed floor (P0-3,
ADR-004, PR #6), patched and attested SQLite runtime (P0-4; CI builds 3.54.1, 3.54.2 not released),
observer, fencing and recovery (P0-5), KMS and encryption at rest (P0-6), power-loss lab, privacy
review, independent security review.

## Provenance

`evidence/manifests/MANIFEST_V0723.sha256` lists every file of the record (research, reports,
evidence) at this version; its SHA-256 and entry count are pinned in `tools/verify_provenance.py`
(ADR-005). It is unsigned and produced in this channel (NR-08 unchanged). A review bundle of the
same tree goes to the external review channel (007acc2) as a copy outside this repository.
