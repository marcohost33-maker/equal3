# ADR-005: Research versions produced in this repository (native versions), starting with v0.7.23

- Status: **accepted for v0.7.23** (2026-12-08), applied to v0.7.24 (2026-12-22). Release decision unchanged: **NO-GO**.
- Context: CONTRIBUTING rule 1 ("imported files are never edited in place; a research change becomes
  a new version with its own manifest, evidence and audit, added next to the existing ones"),
  ADR-002/003/004 (each defers adoption to such a round), [ADR-001](ADR-001_research-publication-without-release.md).

## Context

Up to v0.7.22 every research version came from outside this repository: the research channel
produced a ZIP bundle with its own `MANIFEST_V07xx.sha256`, and the repository imported the bundle
byte for byte (`evidence/manifests/PATH_MAPPING.tsv`, `tools/verify_provenance.py`). Since then all
work has happened here, as prototypes next to the research tree: the RFC 9162 log (ADR-002), the
engine split (ADR-003), the witness lab and the witnessed floor (ADR-004). None of it is part of a
research version, and the rule above says how it can become one, but not what such a version is
when no bundle exists.

## Decision

1. **A native version is a snapshot of the whole research record.** Its manifest,
   `evidence/manifests/MANIFEST_V07xx.sha256` (`sha256sum` format, repository paths), lists every file
   under `research/`, `reports/` and `evidence/` at the time of the version, except the repository
   notes (`evidence/README.md`, `reports/README.md`), the path mapping, `__pycache__` and the manifest
   itself. This matches the bundles, whose manifests also listed every file they carried.
   `python tools/verify_provenance.py --snapshot <path>` writes it; it refuses a path outside
   `evidence/manifests/` and never overwrites an existing file. The checker enforces the same
   location for every pinned native manifest, and the manifest must be a regular file that is not
   already part of the record.
2. **Pinned in the checker.** `tools/verify_provenance.py` carries, per native version, the manifest
   path, its SHA-256 and the number of entries (`NATIVE_VERSIONS`, oldest first). A row is never
   edited once the version is published; a correction is a new version. This is a rule for
   reviewers, not something the checker can see: whoever edits the pin and the files together
   passes the check (see Consequences, *Same channel*).
3. **Inheritance is checked.** Each native version must list every file of the versions before it
   (the v0.7.22 import, earlier native versions and their manifests) with an unchanged hash.
   Dropping or changing an inherited file fails the check. Imported files stay byte-identical,
   so rule 1 still holds for them.
4. **New files are new names.** A native version adds files; it never edits an inherited one.
   Changed behaviour gets a new module (as the research rounds did: `anchored_writer_v0715.py`
   next to `writer_service_v0714.py`). A later edit of a listed file fails on its hash; a file in
   the record that is neither mapped, listed by a native manifest nor one of the repository notes
   fails as unmapped. The walk over the record skips nothing silently: a symlink (to a file or a
   directory), any other non-regular entry, a directory that cannot be read and a file name the
   manifest format cannot carry fail. `__pycache__` may hold only `*.pyc` files that are neither
   unchecked-hash (PEP 552, loaded without the source) nor tracked by git. Manifest paths must be
   in normal form, so one file cannot be listed under two spellings.
5. **Every native version carries the same reports as a bundle did** (a rule for reviewers; the
   checker verifies only that the files listed are unchanged, not that these exist):
   `reports/readmes/README_V07xx.md`,
   `reports/audits/AUDIT_V07xx.md`, `reports/roadmaps/ROADMAP_V07xx.md`,
   `reports/release-gates/RELEASE_GATES_V07xx.json` and `evidence/v0.7.xx/`. The audit says who wrote
   it. An audit written in the same channel as the code is a self-audit and says so; it does not
   replace the review outside this channel that ADR-003 and ADR-004 require.
6. **Test groups.** A new test module joins `tools/run_test_groups.py` as a group whose reported
   count comes from that version's README (`REPORTED_IN`).

## Consequences

- The repository can now publish research versions without a bundle, and every version stays
  verifiable against a pinned list.
- **Same channel.** A native manifest is produced by the same channel as the code it lists.
  It detects drift and later edits, nothing more; authenticity needs a signature or an external
  copy (finding NR-08, unchanged). The review bundle placed in 007acc2 for the external review is
  such a copy, outside this repository.
- **Stacked work waits.** Work that changes only `prototypes/` (the OS-policy lab of PR #5 and the
  witnessed floor of PR #6, both merged after v0.7.23 was built) does not touch the record; it
  becomes part of a later native version (v0.7.24).
- The prototypes stay in `prototypes/` as the history of each decision; their tests keep running
  in CI. A native version copies what it adopts and records the byte identity at adoption time.

## Rejected alternatives

- **Building a ZIP bundle and importing it like v0.7.22.** It would reproduce the old process
  without adding anything: the same channel would produce the bundle and the import.
- **Versioned subdirectories (`research/v0723/`).** The research modules import each other flat
  (`import state_store`), and the test runner runs them in one directory. A subdirectory would
  need a second copy of every inherited module.
- **Editing the v0.7.22 mapping.** The mapping translates bundle paths; a native file has no bundle
  path, and mixing both would blur which files came from outside.
