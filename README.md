# Equal3 — research prototype for authenticated local state with external witnesses

![status](https://img.shields.io/badge/status-research%20%E2%80%94%20NO--GO-red)
![version](https://img.shields.io/badge/version-0.7.24--research-lightgrey)
![license](https://img.shields.io/badge/license-Apache--2.0-blue)
![platform](https://img.shields.io/badge/platform-Linux%20%2F%20POSIX%20only-lightgrey)

> [!CAUTION]
> **Research only. Release decision: NO-GO. Not for production, not a security product.**
> Every audit round from v0.7.3 to v0.7.24 ended in NO-GO; the earlier lines were retrospectively
> classified as research only (see [docs/AUDIT_HISTORY.md](docs/AUDIT_HISTORY.md)).
> Open P0 items in v0.7.22 (from `reports/audits/AUDIT_V0722.md`, shortened):
> a truly independent, monotonic multi-host trust domain; the direct import/legacy bypass;
> unpatched SQLite 3.46.1 and its provenance; key KMS/HSM/rotation; commit/observer fencing
> and recovery; physical power-loss/ENOSPC/VFS tests; tamper-evident transparency-log
> consistency proofs; encryption including backups and journals; Swiss FADP (DSG) data
> inventory/retention/DPIA; an independent penetration test.
> The v0.7.22 audit did **not** complete the full suite (the multi-process `anchor_wire` group did
> not finish in the audit environment). A later Linux re-run on 2026-10-27 passed 430/430 as root
> from a byte-identical reconstruction of the bundle ([verification/2026-10-27_linux](verification/2026-10-27_linux/README.md)).
> That re-run comes from this repository's maintenance channel, not from an independent review,
> and it does not touch any open P0 item.
> **v0.7.23 (2026-12-08)** is the first research version produced in this repository
> ([ADR-005](docs/ADR-005_native-research-versions.md)): it adopts the engine split of ADR-003
> (items 1, 2 and 4) into `research/`. Its audit is a self-audit; the external review is open, and
> no P0 gate closes ([reports/readmes/README_V0723.md](reports/readmes/README_V0723.md)).
> **v0.7.24 (2026-12-22)** adds the OS policy for the writer (item 3) and the witnessed floor
> ([ADR-004](docs/ADR-004_witnessed-floor.md)). In the lab its writer holds after a joint rollback of
> all local components. The witnesses are lab processes on the same host, the audit is a self-audit,
> and **no P0 gate closes** ([reports/readmes/README_V0724.md](reports/readmes/README_V0724.md)).

Equal3 (also written `===` in the sources) is a line of research code that started with
questions about minimal information ("how many bits does a state change really need?") and
grew into a study of **how a single host can prove that its local state was not rolled back**.
The finding repeated in every round: local mechanisms alone do not detect a joint rollback of all
local components (finding NR-01). v0.7.24 detects it in the lab with the help of external witnesses;
witnesses that someone else operates, and so an independent trust domain, remain open.
This repository publishes the code, the tests, the per-round audits and the self-reported
evidence so that this result, and the techniques built along the way, can be inspected.

## What is in it — four layers

1. **Information minimisation (v0.1–v0.5).** A bounded, chunked, lossless state codec
   (`research/equal3.py`: RAW, ZLIB, XOR+ZLIB, SAME and SPARSE chunk modes, optional
   HMAC-SHA256 authentication), empirical entropy estimators (`research/info_theory.py`) and an
   educational one-instruction SUBLEQ machine with German step explanations
   (`research/minimalmaschine.py`).
2. **Authenticated state store (v0.6–v0.7.13).** `research/state_store.py`: SQLite store with
   version compare-and-swap, HMAC-chained receipts per request, authenticated reads and genesis
   binding; WAL mode or, since v0.7.13, `journal_mode=DELETE` with `synchronous=EXTRA`.
3. **Trust domain around the store (v0.7.2–v0.7.22).** External witness (`witness.py`), a
   guarded write facade (`guarded_store.py`), a two-phase anchor protocol with explicit HOLD
   verdicts (`anchor_protocol.py`), a sealed anchor service over AF_UNIX (`anchor_wire.py`),
   a separate-UID writer service (`writer_service_v0714.py`), a coordinated anchored writer
   (`anchored_writer_v0715.py`), signed commit observations and attester trust binding
   (`commit_evidence_v0716.py`), root-authorised rotation (`trust_rotation_v0718.py`), a live signed
   epoch witness (`external_epoch_witness_v0719.py`) and a signed commit-witness floor with
   post-lock expiry check and request-lineage binding (`external_commit_witness_v0720.py`,
   changed in v0.7.21 and v0.7.22).
4. **One hardened writer (v0.7.23–v0.7.24).** An engine without public mutators, a writer that starts
   only under an operating-system policy (`os_hardening_v0724.py`, `eq3-writer.service`) and answers
   only while a quorum of witnesses cosigns its history (`witness_floor_v0724.py`).

## Version lineage

Test counts and findings are quoted from the audit of each round (self-reported; not re-run here
unless stated in [Local verification](#local-verification-of-this-import)).

| Version | Tests (reported) | Core idea | Main limit found | Verdict |
|---|---:|---|---|---|
| pre-history | – | Bit / minimal language (Brainfuck, SUBLEQ, ASCII) | one instruction type is not one bit | research |
| pre-history | – | Shannon / pixel (RGB24, entropy, context) | 24 bpp is representation size, not residual information | research |
| v0.1–v0.4 | – | Full, XOR, SAME, Sparse, Hash | a hash is no authenticator | research |
| v0.5 | – | blocks, HMAC, minimal machine, entropy | `tracemalloc` is not RSS | research |
| v0.6 | – | SQLite WAL FULL, version CAS, receipt | transaction boundary is a single SQLite DB | research |
| v0.7 | – | optimistic decoding, process-abort gates | 7 process aborts are not power-loss tests | research |
| v0.7.1 | – | verified online backup, SQLITE_FULL, WAL checkpoint | quota SQLITE_FULL is not OS ENOSPC | research |
| v0.7.2 | 77 | external witness prototype, 7 child-process abort points | joint rollback of DB + witness is not detected | research |
| v0.7.3 | 96 | GuardedStore, witness, receipts | historical receipt metadata not authenticated | NO-GO |
| v0.7.4 | 113 | HMAC receipt chain, consistent snapshots | only a local key; no external anchor | NO-GO |
| v0.7.5 | 139 | prepare/HOLD/review protocol | volatile in-process CAS test anchor | NO-GO |
| v0.7.6 | 167 | Unix-socket anchor daemon, SQLite durability | one UID, one failure domain | NO-GO |
| v0.7.7 | 176 | anchor HMAC seal, SQLite WAL policy | ledger metadata missing from the seal | NO-GO |
| v0.7.8 | 190 | authenticated historical audit rows | O(n) audit, hard limit 100k | NO-GO |
| v0.7.9 | 206 | DELETE/EXTRA anchor, UID socket test | state store still WAL; multi-host not attested | NO-GO |
| v0.7.10 | 219 | history-authenticated receipt/replay paths | O(n) replay cost | NO-GO |
| v0.7.11 | 240 | signed SQLite runtime approval, offline builder | no patched build actually deployed | NO-GO |
| v0.7.12 | 250 | authenticated `read`, genesis binding | O(n) read cost | NO-GO |
| v0.7.13 | 265 | optional DELETE/EXTRA state store | no automatically safe migration | NO-GO |
| v0.7.14 | 286 (groups) | separate-UID writer | old research API bypasses the anchor | NO-GO |
| v0.7.15 | 309 (groups) | coordinator writer → anchor | joint rollback still possible | NO-GO |
| v0.7.16 | 333 (groups) | separately signed post-commit observation | post-observation TOCTOU; no independent time | NO-GO |
| v0.7.17 | 347 (groups) | attester key/deployment persistently bound | seal key and DB rollback together | NO-GO |
| v0.7.18 | 375 (groups) | root-authorised rotation, monotone epoch | minimum epoch only local or caller-supplied | NO-GO |
| v0.7.19 | 401 (groups) | live signed epoch witness | no commit floor; shared rollback domain | NO-GO |
| v0.7.20 | 425 (groups) | signed commit floor, post-final signature | legacy bypass, witness rollback, observer window | NO-GO |
| v0.7.21 | 427 (groups) | expiry re-checked after the SQLite write lock | all P0 items external and open | NO-GO |
| v0.7.22 | 29 focused | witness floor bound to the committing `request_id` | full suite incomplete (`anchor_wire` timeout) | NO-GO |
| v0.7.23 | 462 (13 groups) | engine split adopted: writer entry without legacy write API or import cycle, commit bound to the anchor intent, allowlist build | OS policy for the writer UID not adopted; no independent anchor; self-audit only | NO-GO |
| **v0.7.24** | **740 (16 groups)** | OS policy and witnessed floor in one writer: joint rollback held in the lab, same-UID process refused | witnesses and anchor not independent; clocks trusted; no recovery procedure; self-audit only | **NO-GO** |

Sources: v0.1–v0.7.2 from `reports/audits/EQUAL3_GESAMTAUDIT_2026-10-17.md` and
`reports/transfer/EQUAL3_LEARNING_TRANSFER_2026-10-17.md`; v0.7.3–v0.7.21 from the timeline table in
`reports/audits/AUDIT_GESAMT_V0721_2026-10-25.md`; v0.7.22 from `reports/audits/AUDIT_V0722.md`;
v0.7.23 and v0.7.24 from `reports/audits/AUDIT_V0723.md` and `AUDIT_V0724.md` (written in this
repository, self-audits).
"(groups)" means the count is the sum of separately run test groups, not one monolithic run.

## Quickstart

Linux (or another POSIX system with `AF_UNIX`, `SO_PEERCRED`, `fcntl`) and Python 3.13 are
required. On Windows most test modules fail at import, because `anchor_wire.py` needs
`socketserver.UnixStreamServer`.

```sh
git clone https://github.com/marcohost33-maker/equal3.git
cd equal3
python3.13 -m venv .venv && . .venv/bin/activate
pip install -r research/REQUIREMENTS_RESEARCH_GATE.txt   # cryptography==46.0.4
# (CI installs the same pin hash-locked: pip install --require-hashes --only-binary :all: -r tools/requirements-ci.lock)

# 1) Check the imported v0.7.22 files and the native manifests (byte-identical, pinned)
python tools/verify_provenance.py

# 2) Run all 16 test groups with a per-group hang limit (JSON evidence optional)
python tools/run_test_groups.py --expect-total 740 --json /tmp/equal3-groups.json

# or one group by hand (run from research/, the modules import each other flat)
cd research
python -B -W error::ResourceWarning -m unittest -q \
    test_commit_request_binding_v0722 test_external_commit_witness_v0720 test_commit_floor_expiry_v0721
```

Test groups (module lists in [tools/run_test_groups.py](tools/run_test_groups.py), the single source
used by CI). The first 12 are those of the v0.7.22 audit; `engine_split` is new in
v0.7.23, the last three in v0.7.24:

| Group | Modules | Reported count |
|---|---|---:|
| witness (focused) | request binding v0722, commit witness v0720, expiry v0721 | 29 |
| equal | equal3, extensions, fault lab, guarded store, release preflight, rollback | 57 |
| store | store, v07, v071, v0710 security, v0712 integrity, v074 hardening, witness | 96 |
| runtime | runtime gate v0711, SQLite build v0711 | 21 |
| writer | writer service v0714 | 21 |
| coordinator | anchored writer v0715 | 23 |
| attester | attested commit v0716 | 24 |
| policy | attester policy v0717 | 14 |
| rotation | root rotation v0718 | 28 |
| epoch witness | external epoch witness v0719 | 26 |
| anchor base | anchor protocol, anchor v077, v078, v079 | 63 |
| anchor_wire | anchor wire (multi-process) | 28 (v0.7.21 run; did not finish in v0.7.22) |
| engine_split | engine split v0723 | 32 (v0.7.23) |
| engine_split_v0724 | engine and service, wire receipts, wire budgets | 113 (v0.7.24) |
| witnessed_floor | RFC 9162 log, witness lab, witnessed floor | 146 (v0.7.24) |
| writer_os_policy | the whole writer under the OS policy, attacked by its own UID | 19 (v0.7.24) |

The `anchor_wire` group starts helper processes and hung in the v0.7.22 audit environment. On Linux
it passed 10 of 10 repetitions in about 11 s on 2026-10-27, so CI runs it on every push and pull
request. Each group has a 300 s limit; a group over the limit is killed with its helper processes
and counts as a failure.

26 tests need root because they use separate UIDs, namespaces or root-owned files (5 up to v0.7.23, 21
in v0.7.24); without root they are skipped. CI therefore has two jobs: a normal one, where only these
26 test ids may skip, and a root job that must run all 740 with no skip. Both check every group's count
against the audit and upload their JSON evidence. The root job also runs the shipped systemd units
(`test_systemd_units_v0724`), and a further job runs the 157 mutants of v0.7.24.

Two environment limits, checked by the runner before any test starts: `TMPDIR` must be at most 73
characters (longer paths break the tests' AF_UNIX sockets), and as root the interpreter, the
research modules and `TMPDIR` must be reachable by other users (the tests drop to UID 65534).

## Local verification of this import

Recorded on 2026-10-26 when this repository was assembled (details in the commit history):

- `sha256sum -c MANIFEST_V0722.sha256` on the unpacked bundle: rc 0; `tools/verify_provenance.py`
  maps all 382 bundle files and 23 supplementary files byte-identically.
- Test groups on **Windows** (Python 3.13.13, cryptography 46.0.4): the package is POSIX-only;
  10 of 11 groups fail at import, the store group partially runs. This is a platform result, not a
  defect claim.
- Test groups on **Linux** were not run locally for the import itself. The first CI run
  (2026-10-26, commit `4435627`) passed 11 groups (402 tests, 4 of them skipped for lack of root);
  `anchor_wire` was not run.
- **2026-10-27, SQLite 3.54.1** ([verification/2026-10-27_sqlite-3.54.1](verification/2026-10-27_sqlite-3.54.1/README.md)):
  in CI, built from the official amalgamation (SHA3 pins), mapped by the test processes; 430/430 as
  root, 0 skips; the WAL-reset gate opens without override (it holds on the system SQLite).
- **2026-10-27, witness lab** ([prototypes/witness_lab](prototypes/witness_lab/README.md), P0-3 mechanism):
  C2SP signed checkpoints and tlog-witness cosigning. The lab reproduces NR-01 (a joint local rollback
  is cosigned by the restored local witness) and shows external witnesses catching it. Not operated,
  not integrated.
- **2026-11-18, import closure and cosignature freshness** (P0-2 / P0-3, tooling and lab only):
  [verification/2026-11-18_import-closure](verification/2026-11-18_import-closure/README.md). The static
  import-closure check of ADR-003 is red on the v0.7.22 tree, as intended (legacy write API reachable
  from the writer entry point, six-module import cycle), and CI pins that state. The witness lab
  client can bound the age of witness cosignatures, which stops the replay of an old, genuinely
  cosigned checkpoint once it is older than the bound. (Correction 2026-12-03: within the bound a
  replay still counts; the witnessed floor replaces the age bound, see ADR-004.) No research file
  changed; no release gate is closed.
- **2026-12-03, witnessed floor** ([prototypes/witnessed_floor](prototypes/witnessed_floor/README.md), P0-3 / NR-01, [ADR-004](docs/ADR-004_witnessed-floor.md)):
  - The ADR-003 candidate's writer answers only while a quorum of witnesses (2q > N + f) cosigns
    the checkpoint of its authenticated history.
  - A joint restore of state DB, persistent anchor and local witness is accepted by the unchanged
    candidate and held by the witnessed core, with signed evidence, also when the network replays
    recorded cosignatures right after the acknowledgement (request-bound freshness and a release
    wait, added after an independent review).
  - 52 tests, 50 of 50 mutants killed
    ([verification/2026-12-03_witnessed-floor](verification/2026-12-03_witnessed-floor/README.md),
    Codex review fixes of 2026-12-07 in
    [verification/2026-12-07_codex-review-pr6](verification/2026-12-07_codex-review-pr6/README.md)).
  - 2026-12-22: 72 tests, 61 of 61 mutants after the cross-family review R7 (issue #8): absolute
    request deadline, relays for a writer without network
    ([verification/2026-12-22_r7-findings](verification/2026-12-22_r7-findings/README.md)).
  - Lab witnesses on one machine: no gate closed.
- **2026-11-26, ADR-003 implementation candidate** ([prototypes/engine_split](prototypes/engine_split/README.md), P0-2):
  - The engine has no public mutator, and every commit is bound to the anchor's prepared intent.
  - The writer entry point `eq3_writer_service` has a clean import closure without a baseline:
    10 modules, no legacy mutator, no cycle. v0.7.15 on the same tree keeps 5 violations.
  - An allowlist build cannot import any legacy module.
  - Answers and SQLite tables equal v0.7.15 on a differential sequence.
  - Drives the persistent and attested research anchors as well.
  - The cost per SET equals v0.7.15.
  - 32 tests, 25 of 25 mutants killed
    ([verification/2026-11-26_engine-split](verification/2026-11-26_engine-split/README.md)).
  - A prototype next to the research tree: OS policy, an independent anchor and an external
    audit are open. No gate is closed.
- **2026-12-03, OS-policy lab for the writer UID** ([prototypes/writer_os_policy](prototypes/writer_os_policy/README.md), ADR-003 item 3):
  - A process with the writer's exact UID, GID and groups commits without an anchor intent under
    the research fixture.
  - Under the hardened policy every route is refused, also during the writer's start-up:
    - a root `0700` boundary with a private mount namespace (systemd `DynamicUser=`);
    - a writer that is non-dumpable from `execve` (execute-only interpreter copy);
    - a socket bound by root (socket activation);
    - `no_new_privs` (bounds a compromised writer only).
  - Each measure is needed. The systemd units run in the CI root lane.
  - A review of the first version found a start-up window and a replaceable socket; both are
    reproduced as tests and closed.
  - Signals stay open. 21 tests
    ([verification/2026-12-03_writer-os-policy](verification/2026-12-03_writer-os-policy/README.md)).
  - A lab: no research round, no gate closed.
- **2026-12-08, research v0.7.23** ([reports/readmes/README_V0723.md](reports/readmes/README_V0723.md),
  evidence in `evidence/v0.7.23/`): the eleven `eq3_*.py` modules of the engine split, byte-identical
  to the prototype at `63f9510`, are part of `research/`. 13 groups, 462/462 as root without skips,
  462 as UID 65534 with 5 root-only skips; 25 of 25 mutants killed on the research copy. The writer
  entry point `eq3_writer_service` passes the import-closure check on the research tree without a
  baseline; `anchored_writer_v0715` stays red (5). Self-audit; the external review is open.
- **2026-12-22, research v0.7.24** ([reports/readmes/README_V0724.md](reports/readmes/README_V0724.md),
  evidence in `evidence/v0.7.24/`): OS policy and witnessed floor in one writer. 16 groups, 740/740 as
  root without skips, 740 as UID 65534 with 26 root-only skips; 157 of 157 mutants killed. Two passes
  against the first form found 15 faults: 14 fixed before publication, one (availability) documented
  ([verification/2026-12-22_critical-recheck](verification/2026-12-22_critical-recheck/README.md)).
  Self-audit; the external review is open.
- **2026-10-27, history scaling** ([verification/2026-10-27_history-scaling](verification/2026-10-27_history-scaling/README.md)):
  at 100k entries an anchor operation takes about 0.9 s (HOLD one row above the cap) and an
  authenticated read about 1.7 s; proposal in [docs/ADR-002](docs/ADR-002_checkpointed-audit-log.md).
- **2026-10-27, Linux re-run** ([verification/2026-10-27_linux](verification/2026-10-27_linux/README.md)):
  flat bundle rebuilt from the mapping, `sha256sum -c MANIFEST_V0722.sha256` rc 0; all 12 groups
  **430/430 as root with 0 skips**, 430 run with 4 skipped as non-root; `anchor_wire` 10/10.
  Python 3.13.17, cryptography 46.0.4, SQLite 3.45.1. GitHub Actions reproduced 430/430 as root.
  Hang hypotheses for the audit (TMPDIR length, leftover processes, CPU starvation, sandbox time
  limit) are recorded there; the cause in the audit environment is not proven. Same maintenance
  channel, not an independent review.

## Repository structure

```text
research/            Python modules, tests, runners and benchmarks: v0.7.22 flat as shipped, plus the
                     eq3_*.py engine split (v0.7.23) and the *_v0724.py writer with its labs and units
reports/
  audits/            per-round audit reports (German/English, as written)
  readmes/           per-version READMEs from the bundle
  roadmaps/          per-version roadmaps
  release-gates/     per-version release-gate JSON (all NO_GO)
  transfer/          compliance and CodeFactory transfer notes
  misc/              environment, isolation design, test summary
evidence/
  v0.7.4-v0.7.5/ … v0.7.24/   per-version evidence folders (logs, CSV/JSON, patches)
  fresh-zip-reruns/  rerun logs of the delivered zips (from the 007acc2 knowledge folder)
  manifests/         MANIFEST_V0722.sha256 (import), MANIFEST_V0723/V0724.sha256 (native, ADR-005),
                     historical manifests, PATH_MAPPING.tsv
verification/        later re-runs and measurements of the imported tree (not part of the import)
prototypes/          design prototypes outside any research version (merkle_audit_log, witness_lab,
                     engine_split, writer_os_policy, witnessed_floor, recovery; ADR-002 to ADR-004, ADR-006)
docs/                audit history, roadmap, threat model, ADR-001 to ADR-006, path mapping
tools/               verify_provenance.py, run_test_groups.py (+ tests), requirements-ci.lock
```

The original bundle was flat. Files were moved into these folders without changing a byte; see
[docs/PATH_MAPPING.md](docs/PATH_MAPPING.md).

## Limitations (what is explicitly not protected)

Summarised in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). The most important:

- **NR-01 joint rollback.** If the state store, the anchor and the commit witness are restored
  together to an older valid set, the older position is accepted again. No local mechanism here
  prevents that. The v0.7.24 writer notices it through its witnesses, as far as those are honest,
  reachable and outside the rollback; the lab's run on the same host.
- **Legacy bypass.** Older research APIs (`StateStore.apply`, older writers) remain importable from
  the research tree and bypass the witness gate. Since v0.7.23 the writer entry point
  `eq3_writer_service` does not reach them, and a build from `research/DISTRIBUTION_V0723.txt`
  cannot import them. The v0.7.24 writer starts only under an OS policy that refused every tested
  route of a process with its own UID; without that policy such code still can use them.
- **No trusted time.** Expiry checks and the witnessed floor use the local wall clock.
- **Unsigned manifests.** SHA-256 manifests show internal consistency only, not authorship.
- **No confidentiality.** Store, journals, snapshots and backups are plaintext.
- **No hardware fault evidence.** Process-crash tests are not power-loss, torn-write or ENOSPC tests.

## Test material

All keys in this repository are synthetic test material and must never be used productively:
fixed HMAC test keys such as `b'K'*32` or `b'Test-only shared secret 32+ bytes - change before
deployment!'`, and Ed25519 keys generated at test run time. No private key files are included.

## Provenance and authorship

Equal3 is research by **Coworker Research / Coworkerz**. The code, tests, evidence and audit
reports of v0.7.3–v0.7.22 were produced in iterative research rounds in the 007acc2 cross-family
review channel, whose assignment files are addressed to GPT-6 ("GPT-6-Sol"), a model family
different from the one that assembled this repository. The Equal3 files themselves do not name
the model.
The audit reports call themselves independent re-audits, but they were produced in the same
channel; **no external third-party security review has been performed** (it is an open P0 item in
every round). This repository was assembled from those artefacts with Claude Code; the research
content up to v0.7.22 was not changed. v0.7.23 and v0.7.24 were produced in this repository with
Claude Code, by Coworker Research, and their audits are self-audits.

## Citation

See [CITATION.cff](CITATION.cff). Please cite the version and state the NO-GO status.

## License

Apache License 2.0, see [LICENSE](LICENSE).

---

## Kurzfassung (Deutsch)

Equal3 ist ein **Forschungsstand mit Freigabeentscheid NO-GO** — nicht für Produktion, kein
Sicherheitsprodukt. Der Code untersucht, wie ein einzelner Host beweisen könnte, dass sein lokaler
Zustand nicht zurückgesetzt wurde: Informationsminimierung (Bit/Shannon/Delta), ein
authentifizierter Zustandsspeicher (SQLite, CAS, HMAC-Quittungen) und eine Vertrauensdomäne aus
externem Zeugen, attestiertem Writer, Rotation, Commit-Floor und Request-Lineage. Das zentrale
Ergebnis jeder Runde: Ein gemeinsamer Rollback aller lokalen Komponenten wird nicht erkannt (NR-01).
Im v0.7.22-Audit wurde die vollständige Testsuite nicht abgeschlossen. Eine spätere Linux-Nachfahrt
am 2026-10-27 aus dem byte-identisch rekonstruierten Bundle ergab als root 430/430 ohne Skip, und
`anchor_wire` lief 10 von 10 Mal durch. Sie stammt aus demselben Wartungskanal, ist also keine
unabhängige Prüfung. Seither laufen `anchor_wire` und eine root-Lane in jeder CI. Alle Audits liegen im Original unter `reports/audits/`.
v0.7.23 (2026-12-08) ist die erste Forschungsversion aus diesem Repository: Sie übernimmt den
Engine-Split (ADR-003, Punkte 1, 2 und 4) in `research/`, 462 Tests in 13 Gruppen. Ihr Audit ist
eine Selbstprüfung; die externe Prüfung steht aus, und kein P0-Gate ist geschlossen.
v0.7.24 (2026-12-22) ergänzt die Betriebssystem-Regeln für den Schreiber und den Abgleich mit externen
Zeugen: Der Schreiber antwortet nur, solange genügend Zeugen genau seinen Verlauf gegenzeichnen. Im
Labor fällt der gemeinsame Rollback damit auf (740 Tests in 16 Gruppen). Die Zeugen laufen dort aber auf
demselben Rechner, und die Uhr muss stimmen. Auch hier: Selbstprüfung, kein P0-Gate geschlossen, NO-GO.
