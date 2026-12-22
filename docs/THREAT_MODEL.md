# Threat model and explicit non-protections

This is a summary of what the audits say Equal3 does **not** protect against. It is not a new
threat analysis; every row cites its source in [`reports/audits/`](../reports/audits/). An
independent threat model is itself an open gate (G6).

## Assumed environment of the research code

- One Linux host, trusted filesystem, synthetic data only (`state_store.py` docstring:
  "Single host, trusted filesystem"; all reports: synthetic data).
- Cooperative callers: the guarded facade only helps if **all** writers use it
  (`guarded_store.py` docstring, v0.7.3 audit G-01).
- The witness and its key are *supposed* to live in an independent, non-rollbackable trust
  domain; the local implementations only demonstrate the protocol (`witness.py`,
  `guarded_store.py` docstrings).

## Negative results register (v0.7.21 overall audit, §3)

| No. | Finding / attack | Consequence | Status (v0.7.21) |
|---|---|---|---|
| NR-01 | store, anchor and commit witness are rolled back together | any older valid position is accepted again | P0 open (2026-12-03 prototype outside the research rounds: a witnessed floor holds on it, also against replayed cosignatures, assuming correct clocks (NR-09) and witnesses that timestamp atomically with their state (tlog-cosignature; the lab witness did not until 2026-12-07), [ADR-004](ADR-004_witnessed-floor.md)) |
| NR-02 | directly importable legacy writer/coordinator paths | witness gate can be bypassed | P0 open |
| NR-03 | signed commit observation is only point-in-time | later DB rollback / TOCTOU possible | P0 open |
| NR-04 | evidence that expired before the CAS | commit floor advanced after the deadline | fixed locally in v0.7.21 |
| NR-05 | witness service and writer on the same UID/host | joint key/data theft | P0 open |
| NR-06 | unattested SQLite 3.46.1 runtime | WAL reset and other old-version problems | P0 open |
| NR-07 | HMAC/audit chains are O(n) | DoS/scaling risk at 10k/100k history | P1 open |
| NR-08 | SHA-256 manifest not independently signed | no supply-chain provenance | P0 open |
| NR-09 | system clock locally manipulable | deadlines abusable despite the check | P0 open |
| NR-10 | DB/logs may disclose request metadata | Swiss FADP and privacy by default not evidenced | P1 open |
| NR-11 | RFC 9162 alone is no complete fork-detection protocol | split view without gossip/monitors | P0 open |
| NR-12 | no real power-loss/fsync fault, no ENOSPC | commit durability unproven | P0 open |

## Additional limits stated by the v0.7.22 re-audit

The request-lineage check of v0.7.22 "does not protect against a joint rollback of all three
databases, compromised keys, a compromised witness, a later fork of the HMAC chain or concurrent
cross-service TOCTOU. Neither Merkle consistency proofs nor independent reviewers were
implemented." (`AUDIT_V0722.md`, translated.) The bundle README adds: no protection against
same-key forgery, time/source compromise, or bypass through legacy API/imports.

## v0.7.23 (2026-12-08, self-audit)

NR-02 stays open, narrowed: the v0.7.23 writer entry point `eq3_writer_service` does not reach the
legacy API (import closure clean, no baseline), its commit is bound to the anchor's PREPARED
intent, and a build from `research/DISTRIBUTION_V0723.txt` cannot import legacy modules. The
legacy modules stay in the research tree, and without an OS policy for the writer UID (ADR-003
item 3) other code running as that UID can still use them. NR-01, NR-05 and the rest are
unchanged (`reports/audits/AUDIT_V0723.md`).

## v0.7.24 (2026-12-22, self-audit)

- **NR-01** stays open, narrowed: the v0.7.24 writer holds after a joint rollback of store, anchor and
  keys. This needs a quorum of honest, reachable witnesses in another trust domain; the lab's run on
  the same host.
- **NR-02** stays open, narrowed: `serve()` refuses to start without the OS policy, and a process with
  the writer's UID and its own copy of the legacy API is refused on every tested route. It can still
  signal the writer and set its resource limits (availability).
- **NR-09** gains weight: the floor needs the writer's clock right to within `max_skew`. A clock set
  back together with the state before the start lets recorded cosignatures count again.
- **New trust in the relays:** none for integrity; one relay can withhold the answers of one witness.
- Everything else is unchanged (`reports/audits/AUDIT_V0724.md`).

## Earlier register (2026-10-17, historical)

The first overall audit (`EQUAL3_GESAMTAUDIT_2026-10-17.md`) listed EQ-P0-01 plaintext
snapshots/backups, EQ-P0-02 missing independently enforced monotonic anchor, EQ-P0-03 no VFS
torn-sector simulation, EQ-P0-04 no coverage-guided fuzzing or external pen-test, EQ-P0-05 no key
lifecycle/rotation/revocation, EQ-P1-06 orphan plaintext backup temp files, EQ-P1-07 encoder
cost vs. bit savings, EQ-P1-08 unlimited receipt growth and actor metadata, EQ-P1-09 single BLOB
up to 8 MiB, EQ-P2-10 pixel codecs not implemented. Later rounds addressed parts of EQ-P0-05
(rotation research) and EQ-P0-02 (witness research) without closing them.

## Explicitly out of scope of every round

- Production data, personal data, health data (all rounds: synthetic data only).
- Root / same-UID attackers, host compromise, NFS, path TOCTOU (v0.7.3 audit G-07).
  2026-12-03, outside the research rounds: a lab measured the same-UID case for the ADR-003
  candidate ([prototypes/writer_os_policy](../prototypes/writer_os_policy/README.md)).
  - Under the research fixture a same-UID process commits without an anchor intent.
  - Under a root `0700` boundary with a private mount namespace, a writer that is non-dumpable
    from `execve` and a root-bound socket, it cannot reach the state or impersonate the writer,
    also when it races the writer's start; it can still signal the writer.
  - Root and host compromise stay out of scope.
- Physical power loss, torn sectors, untrusted SQLite files, independent external attestation
  (v0.7.3 audit NR-04).
- Confidentiality at rest: store, WAL/journal, snapshots and backups are plaintext
  (EQ-P0-01; v0.7.22 open P0 "encryption including backups and journals").

## Test keys

All keys in the repository are synthetic (see README, "Test material"). Ed25519 keys are generated
at test run time; HMAC keys are fixed byte strings such as `b'K'*32`. None protect anything.
