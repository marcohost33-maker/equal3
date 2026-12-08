# 2026-12-07: Codex review of PR #6 at `4bfcfa8` (witnessed floor, ADR-004), reproduced and fixed

Subject: the three findings of the Codex review of `4bfcfa8` (PR #6, another model family than the
code's author). Each was reproduced on `4bfcfa8` before anything was changed; the fixes are in
`prototypes/witness_lab/` and `prototypes/witnessed_floor/`. No file under `research/` changed;
`tools/verify_provenance.py` passes (405 files). Release decision: **NO-GO**; no gate closed.

Environment: Linux container (kernel 6.18), Python 3.13.18, OpenSSL 3.5.9, cryptography 50.0.1 and,
in a venv from `tools/requirements-ci.lock`, the locked 46.0.4. All keys and the TLS test
certificate are synthetic.

## Findings, before and after

`repro_codex_findings.py` runs all three on any checkout and asserts nothing, so the same script
gives the before and after lines (`repro_before_4bfcfa8.log`, `repro_after.log`).

| | finding (Codex) | `4bfcfa8` | after |
|---|---|---|---|
| C1, P1 | The lab witness takes the cosignature timestamp after its COMMIT. A request paused there cosigns an older checkpoint with a time after a newer round's release wait. | Four witnesses paused before their timestamp for `old`; another process witnessed and released `new` meanwhile. The delayed answers, replayed to a fresh process rolled back to `old`: `WITNESSED`, four `CONFIRMED`. | The witness signs inside its `BEGIN IMMEDIATE` transaction, the monitoring GET under the same lock. `new` waits until the four have signed; the replay is `UNWITNESSED_HOLD`, four `STALE`. |
| C2, P2 | A 409 body of 5000 digits raises `ValueError` (CPython's int conversion limit) past the parser and aborts the round. | `ValueError`, no result, although three honest witnesses confirmed. | `note.parse_decimal` checks the length (19 digits) first: w4 `REFUSED`, the round `WITNESSED` with 3. |
| C3, P2 | With `Connection: close`, http.client moves the socket to the response and clears `conn.sock`; the deadline timer finds nothing to shut down. | Body dripping one byte per 0.1 s, deadline 0.3 s: `TimeoutError` after 4.01 s (HTTP/1.1 with `Connection: close`, and HTTP/1.0 close-delimited). Control with keep-alive: 0.30 s. | The transport opens the connection itself and holds every socket of the request (TLS included): 0.30 s in all three cases. |

C1 is the one that touches the floor's argument. The release wait relies on what tlog-cosignature
says a cosignature means: "as of the specified time, this is the largest consistent tree the
cosigner has observed". The lab witness broke that under concurrency; the floor cannot see it from
outside. So the fix is in the witness, and the floor's documents (docstring, README, ADR-004 item 5,
threat model NR-01) now name the property as part of the trust base: witnesses must take the
timestamp atomically with their state.

## Tests and mutants

| file | content | result |
|---|---|---|
| `test_witnessed_floor_root.log` | `python -B -W error::ResourceWarning -m unittest -v prototypes/witnessed_floor/test_witnessed_floor.py`, root, cryptography 50.0.1 | 52 OK |
| `test_witnessed_floor_root_crypto4604.log` | the same with the locked cryptography 46.0.4 | 52 OK |
| `test_witnessed_floor_uid65534.log` | the same as UID 65534 (`setpriv --reuid=65534 --regid=65534 --clear-groups`) | 52 OK |
| `test_witness_lab_root.log`, `_crypto4604.log`, `_uid65534.log` | `prototypes/witness_lab/test_witness_lab.py`, the same three ways | 43 OK each |
| `test_engine_split_root.log`, `_uid65534.log` | the candidate, unchanged | 33 OK; 33 OK, 1 skipped (root-only) |
| `mutants_witnessed_floor.json`, `.log` | `prototypes/witnessed_floor/mutate_witnessed_floor.py`; the unmutated copy passes first | 50 of 50 killed (W46 to W50 new) |

New tests:
- `Protocol.test_a_cosignature_delayed_past_a_newer_round_does_not_count` (C1, end to end, the
  same scenario as the repro).
- `Protocol.test_no_answer_of_one_witness_aborts_the_round` (C2 and its neighbours: 13 bodies under
  6 statuses, also served as the witness's checkpoint).
- `HttpDeadline`: `Connection: close` and close-delimited bodies (C3), a TLS body behind a synthetic
  self-signed certificate, and the TLS handshake.
- Witness lab: `test_cosignature_time_is_taken_before_a_larger_checkpoint_can_be_persisted`
  (add-checkpoint and monitoring GET), and `test_strict_parsing` with 5000 and 20 digits and 2^63.

Each new test was red on the code it guards, by a mutant that restores that code:

| mutant | restores | killed by |
|---|---|---|
| W46 | lab witness signs after COMMIT (`4bfcfa8`) | the C1 end-to-end test |
| W47 | decimal converted before the length check (`4bfcfa8`) | the C2 sweep, `test_request_and_409_formats` |
| W48 | no socket held | every dripping-body test |
| W49 | TLS socket not held | the TLS body test |
| W50 | the timer cuts only `conn.sock` (`4bfcfa8`) | the `Connection: close` and TLS body tests; the keep-alive test still passes |

W46 and W47 change files in `prototypes/witness_lab/`, which the mutation script now copies
instead of linking, so a mutant never touches the checkout.

Witness lab, by hand against a copy (the lab has no mutation script): cosignature after COMMIT;
monitoring GET read outside a transaction; the GET under `BEGIN` instead of `BEGIN IMMEDIATE`;
decimal converted before the length check. All four are killed. The `BEGIN` one is worth noting:
the larger request then takes its time inside its own transaction and commits only after the GET,
so the GET's cosignature on 10 carries 300 and the one on 20 carries 200. The floor's argument would
survive that order (the GET's signature exists before the larger answer leaves), but the spec's
statement would not; the test checks the spec.

## Negative results and corrections

- **The TLS handshake was not an open window.** The handshake test passes on `4bfcfa8` too:
  CPython bounds one `do_handshake()` call by the socket timeout. It stays as a guard and is not
  counted as a regression test; the TLS body test is.
- **Still bounded only per address:** name resolution and the TCP connect run before a socket
  exists, so the deadline cannot cut them; the socket timeout bounds each address.
- **The floor cannot verify C1's property.** A witness implementation that timestamps outside its
  lock is indistinguishable from an honest one until a delayed answer is replayed. Choosing and
  reviewing witnesses (operated in other administrative domains, P0-3) has to include it.
- **Benchmark not re-run.** The changes are in the witness's lock scope and the HTTP transport;
  the benchmark uses in-process witnesses without HTTP. The 2026-12-03 numbers are not updated.

## Review of the fix

- Codex reviewed `970e942` on 2026-12-07 (13:27Z to 13:30Z): no major issues.
- An independent cross-check in a separate local session, with its own reproductions and four own
  regression tests (python:3.13-slim, cryptography from the hash lock), confirmed all three findings
  on `4bfcfa8` and none on `970e942`; its tests fail when reverted to `4bfcfa8`. It also noted
  that tlog-witness does not explicitly require the timestamp to be taken under the witness's
  lock. Correct: the requirement follows from tlog-cosignature's statement, and for third-party
  witnesses it is a trust assumption (README and ADR-004 now say so).
- The 007acc2 cross-family round (order of 2026-12-03) is still open; the bundle of `970e942` is in
  Drive.

Reproduce from the repository root:

```sh
python -B verification/2026-12-07_codex-review-pr6/repro_codex_findings.py
python -B -W error::ResourceWarning -m unittest -v prototypes/witnessed_floor/test_witnessed_floor.py
python -B -W error::ResourceWarning -m unittest -v prototypes/witness_lab/test_witness_lab.py
python prototypes/witnessed_floor/mutate_witnessed_floor.py OUT.json
```
