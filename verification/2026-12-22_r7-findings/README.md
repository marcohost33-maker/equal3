# 2026-12-22: cross-family review R7 (issue #8), reproduced, widened and fixed in the prototypes

Subject: the two findings of the cross-family review of `main` (another model family than the code's
author, 2026-12-08, issue #8), checked against `ed31806`. The fixes are in `prototypes/`. No file
under `research/`, `reports/` or `evidence/` changed. Release decision: **NO-GO**; no gate closed.

Environment: Linux container (kernel 6.18), root, Python 3.13.18, SQLite 3.45.1 (system library),
cryptography 46.0.4 (`tools/requirements-ci.lock`). All keys and certificates are synthetic.

## Findings, before and after

| | finding | `ed31806` | after |
|---|---|---|---|
| EQ3-R7-01, P1 | The RPC client takes any JSON object with a boolean `ok` as the answer. | Confirmed, and wider than reported: 102 failing cases. Also accepted: a STATUS receipt for a SET, a receipt of another request or target, `1e999` (parses to infinity), duplicate keys, UTF-16, unknown fields. An error after the commit came back as an ordinary HOLD. | `check_reply`: closed reply forms bound to the request; strict JSON; deadline checked after the last read and after the check. What fails after a SET was sent is `OutcomeUnknown`. |
| EQ3-R7-02, P2 | The witness request deadline can be exceeded. | Confirmed: 14 failing cases. The two parts R7 left as a residual risk are included: a hanging name lookup, and several addresses that each get the full timeout. | One absolute deadline over lookup, connect, TLS, request and reply; late replies are dropped even if the timer thread fires late; timeouts validated. |
| own finding | The OS policy of ADR-003 item 3 and the witnessed floor of ADR-004 do not work together: `eq3-writer.service` has `PrivateNetwork=yes` and AF_UNIX only, the floor speaks TCP. Combined, the writer would hold forever. No document said so. | Shown in an empty network namespace: TCP fails. | `HttpTransport(unix_socket=...)` and the relay units `eq3-witness@.socket/.service`. The relay is untrusted; TLS ends in the writer. |

Checking R7's own patch: its tests pass on the fix here. The patch itself leaves open the infinite
float, the encoding guess, extra keys, name lookup and several addresses, so it was not taken over.

## Files

| file | content | result |
|---|---|---|
| `red_wire_receipt_ed31806.log` | `test_wire_receipt.py` on the unchanged client | 102 failures in 24 tests |
| `red_http_budget_ed31806.log` | `HttpBudget` on the unchanged transport | 14 failures in 7 tests |
| `test_wire_receipt.log` | the same tests on the fix | 24 OK |
| `test_wire_budget.log`, `test_engine_split.log` | the rest of the candidate | 31 OK, 38 OK |
| `test_witnessed_floor.log` | witnessed floor, relay included | 72 OK |
| `test_witness_lab.log` | witness lab, unchanged | 43 OK |
| `test_writer_os_policy.log` | OS-policy lab with the relay through the real `systemd-socket-proxyd` | 24 run, 3 skipped (systemd is not PID 1 here; CI root lane) |
| `mutants_engine_split.*` | 26 earlier mutants, 26 of the client | 52 of 52 killed |
| `mutants_witnessed_floor.*` | 50 earlier mutants, 11 new | 61 of 61 killed |

`test_wire_budget.py` used `{"ok":true}` as a stand-in for a valid reply in the cases where a reply
has to be accepted. Those cases now use real receipts; no case was removed or weakened.

First mutation run of the floor: 60 of 61. W58 (an error after the deadline keeps its own type)
survived; the missing test is `test_a_cut_off_status_line_is_reported_as_the_deadline`.

## Limits

- `check_reply` is a format and binding check, not authentication of the writer.
- A name lookup that hangs keeps one daemon thread until the resolver gives up.
- The client's default timeout (5 s) is shorter than an acknowledged SET on a new checkpoint takes
  with the default skew (release wait 5 s plus the witness round): the caller must set a longer one.
- Research v0.7.23 has the unfixed client: it also lacks EQ3-RPC-01, which was fixed in the
  prototype on 2026-12-04, before v0.7.23, but not adopted there. Its files stay unchanged (ADR-005).
- Same channel: the review came from another model family, this fix and its tests did not.
