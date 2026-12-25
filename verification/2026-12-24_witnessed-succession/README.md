# Witnessed succession (ADR-006 prototype), 2026-12-24

Prototype evidence, not part of any research version. Release decision: **NO-GO**.

Environment: container `python:3.13-slim` (Linux, x86-64) with the packages of `tools/requirements-ci.lock`,
on a Windows laptop with Docker Desktop. Base commit f719b2f8a3fbb1cc5fbe5e2c0df8fb4803bb9693 plus the files of
`prototypes/recovery/`; `tests.log` starts with their SHA-256.

| File | Content | Result |
|---|---|---|
| `tests.log` | `test_succession.py` | 55 of 55 passed, no skip |
| `mutants.log` | `mutate_succession.py`: 66 hand mutants, each in its own copy; the unmutated copy has to pass first. A mutant counts as killed only if an assertion fails, not on an error | 66 of 66 killed |

History, because the final number hides it: the first run killed 47 of 52. Two mutants survived: the check for a
checkpoint of another origin, and the bound on the size of a statement. Three (R04, R05, R09) made tests stop with
an error and not with a failed assertion. The tests were extended. A second run left R04, the first second of the
window: every test asked the witnesses in the second of their answer. The set-up now asks a minute earlier.

After a review, tests and mutants were added for the corrected places. The first run of the larger set killed 60 of 66: R55 and
R63 survived, and R53, R54, R61 and R62 only made a test stop with an error. The tests were extended again; the logs here are of the
run after that.

Not shown here: witnesses run by others, a real backup system, the replacement of a witness.
