# Start of every store in a chain of successions (ADR-006 prototype), 2026-12-25

Prototype evidence, not part of any research version. Release decision: **NO-GO**.

Finding (external review of 16c86bf800a147c6fa90621635ebfe1e40b00ebd): with several successions, `follow()` accepted a
chain whose middle store had been provisioned with another state than the statement before promised. The test
`test_a_store_that_started_from_another_state_cannot_be_continued` failed on that commit in all three variants (0, 1 and
3 commits of its own), each time because the chain was accepted. The code of 7b30af9dea01cd61bb25bd109acdff024e4fcc05
refuses it.

Environment: container `python:3.13-slim` (Linux, x86-64) with the packages of `tools/requirements-ci.lock`, on a Windows
laptop with Docker Desktop. Both test logs start with the SHA-256 of the files in `prototypes/recovery/`.

| File | Content | Result |
|---|---|---|
| `tests.log` | `test_succession.py` | 62 of 62 passed, no skip |
| `tests-optimized.log` | the same with `python -O` | 62 of 62 passed, no skip |
| `mutants.log` | `mutate_succession.py`: 77 hand mutants, 11 of them new (R67 to R77). A mutant counts as killed only if an assertion fails | 77 of 77 killed |

The earlier round is in [2026-12-24_witnessed-succession](../2026-12-24_witnessed-succession/README.md).

Not shown here: the start of the first store, which no statement promises; the start of the store that is valid now,
which a client checks with `starts_here()`.
