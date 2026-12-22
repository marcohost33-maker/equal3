#!/usr/bin/env python3
"""Hand mutants of the ADR-003 candidate; each must make test_engine_split.py fail, or, for the
R mutants of the client (EQ3-RPC-01, EQ3-R7-01), test_wire_receipt.py or the model-clock classes of
test_wire_budget.py (its slow-peer class needs 17 s of real time and runs once in CI).

Usage (from the repository root): python prototypes/engine_split/mutate_engine_split.py [OUT.json]
Each mutant is applied to a temporary copy of this directory (research/ and tools/ are linked,
unchanged); the test module runs there and must exit non-zero. Exit 0 here means every mutant
outside EQUIVALENT was killed. Stdlib only, POSIX (symlinks).
"""
import json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
EQUIVALENT = set()
M = [
 ('M01 no pending-intent check', 'eq3_engine.py', "        if pending is None:\n            raise AnchorHold('no prepared", "        if False:\n            raise AnchorHold('no prepared"),
 ('M02 intent comparison off', 'eq3_engine.py', "        if (pending.proposal_hash != digest(proposal).hex()", "        if False and (pending.proposal_hash != digest(proposal).hex()"),
 ('M23 in-transaction intent comparison off', 'eq3_engine.py', "            if expect is not None and (expect.base_version", "            if False and (expect.base_version"),
 ('M03 target digest not compared', 'eq3_engine.py', "                                       or expect.digest != target_digest.hex()):", "                                       ):"),
 ('M04 request id not compared', 'eq3_engine.py', "pending.request_id != rid.hex()", "False"),
 ('M05 post-commit check off', 'eq3_engine.py', "        if receipt.already_committed or receipt.digest.hex() != pending.digest or receipt.version != pending.version:", "        if False:"),
 ('M19 no re-check inside the write transaction', 'eq3_engine.py', "            if guard is not None:\n                guard()\n", ""),
 ('M20 intent base not checked against the anchor position', 'eq3_engine.py', "            raise AnchorHold('prepared intent is not based on the anchor position; commit refused')", "            pass"),
 ('M21 adjudicate drops evidence', 'eq3_coordinator.py', "            self.anchor.adjudicate(remote.pending, decision, token, evidence=evidence)", "            self.anchor.adjudicate(remote.pending, decision, token)"),
 ('M22 coordinator mints its own capability', 'eq3_coordinator.py', "        self._capability = capability\n", "        self._capability = CommitCapability(engine, anchor)\n"),
 ('M06 public apply alias', 'eq3_engine.py', "    def verify(self):\n", "    def apply(self, proposal):\n        return self._commit(proposal)\n\n    def verify(self):\n"),
 ('M07 key as public attribute', 'eq3_engine.py', "        self._key = check_key(key)\n", "        self._key = check_key(key)\n        self.key = self._key\n"),
 ('M08 coordinator skips anchor prepare', 'eq3_coordinator.py', "        self.anchor.prepare(intent)\n", "        pass\n"),
 ('M09 coordinator writes around the capability', 'eq3_coordinator.py', "receipt = self._capability.commit(proposal)", "receipt = self.engine._commit(proposal)"),
 ('M10 capability binding not checked', 'eq3_coordinator.py', "        if not capability.bound_to(engine, anchor):", "        if False:"),
 ('M11 serve without anchor', 'eq3_writer_service.py', "    if _research_anchor is None:", "    if False:"),
 ('M12 handler ignores peer UID', 'eq3_writer_service.py', "            if peer_uid(self.request) != server.writer_uid:\n                return", "            if peer_uid(self.request) != server.writer_uid:\n                pass"),
 ('M13 WAL gate boundary', 'eq3_wal_gate.py', "(3, 51, 3)", "(3, 51, 2)"),
 ('M14 runtime approval window', 'eq3_runtime_gate.py', "30*86400", "31*86400"),
 ('M15 wire imports the service (cycle)', 'eq3_wire.py', "from eq3_engine import MAX_STORED_STATE\n", "from eq3_engine import MAX_STORED_STATE\nimport eq3_writer_service\n"),
 ('M16 writer imports state_store', 'eq3_anchored_writer.py', "import secrets\n", "import secrets\nimport state_store\n"),
 ('M18 proposal hash not compared', 'eq3_engine.py', "pending.proposal_hash != digest(proposal).hex() or ", ""),
 ('M24 built-in _sqlite3 not classified', 'eq3_runtime_evidence.py', "    extension_file=getattr(_sqlite3,'__file__',None)", "    extension_file=_sqlite3.__file__"),
 ('M25 coordinator ignores the anchor intent when diagnosing commit', 'eq3_coordinator.py', "                safe_equal(receipt['proposal_hash'], p.proposal_hash)):", "                True):"),
 ('M26 refused activated socket stays open', 'eq3_writer_service.py', "    except BaseException:\n        inherited.close()\n        raise\n    return inherited\n", "    except BaseException:\n        raise\n    return inherited\n"),
 ('M17 writer core trusts unbound capability', 'eq3_anchored_writer.py', "        except AnchorHold as exc:\n            raise WriterError('commit capability", "        except ZeroDivisionError as exc:\n            raise WriterError('commit capability"),
]
WIRE = 'eq3_wire.py'
R = [
 ('R01 success for another request id', "data['request_id'] != request_id.hex()\n                or ", "False\n                or "),
 ('R02 success for another target', "or data['digest'] != hashlib.sha256(target).hexdigest()", "or not _is_digest(data['digest'])"),
 ('R03 success without already_committed', "or data['already_committed'] is not True or ", "or "),
 ('R04 success at version 0', "not _is_version(data['version'], 1)", "not _is_version(data['version'])"),
 ('R05 boolean version', "type(value) is int and minimum", "isinstance(value, int) and minimum"),
 ('R06 version beyond SQLite', "minimum <= value <= MAX_VERSION", "minimum <= value"),
 ('R07 open SET success', "data.keys() != SET_RECEIPT or", "not data.keys() >= SET_RECEIPT or"),
 ('R08 open STATUS success', "data.keys() != STATUS_RECEIPT or", "not data.keys() >= STATUS_RECEIPT or"),
 ('R09 STATUS digest format', "HEX_DIGEST.fullmatch(value)", "HEX_DIGEST.match(value)"),
 ('R10 STATUS size unbounded', "not 0 <= data['bytes'] <= MAX_REQUEST", "not 0 <= data['bytes']"),
 ('R11 unbound SET HOLD returned', "    if op == SET and 'request_id' not in data:", "    if False:"),
 ('R12 HOLD of another request returned', "    if data.get('request_id', request_id.hex()) != request_id.hex():", "    if False:"),
 ('R13 open HOLD reason', "reason not in ('HOLD', 'EXTERNAL_REVIEW_REQUIRED') or ", ""),
 ('R14 HOLD that says committed', " or 'already_committed' in data:", ":"),
 ('R15 HOLD metadata unchecked', "    if type(code) is not str or not code or not _is_version(data.get('anchored_version')):", "    if False:"),
 ('R16 pending review without its assessment', "    if reason == 'EXTERNAL_REVIEW_REQUIRED' and (", "    if False and ("),
 ('R17 JSON constants', "parse_constant=_not_in_protocol, ", ""),
 ('R18 JSON floats', ", parse_float=_not_in_protocol)", ")"),
 ('R19 duplicate JSON keys', "object_pairs_hook=_unique,", "object_pairs_hook=dict,"),
 ('R20 JSON encoding guessed', "raw.decode('ascii')", "raw"),
 ('R21 recursion error escapes', "except (ValueError, RecursionError) as exc:", "except ValueError as exc:"),
 ('R22 late last recv accepted', "    if deadline is not None:\n        _check_deadline(deadline)\n", ""),
 ('R23 late check accepted', "            _check_deadline(deadline)       # an answer", "            pass                            # an answer"),
 ('R24 reply not checked', "check_reply(_read_reply(s, deadline), op, request_id, target)", "_read_reply(s, deadline)"),
 ('R25 socket timeout not renewed per recv', "        if deadline is not None:\n            _arm(sock, deadline)\n", ""),
 ('R26 failed SET keeps its error type', "            if op == SET:\n                raise OutcomeUnknown", "            if False:\n                raise OutcomeUnknown"),
]
SPLIT_TESTS = [['prototypes/engine_split/test_engine_split.py']]
WIRE_TESTS = [['prototypes/engine_split/test_wire_receipt.py'],
              ['-k', 'Model', '-k', 'DeadlineTests', 'prototypes/engine_split/test_wire_budget.py']]


def tests(directory, commands):
    limit = 30 if commands is WIRE_TESTS else 120     # seconds; the wire tests need about 2
    code, failed = 0, set()
    for args in commands:
        try:
            r = subprocess.run([sys.executable, '-B', '-m', 'unittest', '--failfast', *args], cwd=directory,
                               capture_output=True, text=True, timeout=limit)
        except subprocess.TimeoutExpired:      # not judged by the tests, so not killed
            return 124, sorted(failed | {'(no end within %d s)' % limit})
        code = code or r.returncode
        failed |= {l.split('(')[0].replace('FAIL: ', '').replace('ERROR: ', '').strip()
                   for l in r.stderr.splitlines() if l.startswith(('FAIL:', 'ERROR:'))}
    return code, sorted(failed)


# the unmutated tests must pass first, so a broken environment cannot count as a kill
if tests(ROOT, SPLIT_TESTS)[0] or tests(ROOT, WIRE_TESTS)[0]:
    sys.exit('the unmutated tests fail; no mutant can be judged')
print('unmutated tests pass')
MUTANTS = [(SPLIT_TESTS, *m) for m in M] + [(WIRE_TESTS, name, WIRE, old, new) for name, old, new in R]


def judge(mutant):
    commands, name, fname, old, new = mutant
    with tempfile.TemporaryDirectory(prefix='eq3mut-') as t:
        t = Path(t)
        (t / 'prototypes').mkdir()
        shutil.copytree(ROOT / 'prototypes/engine_split', t / 'prototypes/engine_split',
                        ignore=shutil.ignore_patterns('__pycache__'))
        os.symlink(ROOT / 'research', t / 'research'); os.symlink(ROOT / 'tools', t / 'tools')
        f = t / 'prototypes/engine_split' / fname
        src = f.read_text()
        assert src.count(old) == 1, (name, src.count(old))
        mutated = src.replace(old, new)
        compile(mutated, fname, 'exec')     # a syntax error would be 'killed' by every test
        f.write_text(mutated)
        code, failed = tests(t, commands)
    return {'mutant': name, 'killed': code not in (0, 124), 'failing_tests': failed}


with ThreadPoolExecutor(max_workers=max(1, min(8, os.cpu_count() or 1))) as pool:
    results = list(pool.map(judge, MUTANTS))
for r in results:
    print('%-48s %s %s' % (r['mutant'], 'KILLED  ' if r['killed'] else 'SURVIVED' if not r['failing_tests'] else 'STOPPED ', ', '.join(r['failing_tests'])[:150]))
out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
if out:
    out.write_text(json.dumps({'python': sys.version.split()[0], 'equivalent': sorted(EQUIVALENT),
                               'mutants': results}, indent=2) + '\n')
survivors = [r['mutant'] for r in results if not r['killed'] and r['mutant'] not in EQUIVALENT]
print('killed %d of %d; equivalent %d; unexpected survivors: %s'
      % (sum(r['killed'] for r in results), len(results), len(EQUIVALENT), survivors or 'none'))
sys.exit(1 if survivors else 0)
