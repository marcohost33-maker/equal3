#!/usr/bin/env python3
"""Hand mutants of the witnessed floor; each must make test_witnessed_floor.py fail.

Usage (from the repository root): python prototypes/witnessed_floor/mutate_witnessed_floor.py [OUT.json]
Each mutant is applied to a temporary copy of this directory and of ../witness_lab (research/ and the
other prototypes are linked, unchanged); the test module runs there and must exit non-zero. The unmutated copy runs first
and must pass, so a broken environment cannot count as a kill. Exit 0 means every mutant outside
EQUIVALENT was killed. Stdlib only, POSIX (symlinks). Release decision: NO-GO.
"""
import json, os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EQUIVALENT = set()
F, C, W = 'eq3_witness_floor.py', 'eq3_commit_log.py', 'eq3_witnessed_writer.py'
LW, LN = '../witness_lab/witness.py', '../witness_lab/note.py'   # lab witness, used by the tests
FAST = ('CommitLogFormat', 'Forks', 'JointRollback', 'Protocol', 'QuorumBound', 'Structure', 'WitnessedWriter')
SLOW = ('HttpWitnesses', 'HttpDeadline', 'UnixRelay', 'RelayedWitnesses', 'HttpBudget')
M = [
 ('W01 quorum bound not strict', F, "2 * quorum > witnesses + faults", "2 * quorum >= witnesses + faults"),
 ('W02 availability bound dropped', F, "\\\n        and quorum <= witnesses - faults", ""),
 ('W03 constructor skips the bound', F, "        if not quorum_is_safe(len(witnesses), quorum, faults):", "        if False:"),
 ('W04 duplicate witness names accepted', F, "len(set(names)) != len(names) or ", ""),
 ('W05 log key accepted as witness key', F, "keys = [w.verifier.public_key for w in witnesses] + [log_signer.verifier.public_key]", "keys = [w.verifier.public_key for w in witnesses]"),
 ('W06 rollback evidence ignored', F, "        elif any(o.status == 'LARGER' for o in outcomes):", "        elif False:"),
 ('W07 fork evidence ignored', F, "        if any(o.status == 'FORK' for o in outcomes):", "        if False:"),
 ('W08 cosignature not verified', F, "stamps.append(verifier.verify(text, sig.payload)['timestamp'])", "stamps.append(int.from_bytes(sig.payload[:8], 'big'))"),
 ('W09 cosignature matched by name only', F, "if (sig.name, sig.key_id) == (verifier.name, verifier.key_id):", "if sig.name == verifier.name:"),
 ('W10 freshness lower bound ignored', F, "fresh = [t for t in stamps if low <= t <= high]", "fresh = [t for t in stamps if t <= high]"),
 ('W11 freshness upper bound ignored', F, "fresh = [t for t in stamps if low <= t <= high]", "fresh = [t for t in stamps if low <= t]"),
 ('W12 evidence without the log signature', F, " or self.log_verifier not in {v for v, _ in verified}:", ":"),
 ('W13 evidence equal size counted as larger', F, "        if checkpoint.size > log.size:", "        if checkpoint.size >= log.size:"),
 ('W14 fork root not compared', F, "        if checkpoint.root != log.root_at(checkpoint.size):", "        if False:"),
 ('W15 409 at the local size taken as evidence', F, "                if claimed > log.size:", "                if claimed >= log.size:"),
 ('W16 catch-up without consistency proof', F, "proof = [] if old in (0, log.size) else log.consistency_proof(old)", "proof = []"),
 ('W17 409 body parsed with int()', F, "        return n.parse_decimal(text[:-1])\n    except n.NoteError:", "        return int(text[:-1])\n    except ValueError:"),
 ('W18 floor accepts a log of another origin', F, "if not isinstance(log, CommitLog) or log.origin != self.origin:", "if not isinstance(log, CommitLog):"),
 ('W19 any log key type accepted', F, "if not isinstance(log_signer, n.Signer) or log_signer.sig_type != n.TYPE_ED25519:", "if not isinstance(log_signer, n.Signer):"),
 ('W20 writer serves without the floor', W, "        if floor.code != WITNESSED:", "        if False:"),
 ('W21 ok replies not bound to the floor', W, "        if reply.get('ok') is True and not self._covered(log, op, rid, reply):", "        if False:"),
 ('W22 STATUS bound by version only', W, "            return reply.get('version') == log.head_version and reply.get('digest') == log.head_digest.hex()", "            return reply.get('version') == log.head_version"),
 ('W23 idempotent success not looked up', W, "        return (reply.get('already_committed') is True and committed is not None\n                and (committed[0], committed[1].hex()) == (reply.get('version'), reply.get('digest')))", "        return reply.get('already_committed') is True"),
 ('W24 commit base not checked', W, "        if reply.get('error') == 'EXTERNAL_REVIEW_REQUIRED' and not self._based_on_floor(log, rid):", "        if False:"),
 ('W25 commit base checked by size only', W, "\n                and grown.root_at(log.size) == log.root)", ")"),
 ('W26 states other than MATCH sent to witnesses', W, "        if assessment.code != 'MATCH':", "        if False:"),
 ('W27 floor not bound to the store', W, "        if not floor.origin.endswith('/' + report['store_id']):", "        if False:"),
 ('W28 leaf without the target digest', C, "\n            + _fixed(entry.digest, 32, 'digest'))", ")"),
 ('W29 no genesis leaf', C, "        self._tree.append(genesis_leaf(sid, genesis_digest))\n", ""),
 ('W30 head digest not compared', C, " or not hmac.compare_digest(head_digest, last)):", "):"),
 ('W31 origin not bound to the store', C, "if type(origin) is not str or not origin.endswith('/' + store_id_hex):", "if type(origin) is not str:"),
 ('W32 history density not checked', C, "            if entry.version != expected:", "            if False:"),
 ('W33 commit base may grow by more than one leaf', W, "grown.size == log.size + 1 and ", ""),
 ('W34 freshness as a maximum age (first design)', F, "low, high = sent - self._max_skew, received + self._max_skew", "low, high = sent - 300, received + self._max_skew"),
 ('W35 upper bound from the send time', F, "low, high = sent - self._max_skew, received + self._max_skew", "low, high = sent - self._max_skew, sent + self._max_skew"),
 ('W36 writer releases without the wait', W, "                self._floor.release(floor)", "                pass"),
 ('W37 release wait of one skew', F, "return result.finished + 2 * self._max_skew + 1", "return result.finished + self._max_skew + 1"),
 ('W62 release wait on the wall clock only', F, "max(deadline - self._clock(), elapsed_at - self._monotonic())", "deadline - self._clock()"),
 ('W63 release wait on the monotonic clock only', F, "max(deadline - self._clock(), elapsed_at - self._monotonic())", "elapsed_at - self._monotonic()"),
 ('W64 wall clock set back: waits it out', F, "            if left > wait:", "            if False:"),
 ('W65 writer lets the reply out after a clock step', W, "                return self._held('CLOCK_STEP_HOLD', assessment, rid, floor)", "                pass"),
 ('W66 evidence of earlier rounds forgotten', F, "            seen = list(self._evidence_seen.values())", "            seen = []"),
 ('W67 evidence kept only while the round runs', F, "            round_.answers.put(outcome)", "            round_.answers.put(outcome)\n            if round_.closed:\n                self._evidence_seen.clear()"),
 ('W68 witnesses asked in turn', F, "            threading.Thread(target=self._work, args=(endpoint,), daemon=True).start()", "            self._work(endpoint)"),
 ('W69 no grace: every round waits for the slowest', F, "                deadline = min(deadline, time.monotonic() + self._grace)", "                pass"),
 ('W70 one thread per round', F, "            if name in self._working:\n                return\n", ""),
 ('W71 round without a time limit', F, "timeout=max(0, deadline - time.monotonic())", "timeout=20"),
 ('W72 round limits unchecked', F, "    if type(value) not in (int, float) or not low <= value <= MAX_TIMEOUT:", "    if False:"),
 ('W73 inner core asked in a state without a floor round', W, "        if assessment.code != 'MATCH':\n            return self._held(assessment.code, assessment, rid if op == SET else None)\n", "        if assessment.code != 'MATCH':\n            return self._core.dispatch(op, rid, body)\n"),
 ('W74 log not compared with the anchor', W, "        if (log.head_version, log.head_digest.hex()) != (anchored.version, anchored.digest):", "        if False:"),
 ('W75 queue without a limit', W, "self._lock.acquire(timeout=QUEUE_BUDGET)", "self._lock.acquire()"),
 ('W76 lock not released after a request', W, "            self._lock.release()", "            pass"),
 ('W38 release wait not remembered', F, "        self._released = (result.size, result.root)", "        pass"),
 ('W39 release of a held result', F, "or result.code != WITNESSED or", "or"),
 ('W40 in-memory floor not consulted', F, "        below = self._below_seen(log)", "        below = None"),
 ('W41 in-memory floor never raised', F, "                self._high = (log.size, log.root)", "                pass"),
 ('W42 in-memory floor ignores forks', F, "            elif log.root_at(size) != root:", "            elif False:"),
 ('W43 co-located witnesses not counted as faults', F, "        if faults < len(co_located):", "        if False:"),
 ('W44 HTTP deadline not armed', F, "        timer.start()", "        pass"),
 ('W45 max_skew of zero accepted', F, "not 1 <= max_skew <= 3600", "not 0 <= max_skew <= 3600"),
 # Codex review of 4bfcfa8 (2026-12-07)
 ('W46 lab witness signs after COMMIT', LW, "                cosignature = self.signer.signature_line(note.text, self.clock())\n                db.execute('COMMIT')", "                db.execute('COMMIT')\n                cosignature = self.signer.signature_line(note.text, self.clock())"),
 ('W47 decimal converted before the length check', LN, "if len(text) > MAX_U63_DIGITS or not DECIMAL.match(text)", "if not DECIMAL.match(text)"),
 ('W48 HTTP sockets not held for the deadline', F, "                held.append(sock)", "                pass"),
 ('W49 TLS socket not held', F, "                sock = hold(self._tls.wrap_socket(", "                sock = (self._tls.wrap_socket("),
 ('W50 deadline cuts only the connection socket', F, "                sockets = list(held)", "                sockets = [conn.sock] if conn.sock is not None else []"),
 # EQ3-R7-02 (cross-family review, 2026-12-08)
 ('W51 late reply accepted when the timer is late', F, "            left()                    # complete, but too late", "            pass                      # complete, but too late"),
 ('W52 HTTP timeout not validated', F, "        if type(timeout) not in (int, float) or not 0 < timeout <= MAX_TIMEOUT:", "        if False:"),
 ('W53 boolean HTTP timeout accepted', F, "        if type(timeout) not in (int, float) or not", "        if not isinstance(timeout, (int, float)) or not"),
 ('W54 name lookup not bounded', F, "        thread.join(left())", "        thread.join()"),
 ('W55 hanging lookups pile up', F, "            if self._lookup is not None and self._lookup.is_alive():", "            if False:"),
 ('W56 full timeout for every address', F, "left() / (len(addresses) - i)", "self._timeout"),
 ('W57 first address may use the whole budget', F, "left() / (len(addresses) - i)", "left()"),
 ('W58 errors after the deadline keep their type', F, "            left()                    # past the deadline every error is the deadline's\n", ""),
 # the writer has no network under the OS policy (AF_UNIX relay)
 ('W59 relay ignored', F, "        if self._relay is not None:\n", "        if False:\n"),
 ('W60 relay path not validated', F, "        if unix_socket is not None and (type(unix_socket)", "        if False and (type(unix_socket)"),
 ('W61 relay connect without the budget', F, "                sock.settimeout(left())\n                sock.connect(self._relay)", "                sock.connect(self._relay)"),
]


def run(tag, fname=None, old=None, new=None):
    with tempfile.TemporaryDirectory(prefix='eq3floormut-') as t:
        t = Path(t)
        (t / 'prototypes').mkdir()
        shutil.copytree(ROOT / 'prototypes/witnessed_floor', t / 'prototypes/witnessed_floor',
                        ignore=shutil.ignore_patterns('__pycache__'))
        os.symlink(ROOT / 'research', t / 'research')
        shutil.copytree(ROOT / 'prototypes/witness_lab', t / 'prototypes/witness_lab',
                        ignore=shutil.ignore_patterns('__pycache__'))
        for other in ('engine_split', 'merkle_audit_log'):
            os.symlink(ROOT / 'prototypes' / other, t / 'prototypes' / other)
        if fname is not None:
            f = t / 'prototypes/witnessed_floor' / fname
            src = f.read_text()
            assert src.count(old) == 1, (tag, src.count(old))
            mutated = src.replace(old, new)
            compile(mutated, fname, 'exec')     # a syntax error would be 'killed' by every test
            f.write_text(mutated)
        # the model classes first, then the HTTP classes with their real waits; a class group that
        # fails ends the run of its mutant (a kill needs one failing test, not the full list)
        ran = []
        for classes in ((), FAST, SLOW) if fname is None else (FAST, SLOW):
            r = subprocess.run([sys.executable, '-B', '-m', 'unittest', '--failfast', *(a for c in classes for a in ('-k', c + '.')),
                                'prototypes/witnessed_floor/test_witnessed_floor.py'],
                               cwd=t, capture_output=True, text=True, timeout=900, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
            failed = [l.split('(')[0].replace('FAIL: ', '').replace('ERROR: ', '').strip()
                      for l in r.stderr.splitlines() if l.startswith(('FAIL:', 'ERROR:'))]
            if r.returncode != 0:
                return r.returncode, failed, r.stderr[-2000:]
            ran.append(int(re.search(r'^Ran (\d+) test', r.stderr, re.M).group(1)))
        if fname is None and ran[0] != ran[1] + ran[2]:
            return 1, [], 'FAST and SLOW select %d + %d of %d tests' % (ran[1], ran[2], ran[0])
        return 0, [], ''


def main():
    code, _, tail = run('baseline')
    if code != 0:
        print('baseline copy fails, no mutant can be judged:\n' + tail)
        return 2
    print('baseline copy passes')
    with ThreadPoolExecutor(max_workers=max(1, min(8, os.cpu_count() or 1))) as pool:
        outs = list(pool.map(lambda m: run(*m), M))
    results = []
    for (name, fname, _, _), (code, failed, _) in zip(M, outs):
        results.append({'mutant': name, 'file': fname, 'killed': code != 0, 'failing_tests': failed})
        print('%-48s %s %s' % (name, 'KILLED ' if code else 'SURVIVED', ', '.join(failed)[:150]))
    survivors = [r['mutant'] for r in results if not r['killed'] and r['mutant'] not in EQUIVALENT]
    killed = sum(r['killed'] for r in results)
    print('killed %d of %d; equivalent %d; unexpected survivors: %s' % (killed, len(M), len(EQUIVALENT),
                                                                        ', '.join(survivors) or 'none'))
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(json.dumps({'python': sys.version.split()[0], 'equivalent': sorted(EQUIVALENT),
                                                 'results': results}, indent=1) + '\n')
    return 1 if survivors else 0


if __name__ == '__main__':
    sys.exit(main())
