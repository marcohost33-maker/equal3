#!/usr/bin/env python3
"""Hand mutants of the witnessed succession; each must make test_succession.py fail.

Usage (from the repository root): python prototypes/recovery/mutate_succession.py [OUT.json]
Each mutant is applied to a temporary copy of this directory; the other prototypes and research/ are
linked, unchanged. The unmutated copy runs first and must pass. A kill needs a failing assertion: a
run that ends only in errors, or in none of both, is reported and counts as a survivor. Exit 0 means
every mutant was killed. Stdlib only, POSIX (symlinks). Release decision: NO-GO.
"""
import json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = 'eq3_succession.py'
# (name, test class that has to notice, old text, new text)
M = [
 ('R01 witnesses that stated their latest: one fewer', 'Evidence', "_need(len(said) >= policy.quorum", "_need(len(said) >= policy.quorum - 1"),
 ('R02 statements before asked_at count', 'Evidence', "if any(asked_at <= t <= asked_at + policy.window", "if any(t <= asked_at + policy.window"),
 ('R03 statements after the window count', 'Evidence', "if any(asked_at <= t <= asked_at + policy.window", "if any(asked_at <= t"),
 ('R04 window without its first second', 'Evidence', "if any(asked_at <= t <=", "if any(asked_at < t <="),
 ('R05 window without its last second', 'Evidence', "<= t <= asked_at + policy.window", "<= t < asked_at + policy.window"),
 ('R06 retained checkpoint without a quorum', 'Evidence', "_need(len(retained.times) >= policy.quorum", "_need(len(retained.times) >= policy.quorum - 1"),
 ('R07 retained checkpoint beyond the latest', 'Evidence', "_need(1 <= kept.size <= largest.size,", "_need(1 <= kept.size,"),
 ('R08 two histories of one size', 'Evidence', "_need(roots.setdefault(checkpoint.size, checkpoint.root) == checkpoint.root,", "_need(True,"),
 ('R09 smallest instead of largest checkpoint', 'Evidence', "if largest is None or checkpoint.size > largest.size:", "if largest is None or checkpoint.size < largest.size:"),
 ('R10 checkpoint without the signature of its log', 'Evidence', "_need(any(v == log for v, _ in verified),", "_need(True,"),
 ('R11 leaf not proven', 'Evidence', "    _need(merkle_log.verify_inclusion(kept.size - 1, kept.size, merkle_log.leaf_hash(leaf),\n                                      [_unb64(p) for p in f['path']], kept.root),", "    _need(True,"),
 ('R12 successor may reuse a name or key', 'Evidence', "_need(new.name not in used and new.public_key not in used,", "_need(True,"),
 ('R13 successor may reuse a key', 'Evidence', "new.name not in used and new.public_key not in used", "new.name not in used"),
 ('R14 successor may reuse a store id', 'Evidence', "_need(new_id not in used,", "_need(True,"),
 ('R15 successor key of another name', 'Evidence', "new.sig_type == n.TYPE_ED25519 and new.name == f['new_origin']", "new.sig_type == n.TYPE_ED25519"),
 ('R16 successor key of another type', 'Evidence', "new.sig_type == n.TYPE_ED25519 and new.name == f['new_origin']", "new.name == f['new_origin']"),
 ('R17 format not checked', 'Evidence', "f['v'] == FORMAT and f['index'] == index", "f['index'] == index"),
 ('R18 position not checked', 'Evidence', "f['v'] == FORMAT and f['index'] == index", "f['v'] == FORMAT"),
 ('R19 predecessor not checked', 'Evidence', "_need(f['old'] == old.name,", "_need(True,"),
 ('R20 other spellings of a statement', 'Evidence', "_need(_encode(fields) == data,", "_need(True,"),
 ('R21 size of a statement', 'Evidence', "def _decode(data: bytes) -> dict:\n    _need(type(data) is bytes and len(data) <= MAX_STATEMENT,", "def _decode(data: bytes) -> dict:\n    _need(type(data) is bytes,"),
 ('R22 successor starts from any state', 'Procedure', "return merkle_log.verify_consistency(1, checkpoint.size, self.genesis_root, checkpoint.root, proof)", "return True"),
 ('R23 loss not reported', 'Procedure', "kept.size - 1, largest.size - kept.size, f", "kept.size - 1, 0, f"),
 ('R24 retained version off by one', 'Procedure', "return Successor(new.name, new, kept.size - 1,", "return Successor(new.name, new, kept.size,"),
 ('R25 succession although nothing is lost', 'Procedure', "_need(state == STATE_LOST or key_lost,", "_need(True,"),
 ('R26 restored fork continues', 'Backups', "_need(state != FORK,", "_need(True,"),
 ('R27 fork not recognised', 'Backups', "if checkpoint.size <= log.size and log.root_at(checkpoint.size) != checkpoint.root:", "if False:"),
 ('R28 an unwitnessed commit counts as a loss', 'Backups', "return CURRENT if log.size >= size else", "return CURRENT if log.size == size else"),
 ('R29 sealed checkpoint of another log', 'Backups', "_need((checkpoint.size, checkpoint.root) == (log.size, log.root),", "_need(True,"),
 ('R30 backup sealed below a quorum', 'Backups', "_need(len(_read_checkpoint(sealed, verifier, policy.witnesses).times) >= policy.quorum,", "_need(True,"),
 ('R31 old answers are proposed', 'Chain', "_need(asked_at <= now <= asked_at + policy.window,", "_need(asked_at <= now,"),
 ('R32 answers from the future are proposed', 'Chain', "_need(asked_at <= now <= asked_at + policy.window,", "_need(now <= asked_at + policy.window,"),
 ('R33 recovery log cosigned by too few', 'Chain', "_need(len(agreed) >= policy.quorum,", "_need(len(agreed) >= 1,"),
 ('R34 any key signs the chain', 'Chain', "_need(statements and signer.verifier == policy.recovery,", "_need(statements,"),
 ('R35 recovery log with other statements', 'Chain', "_need((head.checkpoint.size, head.checkpoint.root) == _tree(statements).checkpoint(),", "_need(True,"),
 ('R36 no quorum behind the chain', 'Chain', "_need(len(fresh) >= policy.quorum,", "_need(len(fresh) >= policy.quorum - 1,"),
 ('R37 stale chain', 'Chain', "if any(now - policy.window <= t <= now + policy.max_skew", "if any(t <= now + policy.max_skew"),
 ('R38 chain from the future', 'Chain', "if any(now - policy.window <= t <= now + policy.max_skew", "if any(now - policy.window <= t"),
 ('R39 length of the chain', 'Chain', "_need(len(statements) <= MAX_CHAIN,", "_need(True,"),
 ('R40 empty chain', 'Chain', "    _need(statements, 'an empty chain replaces nothing')\n", ""),
 ('R41 client has seen more', 'Client', "_need(mine.size <= _largest(notes, chain[at].log, policy).size,", "_need(True,"),
 ('R42 client has seen another history', 'Client', "_need(all(c.root == mine.root for c in named if c.size == mine.size),", "_need(True,"),
 ('R43 client of an unknown store', 'Client', "    _need(len(signers) == 1, 'this client knows a store that is not in the chain')\n", "    signers = signers or [chain[0].origin]\n"),
 ('R44 quorum bound of the policy', 'Policy', "_need(quorum_is_safe(len(self.witnesses), self.quorum, self.faults),", "_need(True,"),
 ('R45 recovery key equal to another key', 'Policy', "              and len({v.public_key for v in everyone}) == len(everyone),", "              and True,"),
 ('R46 two witnesses of one name', 'Policy', "_need(len({v.name for v in everyone}) == len(everyone)", "_need(True"),
 ('R47 witness key type', 'Policy', "_need(all(w.sig_type == n.TYPE_COSIGNATURE_V1 for w in self.witnesses),", "_need(True,"),
 ('R48 log and recovery key type', 'Policy', "_need(self.first_log.sig_type == n.TYPE_ED25519 and self.recovery.sig_type == n.TYPE_ED25519,", "_need(True,"),
 ('R49 first log key of another origin', 'Policy', "_need(self.first_log.name == self.first_origin,", "_need(True,"),
 ('R50 window not bounded', 'Policy', "1 <= self.window <= MAX_WINDOW", "1 <= self.window"),
 ('R51 skew not bounded', 'Policy', "1 <= self.max_skew <= 3600", "1 <= self.max_skew"),
 ('R52 checkpoint of another log', 'Evidence', "_need(checkpoint.origin == log.name and not checkpoint.extensions,", "_need(True,"),
 # second round (review of 9c3da9d)
 ('R53 answers carry the lines of others', 'Procedure', "found.append(_own_lines(data, log, endpoint.verifier))", "found.append(data)"),
 ('R54 the recovery note carries the lines of others', 'Procedure', "notes.append(_own_lines(candidate, policy.recovery, endpoint.verifier))", "notes.append(candidate)"),
 ('R55 oldest instead of newest cosignature', 'Procedure', "stamp > best[verifier][0]", "stamp < best[verifier][0]"),
 ('R56 assessed without a quorum', 'Backups', "    _need_quorum_since(latest, verifier, asked_at, policy)\n", ""),
 ('R57 a client is not told since when nothing is counted', 'Procedure', "largest.size - kept.size, f['asked_at'],", "largest.size - kept.size, None,"),
 ('R58 a witness listed twice counts twice', 'Chain', "_need(len(agreed) >= policy.quorum,", "_need(len(notes) > policy.quorum,"),
 ('R59 a checkpoint without evidence is accepted', 'Client', "    _need(len(known.times) >= policy.quorum or any(", "    _need(True or any("),
 ('R60 any cosignatures are evidence', 'Client', "_need(len(known.times) >= policy.quorum or any(", "_need(known.times or any("),
 ('R61 a witnessed checkpoint is not evidence', 'Client', "_need(len(known.times) >= policy.quorum or any(", "_need(any("),
 ('R62 a proof is not evidence', 'Client', "          or merkle_log.verify_consistency(mine.size, kept.size, mine.root, kept.root, proof),", "          ,"),
 ('R63 a lone surrogate', 'Evidence', "except (n.NoteError, UnicodeError) as exc:", "except n.NoteError as exc:"),
 ('R64 a checkpoint of any type', 'Chain', "    _need(type(data) is bytes, 'checkpoint is not bytes')\n", ""),
 ('R66 size of a statement in the recovery log', 'Chain', "    for data in statements:\n        _need(type(data) is bytes and len(data) <= MAX_STATEMENT,", "    for data in statements:\n        _need(type(data) is bytes,"),
 ('R65 a statement of any type in the recovery log', 'Chain', "        _need(type(data) is bytes and len(data) <= MAX_STATEMENT, 'statement is not bytes or too large')\n    ", "    "),
 # third round (review of 16c86bf): the store between two successions
 ('R67 start of a store between not checked', 'Between', "_need(before.starts_here(kept, start),", "_need(True,"),
 ('R68 a start without a proof is accepted', 'Between', "_need(before.starts_here(kept, start),", "_need(not start or before.starts_here(kept, start),"),
 ('R69 start not checked for a store without commits', 'Between', "_need(before.starts_here(kept, start),", "_need(kept.size == 1 or before.starts_here(kept, start),"),
 ('R70 start checked only where a proof is given', 'Between', "    if index:\n        _need(before", "    if start:\n        _need(before"),
 ('R71 start proven for the latest and not the retained log', 'Between', "before.starts_here(kept, start)", "before.starts_here(largest, start)"),
 ('R72 unproven start of the first store', 'Between', "_need(not start, 'no statement", "_need(True, 'no statement"),
 ('R73 proposed without the proof', 'Between', "start = log.consistency_proof(1) if statements and log.size > 1 else []", "start = []"),
 ('R74 proposed with a proof for the first store', 'Between', "if statements and log.size > 1 else []", "if log.size > 1 else []"),
 ('R75 proposed with a proof for a store without commits', 'Between', "if statements and log.size > 1 else []", "if statements else []"),
 ('R76 start of any type', 'Evidence', "for k in ('latest', 'start', 'path')", "for k in ('latest', 'path')"),
 ('R77 the format without a start is accepted', 'Evidence', "f['v'] == FORMAT and f['index'] == index", "1 <= f['v'] <= FORMAT and f['index'] == index"),
]


def run(tag, group=None, old=None, new=None):
    with tempfile.TemporaryDirectory(prefix='eq3recmut-') as t:
        t = Path(t)
        (t / 'prototypes').mkdir()
        shutil.copytree(ROOT / 'prototypes/recovery', t / 'prototypes/recovery', ignore=shutil.ignore_patterns('__pycache__'))
        os.symlink(ROOT / 'research', t / 'research')
        for other in ('engine_split', 'merkle_audit_log', 'witness_lab', 'witnessed_floor'):
            os.symlink(ROOT / 'prototypes' / other, t / 'prototypes' / other)
        if old is not None:
            f = t / 'prototypes/recovery' / SOURCE
            src = f.read_text(encoding='utf-8')
            assert src.count(old) == 1, (tag, src.count(old))
            mutated = src.replace(old, new)
            compile(mutated, SOURCE, 'exec')     # a syntax error would be 'killed' by every test
            f.write_text(mutated, encoding='utf-8')
        select = ['-k', group + '.'] if group else []
        r = subprocess.run([sys.executable, '-B', '-m', 'unittest', *select, 'prototypes/recovery/test_succession.py'],
                           cwd=t, capture_output=True, text=True, timeout=900,
                           env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        failed = sorted({l.split()[1] for l in r.stderr.splitlines() if l.startswith('FAIL: ')})
        return r.returncode, failed, r.stderr[-1500:]


def main():
    code, _, tail = run('baseline')
    if code != 0 or 'Ran 0 tests' in tail:
        print('the unmutated copy fails:\n' + tail)
        return 2
    with ThreadPoolExecutor(max_workers=int(os.environ.get('JOBS', os.cpu_count() or 2))) as pool:
        results = list(pool.map(lambda m: (m[0], *run(*m)), M))
    report = [{'mutant': tag, 'killed': code != 0 and bool(failed), 'failed': failed} for tag, code, failed, _ in results]
    survivors = [r['mutant'] for r in report if not r['killed']]
    for tag, code, failed, tail in results:
        print('%-55s %s' % (tag, ', '.join(failed) if failed else 'SURVIVED (exit %d)' % code))
        if code != 0 and not failed:
            print(tail)
    print('%d of %d mutants killed' % (len(M) - len(survivors), len(M)))
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(json.dumps({'mutants': report, 'survivors': survivors}, indent=1) + '\n')
    return 1 if survivors else 0


if __name__ == '__main__':
    sys.exit(main())
