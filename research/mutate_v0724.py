#!/usr/bin/env python3
"""Hand mutants of research v0.7.24; each must make the tests named next to it fail.

Usage (from the repository root, as root on Linux): python research/mutate_v0724.py [OUT.json] [PREFIX ...]
PREFIX limits the run to mutants whose name starts with it (M, R, W, V). M, R and W are the mutants of
the prototypes' scripts with the names of this version; V are new (service entry point, OS checks). Each
mutant is applied to a temporary copy of research/ (tools/ is linked). The unmutated copy runs the
same tests first and must pass. A mutant is killed when a test fails. A run that does not end within
its limit is stopped and reported as its own class, not as killed: the tests did not judge it. Exit 0
means that every mutant was killed by a failing test. Stdlib only, POSIX. Release decision: NO-GO.
"""
import json, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
F, C, W = 'witness_floor_v0724.py', 'commit_log_v0724.py', 'witnessed_writer_v0724.py'
LW, LN = 'witness_lab_v0724.py', 'tlog_note_v0724.py'
SERVICE, HARDEN, WIRE = 'writer_service_v0724.py', 'os_hardening_v0724.py', 'writer_wire_v0724.py'


def only(module, *classes):
    return [module, *(a for c in classes for a in ('-k', '%s.%s.' % (module, c)))]


SPLIT_TESTS = [(['test_engine_split_v0724'], 120)]
WIRE_TESTS = [(['test_wire_receipt_v0724'], 30), (only('test_wire_budget_v0724', 'Model', 'DeadlineTests'), 30)]
# the model classes first, then the HTTP classes with their real waits; the first failing step ends the run
FLOOR_TESTS = [(only('test_witnessed_floor_v0724', 'CommitLogFormat', 'Forks', 'JointRollback', 'Protocol', 'QuorumBound',
                     'Structure', 'WitnessedWriter'), 300),
               (only('test_witnessed_floor_v0724', 'HttpWitnesses', 'HttpDeadline', 'UnixRelay', 'RelayedWitnesses',
                     'HttpBudget'), 300)]
SERVICE_TESTS = [(only('test_engine_split_v0724', 'Service', 'Refusals', 'Identity', 'StartAndStop', 'ActivatedSocket', 'RootBoundary'), 120),
                 (only('test_writer_os_policy_v0724', 'Tripwire', 'Hardened', 'Integrated'), 300)]

M = [
 ('M01 no pending-intent check', 'state_engine_v0724.py', "        if pending is None:\n            raise AnchorHold('no prepared", "        if False:\n            raise AnchorHold('no prepared"),
 ('M02 intent comparison off', 'state_engine_v0724.py', "        if (pending.proposal_hash != digest(proposal).hex()", "        if False and (pending.proposal_hash != digest(proposal).hex()"),
 ('M23 in-transaction intent comparison off', 'state_engine_v0724.py', "            if expect is not None and (expect.base_version", "            if False and (expect.base_version"),
 ('M03 target digest not compared', 'state_engine_v0724.py', "                                       or expect.digest != target_digest.hex()):", "                                       ):"),
 ('M04 request id not compared', 'state_engine_v0724.py', "pending.request_id != rid.hex()", "False"),
 ('M05 post-commit check off', 'state_engine_v0724.py', "        if receipt.already_committed or receipt.digest.hex() != pending.digest or receipt.version != pending.version:", "        if False:"),
 ('M19 no re-check inside the write transaction', 'state_engine_v0724.py', "            if guard is not None:\n                guard()\n", ""),
 ('M20 intent base not checked against the anchor position', 'state_engine_v0724.py', "            raise AnchorHold('prepared intent is not based on the anchor position; commit refused')", "            pass"),
 ('M21 adjudicate drops evidence', 'commit_coordinator_v0724.py', "            self.anchor.adjudicate(remote.pending, decision, token, evidence=evidence)", "            self.anchor.adjudicate(remote.pending, decision, token)"),
 ('M22 coordinator mints its own capability', 'commit_coordinator_v0724.py', "        self._capability = capability\n", "        self._capability = CommitCapability(engine, anchor)\n"),
 ('M06 public apply alias', 'state_engine_v0724.py', "    def verify(self):\n", "    def apply(self, proposal):\n        return self._commit(proposal)\n\n    def verify(self):\n"),
 ('M07 key as public attribute', 'state_engine_v0724.py', "        self._key = check_key(key)\n", "        self._key = check_key(key)\n        self.key = self._key\n"),
 ('M08 coordinator skips anchor prepare', 'commit_coordinator_v0724.py', "        self.anchor.prepare(intent)\n", "        pass\n"),
 ('M09 coordinator writes around the capability', 'commit_coordinator_v0724.py', "receipt = self._capability.commit(proposal)", "receipt = self.engine._commit(proposal)"),
 ('M10 capability binding not checked', 'commit_coordinator_v0724.py', "        if not capability.bound_to(engine, anchor):", "        if False:"),
 ('M11 serve without anchor', 'writer_service_v0724.py', "    if _research_anchor is None:", "    if False:"),
 ('M12 handler ignores peer UID', 'writer_service_v0724.py', "            if peer_uid(self.request) != server.writer_uid:\n                return", "            if peer_uid(self.request) != server.writer_uid:\n                pass"),
 ('M13 WAL gate boundary', 'eq3_wal_gate.py', "(3, 51, 3)", "(3, 51, 2)"),
 ('M14 runtime approval window', 'eq3_runtime_gate.py', "30*86400", "31*86400"),
 ('M15 wire imports the service (cycle)', 'writer_wire_v0724.py', "from state_engine_v0724 import MAX_STORED_STATE\n", "from state_engine_v0724 import MAX_STORED_STATE\nimport writer_service_v0724\n"),
 ('M16 writer imports state_store', 'anchored_writer_v0724.py', "import secrets\n", "import secrets\nimport state_store\n"),
 ('M18 proposal hash not compared', 'state_engine_v0724.py', "pending.proposal_hash != digest(proposal).hex() or ", ""),
 ('M24 built-in _sqlite3 not classified', 'eq3_runtime_evidence.py', "    extension_file=getattr(_sqlite3,'__file__',None)", "    extension_file=_sqlite3.__file__"),
 ('M25 coordinator ignores the anchor intent when diagnosing commit', 'commit_coordinator_v0724.py', "                safe_equal(receipt['proposal_hash'], p.proposal_hash)):", "                True):"),
 ('M26 refused activated socket stays open', 'writer_service_v0724.py', "    except BaseException:\n        inherited.close()\n        raise\n    return inherited\n", "    except BaseException:\n        raise\n    return inherited\n"),
 ('M17 writer core trusts unbound capability', 'anchored_writer_v0724.py', "        except AnchorHold as exc:\n            raise WriterError('commit capability", "        except ZeroDivisionError as exc:\n            raise WriterError('commit capability"),
]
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
FLOOR = [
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
V = [
 ('V01 serve without the OS policy check', SERVICE, "    harden_process()     # before", "    pass                 # before"),
 ('V02 serve without a witness floor', SERVICE, "    if _research_floor is None:", "    if False:"),
 ('V03 service answers from the unwitnessed core', SERVICE, "WitnessedWriterCore(engine, capability, _research_anchor, _research_floor)", "__import__('anchored_writer_v0724').AnchoredWriterCore(engine, capability, _research_anchor)"),
 ('V04 socket directory not checked', SERVICE, "        _root_controlled_directory(sock.parent)\n", ""),
 ('V05 socket path not compared', SERVICE, "        if inherited.getsockname() != str(sock):", "        if False:"),
 ('V06 root accepted', HARDEN, "    if '0' in st['Uid']:", "    if False:"),
 ('V07 dumpable start accepted', HARDEN, "    if entry == SUID_DUMP_USER:", "    if False:"),
 ('V08 missing no_new_privs accepted', HARDEN, "    if no_new_privs() != 1:\n        raise HardeningError('no_new_privs is not set", "    if False:\n        raise HardeningError('no_new_privs is not set"),
 ('V10 lost witness state replaced', LW, "        if not create:\n            self._require_state()\n            return\n", ""),
 ('V11 witness state not required to be set up', LW, "        if not {'latest', 'evidence'} <= names:", "        if False:"),
 ('V12 witness commit without the directory sync', LW, "synchronous=EXTRA", "synchronous=FULL"),
 ('V13 only known exceptions answered', SERVICE, "            except Exception:   # anchors", "            except (ValueError, OSError):   # anchors"),
 ('V14 shutdown does not wait for requests', SERVICE, "    daemon_threads = False", "    daemon_threads = True"),
 ('V15 start-up files opened without O_NONBLOCK', SERVICE, " | getattr(os, 'O_NONBLOCK', 0)", ""),
 ('V16 policy file read without a limit', SERVICE, "        if len(data) > limit:", "        if False:"),
 ('V17 refused descriptor left open', SERVICE, "            os.close(listen_fd)", "            pass"),
 ('V18 public key directory chain not checked', SERVICE, "    _root_controlled_directory(p.parent)\n", ""),
 ('V19 runtime policy never verified', SERVICE, "verify_signed_runtime_policy(policy, signature, trusted_public, deployment_id=deployment_id)", "{'runtime_gate': 'SIGNED_POLICY_AND_RUNTIME_MATCH'}"),
 ('V20 result of the runtime gate ignored', SERVICE, "        if approved.get('runtime_gate') != 'SIGNED_POLICY_AND_RUNTIME_MATCH':", "        if False:"),
 ('V21 state directory not checked', SERVICE, "    private_parent(db.parent)\n", ""),
 ('V22 database file not checked', SERVICE, "    if (not stat.S_ISREG(dbstat.st_mode) or dbstat.st_uid != os.geteuid() or\n            stat.S_IMODE(dbstat.st_mode) != 0o600):", "    if False:"),
 ('V23 key file owner and mode not checked', SERVICE, "        if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or\n                stat.S_IMODE(s.st_mode) != 0o600 or (s.st_ino, s.st_dev) != (l.st_ino, l.st_dev)):", "        if False:"),
 ('V24 client may be the service UID', SERVICE, " or writer_uid == os.geteuid():", ":"),
 ('V25 socket group not checked', SERVICE, "    if type(socket_gid) is not int or socket_gid < 0:", "    if False:"),
 ('V26 group 0 accepted', HARDEN, "    if '0' in st['Gid'] or 0 in os.getgroups():", "    if False:"),
 ('V27 capabilities accepted', HARDEN, "        if int(st[field][0], 16):", "        if False:"),
 ('V28 state owner not checked', SERVICE, "    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid():", "    if not stat.S_ISDIR(s.st_mode):"),
 ('V29 state opened before the policy check', 'writer_main_lab_v0724.py', "    try:\n        observed = harden(args)", "    open(os.path.join(args.state, 'key'), 'rb').close()\n    try:\n        observed = harden(args)"),
 ('V09 hardening skips the entry check', HARDEN, "    entry = require_non_dumpable_start()", "    entry = dumpable()"),
]
WITNESS_TESTS = [(['test_witness_lab_v0724'], 300)]
MUTANTS = ([(SPLIT_TESTS, *m) for m in M] + [(WIRE_TESTS, name, WIRE, old, new) for name, old, new in R]
           + [(FLOOR_TESTS, *m) for m in FLOOR] + [(WITNESS_TESTS if m[1] == LW else SERVICE_TESTS, *m) for m in V])


def judge(mutant):
    steps, name, fname, old, new = mutant
    with tempfile.TemporaryDirectory(prefix='eq3mut-') as t:
        t = Path(t)
        t.chmod(0o755)                      # the lab drops to other UIDs
        shutil.copytree(ROOT / 'research', t / 'research', ignore=shutil.ignore_patterns('__pycache__'))
        os.symlink(ROOT / 'tools', t / 'tools')
        if fname is not None:
            f = t / 'research' / fname
            src = f.read_text()
            assert src.count(old) == 1, (name, src.count(old))
            mutated = src.replace(old, new)
            compile(mutated, fname, 'exec')     # a syntax error would be 'killed' by every test
            f.write_text(mutated)
        ran = 0
        for args, limit in steps:
            try:
                r = subprocess.run([sys.executable, '-B', '-m', 'unittest', '--failfast', *args], cwd=t / 'research', capture_output=True,
                                   text=True, timeout=limit, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
            except subprocess.TimeoutExpired:
                return name, 'stopped', ['(no end within %d s)' % limit], ran
            failed = [l.split('(')[0].replace('FAIL: ', '').replace('ERROR: ', '').strip()
                      for l in r.stderr.splitlines() if l.startswith(('FAIL:', 'ERROR:'))]
            if r.returncode != 0:
                return name, 'killed', sorted(set(failed)) or [r.stderr[-300:]], ran
            if 'skipped' in r.stderr:
                return name, 'skipped', ['a test was skipped: run as root on Linux'], ran
            ran += int(r.stderr.rsplit('\nRan ', 1)[1].split()[0])
    return name, 'survived', [], ran


def main(argv):
    out, prefixes = (argv[0] if argv else None), tuple(argv[1:])
    if os.geteuid() != 0:
        print('run as root: the service and OS-policy mutants need the separate-UID tests')
        return 2
    chosen = [m for m in MUTANTS if not prefixes or m[1].startswith(prefixes)]
    steps = []
    for m in chosen:
        if m[0] not in steps:
            steps.append(m[0])
    with ThreadPoolExecutor(max_workers=max(1, min(8, os.cpu_count() or 1))) as pool:
        for name, failed_run, failed, ran in pool.map(judge, [(s, 'unmutated', None, None, None) for s in steps]):
            if failed_run != 'survived' or not ran:
                print('the unmutated copy fails, no mutant can be judged:', failed)
                return 2
            print('unmutated copy passes (%d tests)' % ran)
        results = []
        for name, result, failed, _ in pool.map(judge, chosen):
            results.append({'mutant': name, 'result': result, 'failing_tests': failed})
            print('%-60s %-8s %s' % (name, result.upper(), ', '.join(failed)[:150]), flush=True)
    others = ['%s (%s)' % (r['mutant'], r['result']) for r in results if r['result'] != 'killed']
    print('killed by a failing test: %d of %d; others: %s' % (len(results) - len(others), len(results),
                                                             ', '.join(others) or 'none'))
    if out:
        Path(out).write_text(json.dumps({'python': sys.version.split()[0], 'mutants': results}, indent=1) + '\n')
    return 1 if others else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
