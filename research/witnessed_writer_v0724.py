"""Research v0.7.24, adopted from prototypes/witnessed_floor/eq3_witnessed_writer.py (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

P0-3 prototype: the anchored writer core of the ADR-003 candidate behind a witnessed floor.

WitnessedWriterCore has the dispatch() of anchored_writer_v0724.AnchoredWriterCore and wraps it:

1. STATUS and SET first run the read-only anchor diagnosis. Only when the store matches the anchor
   (MATCH) is the commit log derived from one authenticated read and sent to the witnesses. Any
   floor result other than WITNESSED is answered with a HOLD before the inner core runs.
   States that are not MATCH (pending review, divergence, rollback against the local anchor) are
   never sent to witnesses and answered with that HOLD here. The inner core is not asked: it would
   diagnose again, and could then commit without a floor round if a review ended in between.
   The log is compared with the anchor once more before it is sent, so a commit of another writer
   instance between the two reads is not shown to witnesses before its review.
2. An ok reply leaves only if it is covered by the checkpoint witnessed in the same call: a
   STATUS reply must name the witnessed head, an idempotent SET success must name a commit that is
   in the witnessed log. Otherwise the reply becomes UNWITNESSED_REPLY_HOLD. A covered reply then
   passes WitnessFloor.release(): the first reply naming a newly witnessed checkpoint waits until
   recorded cosignatures of older checkpoints are stale (the floor's release wait). If the wall
   clock goes back meanwhile, the reply is CLOCK_STEP_HOLD.
3. A SET that committed (EXTERNAL_REVIEW_REQUIRED) must extend exactly the witnessed tree by
   one leaf; if the store changed between the floor round and the commit, the reply says
   UNWITNESSED_BASE_HOLD. That is a flag for the reviewer only: CoordinatedStore.adjudicate() does
   not see it, and a finalized flagged commit makes every later round a WITNESSED_FORK_HOLD.

So no success and no state leaves the writer unless a quorum of witnesses holds exactly the
checkpoint that contains it. Joint local rollback of store, anchor and local witness (NR-01) is
answered with WITNESSED_ROLLBACK_HOLD (evidence available) or UNWITNESSED_HOLD (evidence withheld).

Requests are served one at a time. One that waited longer than QUEUE_BUDGET is answered with
BUSY_HOLD and has changed nothing, so abandoned requests cannot block the others for long.

Not shown: the floor check is not inside the SQLite write transaction. A swap of the database
files during the floor round can still produce an unacknowledged commit on an unwitnessed base;
the next floor round then holds (fork or rollback). A fence inside the transaction belongs to
P0-5. Not part of any research version. Release decision: NO-GO.
"""
from __future__ import annotations

import threading

from anchored_writer_v0724 import AnchoredWriterCore
from commit_log_v0724 import CommitLog
from commit_coordinator_v0724 import CoordinatedStore
from state_engine_v0724 import StateEngine
from writer_wire_v0724 import SET, STATUS, WriterError
from witness_floor_v0724 import WITNESSED, ClockStepped, FloorResult, WitnessFloor

QUEUE_BUDGET = 10       # seconds a request may wait for the requests before it


class WitnessedWriterCore:
    def __init__(self, engine: StateEngine, capability, anchor, floor: WitnessFloor):
        if not isinstance(floor, WitnessFloor):
            raise WriterError('a witnessed writer needs a WitnessFloor')
        self._core = AnchoredWriterCore(engine, capability, anchor)   # validates engine and capability
        self._diagnosis = CoordinatedStore(engine, capability, anchor)  # read-only diagnose()
        report, _ = engine.verified_history()
        if not floor.origin.endswith('/' + report['store_id']):
            raise WriterError('witness floor origin is not bound to this store')
        self.engine = engine
        self._floor = floor
        self._lock = threading.RLock()
        self.last_floor: FloorResult | None = None
        self._anchored = self._diagnosis.diagnose().anchored_version    # for BUSY_HOLD only

    @staticmethod
    def _held(code, assessment, rid, floor=None):
        reply = {'ok': False, 'error': 'HOLD', 'assessment': code, 'anchored_version': assessment.anchored_version}
        if floor is not None:
            reply['witness_floor'] = floor.summary()
        if type(rid) is bytes and len(rid) == 16:
            reply['request_id'] = rid.hex()
        return reply

    def dispatch(self, op, rid, body):
        if not self._lock.acquire(timeout=QUEUE_BUDGET):
            return {'ok': False, 'error': 'HOLD', 'assessment': 'BUSY_HOLD', 'anchored_version': self._anchored,
                    **({'request_id': rid.hex()} if op == SET and type(rid) is bytes else {})}
        try:
            return self._dispatch(op, rid, body)
        finally:
            self._lock.release()

    def _dispatch(self, op, rid, body):
        if op not in (STATUS, SET):
            return self._core.dispatch(op, rid, body)
        assessment = self._diagnosis.diagnose()
        self._anchored = assessment.anchored_version
        if assessment.code != 'MATCH':
            return self._held(assessment.code, assessment, rid if op == SET else None)
        try:
            log = CommitLog.from_engine(self.engine, self._floor.origin)
        except Exception:
            return self._held('INVALID_DB_HOLD', assessment, rid)
        anchored = self._diagnosis.anchor.status().committed
        if (log.head_version, log.head_digest.hex()) != (anchored.version, anchored.digest):
            return self._held('UNANCHORED_LOG_HOLD', assessment, rid)
        floor = self.last_floor = self._floor.witness(log)
        if floor.code != WITNESSED:
            return self._held(floor.code, assessment, rid, floor)
        reply = self._core.dispatch(op, rid, body)
        if reply.get('ok') is True and not self._covered(log, op, rid, reply):
            return self._held('UNWITNESSED_REPLY_HOLD', assessment, rid, floor)
        if reply.get('error') == 'EXTERNAL_REVIEW_REQUIRED' and not self._based_on_floor(log, rid):
            return self._held('UNWITNESSED_BASE_HOLD', assessment, rid, floor)
        if reply.get('ok') is True:
            try:
                self._floor.release(floor)
            except ClockStepped:
                return self._held('CLOCK_STEP_HOLD', assessment, rid, floor)
        return reply

    @staticmethod
    def _covered(log, op, rid, reply) -> bool:
        if op == STATUS:
            return reply.get('version') == log.head_version and reply.get('digest') == log.head_digest.hex()
        committed = log.receipt(rid)
        return (reply.get('already_committed') is True and committed is not None
                and (committed[0], committed[1].hex()) == (reply.get('version'), reply.get('digest')))

    def _based_on_floor(self, log, rid) -> bool:
        """The new commit is rid's and its history extends exactly the witnessed tree."""
        try:
            grown = CommitLog.from_engine(self.engine, self._floor.origin)
        except Exception:
            return False
        committed = grown.receipt(rid)
        return (grown.size == log.size + 1 and committed is not None and committed[0] == grown.head_version
                and grown.root_at(log.size) == log.root)
