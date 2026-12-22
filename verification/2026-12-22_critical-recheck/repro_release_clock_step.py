"""Release wait of the witnessed floor when NTP steps the wall clock forward by 3600 s after the
first second of the wait. Prints the seconds that really passed (monotonic) before the reply left.
Usage: python repro_release_clock_step.py PROTOTYPES_DIR   Exit 1: the reply left early."""
import inspect, sys
from pathlib import Path
base = Path(sys.argv[1]).resolve()
for d in (base.parent / 'research', base / 'merkle_audit_log', base / 'engine_split', base / 'witness_lab', base / 'witnessed_floor'):
    sys.path.insert(0, str(d))
import test_witnessed_floor as t
from floor_lab import Clock

wall, real = Clock(1_800_000_000), Clock(0)
steps = []
def sleep(seconds):
    s = min(seconds, 1)
    real.sleep(s); wall.sleep(s)
    if not steps:
        steps.append(1); wall.sleep(3600)
case = next(c for c in vars(t).values() if inspect.isclass(c) and 'floor' in vars(c) and hasattr(c, 'signed'))('setUp')
case.setUp()
case.clock = wall
kw = {'monotonic': real} if 'monotonic' in inspect.signature(t.wf.WitnessFloor).parameters else {}
floor = case.floor(sleep=sleep, **kw)
r = t.wf.FloorResult(t.wf.WITNESSED, floor.origin, 3, b'\0' * 32, 3, (), (), wall())
floor.release(r)
need = 2 * t.SKEW + 1
print('needed %d s, really waited %d s' % (need, real()))
case.doCleanups()
sys.exit(real() < need)
