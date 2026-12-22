"""A lab witness cosigns size 6, loses its state file and is started again. Does it now cosign the
smaller, rolled-back size 4 of the same log?  Usage: python repro_witness_amnesia.py PROTOTYPES_DIR
Exit 1: it does."""
import os, sys, tempfile
from pathlib import Path
base = Path(sys.argv[1]).resolve()
sys.path[:0] = [str(base / 'witness_lab'), str(base / 'merkle_audit_log')]
import inspect
import note as n
from lab_log import LabLog
from witness import Witness
log = LabLog('equal3.example/log')
log.append(*[b'e%d' % i for i in range(4)])
old = log.snapshot()
log.append(b'e4', b'e5')
with tempfile.TemporaryDirectory() as d:
    db, signer = Path(d) / 'w.sqlite', n.Signer('witness.example/a', n.TYPE_COSIGNATURE_V1)
    first = {'create': True} if 'create' in inspect.signature(Witness).parameters else {}
    keys = {'equal3.example/log': [log.signer.verifier]}
    print('size 6:', Witness(db, signer, keys, **first).add_checkpoint(log.request_for(0))[0])
    os.unlink(db)
    try:
        status = Witness(db, signer, keys).add_checkpoint(old.request_for(0))[0]
    except Exception as exc:
        print('restart without the state refused:', type(exc).__name__)
        sys.exit(0)
    print('size 4 after the restart:', status)
    sys.exit(status == 200)
