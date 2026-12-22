#!/usr/bin/env python3
"""How research v0.7.24 was derived from the prototypes (ADR-005). Release decision: NO-GO.

    python evidence/v0.7.24/adopt_prototypes.py generate          write the renamed copies (once)
    python evidence/v0.7.24/adopt_prototypes.py record COMMIT     compare research/ with the prototypes
        at COMMIT and write adoption.json and changes_after_rename.diff: every file either equals the
        renamed copy or its difference is in the diff
    python evidence/v0.7.24/adopt_prototypes.py check COMMIT      the same comparison against the recorded
        files; exit 1 if anything differs

The rename is mechanical: module names (RENAME), a note at the top of the docstring, and nothing else. New names
are needed because v0.7.23 files are never edited, and because the v0.7.23 test scans eq3_*.py.
Unchanged v0.7.23 modules are used as they are: eq3_anchor_types, eq3_runtime_gate,
eq3_runtime_evidence, eq3_wal_gate, eq3_provision, eq3_anchor_lab.
"""
import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
P = 'prototypes/'
FILES = {   # prototype -> research
    P + 'engine_split/eq3_engine.py': 'state_engine_v0724.py',
    P + 'engine_split/eq3_wire.py': 'writer_wire_v0724.py',
    P + 'engine_split/eq3_coordinator.py': 'commit_coordinator_v0724.py',
    P + 'engine_split/eq3_anchored_writer.py': 'anchored_writer_v0724.py',
    P + 'engine_split/eq3_writer_service.py': 'writer_service_v0724.py',
    P + 'merkle_audit_log/merkle_log.py': 'merkle_log_v0724.py',
    P + 'witness_lab/note.py': 'tlog_note_v0724.py',
    P + 'witnessed_floor/eq3_commit_log.py': 'commit_log_v0724.py',
    P + 'witnessed_floor/eq3_witness_floor.py': 'witness_floor_v0724.py',
    P + 'witnessed_floor/eq3_witnessed_writer.py': 'witnessed_writer_v0724.py',
    P + 'writer_os_policy/eq3_os_hardening.py': 'os_hardening_v0724.py',
    # lab only, never in the writer build
    P + 'witness_lab/witness.py': 'witness_lab_v0724.py',
    P + 'witness_lab/http_witness.py': 'http_witness_lab_v0724.py',
    P + 'witness_lab/lab_log.py': 'log_lab_v0724.py',
    P + 'witnessed_floor/floor_lab.py': 'floor_lab_v0724.py',
    P + 'writer_os_policy/eq3_launch_lab.py': 'launch_lab_v0724.py',
    P + 'writer_os_policy/lab_writer_main.py': 'writer_main_lab_v0724.py',
    P + 'writer_os_policy/lab_adversary.py': 'adversary_lab_v0724.py',
    # tests
    P + 'engine_split/test_engine_split.py': 'test_engine_split_v0724.py',
    P + 'engine_split/test_wire_budget.py': 'test_wire_budget_v0724.py',
    P + 'engine_split/test_wire_receipt.py': 'test_wire_receipt_v0724.py',
    P + 'merkle_audit_log/test_merkle_log.py': 'test_merkle_log_v0724.py',
    P + 'witness_lab/test_witness_lab.py': 'test_witness_lab_v0724.py',
    P + 'witnessed_floor/test_witnessed_floor.py': 'test_witnessed_floor_v0724.py',
    P + 'writer_os_policy/test_writer_os_policy.py': 'test_writer_os_policy_v0724.py',
}
NEW = {   # files of this version without a prototype
    'mutate_v0724.py': 'mutation runner of this version', 'DISTRIBUTION_V0724.txt': 'files of the writer build',
    'systemd_lab_v0724.py': 'the units of this version under systemd', 'test_systemd_units_v0724.py': 'its tests',
}
UNITS = ('eq3-writer.service', 'eq3-writer.socket', 'eq3-witness@.service', 'eq3-witness@.socket')
NAMES = {Path(a).stem: Path(b).stem for a, b in FILES.items()
         if Path(a).stem.startswith(('eq3_', 'lab_')) or Path(a).stem in ('floor_lab', 'http_witness')}
RENAME = [(re.compile(r'\b%s\b' % re.escape(a)), b) for a, b in sorted(NAMES.items())]
IMPORTS = [   # plain names that are also ordinary words: only the import statements change
    (re.compile(r'^import note as n\b', re.M), 'import tlog_note_v0724 as n'),
    (re.compile(r'^import witness as witness_mod\b', re.M), 'import witness_lab_v0724 as witness_mod'),
    (re.compile(r'^( *)from witness import ', re.M), r'\1from witness_lab_v0724 import '),
    (re.compile(r'^import merkle_log as ml\b', re.M), 'import merkle_log_v0724 as ml'),
    (re.compile(r'^import merkle_log\b', re.M), 'import merkle_log_v0724 as merkle_log'),
]
HEAD = '''"""Research v0.7.24, adopted from {source} (ADR-005, evidence/v0.7.24/adoption.json).
Release decision: NO-GO. The text below is the prototype's docstring.

'''


def renamed(source, text):
    if source.endswith(('.service', '.socket')):
        return text
    for pattern, new in RENAME + IMPORTS:
        text = pattern.sub(new, text)
    start = text.index('"""')
    return text[:start] + HEAD.format(source=source) + text[start + 3:]


def main(argv):
    pairs = {**FILES, **{P + 'writer_os_policy/' + u: u for u in UNITS}}
    if argv[:1] == ['generate']:
        for source, name in pairs.items():
            target = ROOT / 'research' / name
            if target.exists():
                raise SystemExit('exists: ' + name)
            target.write_text(renamed(source, (ROOT / source).read_text(encoding='utf-8')), encoding='utf-8')
        return 0
    if len(argv) != 2 or argv[0] not in ('record', 'check'):
        raise SystemExit(__doc__)
    unmapped = sorted({p.name for pattern in ('*0724*', '*.service', '*.socket') for p in (ROOT / 'research').glob(pattern)}
                      - set(pairs.values()) - set(NEW))
    if unmapped:
        raise SystemExit('neither adopted nor listed as new: ' + ', '.join(unmapped))
    commit = subprocess.run(['git', 'rev-parse', argv[1]], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    rows, diffs = [], []
    for source, name in pairs.items():
        original = subprocess.run(['git', 'show', '%s:%s' % (commit, source)], cwd=ROOT, capture_output=True,
                                  check=True).stdout.decode('utf-8')
        expected = renamed(source, original)
        actual = (ROOT / 'research' / name).read_text(encoding='utf-8')
        diff = list(difflib.unified_diff(expected.splitlines(True), actual.splitlines(True),
                                         'renamed/' + name, 'research/' + name))
        changed = sum(l[:1] in '+-' and not l.startswith(('+++', '---')) for l in diff)
        rows.append({'research': 'research/' + name, 'prototype': source,
                     'prototype_sha256': hashlib.sha256(original.encode()).hexdigest(),
                     'sha256': hashlib.sha256(actual.encode()).hexdigest(),
                     'identical_after_rename': not diff, 'changed_lines': changed})
        diffs += diff
    new = [{'research': 'research/' + name, 'what': what,
            'sha256': hashlib.sha256((ROOT / 'research' / name).read_bytes()).hexdigest()} for name, what in NEW.items()]
    out = Path(__file__).parent
    record = {'version': '0.7.24-research', 'prototypes_at': commit, 'files': rows, 'new_files': new}
    if argv[0] == 'record':
        (out / 'adoption.json').write_text(json.dumps(record, indent=1) + '\n')
        (out / 'changes_after_rename.diff').write_text(''.join(diffs), encoding='utf-8')
    else:   # the commit may be another one with the same prototype files
        recorded = json.loads((out / 'adoption.json').read_text())
        if ((recorded['files'], recorded['new_files']) != (rows, new)
                or (out / 'changes_after_rename.diff').read_text(encoding='utf-8') != ''.join(diffs)):
            raise SystemExit('research/ or the prototypes differ from the recorded adoption')
    for r in rows:
        print('%-36s %s' % (r['research'][9:], 'identical after rename' if r['identical_after_rename']
                            else '%d changed lines' % r['changed_lines']))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
