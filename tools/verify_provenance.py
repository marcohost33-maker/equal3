#!/usr/bin/env python3
"""Verify that this repository's imported files are byte-identical to their sources.

What it checks (fail-closed, exit 1 on any deviation):
  1. evidence/manifests/MANIFEST_V0722.sha256 has the pinned SHA-256 below
     (the manifest shipped inside the v0.7.22 research bundle).
  2. Every row of evidence/manifests/PATH_MAPPING.tsv is well formed, points to a
     regular file inside the repository, and that file has the recorded SHA-256.
  3. Every manifest entry is mapped exactly once, with the manifest's own hash.
     Bundle rows that are not in the manifest are rejected (only the manifest
     file itself is allowed, because a manifest cannot list itself).
  4. Expected counts (bundle files, manifest entries) match, so an empty or
     truncated manifest/mapping cannot pass silently.
  5. Native research versions (produced in this repository, docs/ADR-005): each has
     a manifest with a pinned SHA-256 and an expected entry count. Every entry is a
     regular file inside research/, reports/ or evidence/ with the recorded hash. A
     native version is a snapshot of the whole research record: it must list every
     file of the versions before it (the v0.7.22 import and earlier native
     versions, manifests included) with the same hash, so a version cannot drop or
     change an inherited file without failing here.
     A native manifest must be a regular file under evidence/manifests/ that is
     not already part of the record; its paths must be in normal form.
  6. The imported directories (research/, reports/, evidence/) contain no file
     that is neither mapped nor listed by a native manifest, except the explicitly
     allowed repository notes below. The walk is fail-closed (record_files): a
     symlink, any other non-regular entry, an unreadable directory or a file name
     the manifest format cannot carry fails. __pycache__ directories (bytecode is
     never part of a version) may hold only *.pyc files that are neither
     unchecked-hash (PEP 552) nor tracked by git.

What it does NOT prove: authenticity. The manifests are unsigned SHA-256 lists
produced by the same research process (finding NR-08 in the audits); a native
manifest is produced in this repository, by the same channel as the code it lists.
This tool detects drift and accidental edits relative to those lists; it cannot
detect a coordinated rewrite of files, mapping, manifests and this script.

Usage: python tools/verify_provenance.py [--root DIR] [--snapshot MANIFEST]
Stdlib only, Python >= 3.9.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath

MAPPING_REL = 'evidence/manifests/PATH_MAPPING.tsv'
MANIFEST_REL = 'evidence/manifests/MANIFEST_V0722.sha256'
MANIFEST_SHA256 = 'fa6256361d7a9d45b52e1f4eae6880631e7851a6fae6422247575aea0f8ff5f8'
BUNDLE_PREFIX = 'Equal3_v0722_Research/'
BUNDLE_SOURCE = 'bundle:EQUAL3_v0722_REQUEST_LINEAGE_REAUDIT_2026-10-25.zip'
HEADER = ['source', 'original_path', 'repo_path', 'sha256']
EXPECTED_BUNDLE_FILES = 382
EXPECTED_MANIFEST_ENTRIES = 381
IMPORTED_DIRS = ('research', 'reports', 'evidence')
NATIVE_V0723_SHA256 = 'a5fd6a2d1b423ca9016bf40bbf89d8e1b41b115612f5d1fd42cc1c16f37776f1'
NATIVE_V0723_ENTRIES = 439
NATIVE_V0724_SHA256 = '51d7f33c4cc4bfaaed41f8b7d9c4a2b8914f24d76b326c3dca0b4bb78d1eb73e'
NATIVE_V0724_ENTRIES = 490
ALLOWED_UNMAPPED = frozenset({MAPPING_REL, 'evidence/README.md', 'reports/README.md'})
# Native research versions, oldest first: (version, manifest path, pinned SHA-256, entries).
# A new version appends a row; a row is never edited once the version is published.
NATIVE_VERSIONS = (
    ('0.7.23', 'evidence/manifests/MANIFEST_V0723.sha256', NATIVE_V0723_SHA256, NATIVE_V0723_ENTRIES),
    ('0.7.24', 'evidence/manifests/MANIFEST_V0724.sha256', NATIVE_V0724_SHA256, NATIVE_V0724_ENTRIES),
)
HEX64 = re.compile(r'^[0-9a-f]{64}$')
MANIFEST_LINE = re.compile(r'^([0-9a-f]{64}) [ *](.+)$')


class ProvenanceError(Exception):
    pass


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def _safe_rel(rel: str, what: str) -> PurePosixPath:
    if not rel or '\\' in rel or rel.startswith('/') or re.match(r'^[A-Za-z]:', rel):
        raise ProvenanceError('%s is not a relative POSIX path: %r' % (what, rel))
    if not rel.isprintable():
        raise ProvenanceError('%s has a file name the manifest format cannot carry: %r' % (what, rel))
    p = PurePosixPath(rel)
    if any(part in ('', '.', '..') for part in p.parts):
        raise ProvenanceError('%s contains a forbidden segment: %r' % (what, rel))
    if str(p) != rel:
        # 'a//b', 'a/./b' and 'a/b/' name the same file as 'a/b'; only one spelling is accepted
        raise ProvenanceError('%s is not in normal form: %r' % (what, rel))
    return p


def parse_manifest(text: str) -> dict:
    entries = {}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = MANIFEST_LINE.match(line)
        if not m:
            raise ProvenanceError('manifest line %d malformed' % n)
        digest, rel = m.group(1), m.group(2)
        _safe_rel(rel, 'manifest line %d path' % n)
        if rel in entries:
            raise ProvenanceError('manifest lists %r twice' % rel)
        entries[rel] = digest
    return entries


def parse_mapping(text: str) -> list:
    lines = text.splitlines()
    if not lines or lines[0].split('\t') != HEADER:
        raise ProvenanceError('mapping header must be %r' % '\t'.join(HEADER))
    rows = []
    for n, line in enumerate(lines[1:], 2):
        fields = line.split('\t')
        if len(fields) != 4 or not all(fields):
            raise ProvenanceError('mapping line %d must have 4 non-empty fields' % n)
        source, original, repo_path, digest = fields
        if not HEX64.match(digest):
            raise ProvenanceError('mapping line %d: bad sha256' % n)
        _safe_rel(original, 'mapping line %d original_path' % n)
        _safe_rel(repo_path, 'mapping line %d repo_path' % n)
        rows.append((source, original, repo_path, digest))
    return rows


def _check_file(root: Path, rel: str, digest: str, what: str):
    target = root / rel
    try:
        target.resolve().relative_to(root)
    except ValueError:
        raise ProvenanceError('%s escapes the repository: %s' % (what, rel))
    if target.is_symlink() or not target.is_file():
        raise ProvenanceError('not a regular file: %s' % rel)
    if _sha256(target) != digest:
        raise ProvenanceError('content differs from recorded SHA-256: %s' % rel)


def _in_imported_dirs(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    return len(parts) > 1 and parts[0] in IMPORTED_DIRS and '__pycache__' not in parts


def _check_pyc(path: Path, rel: str):
    """Bytecode is local, not part of a version, but it must not be able to replace its source.

    An unchecked-hash pyc (PEP 552: flags bit 0 set, bit 1 clear) is loaded without looking at
    the source, so it would run whatever it contains next to an unchanged, verified module."""
    with open(path, 'rb') as f:
        header = f.read(8)
    if len(header) == 8:
        flags = int.from_bytes(header[4:8], 'little')
        if flags & 1 and not flags & 2:
            raise ProvenanceError('unchecked-hash pyc in the record (loaded without its source): %s' % rel)


def _git_tracked_bytecode(root: Path) -> list:
    """Paths under __pycache__ that git tracks; [] when git is missing or root is no work tree."""
    git = shutil.which('git')
    if git is None:
        return []
    base = [git, '-c', 'safe.directory=%s' % root, '-C', str(root)]
    probe = subprocess.run(base + ['rev-parse', '--is-inside-work-tree'], capture_output=True)
    if probe.returncode != 0:
        if b'not a git repository' in probe.stderr:
            return []
        raise ProvenanceError('git cannot read the work tree: %s'
                              % probe.stderr.decode('utf-8', 'replace').strip())
    out = subprocess.run(base + ['ls-files', '-z', '--'] + list(IMPORTED_DIRS),
                         capture_output=True, check=False)
    if out.returncode != 0:
        raise ProvenanceError('git ls-files failed: %s' % out.stderr.decode('utf-8', 'replace').strip())
    names = [n.decode('utf-8', 'surrogateescape') for n in out.stdout.split(b'\0') if n]
    return sorted(n for n in names if '__pycache__' in PurePosixPath(n).parts)


def record_files(root: Path) -> list:
    """Every regular file of the record (research/, reports/, evidence/), sorted, fail-closed.

    Nothing is skipped silently: a symlink (to a file or a directory, inside or outside the
    repository), any other non-regular entry, a directory that cannot be read and a file name the
    manifest format cannot carry all fail. __pycache__ directories may hold only regular *.pyc
    files, are not returned, and their bytecode must not be unchecked-hash or tracked by git."""
    root = Path(root).resolve()

    def onerror(exc):
        raise ProvenanceError('cannot read %s: %s' % (exc.filename, exc.strerror or exc))

    files = []
    for top in IMPORTED_DIRS:
        base = root / top
        try:
            st = os.lstat(base)
        except FileNotFoundError:
            continue
        except OSError as exc:
            onerror(exc)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ProvenanceError('record directory is a symlink or not a directory: %s' % top)
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False, onerror=onerror):
            here = Path(dirpath)
            in_pycache = here.name == '__pycache__'
            for name in sorted(dirnames + filenames):
                path = here / name
                rel = path.relative_to(root).as_posix()
                if not rel.isprintable():
                    raise ProvenanceError('file name the manifest format cannot carry: %r' % rel)
                try:
                    st = os.lstat(path)
                except OSError as exc:
                    onerror(exc)
                if stat.S_ISLNK(st.st_mode):
                    raise ProvenanceError('symlink in the record: %s' % rel)
                if stat.S_ISDIR(st.st_mode):
                    if in_pycache:
                        raise ProvenanceError('directory inside __pycache__: %s' % rel)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    raise ProvenanceError('not a regular file: %s' % rel)
                if in_pycache:
                    if not name.endswith('.pyc'):
                        raise ProvenanceError('file other than bytecode in __pycache__: %s' % rel)
                    _check_pyc(path, rel)
                    continue
                if '__pycache__' in PurePosixPath(rel).parts:   # unreachable; kept fail-closed
                    raise ProvenanceError('file below __pycache__: %s' % rel)
                files.append(rel)
    tracked = _git_tracked_bytecode(root)
    if tracked:
        raise ProvenanceError('bytecode under __pycache__ is tracked by git: %s' % ', '.join(tracked[:5]))
    return sorted(files)


def _check_manifest_rel(rel: str, version: str, known) -> None:
    """A native manifest lives in evidence/manifests/ and is not already a file of the record."""
    parts = _safe_rel(rel, 'native manifest path of %s' % version).parts
    if len(parts) < 3 or parts[:2] != ('evidence', 'manifests') or not _in_imported_dirs(rel):
        raise ProvenanceError('native manifest of %s must be under evidence/manifests/: %s' % (version, rel))
    if rel in known or rel in ALLOWED_UNMAPPED:
        raise ProvenanceError('native manifest path of %s is already part of the record: %s'
                              % (version, rel))


def verify_native(root: Path, versions, inherited: dict) -> dict:
    """Check the native manifests in order; return {path: sha256} of everything they list.

    `inherited` maps repository paths of the import to their hashes; each version must list
    all of them and everything the versions before it listed (manifest files included)."""
    known = dict(inherited)
    for version, rel, pinned, expected in versions:
        _check_manifest_rel(rel, version, known)
        path = root / rel
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            raise ProvenanceError('missing native manifest of %s: %s' % (version, rel))
        try:
            inside = path.resolve().relative_to(root) == PurePosixPath(rel)
        except ValueError:
            inside = False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or not inside:
            raise ProvenanceError('native manifest of %s is not a regular file in the record: %s'
                                  % (version, rel))
        if not HEX64.match(pinned) or _sha256(path) != pinned:
            raise ProvenanceError('native manifest of %s differs from the pinned value' % version)
        entries = parse_manifest(path.read_text(encoding='utf-8'))
        if len(entries) != expected:
            raise ProvenanceError('native manifest of %s has %d entries, expected %d'
                                  % (version, len(entries), expected))
        for entry, digest in entries.items():
            if not _in_imported_dirs(entry) or entry in ALLOWED_UNMAPPED or entry == rel:
                raise ProvenanceError('native manifest of %s lists a path outside the record: %s'
                                      % (version, entry))
            _check_file(root, entry, digest, 'native manifest entry')
        dropped = sorted(p for p in known if entries.get(p) != known[p])
        if dropped:
            raise ProvenanceError('native manifest of %s does not list inherited files unchanged: %s'
                                  % (version, ', '.join(dropped[:5])))
        known.update(entries)
        known[rel] = pinned
    return known


def verify(root: Path, expected_bundle: int = EXPECTED_BUNDLE_FILES,
           expected_manifest: int = EXPECTED_MANIFEST_ENTRIES,
           manifest_sha256: str = MANIFEST_SHA256, native_versions=None) -> dict:
    root = Path(root).resolve()
    manifest_path = root / MANIFEST_REL
    mapping_path = root / MAPPING_REL
    for p in (manifest_path, mapping_path):
        if not p.is_file():
            raise ProvenanceError('missing %s' % p.relative_to(root).as_posix())
    if _sha256(manifest_path) != manifest_sha256:
        raise ProvenanceError('manifest SHA-256 differs from the pinned value')
    manifest = parse_manifest(manifest_path.read_text(encoding='utf-8'))
    if len(manifest) != expected_manifest:
        raise ProvenanceError('manifest has %d entries, expected %d' % (len(manifest), expected_manifest))
    rows = parse_mapping(mapping_path.read_text(encoding='utf-8'))
    seen_targets, seen_bundle = set(), {}
    for source, original, repo_path, digest in rows:
        if repo_path in seen_targets:
            raise ProvenanceError('repo_path mapped twice: %s' % repo_path)
        seen_targets.add(repo_path)
        _check_file(root, repo_path, digest, 'repo_path')
        if source == BUNDLE_SOURCE:
            if not original.startswith(BUNDLE_PREFIX):
                raise ProvenanceError('bundle row without bundle prefix: %s' % original)
            inner = original[len(BUNDLE_PREFIX):]
            if inner in seen_bundle:
                raise ProvenanceError('bundle file mapped twice: %s' % inner)
            seen_bundle[inner] = digest
    if len(seen_bundle) != expected_bundle:
        raise ProvenanceError('mapping has %d bundle rows, expected %d' % (len(seen_bundle), expected_bundle))
    manifest_name = PurePosixPath(MANIFEST_REL).name
    for inner, digest in seen_bundle.items():
        if inner == manifest_name:
            if digest != manifest_sha256:
                raise ProvenanceError('manifest row hash differs from pinned value')
            continue
        if inner not in manifest:
            raise ProvenanceError('bundle row not listed in manifest: %s' % inner)
        if manifest[inner] != digest:
            raise ProvenanceError('mapping hash differs from manifest: %s' % inner)
    missing = sorted(set(manifest) - set(seen_bundle))
    if missing:
        raise ProvenanceError('manifest entries without mapping: %s' % ', '.join(missing[:5]))
    versions = NATIVE_VERSIONS if native_versions is None else native_versions
    inherited = {repo_path: digest for _, _, repo_path, digest in rows if _in_imported_dirs(repo_path)}
    native = verify_native(root, versions, inherited)
    covered = set(seen_targets) | set(native)
    unmapped = [rel for rel in record_files(root) if rel not in covered and rel not in ALLOWED_UNMAPPED]
    if unmapped:
        raise ProvenanceError('unmapped files in imported directories: %s' % ', '.join(unmapped[:5]))
    return {'rows': len(rows), 'bundle_rows': len(seen_bundle), 'manifest_entries': len(manifest),
            'other_rows': len(rows) - len(seen_bundle),
            'native': [(v, e) for v, _, _, e in versions]}


def snapshot(root: Path, manifest_rel: str) -> str:
    """Manifest text of a native version: every file of the record except the repository notes,
    __pycache__ and the manifest itself, sorted, in `sha256sum` format. Fails like the check does
    on anything the record walk refuses (record_files)."""
    root = Path(root).resolve()
    lines = []
    for rel in record_files(root):
        if rel in ALLOWED_UNMAPPED or rel == manifest_rel:
            continue
        _safe_rel(rel, 'record path')
        lines.append('%s  %s\n' % (_sha256(root / rel), rel))
    return ''.join(sorted(lines, key=lambda l: l[66:]))


def write_snapshot(root: Path, manifest_rel: str) -> str:
    """Create the manifest of a new native version; never overwrite, only in evidence/manifests/."""
    root = Path(root).resolve()
    _check_manifest_rel(manifest_rel, 'the new version', ())
    target = root / manifest_rel
    if os.path.lexists(target):
        raise ProvenanceError('refusing to overwrite an existing file: %s' % manifest_rel)
    text = snapshot(root, manifest_rel)
    with open(target, 'x', encoding='utf-8', newline='\n') as f:
        f.write(text)
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--root', default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument('--snapshot', metavar='MANIFEST',
                    help='write the manifest of a new native version to this repository path, '
                         'print its SHA-256 and entry count, and verify nothing')
    args = ap.parse_args(argv)
    if args.snapshot:
        root = Path(args.root).resolve()
        try:
            text = write_snapshot(root, args.snapshot)
        except (ProvenanceError, OSError) as exc:
            print('SNAPSHOT FAIL: %s' % exc)
            return 1
        print('SNAPSHOT %s sha256 %s entries %d' % (args.snapshot, _sha256(root / args.snapshot),
                                                     text.count('\n')))
        return 0
    try:
        result = verify(Path(args.root))
    except (ProvenanceError, OSError, UnicodeDecodeError) as exc:
        print('PROVENANCE FAIL: %s' % exc)
        return 1
    print('PROVENANCE OK: %(rows)d mapped files verified (%(bundle_rows)d bundle files against '
          '%(manifest_entries)d manifest entries + manifest itself; %(other_rows)d supplementary files)' % result)
    for version, entries in result['native']:
        print('PROVENANCE OK: native version %s, %d files, inherits the import unchanged' % (version, entries))
    return 0


if __name__ == '__main__':
    sys.exit(main())
