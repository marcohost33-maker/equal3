"""Tests for tools/verify_provenance.py (stdlib unittest).

Each negative case starts from a fixture that passes (positive control), applies
exactly one corruption, and must fail. Run: python -m unittest -v tools/test_verify_provenance.py
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_provenance as vp  # noqa: E402

PREFIX = vp.BUNDLE_PREFIX
SRC = vp.BUNDLE_SOURCE


def h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Fixture:
    """Small synthetic repository: 2 manifest entries + manifest + 1 supplementary file."""

    def __init__(self, base: Path):
        self.root = base / 'repo'
        self.files = {'research/a.py': b'print(1)\n', 'reports/b.md': b'# b\n',
                      'reports/supp.md': b'supplementary\n'}
        for rel, data in self.files.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        self.manifest_bytes = ('%s  a.py\n%s  b.md\n' % (h(self.files['research/a.py']),
                                                         h(self.files['reports/b.md']))).encode()
        self.write_manifest(self.manifest_bytes)
        self.rows = [[SRC, PREFIX + 'a.py', 'research/a.py', h(self.files['research/a.py'])],
                     [SRC, PREFIX + 'b.md', 'reports/b.md', h(self.files['reports/b.md'])],
                     [SRC, PREFIX + 'MANIFEST_V0722.sha256', vp.MANIFEST_REL, h(self.manifest_bytes)],
                     ['007acc2:06_WISSEN', '06_WISSEN/supp.md', 'reports/supp.md',
                      h(self.files['reports/supp.md'])]]
        self.write_mapping()

    def write_manifest(self, data: bytes):
        p = self.root / vp.MANIFEST_REL
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def write_mapping(self, header='\t'.join(vp.HEADER), rows=None):
        rows = self.rows if rows is None else rows
        text = header + '\n' + ''.join('\t'.join(r) + '\n' for r in rows)
        (self.root / vp.MAPPING_REL).write_text(text, encoding='utf-8', newline='\n')

    def verify(self, **kw):
        args = dict(expected_bundle=3, expected_manifest=2, manifest_sha256=h(self.manifest_bytes),
                    native_versions=())
        args.update(kw)
        return vp.verify(self.root, **args)


class VerifyProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.fx = Fixture(self.tmp)

    def assertFails(self, fragment, **kw):
        with self.assertRaises(vp.ProvenanceError) as ctx:
            self.fx.verify(**kw)
        self.assertIn(fragment, str(ctx.exception))

    def test_positive_control_passes(self):
        result = self.fx.verify()
        self.assertEqual(result, {'rows': 4, 'bundle_rows': 3, 'manifest_entries': 2, 'other_rows': 1,
                                  'native': []})

    def test_tampered_file_fails(self):
        (self.fx.root / 'research/a.py').write_bytes(b'print(2)\n')
        self.assertFails('content differs')

    def test_strongest_forger_file_and_mapping_rewritten_fails_on_manifest(self):
        forged = b'print(666)\n'
        (self.fx.root / 'research/a.py').write_bytes(forged)
        self.fx.rows[0][3] = h(forged)
        self.fx.write_mapping()
        self.assertFails('mapping hash differs from manifest')

    def test_rewritten_manifest_fails_on_pinned_hash(self):
        self.fx.write_manifest(self.fx.manifest_bytes.replace(b'a.py', b'c.py'))
        self.assertFails('pinned value')

    def test_tampered_supplementary_file_fails(self):
        (self.fx.root / 'reports/supp.md').write_bytes(b'changed\n')
        self.assertFails('content differs')

    def test_missing_file_fails(self):
        (self.fx.root / 'reports/b.md').unlink()
        self.assertFails('not a regular file')

    def test_manifest_entry_without_mapping_fails(self):
        self.fx.write_mapping(rows=[r for r in self.fx.rows if r[2] != 'reports/b.md'])
        self.assertFails('mapping has 2 bundle rows', expected_bundle=3)
        self.assertFails('manifest entries without mapping', expected_bundle=2)

    def test_bundle_row_not_in_manifest_fails(self):
        extra = self.fx.root / 'research/x.py'
        extra.write_bytes(b'x\n')
        self.fx.rows.append([SRC, PREFIX + 'x.py', 'research/x.py', h(b'x\n')])
        self.fx.write_mapping()
        self.assertFails('not listed in manifest', expected_bundle=4)

    def test_planted_unmapped_file_fails(self):
        (self.fx.root / 'research/planted_test.py').write_bytes(b'import os\n')
        self.assertFails('unmapped files')

    def test_planted_file_in_nested_evidence_dir_fails(self):
        p = self.fx.root / 'evidence/v9/x.log'
        p.parent.mkdir(parents=True)
        p.write_bytes(b'x\n')
        self.assertFails('unmapped files')

    def test_pycache_and_allowed_notes_are_ignored(self):
        cache = self.fx.root / 'research/__pycache__/a.cpython-313.pyc'
        cache.parent.mkdir()
        cache.write_bytes(b'\x00')
        (self.fx.root / 'evidence/README.md').write_bytes(b'# notes\n')
        self.assertEqual(self.fx.verify()['rows'], 4)

    def test_duplicate_repo_path_fails(self):
        self.fx.rows.append(list(self.fx.rows[0]))
        self.fx.write_mapping()
        self.assertFails('mapped twice')

    def test_path_traversal_fails(self):
        self.fx.rows[0][2] = '../outside.py'
        self.fx.write_mapping()
        self.assertFails('forbidden segment')

    def test_absolute_and_backslash_paths_fail(self):
        for bad in ('/etc/passwd', 'C:/x.py', 'research\\a.py'):
            self.fx.rows[0][2] = bad
            self.fx.write_mapping()
            self.assertFails('not a relative POSIX path')

    def test_empty_manifest_fails(self):
        self.fx.manifest_bytes = b''
        self.fx.write_manifest(b'')
        self.assertFails('manifest has 0 entries')

    def test_empty_mapping_fails(self):
        self.fx.write_mapping(rows=[])
        self.assertFails('mapping has 0 bundle rows')

    def test_wrong_header_fails(self):
        self.fx.write_mapping(header='a\tb\tc\td')
        self.assertFails('header')

    def test_malformed_row_fails(self):
        (self.fx.root / vp.MAPPING_REL).write_text('\t'.join(vp.HEADER) + '\nonly\ttwo\n', encoding='utf-8')
        self.assertFails('4 non-empty fields')

    def test_malformed_manifest_line_fails(self):
        data = self.fx.manifest_bytes + b'not a manifest line\n'
        self.fx.manifest_bytes = data
        self.fx.write_manifest(data)
        self.assertFails('malformed')

    def test_cli_returns_nonzero_for_foreign_tree(self):
        # The CLI always uses the pinned production constants; a foreign tree must fail.
        self.assertEqual(vp.main(['--root', str(self.fx.root)]), 1)

    def test_cli_returns_nonzero_for_missing_root(self):
        self.assertEqual(vp.main(['--root', str(self.tmp / 'does-not-exist')]), 1)


class RecordWalkTests(unittest.TestCase):
    """Review of v0.7.23 (2026-12-08), findings 1-3: what the unmapped walk must not skip."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.fx = Fixture(self.tmp)

    def assertFails(self, fragment):
        with self.assertRaises(vp.ProvenanceError) as ctx:
            self.fx.verify()
        self.assertIn(fragment, str(ctx.exception))

    def test_symlink_to_an_outside_directory_fails(self):
        outside = self.tmp / 'outside' / 'evilpkg'
        outside.mkdir(parents=True)
        (outside / '__init__.py').write_bytes(b'EVIL = 1\n')
        os.symlink(outside, self.fx.root / 'research' / 'evilpkg')
        self.assertFails('symlink')

    def test_symlink_to_a_directory_inside_the_repository_fails(self):
        (self.fx.root / 'prototypes').mkdir()
        (self.fx.root / 'prototypes' / 'x.py').write_bytes(b'x\n')
        os.symlink('../prototypes', self.fx.root / 'research' / 'protolink')
        self.assertFails('symlink')

    def test_symlink_to_a_mapped_file_fails(self):
        os.symlink('a.py', self.fx.root / 'research' / 'alias.py')
        self.assertFails('symlink')

    def test_other_files_in_pycache_fail(self):
        for rel in ('research/__pycache__/AUDIT_FAKE.md', 'reports/__pycache__/x.md',
                    'evidence/sub/__pycache__/y.log'):
            with self.subTest(rel=rel):
                p = self.fx.root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b'planted\n')
                try:
                    self.assertFails('__pycache__')
                finally:
                    p.unlink()

    def test_directory_inside_pycache_fails(self):
        d = self.fx.root / 'research/__pycache__/sub'
        d.mkdir(parents=True)
        (d / 'x.pyc').write_bytes(b'\x00')
        self.assertFails('__pycache__')

    def test_unchecked_hash_pyc_fails(self):
        # Python loads an unchecked-hash pyc without looking at the source (PEP 552)
        import importlib.util
        pyc = self.fx.root / 'research/__pycache__/a.cpython-313.pyc'
        pyc.parent.mkdir()
        header = importlib.util.MAGIC_NUMBER + (1).to_bytes(4, 'little') + b'\0' * 8
        pyc.write_bytes(header + b'code')
        self.assertFails('unchecked-hash')
        pyc.write_bytes(importlib.util.MAGIC_NUMBER + (3).to_bytes(4, 'little') + b'\0' * 8 + b'code')
        self.assertEqual(self.fx.verify()['rows'], 4)   # checked-hash: the source decides

    def test_pycache_tracked_by_git_fails(self):
        if shutil.which('git') is None:
            self.skipTest('git not installed')
        run = lambda *a: subprocess.run(['git', '-C', str(self.fx.root), *a], capture_output=True, check=True)
        run('init', '-q')
        pyc = self.fx.root / 'research/__pycache__/a.cpython-313.pyc'
        pyc.parent.mkdir()
        pyc.write_bytes(b'\x00')
        self.assertEqual(self.fx.verify()['rows'], 4)    # untracked bytecode is local, ignored
        run('add', '-f', 'research/__pycache__/a.cpython-313.pyc')
        self.assertFails('tracked by git')

    def test_unreadable_directory_fails(self):
        hidden = self.fx.root / 'research' / 'hidden'
        hidden.mkdir()
        (hidden / 'evil.py').write_bytes(b'x\n')
        real = os.scandir

        def scandir(path='.'):
            if os.fspath(path).rstrip(os.sep).endswith(os.sep + 'hidden'):
                raise PermissionError(13, 'Permission denied', os.fspath(path))
            return real(path)
        with mock.patch('os.scandir', scandir):
            with self.assertRaises(vp.ProvenanceError) as ctx:
                self.fx.verify()
        self.assertIn('cannot read', str(ctx.exception))

    def test_file_name_the_manifest_format_cannot_carry_fails(self):
        for name in ('a\u2028b.py', 'a\nb.py', 'a\x85b.py'):
            with self.subTest(name=repr(name)):
                p = self.fx.root / 'research' / name
                p.write_bytes(b'x\n')
                try:
                    self.assertFails('file name')
                    with self.assertRaises(vp.ProvenanceError):
                        vp.snapshot(self.fx.root, 'evidence/manifests/MANIFEST_V9.sha256')
                finally:
                    p.unlink()


class NativeVersionTests(unittest.TestCase):
    """A native version (ADR-005) on top of the imported fixture: snapshot, then one corruption."""

    REL = 'evidence/manifests/MANIFEST_V9.sha256'

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.fx = Fixture(self.tmp)
        new = self.fx.root / 'research/new_module.py'
        new.write_bytes(b'NEW = 1\n')
        self.write_snapshot()

    def write_snapshot(self):
        text = vp.snapshot(self.fx.root, self.REL)
        (self.fx.root / self.REL).write_text(text, encoding='utf-8', newline='\n')
        self.text = text
        self.version = ('9', self.REL, h(text.encode()), text.count('\n'))

    def write_manifest_text(self, text):
        (self.fx.root / self.REL).write_text(text, encoding='utf-8', newline='\n')
        self.version = ('9', self.REL, h(text.encode()), text.count('\n'))

    def verify(self, *versions):
        return self.fx.verify(native_versions=versions or (self.version,))

    def assertFails(self, fragment, *versions):
        with self.assertRaises(vp.ProvenanceError) as ctx:
            self.verify(*versions)
        self.assertIn(fragment, str(ctx.exception))

    def test_positive_control_passes(self):
        # 3 imported files + the import manifest + the new module
        self.assertEqual(self.verify()['native'], [('9', 5)])
        self.assertIn('research/new_module.py', self.text)
        self.assertNotIn(self.REL, self.text)
        self.assertNotIn(vp.MAPPING_REL, self.text)

    def test_without_the_native_version_the_new_file_is_unmapped(self):
        with self.assertRaises(vp.ProvenanceError) as ctx:
            self.fx.verify(native_versions=())
        self.assertIn('unmapped files', str(ctx.exception))

    def test_tampered_new_file_fails(self):
        (self.fx.root / 'research/new_module.py').write_bytes(b'NEW = 2\n')
        self.assertFails('content differs')

    def test_rewritten_native_manifest_fails_on_pinned_hash(self):
        pinned = self.version
        (self.fx.root / self.REL).write_text(self.text.replace('new_module', 'new_modul2'), encoding='utf-8')
        self.assertFails('differs from the pinned value', pinned)

    def test_strongest_forger_file_and_native_manifest_rewritten_fails_on_pin(self):
        pinned = self.version
        (self.fx.root / 'research/new_module.py').write_bytes(b'NEW = 666\n')
        self.write_snapshot()   # the forger re-snapshots; the pinned hash in the tool is unchanged
        self.assertFails('differs from the pinned value', pinned)

    def test_dropping_an_inherited_file_fails(self):
        lines = [l for l in self.text.splitlines(True) if not l.endswith('  reports/b.md\n')]
        self.write_manifest_text(''.join(lines))
        self.assertFails('does not list inherited files unchanged')

    def test_changing_an_inherited_file_fails(self):
        (self.fx.root / 'research/a.py').write_bytes(b'print(3)\n')
        self.write_snapshot()
        self.assertFails('content differs')   # the import mapping still holds the old hash

    def test_path_outside_the_record_fails(self):
        (self.fx.root / 'tools').mkdir()
        (self.fx.root / 'tools/x.py').write_bytes(b'x\n')
        self.write_manifest_text(self.text + '%s  tools/x.py\n' % h(b'x\n'))
        self.assertFails('outside the record')

    def test_listing_its_own_manifest_or_a_note_fails(self):
        for rel in (self.REL, 'evidence/README.md'):
            with self.subTest(rel=rel):
                (self.fx.root / 'evidence/README.md').write_bytes(b'# notes\n')
                self.write_manifest_text(self.text + '%s  %s\n' % ('0' * 64, rel))
                self.assertFails('outside the record')

    def test_wrong_entry_count_fails(self):
        version = self.version[:3] + (self.version[3] + 1,)
        self.assertFails('expected 6', version)

    def test_missing_native_manifest_fails(self):
        (self.fx.root / self.REL).unlink()
        self.assertFails('missing native manifest', ('9', self.REL, '0' * 64, 5))

    def test_file_added_after_the_version_is_unmapped(self):
        (self.fx.root / 'research/later.py').write_bytes(b'later\n')
        self.assertFails('unmapped files')

    def test_next_version_must_list_the_previous_one(self):
        first = self.version
        (self.fx.root / 'research/v10.py').write_bytes(b'v10\n')
        rel10 = 'evidence/manifests/MANIFEST_V10.sha256'
        text = vp.snapshot(self.fx.root, rel10)
        self.assertIn(self.REL, text)            # the earlier manifest is part of the record
        (self.fx.root / rel10).write_text(text, encoding='utf-8', newline='\n')
        second = ('10', rel10, h(text.encode()), text.count('\n'))
        self.assertEqual(self.verify(first, second)['native'], [('9', 5), ('10', 7)])
        dropped = ''.join(l for l in text.splitlines(True) if not l.endswith('new_module.py\n'))
        (self.fx.root / rel10).write_text(dropped, encoding='utf-8', newline='\n')
        second = ('10', rel10, h(dropped.encode()), dropped.count('\n'))
        self.assertFails('does not list inherited files unchanged', first, second)

    def test_aliased_spellings_of_a_path_fail(self):
        for alias in ('research//new_module.py', 'research/./new_module.py', 'research/new_module.py/'):
            with self.subTest(alias=alias):
                self.write_manifest_text(self.text + '%s  %s\n' % (h(b'NEW = 1\n'), alias))
                self.assertFails('not in normal form')

    def test_manifest_path_must_be_a_regular_file_inside_the_record(self):
        pinned = self.version
        outside = self.tmp / 'outside.sha256'
        outside.write_text(self.text, encoding='utf-8', newline='\n')
        (self.fx.root / self.REL).unlink()
        os.symlink(outside, self.fx.root / self.REL)
        self.assertFails('native manifest of 9 is not a regular file', pinned)

    def test_manifest_outside_evidence_manifests_fails(self):
        for rel in ('tools/M.sha256', 'research/M.sha256', 'evidence/README.md'):
            with self.subTest(rel=rel):
                p = self.fx.root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(self.text, encoding='utf-8', newline='\n')
                self.assertFails('must be under evidence/manifests/', ('9', rel, h(self.text.encode()), 5))

    def test_manifest_path_of_an_inherited_file_fails(self):
        self.assertFails('already part of the record', ('9', vp.MANIFEST_REL, h(self.fx.manifest_bytes), 2))

    def test_cli_snapshot_refuses_an_existing_file_and_other_folders(self):
        self.assertEqual(vp.main(['--root', str(self.fx.root), '--snapshot', self.REL]), 1)
        self.assertEqual((self.fx.root / self.REL).read_text(encoding='utf-8'), self.text)
        self.assertEqual(vp.main(['--root', str(self.fx.root), '--snapshot', 'evidence/README.md']), 1)
        self.assertEqual(vp.main(['--root', str(self.fx.root), '--snapshot', 'research/M.sha256']), 1)
        self.assertFalse((self.fx.root / 'research/M.sha256').exists())

    def test_cli_snapshot_writes_the_manifest(self):
        rel = 'evidence/manifests/MANIFEST_V11.sha256'
        self.assertEqual(vp.main(['--root', str(self.fx.root), '--snapshot', rel]), 0)
        self.assertTrue((self.fx.root / rel).is_file())


class RealRepositoryTest(unittest.TestCase):
    ROOT = Path(__file__).resolve().parent.parent

    def test_repository_matches_bundle_manifest(self):
        result = vp.verify(self.ROOT)
        self.assertEqual(result['bundle_rows'], vp.EXPECTED_BUNDLE_FILES)
        self.assertEqual(result['manifest_entries'], vp.EXPECTED_MANIFEST_ENTRIES)
        self.assertGreater(result['other_rows'], 0)

    def test_cli_returns_zero_for_repository(self):
        self.assertEqual(vp.main(['--root', str(self.ROOT)]), 0)


if __name__ == '__main__':
    unittest.main()
