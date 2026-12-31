# -*- coding: utf-8 -*-
"""Tests for the http_client_server release version preparation and validation."""

import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / '.github/scripts/release/version.py'
SPEC = importlib.util.spec_from_file_location('release_version', SCRIPT)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)
CRATES = ('cosmian_config_utils', 'cosmian_http_client', 'cosmian_logger')
FILES = (
    'Cargo.toml',
    'Cargo.lock',
    'CHANGELOG.md',
    'crate/config_utils/Cargo.toml',
    'crate/http_client/Cargo.toml',
    'crate/logger/Cargo.toml',
)


def registry(*versions):
    """Fake crates.io sparse-index response listing versions."""
    lines = ''.join(f'{{"vers":"{version}"}}\n' for version in versions)
    return io.BytesIO(lines.encode())


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in FILES:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        with (self.root / 'Cargo.toml').open('rb') as file:
            self.old = tomllib.load(file)['workspace']['package']['version']
        major, minor, patch_level = self.old.split('.')
        self.new = f'{major}.{minor}.{int(patch_level) + 1}'
        previous = Path.cwd()
        self.addCleanup(os.chdir, previous)
        os.chdir(self.root)

    def run_version(self, action, old=None, new=None, index=None):
        """Run version.py in-process; returns the SystemExit message or None."""
        environment = {
            'OLD_VERSION': self.old if old is None else old,
            'NEW_VERSION': self.new if new is None else new,
        }
        urlopen = index or (lambda url, timeout: registry(self.old))
        with patch.dict(os.environ, environment), patch.object(
            sys, 'argv', [str(SCRIPT), action]
        ), patch.object(release.urllib.request, 'urlopen', urlopen):
            try:
                release.main()
            except SystemExit as error:
                return str(error.code)
        return None

    def finish_metadata(self):
        """Apply what cargo update and git-cliff do after version.py prepare."""
        lock = self.root / 'Cargo.lock'
        text = lock.read_text()
        for name in CRATES:
            text = text.replace(
                f'name = "{name}"\nversion = "{self.old}"',
                f'name = "{name}"\nversion = "{self.new}"',
            )
        lock.write_text(text)
        changelog = self.root / 'CHANGELOG.md'
        title, entries = changelog.read_text().split('\n## [', 1)
        changelog.write_text(
            f'{title}\n## [{self.new}] - 2026-01-01\n\n'
            f'### 🐛 Bug Fixes\n\n- Fix\n\n## [{entries}'
        )

    def test_prepare_then_verify_accepts_a_consistent_release(self):
        self.assertIsNone(self.run_version('prepare'))
        manifest = (self.root / 'Cargo.toml').read_text()
        self.assertIn(f'version = "{self.new}"', manifest)
        self.finish_metadata()
        self.assertIsNone(self.run_version('verify'))

    def test_prepare_changes_only_the_workspace_package_version(self):
        path = self.root / 'Cargo.toml'
        path.write_text(
            path.read_text()
            + f'\n[workspace.dependencies.other]\nversion = "{self.old}"\n'
        )
        before = path.read_text()
        self.assertIsNone(self.run_version('prepare'))
        after = path.read_text()
        self.assertIn(f'[workspace.dependencies.other]\nversion = "{self.old}"', after)
        self.assertEqual(
            before.replace(f'version = "{self.old}"', f'version = "{self.new}"', 1),
            after,
        )
        for name in FILES[1:]:
            self.assertEqual(
                (self.root / name).read_bytes(), (ROOT / name).read_bytes(), name
            )

    def test_prepare_rejects_wrong_current_equal_and_lower_versions(self):
        major, minor, _ = self.old.split('.')
        cases = (
            ({'old': '0.0.1'}, 'not 0.0.1'),
            ({'new': self.old}, 'must be greater'),
            ({'new': f'{major}.{int(minor) - 1}.99'}, 'must be greater'),
        )
        for versions, message in cases:
            with self.subTest(versions=versions):
                self.assertIn(message, self.run_version('prepare', **versions) or '')
        self.assertEqual(
            (self.root / 'Cargo.toml').read_bytes(), (ROOT / 'Cargo.toml').read_bytes()
        )

    def test_rejects_malformed_versions_and_unknown_action(self):
        for version in ('', '1.2', '1.2.3-rc1', '01.2.3', '1.2.3;echo bad', ' 1.2.3'):
            with self.subTest(version=version):
                self.assertIn('X.Y.Z', self.run_version('prepare', new=version) or '')
                self.assertIn('X.Y.Z', self.run_version('verify', old=version) or '')
        self.assertIn('Expected prepare or verify', self.run_version('publish') or '')

    def test_rejects_a_crate_with_its_own_version(self):
        path = self.root / 'crate/logger/Cargo.toml'
        path.write_text(
            path.read_text().replace(
                'version.workspace = true', f'version = "{self.old}"'
            )
        )
        self.assertIn('version.workspace', self.run_version('prepare') or '')
        self.assertIn(
            'version.workspace', self.run_version('verify', new=self.old) or ''
        )

    def test_verify_rejects_a_stale_lockfile_entry(self):
        self.assertIsNone(self.run_version('prepare'))
        self.finish_metadata()
        lock = self.root / 'Cargo.lock'
        updated = lock.read_text()
        for name in CRATES:
            with self.subTest(crate=name):
                lock.write_text(
                    updated.replace(
                        f'name = "{name}"\nversion = "{self.new}"',
                        f'name = "{name}"\nversion = "{self.old}"',
                    )
                )
                self.assertIn(f'{name} in Cargo.lock', self.run_version('verify') or '')

    def test_verify_requires_the_changelog_entry_on_top(self):
        self.assertIsNone(self.run_version('prepare'))
        self.finish_metadata()
        changelog = self.root / 'CHANGELOG.md'
        prepared = changelog.read_text()
        changelog.write_text(prepared.replace(f'## [{self.new}]', f'## [{self.new}0]'))
        self.assertIn('latest CHANGELOG.md entry', self.run_version('verify') or '')
        title, entries = prepared.split('\n## [', 1)
        changelog.write_text(f'## [{entries}\n{title}\n')
        self.assertIn('# Changelog', self.run_version('verify') or '')
        changelog.write_text('')
        self.assertIn('# Changelog', self.run_version('verify') or '')

    def test_already_prepared_release_verifies_without_prepare(self):
        def index(url, timeout):
            return registry()

        self.assertIsNone(self.run_version('verify', new=self.old, index=index))

    def test_verify_rejects_a_version_already_on_crates_io(self):
        self.assertIsNone(self.run_version('prepare'))
        self.finish_metadata()
        for name in CRATES:
            with self.subTest(crate=name):

                def index(url, timeout, name=name):
                    if url.endswith(f'/{name}'):
                        return registry(self.old, self.new)
                    return registry(self.old)

                message = self.run_version('verify', index=index) or ''
                self.assertIn(f'{name} {self.new} already exists', message)

    def test_verify_accepts_a_crate_absent_from_crates_io(self):
        self.assertIsNone(self.run_version('prepare'))
        self.finish_metadata()

        def index(url, timeout):
            raise urllib.error.HTTPError(url, 404, 'Not Found', None, None)

        self.assertIsNone(self.run_version('verify', index=index))

    def test_verify_fails_closed_when_crates_io_is_unreachable(self):
        self.assertIsNone(self.run_version('prepare'))
        self.finish_metadata()
        errors = (
            urllib.error.URLError('offline'),
            urllib.error.HTTPError('url', 500, 'Server Error', None, None),
        )
        for error in errors:
            with self.subTest(error=error):

                def index(url, timeout, error=error):
                    raise error

                with self.assertRaises(urllib.error.URLError):
                    self.run_version('verify', index=index)

    def test_index_url_follows_the_sparse_index_layout(self):
        urls = []

        def index(url, timeout):
            urls.append(url)
            return registry()

        with patch.object(release.urllib.request, 'urlopen', index):
            self.assertFalse(release.published('cosmian_logger', self.new))
        self.assertEqual(urls, ['https://index.crates.io/co/sm/cosmian_logger'])

    def test_prepare_script_is_a_no_op_when_already_prepared(self):
        result = subprocess.run(
            ['bash', str(SCRIPT.with_name('prepare.sh'))],
            cwd=self.root,
            env=os.environ | {'OLD_VERSION': self.old, 'NEW_VERSION': self.old},
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in FILES:
            self.assertEqual(
                (self.root / name).read_bytes(), (ROOT / name).read_bytes(), name
            )


if __name__ == '__main__':
    unittest.main()
