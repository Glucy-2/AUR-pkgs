import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import aur_update as update


class ReleaseTests(unittest.TestCase):
    def test_arch_numeric_order(self):
        releases = [{'tag_name': tag, 'draft': False, 'prerelease': False} for tag in ['v1.9', 'v1.10', 'v1.2']]
        self.assertEqual(update.highest_release(releases)['tag_name'], 'v1.10')

    def test_only_stable_numeric_tags(self):
        releases = [{'tag_name': 'v9.0', 'draft': True}, {'tag_name': 'v8.0', 'prerelease': True}, {'tag_name': 'v7.0-rc1'}, {'tag_name': '6.0'}, {'tag_name': 'v01.2'}]
        self.assertEqual(update.highest_release(releases)['tag_name'], 'v01.2')
        self.assertIsNone(update.highest_release(releases[:-1]))

    def test_missing_architecture_asset_rejected(self):
        release = {'tag_name': 'v1.10', 'assets': [{'name': 'app-1.10-x86_64.zip'}]}
        info = {'source_x86_64': ['https://github.com/o/r/releases/download/v1.9/app-1.9-x86_64.zip'], 'source_aarch64': ['https://github.com/o/r/releases/download/v1.9/app-1.9-aarch64.zip']}
        with patch.object(update, 'fetch', return_value=__import__('json').dumps([release]).encode()):
            with self.assertRaisesRegex(ValueError, 'aarch64'):
                update.github_release({'upstream': 'o/r'}, 'pkgver=1.9\n', info)

    def test_single_number_version_does_not_rewrite_digits_inside_asset_names(self):
        release = {'tag_name': 'v9', 'assets': [{'name': 'vento-x86_64-linux-gnu.tar.gz'}]}
        info = {'source_x86_64': ['vento-8-x86_64.tar.gz::https://github.com/o/r/releases/download/v8/vento-x86_64-linux-gnu.tar.gz']}
        with patch.object(update, 'fetch', return_value=__import__('json').dumps([release]).encode()):
            result = update.github_release({'upstream': 'o/r'}, 'pkgver="8"\n', info)
        self.assertEqual(result['fields'], {'pkgver': '9'})

    def test_empty_tag_prefix_matches_bare_numeric_releases(self):
        releases = [
            {'tag_name': '20260527', 'draft': True},
            {'tag_name': '20260526', 'prerelease': True},
            {'tag_name': 'v20260525'},
            {'tag_name': '20260524-rc1'},
            {'tag_name': '20250531'},
            {'tag_name': '20260112'},
        ]
        self.assertEqual(update.highest_release(releases, tag_prefix='')['tag_name'], '20260112')
        release = {'tag_name': '20260527', 'assets': [{'name': 'vkpeak-20260527-linux.zip'}]}
        info = {'source_x86_64': ['https://github.com/nihui/vkpeak/releases/download/20260112/vkpeak-20260112-linux.zip']}
        with patch.object(update, 'fetch', return_value=__import__('json').dumps([release]).encode()):
            result = update.github_release({'upstream': 'nihui/vkpeak', 'tag_prefix': ''}, 'pkgver="20260112"\n', info)
        self.assertEqual(result['fields'], {'pkgver': '20260527'})
        self.assertEqual(result['source'], 'https://github.com/nihui/vkpeak/releases/tag/20260527')

    def test_all_enabled_packages_are_in_alphabetical_order(self):
        names = [row['pkgbase'] for row in update.packages('all')]
        self.assertEqual(names, sorted(names))
        self.assertEqual(len(names), len(set(names)))
        self.assertNotIn('honk-core', names)

    def test_disabled_packages_never_fetch(self):
        with patch.object(update, 'fetch', side_effect=AssertionError('Network forbidden')):
            for name in ['honk-core', 'fastflowlm', 'fastflowlm-git', 'sherpa-onnx-bin', 'yukigram-desktop']:
                with self.assertRaisesRegex(ValueError, 'Disabled'):
                    update.packages(name)
            with self.assertRaisesRegex(ValueError, 'Unknown/removed'):
                update.packages('zulu-26-fx-bin')

    def test_unique_top_level_replacement(self):
        with self.assertRaisesRegex(ValueError, 'unique'):
            update.replace_scalar('pkgver=1\npkgver=2\n', 'pkgver', '3')
        self.assertEqual(update.replace_scalar('pkgver=1\npkgdesc="version 1"\n', 'pkgver', '2'), 'pkgver="2"\npkgdesc="version 1"\n')

    def test_run_retry_succeeds_after_transient_failure(self):
        err = subprocess.CalledProcessError(128, ['git', 'clone'], stderr='transient error')
        cleaned = []
        with patch.object(update, 'run', side_effect=[err, err, 'ok']) as mocked_run, \
                patch.object(update.time, 'sleep') as mocked_sleep:
            result = update.run_retry(['git', 'clone'], attempts=4, delay=5, cleanup=lambda: cleaned.append(True))
        self.assertEqual(result, 'ok')
        self.assertEqual(mocked_run.call_count, 3)
        self.assertEqual(len(cleaned), 2)
        self.assertEqual([c.args[0] for c in mocked_sleep.call_args_list], [5, 10])

    def test_run_retry_raises_with_stderr_after_exhaustion(self):
        err = subprocess.CalledProcessError(128, ['git', 'ls-remote'], stderr='fatal: unable to access AUR')
        with patch.object(update, 'run', side_effect=err) as mocked_run, \
                patch.object(update.time, 'sleep') as mocked_sleep:
            with self.assertRaisesRegex(RuntimeError, 'after 3 attempts.*exit 128.*unable to access AUR'):
                update.run_retry(['git', 'ls-remote'], attempts=3, delay=2)
        self.assertEqual(mocked_run.call_count, 3)
        self.assertEqual([c.args[0] for c in mocked_sleep.call_args_list], [2, 4])
