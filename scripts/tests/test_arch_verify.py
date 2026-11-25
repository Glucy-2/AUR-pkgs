from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import arch_verify


class PackageMetadataTests(unittest.TestCase):
    def test_empty_optional_pkginfo_fields_are_valid(self):
        fields = arch_verify.metadata('pkgname = example\npkgver = 1.2-3\nurl = \narch = x86_64\n')
        self.assertEqual(fields['url'], [''])
        self.assertEqual(arch_verify.one(fields, 'pkgver'), '1.2-3')

    def test_malformed_pkginfo_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Malformed'):
            arch_verify.metadata('pkgver 1.2-3\n')


class SkipChecksumTests(unittest.TestCase):
    def srcinfo(self, pkgbase, source, ver='8'):
        return arch_verify.metadata(
            f'pkgbase = {pkgbase}\npkgname = {pkgbase}\npkgver = {ver}\npkgrel = 1\narch = x86_64\n'
            f'source = {source}\nsha256sums = SKIP\n')

    def test_tag_pinned_package_may_skip_its_git_tag_source(self):
        fields = self.srcinfo('vento', 'vento::git+https://github.com/pgaskin/vento.git#tag=v8')
        arch_verify.checksum_schema('vento', fields)

    def test_tag_pin_must_match_pkgver(self):
        fields = self.srcinfo('vento', 'vento::git+https://github.com/pgaskin/vento.git#tag=v7')
        with self.assertRaisesRegex(ValueError, 'Unapproved SKIP'):
            arch_verify.checksum_schema('vento', fields)

    def test_skip_is_refused_for_other_packages_and_plain_downloads(self):
        with self.assertRaisesRegex(ValueError, 'Unapproved SKIP'):
            arch_verify.checksum_schema('vento-bin', self.srcinfo('vento-bin', 'vento::git+https://github.com/pgaskin/vento.git#tag=v8'))
        with self.assertRaisesRegex(ValueError, 'Unapproved SKIP'):
            arch_verify.checksum_schema('vento', self.srcinfo('vento', 'https://example.com/vento-8.tar.gz'))
