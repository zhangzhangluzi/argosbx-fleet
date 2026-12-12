from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import stash_refresh as s


class SevenRefreshTests(unittest.TestCase):
    def setUp(self):
        self.original = 'https://original.invalid:8443/' + 'x' * 24 + '/download/collection/all?target=Stash'
        self.token = 'synthetic_seven-token-1'
        self.expected = 'https://original.invalid:8443/share/col/external-seven?token=' + self.token + '&target=Stash'
        self.line = s.MARKER + self.expected

    def test_reuses_original_authority_only_and_accepts_bytes_and_text(self):
        url = s.seven_url(self.original, self.token)
        self.assertEqual(url, self.expected)
        self.assertNotIn('x' * 24, url)
        s.check_seven(self.line + '\nproxies: []', url)
        s.check_seven((self.line + '\r\nproxies: []').encode(), url)
        self.assertEqual(s.seven_url(self.original.replace(':8443', ''), self.token),
                         self.expected.replace(':8443', ''))

    def test_rejects_wrong_source_scheme_path_and_token(self):
        for invalid in [self.original.replace('https:', 'http:'), self.original + '#fragment',
                        self.original.replace('original.invalid', 'name@original.invalid'),
                        self.original.replace(':8443', ':bad'), self.original.replace('target=Stash', 'format=stash'),
                        self.original.replace('download/collection/all', 'share/col/external-seven'),
                        self.original.replace('x' * 24, 'x'), 'https://public.invalid/s/' + 'y' * 24]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                s.seven_url(invalid, self.token)
        for token in [None, '', 'short', 'a'*129, self.token + '&target=URI']:
            with self.subTest(token=token), self.assertRaises(ValueError):
                s.seven_url(self.original, token)

    def test_rejects_wrong_or_ambiguous_expected_url_even_if_body_matches(self):
        for expected in [self.expected.replace('https:', 'http:'), self.expected + '#fragment',
                         self.expected.replace('external-seven', 'different'),
                         self.expected.replace('&target=Stash', ''), self.expected.replace('target=Stash', 'target=URI'),
                         self.expected + '&token=' + self.token, self.expected + '&target=Stash',
                         self.expected + '&platform=Stash', self.expected.replace(self.token, '')]:
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                s.check_seven(s.MARKER + expected, expected)

    def test_rejects_changed_authority_token_or_duplicate_marker_without_reporting_values(self):
        for invalid in ['', '\n' + self.line, self.line.replace('original.invalid', 'public.invalid'),
                        self.line.replace(self.token, 'other-token-0123456789'),
                        self.line.replace(':8443', ''), self.line + '\n' + self.line,
                        self.line + '\n  ' + self.line, self.line + '\n#SUBSCRIBED\tother']:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError) as err:
                s.check_seven(invalid + '\nproxies: []', self.expected)
            self.assertNotIn(self.token, str(err.exception))
            self.assertNotIn('original.invalid', str(err.exception))
