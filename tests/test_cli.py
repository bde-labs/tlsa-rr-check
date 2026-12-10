import contextlib
import io
import random
import subprocess
import sys
import unittest

from tlsa_rr_check.cli import evaluate_bytes, main

CLEAN = b'3 1 1 ' + b'ab' * 16 + b' ' + b'ab' * 16
OUTPUT = 'usage 3 DANE-EE\nselector 1 SPKI\nmatching 1 SHA2-256\nassociation-bytes 32\n'
BAD = 'usage 3 DANE-EE\nselector 1 SPKI\nmatching 1 SHA2-256\nassociation-bytes 1\nerror hash-length\n'


class CheckerTests(unittest.TestCase):
    def check(self, data, code, output):
        self.assertEqual(evaluate_bytes(data), (code, output, ''))

    def result(self, data, *parts, code=0):
        actual, out, err = evaluate_bytes(data)
        self.assertEqual((actual, err), (code, ''))
        for part in parts:
            self.assertIn(part + '\n', out)
        return out

    def test_clean_sample(self):
        self.check(CLEAN + b'\n', 0, OUTPUT)
    def test_bad_sample(self):
        self.check(b'3 1 1 ab\n', 1, BAD)
    def test_sha512_ok(self):
        self.result(b'1 0 2 ' + b'cd' * 64, 'matching 2 SHA2-512', 'association-bytes 64')
    def test_sha512_short(self):
        self.result(b'1 0 2 ' + b'ab' * 32, 'association-bytes 32', 'error hash-length', code=1)
    def test_exact_empty(self):
        self.result(b'0 0 0', 'usage 0 PKIX-TA', 'matching 0 Full', 'association-bytes 0', 'error empty-data', code=1)
    def test_exact_one_byte(self):
        self.result(b'2 0 0 aa', 'usage 2 DANE-TA', 'association-bytes 1')
    def test_usage_names(self):
        for n, name in enumerate(('PKIX-TA', 'PKIX-EE', 'DANE-TA', 'DANE-EE')):
            self.assertNotIn('info ', self.result(f'{n} 0 0 aa'.encode(), f'usage {n} {name}'))
    def test_unassigned_usage(self):
        for n in (4, 254):
            self.result(f'{n} 0 0 aa'.encode(), f'usage {n} unassigned', 'info unassigned-usage')
    def test_private_usage(self):
        self.result(b'255 0 0 aa', 'usage 255 PrivCert', 'info private-usage')
    def test_selector_names(self):
        for n, name in enumerate(('Cert', 'SPKI', 'C509')):
            self.assertNotIn('info ', self.result(f'0 {n} 0 aa'.encode(), f'selector {n} {name}'))
    def test_unassigned_selector(self):
        for n in (3, 254):
            self.result(f'0 {n} 0 aa'.encode(), f'selector {n} unassigned', 'info unassigned-selector')
    def test_private_selector(self):
        self.result(b'0 255 0 aa', 'selector 255 PrivSel', 'info private-selector')
    def test_matching_names(self):
        for n, name, length in ((0, 'Full', 1), (1, 'SHA2-256', 32), (2, 'SHA2-512', 64)):
            self.result(f'0 0 {n} '.encode() + b'aa' * length, f'matching {n} {name}')
    def test_unassigned_matching_empty_and_short(self):
        for data in (b'', b'aabb'):
            self.result(b'0 0 3 ' + data, 'info unassigned-matching')
    def test_private_matching_ignores_length(self):
        self.result(b'0 0 255 aa', 'matching 255 PrivMatch', 'info private-matching')
    def test_length_follows_matching_type(self):
        out = self.result(b'4 1 1 ab', 'info unassigned-usage', 'error hash-length', code=1)
        self.assertTrue(out.endswith('info unassigned-usage\nerror hash-length\n'))
    def test_empty_data_with_info(self):
        out = self.result(b'4 0 0', 'info unassigned-usage', 'error empty-data', code=1)
        self.assertTrue(out.endswith('info unassigned-usage\nerror empty-data\n'))
    def test_spaces_only_association(self):
        self.result(b'0 0 0   ', 'error empty-data', code=1)
    def test_upper_hex(self):
        self.check(b'3 1 1 ' + b'AB' * 32, 0, OUTPUT)
    def test_tab_separators(self):
        tab = chr(9).encode()
        self.check(tab.join((b'3', b'1', b'1', b'ab' * 16, b'ab' * 16)), 0, OUTPUT)
    def test_leading_zeros_are_decimal(self):
        self.check(b'003 001 001 ' + b'ab' * 32, 0, OUTPUT)
        out = self.result(b'0 0 010 aa', 'matching 10 unassigned', 'info unassigned-matching')
        self.assertNotIn('matching 1 ', out)
    def test_bad_usage(self):
        for value in (b'', b' ', b'256', b'+1', b'-1', b'0000', b'0x1', '\u0663'.encode()):
            self.check(value, 1, 'error bad-usage\n')
    def test_bad_selector(self):
        for value in (b'3', b'0 256 0 aa'):
            self.check(value, 1, 'error bad-selector\n')
    def test_bad_matching(self):
        for value in (b'3 1', b'0 0 256 aa', b'0 0 1ab', b'0 0 0123'):
            self.check(value, 1, 'error bad-matching\n')
    def test_bad_hex(self):
        for value in (b'zz', b'ab(', b'ab;', b'abc', b'aa\xc2\xa0'):
            self.check(b'3 1 1 ' + value, 1, 'error bad-hex\n')
    def test_marker_hidden(self):
        code, out, err = evaluate_bytes(b'3 1 1 deadbeef' + b'ab' * 28)
        self.assertEqual(code, 0)
        self.assertNotIn('deadbeef', (out + err).lower())
    def test_newlines(self):
        for ending in (b'\n', b'\r', b'\r\n'):
            self.check(CLEAN + ending, 0, OUTPUT)
        self.check(CLEAN + b'\n\n', 1, 'error extra-line\n')
    def test_encoding(self):
        for data in (b'\0', b'\xff'):
            self.check(data, 1, 'error bad-encoding\n')
    def test_size_caps(self):
        self.check(b'a' * 65537, 1, 'error too-large\n')
        self.check(b'0 0 0 ' + b'a' * 32769, 1, 'error bad-hex\n')
        self.check(b'0 0 0 ' + b'a' * 32770, 1, 'error too-large\n')
        self.check(b'0 0 0 ' + b'a' * 32770 + b'z', 1, 'error bad-hex\n')
    def call_main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()
    def test_help_joined_words(self):
        for width in (40, 120):
            for option in ('-h', '--help'):
                proc = subprocess.run(['python3', '-B', '-m', 'tlsa_rr_check', option], capture_output=True, text=True, env={'COLUMNS': str(width)})
                self.assertEqual((proc.returncode, ' '.join(proc.stdout.split()), proc.stderr), (0, 'usage: tlsa-rr-check <file>', ''))
    def test_usage_error_one_line(self):
        for args in ([], ['a', 'b'], ['--nope'], [''], ['a\nb'], ['a\rb'], ['a\0b']):
            self.assertEqual(self.call_main(args), (2, '', 'tlsa-rr-check: usage error\n'))
    def test_unreadable(self):
        for path in ('missing-file-that-does-not-exist', '.'):
            self.assertEqual(self.call_main([path]), (2, '', 'tlsa-rr-check: unreadable\n'))
    def test_module_and_cli_module(self):
        for module in ('tlsa_rr_check', 'tlsa_rr_check.cli'):
            proc = subprocess.run([sys.executable, '-B', '-m', module, 'samples/clean-tlsa.txt'], capture_output=True, text=True)
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, OUTPUT, ''))
        for module in ('tlsa_rr_check', 'tlsa_rr_check.cli', 'tlsa_rr_check.__main__'):
            proc = subprocess.run(
                [sys.executable, '-B', '-c', 'import importlib; importlib.import_module(' + repr(module) + ')'],
                capture_output=True, text=True,
            )
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, '', ''))
    def test_fuzz_short_random(self):
        rng = random.Random(2918)
        for _ in range(200):
            data = bytes(rng.randrange(127) for _ in range(rng.randrange(81)))
            code, out, err = evaluate_bytes(data)
            self.assertIn(code, (0, 1))
            self.assertEqual(err, '')
            for line in out.splitlines():
                self.assertTrue(line.startswith(('usage ', 'selector ', 'matching ', 'association-bytes ', 'info ', 'error ')))


if __name__ == '__main__':
    unittest.main()
