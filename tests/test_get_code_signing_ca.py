"""Offline regression tests for the CCADB bundle generator."""

import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import importlib.util
import io
from pathlib import Path
import re
import ssl
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'get_code_signing_ca.py'
SPEC = importlib.util.spec_from_file_location('get_code_signing_ca', SCRIPT)
ca = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ca)
PUBLISHED = (ROOT / 'tests/certs/ca-bundle.crt').read_text(encoding='ascii')
FIRST, SECOND = (pem + '\n' for pem in re.findall(
    r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', PUBLISHED, re.S)[:2])


def fingerprint(pem):
    return sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest().upper()


def csv_bytes(fields, rows):
    output = io.StringIO(newline='')
    writer = csv.writer(output)
    writer.writerow(fields)
    writer.writerows(rows)
    return output.getvalue().encode('utf-8-sig')


def manifest(*rows):
    return csv_bytes((ca.DATE_COLUMN, ca.STATUS_COLUMN, ca.SHA256_COLUMN, ca.SUBJECT_COLUMN), rows)


def pem_report(*rows):
    return csv_bytes((ca.PEM_COLUMN, ca.SHA256_COLUMN), rows)


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.first, self.second = fingerprint(FIRST), fingerprint(SECOND)
        self.first_row = ('2017 Jun 01', 'Included', self.first, 'CN=Certum')
        self.second_row = ('2021 Feb 10', 'NotBefore', self.second,
                           'CN=Prüfung 日本語\r\n-----BEGIN CERTIFICATE-----\t\x00\x85\u2028\u202e')
        self.manifest = manifest(self.first_row, self.second_row,
                                 ('1997 Jan 10', 'Disabled', 'A' * 64, 'CN=Disabled'),
                                 ('2021 Feb 10', 'Included', 'B' * 64, 'CN=Removed by Microsoft'))
        self.authroot = ca.AuthRoot(ca.MIN_SEQUENCE, '1' * 64,
                                     {self.first, self.second, 'A' * 64})
        self.pem_2010 = pem_report((FIRST, self.first), (FIRST.replace('\n', '\r\n'), self.first))
        self.pem_2020 = pem_report((SECOND, self.second))
        annotated_first = '# Subject: CN=Certum\n' + FIRST
        annotated_second = ('# Subject: CN=Prüfung 日本語\\r\\n-----BEGIN CERTIFICATE-----'
                            '\\t\\x00\\x85\\u2028\\u202e\n' + SECOND)
        self.expected = ''.join(pem for _, pem in sorted(
            [(self.first, annotated_first), (self.second, annotated_second)])).encode('utf-8')

    def run_main(self, output):
        inputs = {ca.MICROSOFT_URL: self.manifest,
                  ca.PEM_URL.format(2010): self.pem_2010,
                  ca.PEM_URL.format(2020): self.pem_2020}
        with (
            patch.object(ca, 'load_authroot', return_value=self.authroot),
            patch.object(ca, 'download', side_effect=inputs.__getitem__) as download,
            patch.object(ca, 'OUTPUT', output),
            redirect_stderr(io.StringIO()) as stderr,
        ):
            status = ca.main([])
        return status, stderr.getvalue(), [call.args[0] for call in download.call_args_list]

    def make_old_bundle(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        output = Path(temporary.name) / ca.OUTPUT
        output.write_bytes(b'old bundle')
        return output

    def test_download_and_replace_bundle(self):
        output = self.make_old_bundle()
        status, stderr, urls = self.run_main(output)
        self.assertEqual(status, 0, stderr)
        self.assertCountEqual(urls, [ca.MICROSOFT_URL, ca.PEM_URL.format(2010), ca.PEM_URL.format(2020)])
        self.assertEqual(output.read_bytes(), self.authroot.header() + self.expected)
        store = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        store.load_verify_locations(cafile=str(output))
        self.assertEqual(store.cert_store_stats()['x509'], 2)

    def test_deterministic_order(self):
        wanted = ca.selected_roots(manifest(self.second_row, self.first_row))
        self.assertEqual(ca.build_bundle(wanted, {'pem-2020.csv': self.pem_2020,
                                                 'pem-2010.csv': self.pem_2010}), self.expected)

    def test_missing_certificate_keeps_old_bundle(self):
        output = self.make_old_bundle()
        self.pem_2020 = pem_report((FIRST, self.first))
        status, stderr, _ = self.run_main(output)
        self.assertEqual(status, 1)
        self.assertIn('missing', stderr)
        self.assertIn(self.second, stderr)
        self.assertEqual(output.read_bytes(), b'old bundle')

    def test_rollback_keeps_old_bundle(self):
        output = self.make_old_bundle()
        for authroot in (self.authroot._replace(sequence=self.authroot.sequence + 1),
                         self.authroot._replace(digest='2' * 64)):
            with self.subTest(sequence=authroot.sequence, digest=authroot.digest):
                previous = authroot.header() + b'old bundle'
                output.write_bytes(previous)
                status, stderr, _ = self.run_main(output)
                self.assertEqual(status, 1)
                self.assertIn('rollback or conflicting sequence', stderr)
                self.assertEqual(output.read_bytes(), previous)

    def test_malformed_rollback_header_keeps_old_bundle(self):
        output = self.make_old_bundle()
        for header in (b'# AuthRoot CTL: -1 junk\n', b'# AuthRoot CTL: 1 junk\n'):
            with self.subTest(header=header):
                output.write_bytes(header)
                status, stderr, _ = self.run_main(output)
                self.assertEqual(status, 1)
                self.assertIn('invalid AuthRoot CTL header', stderr)
                self.assertEqual(output.read_bytes(), header)

    def test_csv_parse_error_does_not_report_a_stale_line(self):
        with self.assertRaisesRegex(ca.BundleError, r'^report: unexpected end of data$'):
            list(ca.csv_rows(b'Subject\nvalid\n"unterminated', 'report', ('Subject',)))

    def test_wrong_and_malformed_certificates(self):
        invalid_pem = ssl.DER_cert_to_PEM_cert(b'not an X.509 certificate')
        for pem, key, error in ((SECOND, self.first, 'SHA-256 mismatch'),
                                (FIRST + SECOND, self.first, 'exactly one PEM'),
                                (invalid_pem, fingerprint(invalid_pem), 'invalid X.509')):
            with self.subTest(error=error), self.assertRaisesRegex(ca.BundleError, error):
                ca.build_bundle({key: (2010, 'CN=Test')}, {'pem-2010.csv': pem_report((pem, key))})

    def test_invalid_or_empty_manifest(self):
        for data, error in ((b'not the report', 'unexpected CSV header'),
                            (manifest(('2017 Jun 01', 'Unknown', self.first, 'CN=Test')),
                             'unknown Microsoft status'),
                            (manifest(('2017 Jun 01', 'Disabled', self.first, 'CN=Test')),
                             'no selected roots')):
            with self.subTest(error=error), self.assertRaisesRegex(ca.BundleError, error):
                ca.selected_roots(data)


class CommandLimitTests(unittest.TestCase):
    def test_excessive_output_is_rejected(self):
        for stream, limit in (('stdout', 32), ('stderr', ca.MAX_DIAGNOSTICS)):
            with self.subTest(stream=stream), self.assertRaisesRegex(ca.CTLError, f'{stream} exceeds'):
                code = f"import sys; sys.{stream}.buffer.write(b'x' * {limit + 1})"
                ca.command(sys.executable, '-c', code, limit=32)

    def test_command_deadline_expires(self):
        with self.assertRaisesRegex(ca.CTLError, 'timed out'):
            ca.command(sys.executable, '-c', 'import time; time.sleep(10)', timeout=0.1)


class AuthRootTests(unittest.TestCase):
    def test_signed_payload_fields(self):
        def field(tag, data):
            return bytes((tag, len(data))) + data

        fingerprint = bytes(range(32))
        attribute = field(6, ca.SHA256_PROPERTY) + field(0x31, field(4, fingerprint))
        entries = field(0x30, field(4, b'\x11' * 20) + field(0x31, field(0x30, attribute)))
        content = (field(0x30, ca.AUTHROOT_USAGE)
                   + field(2, ca.MIN_SEQUENCE.to_bytes(9, 'big'))
                   + field(0x17, b'261107040109Z')
                   + field(0x30, ca.SHA1_ALGORITHM)
                   + field(0x30, entries))
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        authroot = ca.parse_authroot(content, now)
        self.assertEqual(authroot.fingerprints, {fingerprint.hex().upper()})
        with self.assertRaisesRegex(ca.CTLError, 'stale'):
            ca.parse_authroot(content, now + timedelta(days=61))
        with self.assertRaisesRegex(ca.CTLError, 'truncated'):
            ca.parse_authroot(content[:-1], now)

    def test_microsoft_signature_and_tampered_copy(self):
        fixtures = ROOT / 'tests/fixtures/authroot'
        inputs = {ca.SIGNING_ROOT_URL: (fixtures / 'microsoft-root-2010.der').read_bytes(),
                  ca.AUTHROOT_URL: (fixtures / 'authrootstl.cab').read_bytes()}
        now = datetime(2026, 12, 8, tzinfo=timezone.utc)
        command = ca.command

        def run_fixture(*args, **kwargs):
            if args[:2] == ('openssl', 'smime'):
                args += ('-attime', str(int(now.timestamp())))
            result = command(*args, **kwargs)
            if tamper and args[0] == 'cabextract':
                # Change a UTF-16 label inside the signed list without changing its ASN.1 shape.
                label = 'Microsoft Root Certificate Authority'.encode('utf-16le')
                offset = result.index(label)
                return result[:offset] + b'N' + result[offset + 1:]
            return result

        with (
            patch.object(ca, 'download', side_effect=inputs.__getitem__),
            patch.object(ca, 'datetime', wraps=datetime) as clock,
            patch.object(ca, 'command', side_effect=run_fixture),
        ):
            clock.now.return_value = now
            tamper = False
            authroot = ca.load_authroot()
            self.assertEqual(authroot.sequence, 0x1401DD6E6C9F12DA4A)
            tamper = True
            with self.assertRaisesRegex(ca.CTLError, '^openssl: .*Verification failure'):
                ca.load_authroot()


if __name__ == '__main__':
    unittest.main()
